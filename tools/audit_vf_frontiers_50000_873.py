"""Audit the saved 50,000-iteration comparison at individual VF granularity."""

from __future__ import annotations

import argparse
import ast
from collections import Counter, defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
import csv
import gzip
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from time import perf_counter

from basic_graph_stitch_873 import node, package_owner
from contextual_stitch_50000 import SignalRegistry
import run_contextual_stitch_50000_873 as stitch


BASE = stitch.BASE
OLD = stitch.SOURCE
STITCHED = stitch.DESTINATION
OUT = stitch.baseline.ART / "vf_frontier_audit_50000_30_cases_v1"
NATIVE_LIST_APPEND = "<**PyList**>.append"
EXACT_BODY_REASONS = {"body_missing", "TARGET_BODY_NOT_ANALYZED", "TARGET_OUTSIDE_VERIFIED_FACTS"}
CONTROL_CASES = {
    "djangostarter__web": ("apps.account.apis.oauth2.weapp.login", "package:requests@2.32.5|requests.api.request"),
    "milesmcc__shynet": ("analytics.tasks.ingress_request", "package:user-agents@2.2.0|user_agents.parsers.UserAgent.__init__"),
}


def key(row):
    return row.get("owner"), row.get("caller"), row.get("callsite_id"), row.get("callee")


def audit_input(project, plan):
    path = STITCHED / "projects" / f"{project}.json"
    report = stitch.read(stitch.check(path, plan["project_receipts"][project]))
    baseline_path = OLD / "projects" / f"{project}.json"
    receipt = stitch.read(stitch.check(baseline_path, plan["baseline_project_receipts"][project]))
    with gzip.open(stitch.check(path.with_suffix(".graph.json.gz"), report["graph_sha256"]), "rt", encoding="utf-8") as stream:
        graph = json.load(stream)
    if graph["package_bindings"] != receipt["package_bindings"] or graph.get("max_iterations") != 50_000:
        raise ValueError(f"FACT_SET_DRIFT:{project}")
    return receipt, graph


def project_native_candidates(sources, package_paths, app_path, app, watched):
    """Keep a compact named native graph, even for callers outside the reached projection."""
    native, scopes, leaf_witnesses = {}, defaultdict(set), set()

    def observe(owner, row):
        caller, callee = row.get("caller"), row.get("callee")
        source_sha = row.get("source_sha256")
        if not caller or not source_sha or sources.hashes[owner].get(row.get("source_path")) != source_sha:
            return
        scopes[caller].add(owner)
        if callee == NATIVE_LIST_APPEND:
            site = owner, caller, row.get("callsite_id"), callee
            if site in watched:
                leaf_witnesses.add(site)
        # Runtime-dependent names remain open; they cannot create named routes.
        if not callee or callee.startswith(("<", "__pyshare_symbolic__.")):
            return
        pair = owner, caller, callee
        if pair not in native:
            native[pair] = {"owner": owner, "caller": caller, "callee": callee,
                            "callsite_id": row.get("callsite_id"), "source_path": row["source_path"],
                            "source_sha256": source_sha, "source_fact_id": row.get("source_fact_id"),
                            "origin": "PERSISTED_NATIVE_TRANSITION"}

    for owner, path in package_paths.items():
        for row in stitch.raw_array(path, "transitions"):
            observe(owner, row)
    sources.hashes["application"] = {}
    for root in app["root_runs"]:
        path = app_path.parent / root["fact_path"]
        payload = path.read_bytes()
        if sha256(payload).hexdigest() != root["fact_sha256"] or root["status"] != "BUILT":
            raise ValueError(f"APP_FACT_DRIFT:{path}")
        raw = json.loads(payload)["raw"]
        for item in raw["source_files"]:
            if sources.hashes["application"].setdefault(item["path"], item["sha256"]) != item["sha256"]:
                raise ValueError(f"APP_SOURCE_DRIFT:{item['path']}")
        for row in raw["transitions"]:
            observe("application", row)
    return native, scopes, leaf_witnesses


def lexical_module(relative):
    parts = Path(relative).with_suffix("").parts
    return ".".join(parts[:-1] if parts[-1] == "__init__" else parts)


def lexical_name(expr):
    if isinstance(expr, ast.Name):
        return expr.id
    if isinstance(expr, ast.Attribute):
        prefix = lexical_name(expr.value)
        return f"{prefix}.{expr.attr}" if prefix else None
    return None


def static_reference(sources, edge):
    """Replay a narrow direct source call or module re-export from the pinned files."""
    owner, relative, sha = edge["owner"], edge.get("source_path"), edge.get("source_sha256")
    if not relative or not sha:
        return None
    tree, functions, calls, _ = sources.index(owner, relative, sha)
    if tree is None:
        return None
    module = lexical_module(relative)
    if edge.get("binding_rule") == "PYFLOW_PACKAGE_ALIAS":
        public = edge["caller"].removeprefix(module + ".")
        resolved = SignalRegistry.imported(tree, relative, {public}).get(public)
        return {"rule": "SOURCE_REEXPORT", "expression": public} if resolved == edge["callee"] else None
    call, scope, _ = sources.at_site(owner, edge, edge["caller"])
    if call is None:
        parts = (edge.get("callsite_id") or "").rsplit(":", 3)
        if (len(parts) != 4 or parts[0] != relative or not parts[1].isdigit() or not parts[2].isdigit()):
            return None
        # In chained calls both call nodes can share the same source start.
        # Require a unique lexically named inner call at that exact location and scope.
        anchored = [(item, ancestors) for item, ancestors in calls.get((int(parts[1]), int(parts[2])), ())
                    if lexical_name(item.func) and ancestors and edge["caller"].endswith(
                        "." + ".".join(parent.name for parent in reversed(ancestors)))]
        if len(anchored) != 1:
            return None
        call, scope = anchored[0]
    observed = lexical_name(call.func) if call else None
    if not observed:
        return None
    first, _, rest = observed.partition(".")
    if any(isinstance(item, ast.Name) and isinstance(item.ctx, (ast.Store, ast.Del)) and item.id == first
           for item in ast.walk(tree)):
        return None
    if any(isinstance(item, ast.arg) and item.arg == first or isinstance(item, ast.ImportFrom)
           and any((name.asname or name.name) == first for name in item.names)
           or isinstance(item, ast.Import) and any((name.asname or name.name.split(".")[0]) == first for name in item.names)
           for enclosing in scope for item in ast.walk(enclosing)):
        return None
    imported = SignalRegistry.imported(tree, relative, {first}).get(first)
    direct_imports = {alias.name if alias.asname else first for row in tree.body if isinstance(row, ast.Import)
                      for alias in row.names if (alias.asname or alias.name.split(".")[0]) == first}
    if imported and direct_imports:
        return None
    local_definitions = [item for item in tree.body if isinstance(item, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
                         and item.name == first and not item.decorator_list]
    if imported or len(direct_imports) == 1:
        resolved = imported or next(iter(direct_imports))
    elif len(local_definitions) == 1:
        resolved = f"{module}.{first}"
    else:
        return None
    reference = resolved + (f".{rest}" if rest else "")
    if reference == edge["callee"]:
        return {"rule": "SOURCE_DIRECT_REFERENCE", "expression": observed}
    if (not rest and len(local_definitions) == 1 and isinstance(local_definitions[0], ast.ClassDef)
            and not local_definitions[0].bases and not local_definitions[0].keywords
            and reference + ".__init__" == edge["callee"] and (first, "__init__") in functions):
        return {"rule": "SOURCE_LOCAL_CONSTRUCTOR", "expression": observed}
    # Explicit `class X(object)` has the same default metaclass as a bare class.
    if (not rest and len(local_definitions) == 1 and isinstance(local_definitions[0], ast.ClassDef)
            and len(local_definitions[0].bases) == 1 and isinstance(local_definitions[0].bases[0], ast.Name)
            and local_definitions[0].bases[0].id == "object" and not local_definitions[0].keywords
            and reference + ".__init__" == edge["callee"] and (first, "__init__") in functions):
        return {"rule": "SOURCE_LOCAL_CONSTRUCTOR", "expression": observed}
    return None


def named_nodes(graph, scopes, target_nodes):
    for symbol in (*graph["roots"], *target_nodes):
        owner, _, name = symbol.partition("|")
        scopes[name].add(owner)
    for edge in graph["edges"].values():
        scopes[edge["caller"]].add(edge["owner"])
        scopes[edge["callee"]].add(edge["target_owner"])


def identify(scopes, caller_owner, callee):
    owners = scopes.get(callee, ())
    if caller_owner in owners:
        return node(caller_owner, callee)
    return node(next(iter(owners)), callee) if len(owners) == 1 else None


def invert_named(graph, native, scopes):
    reverse = defaultdict(dict)
    for edge in graph["edges"].values():
        reverse[edge["callee_node"]].setdefault(edge["caller_node"], edge)
    for (owner, caller, callee), fact in native.items():
        dst = identify(scopes, owner, callee)
        if dst is None:
            continue
        src = node(owner, caller)
        if src not in reverse[dst]:
            reverse[dst][src] = {**fact, "caller_node": src, "callee_node": dst, "target_owner": dst.partition("|")[0]}
    return reverse


def reverse_toward(target, reverse, admit=None):
    follow = {target: None}
    queue = deque([target])
    while queue:
        for src, edge in reverse.get(queue.popleft(), {}).items():
            if src not in follow and (admit is None or admit(edge)):
                follow[src] = edge
                queue.append(src)
    return follow


def route_from(start, follow):
    route = []
    while (edge := follow.get(start)) is not None:
        route.append(edge)
        start = edge["callee_node"]
    return route


def leaf_discharge(row, leaves):
    return (row.get("kind") or row["reason"]) in EXACT_BODY_REASONS and key(row) in leaves


def group_frontiers(graph, scopes, leaves):
    groups, discharge, opaque = defaultdict(list), [], []
    for row in graph["relevant_frontiers_before_vf_filter"]:
        if leaf_discharge(row, leaves):
            discharge.append(row)
            continue
        callee = row.get("callee") or ""
        endpoint = row.get("candidate_node") or identify(scopes, row["owner"], callee)
        if endpoint:
            groups[endpoint].append(row)
        else:
            opaque.append(row)
    return groups, discharge, opaque


def source_checked_route(follow, roots, sources):
    """Search all source-validated named edges, retaining a source check for each hop."""
    for root in sorted(roots):
        if root not in follow:
            continue
        arcs = route_from(root, follow)
        verified = [static_reference(sources, edge) for edge in arcs]
        if all(verified):
            return {"root": root, "edges": [{**edge, "source_check": proof} for edge, proof in zip(arcs, verified)]}
    return None


def checked_control(project, graph, scopes, sources):
    root_symbol, target = CONTROL_CASES[project]
    root = node("application", root_symbol)
    if root not in graph["roots"]:
        raise ValueError(f"CONTROL_ROOT_NOT_FROZEN:{project}")
    reverse = invert_named(graph, {}, scopes)
    witness = source_checked_route(reverse_toward(target, reverse), [root], sources)
    if not witness:
        raise ValueError(f"CONTROL_SOURCE_REPLAY_FAILED:{project}")
    evidence = witness["edges"]
    if not evidence or not any(edge.get("binding_rule") == "PYFLOW_PACKAGE_ALIAS" for edge in evidence):
        raise ValueError(f"CONTROL_MISSING_ALIAS:{project}")
    for edge in evidence:
        if edge["caller_node"] not in reverse[edge["callee_node"]]:
            raise ValueError(f"CONTROL_GRAPH_EDGE_DRIFT:{project}")
    changed = {}
    for label, edge in (("cross_package_edge", evidence[0]), ("reexport_bridge", next(e for e in evidence
                            if e.get("binding_rule") == "PYFLOW_PACKAGE_ALIAS"))):
        dst, src = edge["callee_node"], edge["caller_node"]
        removed = reverse[dst].pop(src)
        changed[label] = root in reverse_toward(target, reverse)
        reverse[dst][src] = removed
    if any(changed.values()):
        raise ValueError(f"CONTROL_ABLATION_DID_NOT_ISOLATE:{project}")
    return {"project_id": project, "target": target, "witness": witness, "path_after_single_link_removal": changed}


def audit_project(project, out, plan):
    start = perf_counter()
    receipt, graph = audit_input(project, plan)
    sources, paths, app_path, app = stitch.get_frozen_inputs(project, receipt)
    watched = {key(row) for row in graph["relevant_frontiers_before_vf_filter"] if row.get("callee") == NATIVE_LIST_APPEND}
    native, scopes, leaves = project_native_candidates(sources, paths, app_path, app, watched)
    work = plan["cases"][project]
    expected = {}
    for case in work:
        owner = package_owner(case["distribution"], case["version"])
        for arm, entries in case["arms"].items():
            for entry in entries:
                name = node(owner, entry["symbol"])
                expected.setdefault(name, {"target": entry, "queries": []})["queries"].append([case["stream"], case["record_id"], arm])
    named_nodes(graph, scopes, expected)
    reverse = invert_named(graph, native, scopes)
    replayed_arcs = {}

    def source_admits(edge):
        signature = (*key(edge), edge.get("source_sha256"), edge.get("binding_rule"))
        if signature not in replayed_arcs:
            replayed_arcs[signature] = static_reference(sources, edge)
        return replayed_arcs[signature] is not None
    groups, discharge, opaque = group_frontiers(graph, scopes, leaves)
    caps = sorted(package_owner(name, row["version"]) for name, row in receipt["package_bindings"].items()
                  if row["status"] == "NONCONVERGED")
    target_reports = {}
    for target, meta in expected.items():
        owner = target.partition("|")[0]
        target_source = meta["target"]
        stitch.check(sources.roots[owner] / target_source["source_file"], target_source["file_sha256"])
        follow = reverse_toward(target, reverse)
        crumbs = sorted(((endpoint, len(rows)) for endpoint, rows in groups.items() if endpoint in follow),
                        key=lambda entry: (entry[0] != target, -entry[1], entry[0]))
        named_to_vf = sum(count for _, count in crumbs)
        open_named_other = sum(len(rows) for endpoint, rows in groups.items() if endpoint not in follow)
        evidence = []
        for endpoint, count in crumbs[:12]:
            examples = sorted(groups[endpoint], key=lambda row: (not str(row.get("callsite_id", "")).endswith(":source"),
                                                                 str(row.get("callsite_id", "")), row["reason"]))
            evidence.append({"endpoint": endpoint, "frontier_rows": count, "examples": examples[:3],
                             "named_suffix": route_from(endpoint, follow)})
        audited = source_checked_route(reverse_toward(target, reverse, source_admits), graph["roots"], sources)
        raw_roots = sorted(set(follow) & set(graph["roots"]))
        caps_with_named_route = sorted({entry.partition("|")[0] for entry in follow}.intersection(caps))
        other_caps_remain_open = sorted(set(caps) - set(caps_with_named_route))
        target_reports[target] = {**meta, "direct_named_frontier_rows": len(groups.get(target, [])),
                                  "frontier_rows_with_named_route": named_to_vf, "named_route_examples": evidence,
                                  "named_but_no_observed_suffix": open_named_other, "opaque_or_unmodeled_frontiers": len(opaque),
                                  "opaque_reasons": Counter(row["reason"] for row in opaque),
                                  "reviewed_native_leaf_discharged": len(discharge), "native_named_route_roots": raw_roots,
                                  "native_named_path_candidate": route_from(raw_roots[0], follow) if raw_roots else None,
                                  "candidate_path_is_context_proof": False,
                                  "source_replayed_path": audited, "disposition": "REACHABLE" if audited else "UNKNOWN",
                                  "partial_packages_on_named_suffix": caps_with_named_route,
                                  "other_partial_packages_without_closure": other_caps_remain_open,
                                  "root_obligations": graph["root_obligations"]}
    detail = {"project_id": project, "targets": target_reports, "native_pairs": len(native),
              "named_frontier_leaves_discharged": len(discharge), "leaf_examples": discharge[:12],
              "packages": len(paths), "partial_packages": len(caps),
              "control": checked_control(project, graph, scopes, sources) if project in CONTROL_CASES else None,
              "seconds": round(perf_counter() - start, 2)}
    stitch.baseline.write(out / "projects" / f"{project}.json", detail)
    stitch.emit(project=project, targets=len(expected), native_pairs=len(native), leaf_discharged=len(discharge),
                named_candidate_targets=sum(bool(row["native_named_route_roots"]) for row in target_reports.values()),
                decisions=sum(row["disposition"] == "REACHABLE" for row in target_reports.values()),
                seconds=detail["seconds"])


def publish(out, plan):
    cases, targets, controls, totals = [], [], [], Counter()
    for project, records in plan["cases"].items():
        data = stitch.read(out / "projects" / f"{project}.json")
        if data["control"]:
            controls.append(data["control"])
        by_target = data["targets"]
        targets.extend({"project": project, "target_node": target, **row} for target, row in by_target.items())
        totals["native_leaf_records_discharged"] += data["named_frontier_leaves_discharged"]
        totals["partial_package_bindings"] += data["partial_packages"]
        for record in records:
            owner = package_owner(record["distribution"], record["version"])
            for arm, entries in record["arms"].items():
                members = [by_target[node(owner, entry["symbol"])] for entry in entries]
                cases.append({"project": project, "stream": record["stream"], "record_id": record["record_id"], "arm": arm,
                              "target_count": len(members), "targets_with_named_blocker": sum(bool(m["frontier_rows_with_named_route"]) for m in members),
                              "targets_with_native_path_candidate": sum(bool(m["native_named_route_roots"]) for m in members),
                              "disposition": "REACHABLE" if any(m["source_replayed_path"] for m in members) else "UNKNOWN"})
    if len(cases) != 37 or len(targets) != 51 or len(controls) != 2:
        raise ValueError("VF_AUDIT_COUNT_DRIFT")
    result = {"cases": cases, "targets": targets, "controls": controls, "totals": totals,
              "pyflow_invoked": False, "negative_closure_proven": False,
              "exclusion_scope": "Exact native list.append observation only, within the pinned static call model. Other alternatives remain open."}
    stitch.baseline.write(out / "results.json", result)
    with (out / "cases.csv").open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(cases[0]))
        writer.writeheader()
        writer.writerows(cases)
    fields = ["project", "target_node", "disposition", "direct_named_frontier_rows", "frontier_rows_with_named_route",
              "named_but_no_observed_suffix", "opaque_or_unmodeled_frontiers", "reviewed_native_leaf_discharged",
              "partial_packages_on_named_suffix", "other_partial_packages_without_closure", "native_named_route_roots"]
    with (out / "targets.csv").open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(targets)
    stitch.emit(targets=len(targets), cases=len(cases), controls=len(controls), totals=totals,
                decisions=Counter(row["disposition"] for row in cases))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=OUT)
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--project")
    args = parser.parse_args()
    out = args.out.resolve()
    if args.project:
        plan = stitch.read(out / "plan.json")
        stitch.check(Path(__file__), plan["auditor_sha256"])
        audit_project(args.project, out, plan)
        return
    plan = stitch.read(STITCHED / "plan.json")
    stitch.check(OLD / "plan.json", plan["baseline_plan_sha256"])
    stitch.check(Path(stitch.__file__), plan["runner_sha256"])
    stitch.check(Path(stitch.__file__).with_name("contextual_stitch_50000.py"), plan["stitcher_sha256"])
    cases = plan["project_cases"]
    output_plan = {"cases": cases, "baseline_project_receipts": plan["baseline_project_receipts"],
                   "project_receipts": {project: stitch.file_sha(STITCHED / "projects" / f"{project}.json") for project in cases},
                   "auditor_sha256": stitch.file_sha(Path(__file__)),
                   "pyflow_native_list_summary_sha256": stitch.file_sha(BASE / "vendor/pyflow/engine/src/pyflow/analysis/callgraph/constraint_based/_call_targets.py")}
    out.mkdir(parents=True, exist_ok=True)
    (out / "projects").mkdir(exist_ok=True)
    stitch.baseline.b1.write_once(out / "plan.json", stitch.baseline.campaign.encoded(output_plan).decode())
    todo = sorted((name for name in cases if not (out / "projects" / f"{name}.json").exists()),
                  key=lambda name: (name not in CONTROL_CASES, name != "eosphoros-ai__DB-GPT", name))
    def run(project):
        return project, subprocess.run([sys.executable, str(Path(__file__)), "--out", str(out), "--project", project], check=False).returncode
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        failures = [name for name, code in pool.map(run, todo) if code]
    if failures:
        raise ValueError(f"FAILED_PROJECTS:{failures}")
    publish(out, output_plan)


if __name__ == "__main__":
    main()
