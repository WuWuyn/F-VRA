"""Replay two reviewed receiver chains using source and immutable 50,000-iteration facts."""

from __future__ import annotations

import argparse
import ast
from collections import Counter, defaultdict
import copy
import csv
import gzip
import json
from pathlib import Path

import compare_verified_stitch_50000_873 as pair
from expand_saved_stitch_50000_873 import OUT as EXPANSION


OUT = pair.basic.ART / "receiver_repair_comparison_50000_v1"


class Replay:
    def __init__(self, campaign, project, required_packages):
        self.receipt_path = campaign / "baseline" / "projects" / f"{project}.json"
        self.receipt = pair.read(self.receipt_path)
        with gzip.open(pair.check(self.receipt_path.with_suffix(".graph.json.gz"), self.receipt["graph_sha256"]),
                       "rt", encoding="utf-8") as stream:
            self.graph = json.load(stream)
        self.sources, paths, app_path, app = pair.contextual.get_frozen_inputs(project, self.receipt)
        if self.graph["max_iterations"] != 50_000 or self.graph["package_bindings"] != self.receipt["package_bindings"]:
            raise ValueError(f"REPAIR_INPUT_BUDGET_DRIFT:{project}")
        self.owner = {key: pair.package_owner(key, value["version"]) for key, value in self.receipt["package_bindings"].items()}
        self.owner["app"] = "application"
        self.native = defaultdict(list)
        self.analyzed = defaultdict(set)
        self.sources.hashes["application"] = {}
        for name in required_packages:
            owner = self.owner[name]
            if self.receipt["package_bindings"][name]["status"] != "BUILT":
                raise ValueError(f"REPAIR_PACKAGE_NOT_CONVERGED:{name}")
            for row in pair.contextual.raw_array(paths[owner], "transitions"):
                self.observe(owner, row)
            self.analyzed[owner].update(row["scope"] for row in
                                        pair.contextual.raw_array(paths[owner], "pre_projection", "analyzed_scope_contexts"))
        self.root_evidence = {}
        for root in app["root_runs"]:
            artifact = pair.check(app_path.parent / root["fact_path"], root["fact_sha256"])
            raw = json.loads(artifact.read_bytes())["raw"]
            self.root_evidence[root["root_symbol"]] = root["fact_sha256"]
            for file in raw["source_files"]:
                if self.sources.hashes["application"].setdefault(file["path"], file["sha256"]) != file["sha256"]:
                    raise ValueError(f"APPLICATION_SOURCE_DRIFT:{file['path']}")
            for row in raw["transitions"]:
                self.observe("application", row)
            self.analyzed["application"].update(row["scope"] for row in raw["analyzed_scope_contexts"])

    def observe(self, owner, row):
        if row.get("source_sha256") and row["source_sha256"] == self.sources.hashes[owner].get(row.get("source_path")):
            self.native[owner, row["caller"]].append(row)

    def anchor(self, package, relative, snippet, *, symbol=None):
        owner = self.owner[package]
        file = self.sources.roots[owner] / relative
        sha = self.sources.hashes[owner][relative]
        lines = pair.check(file, sha).read_text(encoding="utf-8-sig").splitlines()
        start, end = 1, len(lines)
        if symbol:
            body_relative, body = self.body(package, symbol)
            if body_relative != relative:
                raise ValueError(f"SOURCE_PREMISE_PATH_DRIFT:{owner}:{symbol}")
            start, end = body.lineno, body.end_lineno
        hits = [index for index in range(start, end + 1) if snippet in lines[index - 1]]
        if not hits:
            raise ValueError(f"MISSING_SOURCE_PREMISE:{owner}:{relative}:{snippet}")
        return {"owner": owner, "path": relative, "line": hits[0], "source_sha256": sha, "premise": snippet}

    def body(self, package, symbol):
        owner = self.owner[package]
        relative, _, function = self.sources.definition(owner, symbol)
        if function is None:
            raise ValueError(f"NO_PINNED_DEFINITION:{owner}:{symbol}")
        return relative, function

    def exact_local_value(self, package, symbol, local, expression, member):
        relative, body = self.body(package, symbol)
        assignments = [item for item in ast.walk(body) if isinstance(item, ast.Name)
                       and item.id == local and isinstance(item.ctx, (ast.Store, ast.Del))]
        wanted = ast.dump(ast.parse(expression, mode="eval").body)
        stores = [item for item in ast.walk(body) if isinstance(item, ast.Assign) and len(item.targets) == 1
                  and item.targets[0] in assignments and ast.dump(item.value) == wanted]
        calls = [item for item in ast.walk(body) if isinstance(item, ast.Call)
                 and ast.unparse(item.func) == f"{local}.{member}"]
        if len(assignments) != 1 or len(stores) != 1 or len(calls) != 1 or stores[0].lineno >= calls[0].lineno:
            raise ValueError(f"REBOUND_OR_UNKNOWN_RECEIVER:{symbol}:{local}")
        return {"owner": self.owner[package], "path": relative, "line": stores[0].lineno,
                "source_sha256": self.sources.hashes[self.owner[package]][relative], "premise": expression}

    def require_inherited(self, package, child_path, child, parent, member):
        owner = self.owner[package]
        tree, _, _, _ = self.sources.index(owner, child_path)
        classes = [item for item in tree.body if isinstance(item, ast.ClassDef) and item.name == child]
        if (len(classes) != 1 or [ast.unparse(x) for x in classes[0].bases] != [parent]
                or classes[0].keywords or classes[0].decorator_list
                or any(isinstance(x, (ast.FunctionDef, ast.AsyncFunctionDef)) and x.name in {member, "__getattribute__"}
                       for x in classes[0].body)
                or any(isinstance(x, ast.Attribute) and x.attr == member and isinstance(x.ctx, (ast.Store, ast.Del))
                       for x in ast.walk(classes[0]))):
            raise ValueError(f"RECEIVER_LOOKUP_UNSUPPORTED:{child}.{member}")
        return self.anchor(package, child_path, f"class {child}({parent})")

    def prefix(self, symbols):
        root = f"application|{symbols[0]}"
        if root not in self.graph["roots"] or symbols[0] not in self.root_evidence:
            raise ValueError(f"ROOT_NOT_FROZEN:{root}")
        edges = []
        for a, b in zip(symbols, symbols[1:]):
            matches = [edge for edge in self.graph["reachable_edges"]
                       if edge["caller_node"] == f"application|{a}" and edge["callee_node"] == f"application|{b}"]
            if not matches:
                raise ValueError(f"NATIVE_PREFIX_MISSING:{a}:{b}")
            edge = sorted(matches, key=lambda item: item["edge_id"])[0]
            pair.check(self.sources.roots["application"] / edge["source_path"], edge["source_sha256"])
            edges.append({**edge, "repair_origin": "PERSISTED_BASELINE_PREFIX"})
        return root, edges

    def edge(self, left, right, expression, receiver, first_argument=None):
        package, caller = left
        dest, callee = right
        owner, target_owner = self.owner[package], self.owner[dest]
        relative, fn = self.body(package, caller)
        self.body(dest, callee)
        matches = [item for item in ast.walk(fn) if isinstance(item, ast.Call) and ast.unparse(item.func) == expression
                   and (first_argument is None or item.args and ast.unparse(item.args[0]) == first_argument)]
        if len(matches) != 1:
            raise ValueError(f"SOURCE_CALLSITE_AMBIGUOUS:{caller}:{expression}:{len(matches)}")
        call = matches[0]
        original = [row for row in self.native[owner, caller] if row.get("line") == call.lineno]
        native_match = [row for row in original if row["callee"] == callee and row.get("column") == call.col_offset]
        return {"owner": owner, "target_owner": target_owner, "caller": caller, "callee": callee,
                "caller_node": pair.node(owner, caller), "callee_node": pair.node(target_owner, callee),
                "source_path": relative, "source_sha256": self.sources.hashes[owner][relative],
                "line": call.lineno, "column": call.col_offset, "call": ast.unparse(call.func),
                "receiver_resolution": receiver, "callee_body_observed": callee in self.analyzed[target_owner],
                "native_transition_sha256": [pair.basic.campaign.digest(row) for row in native_match],
                "native_candidates_at_line": sorted({row["callee"] for row in original}),
                "repair_origin": "NATIVE_AND_SOURCE_REPLAY" if native_match else "SOURCE_DERIVED_REVIEWED_BINDING"}

    def certificate(self, root, prefix, suffix, premises, conditions):
        edges = [*prefix, *suffix]
        current = root
        for edge in edges:
            if edge["caller_node"] != current:
                raise ValueError(f"DISCONNECTED_WITNESS:{current}:{edge['caller_node']}")
            current = edge["callee_node"]
        target = current
        baseline = defaultdict(set)
        for edge in self.graph["reachable_edges"]:
            baseline[edge["caller_node"]].add(edge["callee_node"])
        reviewed = {index: edge for index, edge in enumerate(suffix)}
        entry = prefix[-1]["callee_node"] if prefix else root
        with_repair = walk(baseline, (root,), target, entry, reviewed)
        if walk(baseline, self.graph["roots"], target)[0] or not with_repair[0]:
            raise ValueError(f"REPAIR_PATH_COMPARISON_FAILED:{root}:{target}")
        ablations = []
        for index, edge in reviewed.items():
            if edge["repair_origin"] != "SOURCE_DERIVED_REVIEWED_BINDING":
                continue
            without_edge = {key: value for key, value in reviewed.items() if key != index}
            found, _ = walk(baseline, (root,), target, entry, without_edge)
            if found:
                raise ValueError(f"SOURCE_BRIDGE_NOT_NEEDED:{edge['caller_node']}:{edge['callee_node']}")
            ablations.append({"caller_node": edge["caller_node"], "callee_node": edge["callee_node"],
                              "path_after_removal": found})
        return {"root_node": root, "target_node": target, "edges": edges, "premises": premises,
                "graph_replay": {"path_before_repair": False, "path_after_repair": with_repair[0],
                                 "reachable_context_states": with_repair[1], "reviewed_bridge_ablations": ablations},
                "configuration_conditions": conditions, "root_fact_sha256": self.root_evidence[root.split("|", 1)[1]],
                "baseline_graph_sha256": self.receipt["graph_sha256"],
                "app_run_id": self.receipt["app_run_id"], "package_bindings": self.receipt["package_bindings"],
                "qualification": "case-guided source replay under declared conditions", "pyflow_invoked": False,
                "open_alternatives_preserved": True}


def walk(baseline, roots, target, entry=None, reviewed=None):
    # A reviewed continuation is available only after its project-specific entry and earlier reviewed steps.
    # The new edges cannot be reached from an unrelated invocation of the same package method.
    reviewed = reviewed or {}
    reached = {(root, None) for root in roots}
    queue = list(sorted(reached))
    for node, progress in queue:
        if node == target:
            return True, len(reached)
        children = [(callee, None) for callee in sorted(baseline.get(node, ()))]
        if node == entry and progress is None:
            children.append((entry, 0))
        edge = reviewed.get(progress)
        if edge and edge["caller_node"] == node:
            children.append((edge["callee_node"], progress + 1))
        for child in children:
            if child not in reached:
                reached.add(child)
                queue.append(child)
    return False, len(reached)


def horizon(folder):
    replay = Replay(folder, "Thysrael__Horizon", ("beautifulsoup4", "soupsieve"))
    telegram = "src.scrapers.telegram.TelegramScraper"
    orchestrator = "src.orchestrator.HorizonOrchestrator"
    root, prefix = replay.prefix(["src.main.main", f"{orchestrator}.run", f"{orchestrator}.fetch_all_sources",
                                  f"{orchestrator}._fetch_with_progress", f"{telegram}.fetch",
                                  f"{telegram}._fetch_channel", f"{telegram}._parse_channel_html"])
    bs, sv = "beautifulsoup4", "soupsieve"
    parser = "soupsieve.css_parser"
    premises = [replay.exact_local_value("app", telegram + "._parse_channel_html", "soup", "BeautifulSoup(html, 'html.parser')", "select"),
                replay.anchor("app", "src/scrapers/telegram.py", "from bs4 import BeautifulSoup"),
                replay.require_inherited(bs, "bs4/__init__.py", "BeautifulSoup", "Tag", "select"),
                replay.anchor(bs, "bs4/element.py", "return CSS(self)"), replay.anchor(bs, "bs4/css.py", "api = soupsieve"),
                replay.anchor(bs, "bs4/css.py", "self.api = api"),
                replay.anchor(sv, "soupsieve/__init__.py", "from . import css_parser as cp"),
                replay.anchor(sv, "soupsieve/css_parser.py", "next(iselector)",
                              symbol=parser + ".CSSParser.parse_selectors")]
    steps = [("app", telegram + "._parse_channel_html", "soup.select", "constructor -> BeautifulSoup -> Tag"),
             (bs, "bs4.element.Tag.select", "self.css.select", "Tag.css property returns CSS(self)"),
             (bs, "bs4.css.CSS.select", "self.api.select", "CSS initializes api to installed soupsieve"),
             (sv, "soupsieve.select", "compile", "local module function"),
             (sv, "soupsieve.compile", "cp._cached_css_compile", "pinned css_parser module alias"),
             (sv, parser + "._cached_css_compile", "CSSParser(pattern, custom=custom_selectors, flags=flags).process_selectors", "directly constructed CSSParser"),
             (sv, parser + ".CSSParser.process_selectors", "self.selector_iter", "CSSParser self; parse_selectors consumes the generator"),
             (sv, parser + ".CSSParser.selector_iter", None, None)]
    edges = [replay.edge(left[:2], right[:2], left[2], left[3]) for left, right in zip(steps, steps[1:])]
    return replay.certificate(root, prefix, edges, premises, ["Telegram source enabled; configured channel yields HTML",
                               "installed SoupSieve import succeeds", "selector compilation cache miss"])


def benavlabs(folder):
    replay = Replay(folder, "benavlabs__FastAPI-boilerplate", ("crudauth", "httpx", "httpcore", "anyio"))
    entry = "src.infrastructure.auth.routes.oauth_google_callback"
    root, prefix = replay.prefix([entry])
    cp, hx, hc, ai = "crudauth", "httpx", "httpcore", "anyio"
    client = "httpx._client.AsyncClient"
    conn = "httpcore._async.connection.AsyncHTTPConnection"
    pool = "httpcore._async.connection_pool.AsyncConnectionPool"
    premises = [replay.exact_local_value("app", entry, "provider", "oauth_providers['google']", "exchange_code"),
                replay.anchor("app", "src/infrastructure/auth/routes.py",
                              "from .oauth import OAUTH_STATE_TTL_SECONDS, oauth_account_service, oauth_providers"),
                replay.anchor("app", "src/infrastructure/auth/oauth.py", '"google": _build_provider("google",'),
                replay.anchor("app", "src/infrastructure/auth/oauth.py", "return OAuthProviderFactory.create_provider("),
                replay.anchor(cp, "crudauth/oauth/factory.py", "provider_class = cls._providers.get(provider_name)"),
                replay.anchor(cp, "crudauth/oauth/factory.py", "return provider_class(client_id, client_secret"),
                replay.anchor(cp, "crudauth/oauth/__init__.py", "from . import providers as _providers"),
                replay.anchor(cp, "crudauth/oauth/providers/__init__.py", "register_provider(GOOGLE, GoogleOAuthProvider)"),
                replay.require_inherited(cp, "crudauth/oauth/providers/google.py", "GoogleOAuthProvider", "AbstractOAuthProvider", "exchange_code"),
                replay.anchor(cp, "crudauth/oauth/constants.py", 'GOOGLE = "google"'),
                replay.anchor(cp, "crudauth/oauth/constants.py", 'GOOGLE_TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token"'),
                replay.anchor(cp, "crudauth/oauth/providers/google.py", "token_endpoint=GOOGLE_TOKEN_ENDPOINT"),
                replay.anchor(cp, "crudauth/oauth/provider.py", "async with httpx.AsyncClient(timeout=OAUTH_HTTP_TIMEOUT_SECONDS) as client"),
                replay.anchor(hx, "httpx/_client.py", "return self", symbol=client + ".__aenter__"),
                replay.anchor(hx, "httpx/_client.py", "self._transport = self._init_transport(", symbol=client + ".__init__"),
                replay.anchor(hx, "httpx/_client.py", "return AsyncHTTPTransport(", symbol=client + "._init_transport"),
                replay.anchor(hx, "httpx/_client.py", "transport = self._transport_for_url(request.url)",
                              symbol=client + "._send_single_request"),
                replay.anchor(hx, "httpx/_transports/default.py", "self._pool = httpcore.AsyncConnectionPool("),
                replay.anchor(hc, "httpcore/_async/connection_pool.py", "return AsyncHTTPConnection("),
                replay.anchor(hc, "httpcore/_async/connection_pool.py", "AutoBackend() if network_backend is None else network_backend"),
                replay.anchor(hc, "httpcore/_async/connection_pool.py", "network_backend=self._network_backend"),
                replay.anchor(hc, "httpcore/_backends/auto.py", "self._backend = AnyIOBackend()"),
                replay.anchor(ai, "anyio/__init__.py", "import connect_tcp as connect_tcp"),
                replay.anchor(ai, "anyio/_core/_sockets.py", "addr_obj = ip_address(remote_host)")]
    steps = [("app", entry, "provider.exchange_code", "constant registry key -> GoogleOAuthProvider -> inherited method", None),
             (cp, "crudauth.oauth.provider.AbstractOAuthProvider.exchange_code", "client.post", "AsyncClient async context manager returns self", None),
             (hx, client + ".post", "self.request", "same AsyncClient", None),
             (hx, client + ".request", "self.send", "same AsyncClient", None),
             (hx, client + ".send", "self._send_handling_auth", "same AsyncClient", None),
             (hx, client + "._send_handling_auth", "self._send_handling_redirects", "same AsyncClient", None),
             (hx, client + "._send_handling_redirects", "self._send_single_request", "same AsyncClient", None),
             (hx, client + "._send_single_request", "transport.handle_async_request", "direct HTTPS uses the default AsyncHTTPTransport", None),
             (hx, "httpx._transports.default.AsyncHTTPTransport.handle_async_request", "self._pool.handle_async_request", "no proxy branch creates AsyncConnectionPool", None),
             (hc, pool + ".handle_async_request", "connection.handle_async_request", "fresh pool creates AsyncHTTPConnection", None),
             (hc, conn + ".handle_async_request", "self._connect", "fresh connection is not initialized", None),
             (hc, conn + "._connect", "self._network_backend.connect_tcp", "pool initializes and propagates AutoBackend", None),
             (hc, "httpcore._backends.auto.AutoBackend.connect_tcp", "self._backend.connect_tcp", "asyncio branch initializes AnyIOBackend", None),
             (hc, "httpcore._backends.anyio.AnyIOBackend.connect_tcp", "anyio.connect_tcp", "pinned module export binds to _sockets.connect_tcp", None),
             (ai, "anyio._core._sockets.connect_tcp", "getaddrinfo", "configured Google token endpoint has a DNS hostname", "target_host"),
             (ai, "anyio._core._sockets.getaddrinfo", None, None, None)]
    edges = [replay.edge(left[:2], right[:2], left[2], left[3], left[4]) for left, right in zip(steps, steps[1:])]
    return replay.certificate(root, prefix, edges, premises, ["configured Google provider and valid callback state",
                              "unmodified provider registry; normal asyncio backend", "direct HTTPS with no proxy; fresh connection"])


def summarize(rows):
    return {view: {method: pair.score(rows, method, view) for method in ("baseline", "contextual", "repaired")}
            for view in ("bounded_graph", "selective_graph")}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=OUT)
    parser.add_argument("--expanded", action="store_true")
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    folder = pair.OUT
    original = pair.read(folder / "comparison.json")
    plan = pair.read(folder / "plan.json")
    repairs = {"Thysrael__Horizon": horizon(folder), "benavlabs__FastAPI-boilerplate": benavlabs(folder)}
    all_rows = copy.deepcopy(original["records"])
    status = dict(original["projects"])
    expanded_sha = None
    if args.expanded:
        data = pair.read(EXPANSION / "comparison.json")
        all_rows.extend(copy.deepcopy(data["records"]))
        status.update(data["projects"])
        expanded_sha = pair.sha(EXPANSION / "comparison.json")
    served = set()
    for row in all_rows:
        row["repaired"] = dict(row["contextual"])
        project = row["project_id"]
        cert = repairs.get(project)
        if not cert:
            continue
        case = next(case for case in plan["project_cases"][project] if case["record_id"] == row["record_id"])
        owner = pair.package_owner(case["distribution"], case["version"])
        expected = {pair.node(owner, entry["symbol"]) for entry in case["arms"]["verified"]}
        if cert["target_node"] not in expected or not cert["edges"][-1]["callee_body_observed"]:
            raise ValueError(f"REPLAY_TARGET_ABSENT_FROM_FROZEN_FACTS:{row['record_id']}")
        if not row["enough_facts_for_graph_observation"]:
            raise ValueError(f"INSUFFICIENT_QUERY_INPUT:{row['record_id']}")
        row["repaired"].update(bounded_graph="Reachable", selective_graph="Reachable", found_path=True,
                               witness=cert, source_review_required=True)
        served.add(project)
    if served != repairs.keys() or len({r["record_id"] for r in all_rows}) != len(all_rows):
        raise ValueError("REPAIR_COHORT_DRIFT")
    original_rows = [r for r in all_rows if r["project_id"] in original["projects"]]
    expanded_rows = [r for r in all_rows if r["project_id"] not in original["projects"]]
    sufficient = [r for r in all_rows if r["enough_facts_for_graph_observation"] and
                  not status[r["project_id"]]["outside_package_demand"] and not status[r["project_id"]]["root_obligations"]]
    original_strict = [r for r in sufficient if r["project_id"] in original["projects"]]
    extra_strict = [r for r in sufficient if r["project_id"] not in original["projects"]]
    metrics = {"original_all": summarize(original_rows), "original_no_extra_gaps": summarize(original_strict)}
    if expanded_rows:
        metrics.update(additional_projects=summarize(expanded_rows), additional_no_extra_gaps=summarize(extra_strict),
                       pooled_all=summarize(all_rows), pooled_no_extra_gaps=summarize(sufficient))
    pair.write(out / "comparison.json", {"metrics": metrics, "records": all_rows, "projects": status,
              "repairs": repairs, "input_comparison_sha256": pair.sha(folder / "comparison.json"),
              "expanded_comparison_sha256": expanded_sha, "repair_code_sha256": pair.sha(Path(__file__)),
              "repair_selected_using_known_misses": True, "pyflow_invoked": False, "negative_closure_claimed": False})
    with (out / "comparison.csv").open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["record_id", "reference_label", "baseline_graph", "repaired_graph", "baseline_selective", "repaired_selective", "extra_input_gaps"])
        for row in all_rows:
            writer.writerow([row["record_id"], row["label"], row["baseline"]["bounded_graph"], row["repaired"]["bounded_graph"],
                             row["baseline"]["selective_graph"], row["repaired"]["selective_graph"],
                             bool(status[row["project_id"]]["outside_package_demand"] or status[row["project_id"]]["root_obligations"])])
    for project, receipt in repairs.items():
        pair.basic.progress(project=project, target=receipt["target_node"], edges=Counter(e["repair_origin"] for e in receipt["edges"]))
    pair.basic.progress(records=len(all_rows), projects=len(status), comparisons=list(metrics), pyflow_invoked=False)


if __name__ == "__main__":
    main()
