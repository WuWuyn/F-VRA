"""Source and native PyFlow fact validation for package projection."""
from __future__ import annotations
import ast
from pathlib import Path

def seed_inputs_match(seed: dict, raw: dict) -> bool:
    if not seed["seed_id"].startswith("__pyshare_symbolic__."):
        return False
    return any(row["scope"] == seed["owner"] and row["context"] == seed["context"]
               and seed["abstract_value"] in row["parameters"].get(seed["formal"], [])
               for row in raw.get("pre_projection", {}).get("scope_inputs", []))


def validate_relation(row: dict, raw: dict, source_hashes: dict[str, str],
                      staged: Path) -> tuple[bool, str]:
    """Reject a declared relation unless its exact native solver fact is serialized."""
    path = row.get("source_path")
    if (row.get("engine") != "pyflow" or row.get("variation_id") != "PF-P1-SYMBOLIC-3"
            or path not in source_hashes or path == "main.py"
            or row.get("source_sha256") != source_hashes[path]
            or row.get("line", 0) < 1 or row.get("column", -1) < 0
            or any("main." in str(row.get(key, ""))
                   for key in ("owner", "formal", "member", "native_fact_id", "seed_id"))):
        return False, "INVALID_PROVENANCE"
    state = raw.get("solver_package_state", {})
    fact, kind = row.get("solver_fact"), row.get("native_fact_kind")
    if not isinstance(fact, dict) or not kind or "ast" in kind.lower():
        return False, "NO_SOLVER_FACT"
    seeds = [seed for seed in raw.get("symbolic_seeds", [])
             if seed["seed_id"] == row.get("seed_id")]
    seed = seeds[0] if len(seeds) == 1 else None
    if seed and (seed["source_path"] not in source_hashes or
                 seed["source_sha256"] != source_hashes[seed["source_path"]] or
                 not seed_inputs_match(seed, raw)):
        return False, "SEED_NOT_IN_SOLVER_INPUT"
    tree = ast.parse((staged / path).read_text(encoding="utf-8"))
    nodes = [node for node in ast.walk(tree)
             if getattr(node, "lineno", None) == row["line"]
             and getattr(node, "col_offset", None) == row["column"]]
    def source_call(test) -> bool:
        return any(isinstance(node, ast.Call) and test(node.func) for node in nodes)
    def site_key(site: dict) -> str:
        return (f"{site['caller']}@{','.join(site['caller_context'])}:"
                f"{site['source_path']}:{site['line']}:{site['column']}:{site['ordinal']}")
    def site_matches(site: dict) -> bool:
        return (site in state.get("callsites", []) and site["caller"] == row["owner"]
                and site["source_path"] == path and site["line"] == row["line"]
                and site["column"] == row["column"])
    if kind == "pyflow_seeded_callsite_edge":
        return ((bool(seed) and seed["role"] == "callable" and
                 seed["owner"] == row["owner"] and seed["formal"] == row["formal"]
                 and source_call(lambda func: isinstance(func, ast.Name) and
                                 func.id == row["formal"])
                 and site_matches(fact) and seed["seed_id"] in fact["targets"]
                 and row["native_fact_id"] == f"{site_key(fact)}->{seed['seed_id']}"),
                "SEEDED_CALLSITE")
    if kind == "pyflow_seeded_receiver_proxy_callsite":
        return ((bool(seed) and seed["role"] == "receiver" and
                 seed["owner"] == row["owner"] and seed["formal"] == row["formal"]
                 and source_call(lambda func: isinstance(func, ast.Attribute) and
                                 isinstance(func.value, ast.Name) and
                                 func.value.id == row["formal"] and func.attr == row["member"])
                 and site_matches(fact) and
                 seed["seed_id"] + "." + row["member"] in fact["targets"]
                 and row["native_fact_id"] ==
                 f"{site_key(fact)}->{seed['seed_id']}.{row['member']}"),
                "SEEDED_RECEIVER_PROXY")
    if kind == "pyflow_seeded_scope_return":
        return ((bool(seed) and seed["role"] == "callable" and
                 seed["owner"] == row["owner"] and seed["formal"] == row["formal"]
                 and any(isinstance(node, ast.Return) and isinstance(node.value, ast.Name)
                         and node.value.id == row["formal"] for node in nodes)
                 and fact in state.get("returns", []) and fact["scope"] == row["owner"]
                 and seed["abstract_value"] in fact["values"]
                 and row["native_fact_id"] ==
                 f"return:{row['owner']}@{','.join(fact['context'])}->{seed['seed_id']}"),
                "SEEDED_RETURN")
    if kind == "pyflow_seeded_global_flow_callsite":
        if not seed or seed["role"] != "callable" or not isinstance(fact.get("callsite"), dict):
            return False, "GLOBAL_SEED_MISSING"
        site, write, binding = fact["callsite"], fact.get("global_write"), fact.get("module_binding")
        if not isinstance(write, dict) or not isinstance(binding, dict):
            return False, "GLOBAL_CHAIN_MISSING"
        return ((site_matches(site) and seed["seed_id"] in site["targets"]
                 and source_call(lambda func: isinstance(func, ast.Name) and
                                 func.id == write["name"])
                 and write in state.get("global_writes", [])
                 and binding in state.get("module_bindings", [])
                 and write["scope"] == seed["owner"] and write["name"] == binding["name"]
                 and seed["abstract_value"] in write["values"]
                 and seed["abstract_value"] in binding["values"]
                 and row["native_fact_id"] ==
                 f"{seed['owner']}:{seed['formal']}->{site_key(site)}:{seed['seed_id']}"),
                "SEEDED_GLOBAL_CHAIN")
    if kind == "pyflow_seeded_container_callsite":
        if not seed or not site_matches(fact) or seed["seed_id"] not in fact["targets"]:
            return False, "CONTAINER_SEED_OR_SITE_MISSING"
        if not (row["owner"].startswith(seed["owner"] + ".") and row["formal"] == seed["formal"]):
            return False, "CONTAINER_OWNER_MISMATCH"
        subscript_site = source_call(lambda func: isinstance(func, ast.Subscript))
        return (subscript_site and row["native_fact_id"] ==
                f"{seed['owner']}:{seed['formal']}->{site_key(fact)}:{seed['seed_id']}"), "SEEDED_CONTAINER_CALLSITE"
    if kind == "pyflow_scope_return_callable":
        target = row["native_fact_id"].rsplit("->", 1)[-1]
        return ((row.get("seed_id") is None and fact in state.get("returns", [])
                 and any(isinstance(node, ast.Return) and isinstance(node.value, ast.Name)
                         and node.value.id == row["formal"] for node in nodes)
                 and fact["scope"] == row["owner"] and f"func:{target}" in fact["values"]
                 and target == f"{row['owner']}.{row['formal']}"
                 and row["native_fact_id"] ==
                 f"return:{row['owner']}@{','.join(fact['context'])}->{target}"),
                "LOCAL_CALLABLE_RETURN")
    if kind == "pyflow_module_alias_binding":
        return ((row.get("seed_id") is None and fact in state.get("module_bindings", [])
                 and fact["module"] == row["owner"] and fact["name"] == row["formal"]
                 and any(isinstance(node, ast.ImportFrom) and
                         any((alias.asname or alias.name) == row["formal"] for alias in node.names)
                         for node in nodes)
                 and any(row["native_fact_id"] ==
                         f"alias:{row['owner']}.{row['formal']}->{value}"
                         for value in fact["values"] if value.startswith("func:"))),
                "MODULE_ALIAS_BINDING")
    if kind == "pyflow_callsite_cycle":
        target = row["native_fact_id"].rsplit("->", 1)[-1]
        reciprocal = any(site["caller"] == target and row["owner"] in site["targets"]
                         for site in state.get("callsites", []))
        return ((row.get("seed_id") is None and site_matches(fact)
                 and source_call(lambda func: isinstance(func, ast.Name) and
                                 func.id == target.rsplit(".", 1)[-1])
                 and target in fact["targets"] and reciprocal
                 and row["native_fact_id"] == f"cycle:{site_key(fact)}->{target}"),
                "CALLSITE_CYCLE")
    return False, "UNRECOGNIZED_NATIVE_FACT"


