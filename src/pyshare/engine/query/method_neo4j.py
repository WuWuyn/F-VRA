"""Validated Neo4j projection of a sealed contextual graph.

Neo4j is a queryable derived view. A READY snapshot requires byte-identical
record reconciliation and candidate-path/frontier parity. Proof uses source
and phase receipts, never database flags alone.
"""

from __future__ import annotations

from collections import defaultdict, deque
import json
import time
from pathlib import Path

from pyshare.engine.facts.source_inventory import digest
from pyshare.engine.query.phase_receipts import read_phase, verify_through


SCHEMA = "pyshare.reachability.neo4j_projection.2"


def _rows(graph: dict, *, seal_identity: str | None = None) -> dict:
    graph_id = digest({"schema": SCHEMA, "graph": graph,
                       "phase_e_receipt": seal_identity})
    states = [{"id": digest({"graph": graph_id, "state": row}),
               "namespace": row["namespace"], "symbol": row["symbol"],
               "context": json.dumps(row["context"], separators=(",", ":")),
               "root": row in graph["roots"]} for row in graph["states"]]
    state_ids = {(row["namespace"], row["symbol"], row["context"]): row["id"]
                 for row in states}
    edges = []
    for row in graph["edges"]:
        caller = row["caller"]
        callee = row["callee"]
        parent = state_ids[(caller["namespace"], caller["symbol"],
                            json.dumps(caller["context"], separators=(",", ":")))]
        child = state_ids[(callee["namespace"], callee["symbol"],
                           json.dumps(callee["context"], separators=(",", ":")))]
        edges.append({"id": digest({"graph": graph_id, "edge": row}),
                      "source": parent, "target": child,
                      "fact_id": row["fact_id"]})
    frontiers = [{"id": digest({"graph": graph_id, "frontier": row}),
                  "kind": row["kind"], "relevant": row["relevant"],
                  "payload": json.dumps(row, sort_keys=True, separators=(",", ":"))}
                 for row in graph["frontiers"]]
    return {"graph_id": graph_id, "ledger_sha256": digest(graph),
            "states": sorted(states, key=lambda row: row["id"]),
            "edges": sorted(edges, key=lambda row: row["id"]),
            "frontiers": sorted(frontiers, key=lambda row: row["id"])}


def _write_batch(tx, graph_id: str, kind: str, rows: list[dict]) -> None:
    if kind == "states":
        tx.run("""UNWIND $rows AS row
        MERGE (s:PyShareState {id:row.id})
        SET s.graph_id=$graph_id, s.namespace=row.namespace, s.symbol=row.symbol,
            s.context=row.context, s.root=row.root""",
               rows=rows, graph_id=graph_id).consume()
    elif kind == "edges":
        tx.run("""UNWIND $rows AS row
        MATCH (a:PyShareState {id:row.source}), (b:PyShareState {id:row.target})
        MERGE (a)-[e:PYSHARE_MAY_CALL {id:row.id}]->(b)
        SET e.graph_id=$graph_id, e.fact_id=row.fact_id""",
               rows=rows, graph_id=graph_id).consume()
    elif kind == "frontiers":
        tx.run("""UNWIND $rows AS row
        MERGE (f:PyShareFrontier {id:row.id})
        SET f.graph_id=$graph_id, f.kind=row.kind,
            f.relevant=row.relevant, f.payload=row.payload""",
               rows=rows, graph_id=graph_id).consume()


def _read_rows(tx, graph_id: str) -> dict:
    states = [dict(row) for row in tx.run("""
        MATCH (s:PyShareState {graph_id:$graph_id})
        RETURN s.id AS id, s.namespace AS namespace, s.symbol AS symbol,
               s.context AS context, s.root AS root ORDER BY id""", graph_id=graph_id)]
    edges = [dict(row) for row in tx.run("""
        MATCH (a:PyShareState)-[e:PYSHARE_MAY_CALL {graph_id:$graph_id}]->(b:PyShareState)
        RETURN e.id AS id, a.id AS source, b.id AS target,
               e.fact_id AS fact_id ORDER BY id""", graph_id=graph_id)]
    frontiers = [dict(row) for row in tx.run("""
        MATCH (f:PyShareFrontier {graph_id:$graph_id})
        RETURN f.id AS id, f.kind AS kind, f.relevant AS relevant,
               f.payload AS payload ORDER BY id""", graph_id=graph_id)]
    return {"states": states, "edges": edges, "frontiers": frontiers}


def _paths_from_rows(graph: dict, rows: dict) -> dict[str, list[str]]:
    states = {row["id"]: row for row in rows["states"]}
    adjacency: dict[str, list[dict]] = defaultdict(list)
    for edge in rows["edges"]:
        adjacency[edge["source"]].append(edge)
    state_lookup = {(row["namespace"], row["symbol"],
                     tuple(json.loads(row["context"]))): row["id"]
                    for row in rows["states"]}
    roots = [state_lookup[(row["namespace"], row["symbol"],
                           tuple(row["context"]))] for row in graph["roots"]]
    seen = set(roots)
    previous = {}
    queue = deque(roots)
    while queue:
        parent = queue.popleft()
        for edge in sorted(adjacency[parent], key=lambda item: item["fact_id"]):
            child = edge["target"]
            if child not in seen:
                seen.add(child)
                previous[child] = (parent, edge["fact_id"])
                queue.append(child)
    result = {}
    for target in graph["candidate_paths"]:
        matches = sorted((states[key]["namespace"], states[key]["symbol"],
                          states[key]["context"], key)
                         for key in seen if states[key]["symbol"] == target)
        if not matches:
            result[target] = []
            continue
        alternatives = []
        for match in matches:
            cursor = match[3]
            path = []
            while cursor in previous:
                cursor, fact_id = previous[cursor]
                path.append(fact_id)
            alternatives.append(list(reversed(path)))
        result[target] = min(alternatives, key=lambda path: (len(path), path))
    return result


def project_graph(driver, graph: dict, *, database: str = "neo4j",
                  batch_size: int = 500,
                  seal_identity: str | None = None) -> dict:
    if batch_size <= 0 or graph.get("schema") != "pyshare.reachability.context_graph.2":
        raise ValueError("NEO4J_GRAPH_OR_BATCH_INVALID")
    rows = _rows(graph, seal_identity=seal_identity)
    graph_id = rows["graph_id"]
    started = time.monotonic()
    with driver.session(database=database) as session:
        session.run("""CREATE CONSTRAINT pyshare_graph_id IF NOT EXISTS
        FOR (s:PyShareGraphSnapshot) REQUIRE s.id IS UNIQUE""").consume()
        session.run("""CREATE CONSTRAINT pyshare_state_id IF NOT EXISTS
        FOR (s:PyShareState) REQUIRE s.id IS UNIQUE""").consume()
        session.run("""CREATE CONSTRAINT pyshare_frontier_id IF NOT EXISTS
        FOR (f:PyShareFrontier) REQUIRE f.id IS UNIQUE""").consume()
        session.run("""MERGE (g:PyShareGraphSnapshot {id:$id})
        ON CREATE SET g.status='STAGING', g.ledger_sha256=$ledger
        """, id=graph_id, ledger=rows["ledger_sha256"]).consume()
        snapshot = session.run("""MATCH (g:PyShareGraphSnapshot {id:$id})
        RETURN g.status AS status, g.ledger_sha256 AS ledger""", id=graph_id).single()
        if snapshot is None or snapshot["ledger"] != rows["ledger_sha256"]:
            raise ValueError("NEO4J_SNAPSHOT_IDENTITY_DRIFT")
        if snapshot["status"] not in {"STAGING", "READY"}:
            raise ValueError("NEO4J_SNAPSHOT_STATE_INVALID")
        for kind in ("states", "edges", "frontiers"):
            values = rows[kind]
            for offset in range(0, len(values), batch_size):
                session.execute_write(_write_batch, graph_id, kind,
                                      values[offset:offset + batch_size])
        observed = session.execute_read(_read_rows, graph_id)
        if any(observed[kind] != rows[kind]
               for kind in ("states", "edges", "frontiers")):
            raise ValueError("NEO4J_RECONCILIATION_FAILED")
        if _paths_from_rows(graph, observed) != graph["candidate_paths"]:
            raise ValueError("NEO4J_PATH_PARITY_FAILED")
        if [json.loads(row["payload"]) for row in observed["frontiers"]] != [
                json.loads(row["payload"]) for row in rows["frontiers"]]:
            raise ValueError("NEO4J_FRONTIER_PARITY_FAILED")
        result = session.run("""MATCH (g:PyShareGraphSnapshot {id:$id})
        WHERE g.ledger_sha256=$ledger AND g.status IN ['STAGING','READY']
        SET g.status='READY' RETURN g.status AS status""",
                             id=graph_id, ledger=rows["ledger_sha256"]).single()
        if result is None or result["status"] != "READY":
            raise ValueError("NEO4J_READY_COMMIT_FAILED")
    return {"schema": SCHEMA, "graph_id": graph_id,
            "ledger_sha256": rows["ledger_sha256"], "status": "READY",
            "state_count": len(rows["states"]), "edge_count": len(rows["edges"]),
            "frontier_count": len(rows["frontiers"]),
            "ingestion_seconds": time.monotonic() - started,
            "serialized_bytes": len(json.dumps(rows, sort_keys=True).encode("utf-8"))}


def query_ready_graph(driver, graph: dict, *, database: str = "neo4j",
                      seal_identity: str | None = None) -> dict:
    """Use Cypher for candidate paths, then reject any ledger/parity drift."""
    expected = _rows(graph, seal_identity=seal_identity)
    graph_id = expected["graph_id"]
    with driver.session(database=database) as session:
        snapshot = session.run("""MATCH (g:PyShareGraphSnapshot {id:$id})
        RETURN g.status AS status, g.ledger_sha256 AS ledger""",
                               id=graph_id).single()
        if (snapshot is None or snapshot["status"] != "READY"
                or snapshot["ledger"] != expected["ledger_sha256"]):
            raise ValueError("NEO4J_SNAPSHOT_NOT_READY")
        observed = session.execute_read(_read_rows, graph_id)
        if any(observed[kind] != expected[kind]
               for kind in ("states", "edges", "frontiers")):
            raise ValueError("NEO4J_READY_SNAPSHOT_DRIFT")
        paths = {}
        for target in graph["candidate_paths"]:
            result = session.run("""
                MATCH (root:PyShareState {graph_id:$id, root:true}),
                      (vf:PyShareState {graph_id:$id, symbol:$target})
                MATCH p = shortestPath((root)-[:PYSHARE_MAY_CALL*0..]->(vf))
                WITH [edge IN relationships(p) | edge.fact_id] AS ids
                RETURN ids ORDER BY size(ids),
                    reduce(key = '', item IN ids | key + '|' + item) LIMIT 1
                """, id=graph_id, target=target).single()
            paths[target] = list(result["ids"]) if result else []
        if paths != graph["candidate_paths"]:
            raise ValueError("NEO4J_CYPHER_PATH_PARITY_FAILED")
        return {"schema": SCHEMA, "graph_id": graph_id,
                "candidate_paths": paths,
                "frontiers": [json.loads(row["payload"])
                              for row in observed["frontiers"]],
                "status": "READY"}


def project_sealed_graph(driver, run: Path, query_identity: str,
                         *, database: str = "neo4j") -> dict:
    """Refuse projection unless A--E form one verified phase chain."""
    receipts = verify_through(run, query_identity, "E")
    if any(row["status"] != "COMPLETE" for row in receipts):
        raise ValueError("NEO4J_INPUT_PHASE_INCOMPLETE")
    predecessor = digest_receipt_bytes(run / "phases/D.receipt.json")
    _, graph = read_phase(run, "E", query_identity=query_identity,
                          predecessor_sha256=predecessor)
    seal_identity = digest_receipt_bytes(run / "phases/E.receipt.json")
    event = project_graph(driver, graph, database=database,
                          seal_identity=seal_identity)
    queried = query_ready_graph(driver, graph, database=database,
                                seal_identity=seal_identity)
    if queried["status"] != "READY":
        raise ValueError("NEO4J_QUERY_NOT_READY")
    return {**event, "phase_e_sha256": seal_identity,
        "candidate_paths": queried["candidate_paths"],
        "frontier_count_checked": len(queried["frontiers"])}


def digest_receipt_bytes(path: Path) -> str:
    import hashlib
    return hashlib.sha256(path.read_bytes()).hexdigest()
