"""Bounded, content-bound worklist for supported contextual boundary facts.

The worklist is a composition mechanism, not a negative closure certificate.
"""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Callable

import psutil

from pyshare.engine.composition.pyflow_incremental_bind import digest


@dataclass(frozen=True)
class Unit:
    source_identity: str
    model_identity: str
    template_identity: str
    profile_identity: str
    scope: str
    context: str

    def record(self) -> dict:
        return self.__dict__.copy()

    @property
    def identity(self) -> str:
        return digest(self.record())


class EvaluationCache:
    def __init__(self) -> None:
        self.rows: dict[str, dict] = {}


def _canonical_step(step: dict) -> dict:
    effects = {}
    for name, values in sorted(step.get("effects", {}).items()):
        unique = {digest(value): value for value in values}
        effects[name] = [unique[key] for key in sorted(unique)]
    return {"transfers": step.get("transfers", []),
            "returns": sorted(set(step.get("returns", []))),
            "effects": effects,
            "transitions": step.get("transitions", []),
            "frontiers": step.get("frontiers", []),
            "reads": step.get("reads", [])}


def refine(
    roots: list[Unit], evaluate: Callable[[Unit, dict[str, list[str]], dict[str, dict]], dict],
    cache: EvaluationCache, *, max_iterations: int, max_contexts: int,
    max_memory_bytes: int, initial_inputs: dict[str, dict[str, list[str]]] | None = None,
    prior_positive_witness: bool = False,
) -> dict:
    if not roots or min(max_iterations, max_contexts, max_memory_bytes) < 1:
        raise ValueError("Refinement requires roots and positive finite bounds")
    registry = {root.identity: root for root in roots}
    input_sets: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    for identity, formals in (initial_inputs or {}).items():
        if identity not in registry:
            raise ValueError("Initial input unit absent from selected roots")
        for formal, atoms in formals.items():
            input_sets[identity][formal].update(atoms)
    states: dict[str, dict] = {}
    reads_by_unit: dict[str, set[str]] = defaultdict(set)
    dependents: dict[str, set[str]] = defaultdict(set)
    queue = deque(registry)
    queued = set(queue)
    events = []
    iterations = 0
    cache_hits = cache_misses = 0
    stop_reason = None
    process = psutil.Process()
    peak_rss = 0

    def enqueue(identity: str, reason: str) -> None:
        if identity not in queued:
            queue.append(identity)
            queued.add(identity)
            events.append({"unit": identity, "event": "enqueue", "reason": reason})

    while queue:
        peak_rss = max(peak_rss, process.memory_info().rss)
        if iterations >= max_iterations:
            stop_reason = "ITERATION_BOUND"
            break
        if len({unit.context for unit in registry.values()}) > max_contexts:
            stop_reason = "CONTEXT_BOUND"
            break
        if peak_rss > max_memory_bytes:
            stop_reason = "MEMORY_BOUND"
            break
        identity = queue.popleft()
        queued.remove(identity)
        unit = registry[identity]
        inputs = {name: sorted(values) for name, values in sorted(input_sets[identity].items())}
        dependencies = {name: states.get(name, {}) for name in sorted(reads_by_unit[identity])}
        key = digest({"schema": "pyshare.p3i.evaluation_cache.1", "unit": unit.record(),
                      "inputs": inputs, "dependencies": dependencies})
        if key in cache.rows:
            step = cache.rows[key]
            cache_hits += 1
            events.append({"unit": identity, "event": "cache_hit", "key": key})
        else:
            step = _canonical_step(evaluate(unit, inputs, dependencies))
            cache.rows[key] = step
            cache_misses += 1
            events.append({"unit": identity, "event": "evaluate", "key": key})
        iterations += 1
        new_reads = set(step["reads"])
        if not new_reads <= registry.keys():
            raise ValueError("Dependency references an unregistered context unit")
        for dependency in reads_by_unit[identity] - new_reads:
            dependents[dependency].discard(identity)
        for dependency in new_reads - reads_by_unit[identity]:
            dependents[dependency].add(identity)
        reads_by_unit[identity] = new_reads
        for transfer in step["transfers"]:
            target = transfer["target"]
            if target not in registry:
                raise ValueError("Transfer references an unregistered context unit")
            formal = transfer["formal"]
            atoms = set(transfer["values"])
            current = input_sets[target][formal]
            if not atoms <= current:
                current.update(atoms)
                enqueue(target, "INPUT_CHANGED")
        old = states.get(identity)
        output = {name: step[name] for name in
                  ("returns", "effects", "transitions", "frontiers")}
        states[identity] = output
        if old != output:
            for caller in sorted(dependents[identity]):
                enqueue(caller, "DEPENDENCY_OUTPUT_CHANGED")
    return {"schema_version": "pyshare.p3i.refinement.1",
            "status": "CONVERGED" if stop_reason is None else "PARTIAL",
            "stop_reason": stop_reason,
            "query_disposition": "REACHABLE" if prior_positive_witness
                                 else "UNKNOWN",
            "positive_witness_prior": prior_positive_witness,
            "negative_closure_eligible": False,
            "iterations": iterations, "contexts": len({unit.context for unit in registry.values()}),
            "peak_rss_bytes": peak_rss,
            "cache_hits": cache_hits, "cache_misses": cache_misses,
            "pending_units": list(queue), "units": {name: registry[name].record()
                                                  for name in sorted(registry)},
            "inputs": {name: {formal: sorted(values) for formal, values in sorted(
                input_sets[name].items())} for name in sorted(registry)},
            "states": {name: states[name] for name in sorted(states)},
            "events": events}
