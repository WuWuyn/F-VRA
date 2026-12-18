from __future__ import annotations


from pyshare.localization.retrieval.bm25 import rank_bm25
from pyshare.localization.models import FunctionInfo


def _as_rankable(function: FunctionInfo) -> dict:
    return {
        "name": function.function_name,
        "qualname": function.qualname,
        "file": function.file_path,
        "start_line": function.start_line,
        "end_line": function.end_line,
        "body": function.source,
        "docstring": function.docstring,
        "_identity": function.identity,
    }


def lexical_scores(description: str, functions: list[FunctionInfo]) -> dict[str, float]:
    ranked = rank_bm25(
        description,
        [_as_rankable(function) for function in functions],
        top_k=len(functions),
    )
    return {item["_identity"]: float(item["bm25_score"]) for item in ranked}


def _rank_positions(
    scores: dict[str, float],
    *,
    include_non_positive: bool,
) -> dict[str, int]:
    eligible = [
        identity
        for identity, score in scores.items()
        if include_non_positive or score > 0
    ]
    ordered = sorted(eligible, key=lambda identity: scores[identity], reverse=True)
    return {identity: rank for rank, identity in enumerate(ordered, 1)}


def reciprocal_rank_fusion(
    lexical: dict[str, float],
    dense: dict[str, float],
    *,
    lexical_weight: float = 0.45,
    dense_weight: float = 0.55,
    rank_constant: int = 60,
) -> dict[str, float]:
    lexical_ranks = _rank_positions(lexical, include_non_positive=False)
    dense_ranks = _rank_positions(dense, include_non_positive=True)
    identities = lexical.keys() | dense.keys()
    fused = {
        identity: (
            lexical_weight / (rank_constant + lexical_ranks[identity])
            if identity in lexical_ranks
            else 0.0
        )
        + (
            dense_weight / (rank_constant + dense_ranks[identity])
            if identity in dense_ranks
            else 0.0
        )
        for identity in identities
    }
    maximum = max(fused.values(), default=0.0)
    return {
        identity: score / maximum if maximum else 0.0
        for identity, score in fused.items()
    }






