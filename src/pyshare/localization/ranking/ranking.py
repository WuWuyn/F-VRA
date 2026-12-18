from __future__ import annotations



def _source_excerpt(source: str, max_chars: int = 1800) -> str:
    return source if len(source) <= max_chars else source[:max_chars] + "\n# ... truncated"




