"""Narrow, source-identified syntax repairs for graph input overlays."""

from __future__ import annotations

import hashlib
import re


FLASK_PROJECT = "rtzll__flask-todolist"
FLASK_PATH = "app/api/views.py"
FLASK_SOURCE_SHA256 = "dd7437486284d5553a23c1f832e805fb1d94c79304fef8c2f560cd7da4e079f6"
EXCEPT_PATTERN = re.compile(rb"(?m)^([ \t]*)except (AttributeError, IntegrityError, ValueError|AttributeError, ValueError):(\r?)$")
AUTHX_PROJECT = "yezz123__authx"
AUTHX_PATH = "authx/main.py"
AUTHX_SOURCE_SHA256 = "c23431a868d1139638aac49c5d51e9e814af3edb1961c7cc04538a673ad75863"
AUTHX_OVERLOAD_PATTERN = re.compile(rb"(?m)^([ \t]*)async def get_token_from_request\(")


def normalized_source(project_id: str, source_path: str, original: bytes) -> tuple[bytes, list[dict]]:
    if (project_id, source_path) == (AUTHX_PROJECT, AUTHX_PATH):
        if hashlib.sha256(original).hexdigest() != AUTHX_SOURCE_SHA256:
            raise ValueError("AUTHX_SOURCE_NORMALIZATION_INPUT_DRIFT")
        matches = list(AUTHX_OVERLOAD_PATTERN.finditer(original))
        lines = [original[:match.start()].count(b"\n") + 1 for match in matches]
        if lines != [1010, 1019, 1027]:
            raise ValueError(f"AUTHX_OVERLOAD_PATTERN_DRIFT:{lines}")
        source_lines = original.splitlines()
        if (source_lines[1008].strip() != b"@overload"
                or source_lines[1017].strip() != b"@overload"):
            raise ValueError("AUTHX_OVERLOAD_DECORATOR_DRIFT")
        pieces = []
        previous = 0
        for index, match in enumerate(matches):
            pieces.append(original[previous:match.start()])
            if index < 2:
                pieces.append(match.group(1) + b"async def _pyshare_overload_get_token_from_request_"
                              + str(index + 1).encode() + b"(")
            else:
                pieces.append(match.group(0))
            previous = match.end()
        pieces.append(original[previous:])
        result = b"".join(pieces)
        if result.count(b"\n") != original.count(b"\n"):
            raise ValueError("AUTHX_OVERLOAD_LINE_DRIFT")
        return result, [{"code": "DISTINGUISH_NONRUNTIME_OVERLOAD_STUB", "line": line}
                        for line in lines[:2]]
    if (project_id, source_path) != (FLASK_PROJECT, FLASK_PATH):
        return original, []
    original_sha = hashlib.sha256(original).hexdigest()
    if original_sha != FLASK_SOURCE_SHA256:
        raise ValueError("FLASK_SOURCE_NORMALIZATION_INPUT_DRIFT")
    locations = [original[:match.start()].count(b"\n") + 1 for match in EXCEPT_PATTERN.finditer(original)]
    if locations != [42, 73, 97, 131, 146, 168, 182]:
        raise ValueError(f"FLASK_SOURCE_NORMALIZATION_PATTERN_DRIFT:{locations}")
    result = EXCEPT_PATTERN.sub(lambda match: match.group(1) + b"except (" + match.group(2) + b"):" + match.group(3), original)
    if result.count(b"\n") != original.count(b"\n"):
        raise ValueError("FLASK_SOURCE_NORMALIZATION_LINE_DRIFT")
    return result, [{"code": "PARENTHESIZE_EXCEPT_TYPES", "line": line} for line in locations]
