"""T1 with one part switched off at a time, to see which part finds the paths.

  A-names     names only: no types, callbacks or frameworks
  A-params    no argument is given to any parameter; types stay inside one function, plus attributes and results
  A-cross     no argument is given across a package boundary (application to package, package to package)
  A-callback  no function is followed as an argument, decorator or standard library callback
  A-declared  type annotations of parameters are ignored
  A-framework no rules for web request objects and Django settings

The linker itself is the frozen pyshare/fvra/link.py, unchanged.
"""
from __future__ import annotations

import sys
import time

from pyshare.fvra import link

PARTS = {"A-names", "A-params", "A-cross", "A-callback", "A-declared", "A-framework"}


class Reduced(link.Linker):
    def __init__(self, program, part: str, **options):
        if part == "A-names":
            options["typed"] = False
        if part == "A-framework":
            options["frameworks"] = False
        super().__init__(program, **options)
        self.part = part

    def call(self, target, arguments, keywords, caller, line, why):
        if target[0] in {"func", "bound"} and (self.part == "A-params" or self.part == "A-cross"
                                               and self.root(target[1]) != self.root(caller)):
            arguments, keywords = [], {}
        super().call(target, arguments, keywords, caller, line, why)

    def root(self, function: str) -> str | None:
        return self.p.functions.get(function, {}).get("root")

    def store(self, key, values):
        if self.part == "A-callback" and key[0] == "p":
            values = [value for value in values if value[0] not in {"func", "bound"}]
        super().store(key, values)

    def hand_over(self, *arguments):
        if self.part != "A-callback":
            super().hand_over(*arguments)

    def decorate(self, *arguments):
        if self.part != "A-callback":
            super().decorate(*arguments)

    def parameter(self, function, name):
        if self.part != "A-declared" or function not in self.p.functions:
            return super().parameter(function, name)
        row = self.p.functions[function]
        kept, row["types"] = row["types"], {}
        try:
            return super().parameter(function, name)
        finally:
            row["types"] = kept


def analyse(program, starts, targets, part: str, *, seconds: float = 120, wide: int = link.WIDE) -> dict:
    sys.setrecursionlimit(50_000)
    started = time.perf_counter()
    linker = Reduced(program, part, cap=0, deadline=started + seconds, wide=wide, **link.CONFIGS["T1"])
    status, matched = "DONE", [start for name in starts if (start := program.start(name))]
    try:
        linker.run(matched, 300_000)
    except link.Limit as limit:
        status = str(limit)
    return {"status": status, "seconds": round(time.perf_counter() - started, 2), "starts": len(set(matched)),
            "functions": len(linker.parent), "open_calls": len(linker.open), "guessed_edges": 0, "guessed_calls": 0,
            "paths": {name: linker.witness(name) for name in sorted(targets) if name in linker.parent}}
