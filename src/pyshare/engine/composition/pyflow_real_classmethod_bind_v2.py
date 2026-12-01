"""Content-bound cache for the restricted real PyFlow classmethod binder."""

from __future__ import annotations

from pathlib import Path
from typing import Callable

from pyshare.engine.composition.pyflow_incremental_bind import digest, file_hash, package_files
from pyshare.engine.composition.pyflow_real_classmethod_bind import bind_template, compile_template


class ContentBoundClassmethodCache:
    def __init__(self, identities: dict, verifier: Callable) -> None:
        self.identities = dict(identities)
        self.verifier = verifier
        self.templates = {}
        self.bindings = {}

    def resolve(self, summary: dict, raw: dict, package_source: Path,
                app_root: Path, context: str) -> dict:
        content = {key: value for key, value in summary.items() if key != "identity"}
        if (summary.get("identity") != digest(content)
                or summary.get("identities") != self.identities):
            raise ValueError("Projected summary identity drift")
        template_key = digest({"schema": "pyflow.real_classmethod.cache.2",
            "package_files": package_files(package_source),
            "summary_identity": summary["identity"],
            "package_raw_identity": digest(raw),
            "identities": self.identities})
        events = []
        template = self.templates.get(template_key)
        if template is None:
            template = compile_template(summary, raw, package_source,
                                        self.identities, self.verifier)
            self.templates[template_key] = template
            events.append({"layer": "template", "event": "miss",
                           "key": template_key})
        else:
            events.append({"layer": "template", "event": "hit",
                           "key": template_key})
        app_hashes = {path: file_hash(app_root / path)
                      for path in ("requests/adapters.py", "requests/sessions.py")}
        binding_key = digest({"schema": "pyflow.real_classmethod.binding.2",
            "template": template["identity"], "app_source_hashes": app_hashes,
            "context": context})
        binding = self.bindings.get(binding_key)
        if binding is None:
            binding = bind_template(template, app_root, context)
            self.bindings[binding_key] = binding
            events.append({"layer": "binding", "event": "miss",
                           "key": binding_key})
        else:
            events.append({"layer": "binding", "event": "hit",
                           "key": binding_key})
        return {"template": template, "binding": binding, "cache_events": events,
                "work": {"app_solver_invocations": 0}}
