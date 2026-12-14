"""Preview the Step 4.4 entry points of a workspace under the current entry-point policy.

Recomputes, for every runtime profile of `--work`, the application roots and the package roots
exactly as `step04_profiles` would under the `entrypoints` settings of `--policy` (a protocol
file; the workspace's own frozen protocol is left untouched), without sealing anything. Used to prepare agent reviews before the next workspace freezes the same roots;
writes one JSON line per repository: `repo_id`, `root_files`, `package_roots`, `entry_points`.
"""

from __future__ import annotations

import json
import logging
import sys
import warnings
from pathlib import Path

from .common import Workspace, parser, read_json
from . import step04_profiles as profiles


def preview(work: Workspace, out: Path, config: dict) -> dict:
    rows = []
    for profile in work.rows("profiles", "runtime_profiles.jsonl"):
        archive = work.checked(profile["project_archive"])
        activations = {}
        prefix, scanned = profiles.scan_entry_points(
            archive, config["types"], config.get("exclude_dirs", []), activations
        )
        sources, native = profiles._archive_sources(archive.read_bytes(), prefix)
        _, definitions = profiles.source_metrics(sources, native)
        root_files = {}
        for root in sorted({row["qualified_name"] for row in scanned}):
            paths = sorted(path for path, names in definitions.items() if root in names)
            if len(paths) == 1:
                root_files[root] = paths
        package_roots = {}
        if config.get("packages"):
            package_roots, _ = profiles._package_roots(
                work, profile.get("packages", []), activations, config["types"], definitions
            )
        rows.append({
            "repo_id": profile["repo_id"], "root_files": root_files, "package_roots": package_roots,
            "entry_points": sorted(set(root_files) | set(package_roots)),
        })
        print(f"{len(rows)} {profile['repo']} {len(root_files)} + {len(package_roots)}", file=sys.stderr, flush=True)
    out.write_text("".join(json.dumps(row, sort_keys=True) + "\n" for row in rows), encoding="utf-8")
    return {"repositories": len(rows), "file": str(out)}


def main() -> None:
    logging.disable(logging.WARNING)
    warnings.simplefilter("ignore")
    arg = parser(__doc__)
    arg.add_argument("--out", type=Path, required=True)
    arg.add_argument("--policy", type=Path, required=True, help="Protocol file whose entrypoints settings to apply")
    args = arg.parse_args()
    config = read_json(args.policy)["entrypoints"]
    print(json.dumps(preview(Workspace(args.work), args.out, config)))


if __name__ == "__main__":
    main()
