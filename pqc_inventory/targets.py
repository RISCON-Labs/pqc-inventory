"""External target configuration loader for pqc-inventory."""
from __future__ import annotations

import json
import os
from pathlib import Path

from .safety import add_forbidden_prefixes, is_forbidden_dir


def _expand(raw: str) -> Path:
    return Path(os.path.expanduser(raw))


def load_target_config(config_path: Path) -> dict:
    """Load repos, scan_roots, domains, zones, and exclude_path_prefixes from a JSON config file."""
    doc = json.loads(config_path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        raise ValueError("Target config JSON must be an object")

    raw_excludes = [str(p) for p in doc.get("exclude_path_prefixes", []) if isinstance(p, str) and p.strip()]
    if raw_excludes:
        add_forbidden_prefixes([str(_expand(p)) for p in raw_excludes])

    repos: list[Path] = []
    seen: set[Path] = set()

    def add_repo(p: Path) -> None:
        if not p.exists() or not p.is_dir() or p.is_symlink() or is_forbidden_dir(p):
            return
        rp = p.resolve()
        if rp not in seen:
            seen.add(rp)
            repos.append(rp)

    for r in doc.get("repos", []):
        if isinstance(r, str) and r.strip():
            p = _expand(r)
            if not p.is_absolute():
                p = config_path.parent / p
            add_repo(p)

    for root_raw in doc.get("scan_roots", []):
        if not isinstance(root_raw, str) or not root_raw.strip():
            continue
        root = _expand(root_raw)
        if not root.exists() or not root.is_dir():
            continue
        for item in sorted(root.iterdir()):
            if not item.is_dir() or item.is_symlink() or is_forbidden_dir(item):
                continue
            if (item / ".git").exists():
                add_repo(item)

    for extra in doc.get("extra_repos", []):
        if isinstance(extra, str) and extra.strip():
            add_repo(_expand(extra))

    domains = [str(d).strip() for d in doc.get("domains", []) if isinstance(d, str) and d.strip()]
    zones = [str(z).strip() for z in doc.get("zones", []) if isinstance(z, str) and z.strip()]
    return {
        "target_name": str(doc.get("target_name") or config_path.stem),
        "repos": repos,
        "domains": domains,
        "zones": zones,
        "include_ssh_pub": bool(doc.get("include_ssh_pub", False)),
    }
