"""Fail-closed safety guard ensuring secret keys, .env files, and raw vault data are never opened."""
from __future__ import annotations

import os
from pathlib import Path

FORBIDDEN_DIR_NAMES = frozenset({
    "keys",
    "private-keys",
    "legal-private",
    "trust",
    "replica",
    "releases",
    "_public_staging",
    ".git",
    "node_modules",
    "__pycache__",
    ".wrangler",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".venv",
    "venv",
    "dist",
    "build",
    "out",
    "coverage",
    ".Spotlight-V100",
    ".DocumentRevisions-V100",
    ".TemporaryItems",
    ".fseventsd",
})

# Configurable host-specific forbidden prefixes loaded via --config or PQC_INVENTORY_FORBIDDEN_PREFIXES.
_EXTRA_FORBIDDEN_PREFIXES: list[str] = [
    os.path.normpath(os.path.expanduser(p.strip()))
    for p in os.environ.get("PQC_INVENTORY_FORBIDDEN_PREFIXES", "").split(os.pathsep)
    if p.strip()
]


def add_forbidden_prefixes(prefixes: list[str]) -> None:
    """Register additional host-specific forbidden directory prefixes at runtime."""
    for raw in prefixes:
        norm = os.path.normpath(os.path.expanduser(raw))
        if norm and norm not in _EXTRA_FORBIDDEN_PREFIXES:
            _EXTRA_FORBIDDEN_PREFIXES.append(norm)

FORBIDDEN_EXACT_FILENAMES = frozenset({
    ".env",
    ".dev.vars",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    "id_ecdsa_sk",
    "id_ed25519_sk",
    "github-recovery-codes.txt",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "Cargo.lock",
    "poetry.lock",
    "uv.lock",
    "go.sum",
})

FORBIDDEN_SUFFIXES = (
    ".key",
    ".p12",
    ".pfx",
    ".jks",
    ".keystore",
    ".kdbx",
    ".priv",
    ".der",
    ".min.js",
    ".min.css",
    ".map",
    ".wasm",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".pdf",
    ".woff",
    ".woff2",
    ".ttf",
    ".otf",
    ".zip",
    ".tar",
    ".gz",
    ".xz",
    ".dmg",
    ".so",
    ".dylib",
    ".a",
    ".o",
    ".sqlite",
    ".db",
)


def is_forbidden_dir(path: Path) -> bool:
    """Return True if directory must never be traversed."""
    name = path.name
    if name in FORBIDDEN_DIR_NAMES:
        return True
    try:
        resolved = str(path.resolve())
    except OSError:
        return True
    for prefix in _EXTRA_FORBIDDEN_PREFIXES:
        if resolved == prefix or resolved.startswith(prefix + "/"):
            return True
    return False


def is_forbidden_file(path: Path) -> bool:
    """Return True if file must never be opened."""
    name = path.name
    lower = name.lower()
    if name in FORBIDDEN_EXACT_FILENAMES or lower in FORBIDDEN_EXACT_FILENAMES:
        return True
    if lower.startswith(".env.") or lower.startswith(".dev.vars"):
        return True
    if lower.endswith(FORBIDDEN_SUFFIXES):
        return True
    for part in path.parts:
        if part in FORBIDDEN_DIR_NAMES:
            return True
    # Block files whose name hints at raw private key material unless it is explicitly a .pub file or source/config code
    allowed_basenames = {"sshd_config", "ssh_config", "caddyfile", "dockerfile"}
    if lower not in allowed_basenames and not lower.endswith((".pub", ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".c", ".h", ".cc", ".cpp", ".hpp", ".go", ".rs", ".sh", ".json", ".jsonc", ".yaml", ".yml", ".toml", ".conf", ".cfg", ".zone", ".bind", ".crt", ".cer")):
        if "private" in lower or "secret" in lower or lower.endswith(".pem"):
            # Only allow *-cert.pem or *ca*.pem after strict header verification
            if lower.endswith(".pem") and ("cert" in lower or "ca" in lower or "public" in lower):
                return False
            return True
    try:
        resolved = str(path.resolve())
    except OSError:
        return True
    for prefix in _EXTRA_FORBIDDEN_PREFIXES:
        if resolved == prefix or resolved.startswith(prefix + "/"):
            return True
    return False


def safe_read_public_pem_or_cert(path: Path, max_bytes: int = 65536) -> str | None:
    """Read a .crt/.cer/*cert*.pem file ONLY if its header is strictly public and contains no PRIVATE KEY."""
    if is_forbidden_file(path):
        return None
    try:
        with path.open("rb") as fh:
            head = fh.read(64)
            if b"PRIVATE KEY" in head:
                return None
            if not (
                head.startswith(b"-----BEGIN CERTIFICATE-----")
                or head.startswith(b"-----BEGIN PUBLIC KEY-----")
                or head.startswith(b"-----BEGIN RSA PUBLIC KEY-----")
            ):
                return None
            rest = fh.read(max_bytes - len(head))
            data = head + rest
            if b"PRIVATE KEY" in data:
                return None
            return data.decode("ascii", errors="ignore")
    except OSError:
        return None
