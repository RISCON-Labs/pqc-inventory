"""Algorithms that are part of another algorithm (added in v0.7).

RS256 is RSA with SHA-256; X25519MLKEM768 runs X25519 and ML-KEM-768. An inventory that lists only the outer name
hides the inner one, so each part becomes its own component and the outer component depends on it (`dependsOn`).
Components added here carry part_only and stay out of the verdict counts: X25519 inside X25519MLKEM768 is not a
key exchange that a quantum computer breaks on its own.

Three groups, because they differ in how much the source itself says:
  hybrid   the parts of a hybrid key exchange or KEM
  named    a digest written in the name (RS256, HMAC-SHA256, diffie-hellman-group14-sha1, ecdh-sha2-nistp256)
  implied  a part fixed by the standard and not written in the source: Ed25519 uses SHA-512 and Ed448 SHAKE256
           (RFC 8032), PBKDF2 (RFC 8018, with its usual PRF) and HKDF (RFC 5869) use HMAC
"""
from __future__ import annotations

from collections.abc import Collection
import re

from .lang_scanners import CryptoFinding
from .taxonomy import resolve_algo

GROUPS = ("hybrid", "named", "implied")
DEFAULT_GROUPS = ("hybrid",)

_HYBRID: dict[str, tuple[str, ...]] = {
    "X25519MLKEM768": ("X25519", "ML-KEM-768"),
    "X448MLKEM1024": ("X448", "ML-KEM-1024"),
    "SECP256R1MLKEM768": ("ECDHE-P256", "ML-KEM-768"),
    "SECP384R1MLKEM1024": ("ECDHE-P384", "ML-KEM-1024"),
    "X-WING": ("X25519", "ML-KEM-768"),
    "MLKEM768X25519-SHA256": ("X25519", "ML-KEM-768"),
    "SNTRUP761X25519-SHA512": ("X25519", "SNTRUP761"),
}
_IMPLIED: dict[str, tuple[str, ...]] = {
    "ED25519": ("SHA-512",), "EDDSA": ("SHA-512",), "ED448": ("SHAKE256",), "PBKDF2": ("HMAC",), "HKDF": ("HMAC",),
}
_JOSE = re.compile(r"(?:RS|PS|ES|HS)(256|384|512)K?")
_HMAC = re.compile(r"HMAC[-_]?SHA[-_]?(1|224|256|384|512)")
_SSH_KEX = re.compile(r"(?:curve\d+|diffie-hellman-group[\w-]+?|sntrup761x25519|mlkem\d+x25519|mlkem\d+nistp\d+)-sha(1|256|384|512)(?:@[\w.]+)?|rsa-sha2-(256|512)", re.I)
_SSH_ECDH = {"256": "256", "384": "384", "521": "512"}  # RFC 5656 section 6.2.1


def parts_of(f: CryptoFinding, groups: Collection[str]) -> list[str]:
    name = f.spec.canonical.upper()
    names = [f.raw_algorithm.strip(), *filter(None, f.metadata.get("also_named", "").split(","))]
    out: list[str] = []
    if "hybrid" in groups:
        out += _HYBRID.get(name, ())
    if "named" in groups:
        for raw in names:
            m = _JOSE.fullmatch(name) or _HMAC.fullmatch(raw.upper()) or _SSH_KEX.fullmatch(raw)
            size = next((g for g in m.groups() if g), "") if m else ""
            curve = re.fullmatch(r"ecdh-sha2-nistp(256|384|521)", raw)
            size = size or (_SSH_ECDH[curve.group(1)] if curve else "")
            if size and f"SHA-{size}" not in out:
                out.append(f"SHA-{size}")
    if "implied" in groups:
        out += _IMPLIED.get(name, ())
    return out


def add_parts(findings: list[CryptoFinding], groups: Collection[str] = DEFAULT_GROUPS) -> list[CryptoFinding]:
    """findings plus one finding per part; metadata part_of names the outer algorithm at the same location."""
    here: dict[tuple[str, str], CryptoFinding] = {(f.location, f.spec.canonical): f for f in reversed(findings)}
    out: list[CryptoFinding] = []
    for f in findings:
        out.append(f)
        for tok in parts_of(f, groups):
            spec = resolve_algo(tok)
            part = here.get((f.location, spec.canonical))
            if part is None:
                part = CryptoFinding(f.surface, tok, spec, f.location, f"Part of {f.spec.canonical}", metadata={"part_only": "true", **{k: v for k, v in f.metadata.items() if k == "test_code"}})
                here[(f.location, spec.canonical)] = part
                out.append(part)
            outer = [p for p in part.metadata.get("part_of", "").split(",") if p]
            if part is not f and f.spec.canonical not in outer:
                part.metadata["part_of"] = ",".join([*outer, f.spec.canonical])
    return out
