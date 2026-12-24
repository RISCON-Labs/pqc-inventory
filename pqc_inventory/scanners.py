"""Multi-surface cryptographic scanners v0.7.2.

Covers:
  - Pure-Python ASN.1 DER OID parser for multi-PEM X.509 chains, CSRs, DH params, & SPKI public keys (classic + RSASSA-PSS hash + FIPS 203/204/205 + RFC 8708/8391 LMS/XMSS)
  - OpenSSH public keys, authorized_keys (with options), known_hosts (with host prefixes), *-cert.pub, RFC 4716 SSH2 keys, and PEM .pub fallback
  - Full Python AST scanner (cryptography, pycryptodome, hashlib, hmac, ssl, PyJWT/jose/authlib, passlib, pynacl, django hashers, oqs, pqcrypto, bcrypt, argon2, blake3, ecdsa, rsa, stateful-HBS)
  - Multi-ecosystem comment-stripped, string-masked, import-aware scanners for C/C++, Go, Rust, Java, JavaScript/TypeScript (via lang_scanners.py)
  - Active-directive parsers for Nginx, Apache, HAProxy, Caddy, OpenSSL .cnf, OpenSSH, Envoy/K8s/cert-manager YAML, java.security, Shell CLI (with echo/printf/logger/heredoc FP suppression), JWK JSON, DKIM/DNSSEC
  - Live TLS & DNSSEC/DKIM probes
"""
from __future__ import annotations

import ast
import base64
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess

from .lang_scanners import (
    CryptoFinding,
    _emit,
    add_assets,
    expand_tls_cipher_suite,
    expand_tls_group,
    finalize_file_findings,
    scan_c_cpp,
    scan_go,
    scan_java,
    scan_js_ts,
    scan_rust,
)
from .asset_rules import AssetHit, python_assets
from .flow_rules import NameFlow
from .library_rules import expand_tink_template
from .safety import is_forbidden_dir, is_forbidden_file, safe_read_public_pem_or_cert
from .taxonomy import DNSSEC_ALG_MAP, HASH_OID_TO_ALGO, OID_TO_ALGOS, resolve_algo

OPENSSL_BIN = "/opt/homebrew/bin/openssl" if os.path.exists("/opt/homebrew/bin/openssl") else (shutil.which("openssl") or "openssl")
DIG_BIN = shutil.which("dig") or "/usr/bin/dig"


# =============================================================================
# COMMENT STRIPPER FOR HASH-COMMENT CONFIGS & SHELL
# =============================================================================

def _strip_hash_comments(src: str) -> list[str]:
    """Strip # comments outside quotes while preserving exact line numbers."""
    out: list[str] = []
    for line in src.splitlines():
        buf: list[str] = []
        in_str: str | None = None
        i = 0
        n = len(line)
        while i < n:
            ch = line[i]
            if in_str:
                buf.append(ch)
                if ch == "\\" and i + 1 < n:
                    buf.append(line[i + 1])
                    i += 2
                    continue
                if ch == in_str:
                    in_str = None
                i += 1
                continue
            if ch in ('"', "'"):
                in_str = ch
                buf.append(ch)
                i += 1
                continue
            if ch == "#":
                break
            buf.append(ch)
            i += 1
        out.append("".join(buf))
    return out


# =============================================================================
# ASN.1 DER OID EXTRACTOR + SSH / X.509 / SPKI / DH-PARAM SCANNERS
# =============================================================================

def _decode_oid(raw: bytes) -> str | None:
    if not raw:
        return None
    first = raw[0]
    if first < 40:
        arcs = [0, first]
    elif first < 80:
        arcs = [1, first - 40]
    else:
        arcs = [2, first - 80]
    val = 0
    for b in raw[1:]:
        val = (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            arcs.append(val)
            val = 0
    return ".".join(str(a) for a in arcs)


def _extract_der_oids(der: bytes, max_depth: int = 16) -> list[str]:
    """Recursively extract ASN.1 OBJECT IDENTIFIER strings from DER bytes."""
    oids: list[str] = []

    def walk(buf: bytes, start: int, end: int, depth: int):
        if depth > max_depth:
            return
        pos = start
        while pos + 2 <= end:
            tag = buf[pos]
            pos += 1
            if (tag & 0x1F) == 0x1F:
                while pos < end and (buf[pos] & 0x80):
                    pos += 1
                if pos >= end:
                    break
                pos += 1
            if pos >= end:
                break
            lb = buf[pos]
            pos += 1
            if lb & 0x80:
                nlen = lb & 0x7F
                if nlen == 0 or nlen > 4 or pos + nlen > end:
                    break
                length = int.from_bytes(buf[pos:pos + nlen], "big")
                pos += nlen
            else:
                length = lb
            if pos + length > end:
                break
            val_end = pos + length
            if tag == 0x06 and 2 <= length <= 32:
                oid = _decode_oid(buf[pos:val_end])
                if oid:
                    oids.append(oid)
            elif (tag & 0x20) != 0:  # Constructed (SEQUENCE, SET, context-specific)
                walk(buf, pos, val_end, depth + 1)
            pos = val_end

    walk(der, 0, len(der), 0)
    return oids


def _ssh_rsa_bits(b64_blob: str) -> int | None:
    try:
        raw = base64.b64decode(b64_blob)
        off = 0
        parts = []
        while off + 4 <= len(raw) and len(parts) < 3:
            ln = struct.unpack(">I", raw[off:off + 4])[0]
            off += 4
            if off + ln > len(raw):
                break
            parts.append(raw[off:off + ln])
            off += ln
        if len(parts) >= 3 and parts[0] == b"ssh-rsa":
            n_bytes = parts[2].lstrip(b"\x00")
            if n_bytes:
                return (len(n_bytes) - 1) * 8 + n_bytes[0].bit_length()
    except Exception:
        pass
    return None


def _der_spki_rsa_bits(b64_blob: str) -> int | None:
    try:
        der = base64.b64decode("".join(b64_blob.split()))
        if b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01" in der:
            if len(der) >= 530:
                return 4096
            if len(der) >= 400:
                return 3072
            if len(der) >= 270:
                return 2048
            if len(der) >= 150:
                return 1024
    except Exception:
        pass
    return None


_SSH_WIRE_KEY_TYPES: frozenset[str] = frozenset({
    "ssh-rsa",
    "rsa-sha2-256",
    "rsa-sha2-512",
    "ssh-rsa-cert-v01@openssh.com",
    "rsa-sha2-256-cert-v01@openssh.com",
    "rsa-sha2-512-cert-v01@openssh.com",
    "ssh-dss",
    "ssh-dss-cert-v01@openssh.com",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "ecdsa-sha2-nistp256-cert-v01@openssh.com",
    "ecdsa-sha2-nistp384-cert-v01@openssh.com",
    "ecdsa-sha2-nistp521-cert-v01@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
    "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
    "ssh-ed25519",
    "ssh-ed25519-cert-v01@openssh.com",
    "sk-ssh-ed25519@openssh.com",
    "sk-ssh-ed25519-cert-v01@openssh.com",
})


def _tokenize_ssh_line(line: str) -> list[str]:
    """Tokenize an OpenSSH pubkey/authorized_keys/known_hosts line respecting double-quoted options."""
    tokens: list[str] = []
    cur: list[str] = []
    in_quote = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if in_quote:
            cur.append(ch)
            if ch == "\\" and i + 1 < n:
                cur.append(line[i + 1])
                i += 2
                continue
            if ch == '"':
                in_quote = False
            i += 1
            continue
        if ch == '"':
            in_quote = True
            cur.append(ch)
            i += 1
            continue
        if ch in (" ", "\t"):
            if cur:
                tokens.append("".join(cur))
                cur = []
            i += 1
            continue
        cur.append(ch)
        i += 1
    if cur:
        tokens.append("".join(cur))
    return tokens


def _parse_rfc4716_ssh2(text: str) -> list[tuple[str, str]]:
    """Extract (wire_key_type, b64_blob) pairs from RFC 4716 '---- BEGIN SSH2 PUBLIC KEY ----' blocks."""
    out: list[tuple[str, str]] = []
    for m in re.finditer(
        r"^---- BEGIN SSH2 PUBLIC KEY ----\r?\n([\s\S]+?)\r?\n---- END SSH2 PUBLIC KEY ----",
        text,
        re.M,
    ):
        body_lines: list[str] = []
        in_hdr_cont = False
        for raw_ln in m.group(1).splitlines():
            ln = raw_ln.strip()
            if not ln:
                continue
            if in_hdr_cont:
                in_hdr_cont = ln.endswith("\\")
                continue
            if ":" in ln and not re.fullmatch(r"[A-Za-z0-9+/=]+", ln):
                in_hdr_cont = ln.endswith("\\")
                continue
            body_lines.append(ln)
        b64 = "".join(body_lines)
        try:
            raw = base64.b64decode(b64)
            if len(raw) >= 4:
                klen = struct.unpack(">I", raw[:4])[0]
                if 4 + klen <= len(raw):
                    ktype = raw[4:4 + klen].decode("ascii", errors="ignore").lower()
                    if ktype in _SSH_WIRE_KEY_TYPES:
                        out.append((ktype, b64))
        except Exception:
            continue
    return out


def scan_ssh_pubkey_file(path: Path, rel_prefix: Path) -> list[CryptoFinding]:
    findings: list[CryptoFinding] = []
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return findings
    # Fail-closed guard: never parse private key material even if misnamed .pub
    if "PRIVATE KEY" in text.upper():
        return findings
    # Support PEM SPKI/certificate files saved with a .pub extension
    if "-----BEGIN " in text:
        pem_hits = scan_public_cert_file(path, rel_prefix)
        if pem_hits:
            return pem_hits

    rel = str(path.relative_to(rel_prefix)) if path.is_relative_to(rel_prefix) else str(path)

    # Support RFC 4716 SSH2 public key blocks
    if "---- BEGIN SSH2 PUBLIC KEY ----" in text:
        for ktype, blob in _parse_rfc4716_ssh2(text):
            alg_token = ktype
            if ktype == "ssh-rsa":
                bits = _ssh_rsa_bits(blob)
                alg_token = f"RSA-{bits}" if bits else "RSA"
            spec = resolve_algo(alg_token, surface="ssh-key")
            findings.append(CryptoFinding(
                surface="ssh-key",
                raw_algorithm=ktype,
                spec=spec,
                location=f"{rel}:1",
                evidence=f"SSH2 RFC4716 public key ({ktype})",
            ))
        if findings:
            return findings

    for idx, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        tokens = _tokenize_ssh_line(s)
        if len(tokens) < 2:
            continue
        # Skip revoked known_hosts entries
        if tokens[0].lower() == "@revoked":
            continue
        for i in range(len(tokens) - 1):
            tok_low = tokens[i].lower()
            if tok_low in _SSH_WIRE_KEY_TYPES:
                blob = tokens[i + 1]
                if not re.fullmatch(r"[A-Za-z0-9+/=]{8,}", blob):
                    continue
                alg_token = tok_low
                if tok_low == "ssh-rsa":
                    bits = _ssh_rsa_bits(blob)
                    alg_token = f"RSA-{bits}" if bits else "RSA"
                spec = resolve_algo(alg_token, surface="ssh-key")
                findings.append(CryptoFinding(
                    surface="ssh-key",
                    raw_algorithm=tok_low,
                    spec=spec,
                    location=f"{rel}:{idx}",
                    evidence=f"SSH public key/cert ({tok_low})",
                ))
                break
    return findings


def _pem_to_der_blocks(pem: str) -> list[tuple[str, bytes]]:
    blocks: list[tuple[str, bytes]] = []
    for m in re.finditer(
        r"^-----BEGIN ([A-Z0-9 .]+)-----[ \t]*\r?\n([A-Za-z0-9+/=\r\n \t]+?)\r?\n-----END \1-----",
        pem,
        re.M,
    ):
        label, body = m.group(1).strip(), m.group(2)
        if "PRIVATE KEY" in label.upper():
            continue
        try:
            blocks.append((label, base64.b64decode("".join(body.split()))))
        except Exception:
            continue
    return blocks


def scan_public_cert_file(path: Path, rel_prefix: Path) -> list[CryptoFinding]:
    pem = safe_read_public_pem_or_cert(path)
    if not pem:
        return []
    rel = str(path.relative_to(rel_prefix)) if path.is_relative_to(rel_prefix) else str(path)
    findings: list[CryptoFinding] = []
    seen_fams: set[str] = set()

    for block_idx, (label, der) in enumerate(_pem_to_der_blocks(pem), 1):
        surf = "cert" if label in ("CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE", "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST") else "ssh-key"

        # Handle label-identified public key / parameter PEM blocks directly (e.g. DH PARAMETERS, PKCS#1 RSA PUBLIC KEY)
        if label in ("DH PARAMETERS", "X9.42 DH PARAMETERS", "DH PUBLIC KEY"):
            spec = resolve_algo("DH", surface=surf)
            if spec.family not in seen_fams:
                seen_fams.add(spec.family)
                findings.append(CryptoFinding(
                    surface=surf,
                    raw_algorithm="DH",
                    spec=spec,
                    location=f"{rel}:{block_idx}",
                    evidence=f"PEM {label} (DH)",
                ))
            continue
        if label == "RSA PUBLIC KEY":
            tok = "RSA"
            if len(der) >= 510:
                tok = "RSA-4096"
            elif len(der) >= 380:
                tok = "RSA-3072"
            elif len(der) >= 250:
                tok = "RSA-2048"
            elif len(der) >= 130:
                tok = "RSA-1024"
            spec = resolve_algo(tok, surface=surf)
            if spec.family not in seen_fams:
                seen_fams.add(spec.family)
                findings.append(CryptoFinding(surface=surf, raw_algorithm=tok, spec=spec, location=f"{rel}:{block_idx}", evidence=f"PEM {label} ({spec.canonical})"))
            continue
        if label == "DSA PUBLIC KEY":
            spec = resolve_algo("DSA", surface=surf)
            if spec.family not in seen_fams:
                seen_fams.add(spec.family)
                findings.append(CryptoFinding(surface=surf, raw_algorithm="DSA", spec=spec, location=f"{rel}:{block_idx}", evidence=f"PEM {label} (DSA)"))
            continue

        oids = _extract_der_oids(der)
        # Prefer specific curve OIDs over generic id-ecPublicKey (1.2.840.10045.2.1) when both exist
        has_specific_ec = any(o in ("1.2.840.10045.3.1.7", "1.3.132.0.34", "1.3.132.0.35", "1.3.132.0.10") for o in oids)
        has_param_rsa = any(o in ("1.2.840.113549.1.1.10", "1.2.840.113549.1.1.7") for o in oids)
        block_emitted = False
        for oid in oids:
            if oid == "1.2.840.10045.2.1" and has_specific_ec:
                continue
            algos = OID_TO_ALGOS.get(oid)
            if not algos:
                if oid.startswith("1.3.6.1.4.1.2.267.12."):
                    algos = ("ML-DSA",)
                elif oid.startswith("1.3.6.1.4.1.2.267.8."):
                    algos = ("ML-KEM",)
                elif has_param_rsa and oid in HASH_OID_TO_ALGO:
                    algos = (HASH_OID_TO_ALGO[oid],)
                else:
                    continue
            for tok in algos:
                if tok == "RSA" and label not in ("CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE"):
                    bits = _der_spki_rsa_bits(base64.b64encode(der).decode("ascii"))
                    tok = f"RSA-{bits}" if bits else "RSA"
                spec = resolve_algo(tok, surface=surf)
                block_emitted = True
                if spec.family not in seen_fams:
                    seen_fams.add(spec.family)
                    findings.append(CryptoFinding(
                        surface=surf,
                        raw_algorithm=tok,
                        spec=spec,
                        location=f"{rel}:{block_idx}",
                        evidence=f"ASN.1 {label} OID {oid} ({spec.canonical})",
                        metadata={"oid": oid},
                    ))
        if label == "EC PUBLIC KEY" and not block_emitted:
            spec = resolve_algo("ECDSA", surface=surf)
            if spec.family not in seen_fams:
                seen_fams.add(spec.family)
                findings.append(CryptoFinding(surface=surf, raw_algorithm="ECDSA", spec=spec, location=f"{rel}:{block_idx}", evidence=f"PEM {label} (ECDSA)"))
    return findings


# =============================================================================
# 1. PYTHON FULL AST SCANNER (ZERO RAW REGEX OVER DOCSTRINGS/PROSE)
# =============================================================================

def _ast_const_str(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _ast_const_int(node: ast.AST | None) -> int | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, int):
        return node.value
    return None


def _ast_dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _ast_dotted_name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


_PY_CRYPTO_PREFIXES = (
    "hashlib", "hmac", "ssl", "jwt", "jose", "authlib", "cryptography",
    "Crypto", "Cryptodome", "nacl", "oqs", "pqcrypto", "bcrypt", "argon2",
    "passlib", "ecdsa", "rsa", "blake3", "pyhss", "lms", "hss", "xmss", "hss_lms",
    "hashsigs", "django.contrib.auth.hashers", "tink",
)

_DJANGO_HASHER_MAP: dict[str, tuple[str, ...]] = {
    "PBKDF2PasswordHasher": ("PBKDF2", "SHA-256"),
    "PBKDF2SHA1PasswordHasher": ("PBKDF2", "SHA-1"),
    "Argon2PasswordHasher": ("ARGON2",),
    "ScryptPasswordHasher": ("SCRYPT",),
    "BCryptSHA256PasswordHasher": ("BCRYPT", "SHA-256"),
    "BCryptPasswordHasher": ("BCRYPT",),
    "MD5PasswordHasher": ("MD5",),
    "UnsaltedMD5PasswordHasher": ("MD5",),
    "SHA1PasswordHasher": ("SHA-1",),
    "UnsaltedSHA1PasswordHasher": ("SHA-1",),
    "CryptPasswordHasher": ("DES",),
}


_PY_ASSET_HINT = re.compile(r"urandom|getrandom|secrets|ssl|SSL|SystemRandom|nacl|Crypto|bcrypt|cryptography|\brsa\b|paramiko|ecdsa|jwt|pyotp|joserfc")


def _scan_python_ast(src: str, rel: str) -> list[CryptoFinding] | None:
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return None
    findings: list[CryptoFinding] = []
    seen_line_fam: set[tuple[int, str]] = set()

    def add(surface: str, raw_alg: str, lineno: int, ev: str, meta: dict[str, str] | None = None) -> None:
        spec = resolve_algo(raw_alg, surface=surface)
        if spec.family == "UNKNOWN" and raw_alg != "DYNAMIC-ALGO":
            return
        key = (lineno, spec.canonical)
        if key not in seen_line_fam:
            seen_line_fam.add(key)
            findings.append(CryptoFinding(surface, raw_alg, spec, f"{rel}:{lineno}", ev, metadata=dict(meta or {})))

    aliases: dict[str, str] = {}
    has_crypto_imports = False
    imported_mods: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            ml = getattr(node, "lineno", 1)
            for a in node.names:
                aliases[a.asname or a.name] = a.name
                imported_mods.add(a.name)
                if any(a.name == p or a.name.startswith(p + ".") for p in _PY_CRYPTO_PREFIXES):
                    has_crypto_imports = True
                if a.name.startswith("pqcrypto."):
                    low = a.name.lower()
                    if "ml_kem" in low or "kyber" in low:
                        add("repo", "ML-KEM-1024" if "1024" in low else ("ML-KEM-512" if "512" in low else "ML-KEM-768"), ml, f"Python import {a.name}")
                    elif "ml_dsa" in low or "dilithium" in low:
                        add("repo", "ML-DSA-87" if "87" in low else ("ML-DSA-44" if "44" in low else "ML-DSA-65"), ml, f"Python import {a.name}")
                    elif "sphincs" in low or "slh_dsa" in low:
                        add("repo", "SLH-DSA", ml, f"Python import {a.name}")
        elif isinstance(node, ast.ImportFrom) and node.module:
            mod = node.module
            imported_mods.add(mod)
            if any(mod == p or mod.startswith(p + ".") for p in _PY_CRYPTO_PREFIXES):
                has_crypto_imports = True
            ml = getattr(node, "lineno", 1)
            if mod.startswith("pqcrypto."):
                low = mod.lower()
                if "ml_kem" in low or "kyber" in low:
                    add("repo", "ML-KEM-1024" if "1024" in low else ("ML-KEM-512" if "512" in low else "ML-KEM-768"), ml, f"Python import {mod}")
                elif "ml_dsa" in low or "dilithium" in low:
                    add("repo", "ML-DSA-87" if "87" in low else ("ML-DSA-44" if "44" in low else "ML-DSA-65"), ml, f"Python import {mod}")
                elif "sphincs" in low or "slh_dsa" in low:
                    add("repo", "SLH-DSA", ml, f"Python import {mod}")
            for a in node.names:
                aliases[a.asname or a.name] = f"{mod}.{a.name}"

    hashlib_funcs = {
        "sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512", "sha224": "SHA-224",
        "sha1": "SHA-1", "md5": "MD5",
        "sha3_224": "SHA3-224", "sha3_256": "SHA3-256", "sha3_384": "SHA3-384", "sha3_512": "SHA3-512",
        "shake_128": "SHAKE128", "shake_256": "SHAKE256",
        "blake2b": "BLAKE2B", "blake2s": "BLAKE2S",
        "scrypt": "SCRYPT", "pbkdf2_hmac": "PBKDF2",
    }

    crypto_hashes_cls = {
        "SHA256": "SHA-256", "SHA384": "SHA-384", "SHA512": "SHA-512", "SHA224": "SHA-224",
        "SHA512_224": "SHA-224", "SHA512_256": "SHA-256", "SHA1": "SHA-1", "MD5": "MD5",
        "SHA3_224": "SHA3-224", "SHA3_256": "SHA3-256", "SHA3_384": "SHA3-384", "SHA3_512": "SHA3-512",
        "SHAKE128": "SHAKE128", "SHAKE256": "SHAKE256",
        "BLAKE2b": "BLAKE2B", "BLAKE2s": "BLAKE2S",
    }

    passlib_scheme_map = {
        "bcrypt": ("BCRYPT",),
        "bcrypt_sha256": ("BCRYPT", "SHA-256"),
        "argon2": ("ARGON2",),
        "scrypt": ("SCRYPT",),
        "pbkdf2_sha256": ("PBKDF2", "SHA-256"),
        "pbkdf2_sha512": ("PBKDF2", "SHA-512"),
        "pbkdf2_sha1": ("PBKDF2", "SHA-1"),
        "md5_crypt": ("MD5",),
        "sha1_crypt": ("SHA-1",),
        "des_crypt": ("DES",),
    }

    def resolve_dotted(node: ast.AST) -> str:
        d = _ast_dotted_name(node)
        if not d:
            return ""
        p = d.split(".")
        r0 = aliases.get(p[0], p[0])
        return ".".join([r0] + p[1:]) if len(p) > 1 else r0

    def emit_jws_or_jwe_dict(dnode: ast.Dict, lineno: int) -> None:
        for k_n, v_n in zip(dnode.keys, dnode.values):
            ks = _ast_const_str(k_n)
            vs = _ast_const_str(v_n)
            if not ks or not vs:
                continue
            if ks == "alg":
                if vs.lower() == "none":
                    add("jwt", "JWT-NONE", lineno, "JOSE header alg=none")
                elif vs.upper().startswith(("RSA-OAEP", "RSA1_5")):
                    add("jwt", "RSA-OAEP" if "OAEP" in vs.upper() else "RSA", lineno, f"JWE alg={vs}")
                elif vs.upper().startswith("ECDH-ES"):
                    add("jwt", "ECDH", lineno, f"JWE alg={vs}")
                else:
                    add("jwt", vs, lineno, f"JOSE header alg={vs}")
            elif ks == "enc":
                u = vs.upper()
                if "GCM" in u:
                    add("jwt", "AES-256-GCM", lineno, f"JWE enc={vs}")
                elif "CBC" in u and "HS" in u:
                    add("jwt", "AES-256-CBC", lineno, f"JWE enc={vs}")
                    add("jwt", "HMAC", lineno, f"JWE enc={vs}")

    # Track variable-bound key algorithms, cipher algorithms, string constants, and modes
    var_key_alg: dict[str, str] = {}
    var_cipher_alg: dict[str, str] = {}
    var_str_const: dict[str, str] = {}
    var_is_ecb: set[str] = set()
    for stmt in ast.walk(tree):
        if isinstance(stmt, ast.Assign):
            s_const = _ast_const_str(stmt.value)
            if s_const is not None:
                for tgt in stmt.targets:
                    if isinstance(tgt, ast.Name):
                        var_str_const[tgt.id] = s_const
            # Django settings PASSWORD_HASHERS = ["django.contrib.auth.hashers.Argon2PasswordHasher", ...]
            if isinstance(stmt.value, (ast.List, ast.Tuple)):
                if any(isinstance(t, ast.Name) and t.id == "PASSWORD_HASHERS" for t in stmt.targets):
                    sl = getattr(stmt, "lineno", 1)
                    for elt in stmt.value.elts:
                        es = _ast_const_str(elt)
                        if es and "django.contrib.auth.hashers." in es:
                            hcls = es.rsplit(".", 1)[-1]
                            for tok in _DJANGO_HASHER_MAP.get(hcls, ()):
                                add("repo", tok, sl, f"Django PASSWORD_HASHERS {hcls}")
            if isinstance(stmt.value, ast.Call):
                cfull = resolve_dotted(stmt.value.func)
                inferred = None
                if "rsa.generate_private_key" in cfull or cfull.endswith("RSA.generate") or cfull == "rsa.newkeys":
                    inferred = "RSA"
                elif "ec.generate_private_key" in cfull or cfull.endswith("ECC.generate") or cfull.endswith("ecdsa.SigningKey.generate"):
                    inferred = "ECDSA"
                elif "dsa.generate_private_key" in cfull or cfull.endswith("DSA.generate"):
                    inferred = "DSA"
                elif "dh.generate_parameters" in cfull:
                    inferred = "DH"
                elif "Ed25519PrivateKey" in cfull or "nacl.signing.SigningKey" in cfull:
                    inferred = "ED25519"
                elif "Ed448PrivateKey" in cfull:
                    inferred = "ED448"
                elif "X25519PrivateKey" in cfull or "nacl.public.PrivateKey" in cfull:
                    inferred = "X25519"
                elif "X448PrivateKey" in cfull:
                    inferred = "X448"
                if inferred:
                    for tgt in stmt.targets:
                        if isinstance(tgt, ast.Name):
                            var_key_alg[tgt.id] = inferred
                if cfull.endswith((".AES", ".AES128", ".AES256")) or cfull in ("AES", "AES128", "AES256"):
                    for tgt in stmt.targets:
                        if isinstance(tgt, ast.Name):
                            var_cipher_alg[tgt.id] = "AES"
                elif cfull.endswith(".TripleDES"):
                    for tgt in stmt.targets:
                        if isinstance(tgt, ast.Name):
                            var_cipher_alg[tgt.id] = "3DES"
                elif cfull.endswith(".ARC4"):
                    for tgt in stmt.targets:
                        if isinstance(tgt, ast.Name):
                            var_cipher_alg[tgt.id] = "RC4"
                elif cfull.endswith(".Blowfish"):
                    for tgt in stmt.targets:
                        if isinstance(tgt, ast.Name):
                            var_cipher_alg[tgt.id] = "BLOWFISH"
                elif cfull.endswith(".ECB"):
                    for tgt in stmt.targets:
                        if isinstance(tgt, ast.Name):
                            var_is_ecb.add(tgt.id)
            elif isinstance(stmt.value, ast.Attribute) and resolve_dotted(stmt.value).endswith(".MODE_ECB"):
                for tgt in stmt.targets:
                    if isinstance(tgt, ast.Name):
                        var_is_ecb.add(tgt.id)

    # 1. Inspect attribute/name references in expressions
    if has_crypto_imports:
        for node in ast.walk(tree):
            lineno = getattr(node, "lineno", 1)
            if isinstance(node, ast.Attribute):
                full = resolve_dotted(node)
                parts = full.split(".")
                if full.startswith("hashlib.") and parts[-1] in hashlib_funcs:
                    add("repo", hashlib_funcs[parts[-1]], lineno, f"Python ref {full}")
                elif full.startswith("tink.") and (parts[-2].endswith("_key_templates") or parts[-1].endswith("_template")):
                    # tink.aead.aead_key_templates.AES256_GCM, tink.jwt.jwt_hs256_template
                    for tok in expand_tink_template(parts[-1]):
                        add("repo", tok, lineno, f"Tink {full}")
                elif "hashes." in full and parts[-1] in crypto_hashes_cls:
                    add("repo", crypto_hashes_cls[parts[-1]], lineno, f"cryptography {full}")
                elif full.startswith(("cryptography.", "ec.")) and parts[-1] in ("SECP256R1", "SECP384R1", "SECP521R1", "SECP256K1"):
                    add("repo", parts[-1], lineno, f"Elliptic curve {full}")
                elif full.startswith(("cryptography.", "rsa.")) and parts[-1] in ("RSAPublicNumbers", "RSAPrivateNumbers", "RSAPrivateKey", "RSAPublicKey"):
                    add("repo", "RSA", lineno, f"cryptography RSA ({parts[-1]})")
                elif "mlkem." in full and parts[-1].startswith("MLKEM"):
                    m_k = re.search(r"MLKEM(512|768|1024)", parts[-1])
                    add("repo", f"ML-KEM-{m_k.group(1)}" if m_k else "ML-KEM", lineno, f"cryptography {full}")
                elif "mldsa." in full and parts[-1].startswith("MLDSA"):
                    add("repo", "ML-DSA-65", lineno, f"cryptography {full}")
                elif "slhdsa." in full and parts[-1].startswith("SLHDSA"):
                    add("repo", "SLH-DSA", lineno, f"cryptography {full}")
                elif full.startswith("passlib.hash.") and parts[-1] in passlib_scheme_map:
                    for tok in passlib_scheme_map[parts[-1]]:
                        add("repo", tok, lineno, f"passlib {full}")
                elif full.startswith("ecdsa.") and parts[-1] in ("NIST256p", "NIST384p", "NIST521p", "SECP256k1"):
                    add("repo", "ECDSA", lineno, f"ecdsa {full}")
                elif full.startswith("django.contrib.auth.hashers.") and parts[-1] in _DJANGO_HASHER_MAP:
                    for tok in _DJANGO_HASHER_MAP[parts[-1]]:
                        add("repo", tok, lineno, f"Django {full}")
            elif isinstance(node, ast.Name) and node.id in aliases:
                resolved = aliases[node.id]
                if resolved.startswith("hashlib."):
                    fn = resolved.split(".")[-1]
                    if fn in hashlib_funcs:
                        add("repo", hashlib_funcs[fn], lineno, f"Python ref {resolved}")
                elif resolved.startswith("passlib.hash."):
                    fn = resolved.split(".")[-1]
                    for tok in passlib_scheme_map.get(fn, ()):
                        add("repo", tok, lineno, f"passlib {resolved}")
                elif resolved.startswith("django.contrib.auth.hashers."):
                    fn = resolved.split(".")[-1]
                    for tok in _DJANGO_HASHER_MAP.get(fn, ()):
                        add("repo", tok, lineno, f"Django {resolved}")
                elif resolved.endswith(("Ed25519PrivateKey", "Ed25519PublicKey")):
                    add("repo", "ED25519", lineno, f"Python {resolved}")
                elif resolved.endswith(("Ed448PrivateKey", "Ed448PublicKey")):
                    add("repo", "ED448", lineno, f"Python {resolved}")
                elif resolved.endswith(("X25519PrivateKey", "X25519PublicKey")):
                    add("repo", "X25519", lineno, f"Python {resolved}")
                elif resolved.endswith(("X448PrivateKey", "X448PublicKey")):
                    add("repo", "X448", lineno, f"Python {resolved}")
                elif resolved.endswith(("RSAPrivateKey", "RSAPublicKey", "RSAPublicNumbers", "RSAPrivateNumbers")):
                    add("repo", "RSA", lineno, f"Python {resolved}")

    # 2. Explicit config dict bindings & Django BasePasswordHasher class definitions
    for node in ast.walk(tree):
        lineno = getattr(node, "lineno", 1)
        if isinstance(node, ast.ClassDef) and node.name in _DJANGO_HASHER_MAP:
            base_names = {resolve_dotted(b).split(".")[-1] for b in node.bases}
            if base_names & ({"BasePasswordHasher"} | set(_DJANGO_HASHER_MAP.keys())):
                for tok in _DJANGO_HASHER_MAP[node.name]:
                    add("repo", tok, lineno, f"Django hasher class {node.name}")
        if isinstance(node, ast.Dict):
            for k_n, v_n in zip(node.keys, node.values):
                ks = _ast_const_str(k_n)
                vs = _ast_const_str(v_n)
                if ks in ("scheme", "algorithm") and vs:
                    if re.match(r"^(XMSSMT|XMSS|HSS|LMS(?:_[A-Z0-9_]+)?)$", vs, re.I):
                        add("repo", vs.split("_")[0].upper(), lineno, f"Stateful HBS config {vs}")
                if has_crypto_imports and ks == "none" and isinstance(v_n, ast.Call):
                    cn = resolve_dotted(v_n.func)
                    if "NoneAlgorithm" in cn:
                        add("jwt", "JWT-NONE", lineno, "PyJWT NoneAlgorithm registration")
                if has_crypto_imports and ks in ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "ES256K", "HS256", "HS384", "HS512", "EdDSA") and isinstance(v_n, ast.Call):
                    add("jwt", ks, lineno, f"JWT algorithm registry {ks}")

    # 3. Call-site AST inspection
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        full = resolve_dotted(node.func)
        if not full:
            continue
        parts = full.split(".")
        lineno = getattr(node, "lineno", 1)

        # 3a. hashlib
        if full.startswith("hashlib."):
            fn = parts[-1]
            kw_map = {k.arg: k.value for k in node.keywords if k.arg}
            if fn in hashlib_funcs:
                add("repo", hashlib_funcs[fn], lineno, f"Python {full}()")
                if fn == "pbkdf2_hmac":
                    hnode = kw_map.get("hash_name") or (node.args[0] if node.args else None)
                    hname = _ast_const_str(hnode) or (var_str_const.get(hnode.id) if isinstance(hnode, ast.Name) else None)
                    if hname:
                        add("repo", hname, lineno, f"PBKDF2 digest {hname}")
            elif fn == "new":
                hnode = kw_map.get("name") or (node.args[0] if node.args else None)
                hname = _ast_const_str(hnode) or (var_str_const.get(hnode.id) if isinstance(hnode, ast.Name) else None)
                add("repo", hname if hname else "DYNAMIC-ALGO", lineno, f"Python hashlib.new({hname or '<dynamic>'})")
            elif fn == "file_digest":
                dnode = kw_map.get("digest") or (node.args[1] if len(node.args) >= 2 else None)
                dname = _ast_const_str(dnode) or (var_str_const.get(dnode.id) if isinstance(dnode, ast.Name) else None)
                if dname:
                    add("repo", dname, lineno, f"Python hashlib.file_digest({dname})")

        # 3b. hmac & cryptography.hazmat.primitives.hmac.HMAC
        elif full in ("hmac.new", "hmac.HMAC", "hmac.digest") or full.endswith("primitives.hmac.HMAC"):
            kw_map = {k.arg: k.value for k in node.keywords if k.arg}
            dnode = kw_map.get("digestmod") or kw_map.get("digest") or kw_map.get("algorithm") or (node.args[2] if len(node.args) >= 3 else (node.args[1] if full.endswith("primitives.hmac.HMAC") and len(node.args) >= 2 else None))
            dstr = _ast_const_str(dnode)
            if not dstr and dnode is not None:
                dn = resolve_dotted(dnode.func if isinstance(dnode, ast.Call) else dnode).split(".")[-1]
                dstr = hashlib_funcs.get(dn) or crypto_hashes_cls.get(dn)
            if dstr:
                norm_d = dstr.upper().replace("-", "")
                hmac_tok = f"HMAC-{norm_d}" if norm_d in ("SHA256", "SHA384", "SHA512") else "HMAC"
                add("repo", hmac_tok, lineno, f"Python {full}({dstr})")
                add("repo", dstr, lineno, f"HMAC digest {dstr}")
            else:
                add("repo", "HMAC", lineno, f"Python {full}()")

        # 3c. PyJWT / python-jose / authlib
        elif full.startswith("authlib.jose.") or (parts[-1] in ("serialize_compact", "deserialize_compact", "encode", "decode") and "authlib" in full.lower()):
            for arg in node.args:
                if isinstance(arg, ast.Dict):
                    emit_jws_or_jwe_dict(arg, lineno)
            for kw in node.keywords:
                if isinstance(kw.value, ast.Dict):
                    emit_jws_or_jwe_dict(kw.value, lineno)
        elif full.endswith(("jwt.encode", "jwt.decode")) or (parts[-1] in ("encode", "decode") and "jwt" in full.lower()):
            kw_map = {k.arg: k.value for k in node.keywords if k.arg}
            alg_node = kw_map.get("algorithm") or kw_map.get("algorithms")
            if alg_node is None and parts[-1] == "encode" and len(node.args) >= 3:
                alg_node = node.args[2]
            # authlib jwt.encode({"alg": "RS256"}, payload, key)
            if alg_node is None and node.args and isinstance(node.args[0], ast.Dict) and any("authlib" in m for m in imported_mods):
                emit_jws_or_jwe_dict(node.args[0], lineno)
            elif alg_node is not None:
                sval = _ast_const_str(alg_node)
                if sval:
                    add("jwt", "JWT-NONE" if sval.lower() == "none" else sval, lineno, f"JWT {parts[-1]} algorithm={sval}")
                elif isinstance(alg_node, (ast.List, ast.Tuple, ast.Set)):
                    any_lit = False
                    for elt in alg_node.elts:
                        es = _ast_const_str(elt)
                        if es:
                            any_lit = True
                            add("jwt", "JWT-NONE" if es.lower() == "none" else es, lineno, f"JWT {parts[-1]} algorithms=[{es}]")
                    if not any_lit:
                        add("jwt", "DYNAMIC-ALGO", lineno, f"JWT {parts[-1]} dynamic algorithms list")
                else:
                    add("jwt", "DYNAMIC-ALGO", lineno, f"JWT {parts[-1]} runtime-variable algorithm")
            elif parts[-1] == "encode":
                add("jwt", "HS256", lineno, "JWT encode default HS256")
        elif parts[-1] == "RSAAlgorithm":
            add("repo", "RSA", lineno, f"PyJWT {full}()")

        # 3d. cryptography Cipher(algorithm, mode) — also resolves variable-bound alg/mode
        elif full.endswith(".Cipher") or full == "cryptography.hazmat.primitives.ciphers.Cipher":
            alg_arg = node.args[0] if node.args else None
            mode_arg = node.args[1] if len(node.args) >= 2 else None
            kw_map = {k.arg: k.value for k in node.keywords if k.arg}
            alg_arg = alg_arg or kw_map.get("algorithm")
            mode_arg = mode_arg or kw_map.get("mode")
            alg_name = resolve_dotted(alg_arg.func) if isinstance(alg_arg, ast.Call) else (var_cipher_alg.get(alg_arg.id, "") if isinstance(alg_arg, ast.Name) else "")
            mode_name = resolve_dotted(mode_arg.func) if isinstance(mode_arg, ast.Call) else ("ECB" if isinstance(mode_arg, ast.Name) and mode_arg.id in var_is_ecb else "")
            if alg_name.endswith((".AES", ".AES128", ".AES256")) or alg_name in ("AES", "AES128", "AES256"):
                if mode_name.endswith(".ECB") or mode_name == "ECB":
                    add("repo", "AES-ECB", lineno, "cryptography Cipher(AES, ECB)")
                else:
                    add("repo", "AES-256-CBC" if mode_name.endswith(".CBC") else "AES-256-GCM", lineno, f"cryptography Cipher(AES, {mode_name or 'mode'})")
            elif alg_name.endswith(".TripleDES") or alg_name == "3DES":
                add("repo", "3DES", lineno, "cryptography Cipher(TripleDES)")
            elif alg_name.endswith(".ARC4") or alg_name == "RC4":
                add("repo", "RC4", lineno, "cryptography Cipher(ARC4)")
            elif alg_name.endswith(".Blowfish") or alg_name == "BLOWFISH":
                add("repo", "BLOWFISH", lineno, "cryptography Cipher(Blowfish)")
            elif alg_name.endswith(".ChaCha20"):
                add("repo", "CHACHA20-POLY1305", lineno, "cryptography Cipher(ChaCha20)")

        # 3e. PyCryptodome (Crypto.* / Cryptodome.*)
        elif full.startswith(("Crypto.", "Cryptodome.")):
            if full.endswith("AES.new"):
                is_ecb = (
                    any("MODE_ECB" in resolve_dotted(a) or (isinstance(a, ast.Name) and a.id in var_is_ecb) for a in node.args)
                    or any("MODE_ECB" in resolve_dotted(k.value) or (isinstance(k.value, ast.Name) and k.value.id in var_is_ecb) for k in node.keywords)
                )
                add("repo", "AES-ECB" if is_ecb else "AES-256-GCM", lineno, f"PyCryptodome {full}")
            elif full.endswith("DES3.new"):
                add("repo", "3DES", lineno, f"PyCryptodome {full}")
            elif full.endswith("DES.new"):
                add("repo", "DES", lineno, f"PyCryptodome {full}")
            elif full.endswith("ARC4.new"):
                add("repo", "RC4", lineno, f"PyCryptodome {full}")
            elif full.endswith("ARC2.new"):
                add("repo", "RC2", lineno, f"PyCryptodome {full}")
            elif full.endswith("Blowfish.new"):
                add("repo", "BLOWFISH", lineno, f"PyCryptodome {full}")
            elif full.endswith(("ChaCha20_Poly1305.new", "ChaCha20.new")):
                add("repo", "CHACHA20-POLY1305", lineno, f"PyCryptodome {full}")
            elif full.endswith(("MD5.new", "MD4.new")):
                add("repo", "MD4" if "MD4" in full else "MD5", lineno, f"PyCryptodome {full}")
            elif full.endswith("SHA1.new"):
                add("repo", "SHA-1", lineno, f"PyCryptodome {full}")
            elif full.endswith(("SHA224.new", "SHA256.new", "SHA384.new", "SHA512.new")):
                add("repo", "SHA-256", lineno, f"PyCryptodome {full}")
            elif full.endswith(("SHA3_224.new", "SHA3_256.new", "SHA3_384.new", "SHA3_512.new", "SHAKE128.new", "SHAKE256.new")):
                add("repo", "SHA3-256", lineno, f"PyCryptodome {full}")
            elif full.endswith("BLAKE2b.new"):
                add("repo", "BLAKE2B", lineno, f"PyCryptodome {full}")
            elif full.endswith("BLAKE2s.new"):
                add("repo", "BLAKE2S", lineno, f"PyCryptodome {full}")
            elif full.endswith("HMAC.new"):
                add("repo", "HMAC", lineno, f"PyCryptodome {full}")
                kw_map = {k.arg: k.value for k in node.keywords if k.arg}
                dm = kw_map.get("digestmod") or (node.args[2] if len(node.args) >= 3 else None)
                if dm is not None:
                    dn = resolve_dotted(dm).split(".")[-1]
                    if dn in ("MD5", "MD4", "SHA1", "SHA224", "SHA256", "SHA384", "SHA512", "SHA3_224", "SHA3_256", "SHA3_384", "SHA3_512", "BLAKE2b", "BLAKE2s"):
                        add("repo", dn.replace("_", "-"), lineno, f"PyCryptodome HMAC digest {dn}")
            elif full.endswith(("KDF.PBKDF2", "KDF.HKDF", "KDF.scrypt", "KDF.bcrypt")):
                add("repo", parts[-1].upper(), lineno, f"PyCryptodome {full}")
                for kw in node.keywords:
                    if kw.arg in ("hmac_hash_module", "hashmod"):
                        dn = resolve_dotted(kw.value).split(".")[-1]
                        if dn in ("MD5", "SHA1", "SHA224", "SHA256", "SHA384", "SHA512", "SHA3_256", "SHA3_512"):
                            add("repo", dn.replace("_", "-"), lineno, f"PyCryptodome KDF hash {dn}")
            elif full.endswith(("RSA.generate", "RSA.import_key", "RSA.construct")):
                ks = _ast_const_int(node.args[0]) if (full.endswith("RSA.generate") and node.args) else None
                add("repo", f"RSA-{ks}" if ks else "RSA", lineno, f"PyCryptodome {full}")
            elif full.endswith(("DSA.generate", "DSA.import_key", "DSA.construct")):
                add("repo", "DSA", lineno, f"PyCryptodome {full}")
            elif full.endswith(("ECC.generate", "ECC.import_key", "ECC.construct")):
                kw_map = {k.arg: k.value for k in node.keywords if k.arg}
                cs = _ast_const_str(kw_map.get("curve") or (node.args[0] if full.endswith("ECC.generate") and node.args else None))
                add("repo", cs if cs else "ECDSA", lineno, f"PyCryptodome {full}({cs or ''})")
            elif full.endswith("eddsa.new"):
                add("repo", "ED25519", lineno, "PyCryptodome eddsa.new")
            elif full.endswith("PKCS1_OAEP.new"):
                add("repo", "RSA-OAEP", lineno, "PyCryptodome PKCS1_OAEP")
            elif full.endswith("pss.new"):
                add("repo", "RSA-PSS", lineno, "PyCryptodome PSS")
            elif full.endswith(("PKCS1_v1_5.new", "pkcs1_15.new")):
                add("repo", "RSA", lineno, f"PyCryptodome {full}")
            elif full.endswith("DSS.new"):
                add("repo", "ECDSA", lineno, "PyCryptodome DSS.new")

        # 3f. cryptography, PyNaCl, passlib, ecdsa, rsa, blake3, oqs, bcrypt, argon2, stateful-HBS
        elif "rsa.generate_private_key" in full:
            kw_map = {k.arg: k.value for k in node.keywords if k.arg}
            ks_node = kw_map.get("key_size") or (node.args[1] if len(node.args) >= 2 else None)
            ks = _ast_const_int(ks_node)
            add("repo", f"RSA-{ks}" if ks else "RSA", lineno, f"Python RSA keygen ({ks or 'dynamic'})")
        elif full in ("rsa.newkeys", "rsa.sign", "rsa.verify", "rsa.encrypt", "rsa.decrypt"):
            add("repo", "RSA", lineno, f"Python {full}")
            if full == "rsa.sign" and len(node.args) >= 3:
                hs = _ast_const_str(node.args[2])
                if hs:
                    add("repo", hs, lineno, f"Python rsa.sign hash {hs}")
        elif "dsa.generate_private_key" in full:
            add("repo", "DSA", lineno, f"Python DSA keygen ({full})")
        elif "ec.generate_private_key" in full:
            curve_tok = "ECDSA"
            if node.args:
                an = resolve_dotted(node.args[0].func if isinstance(node.args[0], ast.Call) else node.args[0]).split(".")[-1]
                if an in ("SECP256R1", "SECP384R1", "SECP521R1", "SECP256K1"):
                    curve_tok = an
            add("repo", curve_tok, lineno, f"cryptography EC keygen ({curve_tok})")
        elif full.startswith("ecdsa."):
            if "ECDH" in full:
                add("repo", "ECDH", lineno, f"Python {full}")
            elif any(x in full for x in ("SigningKey", "VerifyingKey")):
                add("repo", "ECDSA", lineno, f"Python {full}")
        elif full.endswith(".ECDH") and has_crypto_imports:
            add("repo", "ECDH", lineno, "cryptography ec.ECDH()")
        elif full.endswith(".ECDSA") and has_crypto_imports:
            add("repo", "ECDSA", lineno, "cryptography ec.ECDSA()")
        elif "dh.generate_parameters" in full:
            add("repo", "DH", lineno, f"Python DH parameters ({full})")
        elif any(x in full for x in ("Ed25519PrivateKey", "Ed25519PublicKey", "nacl.signing.SigningKey", "nacl.signing.VerifyKey", "nacl.bindings.crypto_sign")):
            add("repo", "ED25519", lineno, f"Python {full}")
        elif any(x in full for x in ("Ed448PrivateKey", "Ed448PublicKey")):
            add("repo", "ED448", lineno, f"Python {full}")
        elif any(x in full for x in ("X25519PrivateKey", "X25519PublicKey", "nacl.public.PrivateKey", "nacl.public.PublicKey", "nacl.public.Box", "nacl.public.SealedBox", "nacl.bindings.crypto_scalarmult", "nacl.bindings.crypto_kx", "nacl.bindings.crypto_box")):
            add("repo", "X25519", lineno, f"Python {full}")
        elif any(x in full for x in ("X448PrivateKey", "X448PublicKey")):
            add("repo", "X448", lineno, f"Python {full}")
        elif "nacl.bindings.crypto_aead_" in full:
            if "aes256gcm" in full:
                add("repo", "AES-256-GCM", lineno, f"PyNaCl {full}")
            elif "chacha20poly1305" in full:
                add("repo", "CHACHA20-POLY1305", lineno, f"PyNaCl {full}")
        elif full.startswith("nacl.hash."):
            if "sha256" in full or "sha512" in full:
                add("repo", "SHA-256", lineno, f"PyNaCl {full}")
            elif "blake2b" in full:
                add("repo", "BLAKE2B", lineno, f"PyNaCl {full}")
        elif full.startswith("nacl.pwhash.") or "nacl.bindings.crypto_pwhash" in full:
            add("repo", "ARGON2", lineno, f"PyNaCl {full}")
        elif "nacl.bindings.crypto_generichash" in full:
            add("repo", "BLAKE2B", lineno, f"PyNaCl {full}")
        elif full.startswith("blake3."):
            add("repo", "BLAKE3", lineno, f"Python {full}")
        elif full.endswith(("SECP256R1", "SECP384R1", "SECP521R1", "SECP256K1")) and has_crypto_imports:
            add("repo", parts[-1], lineno, f"Elliptic curve {parts[-1]}")
        elif "hashes." in full and parts[-1] in crypto_hashes_cls:
            add("repo", crypto_hashes_cls[parts[-1]], lineno, f"cryptography hashes.{parts[-1]}()")
        elif full.endswith(("padding.OAEP", ".OAEP")) and has_crypto_imports:
            add("repo", "RSA-OAEP", lineno, "RSA-OAEP")
        elif full.endswith(("padding.PSS", ".PSS")) and has_crypto_imports:
            add("repo", "RSA-PSS", lineno, "RSA-PSS")
        elif full.endswith(("padding.PKCS1v15", ".PKCS1v15")) and has_crypto_imports:
            add("repo", "RSA", lineno, "RSA PKCS1v15")
        elif any(x in full for x in ("AESGCM", "AESSIV", "AESCCM", "AESOCB3", "AESGCMSIV")) and has_crypto_imports:
            add("repo", "AES-256-GCM", lineno, f"AES AEAD ({full})")
        elif "ChaCha20Poly1305" in full and has_crypto_imports:
            add("repo", "CHACHA20-POLY1305", lineno, "ChaCha20-Poly1305 AEAD")
        elif "Fernet" in full and has_crypto_imports:
            add("repo", "AES-128-CBC", lineno, "cryptography.fernet (AES-128-CBC)")
        elif has_crypto_imports and full.endswith((".TripleDES", ".algorithms.TripleDES")):
            add("repo", "3DES", lineno, f"cryptography {full}")
        elif has_crypto_imports and full.endswith((".ARC4", ".algorithms.ARC4")):
            add("repo", "RC4", lineno, f"cryptography {full}")
        elif has_crypto_imports and full.endswith((".Blowfish", ".algorithms.Blowfish")):
            add("repo", "BLOWFISH", lineno, f"cryptography {full}")
        elif has_crypto_imports and full.endswith((".algorithms.ChaCha20",)):
            add("repo", "CHACHA20-POLY1305", lineno, f"cryptography {full}")
        elif has_crypto_imports and full.endswith((".algorithms.AES", ".algorithms.AES128", ".algorithms.AES256")):
            add("repo", "AES-256", lineno, f"cryptography {full}", {"hint": "modeless_aes"})
        elif full.startswith("django.contrib.auth.hashers.") and parts[-1] in _DJANGO_HASHER_MAP:
            for tok in _DJANGO_HASHER_MAP[parts[-1]]:
                add("repo", tok, lineno, f"Django {full}()")
        elif "bcrypt.hashpw" in full or "bcrypt.gensalt" in full or "bcrypt.kdf" in full or "bcrypt.checkpw" in full:
            add("repo", "BCRYPT", lineno, f"Python {full}")
        elif (
            full.endswith(("argon2.PasswordHasher", "Argon2id"))
            or "argon2.low_level" in full
            or (parts[-1] == "PasswordHasher" and any(m.startswith("argon2") for m in imported_mods))
        ):
            add("repo", "ARGON2", lineno, f"Python {full}")
        elif full.endswith(("HKDF", "HKDFExpand")) and has_crypto_imports:
            add("repo", "HKDF", lineno, "Python HKDF")
        elif full.endswith("PBKDF2HMAC") and has_crypto_imports:
            add("repo", "PBKDF2", lineno, "Python PBKDF2HMAC")
        elif full.endswith(".Scrypt") and has_crypto_imports:
            add("repo", "SCRYPT", lineno, "Python Scrypt")
        elif full.endswith("CryptContext") and ("passlib" in full.lower() or any(m.startswith("passlib") for m in imported_mods)):
            kw_map = {k.arg: k.value for k in node.keywords if k.arg}
            sch_node = kw_map.get("schemes") or (node.args[0] if node.args else None)
            if isinstance(sch_node, (ast.List, ast.Tuple, ast.Set)):
                for elt in sch_node.elts:
                    es = _ast_const_str(elt)
                    if es and es.lower() in passlib_scheme_map:
                        for tok in passlib_scheme_map[es.lower()]:
                            add("repo", tok, lineno, f"passlib CryptContext({es})")
        elif parts[-1] == "set_ecdh_curve" and node.args:
            s_arg = _ast_const_str(node.args[0])
            if s_arg:
                grp = expand_tls_group(s_arg) or "ECDH"
                add("repo", grp, lineno, f"Python SSLContext.set_ecdh_curve({s_arg})")
            else:
                add("repo", "DYNAMIC-ALGO", lineno, "Python SSLContext.set_ecdh_curve(<dynamic>)")
        elif parts[-1] == "set_ciphers" and node.args:
            s_arg = _ast_const_str(node.args[0])
            if s_arg:
                expanded = []
                for suite in re.split(r"[:,\s]+", s_arg):
                    expanded.extend(expand_tls_cipher_suite(suite))
                for tok in (expanded or [s_arg]):
                    add("repo", tok, lineno, f"Python SSLContext.set_ciphers({s_arg})")
            else:
                add("repo", "DYNAMIC-ALGO", lineno, "Python SSLContext.set_ciphers(<dynamic>)")
        elif len(parts) == 2 and parts[0] in var_key_alg and parts[1] in ("sign", "verify", "exchange", "encrypt", "decrypt"):
            add("repo", var_key_alg[parts[0]], lineno, f"Key operation {parts[0]}.{parts[1]}()")
        elif full.endswith(("KeyEncapsulation", "Signature", "StatefulSignature")) and "oqs" in full.lower():
            kw_map = {k.arg: k.value for k in node.keywords if k.arg}
            anode = kw_map.get("alg_name") or kw_map.get("kemalg") or kw_map.get("sigalg") or (node.args[0] if node.args else None)
            alg_s = _ast_const_str(anode) or (var_str_const.get(anode.id) if isinstance(anode, ast.Name) else None)
            add("repo", alg_s if alg_s else "DYNAMIC-ALGO", lineno, f"liboqs {alg_s or '<dynamic>'}")
        elif full.startswith(("pyhss.", "lms.", "hss.", "xmss.", "hss_lms.", "hashsigs.")) or (
            has_crypto_imports and parts[-1] in (
                "LMSPrivateKey", "LMSPublicKey", "HSSPrivateKey", "HSSPublicKey",
                "XMSSPrivateKey", "XMSSPublicKey", "XMSSMTPrivateKey", "XMSSMTPublicKey",
            )
        ):
            add("repo", "LMS", lineno, f"Stateful HBS {full}")

    targets: dict[int, str] = {}
    nodes = list(ast.walk(tree)) if _PY_ASSET_HINT.search(src) else []
    for stmt in nodes:
        if isinstance(stmt, (ast.Assign, ast.AnnAssign)) and stmt.value is not None:
            tgt = stmt.targets[0] if isinstance(stmt, ast.Assign) else stmt.target
            for sub in ast.walk(stmt.value):
                if isinstance(sub, ast.Call):
                    targets[id(sub)] = _ast_dotted_name(tgt)
        elif isinstance(stmt, ast.Call):
            for kw in stmt.keywords:
                if kw.arg and isinstance(kw.value, ast.Call):
                    targets[id(kw.value)] = kw.arg
    hits: list[AssetHit] = []
    for call in nodes:
        if not isinstance(call, ast.Call):
            continue
        full = resolve_dotted(call.func)
        method = call.func.attr if isinstance(call.func, ast.Attribute) else ""
        recv = _ast_dotted_name(call.func.value) if isinstance(call.func, ast.Attribute) else ""
        for kind, label, ev in python_assets(full, method, {k.arg for k in call.keywords if k.arg}, len(call.args), targets.get(id(call), ""), imported_mods, recv):
            hits.append((call.lineno, call.col_offset, kind, label, ev))
    add_assets(findings, rel, hits)

    return finalize_file_findings(findings)


# =============================================================================
# 2. ACTIVE INFRASTRUCTURE / CONFIG / SHELL / JSON / ZONE SCANNER
# =============================================================================

_SHELL_SKIP_CMDS: frozenset[str] = frozenset({
    "echo", "printf", "logger", "cat", "log", "log_info", "log_warn", "log_error",
    "info", "warn", "error", "debug", "die", "msg", "notice", "print", "puts",
    "true", "false", ":", "export", "local", "readonly", "declare", "typeset",
    "set", "unset", "return", "exit", "cd", "mkdir", "rm", "cp", "mv", "chmod",
    "chown", "ls", "grep", "egrep", "fgrep", "rg", "sed", "awk", "tr", "cut",
    "head", "tail", "wc", "sort", "uniq", "tee", "test", "[", "[[",
})

_SHELL_CRYPTO_CMDS: frozenset[str] = frozenset({
    "openssl", "ssh-keygen", "ssh", "scp", "sftp", "keytool", "curl", "gpg", "gpg2",
})


def _expand_sigalg_token(tok: str) -> list[str]:
    """Expand an OpenSSL/TLS/cert-manager signature algorithm token into canonical algorithm tokens."""
    s = tok.strip().strip("'\"")
    if not s or s.startswith(("!", "-")):
        return []
    u = s.lstrip("+*?").upper()
    if not u:
        return []
    out: list[str] = []

    def add_tok(t: str) -> None:
        if t not in out:
            out.append(t)

    # Pure PQC / Edwards signatures (no separate hash family per spec)
    if re.search(r"ML[-_]?DSA|DILITHIUM", u):
        add_tok(u)
        return out
    if re.search(r"SLH[-_]?DSA|SPHINCS", u):
        add_tok("SLH-DSA")
        return out
    if "ED25519" in u:
        add_tok("ED25519")
        return out
    if "ED448" in u:
        add_tok("ED448")
        return out

    # Key/signature family
    if "ECDSA" in u:
        add_tok("ECDSA")
    elif "RSA" in u or "PSS" in u:
        add_tok("RSA-PSS" if "PSS" in u else "RSA")
    elif re.search(r"\bDSA\b|WITHDSA", u):
        add_tok("DSA")

    # Digest component
    if re.search(r"SHA3[-_]?224|SHA3[-_]?256|SHA3[-_]?384|SHA3[-_]?512", u):
        add_tok("SHA3-256")
    elif "SHA512" in u or "SHA-512" in u:
        add_tok("SHA-512")
    elif "SHA384" in u or "SHA-384" in u:
        add_tok("SHA-384")
    elif "SHA256" in u or "SHA-256" in u:
        add_tok("SHA-256")
    elif "SHA224" in u or "SHA-224" in u:
        add_tok("SHA-224")
    elif "SHA1" in u or "SHA-1" in u:
        add_tok("SHA-1")
    elif "MD5" in u:
        add_tok("MD5")

    return out or [u]


def _split_shell_segments(line: str) -> list[str]:
    """Split a shell line on ;, &&, ||, | outside single/double quotes."""
    segs: list[str] = []
    buf: list[str] = []
    in_sq = False
    in_dq = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if in_sq:
            buf.append(ch)
            if ch == "'":
                in_sq = False
            i += 1
            continue
        if in_dq:
            buf.append(ch)
            if ch == "\\" and i + 1 < n:
                buf.append(line[i + 1])
                i += 2
                continue
            if ch == '"':
                in_dq = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            buf.append(ch)
            buf.append(line[i + 1])
            i += 2
            continue
        if ch == "'":
            in_sq = True
            buf.append(ch)
            i += 1
            continue
        if ch == '"':
            in_dq = True
            buf.append(ch)
            i += 1
            continue
        if ch == ";":
            s = "".join(buf).strip()
            if s:
                segs.append(s)
            buf = []
            i += 1
            continue
        if ch in ("&", "|"):
            if i + 1 < n and line[i + 1] == ch:
                s = "".join(buf).strip()
                if s:
                    segs.append(s)
                buf = []
                i += 2
                continue
            if ch == "|":
                s = "".join(buf).strip()
                if s:
                    segs.append(s)
                buf = []
                i += 1
                continue
        buf.append(ch)
        i += 1
    s = "".join(buf).strip()
    if s:
        segs.append(s)
    return segs


def _extract_shell_cmd_verb(segment: str) -> tuple[str, str]:
    """Return (command_basename, remaining_segment) after stripping shell wrappers/env assignments."""
    tokens = segment.split()
    idx = 0
    control_kw = {"if", "then", "elif", "else", "do", "while", "until", "time", "!", "command", "exec"}
    while idx < len(tokens):
        t = tokens[idx]
        if t in control_kw:
            idx += 1
            continue
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", t):
            idx += 1
            continue
        if t in ("sudo", "env", "nice", "nohup"):
            idx += 1
            while idx < len(tokens) and tokens[idx].startswith("-"):
                flag = tokens[idx]
                idx += 1
                if flag in ("-n", "-u", "-g", "-C") and idx < len(tokens):
                    idx += 1
            continue
        break
    if idx >= len(tokens):
        return "", ""
    first = tokens[idx].strip("'\"")
    # Recognize $OPENSSL / ${OPENSSL} style wrappers
    norm_var = re.sub(r"^\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?$", r"\1", first).lower()
    if norm_var in ("openssl", "ssh_keygen", "keytool"):
        cmd = "ssh-keygen" if norm_var == "ssh_keygen" else norm_var
    else:
        cmd = os.path.basename(first).lower()
    return cmd, " ".join(tokens[idx:])


def _scan_shell_script(src: str, rel: str) -> list[CryptoFinding]:
    """Scan active executable crypto commands in .sh/.bash/.zsh scripts while suppressing echo/printf/logger/heredoc prose."""
    findings: list[CryptoFinding] = []
    seen: set[tuple[int, str, str]] = set()
    raw_lines = src.splitlines()

    # Join backslash-continued lines and skip heredoc bodies (<<EOF ... EOF)
    active_lines: list[tuple[int, str]] = []
    heredoc_end: str | None = None
    heredoc_strip_tabs = False
    cur_buf: list[str] = []
    cur_start = 0

    for lineno, raw in enumerate(raw_lines, 1):
        if heredoc_end is not None:
            chk = raw.lstrip("\t") if heredoc_strip_tabs else raw
            if chk.strip() == heredoc_end:
                heredoc_end = None
            continue

        stripped_comment = _strip_hash_comments(raw)[0] if raw else ""
        s = stripped_comment.strip()
        if not s:
            if cur_buf:
                active_lines.append((cur_start, " ".join(cur_buf)))
                cur_buf = []
            continue

        # Detect heredoc start (ignore <<< here-strings)
        m_hd = re.search(r"(?<!<)<<(?!<)(-?)\s*(?:'([^']+)'|\"([^\"]+)\"|\\?([A-Za-z_][A-Za-z0-9_-]*))", stripped_comment)
        if m_hd:
            heredoc_strip_tabs = m_hd.group(1) == "-"
            heredoc_end = m_hd.group(2) or m_hd.group(3) or m_hd.group(4)

        if not cur_buf:
            cur_start = lineno
        if s.endswith("\\"):
            cur_buf.append(s[:-1].rstrip())
        else:
            cur_buf.append(s)
            active_lines.append((cur_start, " ".join(cur_buf)))
            cur_buf = []

    if cur_buf:
        active_lines.append((cur_start, " ".join(cur_buf)))

    for lineno, line in active_lines:
        for seg in _split_shell_segments(line):
            cmd, cmdline = _extract_shell_cmd_verb(seg)
            if not cmd or cmd in _SHELL_SKIP_CMDS or cmd not in _SHELL_CRYPTO_CMDS:
                continue

            if cmd == "ssh-keygen":
                for m in re.finditer(r"""-t\s+['"]?(ed25519(?:-sk)?|rsa|ecdsa(?:-sk)?|dsa)['"]?\b""", cmdline, re.I):
                    _emit(findings, seen, rel, lineno, "ssh-key", m.group(1).replace("-sk", ""), f"ssh-keygen -t {m.group(1)}")

            elif cmd in ("ssh", "scp", "sftp"):
                for m in re.finditer(
                    r"""-o\s+['"]?(KexAlgorithms|HostKeyAlgorithms|PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes|Ciphers|MACs)=([^\s'"]+)['"]?""",
                    cmdline,
                    re.I,
                ):
                    dname, val = m.group(1).lower(), m.group(2)
                    for tok in val.split(","):
                        rt = tok.strip()
                        if not rt or rt.startswith("-"):
                            continue
                        t = rt.lstrip("+^")
                        if not t:
                            continue
                        _emit(findings, seen, rel, lineno, "ssh-key", t, f"ssh -o {dname}={t}")
                        if dname == "macs" and re.search(r"sha2-(?:256|512)", t, re.I):
                            _emit(findings, seen, rel, lineno, "ssh-key", "SHA-512" if "512" in t else "SHA-256", f"ssh -o MAC hash {t}")
                for m in re.finditer(r"""(?:^|\s)-c\s+['"]?([A-Za-z0-9@._,-]+)['"]?""", cmdline):
                    for tok in m.group(1).split(","):
                        _emit(findings, seen, rel, lineno, "ssh-key", tok.strip(), f"ssh -c {tok}")
                for m in re.finditer(r"""(?:^|\s)-m\s+['"]?([A-Za-z0-9@._,-]+)['"]?""", cmdline):
                    for tok in m.group(1).split(","):
                        t = tok.strip()
                        _emit(findings, seen, rel, lineno, "ssh-key", t, f"ssh -m {t}")
                        if re.search(r"sha2-(?:256|512)", t, re.I):
                            _emit(findings, seen, rel, lineno, "ssh-key", "SHA-512" if "512" in t else "SHA-256", f"ssh -m MAC hash {t}")

            elif cmd == "openssl":
                sub_parts = cmdline.split()
                sub = sub_parts[1].lower() if len(sub_parts) >= 2 else ""
                if sub == "genpkey":
                    for m in re.finditer(r"""-algorithm\s+['"]?([A-Za-z0-9_-]+)['"]?""", cmdline, re.I):
                        _emit(findings, seen, rel, lineno, "repo", m.group(1), f"openssl genpkey {m.group(1)}")
                    for m in re.finditer(r"""ec_paramgen_curve:([A-Za-z0-9_-]+)""", cmdline, re.I):
                        _emit(findings, seen, rel, lineno, "repo", m.group(1), f"openssl genpkey curve {m.group(1)}")
                elif sub == "genrsa":
                    _emit(findings, seen, rel, lineno, "repo", "RSA", "openssl genrsa")
                elif sub == "gendsa":
                    _emit(findings, seen, rel, lineno, "repo", "DSA", "openssl gendsa")
                elif sub == "dhparam":
                    _emit(findings, seen, rel, lineno, "repo", "DH", "openssl dhparam")
                elif sub == "ecparam":
                    for m in re.finditer(r"""-name\s+['"]?([A-Za-z0-9_-]+)['"]?""", cmdline, re.I):
                        _emit(findings, seen, rel, lineno, "repo", m.group(1), f"openssl ecparam {m.group(1)}")
                elif sub == "req":
                    for m in re.finditer(
                        r"""-newkey\s+['"]?(rsa:(\d{3,4})|ec:[^\s'"]+|dsa:[^\s'"]+|ed25519|ed448|x25519|x448|mldsa(?:44|65|87)|ml-dsa-(?:44|65|87)|ml-kem-(?:512|768|1024)|mlkem(?:512|768|1024)|slh-dsa-[A-Za-z0-9-]+|slhdsa[A-Za-z0-9_-]+)['"]?""",
                        cmdline,
                        re.I,
                    ):
                        nk = m.group(1)
                        if nk.lower().startswith("rsa:"):
                            _emit(findings, seen, rel, lineno, "repo", f"RSA-{m.group(2)}", f"openssl req {nk}")
                        elif nk.lower().startswith("ec:"):
                            _emit(findings, seen, rel, lineno, "repo", "ECDSA", f"openssl req {nk}")
                        elif nk.lower().startswith("dsa:"):
                            _emit(findings, seen, rel, lineno, "repo", "DSA", f"openssl req {nk}")
                        else:
                            _emit(findings, seen, rel, lineno, "repo", nk, f"openssl req {nk}")
                    for m in re.finditer(r"\s-(sha224|sha256|sha384|sha512|sha3-224|sha3-256|sha3-384|sha3-512|sha1|md5)\b", cmdline, re.I):
                        _emit(findings, seen, rel, lineno, "repo", m.group(1), f"openssl req -{m.group(1)}")
                elif sub == "dgst":
                    digests_seen: list[str] = []
                    for m in re.finditer(
                        r"\s-(sha224|sha256|sha384|sha512|sha512-224|sha512-256|sha3-224|sha3-256|sha3-384|sha3-512|shake128|shake256|blake2b512|blake2s256|sha1|md5|md4)\b",
                        cmdline,
                        re.I,
                    ):
                        d = m.group(1)
                        digests_seen.append(d.lower())
                        _emit(findings, seen, rel, lineno, "repo", d, f"openssl dgst -{d}")
                    if re.search(r"\s-hmac\b", cmdline, re.I):
                        if not any(d in ("sha1", "md5", "md4") for d in digests_seen):
                            _emit(findings, seen, rel, lineno, "repo", "HMAC", "openssl dgst -hmac")
                elif sub in ("sha224", "sha256", "sha384", "sha512", "sha3-256", "sha3-384", "sha3-512", "sha1", "md5"):
                    _emit(findings, seen, rel, lineno, "repo", sub, f"openssl {sub}")
                elif sub == "kdf":
                    for m in re.finditer(r"""\b(HKDF|PBKDF2|SCRYPT|ARGON2ID|ARGON2I|ARGON2D|ARGON2)\b""", cmdline, re.I):
                        _emit(findings, seen, rel, lineno, "repo", m.group(1), f"openssl kdf {m.group(1)}")
                    for m in re.finditer(r"""-kdfopt\s+['"]?digest:([A-Za-z0-9_-]+)['"]?""", cmdline, re.I):
                        _emit(findings, seen, rel, lineno, "repo", m.group(1), f"openssl kdf digest:{m.group(1)}")
                    for m in re.finditer(r"""-kdfopt\s+['"]?mac:(HMAC)['"]?""", cmdline, re.I):
                        _emit(findings, seen, rel, lineno, "repo", "HMAC", "openssl kdf mac:HMAC")
                elif sub == "mac":
                    d_hit = re.search(r"""(?:-digest|-macopt\s+['"]?digest:)\s*['"]?([A-Za-z0-9_-]+)['"]?""", cmdline, re.I)
                    d_low = d_hit.group(1).lower() if d_hit else ""
                    if d_hit:
                        _emit(findings, seen, rel, lineno, "repo", d_hit.group(1), f"openssl mac digest {d_hit.group(1)}")
                    if re.search(r"\bHMAC\b", cmdline, re.I) and d_low not in ("sha1", "sha-1", "md5", "md4"):
                        _emit(findings, seen, rel, lineno, "repo", "HMAC", "openssl mac HMAC")
                elif sub == "enc":
                    for m in re.finditer(
                        r"\s-(aes-(?:128|192|256)-(?:cbc|gcm|ctr|cfb|cfb128|ofb|ecb|xts)|chacha20(?:-poly1305)?|des-ede3(?:-(?:cbc|ecb|cfb|ofb))?|des-ede(?:-cbc)?|des3|des(?:-(?:cbc|ecb|cfb|ofb))?|rc4(?:-40)?|rc2(?:-(?:cbc|ecb|cfb|ofb|40-cbc))?|bf(?:-(?:cbc|ecb|cfb|ofb))?|blowfish)\b",
                        cmdline,
                        re.I,
                    ):
                        _emit(findings, seen, rel, lineno, "repo", m.group(1), f"openssl enc -{m.group(1)}")
                    for m in re.finditer(r"""-cipher\s+['"]?([A-Za-z0-9_-]+)['"]?""", cmdline, re.I):
                        _emit(findings, seen, rel, lineno, "repo", m.group(1), f"openssl enc -cipher {m.group(1)}")
                elif sub in ("s_client", "s_server"):
                    for m in re.finditer(r"""-(?:groups|curves)\s+['"]?([^\s'"]+)['"]?""", cmdline, re.I):
                        for item in re.split(r"[:,\s/]+", m.group(1)):
                            grp = expand_tls_group(item)
                            if grp:
                                _emit(findings, seen, rel, lineno, "repo", grp, f"openssl {sub} group {item}")
                    for m in re.finditer(r"""-(?:cipher|ciphersuites)\s+['"]?([^\s'"]+)['"]?""", cmdline, re.I):
                        for suite in re.split(r"[:,\s]+", m.group(1)):
                            for tok in expand_tls_cipher_suite(suite):
                                _emit(findings, seen, rel, lineno, "repo", tok, f"openssl {sub} cipher {suite}")

            elif cmd == "keytool":
                for m in re.finditer(r"""-keyalg\s+['"]?([A-Za-z0-9_-]+)['"]?""", cmdline, re.I):
                    _emit(findings, seen, rel, lineno, "repo", m.group(1), f"keytool -keyalg {m.group(1)}")
                for m in re.finditer(r"""-sigalg\s+['"]?([A-Za-z0-9_+-]+)['"]?""", cmdline, re.I):
                    for tok in _expand_sigalg_token(m.group(1)):
                        _emit(findings, seen, rel, lineno, "repo", tok, f"keytool -sigalg {m.group(1)}")

            elif cmd == "curl":
                for m in re.finditer(r"""--(?:ciphers|tls13-ciphers)\s+['"]?([^\s'"]+)['"]?""", cmdline, re.I):
                    for suite in re.split(r"[:,\s]+", m.group(1)):
                        for tok in expand_tls_cipher_suite(suite):
                            _emit(findings, seen, rel, lineno, "repo", tok, f"curl cipher {suite}")
                for m in re.finditer(r"""--curves\s+['"]?([^\s'"]+)['"]?""", cmdline, re.I):
                    for item in re.split(r"[:,\s/]+", m.group(1)):
                        grp = expand_tls_group(item)
                        if grp:
                            _emit(findings, seen, rel, lineno, "repo", grp, f"curl curves {item}")

            elif cmd in ("gpg", "gpg2"):
                for m in re.finditer(r"""--(?:cipher|digest)-algo(?:=|\s+)['"]?([A-Za-z0-9_-]+)['"]?""", cmdline, re.I):
                    _emit(findings, seen, rel, lineno, "repo", m.group(1), f"gpg algo {m.group(1)}")

    return finalize_file_findings(findings)


def _scan_config_or_shell(src: str, rel: str, fname_lower: str) -> list[CryptoFinding]:
    if fname_lower.endswith((".sh", ".bash", ".zsh")):
        return _scan_shell_script(src, rel)

    lines = _strip_hash_comments(src)
    findings: list[CryptoFinding] = []
    seen: set[tuple[int, str, str]] = set()
    is_yaml = fname_lower.endswith((".yaml", ".yml"))

    in_yaml_curves = False
    in_yaml_ciphers = False
    in_yaml_sigs = False
    in_k8s_privkey = False
    in_disabled_continuation = False
    k8s_privkey_indent = -1

    for lineno, raw_line in enumerate(lines, 1):
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        line = raw_line.strip()
        if not line:
            continue

        # Skip multi-line disabledAlgorithms entries in java.security (blocklist, not active!)
        if in_disabled_continuation:
            in_disabled_continuation = line.endswith("\\")
            continue
        if "disabledalgorithms" in line.lower():
            in_disabled_continuation = line.endswith("\\")
            continue

        # Track cert-manager Certificate `privateKey:` YAML block (multi-line & inline)
        m_pk_inline = re.match(r"^privateKey\s*:\s*\{([^}]+)\}", line)
        if m_pk_inline:
            m_ia = re.search(r"""\balgorithm\s*:\s*['"]?([A-Za-z0-9_-]+)['"]?""", m_pk_inline.group(1))
            if m_ia:
                _emit(findings, seen, rel, lineno, "repo", m_ia.group(1), f"cert-manager privateKey.algorithm={m_ia.group(1)}")
            continue
        if re.match(r"^privateKey\s*:\s*$", line):
            in_k8s_privkey = True
            k8s_privkey_indent = indent
            in_yaml_curves = in_yaml_ciphers = in_yaml_sigs = False
            continue
        if in_k8s_privkey:
            if indent <= k8s_privkey_indent:
                in_k8s_privkey = False
            else:
                m_pk_alg = re.match(r"^algorithm\s*:\s*['\"]?([A-Za-z0-9_-]+)['\"]?$", line)
                if m_pk_alg:
                    _emit(findings, seen, rel, lineno, "repo", m_pk_alg.group(1), f"cert-manager privateKey.algorithm={m_pk_alg.group(1)}")
                continue

        # cert-manager Certificate `signatureAlgorithm:` YAML key
        m_cm_sig = re.match(r"^signatureAlgorithm\s*:\s*['\"]?([A-Za-z0-9_+-]+)['\"]?$", line)
        if m_cm_sig:
            for tok in _expand_sigalg_token(m_cm_sig.group(1)):
                _emit(findings, seen, rel, lineno, "repo", tok, f"cert-manager signatureAlgorithm={m_cm_sig.group(1)}")
            continue

        # java.security jdk.tls.namedGroups
        m_jdk = re.match(r"^jdk\.tls\.namedGroups\s*=\s*(.+)$", line, re.I)
        if m_jdk:
            for item in re.split(r"[,:\s/]+", m_jdk.group(1)):
                grp = expand_tls_group(item)
                if grp:
                    _emit(findings, seen, rel, lineno, "repo", grp, f"java.security namedGroups {item}")
            continue

        # OpenSSL .cnf default_md / SignatureAlgorithms / ClientSignatureAlgorithms / sigalgs
        m_ossl_md = re.match(r"^default_md\s*=\s*['\"]?([A-Za-z0-9_-]+)['\"]?$", line, re.I)
        if m_ossl_md:
            _emit(findings, seen, rel, lineno, "repo", m_ossl_md.group(1), f"OpenSSL default_md={m_ossl_md.group(1)}")
            continue
        m_ossl_sig = re.match(
            r"^(?:SignatureAlgorithms|ClientSignatureAlgorithms|sigalgs|ssl_conf_command\s+(?:SignatureAlgorithms|ClientSignatureAlgorithms))\s*[:= ]+\s*['\"]?([^;'\"]+)",
            line,
            re.I,
        )
        if m_ossl_sig:
            for item in re.split(r"[:,\s]+", m_ossl_sig.group(1)):
                for tok in _expand_sigalg_token(item):
                    _emit(findings, seen, rel, lineno, "repo", tok, f"OpenSSL sigalgs {item}")
            continue

        # OpenSSL .cnf / Nginx / Apache / HAProxy / Caddy / K8s TLS curve/group directives
        m_grp_dir = re.search(
            r"""(?:^|\b)(?:ssl_ecdh_curve|ssl_conf_command\s+Groups|SSLOpenSSLConfCmd\s+(?:Curves|Groups)|Groups|Curves|ssl-default-(?:bind|server)-curves|(?:nginx\.ingress\.kubernetes\.io/)?ssl-(?:ecdh-curve|groups)|curves)["']?\s*[:= ]+\s*["']?([^;"']+)""",
            line,
            re.I,
        )
        if m_grp_dir and not re.match(r"^(?:curves|groups)\s*:\s*$", line, re.I):
            for item in re.split(r"[:,\s/]+", m_grp_dir.group(1)):
                grp = expand_tls_group(item)
                if grp:
                    _emit(findings, seen, rel, lineno, "repo", grp, f"TLS curve/group directive {item}")
            continue

        # OpenSSL .cnf / Nginx / Apache / HAProxy / Caddy / K8s TLS cipher directives
        m_cip_dir = re.search(
            r"""(?:^|\b)(?:ssl_ciphers|proxy_ssl_ciphers|ssl_conf_command\s+Ciphersuites|SSLCipherSuite|SSLOpenSSLConfCmd\s+(?:CipherString|Ciphersuites)|Ciphersuites|CipherString|ssl-default-(?:bind|server)-ciphersuites|ssl-default-(?:bind|server)-ciphers|(?:nginx\.ingress\.kubernetes\.io/)?ssl-ciphers)["']?\s*[:= ]+\s*["']?([^;"']+)""",
            line,
            re.I,
        )
        if m_cip_dir:
            for suite in re.split(r"[:,\s]+", m_cip_dir.group(1)):
                for tok in expand_tls_cipher_suite(suite):
                    _emit(findings, seen, rel, lineno, "repo", tok, f"TLS cipher directive {suite}")
            continue

        # Caddy `ciphers TLS_...` (active directive, distinct from OpenSSH `Ciphers`)
        m_caddy_cip = re.match(r"^ciphers\s+(TLS_[A-Z0-9_\s]+)$", line)
        if m_caddy_cip:
            for suite in m_caddy_cip.group(1).split():
                for tok in expand_tls_cipher_suite(suite):
                    _emit(findings, seen, rel, lineno, "repo", tok, f"Caddy cipher {suite}")
            continue

        # HAProxy inline `bind *:443 ssl ... ciphers X ... curves Y`
        if re.match(r"^bind\s+", line) and " ssl " in f" {line} ":
            mc = re.search(r"\bciphers(?:uites)?\s+([^\s;]+)", line)
            if mc:
                for suite in re.split(r"[:,\s]+", mc.group(1)):
                    for tok in expand_tls_cipher_suite(suite):
                        _emit(findings, seen, rel, lineno, "repo", tok, f"HAProxy bind cipher {suite}")
            mg = re.search(r"\bcurves\s+([^\s;]+)", line)
            if mg:
                for item in re.split(r"[:,\s/]+", mg.group(1)):
                    grp = expand_tls_group(item)
                    if grp:
                        _emit(findings, seen, rel, lineno, "repo", grp, f"HAProxy bind curve {item}")
            continue

        # YAML inline & multi-line lists (and scalar strings) for Envoy ecdh_curves / cipher_suites / signature_algorithms
        m_yc_inline = re.match(r"^ecdh_curves\s*:\s*\[([^\]]+)\]", line)
        if m_yc_inline:
            for item in re.split(r"[:,/\s]+", m_yc_inline.group(1)):
                grp = expand_tls_group(item.strip("'\""))
                if grp:
                    _emit(findings, seen, rel, lineno, "repo", grp, f"Envoy ecdh_curves {item}")
            continue
        m_yc_scalar = re.match(r"^ecdh_curves\s*:\s*['\"]?([^'\"\[\]]+)['\"]?$", line)
        if m_yc_scalar and m_yc_scalar.group(1).strip():
            for item in re.split(r"[:,/\s]+", m_yc_scalar.group(1)):
                grp = expand_tls_group(item.strip("'\""))
                if grp:
                    _emit(findings, seen, rel, lineno, "repo", grp, f"Envoy ecdh_curves {item}")
            continue
        m_ys_inline = re.match(r"^cipher_suites\s*:\s*\[([^\]]+)\]", line)
        if m_ys_inline:
            for item in re.split(r"[,\s]+", m_ys_inline.group(1)):
                for tok in expand_tls_cipher_suite(item.strip("'\"")):
                    _emit(findings, seen, rel, lineno, "repo", tok, f"Envoy cipher_suites {item}")
            continue
        m_ys_scalar = re.match(r"^cipher_suites\s*:\s*['\"]?([^'\"\[\]]+)['\"]?$", line)
        if m_ys_scalar and m_ys_scalar.group(1).strip():
            for item in re.split(r"[:,\s]+", m_ys_scalar.group(1)):
                for tok in expand_tls_cipher_suite(item.strip("'\"")):
                    _emit(findings, seen, rel, lineno, "repo", tok, f"Envoy cipher_suites {item}")
            continue
        m_ysig_inline = re.match(r"^signature_algorithms\s*:\s*\[([^\]]+)\]", line)
        if m_ysig_inline:
            for item in re.split(r"[,\s]+", m_ysig_inline.group(1)):
                for tok in _expand_sigalg_token(item):
                    _emit(findings, seen, rel, lineno, "repo", tok, f"Envoy signature_algorithms {item}")
            continue
        if re.match(r"^ecdh_curves\s*:", line):
            in_yaml_curves, in_yaml_ciphers, in_yaml_sigs = True, False, False
            continue
        if re.match(r"^cipher_suites\s*:", line):
            in_yaml_curves, in_yaml_ciphers, in_yaml_sigs = False, True, False
            continue
        if re.match(r"^signature_algorithms\s*:", line):
            in_yaml_curves, in_yaml_ciphers, in_yaml_sigs = False, False, True
            continue
        if line.startswith("- "):
            item = line[2:].strip().strip("'\"")
            if in_yaml_curves:
                for part in re.split(r"[:/\s]+", item):
                    grp = expand_tls_group(part)
                    if grp:
                        _emit(findings, seen, rel, lineno, "repo", grp, f"Envoy ecdh_curves {part}")
                continue
            if in_yaml_ciphers:
                for suite in re.split(r"[:,\s]+", item):
                    for tok in expand_tls_cipher_suite(suite):
                        _emit(findings, seen, rel, lineno, "repo", tok, f"Envoy cipher_suites {suite}")
                continue
            if in_yaml_sigs:
                for tok in _expand_sigalg_token(item):
                    _emit(findings, seen, rel, lineno, "repo", tok, f"Envoy signature_algorithms {item}")
                continue
        elif ":" in line and not line.startswith("-"):
            in_yaml_curves = in_yaml_ciphers = in_yaml_sigs = False

        # OpenSSH sshd_config / ssh_config directives (skip `-algo` removals; avoid YAML key collision!)
        if not is_yaml:
            m_ssh_dir = re.match(r"^(KexAlgorithms|HostKeyAlgorithms|PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes|CASignatureAlgorithms|Ciphers|MACs)\s+(.+)$", line, re.I)
            if m_ssh_dir:
                directive, val = m_ssh_dir.group(1).lower(), m_ssh_dir.group(2)
                for tok in re.split(r"[,\s]+", val):
                    raw_t = tok.strip()
                    if not raw_t or raw_t.startswith("-"):
                        continue
                    t = raw_t.lstrip("+^")
                    if not t:
                        continue
                    _emit(findings, seen, rel, lineno, "ssh-key", t, f"OpenSSH {directive}: {t}")
                    if directive == "macs" and re.search(r"sha2-(?:256|512)", t, re.I):
                        _emit(findings, seen, rel, lineno, "ssh-key", "SHA-512" if "512" in t else "SHA-256", f"OpenSSH MAC hash {t}")
                continue

        # DKIM & DNSSEC records
        for m in re.finditer(r"v=DKIM1;\s*[^\"\n]*?\bk=(rsa|ed25519)\b", line, re.I):
            alg = m.group(1)
            if alg.lower() == "rsa":
                mp = re.search(r"\bp=([A-Za-z0-9+/=\s]{40,})", line)
                bits = _der_spki_rsa_bits(mp.group(1)) if mp else None
                alg = f"RSA-{bits}" if bits else "RSA"
            _emit(findings, seen, rel, lineno, "dkim", alg, f"DKIM TXT k={alg}")
        for m in re.finditer(r"\bIN\s+DNSKEY\s+(?:256|257)\s+3\s+(\d{1,2})\b", line):
            num = int(m.group(1))
            _emit(findings, seen, rel, lineno, "dnssec", DNSSEC_ALG_MAP.get(num, f"DNSKEY-ALG-{num}"), f"DNSKEY alg={num}")
        for m in re.finditer(r"\bIN\s+DS\s+\d+\s+(\d{1,2})\s+\d+\s+[A-Fa-f0-9]+", line):
            num = int(m.group(1))
            _emit(findings, seen, rel, lineno, "dnssec", DNSSEC_ALG_MAP.get(num, f"DNSKEY-ALG-{num}"), f"DS alg={num}")

    return finalize_file_findings(findings)


def _scan_jwk_json(src: str, rel: str) -> list[CryptoFinding]:
    findings: list[CryptoFinding] = []
    seen: set[tuple[int, str, str]] = set()
    try:
        doc = json.loads(src)
    except Exception:
        return findings

    def inspect_obj(obj: object):
        if isinstance(obj, dict):
            if "kty" in obj or "alg" in obj or "crv" in obj:
                alg = obj.get("alg")
                crv = obj.get("crv")
                kty = obj.get("kty")
                if isinstance(alg, str):
                    if alg.lower() == "none":
                        _emit(findings, seen, rel, 1, "jwt", "JWT-NONE", "JWK alg=none")
                    elif alg in ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "ES256K", "EdDSA", "HS256", "HS384", "HS512"):
                        _emit(findings, seen, rel, 1, "jwt", alg, f"JWK alg={alg}")
                    elif alg.upper().startswith(("RSA-OAEP", "RSA1_5")):
                        _emit(findings, seen, rel, 1, "jwt", "RSA", f"JWK alg={alg}")
                    elif alg.upper().startswith("ECDH-ES"):
                        _emit(findings, seen, rel, 1, "jwt", "ECDH", f"JWK alg={alg}")
                    elif alg.upper().startswith(("ML-DSA", "ML-KEM", "SLH-DSA")):
                        _emit(findings, seen, rel, 1, "jwt", alg, f"JWK alg={alg}")
                if isinstance(crv, str) and crv in ("Ed25519", "Ed448", "X25519", "X448", "P-256", "P-384", "P-521", "secp256k1"):
                    _emit(findings, seen, rel, 1, "jwt", crv, f"JWK crv={crv}")
                if kty == "RSA":
                    _emit(findings, seen, rel, 1, "jwt", "RSA", "JWK kty=RSA")
            for v in obj.values():
                inspect_obj(v)
        elif isinstance(obj, list):
            for elt in obj:
                inspect_obj(elt)

    inspect_obj(doc)
    return findings


# =============================================================================
# REPOSITORY WALKER
# =============================================================================

C_CPP_EXTS = {".c", ".h", ".cc", ".cpp", ".hpp", ".cxx"}
JS_TS_EXTS = {".js", ".mjs", ".cjs", ".ts", ".tsx"}
CONFIG_EXTS = {".sh", ".bash", ".zsh", ".yaml", ".yml", ".toml", ".conf", ".cfg", ".cnf", ".zone", ".bind", ".security"}


_TEST_DIR = frozenset("test tests __tests__ testing testdata test-data spec specs e2e androidtest testfixtures __mocks__".split())
_TEST_FILE = re.compile(
    r"(?:test_.+|.+_test|conftest)\.py|.+_test\.(?:go|rs|c|cc|cpp|cxx)|.+\.(?:test|spec)\.[cm]?[jt]sx?|.+(?:Test|Tests|TestCase|IT)\.java"
)


def is_test_path(rel: str) -> bool:
    """Whether a path below the scanned folder is test code, by the naming rules of each language's test runner."""
    parts = rel.split("/")
    return any(p.lower() in _TEST_DIR for p in parts[:-1]) or _TEST_FILE.fullmatch(parts[-1]) is not None


def scan_repository(repo_path: Path, assets: bool = False) -> list[CryptoFinding]:
    """Scan a repository directory while enforcing strict secret/key non-access boundaries.

    Returns algorithm findings. With assets=True (what the command line uses) the list also holds certificate,
    protocol, key-material and random-draw assets, whose surface starts with "asset-".
    """
    repo_path = repo_path.resolve()
    if is_forbidden_dir(repo_path):
        return []
    findings: list[CryptoFinding] = []
    flow = NameFlow(repo_path)

    for root, dirs, files in os.walk(repo_path):
        root_p = Path(root)
        dirs[:] = sorted(d for d in dirs if not is_forbidden_dir(root_p / d) and not (root_p / d).is_symlink())
        for fname in sorted(files):
            fpath = root_p / fname
            if fpath.is_symlink() or is_forbidden_file(fpath):
                continue
            try:
                sz = fpath.stat().st_size
            except OSError:
                continue
            if sz == 0 or sz > 1_500_000:
                continue

            lower = fname.lower()
            ext = fpath.suffix.lower()
            is_ssh_pubkey_name = (
                lower.endswith((".pub", ".sshpub"))
                or lower in ("authorized_keys", "authorized_keys2", "known_hosts", "ssh_known_hosts")
                or (
                    ext not in (".py", ".go", ".rs", ".java", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".c", ".h", ".cc", ".cpp", ".hpp", ".cxx", ".md", ".sh", ".bash", ".zsh", ".json", ".yaml", ".yml", ".key")
                    and bool(re.match(r"^(?:.*[_.-])?(?:authorized_keys\d*|known_hosts)(?:\.[a-z0-9_-]+)?$", lower))
                )
            )
            if is_ssh_pubkey_name:
                findings.extend(scan_ssh_pubkey_file(fpath, repo_path))
                continue
            if lower.endswith((".crt", ".cer", ".csr", ".pem")):
                findings.extend(scan_public_cert_file(fpath, repo_path))
                continue

            rel = f"{repo_path.name}/{fpath.relative_to(repo_path)}"

            if ext == ".py":
                try:
                    src = fpath.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                ast_hits = _scan_python_ast(src, rel)
                if ast_hits is not None:
                    findings.extend(ast_hits)
                flow.add_source(fpath, rel, "python", src)
            elif ext in C_CPP_EXTS:
                try:
                    src = fpath.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                findings.extend(scan_c_cpp(src, rel))
                flow.add_source(fpath, rel, "c", src)
            elif ext == ".go":
                try:
                    src = fpath.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                findings.extend(scan_go(src, rel))
                flow.add_source(fpath, rel, "go", src)
            elif ext == ".rs":
                try:
                    src = fpath.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                findings.extend(scan_rust(src, rel))
            elif ext == ".java":
                try:
                    src = fpath.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                findings.extend(scan_java(src, rel))
                flow.add_source(fpath, rel, "java", src)
            elif ext in JS_TS_EXTS:
                try:
                    src = fpath.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                findings.extend(scan_js_ts(src, rel))
                flow.add_source(fpath, rel, "js", src)
            elif ext == ".json":
                if sz > 65536:
                    continue
                try:
                    src = fpath.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                if any(k in src for k in ('"alg"', '"kty"', '"crv"')):
                    findings.extend(_scan_jwk_json(src, rel))
            elif ext in CONFIG_EXTS or lower in ("sshd_config", "ssh_config", "caddyfile", "dockerfile", "java.security") or "sshd" in lower or lower.startswith("ssh_") or lower.endswith("_ssh"):
                try:
                    src = fpath.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                findings.extend(_scan_config_or_shell(src, rel, lower))

    reported = {(f.location, f.spec.canonical) for f in findings}
    findings.extend(f for f in flow.resolve() if (f.location, f.spec.canonical) not in reported)
    for f in findings:  # test code is read like any other code, and marked so that a reader can tell it apart
        if is_test_path(f.location.partition("/")[2].rpartition(":")[0]):
            f.metadata["test_code"] = "true"
    return findings if assets else [f for f in findings if not f.surface.startswith("asset-")]


# =============================================================================
# LIVE TLS & DNSSEC / DKIM PROBES (PRESERVED FROM v0.2/v0.4)
# =============================================================================

def probe_tls_endpoint(host: str, port: int = 443, timeout_s: float = 8.0) -> list[CryptoFinding]:
    """Probe a live TLS endpoint for negotiated key-exchange group, cipher suite, and certificate chain algorithms."""
    findings: list[CryptoFinding] = []
    loc = f"{host}:{port}"
    try:
        proc = subprocess.run(
            [
                OPENSSL_BIN, "s_client", "-connect", f"{host}:{port}", "-servername", host,
                "-groups", "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:X25519:P-256:P-384",
            ],
            input="", text=True, capture_output=True, timeout=timeout_s,
        )
        out = proc.stdout
    except Exception as exc:
        spec = resolve_algo("UNKNOWN-TLS", surface="tls-kex")
        return [CryptoFinding("tls-kex", "UNKNOWN-TLS", spec, loc, f"TLS probe error: {type(exc).__name__}")]

    if "BEGIN CERTIFICATE" not in out:
        spec = resolve_algo("UNKNOWN-TLS", surface="tls-kex")
        return [CryptoFinding("tls-kex", "UNKNOWN-TLS", spec, loc, "No TLS certificate returned")]

    m_grp = re.search(r"Negotiated TLS1\.3 group:\s*([A-Za-z0-9_-]+)", out)
    if m_grp:
        grp = m_grp.group(1)
        findings.append(CryptoFinding("tls-kex", grp, resolve_algo(grp, surface="tls-kex"), loc, f"TLS negotiated key exchange group: {grp}"))
    else:
        m_tmp = re.search(r"(?:Peer|Server) Temp Key:\s*([A-Za-z0-9_-]+)(?:,\s*([A-Za-z0-9_-]+))?", out)
        if m_tmp:
            t1 = m_tmp.group(1)
            t2 = m_tmp.group(2) if (m_tmp.lastindex and m_tmp.lastindex >= 2) else None
            grp = t2 if (t2 and not t2.isdigit()) else t1
            findings.append(CryptoFinding("tls-kex", grp, resolve_algo(grp, surface="tls-kex"), loc, f"TLS negotiated temp key: {grp}"))
        else:
            findings.append(CryptoFinding("tls-kex", "UNKNOWN-TLS", resolve_algo("UNKNOWN-TLS"), loc, "TLS group not reported"))

    m_cip = re.search(r"Cipher is\s+([A-Za-z0-9_-]+)", out)
    if m_cip and m_cip.group(1) != "0000":
        cip = m_cip.group(1)
        findings.append(CryptoFinding("tls-cipher", cip, resolve_algo(cip, surface="tls-cipher"), loc, f"TLS cipher suite: {cip}"))

    for m_chain in re.finditer(r"^\s*(\d+)\s+s:([^\n]+)\n\s+i:([^\n]+)\n\s+a:PKEY:\s*([^;]+);\s*sigalg:\s*([A-Za-z0-9_-]+)", out, re.M):
        depth, subj, _iss, pkey_desc, sigalg = m_chain.groups()
        pk_tok = pkey_desc.strip()
        m_curve = re.search(r"\(([A-Za-z0-9_-]+)\)", pk_tok)
        m_rsa_b = re.search(r"RSA,\s*(\d+)\s*bit", pk_tok, re.I)
        if m_curve:
            pk_norm = m_curve.group(1)
        elif m_rsa_b:
            pk_norm = f"RSA-{m_rsa_b.group(1)}"
        else:
            pk_norm = pk_tok.split(",")[0].strip()
        findings.append(CryptoFinding(
            surface="tls-cert", raw_algorithm=pk_norm, spec=resolve_algo(pk_norm, surface="tls-cert"),
            location=f"{loc}#cert[{depth}]", evidence=f"Cert[{depth}] ({subj.strip()}) public key {pk_tok.strip()}, sigalg {sigalg}",
            metadata={"cert_depth": depth, "sigalg": sigalg},
        ))
    return findings


DEFAULT_DKIM_SELECTORS = ("default", "google", "k1", "s1", "s2", "selector1", "selector2", "cf2024-1", "mail", "resend", "amazonses")


def probe_dnssec_and_dkim(zone_domain: str, selectors: tuple[str, ...] = DEFAULT_DKIM_SELECTORS) -> list[CryptoFinding]:
    """Query DNSSEC (DNSKEY) and DKIM (_domainkey TXT) records for a domain."""
    findings: list[CryptoFinding] = []
    if not os.path.exists(DIG_BIN):
        return findings
    try:
        out = subprocess.check_output([DIG_BIN, "+short", "+time=3", "+tries=1", "DNSKEY", zone_domain], text=True, stderr=subprocess.DEVNULL, timeout=5).strip()
        if out:
            for idx, line in enumerate(out.splitlines(), 1):
                parts = line.split()
                if len(parts) >= 4 and parts[1] == "3" and parts[2].isdigit():
                    alg_num = int(parts[2])
                    alg_name = DNSSEC_ALG_MAP.get(alg_num, f"DNSKEY-ALG-{alg_num}")
                    findings.append(CryptoFinding("dnssec", alg_name, resolve_algo(alg_name, surface="dnssec"), f"dns://{zone_domain}#DNSKEY[{idx}]", f"DNSKEY flags={parts[0]} alg={alg_num} ({alg_name})"))
        else:
            findings.append(CryptoFinding("dnssec", "DNSSEC-UNSIGNED", resolve_algo("DNSSEC-UNSIGNED", surface="dnssec"), f"dns://{zone_domain}#DNSKEY", f"No DNSKEY record published for {zone_domain}"))
    except Exception:
        findings.append(CryptoFinding("dnssec", "DNSSEC-UNSIGNED", resolve_algo("DNSSEC-UNSIGNED", surface="dnssec"), f"dns://{zone_domain}#DNSKEY", f"DNSKEY lookup timed out or unavailable for {zone_domain}"))

    found_dkim = False
    for sel in selectors:
        qname = f"{sel}._domainkey.{zone_domain}"
        try:
            txt = subprocess.check_output([DIG_BIN, "+short", "+time=2", "+tries=1", "TXT", qname], text=True, stderr=subprocess.DEVNULL, timeout=4).strip()
        except Exception:
            continue
        if not txt or "DKIM1" not in txt:
            continue
        joined = txt.replace('" "', "").strip('"')
        mk = re.search(r"\bk=(rsa|ed25519)\b", joined, re.I)
        kalg = mk.group(1).upper() if mk else "RSA"
        if kalg == "RSA":
            mp = re.search(r"\bp=([A-Za-z0-9+/=]+)", joined)
            bits = _der_spki_rsa_bits(mp.group(1)) if mp else None
            kalg = f"RSA-{bits}" if bits else "RSA"
        found_dkim = True
        findings.append(CryptoFinding("dkim", kalg, resolve_algo(kalg, surface="dkim"), f"dns://{qname}", f"DKIM selector '{sel}' public key ({kalg})"))
    if not found_dkim:
        findings.append(CryptoFinding("dkim", "DKIM-UNOBSERVED", resolve_algo("DKIM-UNOBSERVED", surface="dkim"), f"dns://_domainkey.{zone_domain}", f"No public DKIM record found across {len(selectors)} standard selectors"))
    return findings


def scan_live_domains(hosts: list[str], zone_domains: list[str], workers: int = 8) -> list[CryptoFinding]:
    findings: list[CryptoFinding] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = {pool.submit(probe_tls_endpoint, h): h for h in hosts}
        for fut in as_completed(futs):
            findings.extend(fut.result())
    for zd in zone_domains:
        findings.extend(probe_dnssec_and_dkim(zd))
    return findings
