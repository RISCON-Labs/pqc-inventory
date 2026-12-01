"""Multi-surface cryptographic scanners (Repo AST/Code, SSH/X.509 Public Keys, JWT, DKIM, DNSSEC, Live TLS)."""
from __future__ import annotations

import ast
import base64
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess

from .safety import is_forbidden_dir, is_forbidden_file, safe_read_public_pem_or_cert
from .taxonomy import DNSSEC_ALG_MAP, AlgoSpec, resolve_algo

OPENSSL_BIN = "/opt/homebrew/bin/openssl" if os.path.exists("/opt/homebrew/bin/openssl") else (shutil.which("openssl") or "openssl")
DIG_BIN = shutil.which("dig") or "/usr/bin/dig"


@dataclass
class CryptoFinding:
    surface: str  # repo | jwt | ssh-key | cert | dkim | dnssec | tls-kex | tls-cert | tls-cipher
    raw_algorithm: str
    spec: AlgoSpec
    location: str  # e.g. path:line or host:443
    evidence: str
    metadata: dict[str, str] = field(default_factory=dict)


def _strip_c_js_comments(src: str) -> list[str]:
    """Strip // and /* */ comments while preserving exact line numbers."""
    out: list[str] = []
    in_block = False
    for line in src.splitlines():
        buf: list[str] = []
        i = 0
        n = len(line)
        in_str: str | None = None
        while i < n:
            ch = line[i]
            nxt = line[i + 1] if i + 1 < n else ""
            if in_block:
                if ch == "*" and nxt == "/":
                    in_block = False
                    i += 2
                else:
                    i += 1
                continue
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
            if ch in ('"', "'", "`"):
                in_str = ch
                buf.append(ch)
                i += 1
                continue
            if ch == "/" and nxt == "/":
                break
            if ch == "/" and nxt == "*":
                in_block = True
                i += 2
                continue
            buf.append(ch)
            i += 1
        out.append("".join(buf))
    return out


def _strip_hash_comments(src: str) -> list[str]:
    """Strip # comments outside quotes while preserving line numbers."""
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


def _ssh_rsa_bits(b64_blob: str) -> int | None:
    try:
        raw = base64.b64decode(b64_blob)
        off = 0
        parts = []
        while off + 4 <= len(raw) and len(parts) < 3:
            ln = struct.unpack(">I", raw[off : off + 4])[0]
            off += 4
            if off + ln > len(raw):
                break
            parts.append(raw[off : off + ln])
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
        # Approximate RSA modulus bit size from SPKI total byte length when RSA OID is present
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


def scan_ssh_pubkey_file(path: Path, rel_prefix: Path) -> list[CryptoFinding]:
    findings: list[CryptoFinding] = []
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return findings
    rel = str(path.relative_to(rel_prefix)) if path.is_relative_to(rel_prefix) else str(path)
    for idx, raw in enumerate(lines, 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        m = re.search(r"\b(sk-ssh-ed25519@openssh\.com|ssh-ed25519|ssh-rsa|ssh-dss|ecdsa-sha2-nistp(?:256|384|521))\s+([A-Za-z0-9+/=]{20,})", s)
        if m:
            ktype, blob = m.group(1), m.group(2)
            alg_token = ktype
            if ktype == "ssh-rsa":
                bits = _ssh_rsa_bits(blob)
                alg_token = f"RSA-{bits}" if bits else "RSA"
            spec = resolve_algo(alg_token, surface="ssh-key")
            findings.append(CryptoFinding(
                surface="ssh-key",
                raw_algorithm=ktype,
                spec=spec,
                location=f"{rel}:{idx}",
                evidence=f"SSH public key ({ktype})",
            ))
    return findings


def scan_public_cert_file(path: Path, rel_prefix: Path) -> list[CryptoFinding]:
    pem = safe_read_public_pem_or_cert(path)
    if not pem:
        return []
    rel = str(path.relative_to(rel_prefix)) if path.is_relative_to(rel_prefix) else str(path)
    findings: list[CryptoFinding] = []
    if "-----BEGIN CERTIFICATE-----" in pem:
        try:
            out = subprocess.check_output(
                [OPENSSL_BIN, "x509", "-noout", "-text"],
                input=pem,
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=5,
            )
            m_sig = re.search(r"Signature Algorithm:\s*([A-Za-z0-9_-]+)", out)
            m_pk = re.search(r"Public Key Algorithm:\s*([A-Za-z0-9_-]+)", out)
            m_bits = re.search(r"Public-Key:\s*\((\d+)\s*bit\)", out)
            m_curve = re.search(r"ASN1 OID:\s*([A-Za-z0-9_-]+)", out)
            if m_pk:
                pk_alg = m_pk.group(1)
                if "rsa" in pk_alg.lower() and m_bits:
                    pk_alg = f"RSA-{m_bits.group(1)}"
                elif "id-ecPublicKey" in pk_alg and m_curve:
                    pk_alg = m_curve.group(1)
                spec = resolve_algo(pk_alg, surface="cert")
                findings.append(CryptoFinding("cert", pk_alg, spec, f"{rel}:1", f"X.509 certificate public key ({pk_alg})"))
            if m_sig:
                sig_alg = m_sig.group(1)
                spec_s = resolve_algo(sig_alg, surface="cert")
                findings.append(CryptoFinding("cert", sig_alg, spec_s, f"{rel}:1", f"X.509 certificate signature ({sig_alg})"))
        except Exception:
            pass
    elif "PUBLIC KEY-----" in pem:
        try:
            out = subprocess.check_output(
                [OPENSSL_BIN, "pkey", "-pubin", "-noout", "-text"],
                input=pem,
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=5,
            )
            m_bits = re.search(r"Public-Key:\s*\((\d+)\s*bit\)", out)
            m_curve = re.search(r"ASN1 OID:\s*([A-Za-z0-9_-]+)", out)
            if "ED25519" in out.upper():
                alg = "ED25519"
            elif "ML-DSA" in out.upper():
                m_m = re.search(r"(ML-DSA-\d+)", out.upper())
                alg = m_m.group(1) if m_m else "ML-DSA"
            elif m_curve:
                alg = m_curve.group(1)
            elif "RSA" in out.upper() and m_bits:
                alg = f"RSA-{m_bits.group(1)}"
            else:
                alg = "DYNAMIC-ALGO"
            findings.append(CryptoFinding("ssh-key", alg, resolve_algo(alg), f"{rel}:1", f"Public key PEM ({alg})"))
        except Exception:
            pass
    return findings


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


def _scan_python_ast(src: str, rel: str) -> list[CryptoFinding] | None:
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return None
    findings: list[CryptoFinding] = []
    seen_line_alg: set[tuple[int, str]] = set()

    def add(surface: str, raw_alg: str, lineno: int, ev: str) -> None:
        spec = resolve_algo(raw_alg, surface=surface)
        key = (lineno, spec.canonical)
        if key not in seen_line_alg:
            seen_line_alg.add(key)
            findings.append(CryptoFinding(surface, raw_alg, spec, f"{rel}:{lineno}", ev))

    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                aliases[a.asname or a.name] = a.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for a in node.names:
                aliases[a.asname or a.name] = f"{node.module}.{a.name}"

    hashlib_funcs = {
        "sha256": "SHA-256",
        "sha384": "SHA-384",
        "sha512": "SHA-512",
        "sha224": "SHA-224",
        "sha1": "SHA-1",
        "md5": "MD5",
        "sha3_256": "SHA3-256",
        "sha3_384": "SHA3-384",
        "sha3_512": "SHA3-512",
        "shake_128": "SHAKE128",
        "shake_256": "SHAKE256",
        "blake2b": "BLAKE2B",
        "blake2s": "BLAKE2S",
        "scrypt": "SCRYPT",
        "pbkdf2_hmac": "PBKDF2",
    }

    crypto_hashes_cls = {
        "SHA256": "SHA-256",
        "SHA384": "SHA-384",
        "SHA512": "SHA-512",
        "SHA224": "SHA-224",
        "SHA512_224": "SHA-224",
        "SHA512_256": "SHA-256",
        "SHA1": "SHA-1",
        "MD5": "MD5",
        "SHA3_224": "SHA3-224",
        "SHA3_256": "SHA3-256",
        "SHA3_384": "SHA3-384",
        "SHA3_512": "SHA3-512",
        "SHAKE128": "SHAKE128",
        "SHAKE256": "SHAKE256",
        "BLAKE2b": "BLAKE2B",
        "BLAKE2s": "BLAKE2S",
    }

    def resolve_call_full(call_node: ast.Call) -> str:
        dotted = _ast_dotted_name(call_node.func)
        if not dotted:
            return ""
        p = dotted.split(".")
        r0 = aliases.get(p[0], p[0])
        return ".".join([r0] + p[1:]) if len(p) > 1 else r0

    # Lightweight symbol tracking for key variables assigned from key generation calls
    var_key_alg: dict[str, str] = {}
    for stmt in ast.walk(tree):
        if isinstance(stmt, ast.Assign) and isinstance(stmt.value, ast.Call):
            cfull = resolve_call_full(stmt.value)
            inferred = None
            if "rsa.generate_private_key" in cfull or cfull.endswith("RSA.generate"):
                inferred = "RSA"
            elif "ec.generate_private_key" in cfull or cfull.endswith("ECC.generate"):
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

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        dotted = _ast_dotted_name(node.func)
        if not dotted:
            continue
        parts = dotted.split(".")
        root_resolved = aliases.get(parts[0], parts[0])
        full = ".".join([root_resolved] + parts[1:]) if len(parts) > 1 else root_resolved
        lineno = getattr(node, "lineno", 1)

        # 1. hashlib
        if full.startswith("hashlib."):
            fn = full.split(".")[-1]
            if fn in hashlib_funcs:
                add("repo", hashlib_funcs[fn], lineno, f"Python {full}()")
                if fn == "pbkdf2_hmac" and node.args:
                    hname = _ast_const_str(node.args[0])
                    if hname:
                        add("repo", hname, lineno, f"PBKDF2 digest {hname}")
            elif fn == "new":
                hname = _ast_const_str(node.args[0]) if node.args else None
                add("repo", hname if hname else "DYNAMIC-ALGO", lineno, f"Python hashlib.new({hname or '<dynamic>'})")

        # 2. hmac
        elif full in ("hmac.new", "hmac.HMAC", "hmac.digest"):
            kw_map = {k.arg: k.value for k in node.keywords if k.arg}
            dnode = kw_map.get("digestmod") or kw_map.get("digest") or (node.args[2] if len(node.args) >= 3 else None)
            dstr = _ast_const_str(dnode)
            if not dstr and dnode is not None:
                dn = _ast_dotted_name(dnode).split(".")[-1]
                dstr = hashlib_funcs.get(dn)
            if dstr:
                norm_d = dstr.upper().replace("-", "")
                hmac_tok = f"HMAC-{norm_d}" if norm_d in ("SHA256", "SHA384", "SHA512") else "HMAC"
                add("repo", hmac_tok, lineno, f"Python {full}({dstr})")
            elif dnode is not None:
                add("repo", "DYNAMIC-ALGO", lineno, f"Python {full}(<dynamic digest>)")
            else:
                add("repo", "HMAC", lineno, f"Python {full}()")

        # 3. PyJWT / jose jwt
        elif full.endswith(("jwt.encode", "jwt.decode")) or parts[-1] in ("encode", "decode") and "jwt" in full.lower():
            kw_map = {k.arg: k.value for k in node.keywords if k.arg}
            alg_node = kw_map.get("algorithm") or kw_map.get("algorithms")
            if alg_node is None and parts[-1] == "encode" and len(node.args) >= 3:
                alg_node = node.args[2]
            if alg_node is not None:
                sval = _ast_const_str(alg_node)
                if sval:
                    tok = "JWT-NONE" if sval.lower() == "none" else sval
                    add("jwt", tok, lineno, f"JWT {parts[-1]} algorithm={sval}")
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

        # 4. cryptography / PyCryptodome / PyNaCl / liboqs / KDFs
        elif "rsa.generate_private_key" in full or full.endswith("RSA.generate"):
            kw_map = {k.arg: k.value for k in node.keywords if k.arg}
            ks_node = kw_map.get("key_size") or kw_map.get("bits") or (node.args[0] if full.endswith("RSA.generate") and node.args else (node.args[1] if len(node.args) >= 2 else None))
            ks = _ast_const_int(ks_node)
            add("repo", f"RSA-{ks}" if ks else "RSA", lineno, f"Python RSA keygen ({ks or 'dynamic'})")
        elif "dsa.generate_private_key" in full or full.endswith("DSA.generate"):
            add("repo", "DSA", lineno, f"Python DSA keygen ({full})")
        elif "ec.generate_private_key" in full:
            curve_tok = "ECDSA"
            if node.args:
                an = _ast_dotted_name(node.args[0]).split(".")[-1]
                if an in ("SECP256R1", "SECP384R1", "SECP521R1", "SECP256K1"):
                    curve_tok = an
            add("repo", curve_tok, lineno, f"cryptography EC keygen ({curve_tok})")
        elif "dh.generate_parameters" in full:
            add("repo", "DH", lineno, f"Python DH parameters ({full})")
        elif full.endswith("ECC.generate"):
            kw_map = {k.arg: k.value for k in node.keywords if k.arg}
            cnode = kw_map.get("curve") or (node.args[0] if node.args else None)
            cs = _ast_const_str(cnode)
            add("repo", cs if cs else "ECDSA", lineno, f"PyCryptodome ECC.generate({cs or 'default'})")
        elif any(x in full for x in ("Ed25519PrivateKey", "Ed25519PublicKey", "nacl.signing.SigningKey", "nacl.signing.VerifyKey")):
            add("repo", "ED25519", lineno, f"Python {full}")
        elif any(x in full for x in ("Ed448PrivateKey", "Ed448PublicKey")):
            add("repo", "ED448", lineno, f"Python {full}")
        elif any(x in full for x in ("X25519PrivateKey", "X25519PublicKey", "nacl.public.PrivateKey")):
            add("repo", "X25519", lineno, f"Python {full}")
        elif any(x in full for x in ("X448PrivateKey", "X448PublicKey")):
            add("repo", "X448", lineno, f"Python {full}")
        elif full.endswith(("SECP256R1", "SECP384R1", "SECP521R1", "SECP256K1")):
            add("repo", full.split(".")[-1], lineno, f"Elliptic curve {full.split('.')[-1]}")
        elif "hashes." in full and parts[-1] in crypto_hashes_cls:
            add("repo", crypto_hashes_cls[parts[-1]], lineno, f"cryptography hashes.{parts[-1]}()")
        elif full.endswith(("OAEP", "PKCS1_OAEP.new")):
            add("repo", "RSA-OAEP", lineno, "RSA-OAEP")
        elif full.endswith(("PSS", "pss.new")):
            add("repo", "RSA-PSS", lineno, "RSA-PSS")
        elif full.endswith("PKCS1_v1_5.new"):
            add("repo", "RSA", lineno, "RSA PKCS1v15")
        elif "AESGCM" in full or (full.endswith("AES.new") and len(node.args) >= 2) or full.endswith("algorithms.AES"):
            add("repo", "AES-256-GCM", lineno, f"AES ({full})")
        elif "ChaCha20Poly1305" in full or full.endswith("ChaCha20_Poly1305.new"):
            add("repo", "CHACHA20-POLY1305", lineno, "ChaCha20-Poly1305 AEAD")
        elif "Fernet" in full:
            add("repo", "AES-128-CBC", lineno, "cryptography.fernet (AES-128-CBC + HMAC-SHA256)")
        elif "bcrypt.hashpw" in full or "bcrypt.gensalt" in full:
            add("repo", "BCRYPT", lineno, f"Python {full}")
        elif "PasswordHasher" in full and "argon2" in full.lower():
            add("repo", "ARGON2", lineno, f"Python {full}")
        elif full.endswith("HKDF"):
            add("repo", "HKDF", lineno, "Python HKDF")
        elif full.endswith("PBKDF2HMAC"):
            add("repo", "PBKDF2", lineno, "Python PBKDF2HMAC")
        elif full.endswith(("TripleDES", "ARC4", "DES3.new", "ARC4.new")):
            add("repo", "3DES" if ("DES" in full) else "RC4", lineno, f"Weak cipher {full}")
        elif parts[-1] in ("set_ecdh_curve", "set_ciphers") and node.args:
            s_arg = _ast_const_str(node.args[0])
            add("repo", s_arg if s_arg else "DYNAMIC-ALGO", lineno, f"Python SSLContext.{parts[-1]}({s_arg or '<dynamic>'})")
        elif len(parts) == 2 and parts[0] in var_key_alg and parts[1] in ("sign", "verify", "exchange", "encrypt", "decrypt"):
            add("repo", var_key_alg[parts[0]], lineno, f"Key operation {parts[0]}.{parts[1]}() [{var_key_alg[parts[0]]}]")
        elif full.endswith(("KeyEncapsulation", "Signature")) and ("oqs" in full.lower()):
            alg_s = _ast_const_str(node.args[0]) if node.args else None
            add("repo", alg_s if alg_s else "DYNAMIC-ALGO", lineno, f"liboqs {alg_s or '<dynamic>'}")

    return findings


# Explicit patterns for non-comment code lines across JS/TS/C/Go/Rust/Shell/Config/Zone
_LINE_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    # Post-Quantum explicit identifiers in code/config
    ("repo", re.compile(r"\b(SLH-DSA-(?:SHA2|SHAKE)-(?:128|192|256)[sf])\b", re.I), "SLH-DSA parameter set"),
    ("repo", re.compile(r"\b(ML-DSA-(?:44|65|87))\b", re.I), "ML-DSA parameter set"),
    ("repo", re.compile(r"\b(ML-KEM-(?:512|768|1024))\b", re.I), "ML-KEM parameter set"),
    ("repo", re.compile(r"\b(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024)\b", re.I), "TLS 1.3 hybrid PQ group"),
    # Stateful hash-based signatures (SP 800-208) when referenced in crypto/config context
    ("repo", re.compile(r"(?:alg(?:orithm)?|scheme|sig(?:nature)?|oid|oqs|sp800|lms_|xmss_)[^\n]{0,30}\b(XMSSMT|XMSS|LMS_SHA256_[A-Z0-9_]+|HSS)\b", re.I), "Stateful hash-based signature"),
    # Node / WebCrypto calls
    ("repo", re.compile(r"""createHash\s*\(\s*['"]([A-Za-z0-9_-]+)['"]\s*\)"""), "Node crypto.createHash"),
    ("repo", re.compile(r"""createHash\s*\(\s*([a-zA-Z_$][a-zA-Z0-9_$.]*)\s*\)"""), "__DYN__"),
    ("repo", re.compile(r"""createHmac\s*\(\s*['"]([A-Za-z0-9_-]+)['"]"""), "Node crypto.createHmac"),
    ("repo", re.compile(r"""createHmac\s*\(\s*([a-zA-Z_$][a-zA-Z0-9_$.]*)\s*,"""), "__DYN__"),
    ("repo", re.compile(r"""create(?:Sign|Verify)\s*\(\s*['"]([A-Za-z0-9_-]+)['"]\s*\)"""), "Node crypto.createSign/Verify"),
    ("repo", re.compile(r"""create(?:Sign|Verify)\s*\(\s*([a-zA-Z_$][a-zA-Z0-9_$.]*)\s*\)"""), "__DYN__"),
    ("repo", re.compile(r"""create(?:Cipheriv|Decipheriv)\s*\(\s*['"]([A-Za-z0-9_-]+)['"]"""), "Node symmetric cipher"),
    ("repo", re.compile(r"""create(?:Cipheriv|Decipheriv)\s*\(\s*([a-zA-Z_$][a-zA-Z0-9_$.]*)\s*,"""), "__DYN__"),
    ("repo", re.compile(r"""generateKeyPair(?:Sync)?\s*\(\s*['"]([A-Za-z0-9_-]+)['"]"""), "Node generateKeyPair"),
    ("repo", re.compile(r"""createECDH\s*\(\s*['"]([A-Za-z0-9_-]+)['"]\s*\)"""), "Node createECDH"),
    ("repo", re.compile(r"""(?:importKey|generateKey|sign|verify|encrypt|decrypt|deriveKey|deriveBits|wrapKey|unwrapKey)\s*\([^)]*name\s*:\s*['"](Ed25519|Ed448|ECDSA|ECDH|RSA-PSS|RSA-OAEP|RSASSA-PKCS1-v1_5|AES-GCM|AES-CBC|HMAC|PBKDF2|HKDF)['"]"""), "WebCrypto subtle"),
    ("repo", re.compile(r"""subtle\.(?:digest|sign|verify|encrypt|decrypt|importKey|generateKey)\s*\(\s*['"](SHA-1|SHA-256|SHA-384|SHA-512|Ed25519|X25519|AES-GCM|AES-CBC|RSA-OAEP|RSA-PSS|ECDSA|ECDH|HMAC)['"]"""), "WebCrypto subtle string alg"),
    ("repo", re.compile(r"""namedCurve\s*:\s*['"](P-256|P-384|P-521|X25519|Ed25519)['"]"""), "WebCrypto namedCurve"),
    # JWT across JS/Go/Config
    ("jwt", re.compile(r"""(?:alg(?:orithm|orithms)?|SigningMethod)\s*[:=]\s*['"\[]?\s*(RS256|RS384|RS512|PS256|PS384|PS512|ES256|ES384|ES512|ES256K|EdDSA|HS256|HS384|HS512)\b"""), "JWT/JWS algorithm"),
    ("jwt", re.compile(r"""jwt\.SigningMethod(RS256|RS384|RS512|PS256|PS384|PS512|ES256|ES384|ES512|EdDSA|HS256|HS384|HS512)\b"""), "Go JWT SigningMethod"),
    ("jwt", re.compile(r"""jwt\.(?:Parse|ParseWithClaims)\s*\("""), "__DYN_CONST__"),
    ("jwt", re.compile(r"""(?:jwt\.(?:sign|verify)|SignJWT)\s*\([^)]*algorithms?\s*:\s*([a-zA-Z_$][a-zA-Z0-9_$.]*)\b"""), "__DYN__"),
    ("jwt", re.compile(r"""["']alg["']\s*:\s*["'](RS256|RS384|RS512|PS256|PS384|PS512|ES256|ES384|ES512|EdDSA|HS256|HS384|HS512|none)["']"""), "JOSE/JWK header alg"),
    ("jwt", re.compile(r"""["']crv["']\s*:\s*["'](Ed25519|Ed448|X25519|X448|P-256|P-384|P-521|secp256k1)["']"""), "JWK curve"),
    ("jwt", re.compile(r"""["']kty["']\s*:\s*["'](RSA)["']"""), "JWK RSA key"),
    # Rust crypto crates
    ("repo", re.compile(r"\bed25519_dalek::(?:SigningKey|VerifyingKey|Signature)\b"), "__CONST:ED25519__"),
    ("repo", re.compile(r"\bx25519_dalek::(?:StaticSecret|EphemeralSecret|PublicKey)\b"), "__CONST:X25519__"),
    ("repo", re.compile(r"\brsa::Rsa(?:Private|Public)Key\b"), "__CONST:RSA__"),
    ("repo", re.compile(r"\bp256::ecdsa::(?:SigningKey|VerifyingKey)\b"), "__CONST:ECDSA-P256__"),
    ("repo", re.compile(r"\bp384::ecdsa::(?:SigningKey|VerifyingKey)\b"), "__CONST:ECDSA-P384__"),
    ("repo", re.compile(r"\baes_gcm::Aes256Gcm\b"), "__CONST:AES-256-GCM__"),
    ("repo", re.compile(r"\baes_gcm::Aes128Gcm\b"), "__CONST:AES-128-GCM__"),
    ("repo", re.compile(r"\bchacha20poly1305::(?:X)?ChaCha20Poly1305\b"), "__CONST:CHACHA20-POLY1305__"),
    ("repo", re.compile(r"\bsha2::Sha256\b"), "__CONST:SHA-256__"),
    ("repo", re.compile(r"\bsha2::Sha384\b"), "__CONST:SHA-384__"),
    ("repo", re.compile(r"\bsha2::Sha512\b"), "__CONST:SHA-512__"),
    ("repo", re.compile(r"\bsha3::Sha3_256\b"), "__CONST:SHA3-256__"),
    ("repo", re.compile(r"\bsha3::Sha3_512\b"), "__CONST:SHA3-512__"),
    ("repo", re.compile(r"\bsha1::Sha1\b"), "__CONST:SHA-1__"),
    ("repo", re.compile(r"\bmd5::Md5\b"), "__CONST:MD5__"),
    ("repo", re.compile(r"\bblake3::(?:hash|Hasher)\b"), "__CONST:BLAKE3__"),
    # C / OpenSSL
    ("repo", re.compile(r"""EVP_PKEY_Q_keygen\s*\([^,]+,[^,]+,\s*"([A-Za-z0-9_-]+)"\s*\)"""), "OpenSSL EVP_PKEY_Q_keygen"),
    ("repo", re.compile(r"""EVP_PKEY_Q_keygen\s*\([^,]+,[^,]+,\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\)"""), "__DYN__"),
    ("repo", re.compile(r"\bEVP_RSA_gen\s*\(\s*(\d{3,4})\s*\)"), "__RSA_BITS__"),
    ("repo", re.compile(r"""EVP_EC_gen\s*\(\s*"([A-Za-z0-9_-]+)"\s*\)"""), "OpenSSL EVP_EC_gen"),
    ("repo", re.compile(r"\bNID_(X9_62_prime256v1|secp384r1|secp521r1|secp256k1|ED25519|X25519)\b"), "OpenSSL curve NID"),
    ("repo", re.compile(r"""SSL_CTX_set1_groups_list\s*\([^,]+,\s*"([^"]+)"\s*\)"""), "OpenSSL TLS group"),
    ("repo", re.compile(r"""SSL_CTX_set_cipher(?:_list|suites)\s*\([^,]+,\s*"([^"]+)"\s*\)"""), "OpenSSL TLS cipher"),
    ("repo", re.compile(r"""EVP_PKEY_new_raw_(?:public|private)_key(?:_ex)?\s*\([^"]*"([A-Za-z0-9_-]+)" """.strip()), "OpenSSL raw key"),
    ("repo", re.compile(r"""EVP_MD_fetch\s*\([^,]+,\s*"([A-Za-z0-9_-]+)" """.strip()), "OpenSSL EVP_MD_fetch"),
    ("repo", re.compile(r"""EVP_get_(?:cipher|digest)byname\s*\(\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\)"""), "__DYN__"),
    ("repo", re.compile(r"\bEVP_(aes_256_gcm|aes_128_gcm|aes_256_cbc|aes_128_cbc|chacha20_poly1305|sha256|sha384|sha512|sha3_256|sha3_512|sha1|md5)\s*\("), "OpenSSL EVP primitive"),
    ("repo", re.compile(r"\bRSA_generate_key(?:_ex)?\s*\("), "__CONST:RSA__"),
    ("repo", re.compile(r"\bEC_KEY_new_by_curve_name\s*\("), "__CONST:ECDSA__"),
    # Go stdlib / x/crypto
    ("repo", re.compile(r"\brsa\.GenerateKey\s*\([^,]+,\s*(\d{3,4})\s*\)"), "__RSA_BITS__"),
    ("repo", re.compile(r"\brsa\.(?:SignPSS|VerifyPSS)\b"), "__CONST:RSA-PSS__"),
    ("repo", re.compile(r"\brsa\.(?:EncryptOAEP|DecryptOAEP)\b"), "__CONST:RSA-OAEP__"),
    ("repo", re.compile(r"\brsa\.(?:SignPKCS1v15|VerifyPKCS1v15)\b"), "__CONST:RSA__"),
    ("repo", re.compile(r"\becdsa\.(?:GenerateKey|SignASN1|VerifyASN1|Sign|Verify)\b"), "__CONST:ECDSA__"),
    ("repo", re.compile(r"\belliptic\.(P256|P384|P521)\s*\("), "Go elliptic curve"),
    ("repo", re.compile(r"\btls\.(CurveP256|CurveP384|CurveP521|X25519)\b"), "Go crypto/tls CurveID"),
    ("repo", re.compile(r"\btls\.TLS_ECDHE_RSA_[A-Z0-9_]+\b"), "__CONST:ECDHE-P256__"),
    ("repo", re.compile(r"\btls\.TLS_ECDHE_ECDSA_[A-Z0-9_]+\b"), "__CONST:ECDSA-P256__"),
    ("repo", re.compile(r"\btls\.(TLS_AES_256_GCM_SHA384|TLS_AES_128_GCM_SHA256|TLS_CHACHA20_POLY1305_SHA256)\b"), "Go TLS 1.3 suite"),
    ("repo", re.compile(r"\bed25519\.(?:GenerateKey|Sign|Verify|NewKeyFromSeed)\b"), "__CONST:ED25519__"),
    ("repo", re.compile(r"\becdh\.(X25519|P256|P384|P521)\s*\("), "Go crypto/ecdh"),
    ("repo", re.compile(r"\bmlkem\.(?:GenerateKey768|NewDecapsulationKey768|NewEncapsulationKey768)\b"), "__CONST:ML-KEM-768__"),
    ("repo", re.compile(r"\bmlkem\.(?:GenerateKey1024|NewDecapsulationKey1024|NewEncapsulationKey1024)\b"), "__CONST:ML-KEM-1024__"),
    ("repo", re.compile(r"\bmlkem|\.(?:Encapsulate|Decapsulate)\s*\("), "__SKIP_IF_NOT_MLKEM__"),
    ("repo", re.compile(r"\b(sha256|sha512|sha1|md5)\.(?:New|Sum256|Sum512|Sum384|Sum)\s*\("), "Go hash"),
    ("repo", re.compile(r"\bsha3\.(?:New256|Sum256)\s*\("), "__CONST:SHA3-256__"),
    ("repo", re.compile(r"\bsha3\.(?:New512|Sum512)\s*\("), "__CONST:SHA3-512__"),
    ("repo", re.compile(r"\bsha3\.NewShake256\s*\("), "__CONST:SHAKE256__"),
    ("repo", re.compile(r"\bchacha20poly1305\.New(?:X)?\s*\("), "__CONST:CHACHA20-POLY1305__"),
    ("repo", re.compile(r"\bcipher\.NewGCM\s*\("), "__CONST:AES-256-GCM__"),
    ("repo", re.compile(r"\baes\.NewCipher\s*\("), "__CONST:AES-256__"),
    ("repo", re.compile(r"\bhmac\.New\s*\("), "__CONST:HMAC__"),
    # Shell / CLI / TLS / OpenSSH Config
    ("ssh-key", re.compile(r"\bssh-keygen\b[^\n]*?-t\s+(ed25519|rsa|ecdsa|dsa)\b", re.I), "ssh-keygen CLI"),
    ("repo", re.compile(r"\bopenssl\s+genpkey\b[^\n]*?-algorithm\s+([A-Za-z0-9_-]+)", re.I), "openssl genpkey CLI"),
    ("repo", re.compile(r"\bopenssl\s+req\b[^\n]*?-newkey\s+rsa:(\d{3,4})", re.I), "__RSA_BITS__"),
    ("repo", re.compile(r"\bopenssl\s+dgst\b[^\n]*?-(sha256|sha384|sha512|sha3-256|sha3-512|sha1|md5)\b", re.I), "openssl dgst CLI"),
    ("repo", re.compile(r"\bopenssl\s+enc\b[^\n]*?-(aes-256-cbc|aes-128-cbc|aes-256-gcm|aes-128-gcm|des3|des|rc4)\b", re.I), "openssl enc CLI"),
    ("repo", re.compile(r"\bopenssl\s+ecparam\b[^\n]*?-name\s+([A-Za-z0-9_-]+)", re.I), "openssl ecparam CLI"),
    ("repo", re.compile(r"\b(TLS_AES_256_GCM_SHA384|TLS_AES_128_GCM_SHA256|TLS_CHACHA20_POLY1305_SHA256|ECDHE-RSA-AES256-GCM-SHA384|ECDHE-RSA-AES128-GCM-SHA256|ECDHE-ECDSA-AES256-GCM-SHA384|ECDHE-ECDSA-AES128-GCM-SHA256|ECDHE-RSA-CHACHA20-POLY1305|ECDHE-ECDSA-CHACHA20-POLY1305|DHE-RSA-AES256-GCM-SHA384)\b"), "TLS cipher suite"),
    ("repo", re.compile(r"\bssl_ecdh_curve\s+([A-Za-z0-9_:-]+)\s*;"), "Nginx ssl_ecdh_curve"),
    ("ssh-key", re.compile(r"\b(mlkem768x25519-sha256|sntrup761x25519-sha512(?:@openssh\.com)?|curve25519-sha256(?:@libssh\.org)?|ecdh-sha2-nistp(?:256|384|521)|diffie-hellman-group(?:1|14|16|18)-(?:sha1|sha256|sha512)|diffie-hellman-group-exchange-sha256|ssh-ed25519|rsa-sha2-256|rsa-sha2-512|aes256-gcm@openssh\.com|aes128-gcm@openssh\.com|chacha20-poly1305@openssh\.com|hmac-sha2-256(?:-etm@openssh\.com)?|hmac-sha2-512(?:-etm@openssh\.com)?)\b", re.I), "SSH algorithm config"),
    # Local DKIM TXT & DNSSEC Zone records
    ("dkim", re.compile(r"v=DKIM1;\s*[^\"\n]*?\bk=(rsa|ed25519)\b", re.I), "DKIM TXT record"),
    ("dnssec", re.compile(r"\bIN\s+DNSKEY\s+(?:256|257)\s+3\s+(\d{1,2})\b"), "__DNSKEY_NUM__"),
    ("dnssec", re.compile(r"\bIN\s+DS\s+\d+\s+(\d{1,2})\s+\d+\s+[A-Fa-f0-9]+"), "__DNSKEY_NUM__"),
]


def _scan_lines(lines: list[str], rel: str) -> list[CryptoFinding]:
    findings: list[CryptoFinding] = []
    seen: set[tuple[int, str, str]] = set()
    for lineno, line in enumerate(lines, 1):
        if not line.strip():
            continue
        for surface, pat, tag in _LINE_PATTERNS:
            for m in pat.finditer(line):
                if tag == "__SKIP_IF_NOT_MLKEM__":
                    if not re.search(r"\b(?:ek|dk|kem|mlkem)\b", line, re.I) or "GenerateKey" in line or "NewEncap" in line or "NewDecap" in line:
                        continue
                    if not (".Encapsulate(" in line or ".Decapsulate(" in line):
                        continue
                    raw_alg = "ML-KEM"
                    ev = "Go crypto/mlkem Encapsulate/Decapsulate"
                elif tag == "__DYN_CONST__":
                    if "SigningMethod" in line:
                        continue
                    raw_alg = "DYNAMIC-ALGO"
                    ev = "Go jwt.Parse dynamic keyfunc algorithm"
                elif tag == "__DYN__":
                    ident = m.group(1)
                    if ident in ("true", "false", "null", "None"):
                        continue
                    raw_alg = "DYNAMIC-ALGO"
                    ev = f"Dynamic algorithm variable '{ident}'"
                elif tag.startswith("__CONST:") and tag.endswith("__"):
                    raw_alg = tag[8:-2]
                    ev = f"Explicit call ({m.group(0).strip()})"
                elif tag == "__RSA_BITS__":
                    raw_alg = f"RSA-{m.group(1)}"
                    ev = f"RSA-{m.group(1)} key parameter"
                elif tag == "__DNSKEY_NUM__":
                    num = int(m.group(1))
                    raw_alg = DNSSEC_ALG_MAP.get(num, f"DNSKEY-ALG-{num}")
                    ev = f"DNSSEC DNSKEY algorithm={num} ({raw_alg})"
                else:
                    raw_alg = m.group(1)
                    if surface == "dkim" and raw_alg.lower() == "rsa":
                        mp = re.search(r"\bp=([A-Za-z0-9+/=\s]{40,})", line)
                        bits = _der_spki_rsa_bits(mp.group(1)) if mp else None
                        raw_alg = f"RSA-{bits}" if bits else "RSA"
                    elif tag == "Node crypto.createHmac":
                        u = raw_alg.upper().replace("-", "")
                        raw_alg = f"HMAC-{u}" if u in ("SHA256", "SHA384", "SHA512") else "HMAC"
                    elif tag == "WebCrypto subtle" and raw_alg == "RSASSA-PKCS1-v1_5":
                        raw_alg = "RSA"
                    elif tag == "OpenSSL EVP primitive":
                        raw_alg = raw_alg.upper().replace("_", "-")
                    elif tag == "Go hash":
                        if raw_alg == "sha512" and "Sum384" in m.group(0):
                            raw_alg = "SHA-384"
                    elif tag == "JWT/JWS algorithm" and raw_alg.lower() == "none":
                        raw_alg = "JWT-NONE"
                    ev = f"{tag}: {raw_alg}"

                spec = resolve_algo(raw_alg, surface=surface)
                k = (lineno, surface, spec.canonical)
                if k not in seen:
                    seen.add(k)
                    findings.append(CryptoFinding(surface, raw_alg, spec, f"{rel}:{lineno}", ev))
    return findings


CODE_EXTENSIONS_C_STYLE = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".c", ".h", ".cc", ".cpp", ".hpp", ".go", ".rs", ".jsonc"}
CODE_EXTENSIONS_HASH_STYLE = {".sh", ".bash", ".zsh", ".yaml", ".yml", ".toml", ".conf", ".cfg", ".zone", ".bind"}


def scan_repository(repo_path: Path) -> list[CryptoFinding]:
    """Scan a repository directory while enforcing strict secret/key non-access boundaries."""
    repo_path = repo_path.resolve()
    if is_forbidden_dir(repo_path):
        return []
    findings: list[CryptoFinding] = []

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
            if lower.endswith(".pub") or fname in ("authorized_keys", "known_hosts"):
                findings.extend(scan_ssh_pubkey_file(fpath, repo_path))
                continue
            if lower.endswith((".crt", ".cer")) or (lower.endswith(".pem") and ("cert" in lower or "ca" in lower or "public" in lower)):
                findings.extend(scan_public_cert_file(fpath, repo_path))
                continue

            rel = f"{repo_path.name}/{fpath.relative_to(repo_path)}"
            if lower.endswith(".py"):
                try:
                    src = fpath.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                ast_hits = _scan_python_ast(src, rel)
                if ast_hits is not None:
                    findings.extend(ast_hits)
                # Also scan stripped lines for CLI/PQC string constants & DKIM/DNSSEC configs
                findings_lines = _scan_lines(_strip_hash_comments(src), rel)
                existing_loc_canon = {(f.location, f.spec.canonical) for f in findings}
                for fl in findings_lines:
                    if (fl.location, fl.spec.canonical) not in existing_loc_canon:
                        findings.append(fl)
            elif any(lower.endswith(ext) for ext in CODE_EXTENSIONS_C_STYLE):
                try:
                    src = fpath.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                findings.extend(_scan_lines(_strip_c_js_comments(src), rel))
            elif any(lower.endswith(ext) for ext in CODE_EXTENSIONS_HASH_STYLE) or lower in ("sshd_config", "ssh_config", "caddyfile", "dockerfile") or lower.endswith(".json"):
                if lower.endswith(".json"):
                    if sz > 65536:
                        continue
                    try:
                        src = fpath.read_text(encoding="utf-8", errors="ignore")
                    except OSError:
                        continue
                    if not any(k in src for k in ('"alg"', '"kty"', '"crv"', "ML-", "SLH-", "X25519MLKEM")):
                        continue
                    findings.extend(_scan_lines(src.splitlines(), rel))
                else:
                    try:
                        src = fpath.read_text(encoding="utf-8", errors="ignore")
                    except OSError:
                        continue
                    findings.extend(_scan_lines(_strip_hash_comments(src), rel))

    return findings


def probe_tls_endpoint(host: str, port: int = 443, timeout_s: float = 8.0) -> list[CryptoFinding]:
    """Probe a live TLS endpoint for negotiated key-exchange group, cipher suite, and certificate chain algorithms."""
    findings: list[CryptoFinding] = []
    loc = f"{host}:{port}"
    try:
        proc = subprocess.run(
            [
                OPENSSL_BIN,
                "s_client",
                "-connect",
                f"{host}:{port}",
                "-servername",
                host,
                "-groups",
                "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:X25519:P-256:P-384",
            ],
            input="",
            text=True,
            capture_output=True,
            timeout=timeout_s,
        )
        out = proc.stdout
    except Exception as exc:
        spec = resolve_algo("UNKNOWN-TLS", surface="tls-kex")
        return [CryptoFinding("tls-kex", "UNKNOWN-TLS", spec, loc, f"TLS probe error: {type(exc).__name__}")]

    if "BEGIN CERTIFICATE" not in out:
        spec = resolve_algo("UNKNOWN-TLS", surface="tls-kex")
        return [CryptoFinding("tls-kex", "UNKNOWN-TLS", spec, loc, "No TLS certificate returned")]

    # 1. Key exchange group
    m_grp = re.search(r"Negotiated TLS1\.3 group:\s*([A-Za-z0-9_-]+)", out)
    if m_grp:
        grp = m_grp.group(1)
        spec_g = resolve_algo(grp, surface="tls-kex")
        findings.append(CryptoFinding("tls-kex", grp, spec_g, loc, f"TLS negotiated key exchange group: {grp}"))
    else:
        m_tmp = re.search(r"(?:Peer|Server) Temp Key:\s*([A-Za-z0-9_-]+)(?:,\s*([A-Za-z0-9_-]+))?", out)
        if m_tmp:
            t1 = m_tmp.group(1)
            t2 = m_tmp.group(2) if (m_tmp.lastindex and m_tmp.lastindex >= 2) else None
            # e.g. "X25519, 253 bits" -> t1="X25519", t2="253" vs "ECDH, prime256v1, 256 bits" -> t2="prime256v1"
            grp = t2 if (t2 and not t2.isdigit()) else t1
            spec_g = resolve_algo(grp, surface="tls-kex")
            findings.append(CryptoFinding("tls-kex", grp, spec_g, loc, f"TLS negotiated temp key: {grp}"))
        else:
            findings.append(CryptoFinding("tls-kex", "UNKNOWN-TLS", resolve_algo("UNKNOWN-TLS"), loc, "TLS group not reported"))

    # 2. Symmetric cipher suite
    m_cip = re.search(r"Cipher is\s+([A-Za-z0-9_-]+)", out)
    if m_cip and m_cip.group(1) != "0000":
        cip = m_cip.group(1)
        findings.append(CryptoFinding("tls-cipher", cip, resolve_algo(cip, surface="tls-cipher"), loc, f"TLS cipher suite: {cip}"))

    # 3. Certificate chain public keys & signatures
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
            surface="tls-cert",
            raw_algorithm=pk_norm,
            spec=resolve_algo(pk_norm, surface="tls-cert"),
            location=f"{loc}#cert[{depth}]",
            evidence=f"Cert[{depth}] ({subj.strip()}) public key {pk_tok.strip()}, sigalg {sigalg}",
            metadata={"cert_depth": depth, "sigalg": sigalg},
        ))
    return findings


DEFAULT_DKIM_SELECTORS = ("default", "google", "k1", "s1", "s2", "selector1", "selector2", "cf2024-1", "mail", "resend", "amazonses")


def probe_dnssec_and_dkim(zone_domain: str, selectors: tuple[str, ...] = DEFAULT_DKIM_SELECTORS) -> list[CryptoFinding]:
    """Query DNSSEC (DNSKEY) and DKIM (_domainkey TXT) records for a domain."""
    findings: list[CryptoFinding] = []
    if not os.path.exists(DIG_BIN):
        return findings

    # 1. DNSSEC DNSKEY check
    try:
        out = subprocess.check_output(
            [DIG_BIN, "+short", "+time=3", "+tries=1", "DNSKEY", zone_domain],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=5,
        ).strip()
        if out:
            for idx, line in enumerate(out.splitlines(), 1):
                parts = line.split()
                if len(parts) >= 4 and parts[1] == "3" and parts[2].isdigit():
                    alg_num = int(parts[2])
                    alg_name = DNSSEC_ALG_MAP.get(alg_num, f"DNSKEY-ALG-{alg_num}")
                    findings.append(CryptoFinding(
                        surface="dnssec",
                        raw_algorithm=alg_name,
                        spec=resolve_algo(alg_name, surface="dnssec"),
                        location=f"dns://{zone_domain}#DNSKEY[{idx}]",
                        evidence=f"DNSKEY flags={parts[0]} alg={alg_num} ({alg_name})",
                    ))
        else:
            findings.append(CryptoFinding(
                surface="dnssec",
                raw_algorithm="DNSSEC-UNSIGNED",
                spec=resolve_algo("DNSSEC-UNSIGNED", surface="dnssec"),
                location=f"dns://{zone_domain}#DNSKEY",
                evidence=f"No DNSKEY record published for {zone_domain}",
            ))
    except Exception:
        findings.append(CryptoFinding(
            surface="dnssec",
            raw_algorithm="DNSSEC-UNSIGNED",
            spec=resolve_algo("DNSSEC-UNSIGNED", surface="dnssec"),
            location=f"dns://{zone_domain}#DNSKEY",
            evidence=f"DNSKEY lookup timed out or unavailable for {zone_domain}",
        ))

    # 2. DKIM TXT check across common selectors
    found_dkim = False
    for sel in selectors:
        qname = f"{sel}._domainkey.{zone_domain}"
        try:
            txt = subprocess.check_output(
                [DIG_BIN, "+short", "+time=2", "+tries=1", "TXT", qname],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=4,
            ).strip()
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
        findings.append(CryptoFinding(
            surface="dkim",
            raw_algorithm=kalg,
            spec=resolve_algo(kalg, surface="dkim"),
            location=f"dns://{qname}",
            evidence=f"DKIM selector '{sel}' public key ({kalg})",
        ))
    if not found_dkim:
        findings.append(CryptoFinding(
            surface="dkim",
            raw_algorithm="DKIM-UNOBSERVED",
            spec=resolve_algo("DKIM-UNOBSERVED", surface="dkim"),
            location=f"dns://_domainkey.{zone_domain}",
            evidence=f"No public DKIM record found across {len(selectors)} standard selectors",
        ))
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
