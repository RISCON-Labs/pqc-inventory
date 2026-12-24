"""Multi-ecosystem language scanners for pqc-inventory v0.7.2.

Covers:
  - Rust: RustCrypto crates, ring, aws_lc_rs, jsonwebtoken, rustls, oqs, sodiumoxide,
          dryoc, orion, openssl-rs, fips203/204/205, pqcrypto_*, libcrux, bcrypt/argon2/scrypt/pbkdf2/hkdf
  - C/C++: OpenSSL 3 EVP provider string-name APIs & low-level headers, Botan, wolfSSL/wolfCrypt,
           mbedTLS, liboqs, libsodium, Crypto++, libgcrypt, GnuTLS, reference argon2/blake3
  - Java: JCA/JCE (classic + PQC ML-KEM/ML-DSA/SLH-DSA/LMS/XMSS), BouncyCastle,
          Nimbus JOSE+JWT, Google Tink, Auth0 java-jwt, JJWT, Spring Security, Commons Codec
  - JS/TS: node:crypto, WebCrypto subtle, @noble/curves|ciphers|hashes|post-quantum,
           @simplewebauthn/COSE, tweetnacl, libsodium-wrappers, node-forge, jose,
           jsonwebtoken, crypto-js, bcrypt/argon2
  - Go: stdlib crypto/* (incl. crypto/mlkem, crypto/sha3, crypto/hkdf, crypto/pbkdf2),
        golang.org/x/crypto/*, cloudflare/circl, lestrrat-go/jwx, go-jose, smallstep/crypto,
        golang-jwt, blake3

Anti-FP guarantee:
  - Language-aware comment stripping & 1-to-1 column-aligned string-literal masking
  - Code-symbol matches run strictly on string-masked code (immune to prose/log/UI strings)
  - String-argument API matches verify the API call prefix starts outside string literals
  - Unqualified symbols are strictly gated on parsed imports / use trees / #include headers
  - AES-ECB suppresses redundant mode-less AES key/block hints; 3DES never emits single DES
"""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
import re
from typing import Callable

from .asset_rules import AssetHit, asset_spec, c_assets, go_assets, java_assets, js_assets, jsonwebtoken_default_hits, rust_assets
from .library_rules import (
    GO_SSH_CONSTS,
    PsaContext,
    boringssl_hits,
    expand_tink_template,
    go_hpke_hits,
    go_tink_hits,
    java_tink_hits,
    jjwt_hits,
    liboqs_hits,
    mbedtls_tls_suites,
    psa_hits,
    spring_hits,
    tls_group_hits,
)
from .taxonomy import AlgoSpec, resolve_algo


@dataclass
class CryptoFinding:
    surface: str  # repo | jwt | ssh-key | cert | dkim | dnssec | tls-kex | tls-cert | tls-cipher | runtime-lib
    raw_algorithm: str
    spec: AlgoSpec
    location: str  # e.g. path:line or host:443
    evidence: str
    metadata: dict[str, str] = field(default_factory=dict)


# =============================================================================
# COMMENT STRIPPER + 1-TO-1 COLUMN-ALIGNED STRING-LITERAL MASKER
# =============================================================================

def strip_comments_and_mask_strings(src: str, lang: str) -> tuple[list[str], list[str]]:
    """Strip comments while preserving exact line numbers AND build a 1-to-1 aligned string-masked view.

    Invariant:
      len(code_lines) == len(nostr_lines) == len(src.splitlines())
      len(code_lines[i]) == len(nostr_lines[i]) for every line i.
    Characters inside string/char literals appear verbatim in code_lines, and as spaces (' ')
    in nostr_lines (with outer quotes kept as quote chars so code tokens never merge).
    """
    raw_lines = src.splitlines()
    code_lines: list[str] = []
    nostr_lines: list[str] = []

    block_depth = 0  # Rust supports nested /* /* */ */; others use 0/1
    in_ml_str: str | None = None  # None | 'go_raw' | 'java_tb' | 'rust_raw' | 'rust_str' | 'cpp_raw' | 'js_tpl'
    raw_delim: str = ""
    tpl_expr_depth = 0  # JS template `${ ... }` brace nesting depth

    for line in raw_lines:
        cbuf: list[str] = []
        nbuf: list[str] = []
        i = 0
        n = len(line)
        in_sl_str: str | None = None  # single-line string quote ('"' or "'")

        while i < n:
            ch = line[i]
            nxt = line[i + 1] if i + 1 < n else ""

            # --- Active multi-line block comment ---
            if block_depth > 0:
                if lang == "rust" and ch == "/" and nxt == "*":
                    block_depth += 1
                    cbuf.extend((" ", " "))
                    nbuf.extend((" ", " "))
                    i += 2
                elif ch == "*" and nxt == "/":
                    block_depth -= 1
                    cbuf.extend((" ", " "))
                    nbuf.extend((" ", " "))
                    i += 2
                else:
                    cbuf.append(" ")
                    nbuf.append(" ")
                    i += 1
                continue

            # --- Active multi-line string states ---
            if in_ml_str == "go_raw":
                cbuf.append(ch)
                if ch == "`":
                    nbuf.append("`")
                    in_ml_str = None
                else:
                    nbuf.append(" ")
                i += 1
                continue

            if in_ml_str == "java_tb":
                if line[i:i + 3] == '"""':
                    cbuf.extend(('"', '"', '"'))
                    nbuf.extend(('"', '"', '"'))
                    in_ml_str = None
                    i += 3
                elif ch == "\\" and i + 1 < n:
                    cbuf.extend((ch, line[i + 1]))
                    nbuf.extend((" ", " "))
                    i += 2
                else:
                    cbuf.append(ch)
                    nbuf.append(" ")
                    i += 1
                continue

            if in_ml_str == "rust_raw":
                if line.startswith(raw_delim, i):
                    for c in raw_delim:
                        cbuf.append(c)
                        nbuf.append('"')
                    in_ml_str = None
                    i += len(raw_delim)
                else:
                    cbuf.append(ch)
                    nbuf.append(" ")
                    i += 1
                continue

            if in_ml_str == "cpp_raw":
                if line.startswith(raw_delim, i):
                    for c in raw_delim:
                        cbuf.append(c)
                        nbuf.append('"')
                    in_ml_str = None
                    i += len(raw_delim)
                else:
                    cbuf.append(ch)
                    nbuf.append(" ")
                    i += 1
                continue

            if in_ml_str == "rust_str":
                cbuf.append(ch)
                if ch == "\\" and i + 1 < n:
                    cbuf.append(line[i + 1])
                    nbuf.extend((" ", " "))
                    i += 2
                    continue
                if ch == '"':
                    nbuf.append('"')
                    in_ml_str = None
                else:
                    nbuf.append(" ")
                i += 1
                continue

            if in_ml_str == "js_tpl" and tpl_expr_depth == 0:
                if ch == "\\" and i + 1 < n:
                    cbuf.extend((ch, line[i + 1]))
                    nbuf.extend((" ", " "))
                    i += 2
                    continue
                if ch == "`":
                    cbuf.append("`")
                    nbuf.append("`")
                    in_ml_str = None
                    i += 1
                    continue
                if ch == "$" and nxt == "{":
                    cbuf.extend(("$", "{"))
                    nbuf.extend(("$", "{"))
                    tpl_expr_depth = 1
                    i += 2
                    continue
                cbuf.append(ch)
                nbuf.append(" ")
                i += 1
                continue

            # --- Active single-line string literal ---
            if in_sl_str is not None:
                cbuf.append(ch)
                if ch == "\\" and i + 1 < n:
                    cbuf.append(line[i + 1])
                    nbuf.extend((" ", " "))
                    i += 2
                    continue
                if ch == in_sl_str:
                    nbuf.append(ch)
                    in_sl_str = None
                else:
                    nbuf.append(" ")
                i += 1
                continue

            # --- Comments ---
            if ch == "/" and nxt == "/":
                # Line comment ends the line (preserve equal length: stop appending to both)
                break
            if ch == "/" and nxt == "*":
                block_depth = 1
                cbuf.extend((" ", " "))
                nbuf.extend((" ", " "))
                i += 2
                continue

            # --- JS template `${ ... }` expression brace tracking ---
            if in_ml_str == "js_tpl" and tpl_expr_depth > 0:
                if ch == "{":
                    tpl_expr_depth += 1
                    cbuf.append(ch)
                    nbuf.append(ch)
                    i += 1
                    continue
                if ch == "}":
                    tpl_expr_depth -= 1
                    cbuf.append(ch)
                    nbuf.append(ch)
                    i += 1
                    continue

            # --- Language-specific string starts ---
            if lang == "rust":
                # Raw string: r"...", r#"..."#, br#"..."#, cr#"..."#
                if ch == "r":
                    prev_ok = (i == 0) or (not (line[i - 1].isalnum() or line[i - 1] == "_")) or (
                        line[i - 1] in ("b", "c") and (i == 1 or not (line[i - 2].isalnum() or line[i - 2] == "_"))
                    )
                    if prev_ok:
                        j = i + 1
                        while j < n and line[j] == "#":
                            j += 1
                        if j < n and line[j] == '"':
                            hashes = j - (i + 1)
                            for k in range(i, j + 1):
                                cbuf.append(line[k])
                                nbuf.append('"' if k == j else " ")
                            in_ml_str = "rust_raw"
                            raw_delim = '"' + ("#" * hashes)
                            i = j + 1
                            continue
                if ch == '"':
                    cbuf.append('"')
                    nbuf.append('"')
                    in_ml_str = "rust_str"
                    i += 1
                    continue
                if ch == "'":
                    # Distinguish Rust char literals ('a', '\n', '\x41', '\u{1234}') from lifetimes ('a, 'static, '_)
                    if i + 1 < n and line[i + 1] == "\\":
                        # Escaped char literal up to closing '
                        j = i + 2
                        if j < n:
                            j += 1
                        while j < n and line[j] != "'":
                            j += 1
                        if j < n and line[j] == "'":
                            for k in range(i, j + 1):
                                cbuf.append(line[k])
                                nbuf.append("'" if k in (i, j) else " ")
                            i = j + 1
                            continue
                    elif i + 2 < n and line[i + 2] == "'" and line[i + 1] != "'":
                        cbuf.extend((line[i], line[i + 1], line[i + 2]))
                        nbuf.extend(("'", " ", "'"))
                        i += 3
                        continue
                    # Otherwise it is a Rust lifetime ('a, 'static) — emit as normal code!
                    cbuf.append("'")
                    nbuf.append("'")
                    i += 1
                    continue

            elif lang == "go":
                if ch == "`":
                    cbuf.append("`")
                    nbuf.append("`")
                    in_ml_str = "go_raw"
                    i += 1
                    continue
                if ch in ('"', "'"):
                    in_sl_str = ch
                    cbuf.append(ch)
                    nbuf.append(ch)
                    i += 1
                    continue

            elif lang == "java":
                if line[i:i + 3] == '"""':
                    cbuf.extend(('"', '"', '"'))
                    nbuf.extend(('"', '"', '"'))
                    in_ml_str = "java_tb"
                    i += 3
                    continue
                if ch in ('"', "'"):
                    in_sl_str = ch
                    cbuf.append(ch)
                    nbuf.append(ch)
                    i += 1
                    continue

            elif lang in ("c", "cpp"):
                # C++ raw string R"delim(...)delim"
                if lang == "cpp" and ch == "R" and nxt == '"' and (i == 0 or not (line[i - 1].isalnum() or line[i - 1] == "_")):
                    paren = line.find("(", i + 2)
                    if paren != -1 and paren - (i + 2) <= 16:
                        delim = line[i + 2:paren]
                        if all(c not in " \t()\\" for c in delim):
                            for k in range(i, paren + 1):
                                cbuf.append(line[k])
                                nbuf.append('"' if k == paren else " ")
                            in_ml_str = "cpp_raw"
                            raw_delim = f"){delim}\""
                            i = paren + 1
                            continue
                if ch == '"':
                    in_sl_str = '"'
                    cbuf.append('"')
                    nbuf.append('"')
                    i += 1
                    continue
                if ch == "'":
                    # C++14 digit separator: 100'000
                    if i > 0 and i + 1 < n and line[i - 1] in "0123456789abcdefABCDEF" and line[i + 1] in "0123456789abcdefABCDEF":
                        cbuf.append("'")
                        nbuf.append("'")
                        i += 1
                        continue
                    in_sl_str = "'"
                    cbuf.append("'")
                    nbuf.append("'")
                    i += 1
                    continue

            elif lang == "js":
                if ch == "`" and in_ml_str is None:
                    cbuf.append("`")
                    nbuf.append("`")
                    in_ml_str = "js_tpl"
                    tpl_expr_depth = 0
                    i += 1
                    continue
                if ch in ('"', "'"):
                    in_sl_str = ch
                    cbuf.append(ch)
                    nbuf.append(ch)
                    i += 1
                    continue

            # Normal code character
            cbuf.append(ch)
            nbuf.append(ch)
            i += 1

        code_lines.append("".join(cbuf))
        nostr_lines.append("".join(nbuf))

    return code_lines, nostr_lines


def _outside_str(nostr: str, pos: int) -> bool:
    return 0 <= pos < len(nostr) and nostr[pos] not in (" ", '"', "'", "`")


def _emit(
    findings: list[CryptoFinding],
    seen: set[tuple[int, str, str]],
    rel: str,
    lineno: int,
    surface: str,
    raw_alg: str,
    ev: str,
    meta: dict[str, str] | None = None,
    call: int = 0,
) -> None:
    """Add a finding unless the same algorithm is already reported on this line. call numbers a repeated call on one line."""
    spec = resolve_algo(raw_alg, surface=surface)
    if spec.family == "UNKNOWN" and raw_alg != "DYNAMIC-ALGO":
        return
    k = (lineno, surface, spec.canonical if call == 0 else f"{spec.canonical}#{call}")
    if k not in seen:
        seen.add(k)
        findings.append(CryptoFinding(surface, raw_alg, spec, f"{rel}:{lineno}", ev, metadata=dict(meta or {})))
    elif surface == "ssh-key":  # one line may list several names of one algorithm: diffie-hellman-group14-sha256,...group16-sha512
        first = next((f for f in reversed(findings) if f.spec.canonical == spec.canonical and f.location == f"{rel}:{lineno}"), None)
        if first and raw_alg != first.raw_algorithm:
            names = first.metadata.get("also_named", "").split(",") if "also_named" in first.metadata else []
            if raw_alg not in names:
                first.metadata["also_named"] = ",".join([*names, raw_alg])


def ssh_tokens(name: str) -> list[str]:
    """Algorithms behind an SSH name, keeping the name itself where it resolves to the same algorithm."""
    toks = _GO_SSH_ALGO_MAP.get(name, ())
    if len(toks) == 1 and resolve_algo(name, surface="ssh-key").canonical == resolve_algo(toks[0], surface="ssh-key").canonical:
        return [name]
    return list(toks)


def sized(tok: str, text: str) -> str:
    """tok with the key or digest size that is written at the call, when exactly one size is written there."""
    if tok == "SHA-256":
        found = set(re.findall(r"(?i)sha(?:2?[-_])?(224|256|384|512)", text))
        return f"SHA-{found.pop()}" if len(found) == 1 else tok
    if tok.startswith("AES-256"):
        found = {a or b for a, b in re.findall(r"(?i)aes[-_]?(128|192|256)|\bA(128|192|256)(?=GCM|KW|CBC)", text)}
        return tok.replace("256", found.pop(), 1) if len(found) == 1 else tok
    return tok


def add_assets(findings: list[CryptoFinding], rel: str, hits: Iterable[AssetHit]) -> None:
    """Report certificate, protocol, key-material and random-draw assets; two calls on one line are two assets."""
    seen: set[tuple[int, int, str, str]] = set()
    for lineno, col, kind, label, ev in hits:
        if (lineno, col, kind, label) in seen:
            continue
        seen.add((lineno, col, kind, label))
        findings.append(CryptoFinding(f"asset-{kind}", label, asset_spec(kind, label), f"{rel}:{lineno}", ev))


def join_open_calls(code_lines: list[str], nostr_lines: list[str]) -> None:
    """`createCipheriv(` with "aes-256-gcm" on the next line: copy that literal to the line of the call."""
    for i in range(len(nostr_lines) - 1):
        if not nostr_lines[i].rstrip().endswith("("):
            continue
        j = i + 1
        while j < len(nostr_lines) and j < i + 4 and not nostr_lines[j].strip():
            j += 1
        m = re.match(r"""\s*(["'`])( *)\1\s*[,)]""", nostr_lines[j]) if j < len(nostr_lines) else None
        if m:
            start = m.start(1)
            pad = " " * (max(len(code_lines[i]), len(nostr_lines[i])) - len(code_lines[i]))
            code_lines[i] += pad + code_lines[j][start:m.end()]
            nostr_lines[i] = nostr_lines[i].ljust(len(code_lines[i]) - (m.end() - start)) + nostr_lines[j][start:m.end()]


def finalize_file_findings(findings: list[CryptoFinding]) -> list[CryptoFinding]:
    """Apply file-level precision refinements:
    - If AES-ECB is detected and all strong AES findings are mode-less hints (e.g., SecretKeySpec("AES"),
      aes::Aes128, mbedtls_aes_init/setkey, AES_set_encrypt_key), drop the redundant AES hints.
    - If 3DES is detected and all DES findings are key-setup-only hints (e.g., DES_set_key*), drop them.
    """
    has_aes_ecb = any(f.spec.family == "AES-ECB" for f in findings)
    has_explicit_aes = any(f.spec.family == "AES" and f.metadata.get("hint") != "modeless_aes" for f in findings)
    has_3des = any(f.spec.family == "3DES" for f in findings)
    explicit = {f.spec.family for f in findings if f.metadata.get("hint") != "type_ref"}
    type_only: set[str] = set()
    has_explicit_des = any(f.spec.family == "DES" and f.metadata.get("hint") != "des_setup" for f in findings)

    out: list[CryptoFinding] = []
    for f in findings:
        if f.metadata.get("hint") == "type_ref":  # `key *rsa.PublicKey` names a type; one line stands for it if nothing else does
            if f.spec.family in explicit or f.spec.family in type_only:
                continue
            type_only.add(f.spec.family)
        if has_aes_ecb and not has_explicit_aes and f.spec.family == "AES" and f.metadata.get("hint") == "modeless_aes":
            continue
        if has_3des and not has_explicit_des and f.spec.family == "DES" and f.metadata.get("hint") == "des_setup":
            continue
        out.append(f)
    return out


# =============================================================================
# SHARED TLS CIPHER SUITE & GROUP EXPANDERS
# =============================================================================

def expand_tls_cipher_suite(suite: str) -> list[str]:
    """Decompose an active TLS/OpenSSL cipher suite token into its underlying algorithm tokens.

    Explicitly ignores OpenSSL negation/removal tokens prefixed by '!' or '-'.
    """
    s = suite.strip()
    if not s or s.startswith(("!", "-")):
        return []
    u = s.lstrip("+@").upper()
    if not u or u in ("HIGH", "MEDIUM", "LOW", "DEFAULT", "COMPLEMENTOFDEFAULT", "COMPLEMENTOFALL", "ALL", "ANULL", "ENULL", "EXPORT", "SRP", "PSK", "KEX", "STRENGTH"):
        return []
    out: list[str] = []
    # Key exchange
    if "ECDHE" in u:
        out.append("ECDHE-P256")
    elif re.search(r"(^|[-_])DHE([-_]|$)", u) or u.startswith("EDH-"):
        out.append("DH")
    # Authentication
    if "ECDSA" in u:
        out.append("ECDSA")
    elif "RSA" in u:
        out.append("RSA")
    elif "DSS" in u:
        out.append("DSA")
    # Symmetric cipher (3DES before DES; AES-ECB before AES!)
    if "CHACHA20" in u:
        out.append("CHACHA20-POLY1305")
    elif "AES" in u and "ECB" in u:
        out.append("AES-ECB")
    elif "AES256" in u or "AES_256" in u or "AES-256" in u:
        out.append("AES-256-GCM" if "GCM" in u else "AES-256-CBC")
    elif "AES128" in u or "AES_128" in u or "AES-128" in u:
        out.append("AES-128-GCM" if "GCM" in u else "AES-128-CBC")
    elif "3DES" in u or "DES-CBC3" in u or "DES_CBC3" in u or "DESEDE" in u:
        out.append("3DES")
    elif re.search(r"(^|[-_])DES([-_]|$)", u):
        out.append("DES")
    elif "RC4" in u:
        out.append("RC4")
    elif re.search(r"(^|[-_])RC2([-_]|$)", u):
        out.append("RC2")
    elif "BLOWFISH" in u or re.search(r"(^|[-_])BF([-_]|$)", u):
        out.append("BLOWFISH")
    # Hash / PRF
    if "SHA384" in u:
        out.append("SHA-384")
    elif "SHA256" in u:
        out.append("SHA-256")
    elif "SHA512" in u:
        out.append("SHA-512")
    elif "MD5" in u:
        out.append("MD5")
    elif u.endswith("-SHA") or u.endswith("_SHA") or "SHA1" in u:
        out.append("SHA-1")
    return out


def expand_tls_group(tok: str) -> str | None:
    s = tok.strip()
    if not s or s.startswith(("!", "-")):
        return None
    u = s.lstrip("+*?").upper()
    if not u:
        return None
    if u in ("X25519MLKEM768", "SECP256R1MLKEM768", "SECP384R1MLKEM1024", "X448MLKEM1024", "X25519KYBER768DRAFT00", "X25519KYBER768", "MLKEM768X25519", "XWING"):
        return "X25519MLKEM768" if "X25519" in u else (u if u != "XWING" else "XWING")
    if u in ("MLKEM512", "ML-KEM-512", "MLKEM768", "ML-KEM-768", "MLKEM1024", "ML-KEM-1024"):
        return "ML-KEM-512" if "512" in u else ("ML-KEM-1024" if "1024" in u else "ML-KEM-768")
    if u in ("X25519", "CURVE25519"):
        return "X25519"
    if u == "X448":
        return "X448"
    if u in ("P-256", "P256", "PRIME256V1", "SECP256R1", "NISTP256"):
        return "ECDHE-P256"
    if u in ("P-384", "P384", "SECP384R1", "NISTP384"):
        return "ECDHE-P384"
    if u in ("P-521", "P521", "SECP521R1", "NISTP521"):
        return "ECDH"
    if u.startswith("FFDHE"):
        return "DH"
    return None


def _parse_botan_spec(spec_str: str) -> list[str]:
    """Parse Botan algorithm specs like 'AES-256/GCM', 'AES-128/ECB', 'HMAC(SHA-256)', 'PBKDF2(SHA-256)', 'SHA-3(256)'."""
    s = spec_str.strip()
    if not s:
        return []
    u = s.upper()
    out: list[str] = []

    # Outer wrappers like HMAC(SHA-256), HKDF(SHA-256), PBKDF2(SHA-256), OAEP(SHA-256), EMSA-PSS(SHA-256)
    m_wrap = re.match(r"^([A-Z0-9_/-]+)\s*\(([^)]+)\)$", u)
    if m_wrap:
        outer, inner = m_wrap.group(1), m_wrap.group(2).strip()
        if outer == "SHA-3":
            return [f"SHA3-{inner}" if inner in ("224", "256", "384", "512") else "SHA3-256"]
        if outer == "BLAKE2B":
            return ["BLAKE2B"]
        if outer == "BLAKE2S":
            return ["BLAKE2S"]
        if outer == "HMAC":
            if "SHA-1" in inner or "SHA1" in inner:
                return ["SHA-1"]
            if "MD5" in inner:
                return ["MD5"]
            out.append("HMAC")
            out.extend(_parse_botan_spec(inner))
            return out
        if outer in ("HKDF", "PBKDF2", "KDF2", "ARGON2ID", "ARGON2I", "SCRYPT"):
            out.append("HKDF" if outer == "HKDF" else ("PBKDF2" if outer == "PBKDF2" else outer))
            out.extend(_parse_botan_spec(inner))
            return out
        if "OAEP" in outer or "PSS" in outer or "EMSA" in outer or "EME" in outer:
            out.append("RSA-OAEP" if "OAEP" in outer else ("RSA-PSS" if "PSS" in outer else "RSA"))
            out.extend(_parse_botan_spec(inner))
            return out

    # Slash modes: AES-256/GCM, AES-128/ECB, 3DES/CBC, DES/CBC, Blowfish/CBC, ChaCha20Poly1305
    if "/" in u:
        base, rest = u.split("/", 1)
        if base.startswith("AES"):
            return ["AES-ECB" if "ECB" in rest else base]
        if base in ("3DES", "TRIPLEDES", "DESEDE"):
            return ["3DES"]
        if base == "DES":
            return ["DES"]
        if base == "BLOWFISH":
            return ["BLOWFISH"]
        if base in ("RC4", "ARC4"):
            return ["RC4"]
        if base == "RC2":
            return ["RC2"]
        if "CHACHA20" in base:
            return ["CHACHA20-POLY1305"]

    return [u]


# =============================================================================
# 1. C / C++ ECOSYSTEM SCANNER
# =============================================================================

_C_EVP_MAP: dict[str, str] = {
    "aes_256_gcm": "AES-256-GCM", "aes_128_gcm": "AES-128-GCM", "aes_192_gcm": "AES-192-GCM",
    "aes_256_cbc": "AES-256-CBC", "aes_128_cbc": "AES-128-CBC", "aes_192_cbc": "AES-192",
    "aes_256_ctr": "AES-256-CTR", "aes_128_ctr": "AES-128", "aes_192_ctr": "AES-192",
    "aes_256_cfb": "AES-256", "aes_128_cfb": "AES-128", "aes_256_cfb128": "AES-256", "aes_128_cfb128": "AES-128",
    "aes_256_ofb": "AES-256", "aes_128_ofb": "AES-128",
    "aes_256_ccm": "AES-256", "aes_128_ccm": "AES-128", "aes_256_xts": "AES-256", "aes_128_xts": "AES-128",
    "aes_128_ecb": "AES-ECB", "aes_192_ecb": "AES-ECB", "aes_256_ecb": "AES-ECB",
    "chacha20_poly1305": "CHACHA20-POLY1305", "chacha20": "CHACHA20-POLY1305",
    "des_cbc": "DES", "des_ecb": "DES", "des_cfb": "DES", "des_cfb64": "DES", "des_ofb": "DES",
    "des_ede": "3DES", "des_ede_cbc": "3DES", "des_ede_ecb": "3DES",
    "des_ede3_cbc": "3DES", "des_ede3_ecb": "3DES", "des_ede3_cfb": "3DES", "des_ede3_cfb64": "3DES",
    "des_ede3_ofb": "3DES", "des_ede3": "3DES",
    "rc4": "RC4", "rc4_40": "RC4", "rc4_hmac_md5": "RC4",
    "rc2_cbc": "RC2", "rc2_ecb": "RC2", "rc2_cfb": "RC2", "rc2_ofb": "RC2", "rc2_40_cbc": "RC2", "rc2_64_cbc": "RC2",
    "bf_cbc": "BLOWFISH", "bf_ecb": "BLOWFISH", "bf_cfb": "BLOWFISH", "bf_ofb": "BLOWFISH",
    "sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512", "sha224": "SHA-224",
    "sha512_224": "SHA-224", "sha512_256": "SHA-256",
    "sha3_224": "SHA3-224", "sha3_256": "SHA3-256", "sha3_384": "SHA3-384", "sha3_512": "SHA3-512",
    "shake128": "SHAKE128", "shake256": "SHAKE256",
    "blake2b512": "BLAKE2B", "blake2s256": "BLAKE2S",
    "sha1": "SHA-1", "md5": "MD5", "md4": "MD4",
}


def scan_c_cpp(src: str, rel: str) -> list[CryptoFinding]:
    lang = "cpp" if rel.lower().endswith((".cc", ".cpp", ".hpp", ".cxx")) else "c"
    code_lines, nostr_lines = strip_comments_and_mask_strings(src, lang)
    join_open_calls(code_lines, nostr_lines)
    findings: list[CryptoFinding] = []
    seen: set[tuple[int, str, str]] = set()

    code_joined = "\n".join(code_lines)
    nostr_joined = "\n".join(nostr_lines)

    # Detect included crypto library headers (from comment-stripped lines)
    inc_openssl = bool(re.search(r'#\s*include\s*[<"]openssl/', code_joined))
    inc_botan = bool(re.search(r'#\s*include\s*[<"]botan/', code_joined))
    inc_wolfssl = bool(re.search(r'#\s*include\s*[<"]wolfssl/', code_joined))
    inc_mbedtls = bool(re.search(r'#\s*include\s*[<"](?:mbedtls|psa)/', code_joined))
    inc_sodium = bool(re.search(r'#\s*include\s*[<"](?:sodium(?:\.h|/)|crypto_(?:hash|auth|aead|sign|box|kx|kdf|pwhash|scalarmult|generichash)[a-z0-9_]*\.h)', code_joined))
    inc_cryptopp = bool(re.search(r'#\s*include\s*[<"](?:cryptopp|crypto\+\+)/', code_joined))
    using_botan = inc_botan and bool(re.search(r"\busing\s+(?:namespace\s+Botan|Botan::)", nostr_joined))
    using_cryptopp = inc_cryptopp and bool(re.search(r"\busing\s+(?:namespace\s+CryptoPP|CryptoPP::)", nostr_joined))

    psa_ctx = PsaContext(nostr_joined)

    # Collect intra-file C string constant bindings (e.g., const char *alg = "ML-KEM-768";)
    c_str_consts: dict[str, str] = {}
    for cm in re.finditer(r'\b(?:const\s+)?char\s*(?:\*\s*([A-Za-z_][A-Za-z0-9_]*)|([A-Za-z_][A-Za-z0-9_]*)\s*\[\s*\])\s*=\s*"([A-Za-z0-9_./+-]+)"', code_joined):
        if _outside_str(nostr_joined, cm.start()):
            c_str_consts[cm.group(1) or cm.group(2)] = cm.group(3)

    # --- Multi-line OpenSSL 3 string-name EVP provider calls ---
    evp_str_api_pat = re.compile(
        r"\b(EVP_PKEY_Q_keygen|EVP_PKEY_CTX_new_from_name|EVP_PKEY_new_raw_(?:public|private)_key_ex"
        r"|EVP_Q_digest|EVP_Q_mac|EVP_MAC_fetch|EVP_KDF_fetch|EVP_CIPHER_fetch|EVP_MD_fetch"
        r"|EVP_SIGNATURE_fetch|EVP_KEM_fetch|EVP_ASYM_CIPHER_fetch|EVP_KEYEXCH_fetch|EVP_KEYMGMT_fetch"
        r"|EVP_DigestSignInit_ex|EVP_DigestVerifyInit_ex|EVP_get_(?:cipher|digest)byname)\s*\(([^;]{0,360}?)\)",
        re.S,
    )
    for m in evp_str_api_pat.finditer(code_joined):
        if not _outside_str(nostr_joined, m.start()):
            continue
        api_name, args_chunk = m.group(1), m.group(2)
        lineno = code_joined[:m.start()].count("\n") + 1
        lits = re.findall(r'"([A-Za-z0-9_./+-]+)"', args_chunk)
        emitted_any = False
        for lit in lits:
            # Skip OpenSSL property queries like "provider=default" or "fips=yes"
            if "=" in lit or lit.lower() in ("default", "fips", "legacy", "base"):
                continue
            spec = resolve_algo(lit, surface="repo")
            if spec.family != "UNKNOWN":
                _emit(findings, seen, rel, lineno, "repo", lit, f"OpenSSL {api_name}({lit})")
                emitted_any = True
        if not emitted_any:
            for ident in re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\b", args_chunk):
                val = c_str_consts.get(ident)
                if val and "=" not in val and val.lower() not in ("default", "fips", "legacy", "base"):
                    spec = resolve_algo(val, surface="repo")
                    if spec.family != "UNKNOWN":
                        _emit(findings, seen, rel, lineno, "repo", val, f"OpenSSL {api_name}({ident}={val})")
                        emitted_any = True
        if not emitted_any and api_name in ("EVP_PKEY_Q_keygen", "EVP_get_cipherbyname", "EVP_get_digestbyname"):
            # Dynamic algorithm variable passed (no string literal)
            if not lits and re.search(r",\s*[a-zA-Z_][a-zA-Z0-9_]*\s*$|^\s*[a-zA-Z_][a-zA-Z0-9_]*\s*$", args_chunk.strip()):
                arg_tail = args_chunk.strip().split(",")[-1].strip()
                if arg_tail and arg_tail != "NULL":
                    _emit(findings, seen, rel, lineno, "repo", "DYNAMIC-ALGO", f"Dynamic {api_name}({arg_tail})")

    # Multi-line SSL(_CTX)_set1_groups/curves_list & set_cipher(_list|suites)
    for m in re.finditer(r'SSL(?:_CTX)?_set1_(?:groups|curves)_list\s*\([^;]{0,120}?,\s*"([^"]+)"\s*\)', code_joined, re.S):
        if not _outside_str(nostr_joined, m.start()):
            continue
        lineno = code_joined[:m.start()].count("\n") + 1
        for g in re.split(r"[:,\s/]+", m.group(1)):
            if not g or g.startswith(("!", "-")):
                continue
            # A TLS group is a key-exchange choice, so P-256 here is ECDHE, not ECDSA
            grp = expand_tls_group(g)
            if grp:
                _emit(findings, seen, rel, lineno, "repo", grp, f"OpenSSL TLS group {g}")
    for m in re.finditer(r'SSL(?:_CTX)?_set_cipher(?:_list|suites)\s*\([^;]{0,120}?,\s*"([^"]+)"\s*\)', code_joined, re.S):
        if not _outside_str(nostr_joined, m.start()):
            continue
        lineno = code_joined[:m.start()].count("\n") + 1
        for suite in re.split(r"[:,\s]+", m.group(1)):
            for tok in expand_tls_cipher_suite(suite):
                _emit(findings, seen, rel, lineno, "repo", tok, f"OpenSSL TLS cipher {suite}")

    # Multi-line OSSL_PARAM_construct_utf8_string for digest / group / cipher / mac (literal OR OSSL_*_PARAM_* macro)
    for m in re.finditer(
        r'OSSL_PARAM_construct_utf8_string\s*\([^;]{0,220}?(?:"(digest|digest-name|group|cipher|mac)"|OSSL_[A-Z0-9_]*PARAM_(DIGEST|GROUP_NAME|CIPHER|MAC))\s*,\s*(?:\(char\s*\*\)\s*)?"([A-Za-z0-9_./+-]+)"',
        code_joined,
        re.S,
    ):
        if not _outside_str(nostr_joined, m.start()):
            continue
        lineno = code_joined[:m.start()].count("\n") + 1
        key_name = m.group(1) or m.group(2)
        _emit(findings, seen, rel, lineno, "repo", m.group(3), f"OpenSSL OSSL_PARAM {key_name}={m.group(3)}")

    # Multi-line Botan ::create / ::create_or_throw / create_private_key / PK_Signer / PK_Encryptor_EME calls
    botan_create_pat = re.compile(
        r'(?:Botan::)?(HashFunction|Cipher_Mode|AEAD_Mode|BlockCipher|StreamCipher|MessageAuthenticationCode|KDF|PasswordHashFamily)'
        r'\s*::\s*create(?:_or_throw)?\s*\(\s*"([^"]+)"',
    )
    for m in botan_create_pat.finditer(code_joined):
        if not _outside_str(nostr_joined, m.start()):
            continue
        if "Botan::" not in m.group(0) and not using_botan:
            continue
        lineno = code_joined[:m.start()].count("\n") + 1
        for tok in _parse_botan_spec(m.group(2)):
            _emit(findings, seen, rel, lineno, "repo", tok, f"Botan {m.group(1)}({m.group(2)})")
    for m in re.finditer(r'(?:Botan::)?create_private_key\s*\(\s*"([^"]+)"', code_joined):
        if not _outside_str(nostr_joined, m.start()):
            continue
        if "Botan::" not in m.group(0) and not using_botan:
            continue
        lineno = code_joined[:m.start()].count("\n") + 1
        _emit(findings, seen, rel, lineno, "repo", m.group(1), f"Botan create_private_key({m.group(1)})")
    for m in re.finditer(
        r'(?:Botan::)?PK_(?:Signer|Verifier|Encryptor_EME|Decryptor_EME|KEM_Encryptor|KEM_Decryptor)\s*\([^;]{0,180}?"([^"]+)"',
        code_joined,
        re.S,
    ):
        if not _outside_str(nostr_joined, m.start()):
            continue
        if "Botan::" not in m.group(0) and not using_botan:
            continue
        lineno = code_joined[:m.start()].count("\n") + 1
        for tok in _parse_botan_spec(m.group(1)):
            _emit(findings, seen, rel, lineno, "repo", tok, f"Botan PK scheme({m.group(1)})")

    for lineno, (cline, nline) in enumerate(zip(code_lines, nostr_lines), 1):
        if not nline.strip():
            continue

        # --- OpenSSL EVP & NID & TLS ---
        for m in re.finditer(r"\bEVP_RSA_gen\s*\(\s*(\d{3,4})\s*\)", nline):
            _emit(findings, seen, rel, lineno, "repo", f"RSA-{m.group(1)}", f"OpenSSL EVP_RSA_gen({m.group(1)})")
        for m in re.finditer(r'\bEVP_EC_gen\s*\(\s*"([A-Za-z0-9_-]+)"\s*\)', cline):
            if _outside_str(nline, m.start()):
                _emit(findings, seen, rel, lineno, "repo", m.group(1), f"OpenSSL EVP_EC_gen({m.group(1)})")
        # "const EVP_MD *EVP_sha256(void);" is a declaration, not a use
        for m in re.finditer(r"\bEVP_([a-z0-9_]+)\s*\((?!\s*void\s*\))", nline):
            tok = _C_EVP_MAP.get(m.group(1))
            if tok:
                _emit(findings, seen, rel, lineno, "repo", tok, f"OpenSSL EVP_{m.group(1)}()")
        # The same functions named without a call: a macro body, a function pointer or a table entry
        if inc_openssl and not re.match(r"\s*#\s*(?:undef|if|ifdef|ifndef|elif)\b|\s*#\s*define\s+EVP_", nline):
            for m in re.finditer(r"(?:(?<=[=,{(?:&|\s])|^)EVP_([a-z0-9_]+)\b(?!\s*\()", nline):
                tok = _C_EVP_MAP.get(m.group(1))
                if tok:
                    _emit(findings, seen, rel, lineno, "repo", tok, f"OpenSSL EVP_{m.group(1)} passed by name")
        for m in re.finditer(r"\bEVP_get_(?:digest|cipher)bynid\s*\(\s*NID_(\w+)\s*\)", nline):
            tok = _C_EVP_MAP.get(m.group(1))
            if tok:
                _emit(findings, seen, rel, lineno, "repo", tok, f"OpenSSL NID_{m.group(1)}")
        for m in re.finditer(r"\bEVP_PKEY_(RSA_PSS|RSA|EC|ED25519|ED448|X25519|X448|DSA|DHX|DH|HMAC|HKDF|SCRYPT)\b", nline):
            p = m.group(1)
            tok = "DH" if p == "DHX" else ("RSA-PSS" if p == "RSA_PSS" else p)
            _emit(findings, seen, rel, lineno, "repo", tok, f"OpenSSL EVP_PKEY_{p}")
        if re.search(r"\bPKCS5_PBKDF2_HMAC_SHA1\s*\(", nline):
            _emit(findings, seen, rel, lineno, "repo", "PBKDF2", "OpenSSL PKCS5_PBKDF2_HMAC_SHA1")
            _emit(findings, seen, rel, lineno, "repo", "SHA-1", "OpenSSL PKCS5_PBKDF2_HMAC_SHA1")
        elif re.search(r"\bPKCS5_PBKDF2_HMAC\s*\(", nline):
            _emit(findings, seen, rel, lineno, "repo", "PBKDF2", "OpenSSL PKCS5_PBKDF2_HMAC")
        if re.search(r"\bEVP_PBE_scrypt\s*\(|\bEVP_PKEY_CTX_set1_scrypt", nline):
            _emit(findings, seen, rel, lineno, "repo", "SCRYPT", "OpenSSL scrypt")
        if re.search(r"\bEVP_PKEY_CTX_set_hkdf_", nline):
            _emit(findings, seen, rel, lineno, "repo", "HKDF", "OpenSSL HKDF")
        if re.search(r"\bEVP_PKEY_CTX_set_rsa_", nline):
            _emit(findings, seen, rel, lineno, "repo", "RSA", "OpenSSL RSA EVP_PKEY_CTX")
        if re.search(r"\bHMAC(?:_Init|_Init_ex|_CTX_new)?\s*\(", nline):
            _emit(findings, seen, rel, lineno, "repo", "HMAC", "OpenSSL HMAC()")
        for m in re.finditer(r"\bNID_(X9_62_prime256v1|secp384r1|secp521r1|secp256k1|ED25519|ED448|X25519|X448|ffdhe\d+)\b", nline):
            _emit(findings, seen, rel, lineno, "repo", m.group(1), f"OpenSSL NID_{m.group(1)}")

        # --- Classic OpenSSL low-level APIs ---
        if re.search(r"\bRSA_(?:generate_key(?:_ex)?|new|public_encrypt|private_decrypt|sign|verify|PKCS1_OAEP_PADDING|PKCS1_PSS_PADDING)\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "RSA", "OpenSSL RSA API")
        if re.search(r"\bDH_(?:generate_parameters(?:_ex)?|generate_key|compute_key|new|get_2048_256)\s*\(", nline):
            _emit(findings, seen, rel, lineno, "repo", "DH", "OpenSSL DH API")
        if re.search(r"\bDSA_(?:generate_parameters(?:_ex)?|generate_key|sign|verify|new)\s*\(", nline):
            _emit(findings, seen, rel, lineno, "repo", "DSA", "OpenSSL DSA API")
        if re.search(r"\bECDSA_(?:sign|verify|do_sign|do_verify)\s*\(", nline) or re.search(r"\bEC_KEY_new_by_curve_name\s*\(", nline):
            _emit(findings, seen, rel, lineno, "repo", "ECDSA", "OpenSSL ECDSA/EC_KEY")
        if re.search(r"\bECDH_compute_key\s*\(", nline):
            _emit(findings, seen, rel, lineno, "repo", "ECDH", "OpenSSL ECDH_compute_key")
        if re.search(r"\bDES_(?:ede3_[a-z0-9_]+|ecb3_encrypt)\s*\(", nline):
            _emit(findings, seen, rel, lineno, "repo", "3DES", "OpenSSL DES_ede3")
        elif re.search(r"\bDES_(?:ecb_encrypt|cbc_encrypt|ncbc_encrypt|cfb_encrypt|cfb64_encrypt|ofb_encrypt|ofb64_encrypt|xcbc_encrypt|pcbc_encrypt|encrypt1)\s*\(", nline):
            _emit(findings, seen, rel, lineno, "repo", "DES", "OpenSSL DES low-level")
        if re.search(r"\bRC4_set_key\s*\(", nline) or (inc_openssl and re.search(r"\bRC4\s*\(", nline)):
            _emit(findings, seen, rel, lineno, "repo", "RC4", "OpenSSL RC4")
        if re.search(r"\bRC2_(?:set_key|ecb_encrypt|cbc_encrypt|cfb64_encrypt|ofb64_encrypt)\s*\(", nline):
            _emit(findings, seen, rel, lineno, "repo", "RC2", "OpenSSL RC2")
        if re.search(r"\bBF_(?:set_key|ecb_encrypt|cbc_encrypt|cfb64_encrypt|ofb64_encrypt)\s*\(", nline):
            _emit(findings, seen, rel, lineno, "repo", "BLOWFISH", "OpenSSL Blowfish")
        if re.search(r"\bAES_ecb_encrypt\s*\(", nline):
            _emit(findings, seen, rel, lineno, "repo", "AES-ECB", "OpenSSL AES_ecb_encrypt")
        elif re.search(r"\bAES_(?:cbc_encrypt|cfb128_encrypt|ofb128_encrypt|ctr128_encrypt)\s*\(", nline):
            _emit(findings, seen, rel, lineno, "repo", "AES-256-CBC", "OpenSSL AES low-level")
        elif re.search(r"\bAES_set_(?:encrypt|decrypt)_key\s*\(", nline):
            _emit(findings, seen, rel, lineno, "repo", "AES-256", "OpenSSL AES key setup", {"hint": "modeless_aes"})
        if re.search(r"\bMD5_(?:Init|Update|Final)\s*\(", nline) or (inc_openssl and re.search(r"\bMD5\s*\(", nline)):
            _emit(findings, seen, rel, lineno, "repo", "MD5", "OpenSSL MD5")
        if re.search(r"\bSHA1_(?:Init|Update|Final)\s*\(", nline) or (inc_openssl and re.search(r"\bSHA1\s*\(", nline)):
            _emit(findings, seen, rel, lineno, "repo", "SHA-1", "OpenSSL SHA1")
        for m in re.finditer(r"\bSHA(224|256|384|512)_(?:Init|Update|Final)\s*\(", nline):
            _emit(findings, seen, rel, lineno, "repo", f"SHA-{m.group(1)}", f"OpenSSL SHA{m.group(1)}")
        if inc_openssl:
            for m in re.finditer(r"\bSHA(224|256|384|512)\s*\(", nline):
                _emit(findings, seen, rel, lineno, "repo", f"SHA-{m.group(1)}", f"OpenSSL SHA{m.group(1)}()")

        # --- liboqs C API ---
        for m in re.finditer(r'\bOQS_(?:KEM|SIG)_new\s*\(\s*"([A-Za-z0-9_+-]+)"\s*\)', cline):
            if _outside_str(nline, m.start()):
                _emit(findings, seen, rel, lineno, "repo", m.group(1), f"liboqs {m.group(1)}")
        for m in re.finditer(r"\bOQS_(?:KEM|SIG)_alg_([A-Za-z0-9_]+)\b", nline):
            _emit(findings, seen, rel, lineno, "repo", m.group(1).replace("_", "-"), f"liboqs {m.group(0)}")
        for m in re.finditer(r"\bOQS_KEM_(ml_kem_\d+|kyber_\d+)\b", nline, re.I):
            _emit(findings, seen, rel, lineno, "repo", m.group(1).replace("_", "-"), f"liboqs {m.group(0)}")
        for m in re.finditer(r"\bOQS_SIG_(ml_dsa_\d+|dilithium_\d+|sphincs_[a-z0-9_]+|slh_dsa_[a-z0-9_]+)\b", nline, re.I):
            _emit(findings, seen, rel, lineno, "repo", m.group(1).replace("_", "-"), f"liboqs {m.group(0)}")

        # --- mbedTLS ---
        if re.search(r"\bmbedtls_rsa_|\bMBEDTLS_PK_RSA\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "RSA", "mbedTLS RSA")
        if re.search(r"\bmbedtls_ecdsa_|\bMBEDTLS_PK_(?:ECDSA|ECKEY)\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "ECDSA", "mbedTLS ECDSA")
        if re.search(r"\bmbedtls_ecdh_|\bMBEDTLS_PK_ECKEY_DH\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "ECDH", "mbedTLS ECDH")
        for m in re.finditer(r"\bMBEDTLS_CIPHER_(AES_(?:128|192|256)_(?:ECB|GCM|CBC|CTR|CFB|OFB|CCM)|DES_EDE3_\w+|DES_\w+|CHACHA20(?:_POLY1305)?|BLOWFISH_\w+|ARC4_\w+)\b", nline):
            _emit(findings, seen, rel, lineno, "repo", m.group(1).replace("_", "-"), f"mbedTLS {m.group(0)}")
        if re.search(r"\bmbedtls_dhm_", nline):
            _emit(findings, seen, rel, lineno, "repo", "DH", "mbedTLS DHM")
        for m in re.finditer(r"\bMBEDTLS_ECP_DP_(CURVE25519|CURVE448|SECP256R1|SECP384R1|SECP521R1|SECP256K1)\b", nline):
            c = m.group(1)
            tok = "X25519" if c == "CURVE25519" else ("X448" if c == "CURVE448" else c)
            _emit(findings, seen, rel, lineno, "repo", tok, f"mbedTLS {m.group(0)}")
        if re.search(r"\bmbedtls_aes_crypt_ecb\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "AES-ECB", "mbedTLS AES-ECB")
        if re.search(r"\bmbedtls_(?:gcm|ccm)_|\bmbedtls_aes_crypt_(?:cbc|ctr|cfb|ofb|xts)\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "AES-256-GCM", "mbedTLS AES/GCM")
        elif re.search(r"\bmbedtls_aes_", nline) and not re.search(r"\bmbedtls_aes_crypt_ecb\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "AES-256", "mbedTLS AES", {"hint": "modeless_aes"})
        if re.search(r"\bmbedtls_chachapoly_|\bmbedtls_chacha20_", nline):
            _emit(findings, seen, rel, lineno, "repo", "CHACHA20-POLY1305", "mbedTLS ChaCha20-Poly1305")
        if re.search(r"\bmbedtls_des3_", nline):
            _emit(findings, seen, rel, lineno, "repo", "3DES", "mbedTLS 3DES")
        elif re.search(r"\bmbedtls_des_", nline):
            _emit(findings, seen, rel, lineno, "repo", "DES", "mbedTLS DES")
        if re.search(r"\bmbedtls_arc4_", nline):
            _emit(findings, seen, rel, lineno, "repo", "RC4", "mbedTLS ARC4")
        if re.search(r"\bmbedtls_blowfish_", nline):
            _emit(findings, seen, rel, lineno, "repo", "BLOWFISH", "mbedTLS Blowfish")
        if re.search(r"\bmbedtls_sha(?:256|384|512)(?:\b|_)|\bMBEDTLS_MD_SHA(?:224|256|384|512)\b", nline):
            _emit(findings, seen, rel, lineno, "repo", sized("SHA-256", nline), "mbedTLS SHA-2")
        if re.search(r"\bmbedtls_sha3_|\bMBEDTLS_MD_SHA3_(?:224|256|384|512)\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "SHA3-256", "mbedTLS SHA-3")
        if re.search(r"\bmbedtls_sha1(?:\b|_)|\bMBEDTLS_MD_SHA1\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "SHA-1", "mbedTLS SHA-1")
        if re.search(r"\bmbedtls_md5(?:\b|_)|\bMBEDTLS_MD_MD5\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "MD5", "mbedTLS MD5")
        if re.search(r"\bmbedtls_md_hmac", nline):
            _emit(findings, seen, rel, lineno, "repo", "HMAC", "mbedTLS HMAC")
        if re.search(r"\bmbedtls_(?:hkdf|pkcs5_pbkdf2_hmac)", nline):
            _emit(findings, seen, rel, lineno, "repo", "PBKDF2" if "pbkdf2" in nline else "HKDF", "mbedTLS KDF")
        if inc_mbedtls:
            for tok, ev, meta in psa_hits(nline, psa_ctx):
                _emit(findings, seen, rel, lineno, "repo", tok, ev, meta)
        for suite, ev in mbedtls_tls_suites(nline):
            for tok in expand_tls_cipher_suite(suite):
                _emit(findings, seen, rel, lineno, "repo", tok, ev)

        # --- BoringSSL / AWS-LC, TLS named-group constants, remaining liboqs schemes ---
        for hits in (boringssl_hits(nline, inc_openssl), tls_group_hits(nline), liboqs_hits(nline)):
            for tok, ev, meta in hits:
                _emit(findings, seen, rel, lineno, "repo", tok, ev, meta)

        # --- wolfSSL / wolfCrypt (wc_*) ---
        if re.search(r"\bwc_(?:InitRsaKey|MakeRsaKey|Rsa[A-Z]\w*)\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "RSA", "wolfCrypt RSA")
        if re.search(r"\bwc_ecc_shared_secret\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "ECDH", "wolfCrypt ECDH")
        elif re.search(r"\bwc_ecc_(?:sign_hash|verify_hash|make_key|init)\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "ECDSA", "wolfCrypt ECC")
        if re.search(r"\bwc_ed25519_", nline):
            _emit(findings, seen, rel, lineno, "repo", "ED25519", "wolfCrypt Ed25519")
        if re.search(r"\bwc_ed448_", nline):
            _emit(findings, seen, rel, lineno, "repo", "ED448", "wolfCrypt Ed448")
        if re.search(r"\bwc_curve25519_", nline):
            _emit(findings, seen, rel, lineno, "repo", "X25519", "wolfCrypt X25519")
        if re.search(r"\bwc_curve448_", nline):
            _emit(findings, seen, rel, lineno, "repo", "X448", "wolfCrypt X448")
        if re.search(r"\bwc_(?:InitDsaKey|Dsa[A-Z]\w*)\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "DSA", "wolfCrypt DSA")
        if re.search(r"\bwc_(?:InitDhKey|Dh[A-Z]\w*)\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "DH", "wolfCrypt DH")
        if re.search(r"\bwc_(?:ml_?kem|kyber)\w*|\bWC_ML_KEM_\d+\b", nline, re.I):
            _emit(findings, seen, rel, lineno, "repo", "ML-KEM-768", "wolfCrypt ML-KEM")
        if re.search(r"\bwc_(?:ml_?dsa|dilithium)\w*|\bWC_ML_DSA_\d+\b", nline, re.I):
            _emit(findings, seen, rel, lineno, "repo", "ML-DSA-65", "wolfCrypt ML-DSA")
        if re.search(r"\bwc_(?:slh_?dsa|sphincs)\w*", nline, re.I):
            _emit(findings, seen, rel, lineno, "repo", "SLH-DSA", "wolfCrypt SLH-DSA")
        if re.search(r"\bwc_(?:lms|xmss)\w*", nline, re.I):
            _emit(findings, seen, rel, lineno, "repo", "LMS", "wolfCrypt Stateful HBS")
        if re.search(r"\bwc_AesEcb(?:Encrypt|Decrypt)\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "AES-ECB", "wolfCrypt AES-ECB")
        elif re.search(r"\bwc_Aes(?:Gcm|Cbc|Ctr|Ccm|Cfb|Ofb|Xts)\w*", nline):
            _emit(findings, seen, rel, lineno, "repo", "AES-256-GCM", "wolfCrypt AES")
        elif re.search(r"\bwc_Aes(?:Init|SetKey)\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "AES-256", "wolfCrypt AES setup", {"hint": "modeless_aes"})
        if re.search(r"\bwc_ChaCha20Poly1305_|\bwc_Chacha_", nline):
            _emit(findings, seen, rel, lineno, "repo", "CHACHA20-POLY1305", "wolfCrypt ChaCha20-Poly1305")
        if re.search(r"\bwc_Des3_", nline):
            _emit(findings, seen, rel, lineno, "repo", "3DES", "wolfCrypt 3DES")
        elif re.search(r"\bwc_Des_", nline):
            _emit(findings, seen, rel, lineno, "repo", "DES", "wolfCrypt DES")
        if re.search(r"\bwc_Arc4", nline):
            _emit(findings, seen, rel, lineno, "repo", "RC4", "wolfCrypt ARC4")
        if re.search(r"\bwc_(?:Init)?Sha(?:224|256|384|512)(?:Update|Final|Hash|Copy)?\b|\bWC_SHA(?:224|256|384|512)\b", nline):
            _emit(findings, seen, rel, lineno, "repo", sized("SHA-256", nline), "wolfCrypt SHA-2")
        if re.search(r"\bwc_(?:Init)?(?:Sha3|Shake)\w*|\bWC_SHA3_\d+\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "SHA3-256", "wolfCrypt SHA-3")
        if re.search(r"\bwc_(?:InitSha|ShaUpdate|ShaFinal|ShaHash)\b|\bWC_SHA\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "SHA-1", "wolfCrypt SHA-1")
        if re.search(r"\bwc_(?:Init)?Md5\w*|\bWC_MD5\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "MD5", "wolfCrypt MD5")
        if re.search(r"\bwc_(?:Init)?Blake2[bs]\w*", nline):
            _emit(findings, seen, rel, lineno, "repo", "BLAKE2B", "wolfCrypt BLAKE2")
        if re.search(r"\bwc_Hmac(?:Init|SetKey|Update|Final)\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "HMAC", "wolfCrypt HMAC")
        if re.search(r"\bwc_(?:PBKDF2|HKDF|scrypt)\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "HKDF" if "HKDF" in nline else ("SCRYPT" if "scrypt" in nline else "PBKDF2"), "wolfCrypt KDF")

        # --- Botan C++ ---
        botan_pfx = r"(?:Botan::)?" if using_botan else r"Botan::"
        for pat_s, tok in [
            (rf"\b{botan_pfx}RSA_(?:Private|Public)Key\b", "RSA"),
            (rf"\b{botan_pfx}ECDSA_(?:Private|Public)Key\b", "ECDSA"),
            (rf"\b{botan_pfx}ECDH_(?:Private|Public)Key\b", "ECDH"),
            (rf"\b{botan_pfx}X25519_(?:Private|Public)Key\b", "X25519"),
            (rf"\b{botan_pfx}X448_(?:Private|Public)Key\b", "X448"),
            (rf"\b{botan_pfx}Ed25519_(?:Private|Public)Key\b", "ED25519"),
            (rf"\b{botan_pfx}Ed448_(?:Private|Public)Key\b", "ED448"),
            (rf"\b{botan_pfx}DSA_(?:Private|Public)Key\b", "DSA"),
            (rf"\b{botan_pfx}(?:DH_(?:Private|Public)Key|DL_Group)\b", "DH"),
            (rf"\b{botan_pfx}(?:ML_KEM_(?:Private|Public)Key|ML_KEM_Mode|Kyber_(?:Private|Public)Key|KyberMode)\b", "ML-KEM-768"),
            (rf"\b{botan_pfx}(?:ML_DSA_(?:Private|Public)Key|ML_DSA_Mode|Dilithium_(?:Private|Public)Key|DilithiumMode)\b", "ML-DSA-65"),
            (rf"\b{botan_pfx}(?:SLH_DSA_(?:Private|Public)Key|SLH_DSA_Parameter_Set|SphincsPlus_(?:Private|Public)Key)\b", "SLH-DSA"),
            (rf"\b{botan_pfx}(?:XMSS_(?:Private|Public)Key|XMSS_Parameters|HSS_LMS_\w+)\b", "XMSS"),
            (rf"\b{botan_pfx}(?:generate_bcrypt|check_bcrypt)\s*\(", "BCRYPT"),
            (rf"\b{botan_pfx}argon2\s*\(", "ARGON2"),
            (rf"\b{botan_pfx}scrypt\s*\(", "SCRYPT"),
            (rf"\b{botan_pfx}pbkdf2\s*\(", "PBKDF2"),
            *((rf"\b{botan_pfx}SHA_{n}\b", f"SHA-{n}") for n in (224, 256, 384, 512)),
            (rf"\b{botan_pfx}SHA_3\b", "SHA3-256"),
            (rf"\b{botan_pfx}SHA_160\b", "SHA-1"),
            (rf"\b{botan_pfx}MD5\b", "MD5"),
            (rf"\b{botan_pfx}BLAKE2b\b", "BLAKE2B"),
            *((rf"\b{botan_pfx}AES_{n}\b", f"AES-{n}") for n in (128, 192, 256)),
            (rf"\b{botan_pfx}ChaCha20Poly1305\b", "CHACHA20-POLY1305"),
        ]:
            if re.search(pat_s, nline):
                _emit(findings, seen, rel, lineno, "repo", tok, f"Botan {tok}")

        # --- libsodium C API (complete crypto_* family) ---
        if re.search(r"\bcrypto_sign_ed25519(?:ph)?(?:_\w+)?\b|\bcrypto_sign_(?:keypair|seed_keypair|detached|verify_detached|open|init|update|final_create|final_verify)\b|\bcrypto_sign\s*\(", nline):
            _emit(findings, seen, rel, lineno, "repo", "ED25519", "libsodium Ed25519")
        if re.search(r"\bcrypto_scalarmult(?:_curve25519)?(?:_\w+)?\b|\bcrypto_kx_\w+|\bcrypto_box_(?:curve25519xsalsa20poly1305_\w+|keypair|seed_keypair|easy|open_easy|seal|seal_open|detached|open_detached|beforenm)\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "X25519", "libsodium X25519")
        if re.search(r"\bcrypto_aead_(?:x)?chacha20poly1305(?:_\w+)?\b|\bcrypto_stream_(?:x)?chacha20(?:_\w+)?\b|\bcrypto_secretstream_xchacha20poly1305_(?:keygen|init_push|push|init_pull|pull|rekey)\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "CHACHA20-POLY1305", "libsodium ChaCha20-Poly1305")
        if re.search(r"\bcrypto_aead_aes256gcm(?:_\w+)?\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "AES-256-GCM", "libsodium AES-256-GCM")
        if re.search(r"\bcrypto_hash_sha(?:256|512)(?:_\w+)?\b", nline) or (inc_sodium and re.search(r"\bcrypto_hash\s*\(", nline)):
            _emit(findings, seen, rel, lineno, "repo", "SHA-256", "libsodium SHA-2")
        if re.search(r"\bcrypto_hash_sha3(?:_?(?:224|256|384|512))?(?:_\w+)?\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "SHA3-256", "libsodium SHA-3")
        if re.search(r"\bcrypto_generichash(?:_blake2b)?(?:_\w+)?\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "BLAKE2B", "libsodium BLAKE2b")
        if re.search(r"\bcrypto_auth_hmacsha(?:256|512)(?:256)?(?:_\w+)?\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "HMAC-SHA256", "libsodium HMAC-SHA2")
            _emit(findings, seen, rel, lineno, "repo", "SHA-256", "libsodium HMAC-SHA2")
        elif inc_sodium and re.search(r"\bcrypto_auth(?:_verify|_keygen)?\s*\(", nline):
            _emit(findings, seen, rel, lineno, "repo", "HMAC", "libsodium HMAC")
        if re.search(r"\bcrypto_kdf_hkdf_sha(?:256|512)(?:_\w+)?\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "HKDF", "libsodium HKDF-SHA2")
            _emit(findings, seen, rel, lineno, "repo", "SHA-256", "libsodium HKDF-SHA2")
        elif re.search(r"\bcrypto_kdf_hkdf(?:_\w+)?\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "HKDF", "libsodium HKDF")
        if re.search(r"\bcrypto_kdf_blake2b(?:_\w+)?\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "HKDF", "libsodium KDF-BLAKE2b")
            _emit(findings, seen, rel, lineno, "repo", "BLAKE2B", "libsodium KDF-BLAKE2b")
        elif re.search(r"\bcrypto_kdf_derive_from_key\b|\bcrypto_kdf_keygen\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "HKDF", "libsodium KDF")
        if re.search(r"\bcrypto_pwhash_scrypt\w*\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "SCRYPT", "libsodium scrypt")
        elif re.search(r"\bcrypto_pwhash(?:_\w+)?\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "ARGON2", "libsodium Argon2 pwhash")
        if re.search(r"\bcrypto_kem_mlkem(?:512|768|1024)?(?:_\w+)?\b", nline, re.I):
            _emit(findings, seen, rel, lineno, "repo", "ML-KEM-768", "libsodium ML-KEM")
        if re.search(r"\bcrypto_sign_mldsa(?:44|65|87)?(?:_\w+)?\b", nline, re.I):
            _emit(findings, seen, rel, lineno, "repo", "ML-DSA-65", "libsodium ML-DSA")

        # --- Crypto++ ---
        cpp_pfx = r"(?:CryptoPP::)?" if using_cryptopp else r"CryptoPP::"
        if re.search(rf"\b{cpp_pfx}ECB_Mode\s*<\s*(?:CryptoPP::)?AES\s*>", nline):
            _emit(findings, seen, rel, lineno, "repo", "AES-ECB", "Crypto++ ECB_Mode<AES>")
        elif re.search(rf"\b{cpp_pfx}(?:GCM|CBC_Mode|CTR_Mode|CCM|EAX|CFB_Mode|OFB_Mode)\s*<\s*(?:CryptoPP::)?AES\s*>", nline):
            _emit(findings, seen, rel, lineno, "repo", "AES-256-GCM", "Crypto++ AES")
        if re.search(rf"\b{cpp_pfx}(?:RSAES_OAEP_\w+|RSAES_PKCS1v15_\w+|RSASS\s*<|InvertibleRSAFunction|RSA::)", nline):
            _emit(findings, seen, rel, lineno, "repo", "RSA", "Crypto++ RSA")
        if re.search(rf"\b{cpp_pfx}ECDSA\s*<", nline):
            _emit(findings, seen, rel, lineno, "repo", "ECDSA", "Crypto++ ECDSA")
        if re.search(rf"\b{cpp_pfx}ECDH\s*<", nline):
            _emit(findings, seen, rel, lineno, "repo", "ECDH", "Crypto++ ECDH")
        if re.search(rf"\b{cpp_pfx}ed25519(?:Signer|Verifier|PrivateKey|PublicKey)?\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "ED25519", "Crypto++ Ed25519")
        if re.search(rf"\b{cpp_pfx}x25519\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "X25519", "Crypto++ X25519")
        if re.search(rf"\b{cpp_pfx}DSA\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "DSA", "Crypto++ DSA")
        if re.search(rf"\b{cpp_pfx}DH2?\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "DH", "Crypto++ DH")
        if re.search(rf"\b{cpp_pfx}DES_EDE[23]\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "3DES", "Crypto++ 3DES")
        elif re.search(rf"\b{cpp_pfx}DES\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "DES", "Crypto++ DES")
        if re.search(rf"\b(?:CryptoPP::)?Weak1?::ARC4\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "RC4", "Crypto++ ARC4")
        if re.search(rf"\b{cpp_pfx}Blowfish\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "BLOWFISH", "Crypto++ Blowfish")
        if re.search(rf"\b{cpp_pfx}RC2\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "RC2", "Crypto++ RC2")
        if re.search(rf"\b{cpp_pfx}(?:X)?ChaCha20Poly1305\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "CHACHA20-POLY1305", "Crypto++ ChaCha20Poly1305")
        if re.search(rf"\b(?:CryptoPP::)?Weak1?::MD5\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "MD5", "Crypto++ MD5")
        if re.search(rf"\b{cpp_pfx}SHA1\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "SHA-1", "Crypto++ SHA1")
        if re.search(rf"\b{cpp_pfx}SHA(?:224|256|384|512)\b", nline):
            _emit(findings, seen, rel, lineno, "repo", sized("SHA-256", nline), "Crypto++ SHA-2")
        if re.search(rf"\b{cpp_pfx}(?:SHA3_(?:224|256|384|512)|SHAKE(?:128|256))\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "SHA3-256", "Crypto++ SHA-3")
        if re.search(rf"\b{cpp_pfx}BLAKE2[bs]\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "BLAKE2B", "Crypto++ BLAKE2")
        if re.search(rf"\b{cpp_pfx}HMAC\s*<", nline):
            _emit(findings, seen, rel, lineno, "repo", "HMAC", "Crypto++ HMAC")
        if re.search(rf"\b{cpp_pfx}(?:HKDF|PKCS5_PBKDF2_HMAC|Scrypt)\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "PBKDF2", "Crypto++ KDF")

        # --- libgcrypt & standalone C reference libs ---
        for m in re.finditer(r"\bGCRY_MD_(MD5|MD4|SHA1|SHA224|SHA256|SHA384|SHA512|SHA3_224|SHA3_256|SHA3_384|SHA3_512|SHAKE128|SHAKE256|BLAKE2B_256|BLAKE2B_512|BLAKE2S_256)\b", nline):
            _emit(findings, seen, rel, lineno, "repo", m.group(1), f"libgcrypt {m.group(0)}")
        for m in re.finditer(r"\bGCRY_CIPHER_(AES128|AES192|AES256|3DES|DES|BLOWFISH|ARCFOUR|RC2|CHACHA20)\b", nline):
            tok = m.group(1)
            if tok.startswith("AES"):
                tok = "AES-ECB" if "GCRY_CIPHER_MODE_ECB" in nline else "AES-256-GCM"
            _emit(findings, seen, rel, lineno, "repo", tok, f"libgcrypt {m.group(0)}")
        if re.search(r"\bargon2(?:id|i|d)?_(?:hash|hash_encoded|hash_raw|verify)\s*\(", nline):
            _emit(findings, seen, rel, lineno, "repo", "ARGON2", "libargon2")
        if re.search(r"\bblake3_hasher_(?:init|update|finalize)\s*\(", nline):
            _emit(findings, seen, rel, lineno, "repo", "BLAKE3", "libblake3")
        if re.search(r"\bcrypto_scrypt\s*\(", nline):
            _emit(findings, seen, rel, lineno, "repo", "SCRYPT", "libscrypt")
        if re.search(r"\bbcrypt_(?:hashpw|gensalt|checkpw)\s*\(", nline):
            _emit(findings, seen, rel, lineno, "repo", "BCRYPT", "libbcrypt")

    add_assets(findings, rel, c_assets(nostr_lines))
    return finalize_file_findings(findings)


# =============================================================================
# 2. RUST ECOSYSTEM SCANNER (WITH FULL `use` TREE RESOLVER)
# =============================================================================

def _expand_rust_use_tree(prefix: str, body: str, out: list[tuple[str, str]]) -> None:
    """Recursively flatten a Rust `use` tree like `a::{b, c::{d as e, self}}` into `(full_path, local_name)`."""
    body = body.strip()
    if not body:
        return
    # Split top-level comma items (respecting nested { ... })
    items: list[str] = []
    depth = 0
    cur: list[str] = []
    for ch in body:
        if ch == "{":
            depth += 1
            cur.append(ch)
        elif ch == "}":
            depth -= 1
            cur.append(ch)
        elif ch == "," and depth == 0:
            items.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur:
        tail = "".join(cur).strip()
        if tail:
            items.append(tail)

    for item in items:
        if not item:
            continue
        if "{" in item and item.endswith("}"):
            bi = item.find("{")
            sub_pref = item[:bi].strip().rstrip(":")
            sub_body = item[bi + 1:-1]
            new_pref = f"{prefix}::{sub_pref}" if (prefix and sub_pref) else (sub_pref or prefix)
            _expand_rust_use_tree(new_pref, sub_body, out)
        else:
            m_as = re.match(r"^(.+?)\s+as\s+([A-Za-z_][A-Za-z0-9_]*)$", item)
            if m_as:
                path_part, alias = m_as.group(1).strip(), m_as.group(2).strip()
            else:
                path_part, alias = item.strip(), ""
            if path_part == "self":
                full = prefix
                local = alias or (prefix.split("::")[-1] if prefix else "")
            else:
                full = f"{prefix}::{path_part}" if prefix else path_part
                local = alias or path_part.split("::")[-1]
            if full:
                out.append((full.lstrip(":"), local))


def _rust_path_to_algos(full_path: str) -> list[tuple[str, str, dict[str, str]]]:
    """Map a resolved Rust crate/item path to [(surface, raw_alg, meta), ...]."""
    p = full_path.strip().lstrip(":")
    # Normalize crate:: / :: prefixes
    if p.startswith("crate::") or p.startswith("self::") or p.startswith("super::"):
        return []
    parts = p.split("::")
    crate = parts[0]
    rest = "::".join(parts[1:]) if len(parts) > 1 else ""
    last = parts[-1]

    # RustCrypto asymmetric
    if crate == "rsa":
        if last in (
            "RsaPrivateKey", "RsaPublicKey", "Oaep", "Pss", "Pkcs1v15Sign", "Pkcs1v15Encrypt",
            "BlindedSigningKey", "SigningKey", "VerifyingKey",
            "DecodeRsaPublicKey", "EncodeRsaPublicKey", "DecodeRsaPrivateKey", "EncodeRsaPrivateKey",
        ):
            tok = "RSA-OAEP" if last == "Oaep" else ("RSA-PSS" if last == "Pss" else "RSA")
            return [("repo", tok, {})]
    if crate == "dsa":
        if last in ("SigningKey", "VerifyingKey", "Components", "Signature", "KeySize"):
            return [("repo", "DSA", {})]
    if crate in ("ed25519_dalek", "ed25519_compact"):
        if crate == "ed25519_compact" and "x25519" in p.lower():
            return [("repo", "X25519", {})]
        if last in ("SigningKey", "VerifyingKey", "Keypair", "KeyPair", "PublicKey", "SecretKey", "Signature", "ExpandedSecretKey"):
            return [("repo", "ED25519", {})]
    if crate in ("ed448_goldilocks", "ed448"):
        return [("repo", "ED448", {})]
    if crate == "x448":
        return [("repo", "X448", {})]
    if crate == "x25519_dalek":
        if last in ("StaticSecret", "EphemeralSecret", "PublicKey", "SharedSecret", "ReusableSecret"):
            return [("repo", "X25519", {})]
    if crate == "curve25519_dalek":
        if last in ("MontgomeryPoint", "X25519", "EdwardsPoint", "Scalar"):
            return [("repo", "X25519", {})]
    if crate in ("p256", "p384", "p521", "k256"):
        if "ecdh" in parts or last in ("EphemeralSecret", "diffie_hellman", "SharedSecret"):
            return [("repo", "ECDH", {})]
        if "ecdsa" in parts or last in ("SigningKey", "VerifyingKey", "SecretKey", "PublicKey", "Signature", "NistP256", "NistP384", "NistP521", "Secp256k1"):
            return [("repo", "ECDSA", {})]
    if crate == "ecdsa":
        if last in ("SigningKey", "VerifyingKey", "Signature"):
            return [("repo", "ECDSA", {})]

    # RustCrypto PQC & fips203/204/205 & pqcrypto_* & libcrux & oqs
    if crate in ("ml_kem", "fips203", "pqcrypto_mlkem", "pqcrypto_kyber", "libcrux_ml_kem"):
        return [("repo", "ML-KEM-1024" if "1024" in p else ("ML-KEM-512" if "512" in p else "ML-KEM-768"), {})]
    if crate in ("ml_dsa", "fips204", "pqcrypto_mldsa", "pqcrypto_dilithium"):
        return [("repo", "ML-DSA-87" if "87" in p else ("ML-DSA-44" if "44" in p else "ML-DSA-65"), {})]
    if crate in ("slh_dsa", "fips205", "pqcrypto_sphincsplus"):
        return [("repo", "SLH-DSA", {})]
    if crate == "oqs":
        if "MlKem" in p or "Kyber" in p:
            return [("repo", "ML-KEM-768", {})]
        if "MlDsa" in p or "Dilithium" in p:
            return [("repo", "ML-DSA-65", {})]
        if "Sphincs" in p or "SlhDsa" in p:
            return [("repo", "SLH-DSA", {})]

    # RustCrypto symmetric & AEAD & modes
    if crate in ("aes_gcm", "aes_gcm_siv"):
        if last in ("Aes128Gcm", "Aes256Gcm", "Aes128GcmSiv", "Aes256GcmSiv", "AesGcm"):
            return [("repo", "AES-128-GCM" if "128" in last else "AES-256-GCM", {})]
    if crate == "aes":
        if last in ("Aes128", "Aes192", "Aes256", "Aes128Enc", "Aes256Enc"):
            return [("repo", sized("AES-256", last), {"hint": "modeless_aes"})]
    if crate == "chacha20poly1305" or crate == "chacha20":
        if last in ("ChaCha20Poly1305", "XChaCha20Poly1305", "ChaCha20", "XChaCha20"):
            return [("repo", "CHACHA20-POLY1305", {})]
    if crate == "des":
        if last in ("TdesEde3", "TdesEde2"):
            return [("repo", "3DES", {})]
        if last == "Des":
            return [("repo", "DES", {})]
    if crate == "rc4":
        if last == "Rc4":
            return [("repo", "RC4", {})]
    if crate == "blowfish":
        if last == "Blowfish":
            return [("repo", "BLOWFISH", {})]

    # RustCrypto hashes, MACs, KDFs
    if crate == "sha2":
        if last in ("Sha224", "Sha256", "Sha384", "Sha512", "Sha512_224", "Sha512_256"):
            return [("repo", "SHA-256" if "256" in last else ("SHA-384" if "384" in last else ("SHA-512" if "512" in last else "SHA-224")), {})]
    if crate == "sha3":
        if last in ("Sha3_224", "Sha3_256", "Sha3_384", "Sha3_512", "Shake128", "Shake256", "Keccak256", "Keccak512"):
            return [("repo", "SHA3-256", {})]
    if crate == "sha1":
        if last == "Sha1":
            return [("repo", "SHA-1", {})]
    if crate == "md5":
        if last == "Md5":
            return [("repo", "MD5", {})]
    if crate == "blake2":
        if last.startswith(("Blake2b", "Blake2s")):
            return [("repo", "BLAKE2B" if "2b" in last else "BLAKE2S", {})]
    if crate == "blake3":
        if last in ("hash", "Hasher", "keyed_hash", "derive_key"):
            return [("repo", "BLAKE3", {})]
    if crate == "hmac":
        if last in ("Hmac", "SimpleHmac"):
            return [("repo", "HMAC", {})]
    # hmac-sha256 / hmac-sha512 crates: carefully distinguish Hash (SHA-2 only) vs HMAC (HMAC + SHA-2) vs HKDF (KDF + SHA-2)
    if crate in ("hmac_sha256", "hmac_sha512"):
        sha_tok = "SHA-384" if "sha384" in p.lower() else ("SHA-512" if crate == "hmac_sha512" else "SHA-256")
        if last == "Hash":
            return [("repo", sha_tok, {})]
        if last == "HMAC":
            return [("repo", "HMAC-SHA256" if sha_tok == "SHA-256" else "HMAC-SHA512", {}), ("repo", sha_tok, {})]
        if last == "HKDF":
            return [("repo", "HKDF", {}), ("repo", sha_tok, {})]
    if crate == "hkdf":
        if last in ("Hkdf", "SimpleHkdf"):
            return [("repo", "HKDF", {})]
    if crate == "pbkdf2":
        if last.startswith("pbkdf2") or last == "Pbkdf2":
            return [("repo", "PBKDF2", {})]
    if crate == "argon2":
        if last in ("Argon2", "Algorithm", "Params", "PasswordHasher", "hash_encoded", "verify_encoded", "hash_raw"):
            return [("repo", "ARGON2", {})]
    if crate == "scrypt":
        if last in ("scrypt", "Scrypt"):
            return [("repo", "SCRYPT", {})]
    if crate == "bcrypt":
        if last in ("hash", "verify", "hash_with_salt", "DEFAULT_COST"):
            return [("repo", "BCRYPT", {})]

    # ring & aws_lc_rs
    if crate in ("ring", "aws_lc_rs"):
        if "ED25519" in last or last == "Ed25519KeyPair":
            return [("repo", "ED25519", {})]
        if last.startswith("RSA_") or last == "RsaKeyPair":
            return [("repo", "RSA", {})]
        if last.startswith("ECDSA_") or last == "EcdsaKeyPair":
            return [("repo", "ECDSA", {})]
        if last == "X25519":
            return [("repo", "X25519", {})]
        if last.startswith("ECDH_"):
            return [("repo", "ECDH", {})]
        if "ML_KEM" in last:
            return [("repo", "ML-KEM-768", {})]
        if "ML_DSA" in last:
            return [("repo", "ML-DSA-65", {})]
        if "AES" in last and "ECB" in last:
            return [("repo", "AES-ECB", {})]
        if last.startswith("AES_"):
            return [("repo", "AES-256-GCM", {})]
        if "CHACHA20_POLY1305" in last:
            return [("repo", "CHACHA20-POLY1305", {})]
        if last in ("SHA256", "SHA384", "SHA512", "SHA512_256"):
            return [("repo", "SHA-256" if "256" in last else ("SHA-384" if "384" in last else "SHA-512"), {})]
        if last.startswith("SHA1"):
            return [("repo", "SHA-1", {})]
        if last.startswith("HMAC_SHA1"):
            return [("repo", "SHA-1", {})]
        if last.startswith("HMAC_SHA"):
            return [("repo", "HMAC-SHA256", {}), ("repo", "SHA-256", {})]
        if last.startswith("PBKDF2_HMAC_SHA1"):
            return [("repo", "PBKDF2", {}), ("repo", "SHA-1", {})]
        if last.startswith("PBKDF2_HMAC_SHA"):
            return [("repo", "PBKDF2", {}), ("repo", "SHA-256", {})]
        if last.startswith("HKDF_SHA"):
            return [("repo", "HKDF", {}), ("repo", "SHA-256", {})]

    # jsonwebtoken & jwt_simple
    if crate == "jsonwebtoken" and last in ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "EdDSA", "HS256", "HS384", "HS512"):
        return [("jwt", last, {})]
    if crate == "jwt_simple":
        if last in ("HS256Key", "HS384Key", "HS512Key"):
            return [("jwt", last[:5], {})]
        if last in (
            "RS256KeyPair", "RS256PublicKey", "RS384KeyPair", "RS384PublicKey", "RS512KeyPair", "RS512PublicKey",
            "PS256KeyPair", "PS256PublicKey", "PS384KeyPair", "PS384PublicKey", "PS512KeyPair", "PS512PublicKey",
        ):
            return [("jwt", last[:5], {})]
        if last in ("ES256KeyPair", "ES256PublicKey", "ES256kKeyPair", "ES256kPublicKey", "ES384KeyPair", "ES384PublicKey"):
            return [("jwt", "ES256K" if "256k" in last else last[:5], {})]
        if last in ("Ed25519KeyPair", "Ed25519PublicKey"):
            return [("jwt", "ED25519", {})]
        if last in ("Blake2bKey", "Blake2bMACLike"):
            return [("repo", "BLAKE2B", {})]

    # sodiumoxide / dryoc / orion
    if crate == "sodiumoxide":
        if "ed25519" in p or "::sign" in p:
            return [("repo", "ED25519", {})]
        if "curve25519" in p or "::box_" in p or "::kx" in p:
            return [("repo", "X25519", {})]
        if "chacha20poly1305" in p:
            return [("repo", "CHACHA20-POLY1305", {})]
        if "aes256gcm" in p:
            return [("repo", "AES-256-GCM", {})]
        if "sha256" in p or "sha512" in p:
            return [("repo", "SHA-256", {})]
        if "generichash" in p:
            return [("repo", "BLAKE2B", {})]
        if "pwhash" in p or "argon2" in p or "scrypt" in p:
            return [("repo", "ARGON2", {})]
        if "hmacsha" in p or "::auth" in p:
            return [("repo", "HMAC", {})]
    if crate == "dryoc":
        if "::sign" in p or last == "SigningKeyPair":
            return [("repo", "ED25519", {})]
        if "::kx" in p or "::dryocbox" in p or last == "DryocBox":
            return [("repo", "X25519", {})]
        if "pwhash" in p or last == "PwHash":
            return [("repo", "ARGON2", {})]
        if "generichash" in p or last == "GenericHash":
            return [("repo", "BLAKE2B", {})]
        if "chacha20" in p or last == "DryocStream":
            return [("repo", "CHACHA20-POLY1305", {})]
    if crate == "orion":
        if "::aead" in p:
            return [("repo", "CHACHA20-POLY1305", {})]
        if "::auth" in p or "::hmac" in p:
            return [("repo", "HMAC", {})]
        if "::pwhash" in p or "::kdf" in p or "::hkdf" in p or "::pbkdf2" in p:
            return [("repo", "ARGON2", {})]
        if "::sha3" in p:
            return [("repo", "SHA3-256", {})]
        if "::sha2" in p or "::sha256" in p or "::sha512" in p:
            return [("repo", "SHA-256", {})]
        if "::hash" in p or "::blake2b" in p:
            return [("repo", "BLAKE2B", {})]

    # rust-openssl crate
    if crate == "openssl":
        if "::rsa::" in p or last == "Rsa":
            return [("repo", "RSA", {})]
        if "::dsa::" in p or last == "Dsa":
            return [("repo", "DSA", {})]
        if "::dh::" in p or last == "Dh":
            return [("repo", "DH", {})]
        if "::ec::" in p or last in ("EcKey", "EcGroup"):
            return [("repo", "ECDSA", {})]
        if last in ("pbkdf2_hmac", "scrypt"):
            return [("repo", "SCRYPT" if last == "scrypt" else "PBKDF2", {})]
        if "::nid::" in p:
            if last in ("X9_62_PRIME256V1", "SECP384R1", "SECP521R1", "SECP256K1"):
                return [("repo", last, {})]
            if last in ("ED25519", "ED448", "X25519", "X448"):
                return [("repo", last, {})]

    # rustls
    if crate == "rustls":
        if last.startswith(("TLS13_", "TLS_")):
            return [("repo", tok, {}) for tok in expand_tls_cipher_suite(last)]
        if last in ("X25519MLKEM768", "SECP256R1MLKEM768", "SECP384R1MLKEM1024", "X25519", "SECP256R1", "SECP384R1", "SECP521R1"):
            grp = expand_tls_group(last)
            return [("repo", grp, {})] if grp else []

    return []


def scan_rust(src: str, rel: str) -> list[CryptoFinding]:
    code_lines, nostr_lines = strip_comments_and_mask_strings(src, "rust")
    join_open_calls(code_lines, nostr_lines)
    findings: list[CryptoFinding] = []
    seen: set[tuple[int, str, str]] = set()
    nostr_joined = "\n".join(nostr_lines)

    # 1. Parse all `use ...;` statements (including multi-line brace trees)
    imported_symbols: dict[str, list[str]] = {}  # local_name -> [full_paths]
    imported_crates: set[str] = set()
    use_spans: list[tuple[int, int]] = []
    for m in re.finditer(r"\b(?:pub(?:\([^)]*\))?\s+)?use\s+([^;]+);", nostr_joined):
        use_spans.append((m.start(), m.end()))
        body = m.group(1).strip()
        pairs: list[tuple[str, str]] = []
        _expand_rust_use_tree("", body, pairs)
        for full_p, local in pairs:
            crate = full_p.split("::")[0]
            imported_crates.add(crate)
            if local and local != "*":
                imported_symbols.setdefault(local, []).append(full_p)
            elif local == "*":
                imported_symbols.setdefault("*", []).append(full_p)

    # Build non-use code view so we verify imported symbols are actually referenced in code
    non_use_chars = list(nostr_joined)
    for s, e in use_spans:
        for idx in range(s, e):
            if non_use_chars[idx] != "\n":
                non_use_chars[idx] = " "
    non_use_joined = "".join(non_use_chars)
    non_use_lines = non_use_joined.splitlines()

    # `type HmacSha256 = Hmac<Sha256>;` makes HmacSha256::new_from_slice(..) a use of both imported types
    for m in re.finditer(r"\btype\s+(\w+)(?:<[^=;]*>)?\s*=\s*([^;]+);", non_use_joined):
        for ident in re.findall(r"\w+", m.group(2)):
            for p in imported_symbols.get(ident, []):
                if m.group(1) not in imported_symbols or p not in imported_symbols[m.group(1)]:
                    imported_symbols.setdefault(m.group(1), []).append(p)

    # Track whether ECB vs non-ECB block mode crates are used
    has_ecb_crate = "ecb" in imported_crates or bool(re.search(r"\becb::(?:Encryptor|Decryptor)\b", non_use_joined))
    has_non_ecb_mode = bool(imported_crates & {"cbc", "ctr", "cfb_mode", "ofb", "ccm", "eax", "aes_gcm", "aes_gcm_siv"}) or bool(
        re.search(r"\b(?:cbc|ctr|cfb_mode|ofb|ccm|eax|aes_gcm|aes_gcm_siv)::", non_use_joined)
    )
    ecb_enc_imported = any(p.startswith("ecb::") for p in imported_symbols.get("Encryptor", []) + imported_symbols.get("Decryptor", []))
    non_ecb_enc_imported = any(
        p.startswith(("cbc::", "ctr::", "cfb_mode::", "ofb::"))
        for p in imported_symbols.get("Encryptor", []) + imported_symbols.get("Decryptor", [])
    )

    # 2. Direct fully-qualified patterns (works even without `use` statements, e.g. DEV snippets)
    direct_patterns: list[tuple[re.Pattern[str], str, str, dict[str, str]]] = [
        (re.compile(r"\bed25519_dalek::(?:SigningKey|VerifyingKey|Keypair|Signature)\b|\b(?:ring|aws_lc_rs)::signature::(?:Ed25519KeyPair|ED25519)\b"), "repo", "ED25519", {}),
        (re.compile(r"\bed448_goldilocks::"), "repo", "ED448", {}),
        (re.compile(r"\bx25519_dalek::(?:StaticSecret|EphemeralSecret|PublicKey|ReusableSecret)\b|\b(?:ring|aws_lc_rs)::agreement::X25519\b|\bcurve25519_dalek::"), "repo", "X25519", {}),
        (re.compile(r"\b(?:ring|aws_lc_rs)::agreement::ECDH_P(?:256|384)\b|\b(?:p256|p384|p521|k256)::ecdh::"), "repo", "ECDH", {}),
        (re.compile(r"\brsa::(?:Rsa(?:Private|Public)Key|Oaep|Pss|Pkcs1v15\w*|pkcs1v15::|pss::|oaep::)\b|\b(?:ring|aws_lc_rs)::signature::(?:RSA_\w+|RsaKeyPair)\b|\bopenssl::rsa::Rsa\b"), "repo", "RSA", {}),
        (re.compile(r"\bdsa::(?:SigningKey|VerifyingKey|Components)\b|\bopenssl::dsa::Dsa\b"), "repo", "DSA", {}),
        (re.compile(r"\bopenssl::dh::Dh\b"), "repo", "DH", {}),
        (re.compile(r"\b(?:p256|p384|p521|k256)::(?:ecdsa::(?:SigningKey|VerifyingKey|Signature)|SecretKey|PublicKey|NistP(?:256|384|521)|Secp256k1)\b|\b(?:ring|aws_lc_rs)::signature::(?:ECDSA_\w+|EcdsaKeyPair)\b|\bopenssl::ec::EcKey\b"), "repo", "ECDSA", {}),
        (re.compile(r"\becb::(?:Encryptor|Decryptor)\s*(?:::\s*)?<\s*(?:aes::)?Aes(?:128|192|256)\b|\baws_lc_rs::cipher::AES_(?:128|192|256)_ECB\b|\bCipher::aes_(?:128|192|256)_ecb\b"), "repo", "AES-ECB", {}),
        (re.compile(r"\baes_gcm(?:_siv)?::Aes(?:128|256)Gcm(?:Siv)?\b|\b(?:ring|aws_lc_rs)::aead::AES_(?:128|256)_GCM\b|\baws_lc_rs::cipher::AES_(?:128|192|256)_(?:CBC|CTR|CFB)\b|\b(?:cbc|ctr)::(?:Encryptor|Decryptor|Ctr\w+)\s*(?:::\s*)?<\s*(?:aes::)?Aes(?:128|192|256)\b|\bCipher::aes_(?:128|192|256)_(?:gcm|cbc|ctr|cfb|ofb)\b"), "repo", "AES-256-GCM", {}),
        (re.compile(r"\baes::Aes(?:128|192|256)\b"), "repo", "AES-256", {"hint": "modeless_aes"}),
        (re.compile(r"\bchacha20poly1305::(?:X)?ChaCha20Poly1305\b|\bchacha20::(?:X)?ChaCha20\b|\b(?:ring|aws_lc_rs)::aead::CHACHA20_POLY1305\b|\bCipher::chacha20_poly1305\b"), "repo", "CHACHA20-POLY1305", {}),
        (re.compile(r"\bsha2::Sha(?:224|256|384|512)\b|\b(?:ring|aws_lc_rs)::digest::SHA(?:256|384|512)\b|\bMessageDigest::sha(?:224|256|384|512)\b|\bhmac_sha(?:256|512)::(?:sha384::)?Hash\b"), "repo", "SHA-256", {}),
        (re.compile(r"\bsha3::(?:Sha3_(?:224|256|384|512)|Shake(?:128|256)|Keccak(?:256|512))\b|\bMessageDigest::sha3_(?:224|256|384|512)\b"), "repo", "SHA3-256", {}),
        (re.compile(r"\bsha1::Sha1\b|\b(?:ring|aws_lc_rs)::digest::SHA1_\w+|\bMessageDigest::sha1\b"), "repo", "SHA-1", {}),
        (re.compile(r"\bmd5::Md5\b|\bMessageDigest::md5\b"), "repo", "MD5", {}),
        (re.compile(r"\bblake3::(?:hash|Hasher|keyed_hash|derive_key)\b|\bblake2::Blake2[bs]\w*\b"), "repo", "BLAKE3", {}),
        (re.compile(r"\b(?:ring|aws_lc_rs)::hmac::HMAC_SHA1\w*"), "repo", "SHA-1", {}),
        (re.compile(r"\b(?:ring|aws_lc_rs)::hmac::HMAC_SHA(?:256|384|512)\b|\bhmac::(?:Simple)?Hmac\b|\bhmac_sha(?:256|512)::(?:sha384::)?HMAC\b"), "repo", "HMAC", {}),
        (re.compile(r"\bdes::TdesEde[23]\b|\bCipher::des_ede3"), "repo", "3DES", {}),
        (re.compile(r"\bdes::Des\b|\bCipher::des_(?:cbc|ecb|cfb|ofb)\b"), "repo", "DES", {}),
        (re.compile(r"\brc4::Rc4\b|\bCipher::rc4\b"), "repo", "RC4", {}),
        (re.compile(r"\bblowfish::Blowfish\b|\bCipher::bf_(?:cbc|ecb)\b"), "repo", "BLOWFISH", {}),
        (re.compile(r"\bCipher::rc2_"), "repo", "RC2", {}),
        (re.compile(r"\bargon2::(?:Argon2|hash_encoded|verify_encoded)\b|\bscrypt::scrypt\b|\bpbkdf2::pbkdf2\w*\b|\bhkdf::(?:Simple)?Hkdf\b|\bhmac_sha(?:256|512)::(?:sha384::)?HKDF\b|\bbcrypt::(?:hash|verify)\b|\b(?:ring|aws_lc_rs)::(?:pbkdf2::PBKDF2_HMAC_\w+|hkdf::HKDF_\w+)\b"), "repo", "ARGON2", {}),
        (re.compile(r"\b(?:ml_kem::MlKem(?:512|768|1024)|fips203::ml_kem_(?:512|768|1024)|pqcrypto_mlkem|pqcrypto_kyber|libcrux_ml_kem|aws_lc_rs::kem::ML_KEM_\d+)\b"), "repo", "ML-KEM-768", {}),
        (re.compile(r"\b(?:ml_dsa::MlDsa(?:44|65|87)|fips204::ml_dsa_(?:44|65|87)|pqcrypto_mldsa|pqcrypto_dilithium|aws_lc_rs::\w*::signature::ML_DSA_\d+)\b"), "repo", "ML-DSA-65", {}),
        (re.compile(r"\b(?:slh_dsa::(?:Sha2|Shake|SigningKey|VerifyingKey|Keypair)\w*|fips205::slh_dsa_\w+|pqcrypto_sphincsplus)\b"), "repo", "SLH-DSA", {}),
        (re.compile(r"\bPKey::generate_ed25519\b"), "repo", "ED25519", {}),
        (re.compile(r"\bPKey::generate_ed448\b"), "repo", "ED448", {}),
        (re.compile(r"\bPKey::generate_x25519\b"), "repo", "X25519", {}),
        (re.compile(r"\bPKey::generate_x448\b"), "repo", "X448", {}),
    ]

    use_only: list[tuple[int, str, str, dict[str, str]]] = []
    alias_uses: dict[int, list[int]] = {}
    for m in re.finditer(r"\btype\s+(\w+)(?:<[^=;]*>)?\s*=", non_use_joined):
        pat_alias = re.compile(rf"\b{m.group(1)}\s*::")
        alias_uses[non_use_joined[: m.start()].count("\n") + 1] = [i for i, nl in enumerate(non_use_lines, 1) if pat_alias.search(nl)]
    for lineno, nline in enumerate(nostr_lines, 1):
        if not nline.strip():
            continue
        body_line = non_use_lines[lineno - 1] if lineno <= len(non_use_lines) else ""
        for pat, surf, tok, meta in direct_patterns:
            if pat.search(nline):
                if not pat.search(body_line):
                    use_only.append((lineno, surf, tok, meta))  # an import names an algorithm but does not use it
                    continue
                alias_calls = alias_uses.get(lineno, ())  # `type HmacSha256 = hmac::Hmac<..>` counts where HmacSha256 is used
                if alias_calls:
                    for ln in alias_calls:
                        _emit(findings, seen, rel, ln, surf, sized(tok, nline), f"Rust {tok}", meta)
                    continue
                # Skip strong HMAC emission for weak-only hmac::Hmac<Sha1> or hmac::Hmac<Md5>
                if tok == "HMAC" and re.search(r"\bhmac::(?:Simple)?Hmac\s*<\s*(?:sha1::Sha1|md5::Md5|Sha1|Md5)\s*>", nline) and not re.search(r"Sha(?:224|256|384|512)|HMAC_SHA(?:256|384|512)|hmac_sha", nline):
                    continue
                _emit(findings, seen, rel, lineno, surf, sized(tok, nline), f"Rust {tok}", meta)
        # Emit SHA-2 alongside ring/aws_lc_rs HMAC_SHA256/384/512, PBKDF2_HMAC_SHA256, HKDF_SHA256, or hmac_sha256/512::HMAC/HKDF
        if re.search(r"\b(?:HMAC|PBKDF2_HMAC|HKDF)_SHA(?:256|384|512)\b", nline) and (
            "ring" in imported_crates or "aws_lc_rs" in imported_crates or "ring::" in nline or "aws_lc_rs::" in nline
        ):
            _emit(findings, seen, rel, lineno, "repo", sized("SHA-256", nline), "Rust ring/aws_lc_rs SHA-2")
        if re.search(r"\bhmac_sha(?:256|512)::(?:sha384::)?(?:HMAC|HKDF)\b", nline):
            _emit(findings, seen, rel, lineno, "repo", sized("SHA-256", nline), "Rust hmac_sha2 SHA-2")
        # jwt_simple direct / imported keypair & key types
        if "jwt_simple" in imported_crates or "jwt_simple::" in nline:
            for m in re.finditer(
                r"\b(HS(?:256|384|512)Key|(?:RS|PS)(?:256|384|512)(?:KeyPair|PublicKey)|ES(?:256k?|384)(?:KeyPair|PublicKey)|Ed25519(?:KeyPair|PublicKey)|Blake2bKey)\b",
                nline,
            ):
                for surf, tok, meta in _rust_path_to_algos(f"jwt_simple::algorithms::{m.group(1)}"):
                    _emit(findings, seen, rel, lineno, surf, tok, f"Rust jwt_simple {m.group(1)}", meta)
        # jsonwebtoken Algorithm::RS256 etc. & EncodingKey/DecodingKey helpers
        if "jsonwebtoken" in imported_crates or "jsonwebtoken::" in nline:
            for m in re.finditer(r"\bAlgorithm::(RS256|RS384|RS512|PS256|PS384|PS512|ES256|ES384|EdDSA|HS256|HS384|HS512)\b", nline):
                _emit(findings, seen, rel, lineno, "jwt", m.group(1), f"Rust jsonwebtoken Algorithm::{m.group(1)}")
            if re.search(r"\b(?:EncodingKey|DecodingKey)::from_rsa_", nline):
                _emit(findings, seen, rel, lineno, "jwt", "RSA", "Rust jsonwebtoken RSA key")
            if re.search(r"\b(?:EncodingKey|DecodingKey)::from_ec_", nline):
                _emit(findings, seen, rel, lineno, "jwt", "ECDSA", "Rust jsonwebtoken EC key")
            if re.search(r"\b(?:EncodingKey|DecodingKey)::from_ed_", nline):
                _emit(findings, seen, rel, lineno, "jwt", "ED25519", "Rust jsonwebtoken Ed key")
        # oqs crate Algorithm enum variants
        if "oqs" in imported_crates or "oqs::" in nline:
            for m in re.finditer(r"\bAlgorithm::(MlKem(?:512|768|1024)|Kyber(?:512|768|1024)|MlDsa(?:44|65|87)|Dilithium[235]|Sphincs\w+|SlhDsa\w+)\b", nline):
                _emit(findings, seen, rel, lineno, "repo", m.group(1), f"Rust oqs Algorithm::{m.group(1)}")
        # rustls cipher suites & kx groups
        if "rustls" in imported_crates or "rustls::" in nline:
            for m in re.finditer(r"\b(TLS(?:13)?_(?:AES|CHACHA20|ECDHE|DHE|RSA)_[A-Z0-9_]+)\b", nline):
                for tok in expand_tls_cipher_suite(m.group(1)):
                    _emit(findings, seen, rel, lineno, "repo", tok, f"Rust rustls {m.group(1)}")
            for m in re.finditer(r"\b(X25519MLKEM768|SECP256R1MLKEM768|SECP384R1MLKEM1024|X25519|SECP256R1|SECP384R1|SECP521R1)\b", nline):
                grp = expand_tls_group(m.group(1))
                if grp:
                    _emit(findings, seen, rel, lineno, "repo", grp, f"Rust rustls {m.group(1)}")
        # ECB / non-ECB block-mode crates using imported Encryptor/Decryptor with Aes*
        if (ecb_enc_imported or (has_ecb_crate and not non_ecb_enc_imported)) and re.search(r"(?<!::)\b(?:Encryptor|Decryptor)\s*(?:::\s*)?<\s*(?:aes::)?Aes(?:128|192|256)\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "AES-ECB", "Rust ecb::Encryptor<Aes>")
        if (non_ecb_enc_imported or (has_non_ecb_mode and not has_ecb_crate)) and re.search(r"(?<!::)\b(?:Encryptor|Decryptor|Ctr\w+)\s*(?:::\s*)?<\s*(?:aes::)?Aes(?:128|192|256)\b", nline):
            _emit(findings, seen, rel, lineno, "repo", sized("AES-256-CBC", nline), "Rust block-mode<Aes>")

    # 3. Resolve imported symbols referenced in non-`use` code!
    for local, paths in imported_symbols.items():
        if local == "*":
            continue
        pat_sym = re.compile(rf"\b{re.escape(local)}\b")
        # Lines that call or construct the symbol (Sha256::new(), Hmac::<Sha256>::new_from_slice(..)); if the
        # file only names it (a type alias or a signature), the first such line stands for it
        pat_call = re.compile(rf"\b{re.escape(local)}\s*(?:::|\()")
        ref_lines = [i for i, nl in enumerate(non_use_lines, 1) if pat_sym.search(nl) and not alias_uses.get(i)]
        if not ref_lines:
            continue
        call_lines = [i for i in ref_lines if pat_call.search(non_use_lines[i - 1])] or ref_lines[:1]
        for full_p in paths:
            # Handle module-level import like `use ring::aead;` + `aead::AES_256_GCM` or `use hmac_sha256;` + `hmac_sha256::Hash`
            for m_sub in re.finditer(rf"\b{re.escape(local)}::([A-Za-z0-9_]+)", non_use_joined):
                sub_line = non_use_joined[:m_sub.start()].count("\n") + 1
                sub_full = f"{full_p}::{m_sub.group(1)}"
                for surf, tok, meta in _rust_path_to_algos(sub_full):
                    _emit(findings, seen, rel, sub_line, surf, tok, f"Rust {sub_full}", meta)
            for surf, tok, meta in _rust_path_to_algos(full_p):
                if tok == "HMAC" and full_p in ("hmac::Hmac", "hmac::SimpleHmac"):
                    if re.search(rf"\b{re.escape(local)}\s*<\s*(?:sha1::Sha1|md5::Md5|Sha1|Md5)\s*>", non_use_joined) and not re.search(rf"\b{re.escape(local)}\s*<\s*(?:sha2::)?Sha(?:224|256|384|512)|Sha3_", non_use_joined):
                        continue
                for hit_line in call_lines:
                    _emit(findings, seen, rel, hit_line, surf, tok, f"Rust {full_p}", meta)

    # 4. Glob import fallback (`use crate::*;`)
    for full_p in imported_symbols.get("*", []):
        pfx = full_p.removesuffix("::*").rstrip(":")
        for sym_cand in (
            "Sha224", "Sha256", "Sha384", "Sha512", "Sha1", "Md5",
            "Sha3_224", "Sha3_256", "Sha3_384", "Sha3_512", "Shake128", "Shake256", "Keccak256", "Keccak512",
            "Blake2b512", "Blake2s256", "Blake2b", "Blake2s", "Blake2bVar", "Blake2sVar", "Hasher",
            "Aes128Gcm", "Aes256Gcm", "Aes128GcmSiv", "Aes256GcmSiv",
            "ChaCha20Poly1305", "XChaCha20Poly1305", "RsaPrivateKey", "RsaPublicKey", "SigningKey", "VerifyingKey",
            "StaticSecret", "EphemeralSecret", "MlKem512", "MlKem768", "MlKem1024", "MlDsa44", "MlDsa65", "MlDsa87",
            "Sha2_128s", "Sha2_128f", "Sha2_192s", "Sha2_192f", "Sha2_256s", "Sha2_256f",
            "Shake128s", "Shake128f", "Shake192s", "Shake192f", "Shake256s", "Shake256f",
            "AES_128_GCM", "AES_256_GCM", "CHACHA20_POLY1305", "ED25519", "X25519", "SHA256", "SHA384", "SHA512",
            "HMAC_SHA256", "HMAC_SHA384", "HMAC_SHA512", "PBKDF2_HMAC_SHA256", "HKDF_SHA256",
            "Hkdf", "SimpleHkdf", "pbkdf2_hmac", "pbkdf2_hmac_array", "Argon2", "TdesEde3", "Des", "Rc4", "Blowfish",
            "Hash", "HMAC", "HKDF",
            "HS256Key", "HS384Key", "HS512Key",
            "RS256KeyPair", "RS256PublicKey", "RS384KeyPair", "RS384PublicKey", "RS512KeyPair", "RS512PublicKey",
            "PS256KeyPair", "PS256PublicKey", "PS384KeyPair", "PS384PublicKey", "PS512KeyPair", "PS512PublicKey",
            "ES256KeyPair", "ES256PublicKey", "ES256kKeyPair", "ES256kPublicKey", "ES384KeyPair", "ES384PublicKey",
            "Ed25519KeyPair", "Ed25519PublicKey", "Blake2bKey",
        ):
            m_g = re.search(rf"\b{sym_cand}\b", non_use_joined)
            if m_g:
                gline = non_use_joined[:m_g.start()].count("\n") + 1
                for surf, tok, meta in _rust_path_to_algos(f"{pfx}::{sym_cand}"):
                    _emit(findings, seen, rel, gline, surf, tok, f"Rust glob {pfx}::{sym_cand}", meta)

    # Also handle crate::submod calls when crate is used via `use sodiumoxide::crypto::...;` or `use orion::aead;`
    for crate_name in ("sodiumoxide", "dryoc", "orion"):
        if crate_name in imported_crates:
            for full_p_list in imported_symbols.values():
                for fp in full_p_list:
                    if fp.startswith(crate_name + "::"):
                        mod_leaf = fp.split("::")[-1]
                        if re.search(rf"\b{re.escape(mod_leaf)}\b", non_use_joined):
                            for surf, tok, meta in _rust_path_to_algos(fp):
                                _emit(findings, seen, rel, 1, surf, tok, f"Rust {fp}", meta)

    reported = {f.spec.family for f in findings}
    for lineno, surf, tok, meta in use_only:
        if resolve_algo(tok, surface=surf).family not in reported:
            _emit(findings, seen, rel, lineno, surf, sized(tok, nostr_lines[lineno - 1]), f"Rust import {tok}", meta)

    # If `ecb` crate is imported and `Aes*` is imported (even via type alias or helper), check if ECB is instantiated
    if has_ecb_crate and any(f.spec.family == "AES" and f.metadata.get("hint") == "modeless_aes" for f in findings) and not has_non_ecb_mode:
        _emit(findings, seen, rel, 1, "repo", "AES-ECB", "Rust ecb + aes crate")

    add_assets(findings, rel, rust_assets(nostr_lines))
    for m in re.finditer(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]\s*(?:pub\s+)?mod\s+\w+\s*\{", nostr_joined := "\n".join(nostr_lines)):
        depth, end = 0, len(nostr_joined)
        for i in range(m.end() - 1, len(nostr_joined)):
            depth += {"{": 1, "}": -1}.get(nostr_joined[i], 0)
            if depth == 0:
                end = i
                break
        first, last = (nostr_joined.count("\n", 0, p) + 1 for p in (m.start(), end))
        for f in findings:
            if first <= int(f.location.rpartition(":")[2]) <= last:
                f.metadata["test_code"] = "true"
    return finalize_file_findings(findings)


# =============================================================================
# 3. JAVA ECOSYSTEM SCANNER
# =============================================================================

def _parse_jca_transform(alg_str: str, api_cls: str = "") -> list[tuple[str, dict[str, str]]]:
    """Parse a JCA getInstance(...) algorithm/transformation string into [(canonical_token, meta), ...]."""
    u = alg_str.strip().upper()
    out: list[tuple[str, dict[str, str]]] = []
    if not u:
        return out
    parts = u.split("/")
    base = parts[0]
    mode = parts[1] if len(parts) >= 2 else ""
    pad = parts[2] if len(parts) >= 3 else ""

    if base == "AES":
        if mode == "ECB" or (not mode and api_cls == "Cipher"):
            out.append(("AES-ECB", {}))
        elif api_cls in ("KeyGenerator", "SecretKeySpec"):
            out.append(("AES-256", {"hint": "modeless_aes"}))
        else:
            out.append(("AES-256-GCM", {}))
    elif base in ("AESWRAP", "AES_128", "AES_192", "AES_256"):
        out.append((sized("AES-256", base), {}))
    elif base in ("DESEDE", "3DES", "TRIPLEDES"):
        out.append(("3DES", {}))
    elif base == "DES":
        out.append(("DES", {}))
    elif base in ("RC4", "ARCFOUR"):
        out.append(("RC4", {}))
    elif base == "RC2":
        out.append(("RC2", {}))
    elif base == "BLOWFISH":
        out.append(("BLOWFISH", {}))
    elif "CHACHA20" in base:
        out.append(("CHACHA20-POLY1305", {}))
    elif base == "RSA":
        out.append(("RSA-OAEP" if "OAEP" in pad else "RSA", {}))
        if "SHA-256" in pad or "SHA256" in pad:
            out.append(("SHA-256", {}))
        elif "SHA-384" in pad or "SHA384" in pad:
            out.append(("SHA-384", {}))
        elif "SHA-512" in pad or "SHA512" in pad:
            out.append(("SHA-512", {}))
        elif "SHA-1" in pad or "SHA1" in pad:
            out.append(("SHA-1", {}))
    elif base.startswith("PBEWITH"):
        out.append(("PBKDF2", {}))
        if "MD5" in base:
            out.append(("MD5", {}))
        elif "SHA1" in base:
            out.append(("SHA-1", {}))
        elif "SHA256" in base or "SHA384" in base or "SHA512" in base:
            out.append(("SHA-256", {}))
        if "DESEDE" in base or "3DES" in base:
            out.append(("3DES", {}))
        elif "DES" in base:
            out.append(("DES", {}))
        elif "AES" in base:
            out.append((sized("AES-256", base), {}))
        elif "RC4" in base:
            out.append(("RC4", {}))
        elif "RC2" in base:
            out.append(("RC2", {}))
    elif base.startswith("PBKDF2"):
        out.append(("PBKDF2", {}))
        if "SHA256" in base or "SHA384" in base or "SHA512" in base:
            out.append(("SHA-256", {}))
        elif "SHA1" in base:
            out.append(("SHA-1", {}))
    elif base.startswith("HKDF"):
        out.append(("HKDF", {}))
        if "SHA256" in base or "SHA384" in base or "SHA512" in base or "SHA224" in base:
            out.append(("SHA-256", {}))
    elif base.startswith("ARGON2"):
        out.append(("ARGON2", {}))
    elif base == "SCRYPT":
        out.append(("SCRYPT", {}))
    elif base == "BCRYPT":
        out.append(("BCRYPT", {}))
    elif base.startswith("HMAC"):
        if "SHA1" in base:
            out.append(("SHA-1", {}))
        elif "MD5" in base:
            out.append(("MD5", {}))
        elif re.search(r"SHA3(?:[-_]|$)", base):
            out.append(("HMAC", {}))
            out.append(("SHA3-256", {}))
        else:
            out.append(("HMAC-SHA256", {}))
            if "SHA256" in base or "SHA384" in base or "SHA512" in base or "SHA224" in base:
                out.append(("SHA-256", {}))
    elif "WITHRSA" in base:
        out.append(("RSA-PSS" if "PSS" in u else "RSA", {}))
        if re.search(r"SHA3(?:[-_]|WITH)", base):
            out.append(("SHA3-256", {}))
        elif "SHA256" in base or "SHA384" in base or "SHA512" in base or "SHA224" in base:
            out.append(("SHA-256", {}))
        elif "SHA1" in base:
            out.append(("SHA-1", {}))
        elif "MD5" in base:
            out.append(("MD5", {}))
    elif "WITHECDSA" in base:
        out.append(("ECDSA", {}))
        if re.search(r"SHA3(?:[-_]|WITH)", base):
            out.append(("SHA3-256", {}))
        elif "SHA256" in base or "SHA384" in base or "SHA512" in base or "SHA224" in base:
            out.append(("SHA-256", {}))
        elif "SHA1" in base:
            out.append(("SHA-1", {}))
    elif "WITHDSA" in base:
        out.append(("DSA", {}))
        if re.search(r"SHA3(?:[-_]|WITH)", base):
            out.append(("SHA3-256", {}))
        elif "SHA256" in base or "SHA384" in base or "SHA512" in base or "SHA224" in base:
            out.append(("SHA-256", {}))
        elif "SHA1" in base:
            out.append(("SHA-1", {}))
    elif base in ("EC", "ECDSA"):
        out.append(("ECDSA", {}))
    elif base == "ECDH":
        out.append(("ECDH", {}))
    elif base in ("DH", "DIFFIEHELLMAN"):
        out.append(("DH", {}))
    elif base == "DSA":
        out.append(("DSA", {}))
    elif base in ("EDDSA", "ED25519"):
        out.append(("ED25519", {}))
    elif base == "ED448":
        out.append(("ED448", {}))
    elif base in ("XDH", "X25519"):
        out.append(("X25519", {}))
    elif base == "X448":
        out.append(("X448", {}))
    elif base in ("MD5", "MD4", "SHA-1", "SHA1", "SHA-224", "SHA-256", "SHA-384", "SHA-512", "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512", "SHAKE128", "SHAKE256"):
        out.append((base, {}))
    elif base.startswith(("BLAKE2", "BLAKE3")):
        out.append((base, {}))
    elif base.startswith(("ML-KEM", "MLKEM", "KYBER")):
        out.append((base, {}))
    elif base.startswith(("ML-DSA", "MLDSA", "DILITHIUM")):
        out.append((base, {}))
    elif base.startswith(("SLH-DSA", "SLHDSA", "SPHINCS")):
        out.append((base, {}))
    elif base.startswith(("LMS", "HSS", "XMSS")):
        out.append(("LMS", {}))
    elif base in ("RSASSA-PSS",):
        out.append(("RSA-PSS", {}))
    return out


def scan_java(src: str, rel: str) -> list[CryptoFinding]:
    code_lines, nostr_lines = strip_comments_and_mask_strings(src, "java")
    join_open_calls(code_lines, nostr_lines)
    findings: list[CryptoFinding] = []
    seen: set[tuple[int, str, str]] = set()
    code_joined = "\n".join(code_lines)
    nostr_joined = "\n".join(nostr_lines)

    has_jca = bool(re.search(r"^\s*import\s+(?:java\.security|javax\.crypto|javax\.net\.ssl)\.", nostr_joined, re.M))
    has_bc = bool(re.search(r"^\s*(?:import|package)\s+org\.bouncycastle(?:\.|;)", nostr_joined, re.M)) or "org.bouncycastle." in nostr_joined
    has_nimbus = bool(re.search(r"^\s*(?:import|package)\s+com\.nimbusds\.jose(?:\.|;)", nostr_joined, re.M)) or "com.nimbusds.jose." in nostr_joined
    has_tink = bool(re.search(r"^\s*(?:import|package)\s+com\.google\.crypto\.tink(?:\.|;)", nostr_joined, re.M)) or "com.google.crypto.tink." in nostr_joined
    has_auth0 = bool(re.search(r"^\s*(?:import|package)\s+com\.auth0\.jwt(?:\.|;)", nostr_joined, re.M)) or "com.auth0.jwt." in nostr_joined
    has_jjwt = bool(re.search(r"^\s*(?:import|package)\s+io\.jsonwebtoken(?:\.|;)", nostr_joined, re.M)) or "io.jsonwebtoken." in nostr_joined

    has_spring = bool(re.search(r"^\s*(?:import(?:\s+static)?|package)\s+org\.springframework\.security\.", nostr_joined, re.M)) or "org.springframework.security." in nostr_joined

    # Collect intra-file string constant bindings (e.g., private static final String ALG = "AES/GCM/NoPadding";)
    const_str_map: dict[str, str] = {}
    for cm in re.finditer(r'\b(?:String|var)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"([^"]+)"', code_joined):
        if _outside_str(nostr_joined, cm.start()):
            const_str_map[cm.group(1)] = cm.group(2)

    # Multi-line JCA getInstance("...") and getInstance(CONST_VAR)
    jca_pat = re.compile(
        r'\b(Cipher|KeyPairGenerator|KeyGenerator|Signature|MessageDigest|Mac|KeyAgreement|SecretKeyFactory|KEM|KDF|AlgorithmParameters|KeyFactory)\s*\.\s*getInstance\s*\(\s*"([^"]+)"',
        re.S,
    )
    for m in jca_pat.finditer(code_joined):
        if not _outside_str(nostr_joined, m.start()):
            continue
        lineno = code_joined[:m.start()].count("\n") + 1
        api_cls, alg_s = m.group(1), m.group(2)
        for tok, meta in _parse_jca_transform(alg_s, api_cls=api_cls):
            _emit(findings, seen, rel, lineno, "repo", tok, f"Java {api_cls}.getInstance({alg_s})", meta)

    jca_var_pat = re.compile(
        r"\b(Cipher|KeyPairGenerator|KeyGenerator|Signature|MessageDigest|Mac|KeyAgreement|SecretKeyFactory|KEM|KDF|AlgorithmParameters|KeyFactory)\s*\.\s*getInstance\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\b",
        re.S,
    )
    for m in jca_var_pat.finditer(nostr_joined):
        api_cls, vname = m.group(1), m.group(2)
        alg_s = const_str_map.get(vname)
        if alg_s:
            lineno = nostr_joined[:m.start()].count("\n") + 1
            for tok, meta in _parse_jca_transform(alg_s, api_cls=api_cls):
                _emit(findings, seen, rel, lineno, "repo", tok, f"Java {api_cls}.getInstance({vname}={alg_s})", meta)

    # SecretKeySpec(bytes, "ALG") and SecretKeySpec(bytes, CONST_VAR)
    for m in re.finditer(r'\bnew\s+SecretKeySpec\s*\([^;]{0,160}?,\s*"([^"]+)"\s*\)', code_joined, re.S):
        if not _outside_str(nostr_joined, m.start()):
            continue
        lineno = code_joined[:m.start()].count("\n") + 1
        for tok, meta in _parse_jca_transform(m.group(1), api_cls="SecretKeySpec"):
            _emit(findings, seen, rel, lineno, "repo", tok, f"Java SecretKeySpec({m.group(1)})", meta)
    for m in re.finditer(r"\bnew\s+SecretKeySpec\s*\([^;]{0,160}?,\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)", nostr_joined, re.S):
        alg_s = const_str_map.get(m.group(1))
        if alg_s:
            lineno = nostr_joined[:m.start()].count("\n") + 1
            for tok, meta in _parse_jca_transform(alg_s, api_cls="SecretKeySpec"):
                _emit(findings, seen, rel, lineno, "repo", tok, f"Java SecretKeySpec({m.group(1)}={alg_s})", meta)

    # NamedParameterSpec & ECGenParameterSpec (literal & constant variable)
    for m in re.finditer(r'\b(?:ECGenParameterSpec|NamedParameterSpec)\s*\(\s*"([A-Za-z0-9_-]+)"\s*\)', code_joined):
        if _outside_str(nostr_joined, m.start()):
            lineno = code_joined[:m.start()].count("\n") + 1
            _emit(findings, seen, rel, lineno, "repo", m.group(1), f"Java ParamSpec({m.group(1)})")
    for m in re.finditer(r"\b(?:ECGenParameterSpec|NamedParameterSpec)\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)", nostr_joined):
        alg_s = const_str_map.get(m.group(1))
        if alg_s:
            lineno = nostr_joined[:m.start()].count("\n") + 1
            _emit(findings, seen, rel, lineno, "repo", alg_s, f"Java ParamSpec({m.group(1)}={alg_s})")
    for m in re.finditer(r"\bNamedParameterSpec\.(ED25519|ED448|X25519|X448|ML_KEM_(?:512|768|1024)|ML_DSA_(?:44|65|87)|SLH_DSA_[A-Z0-9_]+)\b", nostr_joined):
        lineno = nostr_joined[:m.start()].count("\n") + 1
        _emit(findings, seen, rel, lineno, "repo", m.group(1).replace("_", "-"), f"Java NamedParameterSpec.{m.group(1)}")

    # Strip import lines for symbol scanning so unused imports don't emit FPs
    body_lines = ["" if re.match(r"^\s*import\s+", nl) else nl for nl in nostr_lines]

    for lineno, (cline, bline) in enumerate(zip(code_lines, body_lines), 1):
        if not bline.strip():
            continue

        if has_jca:
            for m in re.finditer(r'\bTRANSFORMATION(?:_STRING)?\s*=\s*"([^"]+)"', cline):
                if _outside_str(bline, m.start()):
                    for tok, meta in _parse_jca_transform(m.group(1), api_cls="Cipher"):
                        _emit(findings, seen, rel, lineno, "repo", tok, f"Java transform constant {m.group(1)}", meta)
            # SSL cipher suites / named groups
            if re.search(r"\bset(?:Enabled)?CipherSuites\s*\(", bline):
                for sm in re.finditer(r'"(TLS_[A-Z0-9_]+|SSL_[A-Z0-9_]+)"', cline):
                    for tok in expand_tls_cipher_suite(sm.group(1)):
                        _emit(findings, seen, rel, lineno, "repo", tok, f"Java SSL cipher {sm.group(1)}")
            if re.search(r"\bsetNamedGroups\s*\(", bline):
                for gm in re.finditer(r'"([A-Za-z0-9_-]+)"', cline):
                    grp = expand_tls_group(gm.group(1))
                    if grp:
                        _emit(findings, seen, rel, lineno, "repo", grp, f"Java SSL namedGroup {gm.group(1)}")

        # --- BouncyCastle ---
        if has_bc:
            for pat, tok in [
                (r"\b(?:RSAKeyPairGenerator|RSAEngine|RSADigestSigner|PSSSigner|OAEPEncoding|PKCS1Encoding)\b", "RSA"),
                (r"\b(?:ECKeyPairGenerator|ECDSASigner)\b", "ECDSA"),
                (r"\b(?:ECDHBasicAgreement|ECDHCBasicAgreement)\b", "ECDH"),
                (r"\b(?:Ed25519KeyPairGenerator|Ed25519Signer)\b", "ED25519"),
                (r"\b(?:Ed448KeyPairGenerator|Ed448Signer)\b", "ED448"),
                (r"\b(?:X25519KeyPairGenerator|X25519Agreement)\b", "X25519"),
                (r"\b(?:X448KeyPairGenerator|X448Agreement)\b", "X448"),
                (r"\b(?:DSAKeyPairGenerator|DSASigner)\b", "DSA"),
                (r"\b(?:DHKeyPairGenerator|DHBasicAgreement)\b", "DH"),
                (r"\b(?:MLKEM|Kyber)(?:KeyPairGenerator|Generator|Extractor|Parameters|ParameterSpec|KEMGenerator|KEMExtractor)\b", "ML-KEM-768"),
                (r"\b(?:MLDSA|Dilithium)(?:KeyPairGenerator|Signer|Parameters|ParameterSpec)\b", "ML-DSA-65"),
                (r"\b(?:SLHDSA|SPHINCSPlus)(?:KeyPairGenerator|Signer|Parameters|ParameterSpec)\b", "SLH-DSA"),
                (r"\b(?:LMS|HSS|XMSS|XMSSMT)(?:KeyPairGenerator|KeyGenParameterSpec|ParameterSpec|Signer|Parameters)\b", "LMS"),
                (r"\b(?:GCMBlockCipher|CBCBlockCipher|SICBlockCipher|CCMBlockCipher)\b", "AES-256-GCM"),
                (r"\b(?:ChaCha7539Engine|ChaCha20Poly1305)\b", "CHACHA20-POLY1305"),
                (r"\bDESedeEngine\b", "3DES"),
                (r"\bDESEngine\b", "DES"),
                (r"\bRC4Engine\b", "RC4"),
                (r"\bRC2Engine\b", "RC2"),
                (r"\bBlowfishEngine\b", "BLOWFISH"),
                (r"\bMD5Digest\b", "MD5"),
                (r"\bSHA1Digest\b", "SHA-1"),
                *((rf"\bSHA{n}Digest\b", f"SHA-{n}") for n in (224, 256, 384, 512)),
                (r"\b(?:SHA3Digest|SHAKEDigest)\b", "SHA3-256"),
                (r"\bBlake(?:2b|2s|3)Digest\b", "BLAKE2B"),
                (r"\bHMac\b", "HMAC"),
                (r"\b(?:HKDFBytesGenerator|PKCS5S2ParametersGenerator|Argon2BytesGenerator|SCrypt|BCrypt|OpenBSDBCrypt)\b", "ARGON2"),
            ]:
                if re.search(pat, bline):
                    _emit(findings, seen, rel, lineno, "repo", tok, f"BouncyCastle {tok}")
            if re.search(r"\bAES(?:Light|Fast)?Engine\b", bline):
                _emit(findings, seen, rel, lineno, "repo", "AES-256", "BouncyCastle AESEngine", {"hint": "modeless_aes"})

        # --- Nimbus JOSE+JWT ---
        if has_nimbus:
            for pat, surf, tok in [
                (r"\b(?:RSASSASigner|RSASSAVerifier|RSAEncrypter|RSADecrypter|RSAKeyGenerator)\b", "jwt", "RSA"),
                (r"\b(?:ECDSASigner|ECDSAVerifier|ECKeyGenerator)\b", "jwt", "ECDSA"),
                (r"\b(?:ECDHEncrypter|ECDHDecrypter)\b", "jwt", "ECDH"),
                (r"\b(?:Ed25519Signer|Ed25519Verifier)\b", "jwt", "ED25519"),
                (r"\b(?:X25519Encrypter|X25519Decrypter)\b", "jwt", "X25519"),
                (r"\b(?:MACSigner|MACVerifier)\b", "jwt", "HMAC"),
                (r"\b(?:AESEncrypter|AESDecrypter)\b", "jwt", "AES-256-GCM"),
                (r"\bAlgorithm\.NONE\b", "jwt", "JWT-NONE"),
            ]:
                if re.search(pat, bline):
                    _emit(findings, seen, rel, lineno, surf, tok, f"Nimbus JOSE {tok}")
            for m in re.finditer(r"\bJWSAlgorithm\.(RS256|RS384|RS512|PS256|PS384|PS512|ES256|ES384|ES512|ES256K|EdDSA|Ed25519|Ed448|HS256|HS384|HS512)\b", bline):
                _emit(findings, seen, rel, lineno, "jwt", m.group(1), f"Nimbus JWSAlgorithm.{m.group(1)}")
            for m in re.finditer(r"\bJWEAlgorithm\.(RSA_OAEP(?:_256|_384|_512)?|RSA1_5|ECDH_ES(?:_A\d+KW)?|A(?:128|192|256)(?:GCM)?KW|PBES2_HS\d+_A\d+KW)\b", bline):
                jv = m.group(1)
                if jv.startswith("RSA"):
                    _emit(findings, seen, rel, lineno, "jwt", "RSA", f"Nimbus JWE {jv}")
                elif jv.startswith("ECDH"):
                    _emit(findings, seen, rel, lineno, "jwt", "ECDH", f"Nimbus JWE {jv}")
                elif jv.startswith("PBES2"):
                    _emit(findings, seen, rel, lineno, "jwt", "PBKDF2", f"Nimbus JWE {jv}")
                    _emit(findings, seen, rel, lineno, "jwt", sized("AES-256", jv), f"Nimbus JWE {jv}")
                else:
                    _emit(findings, seen, rel, lineno, "jwt", sized("AES-256", jv), f"Nimbus JWE {jv}")
            for m in re.finditer(r"\bEncryptionMethod\.(A(?:128|192|256)GCM|A(?:128|192|256)CBC_HS(?:256|384|512))\b", bline):
                ev = m.group(1)
                _emit(findings, seen, rel, lineno, "jwt", sized("AES-256-GCM" if "GCM" in ev else "AES-256-CBC", ev), f"Nimbus {ev}")
                if "HS" in ev:
                    _emit(findings, seen, rel, lineno, "jwt", "HMAC", f"Nimbus {ev}")
            for m in re.finditer(r"\bCurve\.(P_256|P_384|P_521|SECP256K1|Ed25519|Ed448|X25519|X448)\b", bline):
                _emit(findings, seen, rel, lineno, "jwt", m.group(1).replace("_", "-"), f"Nimbus Curve.{m.group(1)}")

        # --- Google Tink ---
        if has_tink:
            for pat, tok in [
                (r"\b(?:Ed25519Sign|Ed25519Verify|Ed25519Parameters)\b", "ED25519"),
                (r"\b(?:EcdsaSignJce|EcdsaVerifyJce|EcdsaParameters|JwtEcdsa\w+)\b", "ECDSA"),
                (r"\b(?:RsaSsaPkcs1SignJce|RsaSsaPkcs1VerifyJce|RsaSsaPssSignJce|RsaSsaPssVerifyJce|RsaSsaPkcs1Parameters|RsaSsaPssParameters|JwtRsaSsa\w+)\b", "RSA"),
                (r"\bX25519\b", "X25519"),
                (r"\bEciesAeadHkdf(?:HybridEncrypt|HybridDecrypt)\b", "ECDH"),
                (r"\b(?:AesGcmJce|AesGcmSiv|AesCtrHmacAead|AesSiv|AesGcmParameters|AesCtrHmacAeadParameters)\b", "AES-256-GCM"),
                (r"\b(?:ChaCha20Poly1305|XChaCha20Poly1305|XChaCha20Poly1305Parameters)\b", "CHACHA20-POLY1305"),
                (r"\bHkdf\b", "HKDF"),
                (r"\b(?:PrfHmacJce|HmacParameters|JwtHmac\w+)\b", "HMAC"),
            ]:
                if re.search(pat, bline):
                    _emit(findings, seen, rel, lineno, "repo", tok, f"Tink {tok}")
            for tok, ev, meta in java_tink_hits(bline):
                _emit(findings, seen, rel, lineno, "repo", tok, ev, meta)
            for m in re.finditer(r'\bKeyTemplates\.get\s*\(\s*"([^"]+)"\s*\)', cline):
                if _outside_str(bline, m.start()):
                    for tok in expand_tink_template(m.group(1)):
                        _emit(findings, seen, rel, lineno, "repo", tok, f"Tink KeyTemplates.get({m.group(1)})")
            for m in re.finditer(
                r"\b(?:SignatureKeyTemplates|AeadKeyTemplates|MacKeyTemplates|HybridKeyTemplates|JwtSignatureParameters|Predefined(?:Aead|Signature|Mac|Hybrid)Parameters)\.([A-Z0-9_]+)\b",
                bline,
            ):
                for tok in expand_tink_template(m.group(1)):
                    _emit(findings, seen, rel, lineno, "repo", tok, f"Tink {m.group(0)}")

        # --- Auth0 java-jwt & JJWT ---
        if has_auth0:
            for m in re.finditer(r"\b(?:Algorithm\.)?(RSA(?:256|384|512)|ECDSA(?:256K?|384|512)|HMAC(?:256|384|512)|none)\s*\(", bline):
                a = m.group(1)
                if a == "none" and "Algorithm.none" not in bline and "static Algorithm none(" not in bline:
                    continue
                tok = "JWT-NONE" if a == "none" else ("RSA" if a.startswith("RSA") else ("ECDSA" if a.startswith("ECDSA") else "HMAC"))
                _emit(findings, seen, rel, lineno, "jwt", tok, f"Auth0 java-jwt Algorithm.{a}")
            for pat, tok in [
                (r"\bRSAAlgorithm\b", "RSA"),
                (r"\bECDSAAlgorithm\b", "ECDSA"),
                (r"\bHMACAlgorithm\b", "HMAC"),
                (r"\bNoneAlgorithm\b", "JWT-NONE"),
            ]:
                if re.search(pat, bline):
                    _emit(findings, seen, rel, lineno, "jwt", tok, f"Auth0 java-jwt {tok}")
        if has_jjwt:
            for m in re.finditer(r"\b(?:SignatureAlgorithm|Jwts\.SIG)\.(RS256|RS384|RS512|PS256|PS384|PS512|ES256|ES384|ES512|EdDSA|HS256|HS384|HS512|NONE)\b", bline):
                a = m.group(1)
                _emit(findings, seen, rel, lineno, "jwt", "JWT-NONE" if a == "NONE" else a, f"JJWT {m.group(0)}")

            for tok, ev, meta in jjwt_hits(bline):
                _emit(findings, seen, rel, lineno, "jwt", tok, ev, meta)

        # --- Spring Security / Apache Commons Codec ---
        for tok, ev, meta in spring_hits(bline, has_spring):
            _emit(findings, seen, rel, lineno, "repo", tok, ev, meta)
        for m in re.finditer(r"\bDigestUtils\.(md5|sha1|sha256|sha384|sha512|sha3_256|sha3_384|sha3_512)\w*\s*\(", bline):
            _emit(findings, seen, rel, lineno, "repo", m.group(1), f"Commons Codec DigestUtils.{m.group(1)}")

    add_assets(findings, rel, java_assets(nostr_lines))
    return finalize_file_findings(findings)


# =============================================================================
# 4. GO ECOSYSTEM SCANNER (WITH IMPORT ALIAS RESOLUTION)
# =============================================================================

def _go_sha2(path: str, sym: str) -> str:
    size = re.search(r"(224|256|384|512)$", sym)
    return f"SHA-{size.group(1)}" if size else ("SHA-512" if path.endswith("512") else "SHA-256")


GO_DOT_IMPORT: dict[str, tuple[str, ...]] = {
    "crypto/md5": ("New", "Sum"), "crypto/sha1": ("New", "Sum"),
    "crypto/sha256": ("New", "New224", "Sum256", "Sum224"),
    "crypto/sha512": ("New", "New384", "New512_224", "New512_256", "Sum512", "Sum384", "Sum512_224", "Sum512_256"),
    "crypto/des": ("NewCipher", "NewTripleDESCipher"), "crypto/rc4": ("NewCipher",), "crypto/aes": ("NewCipher",),
    "crypto/rsa": ("GenerateKey", "EncryptOAEP", "DecryptOAEP", "EncryptPKCS1v15", "DecryptPKCS1v15", "SignPKCS1v15", "SignPSS"),
}


def _parse_go_imports(code_joined: str) -> dict[str, str]:
    """Return map of local_package_alias -> full_import_path."""
    imports: dict[str, str] = {}
    # Single-line import [alias] "path"
    for m in re.finditer(r'^\s*import\s+(?:([A-Za-z_][A-Za-z0-9_]*)\s+)?"([^"]+)"', code_joined, re.M):
        alias, path = m.group(1), m.group(2)
        if alias != "_":
            imports[alias or path.split("/")[-1]] = path
    # Grouped import ( ... ) — supports both multi-line and semicolon-separated single-line
    for blk in re.finditer(r"\bimport\s*\(([\s\S]*?)\)", code_joined):
        for seg in re.split(r"[\n;]", blk.group(1)):
            m = re.match(r'^\s*(?:([A-Za-z_][A-Za-z0-9_]*)\s+)?"([^"]+)"\s*$', seg)
            if m:
                alias, path = m.group(1), m.group(2)
                if alias != "_":
                    imports[alias or path.split("/")[-1]] = path
    return imports


_GO_SSH_ALGO_MAP: dict[str, tuple[str, ...]] = {
    # Key exchanges
    "mlkem768x25519-sha256": ("MLKEM768X25519-SHA256",),
    "sntrup761x25519-sha512": ("SNTRUP761X25519-SHA512",),
    "sntrup761x25519-sha512@openssh.com": ("SNTRUP761X25519-SHA512",),
    "curve25519-sha256": ("X25519",),
    "curve25519-sha256@libssh.org": ("X25519",),
    "ecdh-sha2-nistp256": ("ECDHE-P256",),
    "ecdh-sha2-nistp384": ("ECDHE-P384",),
    "ecdh-sha2-nistp521": ("ECDH",),
    "diffie-hellman-group1-sha1": ("DH",),
    "diffie-hellman-group14-sha1": ("DH",),
    "diffie-hellman-group14-sha256": ("DH",),
    "diffie-hellman-group16-sha512": ("DH",),
    "diffie-hellman-group18-sha512": ("DH",),
    "diffie-hellman-group-exchange-sha1": ("DH",),
    "diffie-hellman-group-exchange-sha256": ("DH",),
    # Ciphers
    "aes128-ctr": ("AES-128",),
    "aes192-ctr": ("AES-192",),
    "aes256-ctr": ("AES-256-CTR",),
    "aes128-cbc": ("AES-128-CBC",),
    "aes192-cbc": ("AES-192",),
    "aes256-cbc": ("AES-256-CBC",),
    "aes128-gcm@openssh.com": ("AES-128-GCM",),
    "aes256-gcm@openssh.com": ("AES-256-GCM",),
    "chacha20-poly1305@openssh.com": ("CHACHA20-POLY1305",),
    "3des-cbc": ("3DES",),
    "arcfour": ("RC4",),
    "arcfour128": ("RC4",),
    "arcfour256": ("RC4",),
    "blowfish-cbc": ("BLOWFISH",),
    # MACs
    "hmac-sha2-256": ("HMAC-SHA256", "SHA-256"),
    "hmac-sha2-512": ("HMAC-SHA512", "SHA-512"),
    "hmac-sha2-256-etm@openssh.com": ("HMAC-SHA256", "SHA-256"),
    "hmac-sha2-512-etm@openssh.com": ("HMAC-SHA512", "SHA-512"),
    "hmac-sha1": ("SHA-1",),
    "hmac-sha1-96": ("SHA-1",),
    "hmac-sha1-etm@openssh.com": ("SHA-1",),
    "hmac-md5": ("MD5",),
    "hmac-md5-96": ("MD5",),
    "hmac-md5-etm@openssh.com": ("MD5",),
    # Host key & signature algorithms
    "ssh-rsa": ("RSA",),
    "rsa-sha2-256": ("RSA",),
    "rsa-sha2-512": ("RSA",),
    "ssh-rsa-cert-v01@openssh.com": ("RSA",),
    "rsa-sha2-256-cert-v01@openssh.com": ("RSA",),
    "rsa-sha2-512-cert-v01@openssh.com": ("RSA",),
    "ssh-dss": ("DSA",),
    "ssh-dss-cert-v01@openssh.com": ("DSA",),
    "ecdsa-sha2-nistp256": ("ECDSA-P256",),
    "ecdsa-sha2-nistp384": ("ECDSA-P384",),
    "ecdsa-sha2-nistp521": ("ECDSA-P521",),
    "ecdsa-sha2-nistp256-cert-v01@openssh.com": ("ECDSA-P256",),
    "ecdsa-sha2-nistp384-cert-v01@openssh.com": ("ECDSA-P384",),
    "ecdsa-sha2-nistp521-cert-v01@openssh.com": ("ECDSA-P521",),
    "sk-ecdsa-sha2-nistp256@openssh.com": ("ECDSA-P256",),
    "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com": ("ECDSA-P256",),
    "ssh-ed25519": ("ED25519",),
    "ssh-ed25519-cert-v01@openssh.com": ("ED25519",),
    "sk-ssh-ed25519@openssh.com": ("ED25519",),
    "sk-ssh-ed25519-cert-v01@openssh.com": ("ED25519",),
}


# tls.Config.CurvePreferences lists key-exchange groups: tls.CurveP256 selects ECDHE, it does not sign
_GO_TLS_CURVES: dict[str, str] = {"CurveP256": "ECDHE-P256", "CurveP384": "ECDHE-P384", "CurveP521": "ECDH", "X25519": "X25519"}


def scan_go(src: str, rel: str) -> list[CryptoFinding]:
    code_lines, nostr_lines = strip_comments_and_mask_strings(src, "go")
    join_open_calls(code_lines, nostr_lines)
    findings: list[CryptoFinding] = []
    seen: set[tuple[int, str, str]] = set()
    code_joined = "\n".join(code_lines)
    imports = _parse_go_imports(code_joined)

    # import . "crypto/md5" makes Sum(..) a call into crypto/md5, unless the file defines Sum itself
    for m in re.finditer(r'(?:^|[\n;(])\s*(?:import\s+)?\.\s+"(crypto/[\w/]+)"', code_joined):
        path, syms = m.group(1), GO_DOT_IMPORT.get(m.group(1), ())
        alias = path.split("/")[-1]
        names = [s for s in syms if not re.search(rf"\bfunc\s+{s}\s*\(", code_joined)]
        if names and alias not in imports:
            imports[alias] = path
            bare = re.compile(rf"(?<![\w.\"])(?=(?:{'|'.join(names)})\s*\()")
            for i, nl in enumerate(nostr_lines):
                for hit in reversed([h.start() for h in bare.finditer(nl)]):
                    nostr_lines[i] = nostr_lines[i][:hit] + alias + "." + nostr_lines[i][hit:]
                    code_lines[i] = code_lines[i][:hit] + alias + "." + code_lines[i][hit:]

    # Map package import paths to aliases present in this file
    path_aliases: dict[str, list[str]] = {}
    for alias, path in imports.items():
        path_aliases.setdefault(path, []).append(alias)

    # Identify aliased non-default names for crypto packages
    def aliases_for(path_predicate: Callable[[str], bool], default_names: tuple[str, ...]) -> list[str]:
        out = list(default_names)
        for alias, p in imports.items():
            if path_predicate(p) and alias not in out:
                out.append(alias)
        return out

    # Strip import lines from line scanning
    in_imp_blk = False
    body_code_lines: list[str] = []
    body_nostr_lines: list[str] = []
    for cl, nl in zip(code_lines, nostr_lines):
        s = nl.strip()
        if re.match(r"^import\s*\(", s):
            if s.count("(") > s.count(")"):
                in_imp_blk = True
            body_code_lines.append("")
            body_nostr_lines.append("")
            continue
        if in_imp_blk:
            if s.startswith(")"):
                in_imp_blk = False
            body_code_lines.append("")
            body_nostr_lines.append("")
            continue
        if re.match(r"^import\s+", s):
            body_code_lines.append("")
            body_nostr_lines.append("")
            continue
        body_code_lines.append(cl)
        body_nostr_lines.append(nl)

    # Check aliased package usages via parsed Go imports
    for alias, imp_path in imports.items():
        ap = re.compile(rf"\b{re.escape(alias)}\.([A-Za-z0-9_]+)")
        for lineno, (cline, nline) in enumerate(zip(body_code_lines, body_nostr_lines), 1):
            if not nline.strip():
                continue
            counts: dict[str, int] = {}

            def nth(name: str) -> int:
                counts[name] = counts.get(name, -1) + 1
                return counts[name]

            for m in ap.finditer(nline):
                sym = m.group(1)
                if imp_path == "crypto/hpke":
                    for tok, ev, meta in go_hpke_hits(sym, nline[m.end():]):
                        _emit(findings, seen, rel, lineno, "repo", tok, ev, meta)
                elif "tink-go" in imp_path or "google/tink/go" in imp_path:
                    for tok, ev, meta in go_tink_hits(sym):
                        _emit(findings, seen, rel, lineno, "repo", tok, ev, meta)
                elif imp_path == "golang.org/x/crypto/ssh" and sym in GO_SSH_CONSTS:
                    for tok in ssh_tokens(GO_SSH_CONSTS[sym]):
                        _emit(findings, seen, rel, lineno, "ssh-key", tok, f"Go x/crypto/ssh.{sym}")
                elif imp_path == "golang.org/x/crypto/ssh" and sym in ("FingerprintLegacyMD5", "FingerprintSHA256"):
                    _emit(findings, seen, rel, lineno, "repo", sym[-3:] if sym.endswith("MD5") else "SHA-256", f"Go x/crypto/ssh.{sym}")
                elif imp_path == "crypto/des":
                    if sym == "NewTripleDESCipher":
                        _emit(findings, seen, rel, lineno, "repo", "3DES", f"Go {imp_path}.{sym}")
                    elif sym == "NewCipher":
                        _emit(findings, seen, rel, lineno, "repo", "DES", f"Go {imp_path}.{sym}")
                elif imp_path == "crypto/rc4" and sym == "NewCipher":
                    _emit(findings, seen, rel, lineno, "repo", "RC4", f"Go {imp_path}.{sym}")
                elif imp_path == "crypto/aes" and sym == "NewCipher":
                    _emit(findings, seen, rel, lineno, "repo", "AES-256-GCM", f"Go {imp_path}.{sym}")
                elif imp_path == "crypto/md5" and sym in ("New", "Sum"):
                    _emit(findings, seen, rel, lineno, "repo", "MD5", f"Go {imp_path}.{sym}", call=nth(sym))
                elif imp_path == "crypto/sha1" and sym in ("New", "Sum"):
                    _emit(findings, seen, rel, lineno, "repo", "SHA-1", f"Go {imp_path}.{sym}", call=nth(sym))
                elif imp_path in ("crypto/sha256", "crypto/sha512") and sym in ("New", "New224", "New384", "New512_224", "New512_256", "Sum256", "Sum224", "Sum512", "Sum384", "Sum512_224", "Sum512_256"):
                    _emit(findings, seen, rel, lineno, "repo", _go_sha2(imp_path, sym), f"Go {imp_path}.{sym}", call=nth(sym))
                elif imp_path in ("crypto/sha3", "golang.org/x/crypto/sha3"):
                    _emit(findings, seen, rel, lineno, "repo", "SHA3-256", f"Go {imp_path}.{sym}")
                elif imp_path in ("crypto/hkdf", "golang.org/x/crypto/hkdf"):
                    _emit(findings, seen, rel, lineno, "repo", "HKDF", f"Go {imp_path}.{sym}")
                elif imp_path in ("crypto/pbkdf2", "golang.org/x/crypto/pbkdf2"):
                    _emit(findings, seen, rel, lineno, "repo", "PBKDF2", f"Go {imp_path}.{sym}")
                elif imp_path == "golang.org/x/crypto/scrypt":
                    _emit(findings, seen, rel, lineno, "repo", "SCRYPT", f"Go {imp_path}.{sym}")
                elif imp_path == "golang.org/x/crypto/argon2":
                    _emit(findings, seen, rel, lineno, "repo", "ARGON2", f"Go {imp_path}.{sym}")
                elif imp_path == "golang.org/x/crypto/bcrypt":
                    _emit(findings, seen, rel, lineno, "repo", "BCRYPT", f"Go {imp_path}.{sym}")
                elif imp_path == "golang.org/x/crypto/blowfish":
                    _emit(findings, seen, rel, lineno, "repo", "BLOWFISH", f"Go {imp_path}.{sym}")
                elif imp_path == "golang.org/x/crypto/md4":
                    _emit(findings, seen, rel, lineno, "repo", "MD4", f"Go {imp_path}.{sym}")
                elif imp_path in ("golang.org/x/crypto/blake2b", "golang.org/x/crypto/blake2s") or "blake3" in imp_path:
                    _emit(findings, seen, rel, lineno, "repo", "BLAKE3" if "blake3" in imp_path else "BLAKE2B", f"Go {imp_path}.{sym}")
                elif imp_path in ("golang.org/x/crypto/chacha20poly1305", "golang.org/x/crypto/chacha20"):
                    _emit(findings, seen, rel, lineno, "repo", "CHACHA20-POLY1305", f"Go {imp_path}.{sym}")
                elif imp_path == "crypto/rsa":
                    if sym in ("SignPSS", "VerifyPSS", "PSSOptions"):
                        _emit(findings, seen, rel, lineno, "repo", "RSA-PSS", f"Go {imp_path}.{sym}")
                    elif sym in ("EncryptOAEP", "DecryptOAEP"):
                        _emit(findings, seen, rel, lineno, "repo", "RSA-OAEP", f"Go {imp_path}.{sym}")
                    elif sym in ("GenerateKey", "SignPKCS1v15", "VerifyPKCS1v15", "EncryptPKCS1v15", "DecryptPKCS1v15", "PublicKey", "PrivateKey"):
                        _emit(findings, seen, rel, lineno, "repo", "RSA", f"Go {imp_path}.{sym}", {"hint": "type_ref"} if sym.endswith("Key") and sym != "GenerateKey" else None)
                elif imp_path == "crypto/ecdsa" and sym in ("GenerateKey", "SignASN1", "VerifyASN1", "Sign", "Verify", "PublicKey", "PrivateKey"):
                    _emit(findings, seen, rel, lineno, "repo", "ECDSA", f"Go {imp_path}.{sym}", {"hint": "type_ref"} if sym in ("PublicKey", "PrivateKey") else None)
                elif imp_path == "crypto/elliptic" and sym in ("P256", "P384", "P521"):
                    _emit(findings, seen, rel, lineno, "repo", sym, f"Go {imp_path}.{sym}")
                elif imp_path == "crypto/ecdh" and sym in ("X25519", "P256", "P384", "P521"):
                    _emit(findings, seen, rel, lineno, "repo", "X25519" if sym == "X25519" else "ECDH", f"Go {imp_path}.{sym}")
                elif imp_path == "crypto/ed25519" and sym in ("GenerateKey", "Sign", "Verify", "NewKeyFromSeed", "PublicKey", "PrivateKey"):
                    _emit(findings, seen, rel, lineno, "repo", "ED25519", f"Go {imp_path}.{sym}", {"hint": "type_ref"} if sym in ("PublicKey", "PrivateKey") else None)
                elif imp_path == "crypto/dsa" and sym in ("GenerateParameters", "GenerateKey", "Sign", "Verify"):
                    _emit(findings, seen, rel, lineno, "repo", "DSA", f"Go {imp_path}.{sym}")
                elif imp_path == "crypto/hmac" and sym == "New":
                    _emit(findings, seen, rel, lineno, "repo", "HMAC", f"Go {imp_path}.{sym}")
                elif imp_path == "crypto/tls":
                    if sym in ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"):
                        _emit(findings, seen, rel, lineno, "repo", sym, f"Go {imp_path}.{sym}")
                    elif sym in _GO_TLS_CURVES:
                        _emit(findings, seen, rel, lineno, "repo", _GO_TLS_CURVES[sym], f"Go {imp_path}.{sym}")
                    elif sym.startswith("TLS_"):
                        for tok in expand_tls_cipher_suite(sym):
                            _emit(findings, seen, rel, lineno, "repo", tok, f"Go {imp_path}.{sym}")
                    elif sym in ("PKCS1WithSHA256", "PKCS1WithSHA384", "PKCS1WithSHA512", "PSSWithSHA256", "PSSWithSHA384", "PSSWithSHA512"):
                        _emit(findings, seen, rel, lineno, "repo", "RSA-PSS" if "PSS" in sym else "RSA", f"Go {imp_path}.{sym}")
                        _emit(findings, seen, rel, lineno, "repo", "SHA-256", f"Go {imp_path}.{sym}")
                    elif sym == "PKCS1WithSHA1":
                        _emit(findings, seen, rel, lineno, "repo", "RSA", f"Go {imp_path}.{sym}")
                        _emit(findings, seen, rel, lineno, "repo", "SHA-1", f"Go {imp_path}.{sym}")
                    elif sym in ("ECDSAWithP256AndSHA256", "ECDSAWithP384AndSHA384", "ECDSAWithP521AndSHA512"):
                        _emit(findings, seen, rel, lineno, "repo", "ECDSA", f"Go {imp_path}.{sym}")
                        _emit(findings, seen, rel, lineno, "repo", "SHA-256", f"Go {imp_path}.{sym}")
                    elif sym == "ECDSAWithSHA1":
                        _emit(findings, seen, rel, lineno, "repo", "ECDSA", f"Go {imp_path}.{sym}")
                        _emit(findings, seen, rel, lineno, "repo", "SHA-1", f"Go {imp_path}.{sym}")
                    elif sym == "Ed25519":
                        _emit(findings, seen, rel, lineno, "repo", "ED25519", f"Go {imp_path}.{sym}")
                elif imp_path == "golang.org/x/crypto/nacl/box":
                    _emit(findings, seen, rel, lineno, "repo", "X25519", f"Go {imp_path}.{sym}")
                elif imp_path == "golang.org/x/crypto/nacl/sign":
                    _emit(findings, seen, rel, lineno, "repo", "ED25519", f"Go {imp_path}.{sym}")
                elif "golang-jwt/jwt" in imp_path and sym.startswith("SigningMethod"):
                    a = sym[len("SigningMethod"):]
                    if a in ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA", "HS256", "HS384", "HS512", "None"):
                        _emit(findings, seen, rel, lineno, "jwt", "JWT-NONE" if a == "None" else a, f"Go JWT {alias}.{sym}")
                elif imp_path == "crypto/mlkem" or "circl/kem/mlkem" in imp_path or "circl/kem/kyber" in imp_path:
                    _emit(findings, seen, rel, lineno, "repo", "ML-KEM-1024" if "1024" in (imp_path + sym) else ("ML-KEM-512" if "512" in (imp_path + sym) else "ML-KEM-768"), f"Go {imp_path}.{sym}")
                elif "circl/kem/hybrid" in imp_path or "circl/kem/xwing" in imp_path:
                    _emit(findings, seen, rel, lineno, "repo", "XWING" if "xwing" in imp_path else "X25519MLKEM768", f"Go {imp_path}.{sym}")
                elif "circl/sign/mldsa" in imp_path or "circl/sign/dilithium" in imp_path:
                    _emit(findings, seen, rel, lineno, "repo", "ML-DSA-65", f"Go {imp_path}.{sym}")
                elif "circl/sign/slhdsa" in imp_path:
                    _emit(findings, seen, rel, lineno, "repo", "SLH-DSA", f"Go {imp_path}.{sym}")
                elif "circl/sign/ed448" in imp_path:
                    _emit(findings, seen, rel, lineno, "repo", "ED448", f"Go {imp_path}.{sym}")
                elif "circl/sign/ed25519" in imp_path:
                    _emit(findings, seen, rel, lineno, "repo", "ED25519", f"Go {imp_path}.{sym}")
                elif "circl/dh/x448" in imp_path:
                    _emit(findings, seen, rel, lineno, "repo", "X448", f"Go {imp_path}.{sym}")
                elif "circl/dh/x25519" in imp_path:
                    _emit(findings, seen, rel, lineno, "repo", "X25519", f"Go {imp_path}.{sym}")
                elif "circl/kem/schemes" in imp_path or "circl/sign/schemes" in imp_path:
                    if sym == "ByName":
                        m_arg = re.search(rf'{re.escape(alias)}\.ByName\s*\(\s*"([^"]+)"\s*\)', cline)
                        if m_arg and _outside_str(nline, m_arg.start()):
                            _emit(findings, seen, rel, lineno, "repo", m_arg.group(1), f"Go circl ByName({m_arg.group(1)})")
                elif "circl/hpke" in imp_path:
                    if "MLKEM" in sym or "Kyber" in sym:
                        _emit(findings, seen, rel, lineno, "repo", "X25519MLKEM768", f"Go circl hpke.{sym}")
                    elif "X25519" in sym:
                        _emit(findings, seen, rel, lineno, "repo", "X25519", f"Go circl hpke.{sym}")
                    elif "P256" in sym or "P384" in sym or "P521" in sym:
                        _emit(findings, seen, rel, lineno, "repo", "ECDH", f"Go circl hpke.{sym}")
                    if "HKDF" in sym:
                        _emit(findings, seen, rel, lineno, "repo", "HKDF", f"Go circl hpke.{sym}")
                    if "SHA256" in sym or "SHA384" in sym or "SHA512" in sym:
                        _emit(findings, seen, rel, lineno, "repo", "SHA-256", f"Go circl hpke.{sym}")
                    if "AES" in sym:
                        _emit(findings, seen, rel, lineno, "repo", "AES-256-GCM", f"Go circl hpke.{sym}")
                    if "ChaCha20" in sym:
                        _emit(findings, seen, rel, lineno, "repo", "CHACHA20-POLY1305", f"Go circl hpke.{sym}")
                elif "lestrrat-go/jwx" in imp_path or "go-jose" in imp_path:
                    if sym in ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "RSA_OAEP", "RSA_OAEP_256", "RSA1_5"):
                        _emit(findings, seen, rel, lineno, "jwt", "RSA", f"Go JOSE {alias}.{sym}")
                    elif sym in ("ES256", "ES384", "ES512", "ES256K", "P256", "P384", "P521"):
                        _emit(findings, seen, rel, lineno, "jwt", "ECDSA", f"Go JOSE {alias}.{sym}")
                    elif sym in ("EdDSA", "Ed25519"):
                        _emit(findings, seen, rel, lineno, "jwt", "ED25519", f"Go JOSE {alias}.{sym}")
                    elif sym == "Ed448":
                        _emit(findings, seen, rel, lineno, "jwt", "ED448", f"Go JOSE {alias}.{sym}")
                    elif sym == "X25519":
                        _emit(findings, seen, rel, lineno, "jwt", "X25519", f"Go JOSE {alias}.{sym}")
                    elif sym == "X448":
                        _emit(findings, seen, rel, lineno, "jwt", "X448", f"Go JOSE {alias}.{sym}")
                    elif sym in ("HS256", "HS384", "HS512"):
                        _emit(findings, seen, rel, lineno, "jwt", "HMAC", f"Go JOSE {alias}.{sym}")
                    elif sym.startswith("ECDH_ES"):
                        _emit(findings, seen, rel, lineno, "jwt", "ECDH", f"Go JOSE {alias}.{sym}")
                    elif sym.startswith(("A128GCM", "A192GCM", "A256GCM", "A128KW", "A192KW", "A256KW", "A128CBC", "A192CBC", "A256CBC")):
                        _emit(findings, seen, rel, lineno, "jwt", sized("AES-256-GCM", sym), f"Go JOSE {alias}.{sym}")
                        if "HS" in sym:
                            _emit(findings, seen, rel, lineno, "jwt", "HMAC", f"Go JOSE {alias}.{sym}")
                elif "go.step.sm/crypto" in imp_path:
                    if sym in ("GenerateKeyPair", "GenerateKey"):
                        m_arg = re.search(rf'{re.escape(alias)}\.{sym}\s*\(\s*"([^"]+)"(?:\s*,\s*"([^"]+)")?', cline)
                        if m_arg and _outside_str(nline, m_arg.start()):
                            kty, crv = m_arg.group(1), m_arg.group(2) or ""
                            if crv:
                                _emit(findings, seen, rel, lineno, "repo", crv, f"Go smallstep {kty}/{crv}")
                            elif kty in ("RSA", "EC", "ECDSA", "Ed25519"):
                                _emit(findings, seen, rel, lineno, "repo", kty, f"Go smallstep {kty}")

    # Go golang.org/x/crypto/ssh config arrays & constants (KeyExchanges, Ciphers, MACs, HostKeyAlgorithms)
    body_nostr_joined = "\n".join(body_nostr_lines)
    has_go_ssh = (
        any("x/crypto/ssh" in p for p in imports.values())
        or bool(re.search(r"\bssh\.(?:ClientConfig|ServerConfig|Config)\b", body_nostr_joined))
        or bool(re.search(r"^\s*package\s+ssh\b", code_joined, re.M))
    )
    if has_go_ssh:
        for lineno, (cline, nline) in enumerate(zip(body_code_lines, body_nostr_lines), 1):
            if not cline.strip():
                continue
            # Match exact IANA/OpenSSH algorithm identifiers inside string literals
            for sm in re.finditer(r'"([a-z0-9@._-]+)"|`([a-z0-9@._-]+)`', cline):
                lit = (sm.group(1) or sm.group(2) or "").strip()
                mapped = ssh_tokens(lit)
                if mapped:
                    for tok in mapped:
                        _emit(findings, seen, rel, lineno, "ssh-key", tok, f"Go x/crypto/ssh {lit}")
            # Match ssh.KeyAlgo* / ssh.CertAlgo* / ssh.SigAlgo* constants
            for cm in re.finditer(
                r"\b(?:KeyAlgo|CertAlgo|SigAlgo)(RSA(?:SHA256|SHA512)?|DSA|ECDSA(?:256|384|521)|SKECDSA256|ED25519|SKED25519)(?:v01)?\b",
                nline,
            ):
                k = cm.group(1)
                tok = "RSA" if k.startswith("RSA") else ("DSA" if k == "DSA" else ("ED25519" if "ED25519" in k else "ECDSA"))
                _emit(findings, seen, rel, lineno, "ssh-key", tok, f"Go x/crypto/ssh {cm.group(0)}")

    # Direct Go stdlib & ecosystem patterns (also catches snippets without import blocks)
    for lineno, (cline, nline) in enumerate(zip(body_code_lines, body_nostr_lines), 1):
        if not nline.strip():
            continue
        for m in re.finditer(r"\brsa\.GenerateKey\s*\([^,]+,\s*(\d{3,4})\s*\)", nline):
            _emit(findings, seen, rel, lineno, "repo", f"RSA-{m.group(1)}", "Go rsa.GenerateKey")
        if re.search(r"\brsa\.(?:SignPSS|VerifyPSS|PSSOptions)\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "RSA-PSS", "Go rsa PSS")
        if re.search(r"\brsa\.(?:EncryptOAEP|DecryptOAEP)\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "RSA-OAEP", "Go rsa OAEP")
        if re.search(r"\brsa\.(?:SignPKCS1v15|VerifyPKCS1v15|PublicKey|PrivateKey)\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "RSA", "Go crypto/rsa")
        if re.search(r"\becdsa\.(?:GenerateKey|SignASN1|VerifyASN1|Sign|Verify|PublicKey|PrivateKey)\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "ECDSA", "Go crypto/ecdsa")
        for m in re.finditer(r"\belliptic\.(P256|P384|P521)\s*\(", nline):
            _emit(findings, seen, rel, lineno, "repo", m.group(1), "Go crypto/elliptic")
        for m in re.finditer(r"\becdh\.(X25519|P256|P384|P521)\s*\(", nline):
            tok = "X25519" if m.group(1) == "X25519" else "ECDH"
            _emit(findings, seen, rel, lineno, "repo", tok, f"Go crypto/ecdh.{m.group(1)}")
        if re.search(r"\bcurve25519\.(?:ScalarBaseMult|X25519|ScalarMult|PointSize)\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "X25519", "Go x/crypto/curve25519")
        if re.search(r"\bed25519\.(?:GenerateKey|Sign|Verify|NewKeyFromSeed|PublicKey|PrivateKey)\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "ED25519", "Go crypto/ed25519")
        if re.search(r"\bdsa\.(?:GenerateParameters|GenerateKey|Sign|Verify)\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "DSA", "Go crypto/dsa")
        if re.search(r"\bmlkem\.(?:GenerateKey768|NewDecapsulationKey768|NewEncapsulationKey768)\b|\bmlkem768\.", nline):
            _emit(findings, seen, rel, lineno, "repo", "ML-KEM-768", "Go ML-KEM-768")
        if re.search(r"\bmlkem\.(?:GenerateKey1024|NewDecapsulationKey1024|NewEncapsulationKey1024)\b|\bmlkem1024\.", nline):
            _emit(findings, seen, rel, lineno, "repo", "ML-KEM-1024", "Go ML-KEM-1024")
        if re.search(r"\bNewKeyFromSeedMLKEM\b|\bpackage\s+mlkem(?:512|768|1024)\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "ML-KEM-768", "Go circl ML-KEM")
        if re.search(r"\bmldsa\.(?:MLDSA44|MLDSA65|MLDSA87|GenerateKey|Sign|Verify)\b|\bmldsa(?:44|65|87)\.", nline):
            _emit(findings, seen, rel, lineno, "repo", "ML-DSA-65", "Go ML-DSA")
        if re.search(r"\bhpke\.MLKEM768X25519\b|\btls\.(?:X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024)\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "X25519MLKEM768", "Go PQ Hybrid KEM/TLS")
        if re.search(r"\bx25519\.Key\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "X25519", "Go circl x25519")
        for m in re.finditer(r"\btls\.(CurveP256|CurveP384|CurveP521|X25519)\b", nline):
            _emit(findings, seen, rel, lineno, "repo", _GO_TLS_CURVES[m.group(1)], "Go crypto/tls CurveID")
        for m in re.finditer(r"\btls\.(TLS_[A-Z0-9_]+)\b", nline):
            for tok in expand_tls_cipher_suite(m.group(1)):
                _emit(findings, seen, rel, lineno, "repo", tok, f"Go tls.{m.group(1)}")
        if re.search(r"\bdes\.NewTripleDESCipher\s*\(", nline):
            _emit(findings, seen, rel, lineno, "repo", "3DES", "Go des.NewTripleDESCipher")
        elif re.search(r"\bdes\.NewCipher\s*\(", nline):
            _emit(findings, seen, rel, lineno, "repo", "DES", "Go des.NewCipher")
        if re.search(r"\brc4\.NewCipher\s*\(", nline):
            _emit(findings, seen, rel, lineno, "repo", "RC4", "Go rc4.NewCipher")
        if re.search(r"\bblowfish\.New(?:Salted)?Cipher\s*\(", nline):
            _emit(findings, seen, rel, lineno, "repo", "BLOWFISH", "Go x/crypto/blowfish")
        if re.search(r"\baes\.NewCipher\s*\(|\bcipher\.NewGCM\s*\(", nline):
            _emit(findings, seen, rel, lineno, "repo", "AES-256-GCM", "Go AES")
        if re.search(r"\bchacha20poly1305\.(?:New(?:X)?|KeySize|NonceSize|Overhead)\b|\bhpke\.ChaCha20Poly1305\s*\(", nline):
            _emit(findings, seen, rel, lineno, "repo", "CHACHA20-POLY1305", "Go ChaCha20-Poly1305")
        for m in re.finditer(r"\b(sha256|sha512|sha1|md5)\.(?:New|New224|New384|New512_256|Sum256|Sum224|Sum512|Sum384|Sum)\b", nline):
            tok = "SHA-384" if (m.group(1) == "sha512" and "384" in m.group(0)) else m.group(1)
            _emit(findings, seen, rel, lineno, "repo", tok, f"Go {m.group(0)}")
        for m in re.finditer(r"\bcrypto\.(SHA256|SHA384|SHA512|SHA224|SHA1|MD5|SHA3_224|SHA3_256|SHA3_384|SHA3_512|BLAKE2b_\d+|BLAKE2s_\d+)\b", nline):
            _emit(findings, seen, rel, lineno, "repo", m.group(1), f"Go crypto.{m.group(1)}")
        if re.search(r"\bsha3\.(?:New224|New256|New384|New512|Sum224|Sum256|Sum384|Sum512|NewShake128|NewShake256|NewSHAKE128|NewSHAKE256)\s*\(", nline):
            _emit(findings, seen, rel, lineno, "repo", "SHA3-256", "Go sha3")
        if re.search(r"\bblake2[bs]\.(?:New\d+|Sum\d+)\s*\(|\bblake3\.(?:New|Sum256)\s*\(", nline):
            _emit(findings, seen, rel, lineno, "repo", "BLAKE2B", "Go blake")
        if re.search(r"\bhmac\.New\s*\(", nline):
            _emit(findings, seen, rel, lineno, "repo", "HMAC", "Go crypto/hmac")
        if re.search(r"\bhpke\.HKDFSHA256\s*\(", nline):
            _emit(findings, seen, rel, lineno, "repo", "HKDF", "Go hpke HKDFSHA256")
            _emit(findings, seen, rel, lineno, "repo", "SHA-256", "Go hpke HKDFSHA256")
        if re.search(r"\bhkdf\.(?:New|Key|Extract|Expand)\s*\(", nline):
            _emit(findings, seen, rel, lineno, "repo", "HKDF", "Go hkdf")
        if re.search(r"\bpbkdf2\.Key\s*\(", nline):
            _emit(findings, seen, rel, lineno, "repo", "PBKDF2", "Go pbkdf2")
        if re.search(r"\bscrypt\.Key\s*\(", nline):
            _emit(findings, seen, rel, lineno, "repo", "SCRYPT", "Go scrypt")
        if re.search(r"\bargon2\.(?:IDKey|Key)\s*\(", nline):
            _emit(findings, seen, rel, lineno, "repo", "ARGON2", "Go argon2")
        if re.search(r"\bbcrypt\.(?:GenerateFromPassword|CompareHashAndPassword)\s*\(", nline):
            _emit(findings, seen, rel, lineno, "repo", "BCRYPT", "Go bcrypt")
        for m in re.finditer(r"\bjwt\.SigningMethod(RS256|RS384|RS512|PS256|PS384|PS512|ES256|ES384|ES512|EdDSA|HS256|HS384|HS512|None)\b", nline):
            a = m.group(1)
            _emit(findings, seen, rel, lineno, "jwt", "JWT-NONE" if a == "None" else a, f"Go JWT {m.group(0)}")
        if re.search(r"\bjwt\.(?:Parse|ParseWithClaims)\s*\(", nline) and "SigningMethod" not in nline:
            _emit(findings, seen, rel, lineno, "jwt", "DYNAMIC-ALGO", "Go jwt.Parse dynamic keyfunc")
        for m in re.finditer(r"\bx509\.(MD5WithRSA|SHA1WithRSA|SHA256WithRSA|SHA384WithRSA|SHA512WithRSA|SHA256WithRSAPSS|ECDSAWithSHA1|ECDSAWithSHA256|ECDSAWithSHA384|ECDSAWithSHA512|DSAWithSHA1|DSAWithSHA256|PureEd25519)\b", nline):
            xv = m.group(1)
            if "RSA" in xv:
                _emit(findings, seen, rel, lineno, "repo", "RSA", f"Go x509.{xv}")
            elif "ECDSA" in xv:
                _emit(findings, seen, rel, lineno, "repo", "ECDSA", f"Go x509.{xv}")
            elif "DSA" in xv:
                _emit(findings, seen, rel, lineno, "repo", "DSA", f"Go x509.{xv}")
            elif "Ed25519" in xv:
                _emit(findings, seen, rel, lineno, "repo", "ED25519", f"Go x509.{xv}")
            if "MD5" in xv:
                _emit(findings, seen, rel, lineno, "repo", "MD5", f"Go x509.{xv}")
            elif "SHA1" in xv:
                _emit(findings, seen, rel, lineno, "repo", "SHA-1", f"Go x509.{xv}")
            elif "SHA256" in xv or "SHA384" in xv or "SHA512" in xv:
                _emit(findings, seen, rel, lineno, "repo", "SHA-256", f"Go x509.{xv}")

    add_assets(findings, rel, go_assets(nostr_lines, imports))
    return finalize_file_findings(findings)


# =============================================================================
# 5. JAVASCRIPT / TYPESCRIPT ECOSYSTEM SCANNER
# =============================================================================

_COSE_ALG_MAP: dict[int, list[str]] = {
    -7: ["ECDSA"],
    -35: ["ECDSA"],
    -36: ["ECDSA"],
    -47: ["ECDSA"],
    -8: ["ED25519"],
    -257: ["RSA"],
    -258: ["RSA"],
    -259: ["RSA"],
    -37: ["RSA"],
    -38: ["RSA"],
    -39: ["RSA"],
    -65535: ["RSA", "SHA-1"],
    -48: ["ML-DSA"],
    -49: ["ML-DSA"],
    -50: ["ML-DSA"],
    -46: ["LMS"],
}


def _parse_js_imports(code_joined: str, nostr_joined: str) -> tuple[set[str], dict[str, str]]:
    """Return (imported_packages, symbol_to_package_map) from ES import and CommonJS require."""
    pkgs: set[str] = set()
    sym_to_pkg: dict[str, str] = {}

    # import { a, b as c } from 'pkg' / import x from 'pkg' / import * as x from 'pkg'
    for m in re.finditer(r"""\bimport\s+([\s\S]{1,240}?)\s+from\s+['"]([^'"]+)['"]""", code_joined):
        if not _outside_str(nostr_joined, m.start()):
            continue
        clause, pkg = m.group(1).strip(), m.group(2).strip()
        pkgs.add(pkg)
        # Named imports { a, b as c }
        mb = re.search(r"\{([^}]+)\}", clause)
        if mb:
            for part in mb.group(1).split(","):
                p = part.strip()
                if not p:
                    continue
                m_as = re.match(r"^([A-Za-z_$][\w$]*)\s+as\s+([A-Za-z_$][\w$]*)$", p)
                if m_as:
                    sym_to_pkg[m_as.group(2)] = f"{pkg}::{m_as.group(1)}"
                else:
                    sym_to_pkg[p] = f"{pkg}::{p}"
        # Namespace * as ns
        m_ns = re.search(r"\*\s+as\s+([A-Za-z_$][\w$]*)", clause)
        if m_ns:
            sym_to_pkg[m_ns.group(1)] = pkg
        # Default import
        m_def = re.match(r"^([A-Za-z_$][\w$]*)(?:\s*,|$)", clause)
        if m_def and m_def.group(1) != "type":
            sym_to_pkg[m_def.group(1)] = pkg

    # const { a, b } = require('pkg') / const x = require('pkg')
    for m in re.finditer(r"""\b(?:const|let|var)\s+(\{[^}]+\}|[A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)""", code_joined):
        if not _outside_str(nostr_joined, m.start()):
            continue
        lhs, pkg = m.group(1).strip(), m.group(2).strip()
        pkgs.add(pkg)
        if lhs.startswith("{"):
            for part in lhs[1:-1].split(","):
                p = part.strip()
                if not p:
                    continue
                if ":" in p:
                    orig, alias = [x.strip() for x in p.split(":", 1)]
                    sym_to_pkg[alias] = f"{pkg}::{orig}"
                else:
                    sym_to_pkg[p] = f"{pkg}::{p}"
        else:
            sym_to_pkg[lhs] = pkg

    return pkgs, sym_to_pkg


def _parse_jwe_or_jws_alg(val: str) -> list[tuple[str, str]]:
    """Map JWS/JWE alg or enc string to [(surface, token)]."""
    v = val.strip()
    u = v.upper()
    if u == "NONE":
        return [("jwt", "JWT-NONE")]
    if u in ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512"):
        return [("jwt", u)]
    if u.startswith(("RSA-OAEP", "RSA1_5")):
        return [("jwt", "RSA-OAEP" if "OAEP" in u else "RSA")]
    if u in ("ES256", "ES384", "ES512", "ES256K"):
        return [("jwt", u)]
    if u == "EDDSA":
        return [("jwt", "EdDSA")]
    if u in ("HS256", "HS384", "HS512"):
        return [("jwt", u)]
    if u.startswith("ECDH-ES"):
        out = [("jwt", "ECDH")]
        if "A128KW" in u or "A192KW" in u or "A256KW" in u:
            out.append(("jwt", sized("AES-256", u)))
        return out
    if u.startswith("PBES2-"):
        return [("jwt", "PBKDF2"), ("jwt", "AES-256")]
    if u in ("A128GCM", "A192GCM", "A256GCM", "A128KW", "A192KW", "A256KW", "A128GCMKW", "A192GCMKW", "A256GCMKW"):
        return [("jwt", sized("AES-256-GCM", u))]
    if u in ("A128CBC-HS256", "A192CBC-HS384", "A256CBC-HS512"):
        return [("jwt", sized("AES-256-CBC", u)), ("jwt", "HMAC")]
    if u.startswith(("ML-DSA", "ML-KEM", "SLH-DSA")):
        return [("jwt", u)]
    return []


def scan_js_ts(src: str, rel: str) -> list[CryptoFinding]:
    code_lines, nostr_lines = strip_comments_and_mask_strings(src, "js")
    join_open_calls(code_lines, nostr_lines)
    findings: list[CryptoFinding] = []
    seen: set[tuple[int, str, str]] = set()
    code_joined = "\n".join(code_lines)
    nostr_joined = "\n".join(nostr_lines)

    pkgs, sym_to_pkg = _parse_js_imports(code_joined, nostr_joined)
    has_node_crypto = any(p in ("crypto", "node:crypto") for p in pkgs)
    has_noble = any(p.startswith("@noble/") for p in pkgs)
    has_webauthn = any(p.startswith("@simplewebauthn/") or "webauthn" in p.lower() for p in pkgs)
    has_tweetnacl = any(p in ("tweetnacl", "tweetnacl-util") for p in pkgs)
    has_sodium = any("libsodium" in p or p == "sodium-native" for p in pkgs)
    has_forge = any(p == "node-forge" for p in pkgs)
    has_jose = any(p == "jose" or p.startswith("jose/") for p in pkgs)
    has_bcrypt = any(p in ("bcrypt", "bcryptjs") for p in pkgs)
    has_argon2 = any(p == "argon2" for p in pkgs)

    # Non-import body lines for symbol checks
    body_nostr_lines = ["" if re.match(r"^\s*import\s+", nl) else nl for nl in nostr_lines]
    body_nostr_joined = "\n".join(body_nostr_lines)

    for lineno, (cline, nline) in enumerate(zip(code_lines, nostr_lines), 1):
        if not nline.strip():
            continue

        # --- Node.js crypto ---
        for m in re.finditer(r"""createHash\s*\(\s*['"]([A-Za-z0-9_-]+)['"]\s*\)""", cline):
            if _outside_str(nline, m.start()):
                _emit(findings, seen, rel, lineno, "repo", m.group(1), f"Node createHash({m.group(1)})")
        for m in re.finditer(r"""createHash\s*\(\s*([a-zA-Z_$][a-zA-Z0-9_$.]*)\s*\)""", cline):
            if _outside_str(nline, m.start()) and m.group(1) not in ("true", "false", "null"):
                _emit(findings, seen, rel, lineno, "repo", "DYNAMIC-ALGO", f"Dynamic createHash({m.group(1)})")
        if has_node_crypto:
            for m in re.finditer(r"""\bcrypto\.hash\s*\(\s*['"]([A-Za-z0-9_-]+)['"]""", cline):
                if _outside_str(nline, m.start()):
                    _emit(findings, seen, rel, lineno, "repo", m.group(1), f"Node crypto.hash({m.group(1)})")
            for m in re.finditer(r"""\bcrypto\.(?:sign|verify)\s*\(\s*['"]([A-Za-z0-9_-]+)['"]""", cline):
                if _outside_str(nline, m.start()):
                    _emit(findings, seen, rel, lineno, "repo", m.group(1), f"Node crypto.sign/verify({m.group(1)})")
        for m in re.finditer(r"""createHmac\s*\(\s*['"]([A-Za-z0-9_-]+)['"]""", cline):
            if not _outside_str(nline, m.start()):
                continue
            h = m.group(1)
            u = h.upper().replace("-", "")
            if u in ("SHA1", "MD5"):
                _emit(findings, seen, rel, lineno, "repo", h, f"Node createHmac weak digest ({h})")
            else:
                _emit(findings, seen, rel, lineno, "repo", f"HMAC-{u}" if u in ("SHA256", "SHA384", "SHA512") else "HMAC", f"Node createHmac({h})")
                _emit(findings, seen, rel, lineno, "repo", h, f"Node createHmac digest ({h})")
        for m in re.finditer(r"""create(?:Sign|Verify)\s*\(\s*['"]([A-Za-z0-9_-]+)['"]\s*\)""", cline):
            if not _outside_str(nline, m.start()):
                continue
            sv = m.group(1)
            _emit(findings, seen, rel, lineno, "repo", sv, f"Node createSign/Verify({sv})")
            if "RSA-" in sv.upper():
                for hp in ("SHA256", "SHA384", "SHA512", "SHA1", "MD5"):
                    if hp in sv.upper():
                        _emit(findings, seen, rel, lineno, "repo", hp, f"Node createSign hash ({hp})")
        for m in re.finditer(r"""create(?:Cipheriv|Decipheriv|Cipher|Decipher)\s*\(\s*['"]([A-Za-z0-9_-]+)['"]""", cline):
            if _outside_str(nline, m.start()):
                _emit(findings, seen, rel, lineno, "repo", m.group(1), f"Node cipher({m.group(1)})")
        for m in re.finditer(r"""generateKeyPair(?:Sync)?\s*\(\s*['"]([A-Za-z0-9_-]+)['"]""", cline):
            if _outside_str(nline, m.start()):
                _emit(findings, seen, rel, lineno, "repo", m.group(1), f"Node generateKeyPair({m.group(1)})")
        for m in re.finditer(r"""createECDH\s*\(\s*['"]([A-Za-z0-9_-]+)['"]\s*\)""", cline):
            if _outside_str(nline, m.start()):
                _emit(findings, seen, rel, lineno, "repo", "ECDH", f"Node createECDH({m.group(1)})")
        if re.search(r"\bcreateDiffieHellman(?:Group)?\s*\(", nline):
            _emit(findings, seen, rel, lineno, "repo", "DH", "Node createDiffieHellman")
        for m in re.finditer(r"""\bpbkdf2(?:Sync)?\s*\([^)]*['"]([A-Za-z0-9_-]+)['"]""", cline):
            if _outside_str(nline, m.start()):
                _emit(findings, seen, rel, lineno, "repo", "PBKDF2", "Node pbkdf2")
                _emit(findings, seen, rel, lineno, "repo", m.group(1), f"Node pbkdf2 digest({m.group(1)})")
        for m in re.finditer(r"""\bhkdf(?:Sync)?\s*\(\s*['"]([A-Za-z0-9_-]+)['"]""", cline):
            if _outside_str(nline, m.start()):
                _emit(findings, seen, rel, lineno, "repo", "HKDF", "Node hkdf")
                _emit(findings, seen, rel, lineno, "repo", m.group(1), f"Node hkdf digest({m.group(1)})")
        if re.search(r"\bscrypt(?:Sync)?\s*\(", nline):
            _emit(findings, seen, rel, lineno, "repo", "SCRYPT", "Node scrypt")
        if has_node_crypto and re.search(r"\bargon2(?:Sync)?\s*\(", nline):
            _emit(findings, seen, rel, lineno, "repo", "ARGON2", "Node argon2")

        # --- CryptoJS ---
        if re.search(r"\bCryptoJS\.mode\.ECB\b", nline):
            _emit(findings, seen, rel, lineno, "repo", "AES-ECB", "CryptoJS.mode.ECB")
        for m in re.finditer(r"\bCryptoJS\.(DES|TripleDES|RC4|MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA3|HmacSHA256|HmacSHA512|HmacSHA1|HmacMD5|PBKDF2|AES)\b", nline):
            cj = m.group(1)
            if cj == "AES":
                if "CryptoJS.mode.ECB" in nline:
                    _emit(findings, seen, rel, lineno, "repo", "AES-ECB", "CryptoJS AES ECB")
                else:
                    _emit(findings, seen, rel, lineno, "repo", "AES-256", "CryptoJS.AES", {"hint": "modeless_aes"})
            else:
                _emit(findings, seen, rel, lineno, "repo", cj, f"CryptoJS.{cj}")
                if cj in ("HmacSHA256", "HmacSHA512"):
                    _emit(findings, seen, rel, lineno, "repo", sized("SHA-256", cj), f"CryptoJS.{cj}")

        # --- @noble/post-quantum (direct or imported) ---
        for m in re.finditer(r"\b(ml_kem(?:512|768|1024)|ml_dsa(?:44|65|87)|slh_dsa_(?:sha2|shake)_(?:128|192|256)[sf])\b", nline):
            _emit(findings, seen, rel, lineno, "repo", m.group(1).replace("_", "-").upper(), f"noble-pqc {m.group(1)}")

        # --- WebCrypto subtle single-line ---
        for m in re.finditer(r"""(?:importKey|generateKey|sign|verify|encrypt|decrypt|deriveKey|deriveBits|wrapKey|unwrapKey)\s*\([^)]*name\s*:\s*['"](Ed25519|Ed448|X25519|X448|ECDSA|ECDH|RSA-PSS|RSA-OAEP|RSASSA-PKCS1-v1_5|AES-GCM|AES-CBC|AES-CTR|AES-KW|HMAC|PBKDF2|HKDF)['"]""", cline):
            if _outside_str(nline, m.start()):
                tok = "RSA" if m.group(1) == "RSASSA-PKCS1-v1_5" else m.group(1)
                _emit(findings, seen, rel, lineno, "repo", tok, f"WebCrypto {m.group(1)}")
        for m in re.finditer(r"""subtle\.(?:digest|sign|verify|encrypt|decrypt|importKey|generateKey|deriveKey|deriveBits)\s*\(\s*['"](SHA-1|SHA-256|SHA-384|SHA-512|Ed25519|Ed448|X25519|X448|AES-GCM|AES-CBC|AES-CTR|RSA-OAEP|RSA-PSS|ECDSA|ECDH|HMAC)['"]""", cline):
            if _outside_str(nline, m.start()):
                _emit(findings, seen, rel, lineno, "repo", m.group(1), f"WebCrypto subtle({m.group(1)})")
        for m in re.finditer(r"""\bhash\s*:\s*(?:\{\s*name\s*:\s*)?['"](SHA-1|SHA-256|SHA-384|SHA-512)['"]""", cline):
            if _outside_str(nline, m.start()) and ("subtle" in nostr_joined or has_node_crypto):
                _emit(findings, seen, rel, lineno, "repo", m.group(1), f"WebCrypto hash {m.group(1)}")

        # --- JWT / JOSE calls & algorithm arrays ---
        for m in re.finditer(r"""(?:alg(?:orithm|orithms)?)\s*[:=]\s*['"]\s*(RS256|RS384|RS512|PS256|PS384|PS512|ES256|ES384|ES512|ES256K|EdDSA|HS256|HS384|HS512|RSA-OAEP(?:-256)?|ECDH-ES(?:\+A\d+KW)?|A\d+GCMKW|PBES2-HS\d+\+A\d+KW|none)\s*['"]""", cline):
            if _outside_str(nline, m.start()):
                for surf, tok in _parse_jwe_or_jws_alg(m.group(1)):
                    _emit(findings, seen, rel, lineno, surf, tok, f"JWT/JOSE alg {m.group(1)}")
        for m in re.finditer(r"""(?:alg(?:orithm|orithms)?)\s*[:=]\s*\[([^\]]+)\]""", cline):
            if _outside_str(nline, m.start()):
                for am in re.finditer(r"""['"](RS256|RS384|RS512|PS256|PS384|PS512|ES256|ES384|ES512|ES256K|EdDSA|HS256|HS384|HS512|RSA-OAEP(?:-256)?|ECDH-ES(?:\+A\d+KW)?|none)['"]""", m.group(1)):
                    for surf, tok in _parse_jwe_or_jws_alg(am.group(1)):
                        _emit(findings, seen, rel, lineno, surf, tok, f"JWT/JOSE algs {am.group(1)}")
        if has_jose:
            for m in re.finditer(r"""\benc\s*:\s*['"](A(?:128|192|256)GCM|A(?:128|192|256)CBC-HS(?:256|384|512))['"]""", cline):
                if _outside_str(nline, m.start()):
                    for surf, tok in _parse_jwe_or_jws_alg(m.group(1)):
                        _emit(findings, seen, rel, lineno, surf, tok, f"JOSE enc {m.group(1)}")
        if re.search(r"\b(?:SUPPORTED_ALGS|PUB_KEY_ALGS|EC_KEY_ALGS|RSA_KEY_ALGS|HS_ALGS)\b", nline):
            for m in re.finditer(r"""['"](RS256|RS384|RS512|PS256|PS384|PS512|ES256|ES384|ES512|EdDSA|HS256|HS384|HS512|none)['"]""", cline):
                raw = "JWT-NONE" if m.group(1).lower() == "none" else m.group(1)
                _emit(findings, seen, rel, lineno, "jwt", raw, f"JWT alg table {m.group(1)}")

        # --- node-forge ---
        if has_forge:
            if re.search(r"\bpki\.rsa\b", nline):
                _emit(findings, seen, rel, lineno, "repo", "RSA", "node-forge RSA")
            for m in re.finditer(r"""\.(?:encrypt|decrypt|sign|verify)\s*\([^)]*['"](RSA-OAEP|RSAES-PKCS1-V1_5|RSASSA-PKCS1-V1_5)['"]""", cline):
                if _outside_str(nline, m.start()):
                    _emit(findings, seen, rel, lineno, "repo", "RSA-OAEP" if "OAEP" in m.group(1) else "RSA", f"node-forge {m.group(1)}")
            if re.search(r"\bpki\.ed25519\b", nline):
                _emit(findings, seen, rel, lineno, "repo", "ED25519", "node-forge Ed25519")
            for m in re.finditer(r"""cipher\.create(?:Decipher|Cipher)\s*\(\s*['"]([A-Za-z0-9_-]+)['"]""", cline):
                if _outside_str(nline, m.start()):
                    _emit(findings, seen, rel, lineno, "repo", m.group(1), f"node-forge cipher({m.group(1)})")
            for m in re.finditer(r"\bmd\.(md5|sha1|sha256|sha384|sha512)\.create\s*\(", nline):
                _emit(findings, seen, rel, lineno, "repo", m.group(1), f"node-forge md.{m.group(1)}")
            if re.search(r"\bhmac\.create\s*\(", nline):
                _emit(findings, seen, rel, lineno, "repo", "HMAC", "node-forge hmac")
            if re.search(r"\bpkcs5\.pbkdf2\s*\(", nline):
                _emit(findings, seen, rel, lineno, "repo", "PBKDF2", "node-forge pbkdf2")
            if re.search(r"\brc2\.create(?:Encryption|Decryption)Cipher\s*\(", nline):
                _emit(findings, seen, rel, lineno, "repo", "RC2", "node-forge RC2")

        # --- tweetnacl ---
        if has_tweetnacl:
            if re.search(r"\bnacl\.sign\b", nline):
                _emit(findings, seen, rel, lineno, "repo", "ED25519", "tweetnacl Ed25519")
            if re.search(r"\bnacl\.(?:box|scalarMult)\b", nline):
                _emit(findings, seen, rel, lineno, "repo", "X25519", "tweetnacl X25519")
            if re.search(r"\bnacl\.hash\b", nline):
                _emit(findings, seen, rel, lineno, "repo", "SHA-512", "tweetnacl SHA-512")

        # --- libsodium-wrappers ---
        if has_sodium:
            if re.search(r"\bcrypto_sign_", nline):
                _emit(findings, seen, rel, lineno, "repo", "ED25519", "libsodium-wrappers Ed25519")
            if re.search(r"\bcrypto_(?:kx_|scalarmult|box_)", nline):
                _emit(findings, seen, rel, lineno, "repo", "X25519", "libsodium-wrappers X25519")
            if re.search(r"\bcrypto_aead_(?:x)?chacha20poly1305_", nline):
                _emit(findings, seen, rel, lineno, "repo", "CHACHA20-POLY1305", "libsodium-wrappers ChaCha20-Poly1305")
            if re.search(r"\bcrypto_aead_aes256gcm_", nline):
                _emit(findings, seen, rel, lineno, "repo", "AES-256-GCM", "libsodium-wrappers AES-256-GCM")
            if re.search(r"\bcrypto_generichash", nline):
                _emit(findings, seen, rel, lineno, "repo", "BLAKE2B", "libsodium-wrappers BLAKE2b")
            if re.search(r"\bcrypto_hash(?:_sha(?:256|512))?\b", nline):
                _emit(findings, seen, rel, lineno, "repo", "SHA-512", "libsodium-wrappers SHA-2")
            if re.search(r"\bcrypto_auth", nline):
                _emit(findings, seen, rel, lineno, "repo", "HMAC", "libsodium-wrappers HMAC")
            if re.search(r"\bcrypto_(?:pwhash|kdf_)", nline):
                _emit(findings, seen, rel, lineno, "repo", "ARGON2", "libsodium-wrappers KDF/pwhash")

        # --- @simplewebauthn / COSE alg IDs ---
        if has_webauthn:
            for m in re.finditer(r"\bCOSEALG\.(ES256|ES384|ES512|EdDSA|RS256|RS384|RS512|PS256|PS384|PS512|RS1)\b", nline):
                ca = m.group(1)
                if ca == "RS1":
                    _emit(findings, seen, rel, lineno, "repo", "RSA", "COSE RS1")
                    _emit(findings, seen, rel, lineno, "repo", "SHA-1", "COSE RS1")
                else:
                    _emit(findings, seen, rel, lineno, "repo", ca, f"COSE {ca}")
            if re.search(r"\b(?:supportedAlgorithmIDs|pubKeyCredParams|alg)\b", nline):
                for m in re.finditer(r"(?<![A-Za-z0-9_])(-\d{1,5})\b", nline):
                    cid = int(m.group(1))
                    for tok in _COSE_ALG_MAP.get(cid, ()):
                        _emit(findings, seen, rel, lineno, "repo", tok, f"WebAuthn COSE alg {cid}")

        # --- bcrypt / argon2 npm packages ---
        if has_bcrypt and re.search(r"\bbcrypt(?:js)?\.(?:hash|hashSync|compare|compareSync|genSalt|genSaltSync)\s*\(", nline):
            _emit(findings, seen, rel, lineno, "repo", "BCRYPT", "JS bcrypt")
        if has_argon2 and re.search(r"\bargon2\.(?:hash|verify)\s*\(", nline):
            _emit(findings, seen, rel, lineno, "repo", "ARGON2", "JS argon2")

    # --- @noble/* imported symbols actually referenced in body ---
    if has_noble:
        for sym, origin in sym_to_pkg.items():
            if not origin.startswith("@noble/"):
                continue
            hit_m = re.search(rf"\b{re.escape(sym)}\b", body_nostr_joined)
            if not hit_m:
                continue
            lineno = body_nostr_joined[:hit_m.start()].count("\n") + 1
            pkg_part, orig_sym = (origin.split("::", 1) + [""])[:2]
            low = f"{pkg_part}::{orig_sym}".lower()
            if "@noble/post-quantum" in pkg_part:
                if "ml_kem" in low or "ml-kem" in low:
                    _emit(findings, seen, rel, lineno, "repo", "ML-KEM-768", f"noble {origin}")
                elif "ml_dsa" in low or "ml-dsa" in low:
                    _emit(findings, seen, rel, lineno, "repo", "ML-DSA-65", f"noble {origin}")
                elif "slh_dsa" in low or "slh-dsa" in low:
                    _emit(findings, seen, rel, lineno, "repo", "SLH-DSA", f"noble {origin}")
                elif "hybrid" in low or "xwing" in low or "qsf" in low:
                    _emit(findings, seen, rel, lineno, "repo", "XWING", f"noble {origin}")
            elif "@noble/curves" in pkg_part:
                if "x25519" in orig_sym.lower():
                    _emit(findings, seen, rel, lineno, "repo", "X25519", f"noble {origin}")
                elif "ed25519" in orig_sym.lower():
                    _emit(findings, seen, rel, lineno, "repo", "ED25519", f"noble {origin}")
                elif "x448" in orig_sym.lower():
                    _emit(findings, seen, rel, lineno, "repo", "X448", f"noble {origin}")
                elif "ed448" in orig_sym.lower():
                    _emit(findings, seen, rel, lineno, "repo", "ED448", f"noble {origin}")
                elif orig_sym.lower() in ("p256", "p384", "p521", "secp256k1", "schnorr"):
                    if re.search(rf"\b{re.escape(sym)}\.getSharedSecret\b", body_nostr_joined):
                        _emit(findings, seen, rel, lineno, "repo", "ECDH", f"noble {origin}.getSharedSecret")
                    if re.search(rf"\b{re.escape(sym)}\.(?:sign|verify|keygen|utils)\b", body_nostr_joined) or not re.search(rf"\b{re.escape(sym)}\.getSharedSecret\b", body_nostr_joined):
                        _emit(findings, seen, rel, lineno, "repo", "ECDSA", f"noble {origin}")
            elif "@noble/ciphers" in pkg_part:
                if "chacha" in low:
                    _emit(findings, seen, rel, lineno, "repo", "CHACHA20-POLY1305", f"noble {origin}")
                elif orig_sym.lower() == "ecb":
                    _emit(findings, seen, rel, lineno, "repo", "AES-ECB", f"noble {origin}")
                elif "aes" in pkg_part or orig_sym.lower() in ("gcm", "cbc", "ctr", "siv", "gcmsiv"):
                    _emit(findings, seen, rel, lineno, "repo", "AES-256-GCM", f"noble {origin}")
            elif "@noble/hashes" in pkg_part:
                if "sha3" in low or "shake" in low or "keccak" in low:
                    _emit(findings, seen, rel, lineno, "repo", "SHA3-256", f"noble {origin}")
                elif "blake" in low:
                    _emit(findings, seen, rel, lineno, "repo", "BLAKE3" if "blake3" in low else "BLAKE2B", f"noble {origin}")
                elif "sha1" in low:
                    _emit(findings, seen, rel, lineno, "repo", "SHA-1", f"noble {origin}")
                elif "sha2" in low or "sha256" in low or "sha384" in low or "sha512" in low or "sha224" in low:
                    _emit(findings, seen, rel, lineno, "repo", sized("SHA-256", low), f"noble {origin}")
                elif "hmac" in low:
                    _emit(findings, seen, rel, lineno, "repo", "HMAC", f"noble {origin}")
                elif any(k in low for k in ("hkdf", "pbkdf2", "scrypt", "argon2")):
                    _emit(findings, seen, rel, lineno, "repo", "HKDF" if "hkdf" in low else ("SCRYPT" if "scrypt" in low else ("ARGON2" if "argon2" in low else "PBKDF2")), f"noble {origin}")

    # --- Multi-line WebCrypto / jose subtle calls ---
    if "crypto.subtle" in nostr_joined or "subtle." in nostr_joined:
        for m in re.finditer(r"""(?:crypto\.)?subtle\.(?:importKey|generateKey|encrypt|decrypt|sign|verify|deriveKey|deriveBits|digest|wrapKey|unwrapKey)\s*\(([\s\S]{0,360}?)\)""", code_joined):
            if not _outside_str(nostr_joined, m.start()):
                continue
            chunk = m.group(1)
            lineno = code_joined[:m.start()].count("\n") + 1
            for am in re.finditer(r"""['"](AES-GCM|AES-CBC|AES-CTR|AES-KW|RSA-PSS|RSA-OAEP|RSASSA-PKCS1-v1_5|ECDSA|ECDH|Ed25519|Ed448|X25519|X448|HMAC|PBKDF2|HKDF|SHA-1|SHA-256|SHA-384|SHA-512)['"]""", chunk):
                tok = "RSA" if am.group(1) == "RSASSA-PKCS1-v1_5" else am.group(1)
                _emit(findings, seen, rel, lineno, "repo", tok, f"WebCrypto subtle multi-line {am.group(1)}")
            if re.search(r"`SHA-\$\{", chunk):
                _emit(findings, seen, rel, lineno, "repo", "SHA-256", "WebCrypto SHA-2 template")

    # Multi-line @simplewebauthn supportedAlgorithmIDs / pubKeyCredParams arrays
    if has_webauthn:
        for m in re.finditer(r"""\b(?:supportedAlgorithmIDs|pubKeyCredParams)\s*:\s*\[([\s\S]{0,360}?)\]""", nostr_joined):
            lineno = nostr_joined[:m.start()].count("\n") + 1
            for nm in re.finditer(r"(?<![A-Za-z0-9_])(-\d{1,5})\b", m.group(1)):
                for tok in _COSE_ALG_MAP.get(int(nm.group(1)), ()):
                    _emit(findings, seen, rel, lineno, "repo", tok, f"WebAuthn COSE alg {nm.group(1)}")

    # Multi-line Node.js generateKeyPair / generateKey calls
    if has_node_crypto:
        for m in re.finditer(r"""\bgenerateKeyPair(?:Sync)?\s*\(\s*['"]([A-Za-z0-9_-]+)['"]""", code_joined):
            if _outside_str(nostr_joined, m.start()):
                lineno = code_joined[:m.start()].count("\n") + 1
                _emit(findings, seen, rel, lineno, "repo", m.group(1), f"Node generateKeyPair({m.group(1)})")
        for m in re.finditer(r"""\bgenerateKey(?:Sync)?\s*\(\s*['"](aes|hmac)['"]""", code_joined, re.I):
            if _outside_str(nostr_joined, m.start()):
                lineno = code_joined[:m.start()].count("\n") + 1
                _emit(findings, seen, rel, lineno, "repo", "AES-256" if m.group(1).lower() == "aes" else "HMAC", f"Node generateKey({m.group(1)})")

    # Multi-line jose generateKeyPair('RS256' | 'ES256' | 'EdDSA' | 'ECDH-ES' | ...)
    if has_jose:
        for m in re.finditer(r"""\bgenerateKeyPair\s*\(\s*['"]([A-Za-z0-9_+:-]+)['"]""", code_joined):
            if _outside_str(nostr_joined, m.start()):
                lineno = code_joined[:m.start()].count("\n") + 1
                for surf, tok in _parse_jwe_or_jws_alg(m.group(1)):
                    _emit(findings, seen, rel, lineno, surf, tok, f"jose generateKeyPair({m.group(1)})")

    for ln, fn in jsonwebtoken_default_hits(nostr_lines, sym_to_pkg):
        _emit(findings, seen, rel, ln, "jwt", "HMAC", f"jsonwebtoken {fn} default algorithm HS256")
    add_assets(findings, rel, js_assets(nostr_lines, pkgs, sym_to_pkg))
    return finalize_file_findings(findings)
