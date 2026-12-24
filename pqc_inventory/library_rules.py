"""Name tables for libraries added in v0.7.

Every table is built from names the library itself publishes, never from a benchmark case:
  - BoringSSL: aead.h, hpke.h, curve25519.h, mlkem.h, mldsa.h, slhdsa.h, xwing.h, hkdf.h, ssl.h
    (commondatastorage.googleapis.com/chromium-boringssl-docs/headers.html)
  - Arm PSA Crypto API / Mbed TLS 3.6: psa/crypto_values.h, mbedtls/ssl.h, mbedtls/ssl_ciphersuites.h
  - wolfSSL: wolfssl/ssl.h (enum of named groups), wolfssl/wolfcrypt/types.h (enum wc_HashType)
  - liboqs: oqs/kem.h, oqs/sig.h
  - Go: crypto/hpke (Go 1.26+), golang.org/x/crypto/ssh (common.go, mlkem.go, mac.go, keys.go, certs.go)
  - Tink: the *_key_templates modules (Python), *KeyTemplate functions (Go), Parameters classes (Java)
  - Spring Security crypto module, JJWT 0.12 (Jwts.ENC, Jwts.KEY)

A rule returns (algorithm token, evidence, metadata) tuples; the caller resolves and reports them.
"""
from __future__ import annotations

from collections.abc import Iterator
import re

Hit = tuple[str, str, dict[str, str]]

# --- Tink ------------------------------------------------------------------------------------------

_TINK_HASH = re.compile(r"SHA(?:2_)?(224|256|384|512)(?!\d)")


def expand_tink_template(name: str) -> list[str]:
    """Split a Tink key-template name (any language's spelling) into the algorithms it selects.

    Python/Java: AES256_GCM, ECDSA_P256, DHKEM_X25519_HKDF_SHA256_HKDF_SHA256_AES_256_GCM, ...
    Go:          AES256GCMKeyTemplate, ECDSAP256KeyTemplate, XChaCha20Poly1305KeyTemplate, ...
    JWT:         jwt_hs256_template, RawES256Template, JWT_RS256_2048_F4, ...
    """
    u = re.sub(r"_?(?:KEY_?)?TEMPLATE$", "", name.upper())
    out: list[str] = []

    def add(tok: str) -> None:
        if tok not in out:
            out.append(tok)

    jws = re.search(r"(?<![A-Z])(?:RAW_?)?(?:JWT_?)?(?:RAW_?)?(HS|RS|PS|ES)(256|384|512)(?!\d)", u)
    if jws:
        add(jws.group(1) + jws.group(2))
        return out
    if re.search(r"X_?WING", u):
        add("XWING")
    for m in re.finditer(r"ML_?KEM_?(512|768|1024)", u):
        add(f"ML-KEM-{m.group(1)}")
    m = re.search(r"ML_?DSA_?(44|65|87)", u)
    if m:
        add(f"ML-DSA-{m.group(1)}")
    m = re.search(r"SLH_?DSA_?(?:WITH_?)?(SHA2|SHAKE)_?(?:AND_?)?(128|192|256)_?([SF])", u)
    if m:
        add(f"SLH-DSA-{m.group(1)}-{m.group(2)}{m.group(3)}")
        return out
    if "ED25519" in u:
        add("ED25519")
    if "X25519" in u:
        add("X25519")
    if "ECDSA" in u:
        m = re.search(r"P_?(256|384|521)", u)
        add(f"ECDSA-P{m.group(1)}" if m else "ECDSA")
    if "ECIES" in u or ("DHKEM" in u and re.search(r"P_?(?:256|384|521)", u)):
        add("ECDH")
    if re.search(r"RSA_?(?:SSA_?)?PSS", u):
        add("RSA-PSS")
    elif "RSA" in u:
        add("RSA")
    if "CHACHA20" in u:
        add("CHACHA20-POLY1305")
    m = re.search(r"AES_?(128|256)?", u)
    if m:
        size = m.group(1) or "256"
        mode = "GCM" if "GCM" in u else ("CTR" if "CTR" in u else "")
        add(f"AES-{size}-GCM" if mode == "GCM" else f"AES-{size}")
    if "HMAC" in u:
        add("HMAC")
    if "HKDF" in u or "ECIES" in u:
        add("HKDF")
    if out:
        for hm in _TINK_HASH.finditer(u):
            add(f"SHA-{hm.group(1)}")
    return out


_JAVA_TINK_SLH = re.compile(r"\bcreateSlhDsaWith(Sha2|Shake)And(128|192|256)([SF])\b")
_JAVA_TINK_PARAM = re.compile(r"\bML_(DSA_(?:44|65|87)|KEM_?(?:512|768|1024))\b")


def java_tink_hits(line: str) -> Iterator[Hit]:
    """Parameter classes of tink-java: MlDsaParameters.MlDsaInstance.*, SlhDsaParameters.createSlhDsaWith*."""
    for m in _JAVA_TINK_PARAM.finditer(line):
        yield "ML-" + m.group(1).replace("_", "-"), f"Tink {m.group(0)}", {}
    for m in _JAVA_TINK_SLH.finditer(line):
        yield f"SLH-DSA-{m.group(1).upper()}-{m.group(2)}{m.group(3)}", f"Tink {m.group(0)}", {}


# --- Spring Security and JJWT ------------------------------------------------------------------------

_SPRING_ENCODERS: dict[str, tuple[str, ...]] = {
    "BCryptPasswordEncoder": ("BCRYPT",),
    "BcryptPassword4jPasswordEncoder": ("BCRYPT",),
    "Argon2PasswordEncoder": ("ARGON2",),
    "Argon2Password4jPasswordEncoder": ("ARGON2",),
    "SCryptPasswordEncoder": ("SCRYPT",),
    "ScryptPassword4jPasswordEncoder": ("SCRYPT",),
    "Pbkdf2PasswordEncoder": ("PBKDF2",),
    "Pbkdf2Password4jPasswordEncoder": ("PBKDF2",),
    "StandardPasswordEncoder": ("SHA-256",),
    "Md4PasswordEncoder": ("MD4",),
    "LdapShaPasswordEncoder": ("SHA-1",),
}
_SPRING_ENCODER_RE = re.compile(r"\b(" + "|".join(_SPRING_ENCODERS) + r")\b")
# Encryptors.* and AesBytesEncryptor derive the key with PBKDF2WithHmacSHA1 (class documentation: PKCS #5 PBKDF2).
_SPRING_ENCRYPTORS: dict[str, tuple[str, ...]] = {
    "stronger": ("AES-256-GCM", "PBKDF2", "HMAC", "SHA-1"),
    "delux": ("AES-256-GCM", "PBKDF2", "HMAC", "SHA-1"),
    "standard": ("AES-256-CBC", "PBKDF2", "HMAC", "SHA-1"),
    "text": ("AES-256-CBC", "PBKDF2", "HMAC", "SHA-1"),
}


def spring_hits(line: str, has_spring: bool) -> Iterator[Hit]:
    for m in _SPRING_ENCODER_RE.finditer(line):
        if m.group(1) in ("StandardPasswordEncoder", "Md4PasswordEncoder", "LdapShaPasswordEncoder") and not has_spring:
            continue
        for tok in _SPRING_ENCODERS[m.group(1)]:
            yield tok, f"Spring {m.group(1)}", {}
        if m.group(1).startswith("Pbkdf2"):
            hm = re.search(r"\bPBKDF2WithHmacSHA(1|256|512)\b", line)
            if hm:
                yield "HMAC", f"Spring {m.group(1)} {hm.group(0)}", {}
                yield f"SHA-{hm.group(1)}", f"Spring {m.group(1)} {hm.group(0)}", {}
    if not has_spring:
        return
    for m in re.finditer(r"\bEncryptors\s*\.\s*(stronger|delux|standard|text)\s*\(", line):
        for tok in _SPRING_ENCRYPTORS[m.group(1)]:
            yield tok, f"Spring Encryptors.{m.group(1)}", {}
    if re.search(r"\bnew\s+AesBytesEncryptor\s*\(", line):
        yield ("AES-256-GCM" if "GCM" in line else "AES-256-CBC"), "Spring AesBytesEncryptor", {}
    for m in re.finditer(r"\bAes(Gcm|Cbc)BytesEncryptor\s*\.\s*with\w+\s*\(", line):
        yield f"AES-256-{m.group(1).upper()}", f"Spring Aes{m.group(1)}BytesEncryptor", {}
    if re.search(r"\bPasswordEncoderFactories\s*\.\s*createDelegatingPasswordEncoder\s*\(", line):
        yield "BCRYPT", "Spring PasswordEncoderFactories default encoder is bcrypt", {}


_JJWT_ENC = re.compile(r"\b(?:Jwts\s*\.\s*)?ENC\s*\.\s*A(128|192|256)(CBC_HS(256|384|512)|GCM)\b")
_JJWT_KEY = re.compile(
    r"\b(?:Jwts\s*\.\s*)?KEY\s*\.\s*(RSA1_5|RSA_OAEP(?:_256)?|A(?:128|192|256)(?:GCM)?KW|ECDH_ES(?:_A(?:128|192|256)KW)?"
    r"|PBES2_HS(?:256|384|512)_A(?:128|192|256)KW)\b"
)


def jjwt_hits(line: str) -> Iterator[Hit]:
    for m in _JJWT_ENC.finditer(line):
        if m.group(2) == "GCM":
            yield f"AES-{m.group(1)}-GCM", f"JJWT {m.group(0)}", {}
        else:
            yield f"AES-{m.group(1)}-CBC", f"JJWT {m.group(0)}", {}
            yield "HMAC", f"JJWT {m.group(0)}", {}
    for m in _JJWT_KEY.finditer(line):
        k = m.group(1)
        if k.startswith("RSA"):
            yield ("RSA-OAEP" if "OAEP" in k else "RSA"), f"JJWT {m.group(0)}", {}
        elif k.startswith("PBES2"):
            yield "PBKDF2", f"JJWT {m.group(0)}", {}
            yield "AES-256", f"JJWT {m.group(0)}", {}
        else:
            if k.startswith("ECDH"):
                yield "ECDH", f"JJWT {m.group(0)}", {}
            am = re.search(r"A(128|192|256)(GCM)?KW$", k)
            if am:
                yield f"AES-{am.group(1)}" + ("-GCM" if am.group(2) else ""), f"JJWT {m.group(0)}", {}


# --- Go ----------------------------------------------------------------------------------------------

# golang.org/x/crypto/ssh exported constants -> the wire name each one holds
GO_SSH_CONSTS: dict[str, str] = {
    "KeyExchangeDH14SHA256": "diffie-hellman-group14-sha256",
    "KeyExchangeDH16SHA512": "diffie-hellman-group16-sha512",
    "KeyExchangeDHGEXSHA256": "diffie-hellman-group-exchange-sha256",
    "KeyExchangeECDHP256": "ecdh-sha2-nistp256",
    "KeyExchangeECDHP384": "ecdh-sha2-nistp384",
    "KeyExchangeECDHP521": "ecdh-sha2-nistp521",
    "KeyExchangeCurve25519": "curve25519-sha256",
    "KeyExchangeMLKEM768X25519": "mlkem768x25519-sha256",
    "InsecureKeyExchangeDH1SHA1": "diffie-hellman-group1-sha1",
    "InsecureKeyExchangeDH14SHA1": "diffie-hellman-group14-sha1",
    "InsecureKeyExchangeDHGEXSHA1": "diffie-hellman-group-exchange-sha1",
    "CipherAES128GCM": "aes128-gcm@openssh.com",
    "CipherAES256GCM": "aes256-gcm@openssh.com",
    "CipherChaCha20Poly1305": "chacha20-poly1305@openssh.com",
    "CipherAES128CTR": "aes128-ctr",
    "CipherAES192CTR": "aes192-ctr",
    "CipherAES256CTR": "aes256-ctr",
    "InsecureCipherAES128CBC": "aes128-cbc",
    "InsecureCipherTripleDESCBC": "3des-cbc",
    "InsecureCipherRC4": "arcfour",
    "InsecureCipherRC4128": "arcfour128",
    "InsecureCipherRC4256": "arcfour256",
    "HMACSHA256ETM": "hmac-sha2-256-etm@openssh.com",
    "HMACSHA512ETM": "hmac-sha2-512-etm@openssh.com",
    "HMACSHA256": "hmac-sha2-256",
    "HMACSHA512": "hmac-sha2-512",
    "HMACSHA1": "hmac-sha1",
    "InsecureHMACSHA196": "hmac-sha1-96",
}

_GO_HPKE: dict[str, tuple[str, ...]] = {
    "AES128GCM": ("AES-128-GCM",),
    "AES256GCM": ("AES-256-GCM",),
    "ChaCha20Poly1305": ("CHACHA20-POLY1305",),
    "HKDFSHA256": ("HKDF", "SHA-256"),
    "HKDFSHA384": ("HKDF", "SHA-384"),
    "HKDFSHA512": ("HKDF", "SHA-512"),
    "SHAKE128": ("SHAKE128",),
    "SHAKE256": ("SHAKE256",),
    "MLKEM768": ("ML-KEM-768",),
    "MLKEM1024": ("ML-KEM-1024",),
    "MLKEM768X25519": ("X25519MLKEM768",),
    "MLKEM768P256": ("SECP256R1MLKEM768",),
    "MLKEM1024P384": ("SECP384R1MLKEM1024",),
}
# RFC 9180 registry code points, as switched on by hpke.NewKEM / NewKDF / NewAEAD
HPKE_IDS: dict[str, dict[int, tuple[str, ...]]] = {
    "KEM": {
        0x0010: ("ECDHE-P256",), 0x0011: ("ECDHE-P384",), 0x0012: ("ECDH",), 0x0020: ("X25519",), 0x0021: ("X448",),
        0x0041: ("ML-KEM-768",), 0x0042: ("ML-KEM-1024",), 0x647A: ("XWING",),
        0x0050: ("SECP256R1MLKEM768",), 0x0051: ("SECP384R1MLKEM1024",),
    },
    "KDF": {
        0x0001: ("HKDF", "SHA-256"), 0x0002: ("HKDF", "SHA-384"), 0x0003: ("HKDF", "SHA-512"),
        0x0010: ("SHAKE128",), 0x0011: ("SHAKE256",),
    },
    "AEAD": {0x0001: ("AES-128-GCM",), 0x0002: ("AES-256-GCM",), 0x0003: ("CHACHA20-POLY1305",)},
}


def go_hpke_hits(sym: str, rest: str) -> Iterator[Hit]:
    """crypto/hpke: suite functions, and NewKEM/NewKDF/NewAEAD called with a literal registry id."""
    if not rest.lstrip().startswith("("):
        return
    for tok in _GO_HPKE.get(sym, ()):
        yield tok, f"Go crypto/hpke.{sym}", {}
    if sym in ("NewKEM", "NewKDF", "NewAEAD"):
        m = re.match(r"\s*\(\s*(0[xX][0-9a-fA-F]+|\d+)\s*\)", rest)
        for tok in HPKE_IDS[sym[3:]].get(int(m.group(1), 0), ()) if m else ():
            yield tok, f"Go crypto/hpke.{sym}({m.group(1)})", {}


def go_tink_hits(sym: str) -> Iterator[Hit]:
    """tink-go: aead.AES256GCMKeyTemplate, hybrid.DHKEM_..._Key_Template, jwt.ES256Template, ..."""
    if re.search(r"(?:Key_?)?Template$", sym):
        for tok in expand_tink_template(sym):
            yield tok, f"Tink {sym}", {}


# --- C and C++ -----------------------------------------------------------------------------------------

_BORING_AEAD: dict[str, tuple[str, ...]] = {
    "aes_128_gcm": ("AES-128-GCM",), "aes_192_gcm": ("AES-192-GCM",), "aes_256_gcm": ("AES-256-GCM",),
    "chacha20_poly1305": ("CHACHA20-POLY1305",), "xchacha20_poly1305": ("CHACHA20-POLY1305",),
    "aes_128_ctr_hmac_sha256": ("AES-128", "HMAC-SHA256"), "aes_256_ctr_hmac_sha256": ("AES-256-CTR", "HMAC-SHA256"),
    "aes_128_gcm_siv": ("AES-128-GCM",), "aes_256_gcm_siv": ("AES-256-GCM",),
    "aes_128_gcm_randnonce": ("AES-128-GCM",), "aes_256_gcm_randnonce": ("AES-256-GCM",),
    "aes_128_ccm_bluetooth": ("AES-128",), "aes_128_ccm_bluetooth_8": ("AES-128",), "aes_128_ccm_matter": ("AES-128",),
    "aes_128_eax": ("AES-128",), "aes_256_eax": ("AES-256",),
    "aes_128_cbc_sha1_tls": ("AES-128-CBC", "HMAC", "SHA-1"), "aes_128_cbc_sha1_tls_implicit_iv": ("AES-128-CBC", "HMAC", "SHA-1"),
    "aes_128_cbc_sha256_tls": ("AES-128-CBC", "HMAC-SHA256"),
    "aes_256_cbc_sha1_tls": ("AES-256-CBC", "HMAC", "SHA-1"), "aes_256_cbc_sha1_tls_implicit_iv": ("AES-256-CBC", "HMAC", "SHA-1"),
    "des_ede3_cbc_sha1_tls": ("3DES", "HMAC", "SHA-1"), "des_ede3_cbc_sha1_tls_implicit_iv": ("3DES", "HMAC", "SHA-1"),
    "aes_128_gcm_tls12": ("AES-128-GCM",), "aes_256_gcm_tls12": ("AES-256-GCM",),
    "aes_128_gcm_tls13": ("AES-128-GCM",), "aes_256_gcm_tls13": ("AES-256-GCM",),
}
_BORING_HPKE: dict[str, tuple[str, ...]] = {
    "x25519_hkdf_sha256": ("X25519", "HKDF", "SHA-256"),
    "p256_hkdf_sha256": ("ECDHE-P256", "HKDF", "SHA-256"),
    "p384_hkdf_sha384": ("ECDHE-P384", "HKDF", "SHA-384"),
    "xwing": ("XWING",), "mlkem768": ("ML-KEM-768",), "mlkem1024": ("ML-KEM-1024",),
    "hkdf_sha256": ("HKDF", "SHA-256"), "hkdf_sha384": ("HKDF", "SHA-384"),
    "aes_128_gcm": ("AES-128-GCM",), "aes_256_gcm": ("AES-256-GCM",), "chacha20_poly1305": ("CHACHA20-POLY1305",),
}
_TLS_GROUP_IDS: dict[str, str] = {
    "SECP256R1": "ECDHE-P256", "SECP384R1": "ECDHE-P384", "SECP521R1": "ECDH", "SECP224R1": "ECDH", "SECP192R1": "ECDH",
    "SECP256K1": "ECDH", "SECP224K1": "ECDH", "SECP192K1": "ECDH", "BP256R1": "ECDH", "BP384R1": "ECDH", "BP512R1": "ECDH",
    "X25519": "X25519", "X448": "X448",
    "FFDHE2048": "FFDHE2048", "FFDHE3072": "DH", "FFDHE4096": "DH", "FFDHE6144": "DH", "FFDHE8192": "DH",
    "X25519_MLKEM768": "X25519MLKEM768", "X25519MLKEM768": "X25519MLKEM768",
    "SECP256R1MLKEM768": "SECP256R1MLKEM768", "SECP384R1MLKEM1024": "SECP384R1MLKEM1024",
    "MLKEM512": "ML-KEM-512", "MLKEM768": "ML-KEM-768", "MLKEM1024": "ML-KEM-1024",
}
# A prototype such as "const EVP_AEAD *EVP_aead_aes_128_gcm(void);" declares a function; it uses nothing.
_PROTO = r"(?!\s*\(\s*void\s*\))"
_BORING_AEAD_RE = re.compile(r"\bEVP_aead_([a-z0-9_]+)\b" + _PROTO)
_BORING_HPKE_RE = re.compile(r"\bEVP_hpke_([a-z0-9_]+)\b" + _PROTO)
_BORING_GROUP_RE = re.compile(r"\bSSL_(?:GROUP|CURVE)_(X25519_MLKEM768|MLKEM1024|X25519|SECP(?:224|256|384|521)R1)\b")
_BORING_PQ_RE = re.compile(
    r"\b(MLKEM(?:768|1024)|MLDSA(?:44|65|87)|SLHDSA_SHA2_128S|SLHDSA_SHAKE_256F|XWING)_"
    r"(generate_key\w*|encap\w*|decap\w*|sign\w*|verify\w*|prehash\w*|private_key_from_seed\w*|public_from_private\w*)\s*\("
)
_BORING_25519_RE = re.compile(
    r"\b(X25519|X25519_keypair|X25519_public_from_private|ED25519_keypair|ED25519_keypair_from_seed|ED25519_sign|ED25519_verify)\s*\("
)
_BORING_KDF_RE = re.compile(r"\b(HKDF|HKDF_extract|HKDF_expand)\s*\(")
_DECL_LINE = re.compile(r"^\s*(?:OPENSSL_EXPORT|extern)\b|\bOPENSSL_EXPORT\b")


def boringssl_hits(line: str, inc_openssl: bool) -> Iterator[Hit]:
    if _DECL_LINE.search(line):
        return
    for m in _BORING_AEAD_RE.finditer(line):
        for tok in _BORING_AEAD.get(m.group(1), ()):
            yield tok, f"BoringSSL {m.group(0)}", {}
    for m in _BORING_HPKE_RE.finditer(line):
        for tok in _BORING_HPKE.get(m.group(1), ()):
            yield tok, f"BoringSSL {m.group(0)}", {}
    for m in _BORING_GROUP_RE.finditer(line):
        yield _TLS_GROUP_IDS[m.group(1)], f"BoringSSL {m.group(0)}", {}
    if not inc_openssl:
        return
    for m in _BORING_PQ_RE.finditer(line):
        a = m.group(1)
        yield (a.replace("_", "-") if a.startswith("SLHDSA") else a), f"BoringSSL {a}_{m.group(2)}", {}
    for m in _BORING_25519_RE.finditer(line):
        yield m.group(1).split("_")[0], f"BoringSSL {m.group(1)}", {}
    for m in _BORING_KDF_RE.finditer(line):
        yield "HKDF", f"BoringSSL {m.group(1)}", {}


_PSA_ALG_RE = re.compile(r"\bPSA_ALG_([A-Z0-9_]+)\b")
_PSA_DIRECT: dict[str, tuple[str, ...]] = {
    "MD5": ("MD5",), "SHA_1": ("SHA-1",), "SHA_224": ("SHA-224",), "SHA_256": ("SHA-256",), "SHA_384": ("SHA-384",),
    "SHA_512": ("SHA-512",), "SHA_512_224": ("SHA-224",), "SHA_512_256": ("SHA-256",),
    "SHA3_224": ("SHA3-224",), "SHA3_256": ("SHA3-256",), "SHA3_384": ("SHA3-384",), "SHA3_512": ("SHA3-512",),
    "SHAKE256_512": ("SHAKE256",), "HMAC": ("HMAC",),
    "HKDF": ("HKDF",), "HKDF_EXTRACT": ("HKDF",), "HKDF_EXPAND": ("HKDF",),
    "PBKDF2_HMAC": ("PBKDF2",), "PBKDF2_AES_CMAC_PRF_128": ("PBKDF2", "AES-128"),
    "CHACHA20_POLY1305": ("CHACHA20-POLY1305",), "FFDH": ("DH",),
    "ECB_NO_PADDING": ("AES-ECB",),
    "RSA_PKCS1V15_SIGN": ("RSA",), "RSA_PKCS1V15_SIGN_RAW": ("RSA",), "RSA_PKCS1V15_CRYPT": ("RSA",),
    "RSA_OAEP": ("RSA-OAEP",), "RSA_PSS": ("RSA-PSS",), "RSA_PSS_ANY_SALT": ("RSA-PSS",),
    "ECDSA": ("ECDSA",), "ECDSA_ANY": ("ECDSA",), "DETERMINISTIC_ECDSA": ("ECDSA",),
    "ED25519PH": ("ED25519",), "ED448PH": ("ED448",),
    "ML_KEM": ("ML-KEM",), "ML_DSA": ("ML-DSA",), "HASH_ML_DSA": ("ML-DSA",), "DETERMINISTIC_ML_DSA": ("ML-DSA",),
    "SLH_DSA": ("SLH-DSA",), "DETERMINISTIC_SLH_DSA": ("SLH-DSA",), "LMS": ("LMS",), "HSS": ("HSS",), "XMSS": ("XMSS",),
}
_PSA_BLOCK_MODES = frozenset({"GCM", "CCM", "CCM_STAR_NO_TAG", "CTR", "CFB", "OFB", "XTS", "CBC_NO_PADDING", "CBC_PKCS7", "CBC_MAC", "CMAC"})


class PsaContext:
    """What one file says about its PSA keys: a mode such as PSA_ALG_GCM or PSA_ALG_ECDH names no cipher or curve."""

    def __init__(self, code: str) -> None:
        self.montgomery = "PSA_ECC_FAMILY_MONTGOMERY" in code
        self.edwards = "PSA_ECC_FAMILY_TWISTED_EDWARDS" in code
        self.weierstrass = bool(re.search(r"\bPSA_ECC_FAMILY_(?:SEC[PT]_\w+|BRAINPOOL_P_R1)\b", code))
        self.bits_448 = bool(re.search(r"\bpsa_set_key_bits\s*\([^;]*?\b448\b", code))
        self.other_block = bool(re.search(r"\bPSA_KEY_TYPE_(?:ARIA|CAMELLIA|DES)\b", code)) and "PSA_KEY_TYPE_AES" not in code
        self.montgomery_alg = "X448" if self.bits_448 else "X25519"
        self.edwards_alg = "ED448" if self.bits_448 else "ED25519"


def psa_hits(line: str, ctx: PsaContext) -> Iterator[Hit]:
    for m in _PSA_ALG_RE.finditer(line):
        name, ev = m.group(1), f"PSA {m.group(0)}"
        if name in _PSA_DIRECT:
            for tok in _PSA_DIRECT[name]:
                yield tok, ev, {}
        elif name in _PSA_BLOCK_MODES and not ctx.other_block:
            yield ("AES-256-GCM" if name == "GCM" else "AES-256"), ev, {}
        elif name == "ECDH":
            yield (ctx.montgomery_alg if ctx.montgomery and not ctx.weierstrass else "ECDH"), ev, {}
        elif name == "PURE_EDDSA":
            yield ctx.edwards_alg, ev, {}
    if re.search(r"\bPSA_ECC_FAMILY_MONTGOMERY\b", line):
        yield ctx.montgomery_alg, "PSA PSA_ECC_FAMILY_MONTGOMERY", {}
    if re.search(r"\bPSA_ECC_FAMILY_TWISTED_EDWARDS\b", line):
        yield ctx.edwards_alg, "PSA PSA_ECC_FAMILY_TWISTED_EDWARDS", {}
    if re.search(r"\bPSA_KEY_TYPE_AES\b", line):
        yield "AES-256", "PSA PSA_KEY_TYPE_AES", {"hint": "modeless_aes"}
    if re.search(r"\bPSA_KEY_TYPE_CHACHA20\b", line):
        yield "CHACHA20-POLY1305", "PSA PSA_KEY_TYPE_CHACHA20", {}
    if re.search(r"\bPSA_KEY_TYPE_RSA_(?:KEY_PAIR|PUBLIC_KEY)\b", line):
        yield "RSA", "PSA RSA key type", {}


_MBED_SUITE_RE = re.compile(r"\bMBEDTLS_(TLS(?:1_3)?_[A-Z0-9_]+)\b")
_MBED_GROUP_RE = re.compile(r"\bMBEDTLS_SSL_IANA_TLS_GROUP_([A-Z0-9_]+)\b")
_WOLF_GROUP_RE = re.compile(
    r"\bWOLFSSL_(?:ECC_)?(X25519MLKEM768|SECP256R1MLKEM768|SECP384R1MLKEM1024|X25519|X448|SECP(?:192|224|256|384|521)R1|SECP256K1)\b"
    r"|\bWOLFSSL_(FFDHE)_(2048|3072|4096|6144|8192)\b|\bWOLFSSL_ML_KEM_(512|768|1024)\b"
)
_WC_HASH: dict[str, str] = {
    "MD4": "MD4", "MD5": "MD5", "SHA": "SHA-1", "SHA224": "SHA-224", "SHA256": "SHA-256", "SHA384": "SHA-384", "SHA512": "SHA-512",
    "SHA512_224": "SHA-224", "SHA512_256": "SHA-256", "SHA3_224": "SHA3-224", "SHA3_256": "SHA3-256", "SHA3_384": "SHA3-384",
    "SHA3_512": "SHA3-512", "SHAKE128": "SHAKE128", "SHAKE256": "SHAKE256", "BLAKE2B": "BLAKE2B", "BLAKE2S": "BLAKE2S",
}
_WC_HASH_RE = re.compile(r"\bWC_HASH_TYPE_(" + "|".join(sorted(_WC_HASH, key=len, reverse=True)) + r")\b")


def mbedtls_tls_suites(line: str) -> Iterator[tuple[str, str]]:
    """(suite name as the shared TLS expander expects it, evidence)."""
    for m in _MBED_SUITE_RE.finditer(line):
        name = m.group(1)
        if "_WITH_" in name or name.startswith("TLS1_3_"):
            yield name.replace("TLS1_3_", "TLS_"), f"mbedTLS {m.group(0)}"


def tls_group_hits(line: str) -> Iterator[Hit]:
    for m in _MBED_GROUP_RE.finditer(line):
        if m.group(1) in _TLS_GROUP_IDS:
            yield _TLS_GROUP_IDS[m.group(1)], f"mbedTLS {m.group(0)}", {}
    for m in _WOLF_GROUP_RE.finditer(line):
        key = m.group(1) or (f"FFDHE{m.group(3)}" if m.group(2) else f"MLKEM{m.group(4)}")
        yield _TLS_GROUP_IDS[key], f"wolfSSL {m.group(0)}", {}
    for m in _WC_HASH_RE.finditer(line):
        yield _WC_HASH[m.group(1)], f"wolfCrypt {m.group(0)}", {}


# liboqs algorithm prefixes (after OQS_KEM_[alg_] / OQS_SIG_[alg_]) that v0.6 did not know
_OQS_FAMILIES: dict[str, str] = {
    "falcon_512": "FN-DSA-512", "falcon_padded_512": "FN-DSA-512", "falcon_1024": "FN-DSA-1024", "falcon_padded_1024": "FN-DSA-1024",
    "hqc": "HQC", "bike": "BIKE", "frodokem": "FRODOKEM", "classic_mceliece": "CLASSIC-MCELIECE",
    "ntruprime": "SNTRUP761", "ntru": "NTRU", "mayo": "MAYO", "cross": "CROSS", "uov": "UOV", "snova": "SNOVA",
}
_OQS_RE = re.compile(r"\bOQS_(?:KEM|SIG)_(?:alg_)?(" + "|".join(_OQS_FAMILIES) + r")(?:_\w+)?\b")


def liboqs_hits(line: str) -> Iterator[Hit]:
    for m in _OQS_RE.finditer(line):
        yield _OQS_FAMILIES[m.group(1)], f"liboqs {m.group(0)}", {}
