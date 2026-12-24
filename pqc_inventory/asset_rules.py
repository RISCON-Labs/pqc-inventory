"""Crypto assets that are not algorithm names (added in v0.7).

CycloneDX describes four asset types. Up to v0.6 a source scan reported only `algorithm`; this module adds
  - drbg       an `algorithm` asset with primitive drbg: bytes drawn from a cryptographic random generator
  - protocol   a TLS context, session or listener, or an SSH transport, at the call that creates it
  - certificate  parsing, serializing or building a certificate
  - material   `related-crypto-material`: parsing or serializing a key, the private key that a key generation
               returns, and an IV, nonce, salt or shared secret that the program creates

What counts as one asset follows the published SCANOSS crypto-benchmark annotation guide (docs/annotation-guide.md):
the call that creates or parses the object, never an import, a type name, a constant or a follow-up call.
Function names come from the public API reference of each library.
"""
from __future__ import annotations

from bisect import bisect_right
from collections.abc import Iterator
import re

from .taxonomy import AlgoSpec

# (line, column, kind, label, evidence); kind is a key of ASSET_SPECS
AssetHit = tuple[int, int, str, str, str]

SURFACE_TO_ASSET_TYPE: dict[str, str] = {
    "asset-drbg": "algorithm",
    "asset-protocol": "protocol",
    "asset-certificate": "certificate",
    "asset-material": "related-crypto-material",
}
_FAMILY = {"drbg": "DRBG", "protocol": "PROTOCOL", "certificate": "CERTIFICATE", "material": "KEY-MATERIAL"}
_REASON = {
    "drbg": "Random bytes from a cryptographic generator; no public-key assumption is involved",
    "protocol": "The algorithms are negotiated at run time or set by the configuration of this context",
    "certificate": "The signature and key algorithms are properties of the certificate, not of this call",
    "material": "Key material; its exposure depends on the algorithm that uses it",
}


def asset_spec(kind: str, label: str) -> AlgoSpec:
    return AlgoSpec(label, "drbg" if kind == "drbg" else "other", "not_applicable", 0, 0, "", _REASON[kind], "", _FAMILY[kind])


class _Text:
    """Joined source view with offset -> (line, column)."""

    def __init__(self, lines: list[str]) -> None:
        self.text = "\n".join(lines)
        self._starts = [0]
        for ln in lines:
            self._starts.append(self._starts[-1] + len(ln) + 1)

    def at(self, pos: int) -> tuple[int, int]:
        i = bisect_right(self._starts, pos) - 1
        return i + 1, pos - self._starts[i]

    def call_args(self, open_paren: int, limit: int = 4000) -> str:
        """Text between the parenthesis at open_paren and its partner (strings are already masked)."""
        depth, t = 0, self.text
        for i in range(open_paren, min(len(t), open_paren + limit)):
            if t[i] in "([{":
                depth += 1
            elif t[i] in ")]}":
                depth -= 1
                if depth == 0:
                    return t[open_paren + 1:i]
        return t[open_paren + 1:open_paren + limit]


_ROLE = re.compile(r"(?:^|[^a-z])(iv|nonce|salt|seed)s?(?:$|[^a-z])")
_ROLE_TYPE = {"iv": "initialization-vector", "nonce": "nonce", "salt": "salt", "seed": "seed"}


def material_role(name: str) -> str | None:
    """IV, nonce, salt or seed, read from the variable that receives a random draw (iv, saltBytes, session.salt, ...)."""
    snake = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name).lower()
    m = _ROLE.search(snake)
    return _ROLE_TYPE[m.group(1)] if m else None


def _target_before(text: str, pos: int) -> str:
    """Left-hand side of the assignment that the expression at pos belongs to, on the same line."""
    start = text.rfind("\n", 0, pos) + 1
    m = re.search(r"([\w.$\[\]]+)\s*(?::\s*[\w<>\[\], ]+)?\s*(?::=|=)\s*(?:await\s+)?[\w.$?]*$", text[start:pos])
    return m.group(1) if m else ""


# --- Go -------------------------------------------------------------------------------------------------

_GO_KEYGEN = {
    ("crypto/rsa", "GenerateKey"), ("crypto/rsa", "GenerateMultiPrimeKey"), ("crypto/ecdsa", "GenerateKey"),
    ("crypto/ed25519", "GenerateKey"), ("crypto/dsa", "GenerateKey"), ("crypto/mlkem", "GenerateKey768"),
    ("crypto/mlkem", "GenerateKey1024"), ("golang.org/x/crypto/ed25519", "GenerateKey"),
    ("golang.org/x/crypto/nacl/box", "GenerateKey"), ("golang.org/x/crypto/nacl/sign", "GenerateKey"),
    ("github.com/ethereum/go-ethereum/crypto", "GenerateKey"),
}
_GO_JWT = (
    (re.compile(r"^Parse(?:RSA|EC|Ed)PrivateKeyFromPEM(?:WithPassword)?$"), (("material", "private-key"),)),
    (re.compile(r"^Parse(?:RSA|EC|Ed)PublicKeyFromPEM$"), (("material", "public-key"),)),
)
_GO_CALLS: dict[str, tuple[tuple[re.Pattern[str], tuple[tuple[str, str], ...]], ...]] = {
    "crypto/rand": ((re.compile(r"^(?:Read|Int|Prime|Text)$"), (("drbg", "CSPRNG"),)),),
    "crypto/tls": (
        (re.compile(r"^(?:Server|Client|Dial|DialWithDialer|Listen|NewListener|QUICClient|QUICServer)$"), (("protocol", "TLS"),)),
        (re.compile(r"^(?:LoadX509KeyPair|X509KeyPair)$"), (("certificate", "X.509"), ("material", "private-key"))),
    ),
    "crypto/x509": (
        (re.compile(r"^(?:ParseCertificates?|CreateCertificate|ParseCertificateRequest|CreateCertificateRequest|ParseRevocationList|CreateRevocationList|ParseCRL|ParseDERCRL)$"), (("certificate", "X.509"),)),
        (re.compile(r"^(?:Parse|Marshal)(?:PKCS1|PKCS8|EC)PrivateKey$"), (("material", "private-key"),)),
        (re.compile(r"^(?:Parse|Marshal)(?:PKCS1|PKIX)PublicKey$"), (("material", "public-key"),)),
    ),
    "golang.org/x/crypto/ssh": (
        (re.compile(r"^(?:Dial|NewClientConn|NewServerConn)$"), (("protocol", "SSH"),)),
        (re.compile(r"^(?:Parse(?:Raw)?PrivateKey(?:WithPassphrase)?|MarshalPrivateKey(?:WithPassphrase)?)$"), (("material", "private-key"),)),
        (re.compile(r"^(?:ParsePublicKey|ParseAuthorizedKey|ParseKnownHosts|MarshalAuthorizedKey)$"), (("material", "public-key"),)),
    ),
    "github.com/golang-jwt/jwt": _GO_JWT,
    "github.com/dgrijalva/jwt-go": _GO_JWT,
    "github.com/ethereum/go-ethereum/crypto": (
        (re.compile(r"^(?:FromECDSA|ToECDSA|ToECDSAUnsafe|HexToECDSA|LoadECDSA|SaveECDSA)$"), (("material", "private-key"),)),
        (re.compile(r"^(?:FromECDSAPub|UnmarshalPubkey|CompressPubkey|DecompressPubkey)$"), (("material", "public-key"),)),
    ),
    "crypto/ecdsa": (
        (re.compile(r"^ParseUncompressedPublicKey$"), (("material", "public-key"),)),
        (re.compile(r"^ParseRawPrivateKey$"), (("material", "private-key"),)),
    ),
}


def go_assets(nostr_lines: list[str], imports: dict[str, str]) -> Iterator[AssetHit]:
    t = _Text(nostr_lines)
    for alias, path in list(imports.items()):  # github.com/golang-jwt/jwt/v5 is used as jwt
        major = re.fullmatch(r"(.+/([\w-]+))/v\d+", path)
        if major:
            imports = {**imports, (major.group(2) if re.fullmatch(r"v\d+", alias) else alias): major.group(1)}
        elif alias == "jwt-go":
            imports = {**imports, "jwt": path}
    for m in re.finditer(r"(?<![\w.])([A-Za-z_]\w*)\.([A-Z]\w*)\s*\(", t.text):
        path = imports.get(m.group(1))
        if not path:
            continue
        ln, col = t.at(m.start())
        sym = m.group(2)
        for pat, assets in _GO_CALLS.get(path, ()):
            if pat.match(sym):
                for kind, label in assets:
                    yield ln, col, kind, label, f"Go {path}.{sym}"
        if path == "crypto/rand" and sym == "Read":
            role = material_role(t.call_args(m.end() - 1))
            if role:
                yield ln, col, "material", role, f"Go {path}.{sym}"
        if path == "golang.org/x/crypto/curve25519" and sym == "X25519" and "Basepoint" not in t.call_args(m.end() - 1):
            yield ln, col, "material", "shared-secret", f"Go {path}.{sym}"
        if (path, sym) in _GO_KEYGEN:
            yield ln, col, "material", "private-key", f"Go {path}.{sym}"
    rand = next((a for a, p in imports.items() if p == "crypto/rand"), None)
    if rand:
        for m in re.finditer(rf"\bio\.ReadFull\s*\(\s*{re.escape(rand)}\.Reader\s*,\s*([^)\n]*)", t.text):
            ln, col = t.at(m.start())
            yield ln, col, "drbg", "CSPRNG", "Go io.ReadFull(rand.Reader)"
            role = material_role(m.group(1))
            if role:
                yield ln, col, "material", role, "Go io.ReadFull(rand.Reader)"
    tls = next((a for a, p in imports.items() if p == "crypto/tls"), None)
    if tls:
        for m in re.finditer(rf"(?<![\w.*]){re.escape(tls)}\.Config\s*\{{\s*(?!\s*\}})", t.text):
            ln, col = t.at(m.start())
            yield ln, col, "protocol", "TLS", "Go tls.Config literal"
    sshp = next((a for a, p in imports.items() if p == "golang.org/x/crypto/ssh"), None)
    if sshp:
        for m in re.finditer(rf"(?<![\w.\]]){re.escape(sshp)}\.(?:Client|Server)Config\s*\{{", t.text):
            ln, col = t.at(m.start())
            yield ln, col, "protocol", "SSH", "Go ssh configuration literal"
    if "crypto/mlkem" in imports.values():
        for m in re.finditer(r"\.(?:Encapsulate\s*\(\s*\)|Decapsulate\s*\(\s*\w)", t.text):
            ln, col = t.at(m.start())
            yield ln, col, "material", "shared-secret", "Go crypto/mlkem shared key"
    if "crypto/x509" in imports.values():
        for m in re.finditer(r"\.AppendCertsFromPEM\s*\(", t.text):
            ln, col = t.at(m.start())
            yield ln, col, "certificate", "X.509", "Go CertPool.AppendCertsFromPEM"
    if "crypto/ecdh" in imports.values():
        for m in re.finditer(r"(?:\)|\b\w+)\.GenerateKey\s*\(\s*\w+\.Reader\s*\)", t.text):
            head = m.group(0).split(".")[0]
            if head in imports and imports[head] != "crypto/ecdh":
                continue
            ln, col = t.at(m.start())
            yield ln, col, "material", "private-key", "Go ecdh.Curve.GenerateKey"
        for m in re.finditer(r"\.ECDH\s*\(\s*\w", t.text):
            ln, col = t.at(m.start())
            yield ln, col, "material", "shared-secret", "Go ecdh.PrivateKey.ECDH"


# --- Java -----------------------------------------------------------------------------------------------

def java_assets(nostr_lines: list[str]) -> Iterator[AssetHit]:
    t = _Text(nostr_lines)
    x = t.text
    if "SecureRandom" in x:
        names = set(re.findall(r"\bSecureRandom\s+(\w+)\b", x)) | set(re.findall(r"\b(\w+)\s*=\s*(?:new\s+SecureRandom|SecureRandom\s*\.\s*getInstance)", x))
        recv = "|".join([r"new\s+SecureRandom\s*\([^()]*\)", r"SecureRandom\s*\.\s*getInstance\w*\s*\([^()]*\)", *(re.escape(n) for n in sorted(names))])
        for m in re.finditer(rf"(?<![\w.])(?:this\s*\.\s*)?(?:{recv})\s*\.\s*(nextBytes|nextInt|nextLong|nextDouble|nextFloat|nextBoolean|ints|longs|generateSeed)\s*\(", x):
            ln, col = t.at(m.start())
            yield ln, col, "drbg", "CSPRNG", f"Java SecureRandom.{m.group(1)}"
            role = material_role(t.call_args(m.end() - 1)) if m.group(1) == "nextBytes" else None
            if role:
                yield ln, col, "material", role, "Java SecureRandom.nextBytes"
    if re.search(r"\bjava\.security\b|\bKeyPairGenerator\b", x):
        for m in re.finditer(r"\.\s*(?:generateKeyPair|genKeyPair)\s*\(\s*\)", x):
            ln, col = t.at(m.start())
            yield ln, col, "material", "private-key", "Java KeyPairGenerator.generateKeyPair"
        for m in re.finditer(r"\.\s*generate(Private|Public)\s*\(\s*\S", x):
            if "KeyFactory" in x:
                ln, col = t.at(m.start())
                yield ln, col, "material", f"{m.group(1).lower()}-key", f"Java KeyFactory.generate{m.group(1)}"
    if "CertificateFactory" in x:
        for m in re.finditer(r"\.\s*(generateCertificates?|generateCRLs?|generateCertPath)\s*\(", x):
            ln, col = t.at(m.start())
            yield ln, col, "certificate", "X.509", f"Java CertificateFactory.{m.group(1)}"
    for m in re.finditer(r"\bSSLContext\s*\.\s*(getInstance|getDefault)\s*\(", x):
        ln, col = t.at(m.start())
        yield ln, col, "protocol", "TLS", f"Java SSLContext.{m.group(1)}"
    if "javax.crypto" in x and "KeyAgreement" in x:
        for m in re.finditer(r"\.\s*generateSecret\s*\(\s*\)", x):
            ln, col = t.at(m.start())
            yield ln, col, "material", "shared-secret", "Java KeyAgreement.generateSecret"


    for gate, pat, assets, ev in _JAVA_RULES:
        if gate.search(x):
            for m in pat.finditer(x):
                ln, col = t.at(m.start())
                for kind, label in assets:
                    yield ln, col, kind, label, ev
                role = material_role(_target_before(x, m.start())) if assets[0][0] == "drbg" else None
                if role:
                    yield ln, col, "material", role, ev


# (what the file must mention, call, assets, evidence)
_JAVA_RULES: tuple[tuple[re.Pattern[str], re.Pattern[str], tuple[tuple[str, str], ...], str], ...] = tuple(
    (re.compile(g), re.compile(p), a, ev) for g, p, a, ev in (
        (r"\bjava\.security\b", r"\.\s*getPrivate\s*\(\s*\)\s*\.\s*getEncoded\s*\(", (("material", "private-key"),), "Java PrivateKey.getEncoded"),
        (r"\bjava\.security\b", r"\.\s*getPublic\s*\(\s*\)\s*\.\s*getEncoded\s*\(", (("material", "public-key"),), "Java PublicKey.getEncoded"),
        (r"\bjava\.security\.cert\b", r"\b\w*[cC]ert(?:ificate)?\s*\.\s*getEncoded\s*\(", (("certificate", "X.509"),), "Java Certificate.getEncoded"),
        (r"\bcom\.jcraft\.jsch\b", r"\.\s*getSession\s*\(\s*\S", (("protocol", "SSH"),), "JSch getSession"),
        (r"\bcom\.jcraft\.jsch\b", r"\bKeyPair\s*\.\s*(?:genKeyPair|load)\s*\(|\.\s*writePrivateKey\s*\(", (("material", "private-key"),), "JSch KeyPair"),
        (r"\bcom\.jcraft\.jsch\b", r"\.\s*writePublicKey\s*\(", (("material", "public-key"),), "JSch KeyPair.writePublicKey"),
        (r"\bcom\.nimbusds\b", r"\bnew\s+(?:RSAKeyGenerator|ECKeyGenerator|OctetKeyPairGenerator)\s*\(", (("material", "private-key"),), "Nimbus JWK generator"),
        (r"\bio\.jsonwebtoken\b", r"\.\s*keyPair\s*\(\s*\)\s*\.\s*build\s*\(", (("material", "private-key"),), "jjwt keyPair().build()"),
        (r"\borg\.jose4j\b", r"\b(?:RsaJwkGenerator|EcJwkGenerator|OkpJwkGenerator)\s*\.\s*generateJwk\s*\(", (("material", "private-key"),), "jose4j generateJwk"),
        (r"\borg\.springframework\.security\.crypto\.keygen\b", r"\bKeyGenerators\s*\.\s*(?:string|secureRandom|shared)\s*\([^()]*\)\s*\.\s*generateKey\s*\(", (("drbg", "CSPRNG"),), "Spring KeyGenerators"),
        (r"\bBCrypt\b", r"\bBCrypt\s*\.\s*gensalt\s*\(", (("drbg", "CSPRNG"), ("material", "salt")), "jBCrypt gensalt"),
        (r"\borg\.bouncycastle\b", r"\bnew\s+(?:Jca)?(?:X509v3CertificateBuilder|PKCS10CertificationRequestBuilder)\s*\(", (("certificate", "X.509"),), "BouncyCastle certificate builder"),
        (r"\borg\.bouncycastle\b", r"\bnew\s+JcaPEMKeyConverter\s*\([^;]*?\.\s*getKeyPair\s*\(", (("material", "private-key"),), "BouncyCastle PEM key pair"),
    )
)


# --- JavaScript and TypeScript ----------------------------------------------------------------------------

_JS_DRAW = "randomBytes|randomUUID|getRandomValues|randomInt|randomFillSync|randomFill"
_JS_JOSE: dict[str, tuple[tuple[str, str], ...]] = {
    "generateKeyPair": (("material", "private-key"),), "importPKCS8": (("material", "private-key"),),
    "importSPKI": (("material", "public-key"),), "importX509": (("certificate", "X.509"),),
    "importJWK": (("material", "key"),), "exportJWK": (("material", "key"),),
    "exportPKCS8": (("material", "private-key"),), "exportSPKI": (("material", "public-key"),),
}


# Package -> (call with @ for the imported name, assets, evidence)
_JS_LIBS: dict[str, tuple[tuple[str, tuple[tuple[str, str], ...], str], ...]] = {
    "node-forge": (
        (r"(?<![\w$.])@\.random\.getBytes(?:Sync)?\s*\(", (("drbg", "CSPRNG"),), "node-forge random.getBytes"),
        (r"(?<![\w$.])@\.pki\.(?:createCertificate|createCertificationRequest|certificateToPem|certificateFromPem|certificateFromAsn1|certificationRequestToPem|certificationRequestFromPem)\s*\(", (("certificate", "X.509"),), "node-forge certificate"),
        (r"(?<![\w$.])@\.pki\.(?:privateKeyToPem|privateKeyFromPem|encryptRsaPrivateKey|decryptRsaPrivateKey)\s*\(", (("material", "private-key"),), "node-forge private key"),
        (r"(?<![\w$.])@\.pki\.(?:publicKeyToPem|publicKeyFromPem)\s*\(", (("material", "public-key"),), "node-forge public key"),
        (r"(?<![\w$.])@\.tls\.createConnection\s*\(", (("protocol", "TLS"),), "node-forge tls.createConnection"),
    ),
    "tweetnacl": (
        (r"(?<![\w$.])@\.randomBytes\s*\(", (("drbg", "CSPRNG"),), "tweetnacl randomBytes"),
        (r"(?<![\w$.])@\.(?:box|sign)\.keyPair\s*\(", (("material", "private-key"),), "tweetnacl keyPair"),
        (r"(?<![\w$.])@\.box\.before\s*\(", (("material", "shared-secret"),), "tweetnacl box.before"),
    ),
    "crypto-random-string": ((r"(?<![\w$.])@\s*\(", (("drbg", "CSPRNG"),), "crypto-random-string"),),
    "selfsigned": ((r"(?<![\w$.])@\.generate\s*\(", (("certificate", "X.509"), ("material", "private-key")), "selfsigned.generate"),),
    "@peculiar/x509": ((r"(?<![\w$.])(?:new\s+)?@\.(?:(?:X509Certificate|Pkcs10CertificateRequest)Generator\.create\w*|X509Certificate|Pkcs10CertificateRequest)\s*\(", (("certificate", "X.509"),), "@peculiar/x509"),),
}


def js_assets(nostr_lines: list[str], pkgs: set[str], syms: dict[str, str]) -> Iterator[AssetHit]:
    t = _Text(nostr_lines)
    x = t.text
    from_crypto = {n for n, p in syms.items() if p.split("::")[0] in ("crypto", "node:crypto")}
    recv = "|".join(sorted({"crypto", "webcrypto", *(n for n in from_crypto if "::" not in syms[n])}, key=len, reverse=True))

    def draw(m: re.Match[str], fn: str) -> Iterator[AssetHit]:
        ln, col = t.at(m.start())
        yield ln, col, "drbg", "CSPRNG", f"JavaScript crypto.{fn}"
        role = material_role(_target_before(x, m.start())) if fn != "randomUUID" else None
        if role:
            yield ln, col, "material", role, f"JavaScript crypto.{fn}"

    if not re.search(r"^\s*(?:const|let|var|function|class)\s+crypto\b(?!\s*=\s*(?:require|await\s+import|globalThis|window|self))", x, re.M):
        for m in re.finditer(rf"(?<![\w$])(?:(?:globalThis|window|self|global)\s*\??\.\s*)?(?:{recv})\s*\??\.\s*({_JS_DRAW})\s*\(", x):
            yield from draw(m, m.group(1))
    named = {
        n: p.split("::")[1] for n, p in syms.items()
        if "::" in p and re.fullmatch(_JS_DRAW, p.split("::")[1]) and (p.split("::")[0] in ("crypto", "node:crypto") or p.startswith("@noble/"))
    }
    for n, orig in named.items():
        for m in re.finditer(rf"(?<![\w$.]){re.escape(n)}\s*\(", x):
            yield from draw(m, orig)

    for n, p in syms.items():
        pkg, _, sym = p.partition("::")
        if pkg == "jose" or pkg.startswith("jose/"):
            for m in re.finditer(rf"(?<![\w$.]){re.escape(n)}\s*\(" if sym else rf"(?<![\w$.]){re.escape(n)}\.(\w+)\s*\(", x):
                ln, col = t.at(m.start())
                for kind, label in _JS_JOSE.get(sym or m.group(1), ()):
                    yield ln, col, kind, label, f"jose {sym or m.group(1)}"
    for n, p in syms.items():
        for pat, assets, ev in _JS_LIBS.get(p.split("::")[0], ()):
            for m in re.finditer(pat.replace("@", re.escape(n)), x):
                ln, col = t.at(m.start())
                for kind, label in assets:
                    yield ln, col, kind, label, ev
                role = material_role(_target_before(x, m.start())) if assets[0][0] == "drbg" else None
                if role:
                    yield ln, col, "material", role, ev
    if any(p.startswith("@noble/") for p in pkgs):
        for pat, label in ((r"\.getSharedSecret\s*\(", "shared-secret"), (r"\b\w+\.keygen\s*\(", "private-key")):
            for m in re.finditer(pat, x):
                ln, col = t.at(m.start())
                yield ln, col, "material", label, f"noble {label}"
    if pkgs & {"crypto", "node:crypto"}:
        for m in re.finditer(r"\.(getAuthTag|computeSecret)\s*\(", x):
            ln, col = t.at(m.start())
            yield ln, col, "material", "tag" if m.group(1) == "getAuthTag" else "shared-secret", f"Node {m.group(1)}"
        for m in re.finditer(r"(?<![\w$])(?:new\s+(?:\w+\.)?(X509Certificate)|(?:\w+\.)?(createPrivateKey|createPublicKey|generateKeyPairSync))\s*\(", x):
            ln, col = t.at(m.start())
            if m.group(1):
                yield ln, col, "certificate", "X.509", "Node new X509Certificate"
            else:
                yield ln, col, "material", "public-key" if "Public" in m.group(2) else "private-key", f"Node {m.group(2)}"
    for n, p in syms.items():
        if p in ("tls", "node:tls", "https", "node:https"):
            fns = "createServer|connect|createSecureContext" if p.endswith("tls") else "createServer"
            for m in re.finditer(rf"(?<![\w$.]){re.escape(n)}\.({fns})\s*\(", x):
                ln, col = t.at(m.start())
                yield ln, col, "protocol", "TLS", f"Node {p}.{m.group(1)}"
                args = t.call_args(m.end() - 1)
                if re.search(r"(?<![\w$.])cert\s*[:,}]", args):
                    yield ln, col, "certificate", "X.509", f"Node {p}.{m.group(1)} cert"
                if re.search(r"(?<![\w$.])key\s*[:,}]", args):
                    yield ln, col, "material", "private-key", f"Node {p}.{m.group(1)} key"


def jsonwebtoken_default_hits(nostr_lines: list[str], syms: dict[str, str]) -> Iterator[tuple[int, str]]:
    """jsonwebtoken sign/verify without an algorithm: the documented default is HS256 (sign) or HS* for a secret (verify)."""
    t = _Text(nostr_lines)
    for n, p in syms.items():
        pkg, _, sym = p.partition("::")
        if pkg != "jsonwebtoken" or sym not in ("", "sign", "verify"):
            continue
        pat = rf"(?<![\w$.]){re.escape(n)}\s*\(" if sym else rf"(?<![\w$.]){re.escape(n)}\.(sign|verify)\s*\("
        for m in re.finditer(pat, t.text):
            args = t.call_args(m.end() - 1)
            if re.search(r"\balgorithms?\b", args) or re.search(r"(?i)public|private|rsa|pem|cert|(?<![a-z])ec(?![a-z])", args.rsplit("{", 1)[0] if args.count(",") > 1 and args.rstrip().endswith("}") else args.split(",")[-1]):
                continue
            yield t.at(m.start())[0], sym or m.group(1)


# --- Rust -----------------------------------------------------------------------------------------------

_RUST_RULES: tuple[tuple[re.Pattern[str], re.Pattern[str] | None, tuple[tuple[str, str], ...], str], ...] = tuple(
    (re.compile(p), re.compile(g) if g else None, a, ev) for p, g, a, ev in (
        (r"\bgetrandom::(?:fill|getrandom)\s*\(", None, (("drbg", "CSPRNG"),), "Rust getrandom"),
        (r"\bOsRng\s*\.\s*(?:try_)?(?:fill_bytes|next_u32|next_u64)\s*\(", None, (("drbg", "CSPRNG"),), "Rust OsRng"),
        (r"(?<![\w:.])(?:openssl::rand::|rand::)?rand_(?:priv_)?bytes\s*\(", r"\bopenssl::rand\b", (("drbg", "CSPRNG"),), "Rust openssl rand_bytes"),
        (r"\b\w+\s*\.\s*fill\s*\(\s*&mut\b", r"\b(?:ring|aws_lc_rs)::rand\b|\bSystemRandom\b", (("drbg", "CSPRNG"),), "Rust ring SecureRandom.fill"),
        (r"\b(?:ClientConfig|ServerConfig)::builder(?:_with_\w+)?\s*\(", r"\brustls\b", (("protocol", "TLS"),), "Rust rustls config builder"),
        (r"\bHttpsConnectorBuilder::new\s*\(", r"\bhyper_rustls\b", (("protocol", "TLS"),), "Rust hyper-rustls connector"),
        (r"\b\w*connector\s*\.\s*connect(?:_with)?\s*\(", r"\btokio_rustls\b|\btokio_native_tls\b|\bTlsConnector\b|\bSslConnector\b", (("protocol", "TLS"),), "Rust TLS connect"),
        (r"\b\w*acceptor\s*\.\s*accept(?:_with)?\s*\(\s*\w", r"\bTlsAcceptor\b|\bSslAcceptor\b", (("protocol", "TLS"),), "Rust TLS accept"),
        (r"\b(?:ClientConnection|ServerConnection)::new\s*\(", r"\brustls\b", (("protocol", "TLS"),), "Rust rustls connection"),
        (r"\b(?:SslConnector::builder|SslAcceptor::mozilla_\w+)\s*\(", r"\bopenssl::", (("protocol", "TLS"),), "Rust openssl TLS builder"),
        (r"\bring::rand::generate\s*\(", None, (("drbg", "CSPRNG"),), "Rust ring rand::generate"),
        (r"\bX509::builder\s*\(|\b\w*cert\s*\.\s*to_(?:pem|der)\s*\(", r"\bopenssl::x509\b", (("certificate", "X.509"),), "Rust openssl certificate"),
        (r"\b(?:EndEntityCert::try_from|anchor_from_trusted_cert)\s*\(", r"\bwebpki\b", (("certificate", "X.509"),), "Rust webpki certificate"),
        (r"\bPrivatePkcs8KeyDer::from_pem\w*\s*\(|\b\w*KeyPair::from_pkcs8\w*\s*\(", None, (("material", "private-key"),), "Rust PKCS#8 private key"),
        (r"\.\s*diffie_hellman\s*\(\s*&?\w|\bdiffie_hellman\s*\(\s*\w", r"\bx25519_dalek\b|\becdh\b|\bp256\b|\bp384\b|\bk256\b", (("material", "shared-secret"),), "Rust Diffie-Hellman shared secret"),
        (r"\bload_native_certs\s*\(", r"\brustls_native_certs\b", (("certificate", "X.509"),), "Rust load_native_certs"),
        (r"\.\s*add_parsable_certificates\s*\(", None, (("certificate", "X.509"),), "Rust RootCertStore.add_parsable_certificates"),
        (r"\b(?:X509|Certificate|CertificateDer)::(?:from_pem|from_der|stack_from_pem|from_pem_bundle|from_pem_file|from_pem_slice|pem_file_iter|pem_slice_iter)\s*\(", None, (("certificate", "X.509"),), "Rust certificate parse"),
        (r"\brustls_pemfile::certs\s*\(", None, (("certificate", "X.509"),), "Rust rustls_pemfile::certs"),
        (r"\brustls_pemfile::(?:private_key|pkcs8_private_keys|rsa_private_keys|ec_private_keys)\s*\(", None, (("material", "private-key"),), "Rust rustls_pemfile private key"),
        (r"\bPrivateKeyDer::from_pem\w*\s*\(", None, (("material", "private-key"),), "Rust PrivateKeyDer::from_pem"),
        (r"\b(?:PKey|Rsa|EcKey|Dsa)::(?:private_key_from_\w+|generate\w*)\s*\(", r"\bopenssl::", (("material", "private-key"),), "Rust openssl private key"),
        (r"\b(?:PKey|Rsa|EcKey|Dsa)::public_key_from_\w+\s*\(", r"\bopenssl::", (("material", "public-key"),), "Rust openssl public key"),
        (r"::generate_pkcs8\s*\(", None, (("material", "private-key"),), "Rust generate_pkcs8"),
        (r"\bEphemeralPrivateKey::generate\s*\(", None, (("material", "private-key"),), "Rust ring EphemeralPrivateKey::generate"),
        (r"\b(?:SigningKey|EphemeralSecret|StaticSecret|ReusableSecret|SecretKey)::(?:random|generate|random_from_rng|try_from_rng)\s*\(", None, (("material", "private-key"),), "Rust key generation"),
        (r"\bRsaPrivateKey::new\s*\(", None, (("material", "private-key"),), "Rust RsaPrivateKey::new"),
        (r"::from_pkcs8_(?:pem|der)\s*\(|\.\s*to_pkcs8_(?:pem|der)\s*\(", None, (("material", "private-key"),), "Rust PKCS#8 private key"),
        (r"::from_public_key_(?:pem|der)\s*\(|\.\s*to_public_key_(?:pem|der)\s*\(", None, (("material", "public-key"),), "Rust SPKI public key"),
    )
)


def rust_assets(nostr_lines: list[str]) -> Iterator[AssetHit]:
    t = _Text(nostr_lines)
    for pat, gate, assets, ev in _RUST_RULES:
        if gate and not gate.search(t.text):
            continue
        for m in pat.finditer(t.text):
            ln, col = t.at(m.start())
            for kind, label in assets:
                yield ln, col, kind, label, ev
            if assets[0][0] == "drbg":
                role = material_role(t.call_args(m.end() - 1 if m.group(0).endswith("(") else t.text.index("(", m.start())))
                if role:
                    yield ln, col, "material", role, ev


# --- C and C++ -------------------------------------------------------------------------------------------

_C_RULES: tuple[tuple[re.Pattern[str], tuple[tuple[str, str], ...], str], ...] = tuple(
    (re.compile(p), a, ev) for p, a, ev in (
        (r"\b(RAND_(?:priv_)?bytes(?:_ex)?|getentropy|arc4random_buf|randombytes_buf|randombytes_buf_deterministic|psa_generate_random|mbedtls_ctr_drbg_random|mbedtls_hmac_drbg_random|wc_RNG_GenerateBlock|gnutls_rnd|gcry_randomize|BCryptGenRandom|OQS_randombytes|botan_rng_get)\s*\(", (("drbg", "CSPRNG"),), "C"),
        (r"\b(SSL_CTX_new(?:_ex)?|SSL_connect|SSL_accept|wolfSSL_CTX_new|wolfSSL_connect|wolfSSL_accept|mbedtls_ssl_setup|gnutls_init)\s*\(", (("protocol", "TLS"),), "C"),
        (r"\b(PEM_read_(?:bio_)?X509(?:_AUX|_REQ|_CRL)?|PEM_write_(?:bio_)?X509(?:_AUX|_REQ|_CRL)?|d2i_X509(?:_bio|_fp|_REQ|_CRL)?|i2d_X509(?:_bio|_fp|_REQ|_CRL)?|X509_sign|SSL_CTX_use_certificate_(?:chain_)?file|SSL_use_certificate_(?:chain_)?file|SSL_CTX_load_verify_(?:locations|file)|mbedtls_x509_crt_parse(?:_file|_der|_path)?|wolfSSL_CTX_use_certificate(?:_chain)?_(?:file|buffer)|wolfSSL_CTX_load_verify_(?:locations|buffer))\s*\(", (("certificate", "X.509"),), "C"),
        (r"\b(PEM_(?:read|write)_(?:bio_)?(?:PrivateKey|RSAPrivateKey|ECPrivateKey|PKCS8PrivateKey)|d2i_(?:Auto)?PrivateKey(?:_bio|_fp)?|i2d_PrivateKey(?:_bio|_fp)?|SSL_CTX_use_PrivateKey_file|SSL_use_PrivateKey_file|mbedtls_pk_parse_key(?:file)?|wolfSSL_CTX_use_PrivateKey_(?:file|buffer)|EVP_PKEY_Q_keygen|EVP_PKEY_keygen|EVP_PKEY_generate|EVP_RSA_gen|EVP_EC_gen|RSA_generate_key(?:_ex)?|EC_KEY_generate_key|DSA_generate_key|DH_generate_key|crypto_(?:box|sign|kx)_keypair|wc_MakeRsaKey|wc_ecc_make_key(?:_ex)?|wc_ed25519_make_key|wc_curve25519_make_key|mbedtls_rsa_gen_key|mbedtls_ecp_gen_key)\s*\(", (("material", "private-key"),), "C"),
        (r"\b(PEM_(?:read|write)_(?:bio_)?(?:PUBKEY|RSAPublicKey|RSA_PUBKEY)|d2i_PUBKEY(?:_bio|_fp)?|i2d_PUBKEY(?:_bio|_fp)?|mbedtls_pk_parse_public_key(?:file)?)\s*\(", (("material", "public-key"),), "C"),
        (r"\b(EVP_PKEY_derive|ECDH_compute_key|DH_compute_key|crypto_scalarmult|wc_ecc_shared_secret|wc_curve25519_shared_secret)\s*\(", (("material", "shared-secret"),), "C"),
    )
)
_C_DECL = re.compile(r"^\s*(?:extern\b|static\b|const\b|OPENSSL_EXPORT\b|unsigned\b|void\b|int\b|size_t\b|struct\b)[\w\s*]*$")


def c_assets(nostr_lines: list[str]) -> Iterator[AssetHit]:
    t = _Text(nostr_lines)
    for pat, assets, _ in _C_RULES:
        for m in pat.finditer(t.text):
            ln, col = t.at(m.start())
            head = nostr_lines[ln - 1][:col]
            if head.strip() and "=" not in head and "(" not in head and _C_DECL.match(head):
                continue  # a declaration or a definition with the same name
            for kind, label in assets:
                yield ln, col, kind, label, f"C {m.group(1)}"
            if assets[0][0] == "drbg":
                role = material_role(t.call_args(t.text.index("(", m.start())))
                if role:
                    yield ln, col, "material", role, f"C {m.group(1)}"


# --- Python (called from the AST scanner) ----------------------------------------------------------------

_PY_DRAW = frozenset({
    "os.urandom", "os.getrandom", "secrets.token_bytes", "secrets.token_hex", "secrets.token_urlsafe", "secrets.randbelow",
    "secrets.randbits", "secrets.choice", "ssl.RAND_bytes", "nacl.utils.random", "Crypto.Random.get_random_bytes",
    "Cryptodome.Random.get_random_bytes", "Crypto.Random.new", "Cryptodome.Random.new", "bcrypt.gensalt",
    "cryptography.x509.random_serial_number", "pyotp.random_base32", "pyotp.random_hex",
})
_PY_PRIVATE_GEN = re.compile(
    r"^cryptography\..*\.(?:generate_private_key|(?:Ed25519|Ed448|X25519|X448|MLKEM\d+|MLDSA\d+)PrivateKey\.generate)$"
    r"|^(?:Crypto|Cryptodome)\.PublicKey\.(?:RSA|DSA|ECC|ElGamal)\.generate$|^rsa\.(?:key\.)?newkeys$"
    r"|^paramiko\.(?:RSAKey|ECDSAKey|DSSKey)\.generate$|^ecdsa\.(?:keys\.)?SigningKey\.generate$"
    r"|^nacl\.(?:signing\.SigningKey|public\.PrivateKey)\.generate$|^joserfc\.(?:jwk\.)?(?:RSAKey|ECKey|OKPKey)\.generate_key$"
)
_PY_KEY_IO = re.compile(
    r"\.serialization\.(?:\w+\.)?load_(?:pem|der|ssh)_(private|public)_key$"
    r"|^(?:Crypto|Cryptodome)\.PublicKey\.(?:RSA|DSA|ECC)\.(?:import_key|importKey|construct)$"
    r"|^rsa\.(?:key\.)?(Private|Public)Key\.load_pkcs1(?:_openssl_\w+)?$|^paramiko\.\w+Key\.from_(private)_key(?:_file)?$|^ecdsa\.(?:keys\.)?SigningKey\.from_(?:pem|der|string)$"
    r"|^OpenSSL\.crypto\.(?:load|dump)_(private|public)key$|^jwt\.algorithms\.\w+\.(?:from|to)_jwk$"
)
_PY_CERT = re.compile(
    r"^cryptography\.x509\.(?:CertificateBuilder|CertificateSigningRequestBuilder|CertificateRevocationListBuilder)$"
    r"|^cryptography\.x509\.load_(?:pem|der)_x509_(?:certificates?|csr|crl)$"
    r"|^OpenSSL\.crypto\.(?:load|dump)_certificate(?:_request)?$|^ssl\.(?:PEM_cert_to_DER_cert|DER_cert_to_PEM_cert|get_server_certificate)$"
)
_PY_TLS = frozenset({
    "ssl.SSLContext", "ssl.create_default_context", "ssl._create_unverified_context", "ssl._create_default_https_context",
    "ssl.wrap_socket", "truststore.SSLContext", "OpenSSL.SSL.Context", "OpenSSL.SSL.Connection",
})


def python_assets(full: str, method: str, keywords: set[str], n_args: int, target: str, mods: set[str], receiver: str) -> Iterator[tuple[str, str, str]]:
    """(kind, label, evidence) for one call: full = resolved dotted name, method = last attribute."""
    if full in _PY_DRAW or full.startswith("random.SystemRandom"):
        yield "drbg", "CSPRNG", f"Python {full}"
        role = "salt" if full == "bcrypt.gensalt" else (material_role(target) if full not in ("secrets.choice", "secrets.randbelow") else None)
        if role:
            yield "material", role, f"Python {full}"
    if full in _PY_TLS:
        yield "protocol", "TLS", f"Python {full}"
    if full == "paramiko.Transport":
        yield "protocol", "SSH", "Python paramiko.Transport"
    if _PY_PRIVATE_GEN.search(full):
        yield "material", "private-key", f"Python {full}"
    m = _PY_KEY_IO.search(full)
    if m:
        yield "material", next((g.lower() for g in m.groups() if g), "private") + "-key", f"Python {full}"
    roots = {x.split(".")[0] for x in mods}
    if "ecdsa" in roots and method in ("generate_sharedsecret_bytes", "generate_sharedsecret"):
        yield "material", "shared-secret", f"Python ecdsa {method}"
    if "rsa" in roots and method == "save_pkcs1" or "paramiko" in roots and method in ("write_private_key_file", "write_private_key"):
        yield "material", "private-key", f"Python {method}"
    if _PY_CERT.search(full):
        yield "certificate", "X.509", f"Python {full}"
    if "ssl" in mods and re.search(r"(?i)ssl|ctx|context", receiver):
        if method in ("wrap_socket", "wrap_bio") and full not in _PY_TLS:
            yield "protocol", "TLS", f"Python SSLContext.{method}"
        elif method == "load_cert_chain":
            yield "certificate", "X.509", "Python SSLContext.load_cert_chain"
            yield "material", "private-key", "Python SSLContext.load_cert_chain"
        elif method == "load_verify_locations":
            yield "certificate", "X.509", "Python SSLContext.load_verify_locations"
    if roots & {"cryptography", "Crypto", "Cryptodome"}:
        if method in ("private_bytes", "public_bytes", "private_bytes_raw", "public_bytes_raw", "export_key", "exportKey"):
            if re.search(r"(?i)cert|csr|crl", receiver):
                yield "certificate", "X.509", f"Python Certificate.{method}"
            else:
                yield "material", "private-key" if "private" in method else ("public-key" if "public" in method else "key"), f"Python {method}"
        elif method == "exchange" and n_args:
            yield "material", "shared-secret", "Python private_key.exchange"
        elif method == "encrypt_and_digest":
            yield "material", "tag", "Python encrypt_and_digest"
