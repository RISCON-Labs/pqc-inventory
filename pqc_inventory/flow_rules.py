"""Algorithm names that reach a crypto call through a constant, a default value or a settings file (added in v0.7).

`hashlib.new(cfg.digest)` names no algorithm; the name is written somewhere else. For each call that takes an
algorithm name and receives something other than a literal, this module walks back by name inside the file:
assignments, default values, struct and keyword arguments, function parameters and their call sites, return values.
A string is reported only when it sits on that walk AND is, as a whole, a name that this call accepts.
A string that merely looks like an algorithm name is never reported on its own.

Two steps leave the file, both one hop only:
  - a function whose parameter reaches the call is followed to its call sites in files that use that module;
  - a settings file named in the source is read, and a value counts when its key also appears in the source.
"""
from __future__ import annotations

from bisect import bisect_right
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
import io
import json
from pathlib import Path
import re
import tokenize

from .lang_scanners import (
    CryptoFinding,
    _emit,
    _parse_jca_transform,
    _parse_jwe_or_jws_alg,
    expand_tls_cipher_suite,
    expand_tls_group,
    ssh_tokens,
    strip_comments_and_mask_strings,
)
from .library_rules import HPKE_IDS, expand_tink_template
from .safety import is_forbidden_file

MAX_SOURCE = 400_000
MAX_NAMES = 60

# --- What each kind of call accepts --------------------------------------------------------------------

_DIGEST = re.compile(r"(?i)(?:md[245]|sha-?1|sha-?(?:224|256|384|512)(?:[-/_](?:224|256))?|sha2-(?:224|256|384|512)|sha3[-_](?:224|256|384|512)|shake[-_]?(?:128|256)|blake2[bs](?:-?\d{3})?|blake3)")
_CIPHER = re.compile(r"(?i)(?:id-)?(?:aes-?(?:128|192|256)(?:-(?:ecb|cbc|ctr|gcm|ccm|cfb\d*|ofb|xts|siv|ocb|wrap)[\w-]*)?|des(?:-ede3?|3)?(?:-(?:ecb|cbc|cfb\d*|ofb))?|(?:bf|blowfish|rc2)(?:-(?:ecb|cbc|cfb\d*|ofb))?|rc4(?:-40)?|chacha20(?:-poly1305)?)")
_KEY = re.compile(r"(?i)(?:rsa(?:-pss)?|ec|dsa|dh|x25519|x448|ed25519|ed448|ml-?kem-?(?:512|768|1024)|kyber-?(?:512|768|1024)|ml-?dsa-?(?:44|65|87)|dilithium[235]|slh-?dsa[\w-]+|sphincs\+?[\w-]+|falcon[\w-]*\d+|x25519mlkem768|secp256r1mlkem768|secp384r1mlkem1024|hqc-?\d+|bike-?l\d|frodokem[\w-]+|classic-mceliece-\w+)")
_KDF_MAC = re.compile(r"(?i)(?:hkdf|pbkdf2|scrypt|argon2(?:id|i|d)?|hmac)")
_JOSE = re.compile(r"(?:[HRPE]S(?:256|384|512)|ES256K|EdDSA|none|RSA-OAEP(?:-256)?|RSA1_5|ECDH-ES(?:\+A\d+KW)?|A(?:128|192|256)(?:GCM|KW|GCMKW|CBC-HS\d+))")


def _by(pat: re.Pattern[str]) -> Callable[[str], list[str]]:
    return lambda s: [s] if pat.fullmatch(s) else []


def _groups(s: str) -> list[str]:
    parts = [p.strip().lstrip("*?+") for p in re.split(r"[:/]", s) if p.strip()]
    toks = [expand_tls_group(p) for p in parts]
    return [t for t in toks if t] if parts and all(toks) else []


def _suites(s: str) -> list[str]:
    return list(expand_tls_cipher_suite(s)) if re.fullmatch(r"TLS_[A-Z0-9_]+", s) else []


def _hpke(what: str) -> Callable[[str], list[str]]:
    def f(s: str) -> list[str]:
        return list(HPKE_IDS[what].get(int(s, 0), ())) if re.fullmatch(r"0[xX][0-9a-fA-F]+|[1-9]\d*", s) else []
    return f


def _jca(cls: str) -> Callable[[str], list[str]]:
    def f(s: str) -> list[str]:
        return [t for t, _ in _parse_jca_transform(s, api_cls=cls)] if re.fullmatch(r"[A-Za-z][\w./+-]{1,60}", s) else []
    return f


ACCEPTS: dict[str, Callable[[str], list[str]]] = {
    "digest": _by(_DIGEST), "cipher": _by(_CIPHER), "key": _by(_KEY), "kdf": _by(_KDF_MAC),
    "jose": lambda s: [t for _, t in _parse_jwe_or_jws_alg(s)] if _JOSE.fullmatch(s) else [],
    "groups": _groups, "suite": _suites,
    "ssh": ssh_tokens,
    "tink": lambda s: expand_tink_template(s) if re.fullmatch(r"[A-Z][A-Z0-9_]{5,}", s) else [],
    "hpke-KEM": _hpke("KEM"), "hpke-KDF": _hpke("KDF"), "hpke-AEAD": _hpke("AEAD"),
}

# --- Calls that take an algorithm name: (pattern up to and including "(", argument index, keyword, kind) ---

Sink = tuple[re.Pattern[str], int, str, str]


def _s(pat: str, idx: int, kind: str, kw: str = "") -> Sink:
    return re.compile(pat + r"\s*\("), idx, kw, kind


_JCA_CLASSES = "Cipher|KeyPairGenerator|KeyGenerator|Signature|MessageDigest|Mac|KeyAgreement|SecretKeyFactory|KEM|KDF|KeyFactory"
SINKS: dict[str, tuple[Sink, ...]] = {
    "python": (
        _s(r"\bhashlib\.new", 0, "digest", "name"), _s(r"\bhashlib\.pbkdf2_hmac", 0, "digest", "hash_name"),
        _s(r"\bhmac\.(?:new|digest)", 2, "digest", "digestmod"), _s(r"\bgetattr\s*\(\s*hashlib\s*,", -1, "digest"),
        _s(r"\bjwt\.encode", 2, "jose", "algorithm"), _s(r"\bjwt\.decode", 2, "jose", "algorithms"),
        _s(r"\bjws\.(?:sign|verify)", 3, "jose", "algorithm"), _s(r"\boqs\.(?:KeyEncapsulation|Signature)", 0, "key"),
    ),
    "c": (
        _s(r"\bEVP_get_digestbyname", 0, "digest"), _s(r"\bEVP_MD_fetch", 1, "digest"), _s(r"\bmbedtls_md_info_from_string", 0, "digest"),
        _s(r"\bEVP_get_cipherbyname", 0, "cipher"), _s(r"\bEVP_CIPHER_fetch", 1, "cipher"),
        _s(r"\bEVP_PKEY_Q_keygen", 2, "key"), _s(r"\bEVP_PKEY_CTX_new_from_name", 1, "key"), _s(r"\bEVP_(?:KEM|SIGNATURE|KEYMGMT)_fetch", 1, "key"),
        _s(r"\bOQS_(?:KEM|SIG)_new", 0, "key"), _s(r"\bEVP_(?:KDF|MAC)_fetch", 1, "kdf"),
        _s(r"\b(?:wolf)?SSL_(?:CTX_)?set1_(?:groups|curves)_list", 1, "groups"),
    ),
    "java": (
        *(_s(rf"\b{c}\s*\.\s*getInstance", 0, f"jca-{c}") for c in _JCA_CLASSES.split("|")),
        _s(r"\bJwts\s*\.\s*(?:SIG|KEY|ENC)\s*\.\s*get\s*\(\s*\)\s*\.\s*forKey", 0, "jose"), _s(r"\bSignatureAlgorithm\s*\.\s*(?:forName|valueOf)", 0, "jose"),
        _s(r"\bJWSAlgorithm\s*\.\s*parse", 0, "jose"), _s(r"\bKeyTemplates\s*\.\s*get", 0, "tink"),
    ),
    "go": (
        _s(r"\bhpke\.NewKEM", 0, "hpke-KEM"), _s(r"\bhpke\.NewKDF", 0, "hpke-KDF"), _s(r"\bhpke\.NewAEAD", 0, "hpke-AEAD"),
        _s(r"\bschemes\.ByName", 0, "key"), _s(r"\bjwt\.GetSigningMethod", 0, "jose"), _s(r"\bjose\.SignatureAlgorithm", 0, "jose"),
    ),
    "js": (
        _s(r"\bcreateHash", 0, "digest"), _s(r"\bcreateHmac", 0, "digest"), _s(r"\bcreate(?:Cipheriv|Decipheriv)", 0, "cipher"),
        _s(r"\bgenerateKeyPair(?:Sync)?", 0, "key"),
    ),
}
for _c in _JCA_CLASSES.split("|"):
    ACCEPTS[f"jca-{_c}"] = _jca(_c)

_OTHER_SINK = re.compile(r"\bgetattr\s*\(\s*(?:hashlib|[\w.]*_key_templates)\b|x/crypto/ssh|CipherSuites\s*\(\s*\)|\bhashlib\.new\b|\bjwt\.|\bgetMethod\b")
CONFIG_NAME = re.compile(r"[\w./-]*?([\w.-]+\.(?:json|ya?ml|toml|properties|conf|cfg|ini))")
_KEYWORDS = frozenset(
    "if for while switch catch return sizeof new await async yield else elif in is not and or lambda None True False null nil true false "
    "self this cls super const static final public private protected string String str int char void var let range func def function byte bytes".split()
)


@dataclass
class View:
    """One source file: comment-free text, the same text with string contents masked, and line offsets."""
    path: Path
    rel: str
    lang: str
    code: str
    nostr: str
    starts: list[int] = field(default_factory=list)
    defs: list[tuple[str, list[str], int, int]] | None = None
    word_set: set[str] | None = None

    def words(self) -> set[str]:
        if self.word_set is None:
            self.word_set = set(re.findall(r"\w+", self.nostr)) if len(self.nostr) < 40_000 else set()
        return self.word_set

    def line(self, pos: int) -> int:
        return bisect_right(self.starts, pos)

    def close(self, open_pos: int) -> int:
        depth, t = 0, self.nostr
        for i in range(open_pos, min(len(t), open_pos + 20_000)):
            if t[i] in "([{":
                depth += 1
            elif t[i] in ")]}":
                depth -= 1
                if depth == 0:
                    return i
        return -1

    def args(self, open_pos: int) -> list[tuple[int, int]]:
        """Spans of the top-level arguments of the call whose parenthesis opens at open_pos."""
        end = self.close(open_pos)
        if end < 0:
            return []
        out, depth, start = [], 0, open_pos + 1
        for i in range(open_pos + 1, end):
            ch = self.nostr[i]
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
            elif ch == "," and depth == 0:
                out.append((start, i))
                start = i + 1
        if self.nostr[start:end].strip():
            out.append((start, end))
        return out

    def rhs(self, pos: int) -> tuple[int, int]:
        """The expression that starts at pos: up to a separator, or a line end where the language ends a statement."""
        depth, t, newline_ends = 0, self.nostr, self.lang not in ("java", "c")
        for i in range(pos, min(len(t), pos + 4000)):
            ch = t[i]
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                if depth == 0:
                    return pos, i
                depth -= 1
            elif depth == 0 and (ch in ";," or (ch == "\n" and newline_ends and t[pos:i].strip())):
                return pos, i
        return pos, min(len(t), pos + 4000)

    def literals(self, a: int, b: int) -> Iterator[tuple[int, str]]:
        """String and integer literals in a span. A literal that is compared with something is a test, not a value."""
        for m in re.finditer(r"""(["'`])( *)\1""", self.nostr[a:b]):
            before = self.nostr[max(0, a + m.start() - 24):a + m.start()]
            after = self.nostr[a + m.end():a + m.end() + 4]
            if re.search(r"(?:[=!]=+|\bcase|\.equals(?:IgnoreCase)?\()\s*$", before) or re.match(r"\s*[=!]=", after):
                continue
            yield a + m.start(), self.code[a + m.start(2):a + m.end(2)]
        for m in re.finditer(r"(?<![\w.])(0[xX][0-9a-fA-F]+|\d+)(?![\w.])", self.nostr[a:b]):
            yield a + m.start(), m.group(1)

    def names(self, a: int, b: int) -> set[str]:
        return {n for n in re.findall(r"[A-Za-z_$][\w$]*", self.nostr[a:b]) if n not in _KEYWORDS}


def _python_views(src: str) -> tuple[str, str] | None:
    lines = src.splitlines(keepends=True)
    offs = [0]
    for ln in lines:
        offs.append(offs[-1] + len(ln))
    code, nostr = list(src), list(src)
    fresh = True
    try:
        for tk in tokenize.generate_tokens(io.StringIO(src).readline):
            a, b = offs[tk.start[0] - 1] + tk.start[1], offs[min(tk.end[0], len(lines)) - 1] + tk.end[1] if tk.end[0] <= len(lines) else len(src)
            name = tokenize.tok_name[tk.type]
            if name == "COMMENT" or (name == "STRING" and fresh):  # a string that starts a statement is documentation
                for i in range(a, b):
                    if src[i] != "\n":
                        code[i] = nostr[i] = " "
            elif name in ("STRING", "FSTRING_MIDDLE"):
                q = re.match(r"[A-Za-z]*('''|\"\"\"|'|\")", src[a:b]) if name == "STRING" else None
                lo, hi = (a + q.end(), b - len(q.group(1))) if q else (a, b)
                if q and len(q.group(1)) == 3:
                    lo, hi = a, b  # triple-quoted text is never an algorithm name
                for i in range(lo, hi):
                    if src[i] != "\n":
                        nostr[i] = " "
            if name not in ("COMMENT", "NL"):
                fresh = name in ("NEWLINE", "INDENT", "DEDENT", "ENCODING")
    except (tokenize.TokenError, IndentationError, SyntaxError, IndexError):
        return None
    return "".join(code), "".join(nostr)


def make_view(path: Path, rel: str, lang: str, src: str) -> View | None:
    if lang == "python":
        pair = _python_views(src)
        if pair is None:
            return None
        code, nostr = pair
    else:
        c, n = strip_comments_and_mask_strings(src, "cpp" if lang == "c" else lang)
        code, nostr = "\n".join(c), "\n".join(n)
    starts = [0] + [m.end() for m in re.finditer("\n", nostr)]
    return View(path, rel, lang, code, nostr, starts)


def _definitions(v: View) -> list[tuple[str, list[str], int, int]]:
    """(name, parameter names, position of the parameter list, end of the body) of every function, method and record."""
    if v.defs is not None:
        return v.defs
    pat = {
        "python": r"\bdef\s+(\w+)\s*\(", "go": r"\bfunc\s*(?:\([^)]*\)\s*)?(\w+)\s*\(",
    }.get(v.lang, r"(?<![\w.$])(\w+)\s*\(")
    v.defs = []
    for m in re.finditer(pat, v.nostr):
        name, op = m.group(1), m.end() - 1
        if name in _KEYWORDS:
            continue
        end = v.close(op)
        if end < 0:
            continue
        tail = v.nostr[end + 1:end + 200]
        body = re.match(r"\s*(?:throws\s+[\w\s,.]+)?(?::[^={;]+)?\s*(?:=>\s*)?\{", tail)
        if v.lang in ("java", "c", "js") and not body:
            continue
        params = []
        for a, b in v.args(op):
            piece = v.nostr[a:b].split("=")[0].strip()
            if v.lang in ("python", "js"):
                pm = re.match(r"[*.]*([\w$]+)", piece)
            elif v.lang == "go":
                pm = re.match(r"(\w+)", piece)
            else:
                pm = re.search(r"(\w+)\s*(?:\[\s*\])?$", piece)
            params.append(pm.group(1) if pm else "")
        if v.lang == "python":
            if params[:1] in (["self"], ["cls"]):
                params = params[1:]
            if name == "__init__":
                cls = [c.group(1) for c in re.finditer(r"^\s*class\s+(\w+)", v.nostr[:m.start()], re.M)]
                name = cls[-1] if cls else name
            nxt = re.search(r"\n(?=\S)", v.nostr[end:])
            stop = end + nxt.start() if nxt else len(v.nostr)
        else:
            br = v.nostr.find("{", end)
            stop = v.close(br) if br >= 0 else end
        v.defs.append((name, params, op, stop if stop > 0 else end))
    return v.defs


def _bound_to(v: View, n: str) -> Iterator[tuple[int, int]]:
    """Expressions that give the name n its value."""
    e = re.escape(n)
    for m in re.finditer(rf"(?<![\w$]){e}\b(?:\s*:\s*[^=,;(){{}}\n]{{1,60}}?)?(?:\s*\[\s*\])?\s*(?::=|=)(?![=>~])", v.nostr):
        yield v.rhs(m.end())
    if v.lang == "go":  # id, err := strconv.ParseUint(v, 0, 16)
        for m in re.finditer(rf"(?<![\w.,]){e}\s*,\s*(?:err|ok|_)\s*:?=(?!=)", v.nostr):
            call = re.match(r"\s*strconv\.Parse\w+\s*\(", v.nostr[m.end():])  # the base and bit size are not names
            yield v.args(m.end() + call.end() - 1)[0] if call else v.rhs(m.end())
    if v.lang in ("python", "js", "go"):
        for m in re.finditer(rf"(?<![\w$?]){e}\s*:(?![:=])\s*(?=\S)", v.nostr):
            yield v.rhs(m.end())
        for m in re.finditer(rf"""["']{e}["']\s*:\s*""", v.code):
            yield v.rhs(m.end())
        for m in re.finditer(rf"\bfor\s+[\w\s,(]*\b{e}\b[\w\s,)]*\s+(?:in|of)\s+|\bfor\s+[\w\s,]*\b{e}\s*:=\s*range\s+", v.nostr):
            yield v.rhs(m.end())
    if v.lang == "c":
        for m in re.finditer(rf"^[ \t]*#[ \t]*define[ \t]+{e}\b[ \t]+", v.nostr, re.M):
            nl = v.nostr.find("\n", m.end())
            yield m.end(), nl if nl >= 0 else len(v.nostr)
    if v.lang == "python":  # argparse: args.hash comes from add_argument("--hash", default=...)
        for m in re.finditer(rf"""\badd_argument\s*\(\s*["'][^)]*?--{re.escape(n.replace("_", "-"))}["']""", v.code):
            op = v.nostr.index("(", m.start())
            yield op, v.close(op)
    for name, _, op, stop in _definitions(v):
        if name == n:
            for r in re.finditer(r"\breturn\b", v.nostr[op:stop]):
                yield v.rhs(op + r.end())


def _call_args(v: View, fname: str, idx: int, defs_at: set[int]) -> Iterator[tuple[int, int]]:
    for m in re.finditer(rf"(?<![\w$]){re.escape(fname)}\s*\(", v.nostr):
        if m.end() - 1 not in defs_at:
            a = v.args(m.end() - 1)
            if idx < len(a):
                yield a[idx]
    em = re.search(rf"\benum\s+{re.escape(fname)}\b[^{{]*\{{", v.nostr) if v.lang == "java" else None
    if em:  # enum constants call the enum's constructor: LEGACY("MD5")
        end = v.nostr.find(";", em.end())
        for m in re.finditer(r"(?<![\w$.])[A-Z][A-Z0-9_]*\s*\(", v.nostr[em.end():end if end > 0 else em.end()]):
            a = v.args(em.end() + m.end() - 1)
            if idx < len(a):
                yield a[idx]


@dataclass
class Trace:
    """Result of walking back from one call."""
    kind: str
    sink: str
    hits: set[tuple[int, str]] = field(default_factory=set)
    params: set[tuple[str, int, str]] = field(default_factory=set)  # functions whose argument reaches the call
    names: set[str] = field(default_factory=set)
    texts: set[str] = field(default_factory=set)


def _trace(v: View, a: int, b: int, kind: str, sink: str) -> Trace:
    tr = Trace(kind, sink)
    accepts = ACCEPTS[kind]
    spans, done = [(a, b)], set()
    defs = _definitions(v)
    defs_at = {d[2] for d in defs}
    while spans and len(tr.names) < MAX_NAMES:
        span = spans.pop()
        if span in done or span[1] <= span[0]:
            continue
        done.add(span)
        for pos, text in v.literals(*span):
            if accepts(text):
                tr.hits.add((pos, text))
            else:
                tr.texts.add(text)
        for n in sorted(v.names(*span)):
            for fname, params, op, stop in defs:
                if n in params and op <= span[0] <= stop and (fname, params.index(n), n) not in tr.params:
                    i = params.index(n)
                    tr.params.add((fname, i, n))
                    spans.extend(_call_args(v, fname, i, defs_at))
            if n not in tr.names:
                tr.names.add(n)
                spans.extend(_bound_to(v, n))
    return tr


def _sinks_of(v: View) -> Iterator[tuple[int, int, str, str]]:
    """Calls whose algorithm argument is not a plain literal: (start, end, kind, call name)."""
    for pat, idx, kw, kind in SINKS.get(v.lang, ()):
        for m in pat.finditer(v.nostr):
            op, label = m.end() - 1, re.sub(r"\s+", "", m.group(0)).rstrip("(")
            args = v.args(op)
            kws = [(a, b) for a, b in args if kw and re.match(rf"\s*{kw}\s*=(?!=)", v.nostr[a:b])]
            if kws:
                a, b = kws[0]
                a = v.nostr.index("=", a) + 1
            elif 0 <= idx < len(args) and not (v.lang == "python" and re.match(r"\s*\w+\s*=(?!=)", v.nostr[args[idx][0]:args[idx][1]])):
                a, b = args[idx]
            else:
                continue
            if not re.fullmatch(r"""\s*(["'`]) *\1\s*""", v.nostr[a:b]):
                yield a, b, kind, label
    if v.lang == "python":
        for m in re.finditer(r"\bgetattr\s*\(", v.nostr):
            args = v.args(m.end() - 1)
            if len(args) >= 2:
                obj = v.nostr[args[0][0]:args[0][1]].strip()
                kind = "digest" if obj == "hashlib" else ("tink" if obj.endswith("_key_templates") else "")
                if kind:
                    yield *args[1], kind, f"getattr({obj})"
        for m in re.finditer(r"\bpartial\s*\(\s*hashlib\.new\s*,", v.nostr):
            args = v.args(v.nostr.index("(", m.start()))
            if len(args) >= 2:
                yield *args[1], "digest", "partial(hashlib.new)"
    if v.lang == "java" and re.search(r'\bgetMethod\s*\(\s*"getInstance"', v.code):
        for m in re.finditer(r"\bClass\s*\.\s*forName\s*\(", v.nostr):  # Class.forName("javax.crypto.Cipher") ... invoke(null, "RC4")
            cls = re.fullmatch(rf"(?:javax\.crypto|java\.security)\.({_JCA_CLASSES})", "".join(t for a, b in v.args(m.end() - 1)[:1] for _, t in v.literals(a, b)))
            for c in re.finditer(r"\.\s*invoke\s*\(\s*null\s*,", v.nostr) if cls else ():
                args = v.args(v.nostr.index("(", c.start()))
                if len(args) >= 2:
                    yield *args[1], f"jca-{cls.group(1)}", f"{cls.group(1)}.getInstance by reflection"
    if v.lang == "go":
        if "golang.org/x/crypto/ssh" in v.code:
            for m in re.finditer(r"\b(KeyExchanges|Ciphers|MACs|HostKeyAlgorithms|PublicKeyAuthAlgorithms)\s*(?::|=)\s*", v.nostr):
                a, b = v.rhs(m.end())
                yield a, b, "ssh", f"ssh.Config.{m.group(1)}"
        if re.search(r"\btls\.(?:Insecure)?CipherSuites\s*\(\s*\)", v.nostr):
            for m in re.finditer(r"\.Name\s*==\s*", v.nostr):
                a, b = v.rhs(m.end())
                yield a, min([b, *(i for i in [v.nostr.find("{", a)] if i > 0)]), "suite", "tls.CipherSuites"
    if v.lang == "js":
        for m in re.finditer(r"\bjwt\.(?:sign|verify)\s*\(", v.nostr):
            for a, b in v.args(m.end() - 1):
                k = re.search(r"\balgorithms?\s*:\s*", v.nostr[a:b])
                if k:
                    yield *v.rhs(a + k.end()), "jose", "jsonwebtoken algorithm"


def _config_values(text: str, suffix: str) -> Iterator[tuple[int, str, str]]:
    """(line, last key component, value) of every scalar in a JSON, YAML, TOML, INI or properties file."""
    for i, ln in enumerate(text.splitlines(), 1):
        if ln.lstrip().startswith(("#", ";", "//", "!")):
            continue
        for m in re.finditer(r"""(?:^|[{,\s])["']?([\w.-]+)["']?\s*[:=]\s*["']?([\w./:+-]+)["']?""", ln):
            yield i, m.group(1), m.group(2)


class NameFlow:
    """Collects one repository's unresolved calls while it is walked, then resolves the ones that cross a file."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.findings: list[CryptoFinding] = []
        self._seen: dict[str, set[tuple[int, str, str]]] = {}
        self._sources: list[tuple[Path, str, str]] = []
        self._open: list[tuple[View, Trace]] = []

    def _report(self, rel: str, line: int, kind: str, text: str, ev: str, how: str) -> None:
        for tok in ACCEPTS[kind](text):
            surface = "jwt" if kind == "jose" else "repo"
            _emit(self.findings, self._seen.setdefault(rel, set()), rel, line, surface, tok, ev, {"named_in": how})

    def add_source(self, path: Path, rel: str, lang: str, src: str) -> None:
        self._sources.append((path, rel, lang))
        if len(src) > MAX_SOURCE or not any(p.search(src) for p, _, _, _ in SINKS[lang]) and not _OTHER_SINK.search(src):
            return
        v = make_view(path, rel, lang, src)
        if v is None:
            return
        for a, b, kind, label in _sinks_of(v):
            tr = _trace(v, a, b, kind, label)
            for pos, text in tr.hits:
                self._report(rel, v.line(pos), kind, text, f"Name passed to {label}", "source")
            self._open.append((v, tr))

    def resolve(self) -> list[CryptoFinding]:
        self._settings_files()
        self._other_sources()
        return self.findings

    def _settings_files(self) -> None:
        for v, tr in self._open:
            strings = " ".join(t for _, t in v.literals(0, len(v.nostr))) + " " + " ".join(re.findall(r"`[^`]*`", v.code))
            words = set(re.findall(r"[\w.-]+", strings))
            for m in CONFIG_NAME.finditer(strings):
                for base in (v.path.parent, self.root):
                    p = base / m.group(0)
                    try:
                        ok = p.resolve().is_relative_to(self.root) and p.is_file() and not p.is_symlink() and not is_forbidden_file(p) and p.stat().st_size < 200_000
                    except OSError:
                        ok = False
                    if not ok:
                        continue
                    for line, key, value in _config_values(p.read_text(encoding="utf-8", errors="ignore"), p.suffix):
                        if (key in words or key.rsplit(".", 1)[-1] in words) and ACCEPTS[tr.kind](value):
                            rel = f"{self.root.name}/{p.resolve().relative_to(self.root)}"
                            self._report(rel, line, tr.kind, value, f"Setting read by {v.path.name} for {tr.sink}", "settings file")
                    break

    def _other_sources(self) -> None:
        by_lang: dict[str, list[tuple[View, Trace]]] = {}
        for v, tr in self._open:
            by_lang.setdefault(v.lang, []).append((v, tr))
        for path, rel, lang in self._sources:
            items = [(v, tr) for v, tr in by_lang.get(lang, ()) if v.path != path]
            if not items:
                continue
            try:
                src = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if len(src) > MAX_SOURCE:
                continue
            near = {id(v): path.parent == v.path.parent for v, _ in items}
            words = set(re.findall(r"\w+", src))
            other: View | None = None
            for v, tr in items:
                uses = (v.path.stem in words if v.path.stem.isidentifier() else v.path.stem in src) or (lang == "go" and near[id(v)])
                calls = [(f, i, n) for f, i, n in tr.params if uses and f in words]
                held = near[id(v)] and any(n.lower() == path.stem.lower() for n in tr.names | v.words())
                if not calls and not held:
                    continue
                other = other or make_view(path, rel, lang, src)
                if other is None:
                    break
                spans = [s for f, i, n in calls for s in [*_call_args(other, f, i, {d[2] for d in _definitions(other)})]]
                if held:
                    spans += [s for n in tr.names if n in other.nostr and len(n) > 1 for s in _bound_to(other, n)]
                for a, b in spans:
                    for pos, text in other.literals(a, b):
                        if ACCEPTS[tr.kind](text):
                            self._report(rel, other.line(pos), tr.kind, text, f"Name passed to {tr.sink} in {v.path.name}", "source")


LANG_OF: dict[str, str] = {
    ".py": "python", ".go": "go", ".java": "java",
    **dict.fromkeys((".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".mts", ".cts"), "js"),
    **dict.fromkeys((".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh"), "c"),
}
