"""v0.7 asset and name-flow rules: every rule has one positive and one negative case, written for this file."""
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pqc_inventory.cbom import build_cyclonedx_cbom
from pqc_inventory.scanners import is_test_path, scan_repository


def scan(files: dict[str, str]) -> list[tuple[str, str, str]]:
    """(file:line, surface, canonical name) of everything found in a throwaway folder."""
    with tempfile.TemporaryDirectory() as d:
        root = Path(d) / "app"
        for name, text in files.items():
            p = root / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
        return [(f.location.partition("/")[2], f.surface, f.spec.canonical) for f in scan_repository(root, assets=True)]


def assets(files: dict[str, str]) -> set[tuple[str, str, str]]:
    return {(loc, s.removeprefix("asset-"), n) for loc, s, n in scan(files) if s.startswith("asset-")}


def names(files: dict[str, str]) -> set[tuple[str, str]]:
    return {(loc, n) for loc, s, n in scan(files) if not s.startswith("asset-")}


class RandomDraws(unittest.TestCase):
    def test_python(self):
        src = "import os, uuid\nnonce = os.urandom(12)\ntoken = os.urandom(32)\nname = uuid.uuid4()\n"
        self.assertEqual(assets({"a.py": src}), {("a.py:2", "drbg", "CSPRNG"), ("a.py:2", "material", "nonce"), ("a.py:3", "drbg", "CSPRNG")})

    def test_go(self):
        self.assertEqual(assets({"a.go": 'package a\nimport "crypto/rand"\nfunc f() { rand.Read(salt) }\n'}), {("a.go:3", "drbg", "CSPRNG"), ("a.go:3", "material", "salt")})
        self.assertEqual(assets({"a.go": 'package a\nimport "math/rand"\nfunc f() { rand.Read(salt) }\n'}), set())

    def test_javascript(self):
        self.assertEqual(assets({"a.js": "import { randomBytes } from 'crypto';\nconst iv = randomBytes(12);\n"}), {("a.js:2", "drbg", "CSPRNG"), ("a.js:2", "material", "initialization-vector")})
        self.assertEqual(assets({"a.js": "import { randomBytes } from './dice';\nconst iv = randomBytes(12);\n"}), set())

    def test_java(self):
        src = "import java.security.SecureRandom;\nclass A { void f() { SecureRandom r = new SecureRandom();\n r.nextBytes(salt); } }\n"
        self.assertEqual(assets({"A.java": src}), {("A.java:3", "drbg", "CSPRNG"), ("A.java:3", "material", "salt")})
        self.assertEqual(assets({"A.java": src.replace("java.security.SecureRandom", "java.util.Random").replace("SecureRandom", "Random")}), set())

    def test_rust(self):
        self.assertEqual(assets({"a.rs": "fn f() {\n getrandom::fill(&mut nonce).unwrap();\n}\n"}), {("a.rs:2", "drbg", "CSPRNG"), ("a.rs:2", "material", "nonce")})
        self.assertEqual(assets({"a.rs": "fn f() {\n buf.fill(&mut nonce);\n}\n"}), set())

    def test_c(self):
        self.assertEqual(assets({"a.c": "#include <openssl/rand.h>\nvoid f(void) {\n  RAND_bytes(iv, 16);\n}\n"}), {("a.c:3", "drbg", "CSPRNG"), ("a.c:3", "material", "initialization-vector")})
        self.assertEqual(assets({"a.h": "int RAND_bytes(unsigned char *buf, int num);\n"}), set())


class CertificatesProtocolsAndKeys(unittest.TestCase):
    def test_python_tls(self):
        src = "import ssl\nctx = ssl.create_default_context()\nctx.load_cert_chain(c, k)\nctx.set_alpn_protocols(['h2'])\n"
        self.assertEqual(assets({"a.py": src}), {("a.py:2", "protocol", "TLS"), ("a.py:3", "certificate", "X.509"), ("a.py:3", "material", "private-key")})

    def test_python_keys(self):
        src = "from cryptography.hazmat.primitives.asymmetric import ec\nk = ec.generate_private_key(ec.SECP256R1())\ns = k.exchange(ec.ECDH(), peer)\n"
        self.assertEqual(assets({"a.py": src}), {("a.py:2", "material", "private-key"), ("a.py:3", "material", "shared-secret")})
        self.assertEqual(assets({"a.py": "import market\ns = market.exchange(a, b)\n"}), set())

    def test_go_tls(self):
        src = 'package a\nimport "crypto/tls"\nfunc f() *tls.Config {\n return &tls.Config{MinVersion: tls.VersionTLS12}\n}\n'
        self.assertEqual(assets({"a.go": src}), {("a.go:4", "protocol", "TLS")})

    def test_go_x509(self):
        src = 'package a\nimport "crypto/x509"\nfunc f() {\n x509.ParseCertificate(b)\n x509.ParsePKCS8PrivateKey(b)\n x509.NewCertPool()\n}\n'
        self.assertEqual(assets({"a.go": src}), {("a.go:4", "certificate", "X.509"), ("a.go:5", "material", "private-key")})

    def test_javascript_server(self):
        self.assertEqual(assets({"a.js": "import https from 'https';\nhttps.createServer({ key, cert }, app);\n"}), {("a.js:2", "protocol", "TLS"), ("a.js:2", "certificate", "X.509"), ("a.js:2", "material", "private-key")})
        self.assertEqual(assets({"a.js": "import http from 'http';\nhttp.createServer({ key, cert }, app);\n"}), set())

    def test_java_keys(self):
        src = "import java.security.*;\nclass A { void f() {\n KeyPair p = g.generateKeyPair();\n byte[] b = p.getPublic().getEncoded();\n} }\n"
        self.assertEqual(assets({"A.java": src}), {("A.java:3", "material", "private-key"), ("A.java:4", "material", "public-key")})
        self.assertEqual(assets({"A.java": "class A { byte[] f(Row r) { return r.getPublic().getEncoded(); } }\n"}), set())

    def test_rust_tls(self):
        src = "use rustls::ClientConfig;\nfn f() {\n let c = ClientConfig::builder().with_root_certificates(r);\n}\n"
        self.assertEqual(assets({"a.rs": src}), {("a.rs:3", "protocol", "TLS")})
        self.assertEqual(assets({"a.rs": src.replace("rustls::", "kafka::")}), set())

    def test_cbom_types(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "a.py").write_text("import ssl\nctx = ssl.create_default_context()\nctx.load_cert_chain(c, k)\n", encoding="utf-8")
            found = scan_repository(Path(d), assets=True)
            self.assertEqual(scan_repository(Path(d)), [])  # callers of the function get algorithms unless they ask
        got = {c["cryptoProperties"]["assetType"]: c["cryptoProperties"] for c in build_cyclonedx_cbom(found)["components"] if "cryptoProperties" in c}
        self.assertEqual(got["protocol"]["protocolProperties"], {"type": "tls"})
        self.assertEqual(got["related-crypto-material"]["relatedCryptoMaterialProperties"], {"type": "private-key"})
        self.assertNotIn("algorithmProperties", got["certificate"])


class NamesThatReachACall(unittest.TestCase):
    """A name is reported where it is written, and only if a call that takes such a name receives it."""

    def test_python_constant(self):
        src = "import hashlib\nDIGEST = 'md5'\nLABEL = 'sha1'\ndef f(b):\n    return hashlib.new(DIGEST, b)\n"
        self.assertEqual({n for n in names({"a.py": src}) if n[0] != "a.py:5"}, {("a.py:2", "MD5")})

    def test_python_default_and_caller(self):
        src = "import hashlib\ndef f(b, alg='sha1'):\n    return hashlib.new(alg, b)\nf(b'', 'md5')\nprint('sha256')\n"
        self.assertEqual({n for n in names({"a.py": src}) if n[0] != "a.py:3"}, {("a.py:2", "SHA-1"), ("a.py:4", "MD5")})

    def test_comparison_is_not_a_value(self):
        src = "import hashlib\ndef f(b, alg):\n    if alg == 'md5':\n        raise ValueError('md5')\n    return hashlib.new(alg, b)\n"
        self.assertEqual({n for n in names({"a.py": src}) if n[0] != "a.py:5"}, set())

    def test_java_field_and_enum(self):
        src = 'import java.security.MessageDigest;\nenum P {\n OLD("MD5"), NEW("SHA-256");\n final String alg;\n P(String alg) { this.alg = alg; }\n byte[] h(byte[] b) throws Exception { return MessageDigest.getInstance(alg).digest(b); }\n}\n'
        self.assertEqual({n for n in names({"P.java": src}) if n[0] == "P.java:3"}, {("P.java:3", "MD5"), ("P.java:3", "SHA-256")})
        self.assertEqual(names({"P.java": 'enum P {\n OLD("MD5"), NEW("SHA-256");\n final String alg;\n P(String alg) { this.alg = alg; }\n}\n'}), set())

    def test_c_macro_and_pointer(self):
        src = "#include <openssl/evp.h>\n#define OLD_MD EVP_md5\nstatic const EVP_MD *(*fn)(void) = EVP_sha1;\n"
        self.assertEqual(names({"a.c": src}), {("a.c:2", "MD5"), ("a.c:3", "SHA-1")})
        self.assertEqual(names({"a.c": "#include <openssl/evp.h>\n#ifdef EVP_md5\n#endif\n#define EVP_md5 my_EVP_md5\n"}), set())

    def test_c_name_argument(self):
        src = '#include <openssl/evp.h>\nstatic const char *name = "SHA1";\nstatic const char *title = "MD5";\nvoid f(void) { EVP_MD_fetch(NULL, name, NULL); }\n'
        self.assertEqual({n for n in names({"a.c": src}) if n[0] != "a.c:4"}, {("a.c:2", "SHA-1")})

    def test_settings_file(self):
        code = "import json, hashlib\ncfg = json.load(open('conf.json'))\nh = hashlib.new(cfg['digest'], b'')\n"
        self.assertIn(("conf.json:2", "MD5"), names({"a.py": code, "conf.json": '{\n "digest": "md5",\n "title": "sha1"\n}\n'}))
        self.assertNotIn(("conf.json:3", "SHA-1"), names({"a.py": code, "conf.json": '{\n "digest": "md5",\n "title": "sha1"\n}\n'}))
        self.assertEqual(names({"a.py": "import json\ncfg = json.load(open('conf.json'))\nprint(cfg['digest'])\n", "conf.json": '{\n "digest": "md5"\n}\n'}), set())

    def test_helper_in_another_file(self):
        helper = "import hashlib\ndef checksum(b, alg):\n    return hashlib.new(alg, b)\n"
        self.assertIn(("b.py:2", "MD5"), names({"helper.py": helper, "b.py": "from helper import checksum\nchecksum(b'', 'md5')\n"}))
        self.assertEqual({n for n in names({"helper.py": helper, "b.py": "from other import checksum\nchecksum(b'', 'md5')\n"}) if n[0].startswith("b.py")}, set())


class CallShapes(unittest.TestCase):
    def test_literal_on_the_next_line(self):
        self.assertIn(("a.js:2", "AES-256-GCM"), names({"a.js": "import crypto from 'crypto';\nconst c = crypto.createCipheriv(\n  'aes-256-gcm',\n  k, iv);\n"}))
        self.assertEqual(names({"a.js": "import crypto from 'crypto';\nlog(\n  'aes-256-gcm',\n);\n"}), set())

    def test_go_two_calls_on_one_line(self):
        src = 'package a\nimport "crypto/sha256"\nfunc f() bool { return sha256.Sum256(a) == sha256.Sum256(b) }\n'
        self.assertEqual([n for _, _, n in scan({"a.go": src})], ["SHA-256", "SHA-256"])
        self.assertEqual([n for _, _, n in scan({"a.go": src.replace(" == sha256.Sum256(b)", "")})], ["SHA-256"])

    def test_go_type_reference(self):
        src = 'package a\nimport ("crypto/rsa"; "crypto/rand")\nfunc f(k *rsa.PublicKey) {}\nfunc g() { rsa.GenerateKey(rand.Reader, 2048) }\n'
        self.assertNotIn(("a.go:3", "RSA"), names({"a.go": src}))
        self.assertEqual(names({"a.go": src.rsplit("func g", 1)[0]}), {("a.go:3", "RSA")})

    def test_go_dot_import(self):
        self.assertEqual(names({"a.go": 'package a\nimport . "crypto/md5"\nfunc f() { Sum(b) }\n'}), {("a.go:3", "MD5")})
        self.assertEqual(names({"a.go": 'package a\nimport . "crypto/md5"\nfunc Sum(b []byte) {}\nfunc f() { Sum(b) }\n'}), set())

    def test_rust_calls_not_imports(self):
        src = "use sha2::{Digest, Sha512};\nfn a() {\n let x = Sha512::digest(b);\n}\nfn b() {\n let y = Sha512::digest(c);\n}\n"
        self.assertEqual(names({"a.rs": src}), {("a.rs:3", "SHA-512"), ("a.rs:6", "SHA-512")})

    def test_jsonwebtoken_default(self):
        self.assertEqual(names({"a.js": "import jwt from 'jsonwebtoken';\njwt.sign({ a: 1 }, JWT_SECRET);\n"}), {("a.js:2", "HMAC")})
        self.assertEqual(names({"a.js": "import jwt from 'jsonwebtoken';\njwt.verify(t, publicKey);\n"}), set())

    def test_sizes(self):
        self.assertEqual(names({"a.go": 'package a\nimport "crypto/sha512"\nfunc f() { sha512.New384() }\n'}), {("a.go:3", "SHA-384")})
        self.assertEqual(names({"a.js": "import crypto from 'crypto';\ncrypto.createCipheriv('aes-192-cbc', k, iv);\n"}), {("a.js:2", "AES-192")})


class TestCode(unittest.TestCase):
    def test_paths(self):
        for p in ("tests/a.py", "pkg/a_test.go", "src/a.test.ts", "src/test/java/ATest.java"):
            self.assertTrue(is_test_path(p), p)
        for p in ("src/latest/a.py", "contest.go", "src/attest.ts", "Testament.java"):
            self.assertFalse(is_test_path(p), p)

    def test_marked_not_skipped(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "tests").mkdir()
            for rel in ("tests/a.py", "b.py"):
                (Path(d) / rel).write_text("import hashlib\nhashlib.md5(b'')\n", encoding="utf-8")
            (Path(d) / "c.rs").write_text("use md5::Md5;\nfn f() { Md5::digest(b); }\n#[cfg(test)]\nmod t {\n fn g() { md5::Md5::digest(b); }\n}\n", encoding="utf-8")
            marks = {f.location.partition("/")[2]: f.metadata.get("test_code") for f in scan_repository(Path(d))}
        self.assertEqual(marks, {"tests/a.py:2": "true", "b.py:2": None, "c.rs:2": None, "c.rs:5": "true"})


if __name__ == "__main__":
    unittest.main()
