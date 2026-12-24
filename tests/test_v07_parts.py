"""v0.7.2: algorithms inside another algorithm's name, and the SSH names that carry them."""
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pqc_inventory.cbom import build_cyclonedx_cbom
from pqc_inventory.cli import main
from pqc_inventory.composition import GROUPS, add_parts
from pqc_inventory.lang_scanners import CryptoFinding
from pqc_inventory.scanners import scan_repository
from pqc_inventory.taxonomy import resolve_algo


def finding(name: str, line: int = 1, surface: str = "repo") -> CryptoFinding:
    return CryptoFinding(surface, name, resolve_algo(name, surface=surface), f"r/a.go:{line}", "test")


def parts(name: str, groups=GROUPS, surface: str = "repo") -> set[str]:
    return {f.spec.canonical for f in add_parts([finding(name, surface=surface)], groups)[1:]}


def scan(files: dict[str, str]) -> list[CryptoFinding]:
    with tempfile.TemporaryDirectory() as d:
        for name, text in files.items():
            (Path(d) / name).write_text(text, encoding="utf-8")
        return scan_repository(Path(d))


class Parts(unittest.TestCase):
    def test_hybrid(self):
        self.assertEqual(parts("X25519MLKEM768", ("hybrid",)), {"X25519", "ML-KEM-768"})
        self.assertEqual(parts("SECP384R1MLKEM1024", ("hybrid",)), {"ECDHE-P384", "ML-KEM-1024"})
        self.assertEqual(parts("XWING", ("hybrid",)), {"X25519", "ML-KEM-768"})
        self.assertEqual(parts("ML-KEM-768"), set())
        self.assertEqual(parts("X25519"), set())

    def test_named(self):
        self.assertEqual(parts("RS256", ("named",)), {"SHA-256"})
        self.assertEqual(parts("ES384", ("named",)), {"SHA-384"})
        self.assertEqual(parts("diffie-hellman-group14-sha1", ("named",), "ssh-key"), {"SHA-1"})
        self.assertEqual(parts("ecdh-sha2-nistp521", ("named",), "ssh-key"), {"SHA-512"})  # RFC 5656 section 6.2.1
        self.assertEqual(parts("RS256", ("hybrid",)), set())
        self.assertEqual(parts("RSA-2048"), set())

    def test_implied(self):
        self.assertEqual(parts("ED25519", ("implied",)), {"SHA-512"})
        self.assertEqual(parts("PBKDF2", ("implied",)), {"HMAC"})
        self.assertEqual(parts("ED25519", ("hybrid", "named")), set())
        self.assertEqual(parts("SCRYPT"), set())

    def test_a_part_already_on_the_line_is_linked_not_repeated(self):
        fs = add_parts([finding("X25519MLKEM768"), finding("X25519"), finding("X25519", 2)], ("hybrid",))
        self.assertEqual([f.spec.canonical for f in fs], ["X25519MLKEM768", "ML-KEM-768", "X25519", "X25519"])
        self.assertEqual([f.metadata.get("part_of") for f in fs], [None, "X25519MLKEM768", "X25519MLKEM768", None])

    def test_depends_on(self):
        d = build_cyclonedx_cbom(add_parts([finding("X25519MLKEM768"), finding("AES-256-GCM")], ("hybrid",)), "t", "s")
        ref = {c["name"]: c["bom-ref"] for c in d["components"]}
        self.assertEqual(d["dependencies"][1:], [{"ref": ref["X25519MLKEM768"], "dependsOn": [ref["X25519"], ref["ML-KEM-768"]]}])
        self.assertEqual(set(d["dependencies"][0]["dependsOn"]), set(ref.values()))
        count = {p["name"][11:]: p["value"] for p in d["metadata"]["properties"]}
        self.assertEqual([count[k] for k in ("total_findings", "count_parts", "count_깨짐", "count_버팀")], ["2", "2", "0", "2"])
        self.assertEqual(len(build_cyclonedx_cbom([finding("AES-256-GCM")], "t", "s")["dependencies"]), 1)

    def test_command_line(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "a.go").write_text('package a\nimport "crypto/tls"\nvar g = []tls.CurveID{tls.X25519MLKEM768}\n', encoding="utf-8")

            def names(*flags: str) -> set[str]:
                with contextlib.redirect_stdout(io.StringIO()):
                    main(["scan", "--repo", d, "--out", f"{d}/o.json", *flags])
                return {c["name"] for c in json.loads(Path(d, "o.json").read_text(encoding="utf-8"))["components"]}
            self.assertEqual(names(), {"X25519MLKEM768", "X25519", "ML-KEM-768"})
            self.assertEqual(names("--parts", "none"), {"X25519MLKEM768"})
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                names("--parts", "everything")


class SshNames(unittest.TestCase):
    def test_every_name_on_a_line_keeps_its_digest(self):
        fs = scan({"sshd_config": "KexAlgorithms diffie-hellman-group14-sha1,diffie-hellman-group16-sha512\n"})
        self.assertEqual([f.spec.canonical for f in fs], ["DH"])
        self.assertEqual({f.spec.canonical for f in add_parts(fs, ("named",))}, {"DH", "SHA-1", "SHA-512"})

    def test_mac_digest_size(self):
        self.assertIn("SHA-512", {f.spec.canonical for f in scan({"sshd_config": "MACs hmac-sha2-512\n"})})
        self.assertNotIn("SHA-512", {f.spec.canonical for f in scan({"sshd_config": "MACs hmac-sha2-256\n"})})


class GoValueAndError(unittest.TestCase):
    SRC = 'package a\nimport ("crypto/hpke"; "strconv")\nfunc f() {\n\tv := "%s"\n\tid, err := strconv.ParseUint(v, 0, 16)\n\tkem, err := %s(uint16(id))\n}\n'

    def test_id_is_followed_and_the_bit_size_is_not_an_id(self):
        self.assertEqual([(f.spec.canonical, f.location.rsplit(":")[-1]) for f in scan({"a.go": self.SRC % ("0x0041", "hpke.NewKEM")})], [("ML-KEM-768", "4")])
        self.assertEqual(scan({"a.go": self.SRC % ("0x0041", "lookup")}), [])


if __name__ == "__main__":
    unittest.main()
