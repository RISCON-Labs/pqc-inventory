"""v0.7.3: the output follows the CycloneDX 1.6 schema, and file and line are separate fields."""
from pathlib import Path
import json
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))

from schema_check import errors

from pqc_inventory import runtime_scan, taxonomy
from pqc_inventory.asset_rules import SURFACE_TO_ASSET_TYPE, asset_spec
from pqc_inventory.cbom import build_cyclonedx_cbom, occurrence
from pqc_inventory.composition import GROUPS, add_parts
from pqc_inventory.scanners import CryptoFinding, scan_repository
from pqc_inventory.taxonomy import AlgoSpec

SCHEMA = json.loads((HERE / "schemas/bom-1.6.schema.json").read_text(encoding="utf-8"))
SOURCE = {
    "a.py": "import secrets, ssl, hashlib\nfrom cryptography.hazmat.primitives.asymmetric import ec, x25519\n"
            "ctx = ssl.create_default_context()\nk = ec.generate_private_key(ec.SECP256R1())\n"
            "s = k.exchange(ec.ECDH(), peer)\nn = secrets.token_bytes(12)\nh = hashlib.sha256(b'')\n",
    "b.go": 'package b\nimport (\n\t"crypto/tls"\n\t"crypto/x509"\n\t"crypto/rand"\n)\n'
            "var c = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}\n"
            "func f() { b := make([]byte, 32); rand.Read(b); x509.ParseCertificate(b) }\n",
}


def every_spec() -> list[AlgoSpec]:
    """All algorithm entries in the tables of the package."""
    found: dict[int, AlgoSpec] = {}

    def walk(x, depth: int = 0) -> None:
        if isinstance(x, AlgoSpec):
            found[id(x)] = x
        elif depth < 4 and isinstance(x, (dict, list, tuple)):
            for y in x.values() if isinstance(x, dict) else x:
                walk(y, depth + 1)

    for module in (taxonomy, runtime_scan):
        for name, value in vars(module).items():
            if not name.startswith("__"):
                walk(value)
    return list(found.values())


def broken(bom: dict) -> list[str]:
    return errors(json.loads(json.dumps(bom)), SCHEMA, SCHEMA)


class CycloneDxSchema(unittest.TestCase):
    def test_scan_output(self):
        with tempfile.TemporaryDirectory() as d:
            for name, text in SOURCE.items():
                (Path(d) / name).write_text(text, encoding="utf-8")
            found = add_parts(scan_repository(Path(d), assets=True), GROUPS)
        kinds = {c["cryptoProperties"]["assetType"] for c in build_cyclonedx_cbom(found)["components"]}
        self.assertEqual(kinds, {"algorithm", "protocol", "certificate", "related-crypto-material"})
        self.assertEqual(broken(build_cyclonedx_cbom(found)), [])

    def test_every_algorithm_on_every_surface(self):
        specs = every_spec()
        self.assertGreater(len(specs), 100)
        surfaces = ["repo", "jwt", "tls-kex", "tls-cipher", "tls-cert", "cert", "ssh-key", "dkim", "dnssec", "runtime-lib"]
        found = [CryptoFinding(surfaces[i % len(surfaces)], s.canonical, s, "r/a.go:3", "test") for i, s in enumerate(specs)]
        found += [CryptoFinding("repo", s.canonical, s, "r/a.go:3", "test") for s in specs]
        self.assertEqual(broken(build_cyclonedx_cbom(found)), [])

    def test_a_protocol_outside_the_list_is_other(self):
        self.assertEqual(set(SURFACE_TO_ASSET_TYPE), {"asset-drbg", "asset-protocol", "asset-certificate", "asset-material"})
        bom = build_cyclonedx_cbom([CryptoFinding("asset-protocol", "OTR", asset_spec("protocol", "OTR"), "r/a.go:3", "test")])
        self.assertEqual(bom["components"][0]["cryptoProperties"]["protocolProperties"], {"type": "other"})
        self.assertEqual(broken(bom), [])

    def test_the_check_sees_the_three_old_mistakes(self):
        bom = build_cyclonedx_cbom([CryptoFinding("repo", "X25519", taxonomy.resolve_algo("X25519", surface="repo"), "r/a.go:3", "test")])
        self.assertEqual(broken(bom), [])
        algorithm = bom["components"][0]["cryptoProperties"]["algorithmProperties"]
        tool = bom["metadata"]["tools"]["components"][0]
        for place, key, value in ((algorithm, "nistQuantumSecurityCategory", 0), (algorithm, "primitive", "kex"), (tool, "vendor", "x")):
            before = dict(place)
            place[key] = value
            self.assertTrue(broken(bom), key)
            place.clear()
            place.update(before)
        self.assertEqual(broken(bom), [])


class Location(unittest.TestCase):
    def test_file_and_line(self):
        self.assertEqual(occurrence("repo", "r/a b:c.py:12"), {"location": "r/a b:c.py", "line": 12})
        self.assertEqual(occurrence("cert", "r/ca.pem:1"), {"location": "r/ca.pem", "line": 1})

    def test_an_address_is_not_a_line(self):
        self.assertEqual(occurrence("tls-kex", "example.com:443"), {"location": "example.com:443"})
        self.assertEqual(occurrence("runtime-lib", "pid:42"), {"location": "pid:42"})
        self.assertEqual(occurrence("repo", "r/a.py"), {"location": "r/a.py"})


if __name__ == "__main__":
    unittest.main()
