"""Unit and safety tests for pqc-inventory."""
from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pqc_inventory.cbom import build_cyclonedx_cbom
from pqc_inventory.safety import add_forbidden_prefixes, is_forbidden_dir, is_forbidden_file, safe_read_public_pem_or_cert
from pqc_inventory.scanners import scan_repository
from pqc_inventory.targets import load_target_config


class TestPqcInventory(unittest.TestCase):
    def test_safety_blocks_secret_paths(self) -> None:
        self.assertTrue(is_forbidden_dir(Path("/tmp/example-project/keys")))
        self.assertTrue(is_forbidden_dir(Path("/tmp/example-project/releases")))
        self.assertTrue(is_forbidden_file(Path("/tmp/project/.env")))
        self.assertTrue(is_forbidden_file(Path("/tmp/project/.env.production")))
        self.assertTrue(is_forbidden_file(Path("/tmp/project/.dev.vars")))
        self.assertTrue(is_forbidden_file(Path("/tmp/project/server.key")))
        self.assertTrue(is_forbidden_file(Path("/tmp/project/id_ed25519")))

    def test_external_target_config_and_custom_exclude_prefixes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo_a = root / "repo-a"
            repo_a.mkdir()
            (repo_a / "app.py").write_text("import hashlib\nhashlib.sha256(b'ok')\n", encoding="utf-8")
            vault = root / "private-vault"
            vault.mkdir()
            cfg_p = root / "targets.json"
            cfg_p.write_text(json.dumps({
                "target_name": "custom-estate",
                "repos": [str(repo_a), str(vault)],
                "domains": ["example.com"],
                "zones": ["example.com"],
                "exclude_path_prefixes": [str(vault.resolve())],
            }), encoding="utf-8")
            cfg = load_target_config(cfg_p)
            self.assertEqual(cfg["target_name"], "custom-estate")
            self.assertEqual(cfg["repos"], [repo_a.resolve()])
            self.assertEqual(cfg["domains"], ["example.com"])
            self.assertTrue(is_forbidden_dir(vault))

    def test_private_pem_never_parsed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "test-cert.pem"
            hdr = "-----BEGIN " + "PRIVATE KEY-----"
            ftr = "-----END " + "PRIVATE KEY-----"
            p.write_text(f"{hdr}\nMIIB...\n{ftr}\n")
            self.assertIsNone(safe_read_public_pem_or_cert(p))

    def test_multi_surface_repo_scan_and_cbom(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Secret directory must be ignored completely
            keys_dir = root / "keys"
            keys_dir.mkdir()
            (keys_dir / "secret.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
            (root / ".env").write_text("JWT_ALG=RS256\n")

            # Python file with broken, survives, unknown, and comments (decoys)
            (root / "app.py").write_text(
                "# Comment decoy: hashlib.md5(b'ignore') and RSA-2048\n"
                "import hashlib, hmac, jwt\n"
                "from cryptography.hazmat.primitives.asymmetric import rsa, ed25519\n"
                "def run(dyn_alg):\n"
                "    k1 = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
                "    k2 = ed25519.Ed25519PrivateKey.generate()\n"
                "    d1 = hashlib.sha256(b'hello').hexdigest()\n"
                "    d2 = hashlib.sha3_256(b'hello').hexdigest()\n"
                "    t1 = jwt.encode({'sub': '1'}, 'secret', algorithm='HS256')\n"
                "    t2 = jwt.decode(t1, 'pub', algorithms=['RS256'])\n"
                "    t3 = jwt.decode(t1, 'pub', algorithms=dyn_alg)\n"
            )
            # SSH public key + Zone record
            (root / "deploy.pub").write_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl test@example\n")
            (root / "example.zone").write_text(
                'default._domainkey IN TXT "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="\n'
                "example.com. 3600 IN DNSKEY 257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==\n"
            )

            findings = scan_repository(root)
            verdicts = {f.spec.canonical: f.spec.verdict_ko for f in findings}
            self.assertEqual(verdicts.get("RSA-2048"), "깨짐")
            self.assertEqual(verdicts.get("Ed25519"), "깨짐")
            self.assertEqual(verdicts.get("RS256"), "깨짐")
            self.assertEqual(verdicts.get("ECDSA-P256"), "깨짐")
            self.assertEqual(verdicts.get("SHA-256"), "버팀")
            self.assertEqual(verdicts.get("SHA3-256"), "버팀")
            self.assertEqual(verdicts.get("HS256"), "버팀")
            self.assertEqual(verdicts.get("Dynamic-Crypto-Algorithm"), "모름")
            # Ensure keys/secret.py MD5 was NOT read
            self.assertNotIn("MD5", verdicts)

            cbom = build_cyclonedx_cbom(findings, target_name="unit-test", deterministic_seed="seed1")
            self.assertEqual(cbom["bomFormat"], "CycloneDX")
            self.assertEqual(cbom["specVersion"], "1.6")
            self.assertEqual(len(cbom["components"]), len(findings))
            raw = json.dumps(cbom, ensure_ascii=False)
            self.assertIn("깨짐", raw)
            self.assertIn("버팀", raw)
            self.assertIn("모름", raw)
            self.assertIn("riscon:pqc:quantum_status", raw)
            self.assertIn("QUANTUM_VULNERABLE", raw)

    def test_v04_multilang_and_hard_negative_resistance(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Clean hard-negative files must produce ZERO findings
            (root / "clean.py").write_text(
                '"""Docstring mentions RSA-2048, MD5, SHA-1, ML-KEM-768, and ML-DSA-65."""\n'
                "# hashlib.md5(b'fake')\n"
                "def label(): return 'Migrate RSA-2048 to ML-KEM-768 and AES-256-GCM'\n",
                encoding="utf-8",
            )
            (root / "clean.c").write_text(
                '/* EVP_RSA_gen(2048); EVP_md5(); */\n'
                'const char *msg(void) { return "Replace RSA and RC4 with ML-KEM-768"; }\n',
                encoding="utf-8",
            )
            # Java JCA + PQC
            (root / "App.java").write_text(
                'import java.security.*; import javax.crypto.*;\n'
                'public class App { void f() throws Exception {\n'
                '  Cipher.getInstance("AES/ECB/PKCS5Padding");\n'
                '  KEM.getInstance("ML-KEM");\n'
                '  Signature.getInstance("ML-DSA");\n'
                '}}\n',
                encoding="utf-8",
            )
            findings = scan_repository(root)
            locs = {f.location.split(":")[0] for f in findings}
            self.assertFalse(any("clean.py" in x or "clean.c" in x for x in locs), f"Unexpected FP on clean file: {locs}")
            fams = {f.spec.family for f in findings}
            self.assertEqual(fams, {"AES-ECB", "ML-KEM", "ML-DSA"})
            statuses = {f.spec.quantum_status for f in findings}
            self.assertEqual(statuses, {"SYMMETRIC_WEAK", "QUANTUM_SAFE_PQC"})


if __name__ == "__main__":
    unittest.main()
