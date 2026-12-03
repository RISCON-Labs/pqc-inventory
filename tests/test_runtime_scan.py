"""Unit, live-host, and negative-control tests for read-only runtime process/library scanning."""
from __future__ import annotations

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pqc_inventory.cbom import build_cyclonedx_cbom
from pqc_inventory.cli import main as cli_main
from pqc_inventory.runtime_scan import (
    assert_safe_runtime_inspect_path,
    classify_linked_libraries,
    parse_ldd_libs,
    parse_lsof_listeners,
    parse_otool_libs,
    parse_ss_listeners,
    scan_runtime_processes,
)


class TestRuntimeScan(unittest.TestCase):
    def test_negative_control_rejects_memory_env_and_secret_paths(self) -> None:
        forbidden = [
            "/proc/1234/mem",
            "/proc/self/environ",
            "/proc/42/fd/3",
            "/etc/app/.env",
            "/tmp/project/.env.production",
            "/tmp/project/server.key",
            "/home/user/.ssh/id_ed25519",
            "/home/user/.config/app/signing_key.json",
        ]
        for bad in forbidden:
            with self.subTest(path=bad):
                with self.assertRaises(PermissionError):
                    assert_safe_runtime_inspect_path(bad)

    def test_parse_lsof_and_ss_listeners(self) -> None:
        lsof_sample = "p1234\ncnginx\nn127.0.0.1:443\nn[::1]:8443\np5678\ncsshd\nn*:22\n"
        parsed = parse_lsof_listeners(lsof_sample)
        self.assertEqual(len(parsed), 3)
        self.assertEqual(parsed[0], {"pid": "1234", "command": "nginx", "listen": "127.0.0.1:443"})
        self.assertEqual(parsed[2], {"pid": "5678", "command": "sshd", "listen": "*:22"})

        ss_sample = (
            'LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:(("nginx",pid=1234,fd=6))\n'
            'LISTEN 0 128 [::]:22 [::]:* users:(("sshd",pid=5678,fd=4))\n'
        )
        ss_parsed = parse_ss_listeners(ss_sample)
        self.assertEqual(len(ss_parsed), 2)
        self.assertEqual(ss_parsed[0], {"pid": "1234", "command": "nginx", "listen": "0.0.0.0:443"})

    def test_parse_otool_and_ldd_and_classify_verdicts(self) -> None:
        otool_sample = (
            "/opt/homebrew/bin/openssl:\n"
            "\t/opt/homebrew/opt/openssl@3/lib/libssl.3.dylib (compatibility version 3.0.0)\n"
            "\t/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib (compatibility version 3.0.0)\n"
            "\t/usr/lib/libSystem.B.dylib (compatibility version 1.0.0)\n"
        )
        otool_libs = parse_otool_libs(otool_sample)
        self.assertIn("/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib", otool_libs)

        ldd_sample = (
            "\tlinux-vdso.so.1 (0x00007fff)\n"
            "\tlibssl.so.1.1 => /usr/lib/x86_64-linux-gnu/libssl.so.1.1 (0x00007f01)\n"
            "\tliboqs.so.0 => /usr/local/lib/liboqs.so.0 (0x00007f02)\n"
            "\tlibc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x00007f03)\n"
        )
        ldd_libs = parse_ldd_libs(ldd_sample)
        findings = classify_linked_libraries("gateway(pid=99)", "/usr/sbin/gateway", ldd_libs, "0.0.0.0:443")
        by_canon = {f.spec.canonical: f.spec.verdict_ko for f in findings}
        self.assertEqual(by_canon.get("OpenSSL-1.x-Classical"), "깨짐")
        self.assertEqual(by_canon.get("liboqs (PQC)"), "버팀")

        cbom = build_cyclonedx_cbom(findings, target_name="runtime-test", deterministic_seed="rt-seed")
        self.assertEqual(cbom["bomFormat"], "CycloneDX")
        self.assertEqual(cbom["specVersion"], "1.6")
        self.assertEqual(len(cbom["components"]), 2)

    def test_live_cli_runtime_scan_on_host_binary(self) -> None:
        openssl_bin = shutil.which("openssl") or "/usr/bin/openssl"
        extras = [openssl_bin] if Path(openssl_bin).is_file() else []
        with tempfile.TemporaryDirectory() as td:
            out_path = Path(td) / "runtime-cbom.json"
            argv = ["scan", "--runtime-scan", "--target-name", "host-runtime-test", "--out", str(out_path)]
            for b in extras:
                argv.extend(["--runtime-binary", b])
            rc = cli_main(argv)
            self.assertEqual(rc, 0)
            cbom = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(cbom["bomFormat"], "CycloneDX")
            self.assertEqual(cbom["specVersion"], "1.6")
            if extras:
                # Inspecting openssl binary must detect at least one crypto library linkage
                self.assertGreaterEqual(len(cbom["components"]), 1)
                self.assertTrue(
                    any(
                        any(p["name"] == "riscon:pqc:surface" and p["value"] == "runtime-lib" for p in c["properties"])
                        for c in cbom["components"]
                    )
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)
