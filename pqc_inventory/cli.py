"""Command-line interface for pqc-inventory."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys

from .cbom import build_cyclonedx_cbom
from .composition import DEFAULT_GROUPS, GROUPS, add_parts
from .runtime_scan import scan_runtime_processes
from .scanners import CryptoFinding, scan_live_domains, scan_repository, scan_ssh_pubkey_file
from .targets import load_target_config


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate a CycloneDX 1.6 Post-Quantum CBOM.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_scan = sub.add_parser("scan", help="Scan repositories, live TLS/DNS endpoints, and/or runtime process libraries")
    p_scan.add_argument("--config", default=os.environ.get("PQC_INVENTORY_CONFIG", ""), help="External JSON target config (see targets.example.json)")
    p_scan.add_argument("--repo", action="append", default=[], help="Repository path to scan (repeatable)")
    p_scan.add_argument("--domain", action="append", default=[], help="TLS domain to probe (repeatable)")
    p_scan.add_argument("--zone", action="append", default=[], help="DNS zone for DNSSEC/DKIM check (repeatable)")
    p_scan.add_argument("--include-ssh-pub", action="store_true", help="Scan ~/.ssh/*.pub public keys (never opens private keys)")
    p_scan.add_argument("--runtime-scan", action="store_true", help="Read-only scan of listening TCP processes' linked crypto libraries (zero memory/key reads)")
    p_scan.add_argument("--runtime-binary", action="append", default=[], help="Additional binary path to inspect linked crypto libraries read-only (repeatable)")
    p_scan.add_argument("--parts", default=",".join(DEFAULT_GROUPS), help="Algorithms inside another algorithm to list as separate components: any of hybrid,named,implied, or none (default: %(default)s)")
    p_scan.add_argument("--target-name", default="pqc-inventory-scan")
    p_scan.add_argument("--out", required=True, help="Output CycloneDX 1.6 JSON path")

    args = parser.parse_args(argv)
    groups = [g for g in args.parts.split(",") if g and g != "none"]
    if not set(groups) <= set(GROUPS):
        parser.error(f"--parts takes {','.join(GROUPS)} or none")

    repos = [Path(r) for r in args.repo]
    domains = list(args.domain)
    zones = list(args.zone)
    target_name = args.target_name
    include_ssh_pub = bool(args.include_ssh_pub)

    if args.config:
        cfg = load_target_config(Path(args.config))
        for r in cfg["repos"]:
            if r not in repos:
                repos.append(r)
        for d in cfg["domains"]:
            if d not in domains:
                domains.append(d)
        for z in cfg["zones"]:
            if z not in zones:
                zones.append(z)
        if target_name == "pqc-inventory-scan":
            target_name = cfg["target_name"]
        include_ssh_pub = include_ssh_pub or cfg["include_ssh_pub"]

    findings: list[CryptoFinding] = []
    scanned_repos = 0
    for rp in repos:
        if rp.exists():
            findings.extend(scan_repository(rp, assets=True))
            scanned_repos += 1

    if include_ssh_pub:
        ssh_dir = Path(os.path.expanduser("~/.ssh"))
        if ssh_dir.exists():
            for pub in sorted(ssh_dir.glob("*.pub")):
                if not pub.is_symlink():
                    findings.extend(scan_ssh_pubkey_file(pub, ssh_dir))

    if domains or zones:
        findings.extend(scan_live_domains(domains, zones))

    runtime_findings_count = 0
    if args.runtime_scan or args.runtime_binary:
        rt = scan_runtime_processes(extra_binaries=args.runtime_binary)
        runtime_findings_count = len(rt)
        findings.extend(rt)

    findings = add_parts(findings, groups)
    cbom = build_cyclonedx_cbom(findings, target_name=target_name)
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(cbom, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    props = {p["name"]: p["value"] for p in cbom["metadata"]["properties"]}
    summary = {
        "status": "OK",
        "repos_scanned": scanned_repos,
        "domains_probed": len(domains),
        "zones_probed": len(zones),
        "runtime_findings": runtime_findings_count,
        "total_findings": int(props["riscon:pqc:total_findings"]),
        "parts": int(props["riscon:pqc:count_parts"]),
        "깨짐": int(props["riscon:pqc:count_깨짐"]),
        "버팀": int(props["riscon:pqc:count_버팀"]),
        "모름": int(props["riscon:pqc:count_모름"]),
        "해당없음": int(props["riscon:pqc:count_해당없음"]),
        "out": str(out_path),
    }
    print(json.dumps(summary, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
