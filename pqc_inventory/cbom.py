"""CycloneDX v1.6 CBOM (Cryptographic Bill of Materials) emitter."""
from __future__ import annotations

import datetime as dt
import hashlib
import re
import uuid

from . import __version__
from .asset_rules import SURFACE_TO_ASSET_TYPE
from .scanners import CryptoFinding

# The engine's word -> the word CycloneDX 1.6 allows for algorithmProperties.primitive
PRIMITIVE = {"kex": "key-agree"}
PROTOCOL_TYPES = {"tls", "ssh", "ipsec", "ike", "sstp", "wpa"}
# On these surfaces "name:number" is an address or a record, not a file and a line
NOT_FILES = {"tls-kex", "tls-cipher", "tls-cert", "dkim", "dnssec", "runtime-lib"}


def occurrence(surface: str, location: str) -> dict:
    """CycloneDX evidence for one location: the file and, in its own field, the line."""
    m = None if surface in NOT_FILES else re.fullmatch(r"(.+):(\d+)", location, re.S)
    return {"location": m[1], "line": int(m[2])} if m else {"location": location}


def build_cyclonedx_cbom(
    findings: list[CryptoFinding],
    target_name: str = "riscon-labs-estate",
    deterministic_seed: str | None = None,
) -> dict:
    """Serialize CryptoFinding items into a CycloneDX 1.6 CBOM document with broken/survives/unknown counts."""
    counts_ko = {"깨짐": 0, "버팀": 0, "모름": 0, "해당없음": 0}
    counts_en = {"broken": 0, "survives": 0, "unknown": 0, "not_applicable": 0}
    by_surface: dict[str, int] = {}
    parts = 0

    components: list[dict] = []
    dep_refs: list[str] = []
    refs_at: dict[tuple[str, str], list[str]] = {}  # (location, algorithm) -> components

    for idx, f in enumerate(findings, 1):
        if "part_only" in f.metadata:  # already counted as the algorithm it belongs to
            parts += 1
        else:
            counts_ko[f.spec.verdict_ko] += 1
            counts_en[f.spec.verdict_en] += 1
            by_surface[f.surface] = by_surface.get(f.surface, 0) + 1

        digest_id = hashlib.sha256(f"{idx}:{f.surface}:{f.location}:{f.spec.canonical}".encode("utf-8")).hexdigest()[:16]
        bom_ref = f"cbom-{idx:05d}-{digest_id}"
        dep_refs.append(bom_ref)
        refs_at.setdefault((f.location, f.spec.canonical), []).append(bom_ref)

        asset_type = SURFACE_TO_ASSET_TYPE.get(f.surface) or ("certificate" if f.surface in ("cert", "tls-cert") else (
            "protocol" if f.surface in ("tls-kex", "tls-cipher") else (
                "related-crypto-material" if f.surface == "ssh-key" else "algorithm"
            )
        ))
        crypto_props: dict = {
            "assetType": asset_type,
            "algorithmProperties": {
                "primitive": PRIMITIVE.get(f.spec.primitive, f.spec.primitive),
                "classicalSecurityLevel": f.spec.classical_bits,
                "nistQuantumSecurityLevel": f.spec.quantum_cat,
            },
        }
        if f.surface.startswith("asset-") and asset_type != "algorithm":
            # The call creates or parses the object; which algorithm it holds is not visible here
            del crypto_props["algorithmProperties"]
            if asset_type == "protocol":
                kind = f.spec.canonical.lower()
                crypto_props["protocolProperties"] = {"type": kind if kind in PROTOCOL_TYPES else "other"}
            elif asset_type == "certificate":
                crypto_props["certificateProperties"] = {"certificateFormat": f.spec.canonical}
            else:
                crypto_props["relatedCryptoMaterialProperties"] = {"type": f.spec.canonical}
        if f.spec.oid:
            crypto_props["oid"] = f.spec.oid

        props = [
            {"name": "riscon:pqc:verdict", "value": f.spec.verdict_ko},
            {"name": "riscon:pqc:verdict_en", "value": f.spec.verdict_en},
            {"name": "riscon:pqc:algorithm_family", "value": f.spec.family},
            {"name": "riscon:pqc:quantum_status", "value": f.spec.quantum_status},
            {"name": "riscon:pqc:surface", "value": f.surface},
            {"name": "riscon:pqc:location", "value": f.location},
            {"name": "riscon:pqc:raw_algorithm", "value": f.raw_algorithm},
            {"name": "riscon:pqc:replacement_standard", "value": f.spec.replacement},
            {"name": "riscon:pqc:reason", "value": f.spec.reason},
        ]
        for mk, mv in sorted(f.metadata.items()):
            props.append({"name": f"riscon:pqc:meta:{mk}", "value": str(mv)})

        components.append({
            "type": "cryptographic-asset",
            "bom-ref": bom_ref,
            "name": f.spec.canonical,
            "description": f.evidence,
            "cryptoProperties": crypto_props,
            "evidence": {
                "occurrences": [occurrence(f.surface, f.location)],
            },
            "properties": props,
        })

    # An algorithm depends on the algorithms it is built from (see composition.py)
    depends: dict[str, list[str]] = {}
    for f, ref in zip(findings, dep_refs):
        for outer in filter(None, f.metadata.get("part_of", "").split(",")):
            for outer_ref in refs_at.get((f.location, outer), []):
                if outer_ref != ref and ref not in depends.setdefault(outer_ref, []):
                    depends[outer_ref].append(ref)

    serial = (
        f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_OID, deterministic_seed)}"
        if deterministic_seed
        else f"urn:uuid:{uuid.uuid4()}"
    )
    now_iso = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": now_iso,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "pqc-inventory",
                        "version": __version__,
                        "publisher": "RISCON Labs",
                    }
                ]
            },
            "component": {
                "type": "application",
                "bom-ref": f"root-{target_name}",
                "name": target_name,
            },
            "properties": [
                {"name": "riscon:pqc:premise", "value": "RSA-2048 broken due to quantum Shor cause; replace all classical public-key, keep symmetric/hash"},
                {"name": "riscon:pqc:standards_verified", "value": "FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), SP 800-208 (LMS/XMSS), RFC 10024 (X25519MLKEM768)"},
                {"name": "riscon:pqc:total_findings", "value": str(len(findings) - parts)},
                {"name": "riscon:pqc:count_parts", "value": str(parts)},
                {"name": "riscon:pqc:count_깨짐", "value": str(counts_ko["깨짐"])},
                {"name": "riscon:pqc:count_버팀", "value": str(counts_ko["버팀"])},
                {"name": "riscon:pqc:count_모름", "value": str(counts_ko["모름"])},
                {"name": "riscon:pqc:count_해당없음", "value": str(counts_ko["해당없음"])},
                {"name": "riscon:pqc:surfaces_json", "value": str(dict(sorted(by_surface.items())))},
            ],
        },
        "components": components,
        "dependencies": [
            {
                "ref": f"root-{target_name}",
                "dependsOn": dep_refs,
            },
            *({"ref": ref, "dependsOn": parts} for ref, parts in depends.items() if parts),
        ],
    }
