"""Non-invasive, read-only runtime process & linked cryptographic library scanner.

Security & safety contract (fail-closed):
- NEVER reads process memory (/proc/*/mem, vmmap, ptrace, lldb, gcore).
- NEVER reads process environment (/proc/*/environ) or secret/key files (.env, .key, private PEM).
- ONLY inspects public OS metadata: listening sockets (lsof/ss), executable paths (ps/readlink),
  and dynamic library linkage tables (otool -L on macOS; static ELF DT_NEEDED via readelf -d
  or objdump -p on Linux, falling back to ldd only when neither static ELF reader is installed).
"""
from __future__ import annotations

import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
from typing import Iterable

from .safety import is_forbidden_file
from .scanners import CryptoFinding
from .taxonomy import AlgoSpec

FORBIDDEN_RUNTIME_PATTERNS = (
    re.compile(r"^/proc/[^/]+/(?:mem|environ|map_files|fd(?:/|$)|root(?:/|$))", re.I),
    re.compile(r"(?:^|/)(?:\.env(?:\.|$)|\.dev\.vars|id_rsa|id_ed25519|id_ecdsa|signing_key\.json$)", re.I),
    re.compile(r"\.(?:key|p12|pfx|jks|keystore|kdbx|priv)$", re.I),
)

# Classification of dynamically linked cryptographic libraries into PQC readiness verdicts.
RUNTIME_LIB_RULES: tuple[tuple[re.Pattern[str], str, AlgoSpec], ...] = (
    (
        re.compile(r"liboqs(?:\.|[-_]|$)", re.I),
        "liboqs",
        AlgoSpec(
            "liboqs (PQC)",
            "kem",
            "survives",
            3,
            192,
            "Verify ML-KEM/ML-DSA FIPS 203/204 parameter selection",
            "Open Quantum Safe post-quantum cryptography runtime library linked",
        ),
    ),
    (
        re.compile(r"lib(?:crypto|ssl)\.(?:1\.0|1\.1|0\.9)|lib(?:crypto|ssl)\.so\.1\.(?:0|1)", re.I),
        "OpenSSL-1.x",
        AlgoSpec(
            "OpenSSL-1.x-Classical",
            "kex",
            "broken",
            0,
            128,
            "Upgrade runtime linkage to OpenSSL >= 3.5 (FIPS 203/204/205 native) or BoringSSL/AWS-LC PQ",
            "EOL OpenSSL 1.x shared library lacks native NIST PQC (ML-KEM/ML-DSA/SLH-DSA)",
        ),
    ),
    (
        re.compile(r"lib(?:crypto|ssl)(?:\.3|\.so\.3|\.(?:dylib|so)$)", re.I),
        "OpenSSL-3.x",
        AlgoSpec(
            "OpenSSL-3.x-Runtime",
            "kex",
            "unknown",
            0,
            128,
            "Confirm OpenSSL >= 3.5 with X25519MLKEM768 / ML-DSA enabled at runtime",
            "OpenSSL 3.x linked; PQC support requires >= 3.5 and active PQ group configuration",
        ),
    ),
    (
        re.compile(r"lib(?:crypto|ssl)(?:\.4|\.so\.4)", re.I),
        "OpenSSL-4.x",
        AlgoSpec(
            "OpenSSL-4.x-Runtime",
            "kex",
            "unknown",
            0,
            128,
            "Confirm X25519MLKEM768 / ML-DSA enabled in active runtime TLS/crypto policy",
            "OpenSSL 4.x linked; verify active PQ group configuration at runtime",
        ),
    ),
    (
        re.compile(r"libaws-lc|libboringssl", re.I),
        "AWS-LC/BoringSSL",
        AlgoSpec(
            "BoringSSL-AWS-LC-Runtime",
            "kex",
            "unknown",
            0,
            128,
            "Verify X25519MLKEM768 enabled in TLS server/client policy",
            "BoringSSL/AWS-LC runtime library linked; verify active PQ hybrid group negotiation",
        ),
    ),
    (
        re.compile(r"libgnutls", re.I),
        "GnuTLS",
        AlgoSpec(
            "GnuTLS-Runtime",
            "kex",
            "unknown",
            0,
            128,
            "Verify GnuTLS >= 3.8.9 with ML-KEM hybrid KEX enabled",
            "GnuTLS shared library linked; PQC hybrid readiness depends on version and priority string",
        ),
    ),
    (
        re.compile(r"libnss3|libsoftokn3", re.I),
        "NSS",
        AlgoSpec(
            "NSS-Runtime",
            "kex",
            "unknown",
            0,
            128,
            "Verify NSS >= 3.104 with X25519MLKEM768 enabled",
            "Mozilla NSS cryptographic runtime library linked",
        ),
    ),
    (
        re.compile(r"libmbedcrypto|libmbedtls", re.I),
        "MbedTLS",
        AlgoSpec(
            "MbedTLS-Classical",
            "kex",
            "broken",
            0,
            128,
            "Plan migration to PQC-capable TLS 1.3 stack (RFC 10024 X25519MLKEM768)",
            "MbedTLS runtime linked; classical public-key default lacks native FIPS 203/204",
        ),
    ),
    (
        re.compile(r"libsodium", re.I),
        "libsodium",
        AlgoSpec(
            "libsodium-Runtime",
            "signature",
            "unknown",
            0,
            128,
            "Symmetric AEAD/BLAKE2b survives; replace Ed25519/X25519 usages with ML-DSA/ML-KEM",
            "libsodium linked (mix of PQC-safe symmetric primitives and Shor-vulnerable Curve25519)",
        ),
    ),
    (
        re.compile(r"Security\.framework/Versions/A/Security|libboringssl\.dylib", re.I),
        "Apple-Security.framework",
        AlgoSpec(
            "Apple-Security-Framework",
            "kex",
            "unknown",
            0,
            128,
            "Verify macOS TLS 1.3 PQ hybrid KEX negotiation via live endpoint probe",
            "macOS Security.framework linked; inspect active TLS endpoints for X25519MLKEM768",
        ),
    ),
)


def assert_safe_runtime_inspect_path(path: str | Path) -> Path:
    """Fail closed if a caller attempts to inspect process memory, env, or secret key paths."""
    raw = str(path)
    for pat in FORBIDDEN_RUNTIME_PATTERNS:
        if pat.search(raw):
            raise PermissionError(f"Refused forbidden runtime/secret inspection path: {raw}")
    p = Path(raw)
    if p.suffix.lower() not in (".so", ".dylib", "") and is_forbidden_file(p):
        raise PermissionError(f"Refused forbidden file path: {raw}")
    return p


def parse_lsof_listeners(stdout: str) -> list[dict[str, str]]:
    """Parse `lsof -nP -iTCP -sTCP:LISTEN -F pcn` output into listener records."""
    listeners: list[dict[str, str]] = []
    cur_pid = ""
    cur_cmd = ""
    seen: set[tuple[str, str]] = set()
    for line in stdout.splitlines():
        if not line:
            continue
        tag, val = line[0], line[1:]
        if tag == "p":
            cur_pid = val.strip()
        elif tag == "c":
            cur_cmd = val.strip()
        elif tag == "n" and cur_pid:
            addr = val.strip()
            key = (cur_pid, addr)
            if key not in seen:
                seen.add(key)
                listeners.append({"pid": cur_pid, "command": cur_cmd or "unknown", "listen": addr})
    return listeners


def parse_ss_listeners(stdout: str) -> list[dict[str, str]]:
    """Parse Linux `ss -H -ltnp` output into listener records."""
    listeners: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for line in stdout.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        local_addr = parts[3]
        proc_col = " ".join(parts[5:])
        for m in re.finditer(r'\("([^"]+)",pid=(\d+),', proc_col):
            cmd, pid = m.group(1), m.group(2)
            key = (pid, local_addr)
            if key not in seen:
                seen.add(key)
                listeners.append({"pid": pid, "command": cmd, "listen": local_addr})
    return listeners


def parse_otool_libs(stdout: str) -> list[str]:
    """Extract linked library paths from macOS `otool -L <binary>` output."""
    libs: list[str] = []
    for idx, line in enumerate(stdout.splitlines()):
        if idx == 0 and line.rstrip().endswith(":"):
            continue
        stripped = line.strip()
        if not stripped:
            continue
        lib_path = stripped.split(" (", 1)[0].strip()
        if lib_path:
            libs.append(lib_path)
    return libs


def parse_readelf_needed(stdout: str) -> list[str]:
    """Extract DT_NEEDED shared library SONAMEs statically from `readelf -d <binary>` output."""
    libs: list[str] = []
    seen: set[str] = set()
    for line in stdout.splitlines():
        m = re.search(r"\(NEEDED\)\s+Shared library:\s*\[([^\]]+)\]", line, re.I)
        if m:
            soname = m.group(1).strip()
            if soname and soname not in seen:
                seen.add(soname)
                libs.append(soname)
    return libs


def parse_objdump_needed(stdout: str) -> list[str]:
    """Extract DT_NEEDED shared library SONAMEs statically from `objdump -p <binary>` output."""
    libs: list[str] = []
    seen: set[str] = set()
    for line in stdout.splitlines():
        m = re.match(r"^\s*NEEDED\s+(\S+)\s*$", line)
        if m:
            soname = m.group(1).strip()
            if soname and soname not in seen:
                seen.add(soname)
                libs.append(soname)
    return libs


def parse_ldd_libs(stdout: str) -> list[str]:
    """Extract linked shared library paths from Linux `ldd <binary>` fallback output."""
    libs: list[str] = []
    for line in stdout.splitlines():
        stripped = line.strip()
        if not stripped or "linux-vdso" in stripped:
            continue
        if "=>" in stripped:
            rhs = stripped.split("=>", 1)[1].strip()
            path = rhs.split(" (", 1)[0].strip()
            if path and path != "not found":
                libs.append(path)
        else:
            path = stripped.split(" (", 1)[0].strip()
            if path.startswith("/"):
                libs.append(path)
    return libs


def classify_linked_libraries(
    process_label: str,
    executable: str,
    linked_libs: Iterable[str],
    listen_addr: str = "",
) -> list[CryptoFinding]:
    """Classify a process's linked cryptographic libraries into CryptoFinding objects."""
    findings: list[CryptoFinding] = []
    seen_canonical: set[tuple[str, str]] = set()
    for lib in linked_libs:
        for pat, raw_name, spec in RUNTIME_LIB_RULES:
            if pat.search(lib):
                key = (process_label, spec.canonical)
                if key in seen_canonical:
                    break
                seen_canonical.add(key)
                loc = f"runtime:{process_label}@{listen_addr}" if listen_addr else f"runtime:{process_label}"
                findings.append(
                    CryptoFinding(
                        surface="runtime-lib",
                        raw_algorithm=raw_name,
                        spec=spec,
                        location=loc,
                        evidence=f"Process {process_label} ({executable}) links {lib}",
                        metadata={
                            "executable": executable,
                            "linked_library": lib,
                            "listen": listen_addr or "none",
                            "read_only": "true",
                        },
                    )
                )
                break
    return findings


def _resolve_pid_executable(pid: str, system_name: str) -> str | None:
    if not pid.isdigit():
        return None
    if system_name == "Linux":
        exe_link = Path(f"/proc/{pid}/exe")
        try:
            target = os.readlink(exe_link)
            assert_safe_runtime_inspect_path(target)
            return target
        except (OSError, PermissionError):
            return None
    # macOS: `ps -p <pid> -o comm=` returns full executable path without reading memory/env
    try:
        out = subprocess.check_output(["ps", "-p", pid, "-o", "comm="], text=True, stderr=subprocess.DEVNULL, timeout=5).strip()
        if out and Path(out).is_file():
            assert_safe_runtime_inspect_path(out)
            return out
    except (OSError, subprocess.SubprocessError, PermissionError):
        return None
    return None


def _inspect_executable_libs(executable: str, system_name: str) -> list[str]:
    assert_safe_runtime_inspect_path(executable)
    if system_name == "Darwin":
        otool = shutil.which("otool") or "/usr/bin/otool"
        if not Path(otool).exists():
            return []
        try:
            out = subprocess.check_output([otool, "-L", executable], text=True, stderr=subprocess.DEVNULL, timeout=5)
            return parse_otool_libs(out)
        except (OSError, subprocess.SubprocessError):
            return []
    # Linux: prefer static ELF DT_NEEDED inspection (never executes target or ELF interpreter).
    readelf = shutil.which("readelf")
    if readelf:
        try:
            out = subprocess.check_output([readelf, "-d", executable], text=True, stderr=subprocess.DEVNULL, timeout=5)
            return parse_readelf_needed(out)
        except (OSError, subprocess.SubprocessError):
            pass
    objdump = shutil.which("objdump")
    if objdump:
        try:
            out = subprocess.check_output([objdump, "-p", executable], text=True, stderr=subprocess.DEVNULL, timeout=5)
            return parse_objdump_needed(out)
        except (OSError, subprocess.SubprocessError):
            pass
    ldd = shutil.which("ldd")
    if not ldd:
        return []
    try:
        out = subprocess.check_output([ldd, executable], text=True, stderr=subprocess.DEVNULL, timeout=5)
        return parse_ldd_libs(out)
    except (OSError, subprocess.SubprocessError):
        return []


def scan_runtime_processes(extra_binaries: Iterable[str | Path] = ()) -> list[CryptoFinding]:
    """Discover listening TCP processes (and optional explicit binaries) and inspect linked crypto libs read-only."""
    system_name = platform.system()
    listeners: list[dict[str, str]] = []

    lsof_bin = shutil.which("lsof")
    ss_bin = shutil.which("ss")
    if lsof_bin:
        try:
            proc = subprocess.run(
                [lsof_bin, "-nP", "-iTCP", "-sTCP:LISTEN", "-F", "pcn"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if proc.stdout:
                listeners = parse_lsof_listeners(proc.stdout)
        except (OSError, subprocess.SubprocessError):
            pass
    elif ss_bin and system_name == "Linux":
        try:
            proc = subprocess.run([ss_bin, "-H", "-ltnp"], capture_output=True, text=True, timeout=10)
            if proc.stdout:
                listeners = parse_ss_listeners(proc.stdout)
        except (OSError, subprocess.SubprocessError):
            pass

    findings: list[CryptoFinding] = []
    lib_cache: dict[str, list[str]] = {}
    seen_pid_exec: set[tuple[str, str]] = set()

    for item in listeners:
        pid = item["pid"]
        cmd = item["command"]
        listen = item["listen"]
        exe = _resolve_pid_executable(pid, system_name)
        if not exe:
            continue
        key = (pid, exe)
        if key in seen_pid_exec:
            continue
        seen_pid_exec.add(key)
        if exe not in lib_cache:
            lib_cache[exe] = _inspect_executable_libs(exe, system_name)
        findings.extend(
            classify_linked_libraries(
                process_label=f"{cmd}(pid={pid})",
                executable=exe,
                linked_libs=lib_cache[exe],
                listen_addr=listen,
            )
        )

    for raw_bin in extra_binaries:
        safe_p = assert_safe_runtime_inspect_path(raw_bin)
        exe = str(safe_p.resolve())
        if not Path(exe).is_file():
            continue
        if exe not in lib_cache:
            lib_cache[exe] = _inspect_executable_libs(exe, system_name)
        findings.extend(
            classify_linked_libraries(
                process_label=safe_p.name,
                executable=exe,
                linked_libs=lib_cache[exe],
                listen_addr="binary",
            )
        )

    return findings
