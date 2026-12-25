# pqc-inventory

Post-quantum cryptographic asset discovery and CycloneDX 1.6 CBOM generator for polyglot repositories, configuration files, public certificates/keys, live TLS/DNS endpoints, and read-only runtime linked-library tables.

## Premise and Classification

Assuming Shor's algorithm breaks integer-factorization and discrete-logarithm primitives, `pqc-inventory` assigns every finding both a 3-way operational verdict and a 6-class quantum-readiness status (`riscon:pqc:quantum_status`) in CycloneDX 1.6 CBOM properties:

- **`깨짐` (`broken`)**: Classical asymmetric primitives (`QUANTUM_VULNERABLE`: `RSA`, `DH`, `DSA`, `ECDH`, `X25519`, `X448`, `ECDSA`, `Ed25519`, `Ed448`, `RS256`, `ES256`, `EdDSA`) and classically broken symmetric/hash primitives (`SYMMETRIC_WEAK` / `HASH_WEAK`: `MD5`, `SHA-1`, `DES`, `3DES`, `RC4`, `RC2`, `Blowfish`, `AES-ECB`, `JWT alg=none`).
- **`버팀` (`survives`)**: Strong symmetric ciphers, hashes, MACs, and KDFs (`SYMMETRIC_STRONG` / `HASH_STRONG`: `AES`, `ChaCha20-Poly1305`, `SHA-2`, `SHA-3`, `BLAKE2/3`, `HMAC`, `HKDF`, `PBKDF2`, `scrypt`, `Argon2`) and standardized post-quantum or hybrid schemes (`QUANTUM_SAFE_PQC`):
  - Key Encapsulation: **ML-KEM** ([NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final))
  - Digital Signatures: **ML-DSA** ([NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)), **SLH-DSA** ([NIST FIPS 205](https://csrc.nist.gov/pubs/fips/205/final))
  - Stateful Hash-Based Signatures: **LMS / HSS / XMSS** ([NIST SP 800-208](https://csrc.nist.gov/pubs/sp/800/208/final))
  - Hybrid TLS/SSH Key Exchange: **X25519MLKEM768**, **SecP256r1MLKEM768**, **SecP384r1MLKEM1024**, **mlkem768x25519-sha256**, **sntrup761x25519-sha512** ([RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.txt))
- **`모름` (`unknown`)**: Dynamically resolved runtime algorithms, unsigned DNS zones, unobserved DKIM selectors, or unreachable endpoints.
- **`해당없음` (`not_applicable`)**: Assets that are not algorithms (certificates, protocols, key material, random draws). The scanner lists where they are and gives no quantum verdict.

## Supported Static & Runtime Surfaces (`v0.7.3`)

- **Source code**: Python, Go, Java, JavaScript/TypeScript, Rust, C, and C++ (`pqc_inventory/lang_scanners.py` + `pqc_inventory/scanners.py`).
- **Libraries added in `v0.7.0`** (`pqc_inventory/library_rules.py`): BoringSSL/AWS-LC (`EVP_aead_*`, `EVP_hpke_*`, `MLKEM*`, `MLDSA*`, `SLHDSA_*`, `XWING_*`, `X25519`/`ED25519_*`, `SSL_GROUP_*`), Tink key templates (Python, Go, Java), the full `PSA_ALG_*` set, Mbed TLS suite and group constants, wolfSSL groups and hash types, the remaining liboqs schemes, Go `crypto/hpke` and `x/crypto/ssh` constants, Spring Security encoders and `Encryptors`, and JJWT `ENC`/`KEY`. Each table is built from the names the library publishes in its own headers or documentation.
- **Assets that are not algorithm names, added in `v0.7.1`** (`pqc_inventory/asset_rules.py`): random draws (primitive `drbg`), TLS and SSH contexts and sessions (`protocol`), certificate parsing and building (`certificate`), and private and public keys, shared secrets, AEAD tags, IVs, nonces and salts (`related-crypto-material`). They carry the verdict `해당없음` / `not_applicable`, because the call does not show which public-key algorithm is behind it.
- **Names written away from the call, added in `v0.7.1`** (`pqc_inventory/flow_rules.py`): when a call takes an algorithm name from a constant, a default value, a parameter or a settings file, the scanner walks back to the line where the name is written. A string that only looks like an algorithm name is not reported.
- **Algorithms inside another algorithm, added in `v0.7.2`** (`pqc_inventory/composition.py`): X25519MLKEM768 also yields X25519 and ML-KEM-768 as components of their own, joined by the CycloneDX `dependsOn` relation and marked `riscon:pqc:meta:part_of`. Parts stay out of the verdict counts, because X25519 inside a hybrid is not a key exchange that breaks on its own. `--parts hybrid,named,implied` adds digests written in a name (RS256, diffie-hellman-group14-sha1) and parts fixed by a standard (Ed25519 uses SHA-512, PBKDF2 uses HMAC); `--parts none` turns the step off.
- **Test code**: read like any other code and marked `riscon:pqc:meta:test_code = true`, by the file naming rules of each language and by Rust `#[cfg(test)]` modules. No earlier version skipped test folders.
- **Certificates & public keys**: X.509 certificates and chains, SPKI public keys, OpenSSH public keys and `-cert.pub` wire headers (strictly public headers only).
- **Infrastructure & protocol configs**: nginx, Envoy, HAProxy, Kubernetes/ingress/cert-manager YAML, `sshd_config`/`ssh_config`, `openssl.cnf`, `java.security`, and shell invocations.
- **Live & runtime surfaces**: TLS/DNS endpoint probes and read-only dynamic library linkage inspection (`otool -L` on macOS, `ldd` on Linux in the frozen `v0.6.0` release).

## Safety Boundaries (Fail-Closed)

`pqc-inventory` refuses to open secret keys (`keys/`, `*.key`, `*.p12`, `*.pfx`, `id_rsa`, `id_ed25519`, or any PEM containing `PRIVATE KEY`), `.env` / `.dev.vars` files, release staging directories, raw data vaults, and process memory or environment dumps (`/proc/*/mem`, `/proc/*/environ`, `/proc/*/fd/*`). Public `.pem`/`.crt`/`.pub` files are header-checked before parsing.

## Usage

```bash
# Scan a repository, live TLS endpoint, and DNS zone into a CycloneDX 1.6 CBOM:
python3 -I pqc-inventory.py scan \
  --repo /path/to/repo \
  --domain example.com \
  --zone example.com \
  --out cbom.json

# Read-only runtime scan of listening TCP processes' linked crypto libraries:
python3 -I pqc-inventory.py scan --runtime-scan --out runtime-cbom.json

# Inspect a specific executable binary's linked crypto libraries:
python3 -I pqc-inventory.py scan --runtime-scan --runtime-binary /usr/bin/openssl --out runtime-cbom.json

# Or load targets and extra excluded prefixes from an external JSON file (see targets.example.json):
python3 -I pqc-inventory.py scan --config targets.example.json --out cbom.json
```

## Unit Tests

```bash
python3 -I -m unittest discover -s tests -v
```

All 100 unit tests covering the core scanner, multi-language ecosystems (`v0.5`), `v0.6` completeness, the `v0.7` library, asset, name and part rules (one positive and one negative case per rule), and read-only runtime scanning run in a few seconds with Python standard library dependencies only.

## Blind Holdout Benchmark (`v0.6.0`, Attempt 3 — `holdout_a3`)

The frozen `v0.6.0` package (`pqc_inventory/*`, `tests/*`, `pyproject.toml`, `pqc-inventory.py` byte-identical to frozen manifest `b4c8939282035083b5cbaaf62a0da3931663607f3eba92c48474858ff4f1922d`) was evaluated once on an unseen blind holdout (`holdout_a3`, permanently retired after grading) authored by an independent model family:

- **Corpus (`holdout_a3`)**: 24 projects (6 verbatim OSS repos — `pallets/werkzeug`, `FiloSottile/mkcert`, `ciaranj/node-oauth`, `sfackler/rust-openssl`, `apache/commons-codec`, `openssl/openssl` `demos/` — plus 18 authored projects), 262 files, 535 ground-truth findings across all 30 canonical families and 6 quantum classes, 65 clean hard-negative files, 0% overlap with prior splits, 0 private keys.
- **Prior retired attempts (transparently recorded)**:
  - Attempt 1 (`v0.4.0`, retired holdout S1, receipt `S-20261207-3374`): **MISS** — Det F1 `0.7927`, VW F1 `0.8270`, HN file FPR `0.0000`.
  - Attempt 2 (`v0.5.0`, retired holdout A2, receipt `S-20261207-3427`): **MISS** — Det F1 `0.8970` (`P 0.9926 / R 0.8182`), VW F1 `0.8916`, HN file FPR `0.0149`.
- **Attempt 3 locked results (`v0.6.0`, retired holdout A3, receipt `S-20261207-3443` `HIT`)**:
  - Detection Micro-F1: **`0.9319`** (`P 0.9874 / R 0.8822`; `TP 472 / FP 6 / FN 63`; `0.797s`)
  - 6-Class Quantum Micro-F1: **`0.9319`** (see caveat below)
  - Vulnerable/Weak Slice Micro-F1: **`0.9175`** (`P 0.9785 / R 0.8636`; `TP 228 / FP 5 / FN 36`)
  - Hard-Negative File FPR: **`0.0000`** (`0 / 65` files)
  - Paired project-clustered bootstrap (`B = 10,000`, `seed = 20261204`): **`14 / 14`** Det & Q6 95% CI lower bounds `> 0` across all 7 pinned public OSS baselines.

| Tool / Baseline | Det F1 | TP / FP / FN | HN File FPR | ΔDet F1 vs. `v0.6.0` [95% CI] |
|---|---:|---:|---:|---:|
| **`pqc-inventory v0.6.0`** | **0.9319** | 472 / 6 / 63 | **0.0000** | — |
| `crypto_detector` (`Wind-River@d6156a81`) | 0.4917 | 312 / 422 / 223 | 0.6462 | +0.4402 [+0.3289, +0.5615] |
| `oss_ensemble_union` (5 OSS tools below) | 0.3916 | 187 / 233 / 348 | 0.4154 | +0.5403 [+0.4500, +0.6318] |
| `pqblocks_scan` (`v0.1.0`) | 0.3246 | 148 / 229 / 387 | 0.4154 | +0.6073 [+0.5100, +0.7046] |
| `cbomkit_theia` (`v0.7.1`) | 0.1060 | 30 / 1 / 505 | 0.0000 | +0.8259 [+0.6906, +0.9399] |
| `semgrep_oss_crypto` (`1.188.0`, 147 rules) | 0.0614 | 17 / 2 / 518 | 0.0000 | +0.8705 [+0.8010, +0.9304] |
| `gosec` (`v2.30.0`, Go AST only) | 0.0330 | 9 / 1 / 526 | 0.0000 | +0.8989 [+0.8264, +0.9554] |
| `bandit` (`1.9.4`, Python AST only) | 0.0221 | 6 / 2 / 529 | 0.0000 | +0.9098 [+0.8502, +0.9602] |

Negative controls on `holdout_a3`: `ctrl_empty` Det F1 `0.0000`, `ctrl_shifted_labels` Det F1 `0.0908`, `ctrl_naive_grep` Det F1 `0.4899` (HN file FPR `0.6923`).

Seal receipts (`sillok.risconlabs.com`): Freeze `S-20261207-3437`, Static Audit `S-20261207-3440`, Holdout Snapshot `S-20261207-3441`, Pre-Lock Prediction `S-20261207-3442`, Official Resolution `S-20261207-3443`.

## What Changed in `v0.7.0` to `v0.7.3`

`v0.6.0` was scored once, frozen, on three benchmarks made by other groups; those first scores stand and are not replaced by anything below. `v0.7.0` to `v0.7.3` were then improved with those benchmarks open. The numbers here are therefore **after-improvement scores on development data**, not first scores and not evidence of accuracy on unseen code.

| Data (TP / FP / FN, F1) | `v0.6.0` | `v0.7.0` (development) | `v0.7.1` (development) | `v0.7.2`, `v0.7.3` (development) |
|---|---|---|---|---|
| groundtruth-pqc `v0.24`, Python | 52 / 0 / 16, 0.867 | 56 / 0 / 12, 0.903 | 67 / 0 / 1, 0.993 | same |
| groundtruth-pqc `v0.24`, Java | 50 / 4 / 29, 0.752 | 59 / 0 / 20, 0.855 | 79 / 0 / 0, 1.000 | same |
| groundtruth-pqc `v0.24`, Go | 49 / 2 / 21, 0.810 | 59 / 0 / 11, 0.915 | 64 / 0 / 6, 0.955 | 68 / 0 / 2, 0.986 |
| groundtruth-pqc `v0.24`, C | 68 / 2 / 41, 0.760 | 91 / 0 / 18, 0.910 | 106 / 0 / 3, 0.986 | 109 / 0 / 0, 1.000 |
| BF-CBOM micro (Java, Python, Go) | 14 of 14 each, decoys 0 / 24 | same | same | same |
| SCANOSS crypto-benchmark Suite A | 477 / 88 / 939, 0.482 | 486 / 88 / 930, 0.488 | 1011 / 68 / 405, 0.810 | same |
| SCANOSS crypto-benchmark Suite C, `files` | 107 / 6 / 107, 0.654 | same | 204 / 6 / 10, 0.962 | same |
| SCANOSS crypto-benchmark Suite C, `pool` | 465 / 44 / 528, 0.619 | same | 928 / 38 / 65, 0.947 | same |
| `holdout_a3` (retired, 24 projects) | 472 / 6 / 63, 0.932 | 474 / 4 / 61, 0.936 | same as `v0.7.0` | 474 / 19 / 61, 0.922 |

`v0.7.2` adds 15 reports on `holdout_a3` that its ground truth counts as false: that ground truth, written by us, lists a hybrid such as X25519MLKEM768 as one item, and the parts are now listed too. The hard-negative files with a report stay at 0 / 65. The three outside benchmarks decided the default:

| Default `--parts` | groundtruth-pqc, TP / FP / FN | SCANOSS Suite C `files` FP | Suite C `pool` FP | Suite A FP | `holdout_a3` FP |
|---|---|---|---|---|---|
| `none` (as in `v0.7.1`, with the `v0.7.2` fixes) | 317 / 0 / 9 | 6 | 38 | 68 | 4 |
| `hybrid` (chosen) | 323 / 0 / 3 | 6 | 38 | 68 | 19 |
| `hybrid,named` | 325 / 1 / 1 | 9 | 45 | 68 | 22 |
| `hybrid,named,implied` | 325 / 5 / 1 | 9 | 45 | 72 | 53 |

**Output format, corrected in `v0.7.3`.** Up to `v0.7.2` the file said CycloneDX 1.6 but broke its schema in three places: the key `nistQuantumSecurityCategory` (now `nistQuantumSecurityLevel`), the primitive `kex` (now `key-agree`) and the tool field `vendor` (now `publisher`). The four groundtruth-pqc folders gave 375 schema errors with `v0.6.0` and give none now. The line number moved from the end of `location` (`file.py:12`) to its own field `line`; the property `riscon:pqc:location` still holds both together. **Readers of the old names must be updated.** What is detected did not change from `v0.7.2`. The tests check the output against the official schema.

The rules for random draws, protocols, certificates and key material follow the published SCANOSS annotation guide, so the large step on Suite C is partly a change of definition: `v0.6.0` did not report these asset types at all.

Labels corrected in `v0.7.0`: Spring's Argon2, scrypt and PBKDF2 encoders were reported as bcrypt; MD4 was reported as MD5; PSA PBKDF2 was reported as HMAC; TLS named groups such as P-256 were reported as ECDSA instead of ECDHE; PSA ECDH on a Montgomery key was reported as ECDH instead of X25519. Corrected in `v0.7.1`: AES-192 was reported as AES-256, and SHA-384 and SHA-512 were often reported as SHA-256; the size written at the call is now used. Rust `use` lines are no longer counted as uses, and every call is reported instead of the first one only. Corrected in `v0.7.2`: the SSH MAC `hmac-sha2-512` was reported with SHA-256.

## Explicit Limitations and What This Tool Does Not Claim

- **Recall gaps in `v0.6.0`**: OpenSSH config recall `0.444` (`TP 12 / FN 15`), C source recall `0.710` (`TP 44 / FN 18`), Rust source recall `0.795` (`TP 31 / FN 8`), and `HASH_WEAK` status recall `0.639` (`TP 23 / FN 13`). Over half of all false negatives (`33 / 63`) occurred in two projects.
- **Source-file false positives (`FP = 6`)**: 5 ECDSA reports in ECDH-only curve files (Go 2, Python 1, Rust 1, C 1) and 1 Go HMAC FP in an MD5/SHA-1 file (`0` FPs on the 65 hard-negative files).
- **`Q6 == Det` structural caveat**: On `holdout_a3`, 6-class Quantum F1 equals Detection F1 identically for every evaluated tool because each ground-truth family maps 1:1 to a single `quantum_status`. Effectively, the gate enforced 3 independent metric floors (Detection, Vulnerable/Weak slice, Hard-Negative FPR).
- **Closed commercial tools excluded**: Commercial enterprise PQC scanners were not evaluated and are explicitly excluded from all comparisons and claims.
- **Single-language linters**: `bandit` (Python AST only) and `gosec` (Go AST only) score low by design on a 16-surface polyglot corpus.
- **Scope & static/runtime limits**: Large-scale production monorepo runtime comparisons were not evaluated in `holdout_a3`. Runtime library scanning inspects dynamic linkage tables only; statically linked or vendored cryptographic code is not detected. A `survives` (`버팀`) label classifies the algorithm family only and does not verify key sizes, parameter choices, side-channel resistance, or protocol configuration.

## Reproducing the Benchmark

The retired `holdout_a3` benchmark corpus (`24` projects / `262` files), ground-truth catalog (`holdout_a3_catalog.json`), SHA-256 manifest (`HOLDOUT_A3_SHA256SUMS.txt`), provenance report (`PROVENANCE_A3.md`), ground-truth specification (`GROUND_TRUTH_SPEC.md`), and evaluation scripts (`grade_pqc_lock.py`, `pqc_eval_common.py`) are published as release assets on GitHub Release [`v0.6.0`](https://github.com/RISCON-Labs/pqc-inventory/releases/tag/v0.6.0):

```bash
# 1. Clone tag v0.6.0 and verify repository checksums & unit tests
git clone --branch v0.6.0 --depth 1 https://github.com/RISCON-Labs/pqc-inventory.git
cd pqc-inventory
sha256sum -c SHA256SUMS.txt
python3 -I -m unittest discover -s tests -v

# 2. Download and verify the retired holdout_a3 benchmark bundle from Release v0.6.0
curl -fLO https://github.com/RISCON-Labs/pqc-inventory/releases/download/v0.6.0/pqc-inventory-v0.6.0-holdout-a3.tar.gz
curl -fLO https://github.com/RISCON-Labs/pqc-inventory/releases/download/v0.6.0/pqc-inventory-v0.6.0-holdout-a3.tar.gz.sha256
sha256sum -c pqc-inventory-v0.6.0-holdout-a3.tar.gz.sha256
tar -xzf pqc-inventory-v0.6.0-holdout-a3.tar.gz
(cd pqc-inventory-v0.6.0-holdout-a3/holdout_a3 && sha256sum -c ../HOLDOUT_A3_SHA256SUMS.txt)
```

Normalizer bugs, baseline CLI flag issues, or ground-truth annotation disputes are welcome via GitHub Issues.

## License

Dual-licensed under either of [MIT License](LICENSE-MIT) or [Apache License, Version 2.0](LICENSE-APACHE) at your option (`Copyright (c) 2026 RISCON Co., Ltd. and pqc-inventory Contributors`). See [NOTICE](NOTICE).
