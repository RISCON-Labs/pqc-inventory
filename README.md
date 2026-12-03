# pqc-inventory

Post-Quantum Cryptographic Asset Inventory & CycloneDX v1.6 CBOM Generator.

## Premise & Classification
Assuming integer factorization and discrete logarithm primitives (RSA, DH, DSA, ECDH/X25519, ECDSA, Ed25519) are broken under quantum attacks (Shor's algorithm):
- **`깨짐` (`broken`)**: Classical public-key primitives (`RSA`, `DH`, `DSA`, `ECDH`, `X25519`, `ECDSA`, `Ed25519`, `RS256`, `ES256`, `EdDSA`, etc.) and classically broken hashes/ciphers (`MD5`, `SHA-1`, `DES`, `3DES`, `RC4`).
- **`버팀` (`survives`)**: Symmetric ciphers, cryptographic hashes, MACs, and KDFs (`AES-256-GCM`, `ChaCha20-Poly1305`, `SHA-256`, `SHA-384`, `SHA-512`, `SHA3-*`, `SHAKE*`, `HMAC-*`, `HS256+`, `HKDF`, `Argon2id`) plus NIST post-quantum and hybrid standards:
  - Key Encapsulation: **ML-KEM** ([NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final))
  - Digital Signatures: **ML-DSA** ([NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)), **SLH-DSA** ([NIST FIPS 205](https://csrc.nist.gov/pubs/fips/205/final))
  - Stateful Firmware Signatures: **LMS / HSS / XMSS** ([NIST SP 800-208](https://csrc.nist.gov/pubs/sp/800/208/final))
  - Hybrid TLS 1.3 Key Exchange: **X25519MLKEM768**, **SecP256r1MLKEM768**, **SecP384r1MLKEM1024** ([RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.txt))
- **`모름` (`unknown`)**: Dynamically resolved runtime algorithms, unsigned DNS zones, unobserved DKIM selectors, or unreachable endpoints.

## Safety Boundaries (Fail-Closed)
`pqc-inventory` strictly blocks opening secret keys (`keys/`, `*.key`, `*.p12`, `id_rsa`, `id_ed25519`, PEM files containing `PRIVATE KEY`), `.env` / `.dev.vars` files, release staging folders, raw data vaults, and process memory or environment dumps (`/proc/*/mem`, `/proc/*/environ`, `/proc/*/fd/*`).

## Usage
```bash
python3 -I pqc-inventory.py scan \
  --repo /path/to/repo \
  --domain example.com \
  --zone example.com \
  --out cbom.json

# Read-only runtime scan of listening TCP processes' linked crypto libraries (otool -L / ldd, zero memory/key reads):
python3 -I pqc-inventory.py scan --runtime-scan --out runtime-cbom.json

# Or load targets and extra excluded prefixes from an external JSON file (see targets.example.json):
python3 -I pqc-inventory.py scan --config targets.example.json --out cbom.json
```

## License

Dual-licensed under either of [MIT License](LICENSE-MIT) or [Apache License, Version 2.0](LICENSE-APACHE) at your option (`Copyright (c) 2026 RISCON Co., Ltd. and pqc-inventory Contributors`). See [NOTICE](NOTICE).
