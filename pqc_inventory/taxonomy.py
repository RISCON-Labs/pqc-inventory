"""NIST PQC & Classical Cryptographic Taxonomy.

Standards verified against primary sources (2026-11-30):
  - NIST FIPS 203: ML-KEM (https://csrc.nist.gov/pubs/fips/203/final)
  - NIST FIPS 204: ML-DSA (https://csrc.nist.gov/pubs/fips/204/final)
  - NIST FIPS 205: SLH-DSA (https://csrc.nist.gov/pubs/fips/205/final)
  - NIST SP 800-208: LMS / HSS / XMSS / XMSS^MT (https://csrc.nist.gov/pubs/sp/800/208/final)
  - IETF RFC 10024: Hybrid Key Exchange in TLS 1.3 — X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024
  - NIST IR 8547: Transition to Post-Quantum Cryptography Standards
"""
from __future__ import annotations

from dataclasses import dataclass
import re

VERDICT_KO = {
    "broken": "깨짐",
    "survives": "버팀",
    "unknown": "모름",
}


@dataclass(frozen=True)
class AlgoSpec:
    canonical: str
    primitive: str  # pke, kem, signature, kex, ae, block-cipher, stream-cipher, hash, mac, kdf, xof, unknown
    verdict_en: str  # broken | survives | unknown
    quantum_cat: int  # NIST quantum security category (0 if broken/unknown)
    classical_bits: int
    replacement: str
    reason: str
    oid: str = ""

    @property
    def verdict_ko(self) -> str:
        return VERDICT_KO[self.verdict_en]


ALGO_CATALOG: dict[str, AlgoSpec] = {
    # --- Post-Quantum KEM & Hybrid Key Exchange (Survives) ---
    "ML-KEM-512": AlgoSpec("ML-KEM-512", "kem", "survives", 1, 128, "FIPS 203 ML-KEM-512/768", "Module-LWE KEM (FIPS 203)", "2.16.840.1.101.3.4.4.1"),
    "ML-KEM-768": AlgoSpec("ML-KEM-768", "kem", "survives", 3, 192, "FIPS 203 ML-KEM-768", "Module-LWE KEM (FIPS 203)", "2.16.840.1.101.3.4.4.2"),
    "ML-KEM-1024": AlgoSpec("ML-KEM-1024", "kem", "survives", 5, 256, "FIPS 203 ML-KEM-1024", "Module-LWE KEM (FIPS 203)", "2.16.840.1.101.3.4.4.3"),
    "ML-KEM": AlgoSpec("ML-KEM", "kem", "survives", 3, 192, "FIPS 203 ML-KEM", "Module-LWE KEM family (FIPS 203)"),
    "X25519MLKEM768": AlgoSpec("X25519MLKEM768", "kex", "survives", 3, 192, "RFC 10024 X25519MLKEM768", "TLS 1.3 Hybrid ECDH + FIPS 203 ML-KEM-768 (RFC 10024)"),
    "MLKEM768X25519-SHA256": AlgoSpec("mlkem768x25519-sha256", "kex", "survives", 3, 192, "OpenSSH PQ Hybrid ML-KEM-768 + X25519", "SSH Hybrid ECDH + FIPS 203 ML-KEM-768"),
    "SNTRUP761X25519-SHA512": AlgoSpec("sntrup761x25519-sha512", "kex", "survives", 3, 192, "OpenSSH PQ Hybrid sntrup761 + X25519", "SSH Hybrid Streamlined NTRU Prime + X25519"),
    "SECP256R1MLKEM768": AlgoSpec("SecP256r1MLKEM768", "kex", "survives", 3, 192, "RFC 10024 SecP256r1MLKEM768", "TLS 1.3 Hybrid P-256 + FIPS 203 ML-KEM-768 (RFC 10024)"),
    "SECP384R1MLKEM1024": AlgoSpec("SecP384r1MLKEM1024", "kex", "survives", 5, 256, "RFC 10024 SecP384r1MLKEM1024", "TLS 1.3 Hybrid P-384 + FIPS 203 ML-KEM-1024 (RFC 10024)"),

    # --- Post-Quantum Signatures (Survives) ---
    "ML-DSA-44": AlgoSpec("ML-DSA-44", "signature", "survives", 2, 128, "FIPS 204 ML-DSA-44", "Module-Lattice signature (FIPS 204)", "2.16.840.1.101.3.4.3.17"),
    "ML-DSA-65": AlgoSpec("ML-DSA-65", "signature", "survives", 3, 192, "FIPS 204 ML-DSA-65", "Module-Lattice signature (FIPS 204)", "2.16.840.1.101.3.4.3.18"),
    "ML-DSA-87": AlgoSpec("ML-DSA-87", "signature", "survives", 5, 256, "FIPS 204 ML-DSA-87", "Module-Lattice signature (FIPS 204)", "2.16.840.1.101.3.4.3.19"),
    "ML-DSA": AlgoSpec("ML-DSA", "signature", "survives", 3, 192, "FIPS 204 ML-DSA", "Module-Lattice signature family (FIPS 204)"),
    "SLH-DSA-SHA2-128S": AlgoSpec("SLH-DSA-SHA2-128s", "signature", "survives", 1, 128, "FIPS 205 SLH-DSA", "Stateless hash-based signature (FIPS 205)", "2.16.840.1.101.3.4.3.20"),
    "SLH-DSA-SHA2-128F": AlgoSpec("SLH-DSA-SHA2-128f", "signature", "survives", 1, 128, "FIPS 205 SLH-DSA", "Stateless hash-based signature (FIPS 205)", "2.16.840.1.101.3.4.3.21"),
    "SLH-DSA-SHA2-192S": AlgoSpec("SLH-DSA-SHA2-192s", "signature", "survives", 3, 192, "FIPS 205 SLH-DSA", "Stateless hash-based signature (FIPS 205)", "2.16.840.1.101.3.4.3.22"),
    "SLH-DSA-SHA2-192F": AlgoSpec("SLH-DSA-SHA2-192f", "signature", "survives", 3, 192, "FIPS 205 SLH-DSA", "Stateless hash-based signature (FIPS 205)", "2.16.840.1.101.3.4.3.23"),
    "SLH-DSA-SHA2-256S": AlgoSpec("SLH-DSA-SHA2-256s", "signature", "survives", 5, 256, "FIPS 205 SLH-DSA", "Stateless hash-based signature (FIPS 205)", "2.16.840.1.101.3.4.3.24"),
    "SLH-DSA-SHA2-256F": AlgoSpec("SLH-DSA-SHA2-256f", "signature", "survives", 5, 256, "FIPS 205 SLH-DSA", "Stateless hash-based signature (FIPS 205)", "2.16.840.1.101.3.4.3.25"),
    "SLH-DSA-SHAKE-128S": AlgoSpec("SLH-DSA-SHAKE-128s", "signature", "survives", 1, 128, "FIPS 205 SLH-DSA", "Stateless hash-based signature (FIPS 205)", "2.16.840.1.101.3.4.3.26"),
    "SLH-DSA-SHAKE-128F": AlgoSpec("SLH-DSA-SHAKE-128f", "signature", "survives", 1, 128, "FIPS 205 SLH-DSA", "Stateless hash-based signature (FIPS 205)", "2.16.840.1.101.3.4.3.27"),
    "SLH-DSA-SHAKE-192S": AlgoSpec("SLH-DSA-SHAKE-192s", "signature", "survives", 3, 192, "FIPS 205 SLH-DSA", "Stateless hash-based signature (FIPS 205)", "2.16.840.1.101.3.4.3.28"),
    "SLH-DSA-SHAKE-192F": AlgoSpec("SLH-DSA-SHAKE-192f", "signature", "survives", 3, 192, "FIPS 205 SLH-DSA", "Stateless hash-based signature (FIPS 205)", "2.16.840.1.101.3.4.3.29"),
    "SLH-DSA-SHAKE-256S": AlgoSpec("SLH-DSA-SHAKE-256s", "signature", "survives", 5, 256, "FIPS 205 SLH-DSA", "Stateless hash-based signature (FIPS 205)", "2.16.840.1.101.3.4.3.30"),
    "SLH-DSA-SHAKE-256F": AlgoSpec("SLH-DSA-SHAKE-256f", "signature", "survives", 5, 256, "FIPS 205 SLH-DSA", "Stateless hash-based signature (FIPS 205)", "2.16.840.1.101.3.4.3.31"),
    "SLH-DSA": AlgoSpec("SLH-DSA", "signature", "survives", 1, 128, "FIPS 205 SLH-DSA", "Stateless hash-based signature family (FIPS 205)"),
    "LMS": AlgoSpec("LMS", "signature", "survives", 5, 256, "SP 800-208 LMS/HSS", "Stateful hash-based signature (SP 800-208)"),
    "HSS": AlgoSpec("HSS", "signature", "survives", 5, 256, "SP 800-208 HSS", "Hierarchical stateful hash-based signature (SP 800-208)"),
    "XMSS": AlgoSpec("XMSS", "signature", "survives", 5, 256, "SP 800-208 XMSS", "Stateful hash-based signature (SP 800-208)"),
    "XMSSMT": AlgoSpec("XMSS^MT", "signature", "survives", 5, 256, "SP 800-208 XMSS^MT", "Multi-tree stateful hash-based signature (SP 800-208)"),

    # --- Classical Public-Key Primitives (Broken under Shor's algorithm) ---
    "RSA": AlgoSpec("RSA", "pke", "broken", 0, 112, "FIPS 203 ML-KEM / FIPS 204 ML-DSA", "Integer factorization broken by Shor's algorithm", "1.2.840.113549.1.1.1"),
    "RSA-1024": AlgoSpec("RSA-1024", "pke", "broken", 0, 80, "FIPS 203 ML-KEM / FIPS 204 ML-DSA", "Integer factorization broken classically and by Shor's algorithm", "1.2.840.113549.1.1.1"),
    "RSA-2048": AlgoSpec("RSA-2048", "pke", "broken", 0, 112, "FIPS 203 ML-KEM-768 / FIPS 204 ML-DSA-65", "Premise: RSA-2048 integer factorization broken by quantum Shor", "1.2.840.113549.1.1.1"),
    "RSA-3072": AlgoSpec("RSA-3072", "pke", "broken", 0, 128, "FIPS 203 ML-KEM-768 / FIPS 204 ML-DSA-65", "Integer factorization broken by Shor's algorithm", "1.2.840.113549.1.1.1"),
    "RSA-4096": AlgoSpec("RSA-4096", "pke", "broken", 0, 140, "FIPS 203 ML-KEM-1024 / FIPS 204 ML-DSA-87", "Integer factorization broken by Shor's algorithm", "1.2.840.113549.1.1.1"),
    "RSA-PSS": AlgoSpec("RSA-PSS", "signature", "broken", 0, 112, "FIPS 204 ML-DSA-65 + FIPS 205 SLH-DSA", "RSA signature broken by Shor's algorithm", "1.2.840.113549.1.1.10"),
    "RSA-OAEP": AlgoSpec("RSA-OAEP", "pke", "broken", 0, 112, "FIPS 203 ML-KEM-768", "RSA encryption broken by Shor's algorithm", "1.2.840.113549.1.1.7"),
    "DSA": AlgoSpec("DSA", "signature", "broken", 0, 112, "FIPS 204 ML-DSA-65", "Finite-field discrete logarithm broken by Shor's algorithm", "1.2.840.10040.4.1"),
    "DH": AlgoSpec("DH", "kex", "broken", 0, 112, "RFC 10024 X25519MLKEM768 / FIPS 203 ML-KEM", "Finite-field discrete logarithm broken by Shor's algorithm"),
    "FFDHE2048": AlgoSpec("FFDHE2048", "kex", "broken", 0, 112, "RFC 10024 X25519MLKEM768", "Finite-field discrete logarithm broken by Shor's algorithm"),
    "ECDSA": AlgoSpec("ECDSA", "signature", "broken", 0, 128, "FIPS 204 ML-DSA-65 + FIPS 205 SLH-DSA", "Elliptic-curve discrete logarithm broken by Shor's algorithm", "1.2.840.10045.2.1"),
    "ECDSA-P256": AlgoSpec("ECDSA-P256", "signature", "broken", 0, 128, "FIPS 204 ML-DSA-65 + FIPS 205 SLH-DSA", "ECDLP over secp256r1 broken by Shor's algorithm", "1.2.840.10045.4.3.2"),
    "ECDSA-P384": AlgoSpec("ECDSA-P384", "signature", "broken", 0, 192, "FIPS 204 ML-DSA-87 + FIPS 205 SLH-DSA", "ECDLP over secp384r1 broken by Shor's algorithm", "1.2.840.10045.4.3.3"),
    "ECDSA-P521": AlgoSpec("ECDSA-P521", "signature", "broken", 0, 256, "FIPS 204 ML-DSA-87 + FIPS 205 SLH-DSA", "ECDLP over secp521r1 broken by Shor's algorithm", "1.2.840.10045.4.3.4"),
    "ECDSA-SECP256K1": AlgoSpec("ECDSA-secp256k1", "signature", "broken", 0, 128, "FIPS 204 ML-DSA-65", "ECDLP over secp256k1 broken by Shor's algorithm"),
    "ECDH": AlgoSpec("ECDH", "kex", "broken", 0, 128, "RFC 10024 X25519MLKEM768 / FIPS 203 ML-KEM", "Elliptic-curve discrete logarithm broken by Shor's algorithm"),
    "ECDHE-P256": AlgoSpec("ECDHE-P256", "kex", "broken", 0, 128, "RFC 10024 SecP256r1MLKEM768 / X25519MLKEM768", "ECDLP over P-256 broken by Shor's algorithm"),
    "ECDHE-P384": AlgoSpec("ECDHE-P384", "kex", "broken", 0, 192, "RFC 10024 SecP384r1MLKEM1024", "ECDLP over P-384 broken by Shor's algorithm"),
    "X25519": AlgoSpec("X25519", "kex", "broken", 0, 128, "RFC 10024 X25519MLKEM768", "Curve25519 ECDLP broken by Shor's algorithm", "1.3.101.110"),
    "X448": AlgoSpec("X448", "kex", "broken", 0, 224, "RFC 10024 X25519MLKEM768 / FIPS 203 ML-KEM-1024", "Curve448 ECDLP broken by Shor's algorithm", "1.3.101.111"),
    "ED25519": AlgoSpec("Ed25519", "signature", "broken", 0, 128, "FIPS 204 ML-DSA-65 + FIPS 205 SLH-DSA", "Twisted Edwards Curve25519 ECDLP broken by Shor's algorithm", "1.3.101.112"),
    "ED448": AlgoSpec("Ed448", "signature", "broken", 0, 224, "FIPS 204 ML-DSA-87 + FIPS 205 SLH-DSA", "Curve448 ECDLP broken by Shor's algorithm", "1.3.101.113"),

    # --- JWT / JWS Algorithms ---
    "RS256": AlgoSpec("RS256", "signature", "broken", 0, 112, "ML-DSA-65 (COSE/JOSE PQC) or HS256 (symmetric)", "JWS RSASSA-PKCS1-v1_5 SHA-256 broken by Shor's algorithm"),
    "RS384": AlgoSpec("RS384", "signature", "broken", 0, 112, "ML-DSA-65 or HS384", "JWS RSASSA-PKCS1-v1_5 SHA-384 broken by Shor's algorithm"),
    "RS512": AlgoSpec("RS512", "signature", "broken", 0, 112, "ML-DSA-87 or HS512", "JWS RSASSA-PKCS1-v1_5 SHA-512 broken by Shor's algorithm"),
    "PS256": AlgoSpec("PS256", "signature", "broken", 0, 112, "ML-DSA-65", "JWS RSASSA-PSS SHA-256 broken by Shor's algorithm"),
    "PS384": AlgoSpec("PS384", "signature", "broken", 0, 112, "ML-DSA-65", "JWS RSASSA-PSS SHA-384 broken by Shor's algorithm"),
    "PS512": AlgoSpec("PS512", "signature", "broken", 0, 112, "ML-DSA-87", "JWS RSASSA-PSS SHA-512 broken by Shor's algorithm"),
    "ES256": AlgoSpec("ES256", "signature", "broken", 0, 128, "ML-DSA-65", "JWS ECDSA P-256 SHA-256 broken by Shor's algorithm"),
    "ES384": AlgoSpec("ES384", "signature", "broken", 0, 192, "ML-DSA-87", "JWS ECDSA P-384 SHA-384 broken by Shor's algorithm"),
    "ES512": AlgoSpec("ES512", "signature", "broken", 0, 256, "ML-DSA-87", "JWS ECDSA P-521 SHA-512 broken by Shor's algorithm"),
    "ES256K": AlgoSpec("ES256K", "signature", "broken", 0, 128, "ML-DSA-65", "JWS ECDSA secp256k1 broken by Shor's algorithm"),
    "EDDSA": AlgoSpec("EdDSA", "signature", "broken", 0, 128, "ML-DSA-65 + SLH-DSA", "JWS Ed25519/Ed448 broken by Shor's algorithm"),
    "HS256": AlgoSpec("HS256", "mac", "survives", 1, 256, "Keep HS256/HS384 (>=256-bit random secret)", "JWS HMAC-SHA256 symmetric MAC survives Shor (Grover halves key search)"),
    "HS384": AlgoSpec("HS384", "mac", "survives", 3, 384, "Keep HS384", "JWS HMAC-SHA384 symmetric MAC survives quantum attacks"),
    "HS512": AlgoSpec("HS512", "mac", "survives", 5, 512, "Keep HS512", "JWS HMAC-SHA512 symmetric MAC survives quantum attacks"),
    "JWT-NONE": AlgoSpec("JWT-none", "signature", "broken", 0, 0, "HS256 or ML-DSA-65", "Unauthenticated JWT 'none' algorithm"),

    # --- Symmetric Encryption, Hash, MAC, KDF (Survives vs Weak Classical Broken) ---
    "AES-256-GCM": AlgoSpec("AES-256-GCM", "ae", "survives", 5, 256, "Keep AES-256-GCM", "256-bit symmetric AEAD retains ~128-bit security under Grover", "2.16.840.1.101.3.4.1.46"),
    "AES-192-GCM": AlgoSpec("AES-192-GCM", "ae", "survives", 3, 192, "Keep or upgrade to AES-256-GCM", "192-bit symmetric AEAD retains ~96-bit security under Grover"),
    "AES-128-GCM": AlgoSpec("AES-128-GCM", "ae", "survives", 1, 128, "Prefer AES-256-GCM for CNSA 2.0", "Symmetric AEAD unaffected by Shor (Grover reduces 128-bit key to ~64-bit quantum work)", "2.16.840.1.101.3.4.1.6"),
    "AES-256-CBC": AlgoSpec("AES-256-CBC", "block-cipher", "survives", 5, 256, "Keep AES-256 (prefer AEAD GCM)", "256-bit symmetric cipher survives Shor/Grover", "2.16.840.1.101.3.4.1.42"),
    "AES-128-CBC": AlgoSpec("AES-128-CBC", "block-cipher", "survives", 1, 128, "Prefer AES-256-GCM", "128-bit symmetric cipher unaffected by Shor"),
    "AES-256": AlgoSpec("AES-256", "block-cipher", "survives", 5, 256, "Keep AES-256", "256-bit symmetric cipher retains ~128-bit security under Grover"),
    "AES-128": AlgoSpec("AES-128", "block-cipher", "survives", 1, 128, "Prefer AES-256", "Symmetric cipher unaffected by Shor"),
    "CHACHA20-POLY1305": AlgoSpec("ChaCha20-Poly1305", "ae", "survives", 5, 256, "Keep ChaCha20-Poly1305", "256-bit symmetric AEAD retains ~128-bit security under Grover"),
    "SHA-256": AlgoSpec("SHA-256", "hash", "survives", 1, 256, "Keep SHA-256 / SHA3-256", "Cryptographic hash survives quantum attacks (Brassard-Hoyer-Tapp collision >= 85-bit, preimage 128-bit)", "2.16.840.1.101.3.4.2.1"),
    "SHA-384": AlgoSpec("SHA-384", "hash", "survives", 3, 384, "Keep SHA-384", "Cryptographic hash survives quantum attacks", "2.16.840.1.101.3.4.2.2"),
    "SHA-512": AlgoSpec("SHA-512", "hash", "survives", 5, 512, "Keep SHA-512", "Cryptographic hash survives quantum attacks", "2.16.840.1.101.3.4.2.3"),
    "SHA-224": AlgoSpec("SHA-224", "hash", "survives", 1, 224, "Prefer SHA-256", "SHA-2 hash survives Shor"),
    "SHA3-256": AlgoSpec("SHA3-256", "hash", "survives", 1, 256, "Keep SHA3-256", "Keccak sponge hash (FIPS 202) survives quantum attacks", "2.16.840.1.101.3.4.2.8"),
    "SHA3-384": AlgoSpec("SHA3-384", "hash", "survives", 3, 384, "Keep SHA3-384", "Keccak sponge hash (FIPS 202) survives quantum attacks", "2.16.840.1.101.3.4.2.9"),
    "SHA3-512": AlgoSpec("SHA3-512", "hash", "survives", 5, 512, "Keep SHA3-512", "Keccak sponge hash (FIPS 202) survives quantum attacks", "2.16.840.1.101.3.4.2.10"),
    "SHAKE128": AlgoSpec("SHAKE128", "xof", "survives", 1, 128, "Keep SHAKE128/256", "FIPS 202 extendable-output function survives Shor", "2.16.840.1.101.3.4.2.11"),
    "SHAKE256": AlgoSpec("SHAKE256", "xof", "survives", 5, 256, "Keep SHAKE256", "FIPS 202 extendable-output function survives quantum attacks", "2.16.840.1.101.3.4.2.12"),
    "BLAKE2B": AlgoSpec("BLAKE2b", "hash", "survives", 5, 512, "Keep BLAKE2b", "Cryptographic hash survives quantum attacks"),
    "BLAKE2S": AlgoSpec("BLAKE2s", "hash", "survives", 1, 256, "Keep BLAKE2s", "Cryptographic hash survives quantum attacks"),
    "BLAKE3": AlgoSpec("BLAKE3", "hash", "survives", 1, 256, "Keep BLAKE3", "256-bit cryptographic hash survives quantum attacks"),
    "HMAC-SHA256": AlgoSpec("HMAC-SHA256", "mac", "survives", 1, 256, "Keep HMAC-SHA256", "Symmetric MAC survives quantum attacks"),
    "HMAC-SHA384": AlgoSpec("HMAC-SHA384", "mac", "survives", 3, 384, "Keep HMAC-SHA384", "Symmetric MAC survives quantum attacks"),
    "HMAC-SHA512": AlgoSpec("HMAC-SHA512", "mac", "survives", 5, 512, "Keep HMAC-SHA512", "Symmetric MAC survives quantum attacks"),
    "HMAC": AlgoSpec("HMAC", "mac", "survives", 1, 256, "Keep HMAC with SHA-256+", "Symmetric MAC survives Shor"),
    "HKDF": AlgoSpec("HKDF", "kdf", "survives", 1, 256, "Keep HKDF-SHA256+", "Symmetric KDF survives quantum attacks"),
    "PBKDF2": AlgoSpec("PBKDF2", "kdf", "survives", 1, 256, "Keep PBKDF2-HMAC-SHA256+", "Password KDF unaffected by Shor"),
    "SCRYPT": AlgoSpec("scrypt", "kdf", "survives", 1, 256, "Keep scrypt", "Memory-hard KDF unaffected by Shor"),
    "ARGON2": AlgoSpec("Argon2id", "kdf", "survives", 1, 256, "Keep Argon2id", "Memory-hard KDF unaffected by Shor"),
    "BCRYPT": AlgoSpec("bcrypt", "kdf", "survives", 1, 192, "Keep bcrypt or Argon2id", "Password hashing KDF unaffected by Shor"),

    # --- Classically Broken Hash / Cipher ---
    "SHA-1": AlgoSpec("SHA-1", "hash", "broken", 0, 63, "SHA-256 or SHA3-256", "Collision-broken classically (SHAttered) and weak under quantum search", "1.3.14.3.2.26"),
    "MD5": AlgoSpec("MD5", "hash", "broken", 0, 18, "SHA-256 or SHA3-256", "Collision-broken classically"),
    "3DES": AlgoSpec("3DES", "block-cipher", "broken", 0, 112, "AES-256-GCM", "Deprecated 64-bit block cipher (Sweet32) and reduced quantum security"),
    "DES": AlgoSpec("DES", "block-cipher", "broken", 0, 56, "AES-256-GCM", "56-bit key trivially broken"),
    "RC4": AlgoSpec("RC4", "stream-cipher", "broken", 0, 40, "AES-256-GCM / ChaCha20-Poly1305", "Broken stream cipher"),

    # --- Unknown / Unresolved Dynamic ---
    "DYNAMIC-ALGO": AlgoSpec("Dynamic-Crypto-Algorithm", "unknown", "unknown", 0, 0, "Pin explicit PQC/symmetric allowlist", "Algorithm name resolved dynamically at runtime; static inspection cannot verify quantum resistance"),
    "UNKNOWN-TLS": AlgoSpec("Unverified-TLS-Endpoint", "unknown", "unknown", 0, 0, "Inspect endpoint reachability and TLS config", "TLS handshake did not complete or returned unparsed group"),
    "DNSSEC-UNSIGNED": AlgoSpec("DNSSEC-Unsigned-Zone", "unknown", "unknown", 0, 0, "Deploy PQC-ready DNSSEC or out-of-band integrity", "No DNSKEY record published in zone; DNS responses rely on transport security"),
    "DKIM-UNOBSERVED": AlgoSpec("DKIM-Selector-Unobserved", "unknown", "unknown", 0, 0, "Supply active DKIM selector list from mail provider", "No public _domainkey TXT record found across standard selectors"),
}

ALIASES: dict[str, str] = {
    "SHA256": "SHA-256",
    "SHA_256": "SHA-256",
    "SHA-2-256": "SHA-256",
    "SHA384": "SHA-384",
    "SHA_384": "SHA-384",
    "SHA512": "SHA-512",
    "SHA_512": "SHA-512",
    "SHA224": "SHA-224",
    "SHA1": "SHA-1",
    "SHA_1": "SHA-1",
    "SHA3_256": "SHA3-256",
    "SHA3_384": "SHA3-384",
    "SHA3_512": "SHA3-512",
    "SHAKE_128": "SHAKE128",
    "SHAKE-128": "SHAKE128",
    "SHAKE_256": "SHAKE256",
    "SHAKE-256": "SHAKE256",
    "PRIME256V1": "ECDSA-P256",
    "SECP256R1": "ECDSA-P256",
    "NISTP256": "ECDSA-P256",
    "P-256": "ECDSA-P256",
    "P256": "ECDSA-P256",
    "SECP384R1": "ECDSA-P384",
    "NISTP384": "ECDSA-P384",
    "P-384": "ECDSA-P384",
    "P384": "ECDSA-P384",
    "SECP521R1": "ECDSA-P521",
    "NISTP521": "ECDSA-P521",
    "P-521": "ECDSA-P521",
    "P521": "ECDSA-P521",
    "SECP256K1": "ECDSA-SECP256K1",
    "CURVE25519": "X25519",
    "SSH-ED25519": "ED25519",
    "SK-SSH-ED25519@OPENSSH.COM": "ED25519",
    "SSH-RSA": "RSA",
    "RSA-SHA2-256": "RSA",
    "RSA-SHA2-512": "RSA",
    "SSH-DSS": "DSA",
    "ECDSA-SHA2-NISTP256": "ECDSA-P256",
    "ECDSA-SHA2-NISTP384": "ECDSA-P384",
    "ECDSA-SHA2-NISTP521": "ECDSA-P521",
    "SHA256WITHRSAENCRYPTION": "RSA",
    "SHA384WITHRSAENCRYPTION": "RSA",
    "SHA512WITHRSAENCRYPTION": "RSA",
    "ECDSA-WITH-SHA256": "ECDSA-P256",
    "ECDSA-WITH-SHA384": "ECDSA-P384",
    "ECDSA-WITH-SHA512": "ECDSA-P521",
    "ECDSA_SECP256R1_SHA256": "ECDSA-P256",
    "ECDSA_SECP384R1_SHA384": "ECDSA-P384",
    "RSA_PSS_RSAE_SHA256": "RSA-PSS",
    "RSA_PSS_RSAE_SHA384": "RSA-PSS",
    "RSA_PKCS1_SHA256": "RSA",
    "TLS_AES_256_GCM_SHA384": "AES-256-GCM",
    "TLS_AES_128_GCM_SHA256": "AES-128-GCM",
    "TLS_CHACHA20_POLY1305_SHA256": "CHACHA20-POLY1305",
    "CHACHA20POLY1305": "CHACHA20-POLY1305",
    "AES256-GCM": "AES-256-GCM",
    "AES128-GCM": "AES-128-GCM",
    "AES-GCM": "AES-256-GCM",
    "AES-CBC": "AES-256-CBC",
    "MLKEM512": "ML-KEM-512",
    "MLKEM768": "ML-KEM-768",
    "MLKEM1024": "ML-KEM-1024",
    "MLKEM": "ML-KEM",
    "KYBER512": "ML-KEM-512",
    "KYBER768": "ML-KEM-768",
    "KYBER1024": "ML-KEM-1024",
    "MLDSA44": "ML-DSA-44",
    "MLDSA65": "ML-DSA-65",
    "MLDSA87": "ML-DSA-87",
    "MLDSA": "ML-DSA",
    "DILITHIUM2": "ML-DSA-44",
    "DILITHIUM3": "ML-DSA-65",
    "DILITHIUM5": "ML-DSA-87",
    "SPHINCS+": "SLH-DSA",
    "ARGON2ID": "ARGON2",
    "ARGON2I": "ARGON2",
    "DES-EDE3-CBC": "3DES",
    "TRIPLEDES": "3DES",
    "CURVE25519-SHA256": "X25519",
    "CURVE25519-SHA256@LIBSSH.ORG": "X25519",
    "SNTRUP761X25519-SHA512@OPENSSH.COM": "SNTRUP761X25519-SHA512",
    "DIFFIE-HELLMAN-GROUP14-SHA256": "DH",
    "DIFFIE-HELLMAN-GROUP16-SHA512": "DH",
    "DIFFIE-HELLMAN-GROUP18-SHA512": "DH",
    "DIFFIE-HELLMAN-GROUP-EXCHANGE-SHA256": "DH",
    "DIFFIE-HELLMAN-GROUP1-SHA1": "DH",
    "DIFFIE-HELLMAN-GROUP14-SHA1": "DH",
    "CHACHA20-POLY1305@OPENSSH.COM": "CHACHA20-POLY1305",
    "AES256-GCM@OPENSSH.COM": "AES-256-GCM",
    "AES128-GCM@OPENSSH.COM": "AES-128-GCM",
    "AES256-CTR": "AES-256",
    "AES128-CTR": "AES-128",
    "HMAC-SHA2-256": "HMAC-SHA256",
    "HMAC-SHA2-256-ETM@OPENSSH.COM": "HMAC-SHA256",
    "HMAC-SHA2-512": "HMAC-SHA512",
    "HMAC-SHA2-512-ETM@OPENSSH.COM": "HMAC-SHA512",
    "RSA-SHA256": "RSA",
    "RSA-SHA384": "RSA",
    "RSA-SHA512": "RSA",
    "RSA-SHA1": "RSA",
    "ECDHE-RSA-AES256-GCM-SHA384": "ECDHE-P256",
    "ECDHE-RSA-AES128-GCM-SHA256": "ECDHE-P256",
    "ECDHE-ECDSA-AES256-GCM-SHA384": "ECDSA-P384",
    "ECDHE-ECDSA-AES128-GCM-SHA256": "ECDSA-P256",
    "ECDHE-RSA-CHACHA20-POLY1305": "ECDHE-P256",
    "ECDHE-ECDSA-CHACHA20-POLY1305": "ECDSA-P256",
    "DHE-RSA-AES256-GCM-SHA384": "DH",
    "ECDH-SHA2-NISTP256": "ECDHE-P256",
    "ECDH-SHA2-NISTP384": "ECDHE-P384",
    "ECDH-SHA2-NISTP521": "ECDSA-P521",
    "CURVEP256": "ECDHE-P256",
    "CURVEP384": "ECDHE-P384",
    "CURVEP521": "ECDSA-P521",
    "X9_62_PRIME256V1": "ECDSA-P256",
    "X9-62-PRIME256V1": "ECDSA-P256",
    "AES256-CBC": "AES-256-CBC",
    "AES128-CBC": "AES-128-CBC",
    "DES3": "3DES",
}

DNSSEC_ALG_MAP: dict[int, str] = {
    5: "RSA",
    7: "RSA",
    8: "RSA",
    10: "RSA",
    13: "ECDSA-P256",
    14: "ECDSA-P384",
    15: "ED25519",
    16: "ED448",
}


def resolve_algo(raw_name: str, surface: str = "repo") -> AlgoSpec:
    """Resolve an observed algorithm token into a canonical AlgoSpec."""
    token = raw_name.strip().upper().replace(" ", "-")
    token = re.sub(r"^EVP_", "", token)
    if surface == "tls-kex":
        if token in ("X25519MLKEM768", "SECP256R1MLKEM768", "SECP384R1MLKEM1024"):
            return ALGO_CATALOG[token]
        if token in ("PRIME256V1", "P-256", "SECP256R1"):
            return ALGO_CATALOG["ECDHE-P256"]
        if token in ("SECP384R1", "P-384"):
            return ALGO_CATALOG["ECDHE-P384"]
    if token in ALGO_CATALOG:
        return ALGO_CATALOG[token]
    if token in ALIASES:
        return ALGO_CATALOG[ALIASES[token]]
    # Prefix normalization for SLH-DSA / ML-DSA / ML-KEM / RSA-bits
    if token.startswith("SLH-DSA") or token.startswith("SLH_DSA"):
        norm_slh = token.replace("_", "-")
        return ALGO_CATALOG.get(norm_slh, ALGO_CATALOG["SLH-DSA"])
    if token.startswith("ML-DSA") or token.startswith("ML_DSA"):
        norm_mld = token.replace("_", "-")
        return ALGO_CATALOG.get(norm_mld, ALGO_CATALOG["ML-DSA"])
    if token.startswith("ML-KEM") or token.startswith("ML_KEM"):
        norm_mlk = token.replace("_", "-")
        return ALGO_CATALOG.get(norm_mlk, ALGO_CATALOG["ML-KEM"])
    m_rsa = re.match(r"^RSA[-_]?(\d{3,4})$", token)
    if m_rsa:
        bits = int(m_rsa.group(1))
        key = f"RSA-{bits}"
        if key in ALGO_CATALOG:
            return ALGO_CATALOG[key]
        return AlgoSpec(key, "pke", "broken", 0, 112, "FIPS 203 ML-KEM / FIPS 204 ML-DSA", f"RSA-{bits} broken by Shor's algorithm")
    return AlgoSpec(
        canonical=raw_name.strip() or "Unclassified-Algorithm",
        primitive="unknown",
        verdict_en="unknown",
        quantum_cat=0,
        classical_bits=0,
        replacement="Manual review against NIST FIPS 203/204/205",
        reason=f"Unrecognized or custom cryptographic identifier '{raw_name}'",
    )
