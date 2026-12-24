"""NIST PQC & Classical Cryptographic Taxonomy (v0.7.2).

Standards verified against primary sources (2026-12-04):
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
    "not_applicable": "해당없음",
}

FAMILY_TO_QUANTUM_STATUS: dict[str, str] = {
    "RSA": "QUANTUM_VULNERABLE",
    "DSA": "QUANTUM_VULNERABLE",
    "DH": "QUANTUM_VULNERABLE",
    "ECDSA": "QUANTUM_VULNERABLE",
    "ECDH": "QUANTUM_VULNERABLE",
    "X25519": "QUANTUM_VULNERABLE",
    "X448": "QUANTUM_VULNERABLE",
    "ED25519": "QUANTUM_VULNERABLE",
    "ED448": "QUANTUM_VULNERABLE",
    "ML-KEM": "QUANTUM_SAFE_PQC",
    "ML-DSA": "QUANTUM_SAFE_PQC",
    "SLH-DSA": "QUANTUM_SAFE_PQC",
    "STATEFUL-HBS": "QUANTUM_SAFE_PQC",
    "FN-DSA": "QUANTUM_SAFE_PQC",
    "HQC": "QUANTUM_SAFE_PQC",
    "PQC-OTHER": "QUANTUM_SAFE_PQC",
    "PQC-HYBRID-KEX": "QUANTUM_SAFE_PQC",
    "DES": "SYMMETRIC_WEAK",
    "3DES": "SYMMETRIC_WEAK",
    "RC4": "SYMMETRIC_WEAK",
    "RC2": "SYMMETRIC_WEAK",
    "BLOWFISH": "SYMMETRIC_WEAK",
    "AES-ECB": "SYMMETRIC_WEAK",
    "JWT-NONE": "SYMMETRIC_WEAK",
    "AES": "SYMMETRIC_STRONG",
    "CHACHA20-POLY1305": "SYMMETRIC_STRONG",
    "HMAC": "SYMMETRIC_STRONG",
    "KDF": "SYMMETRIC_STRONG",
    "MD4": "HASH_WEAK",
    "MD5": "HASH_WEAK",
    "SHA-1": "HASH_WEAK",
    "SHA-2": "HASH_STRONG",
    "SHA-3": "HASH_STRONG",
    "BLAKE": "HASH_STRONG",
    "UNKNOWN": "UNKNOWN",
    # Assets that are not algorithms (keys, certificates, protocol sessions, random draws) carry no quantum status
    "DRBG": "NOT_APPLICABLE",
    "KEY-MATERIAL": "NOT_APPLICABLE",
    "CERTIFICATE": "NOT_APPLICABLE",
    "PROTOCOL": "NOT_APPLICABLE",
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
    family: str = "UNKNOWN"

    @property
    def verdict_ko(self) -> str:
        return VERDICT_KO[self.verdict_en]

    @property
    def quantum_status(self) -> str:
        return FAMILY_TO_QUANTUM_STATUS.get(self.family, "UNKNOWN")


ALGO_CATALOG: dict[str, AlgoSpec] = {
    # --- Post-Quantum KEM & Hybrid Key Exchange (QUANTUM_SAFE_PQC) ---
    "ML-KEM-512": AlgoSpec("ML-KEM-512", "kem", "survives", 1, 128, "FIPS 203 ML-KEM-512/768", "Module-LWE KEM (FIPS 203)", "2.16.840.1.101.3.4.4.1", "ML-KEM"),
    "ML-KEM-768": AlgoSpec("ML-KEM-768", "kem", "survives", 3, 192, "FIPS 203 ML-KEM-768", "Module-LWE KEM (FIPS 203)", "2.16.840.1.101.3.4.4.2", "ML-KEM"),
    "ML-KEM-1024": AlgoSpec("ML-KEM-1024", "kem", "survives", 5, 256, "FIPS 203 ML-KEM-1024", "Module-LWE KEM (FIPS 203)", "2.16.840.1.101.3.4.4.3", "ML-KEM"),
    "ML-KEM": AlgoSpec("ML-KEM", "kem", "survives", 3, 192, "FIPS 203 ML-KEM", "Module-LWE KEM family (FIPS 203)", "", "ML-KEM"),
    "X25519MLKEM768": AlgoSpec("X25519MLKEM768", "kex", "survives", 3, 192, "RFC 10024 X25519MLKEM768", "TLS 1.3 Hybrid ECDH + FIPS 203 ML-KEM-768 (RFC 10024)", "", "PQC-HYBRID-KEX"),
    "X448MLKEM1024": AlgoSpec("X448MLKEM1024", "kex", "survives", 5, 256, "Hybrid X448 + ML-KEM-1024", "TLS 1.3 Hybrid X448 + FIPS 203 ML-KEM-1024", "", "PQC-HYBRID-KEX"),
    "MLKEM768X25519-SHA256": AlgoSpec("mlkem768x25519-sha256", "kex", "survives", 3, 192, "OpenSSH PQ Hybrid ML-KEM-768 + X25519", "SSH Hybrid ECDH + FIPS 203 ML-KEM-768", "", "PQC-HYBRID-KEX"),
    "SNTRUP761X25519-SHA512": AlgoSpec("sntrup761x25519-sha512", "kex", "survives", 3, 192, "OpenSSH PQ Hybrid sntrup761 + X25519", "SSH Hybrid Streamlined NTRU Prime + X25519", "", "PQC-HYBRID-KEX"),
    "SECP256R1MLKEM768": AlgoSpec("SecP256r1MLKEM768", "kex", "survives", 3, 192, "RFC 10024 SecP256r1MLKEM768", "TLS 1.3 Hybrid P-256 + FIPS 203 ML-KEM-768 (RFC 10024)", "", "PQC-HYBRID-KEX"),
    "SECP384R1MLKEM1024": AlgoSpec("SecP384r1MLKEM1024", "kex", "survives", 5, 256, "RFC 10024 SecP384r1MLKEM1024", "TLS 1.3 Hybrid P-384 + FIPS 203 ML-KEM-1024 (RFC 10024)", "", "PQC-HYBRID-KEX"),
    "XWING": AlgoSpec("X-Wing", "kex", "survives", 3, 192, "X-Wing / RFC 10024 X25519MLKEM768", "Hybrid X25519 + ML-KEM-768 KEM", "", "PQC-HYBRID-KEX"),

    # --- Post-Quantum Signatures (QUANTUM_SAFE_PQC) ---
    "ML-DSA-44": AlgoSpec("ML-DSA-44", "signature", "survives", 2, 128, "FIPS 204 ML-DSA-44", "Module-Lattice signature (FIPS 204)", "2.16.840.1.101.3.4.3.17", "ML-DSA"),
    "ML-DSA-65": AlgoSpec("ML-DSA-65", "signature", "survives", 3, 192, "FIPS 204 ML-DSA-65", "Module-Lattice signature (FIPS 204)", "2.16.840.1.101.3.4.3.18", "ML-DSA"),
    "ML-DSA-87": AlgoSpec("ML-DSA-87", "signature", "survives", 5, 256, "FIPS 204 ML-DSA-87", "Module-Lattice signature (FIPS 204)", "2.16.840.1.101.3.4.3.19", "ML-DSA"),
    "ML-DSA": AlgoSpec("ML-DSA", "signature", "survives", 3, 192, "FIPS 204 ML-DSA", "Module-Lattice signature family (FIPS 204)", "", "ML-DSA"),
    "SLH-DSA-SHA2-128S": AlgoSpec("SLH-DSA-SHA2-128s", "signature", "survives", 1, 128, "FIPS 205 SLH-DSA", "Stateless hash-based signature (FIPS 205)", "2.16.840.1.101.3.4.3.20", "SLH-DSA"),
    "SLH-DSA-SHA2-128F": AlgoSpec("SLH-DSA-SHA2-128f", "signature", "survives", 1, 128, "FIPS 205 SLH-DSA", "Stateless hash-based signature (FIPS 205)", "2.16.840.1.101.3.4.3.21", "SLH-DSA"),
    "SLH-DSA-SHA2-192S": AlgoSpec("SLH-DSA-SHA2-192s", "signature", "survives", 3, 192, "FIPS 205 SLH-DSA", "Stateless hash-based signature (FIPS 205)", "2.16.840.1.101.3.4.3.22", "SLH-DSA"),
    "SLH-DSA-SHA2-192F": AlgoSpec("SLH-DSA-SHA2-192f", "signature", "survives", 3, 192, "FIPS 205 SLH-DSA", "Stateless hash-based signature (FIPS 205)", "2.16.840.1.101.3.4.3.23", "SLH-DSA"),
    "SLH-DSA-SHA2-256S": AlgoSpec("SLH-DSA-SHA2-256s", "signature", "survives", 5, 256, "FIPS 205 SLH-DSA", "Stateless hash-based signature (FIPS 205)", "2.16.840.1.101.3.4.3.24", "SLH-DSA"),
    "SLH-DSA-SHA2-256F": AlgoSpec("SLH-DSA-SHA2-256f", "signature", "survives", 5, 256, "FIPS 205 SLH-DSA", "Stateless hash-based signature (FIPS 205)", "2.16.840.1.101.3.4.3.25", "SLH-DSA"),
    "SLH-DSA-SHAKE-128S": AlgoSpec("SLH-DSA-SHAKE-128s", "signature", "survives", 1, 128, "FIPS 205 SLH-DSA", "Stateless hash-based signature (FIPS 205)", "2.16.840.1.101.3.4.3.26", "SLH-DSA"),
    "SLH-DSA-SHAKE-128F": AlgoSpec("SLH-DSA-SHAKE-128f", "signature", "survives", 1, 128, "FIPS 205 SLH-DSA", "Stateless hash-based signature (FIPS 205)", "2.16.840.1.101.3.4.3.27", "SLH-DSA"),
    "SLH-DSA-SHAKE-192S": AlgoSpec("SLH-DSA-SHAKE-192s", "signature", "survives", 3, 192, "FIPS 205 SLH-DSA", "Stateless hash-based signature (FIPS 205)", "2.16.840.1.101.3.4.3.28", "SLH-DSA"),
    "SLH-DSA-SHAKE-192F": AlgoSpec("SLH-DSA-SHAKE-192f", "signature", "survives", 3, 192, "FIPS 205 SLH-DSA", "Stateless hash-based signature (FIPS 205)", "2.16.840.1.101.3.4.3.29", "SLH-DSA"),
    "SLH-DSA-SHAKE-256S": AlgoSpec("SLH-DSA-SHAKE-256s", "signature", "survives", 5, 256, "FIPS 205 SLH-DSA", "Stateless hash-based signature (FIPS 205)", "2.16.840.1.101.3.4.3.30", "SLH-DSA"),
    "SLH-DSA-SHAKE-256F": AlgoSpec("SLH-DSA-SHAKE-256f", "signature", "survives", 5, 256, "FIPS 205 SLH-DSA", "Stateless hash-based signature (FIPS 205)", "2.16.840.1.101.3.4.3.31", "SLH-DSA"),
    "SLH-DSA": AlgoSpec("SLH-DSA", "signature", "survives", 1, 128, "FIPS 205 SLH-DSA", "Stateless hash-based signature family (FIPS 205)", "", "SLH-DSA"),
    "LMS": AlgoSpec("LMS", "signature", "survives", 5, 256, "SP 800-208 LMS/HSS", "Stateful hash-based signature (SP 800-208)", "", "STATEFUL-HBS"),
    "HSS": AlgoSpec("HSS", "signature", "survives", 5, 256, "SP 800-208 HSS", "Hierarchical stateful hash-based signature (SP 800-208)", "", "STATEFUL-HBS"),
    "XMSS": AlgoSpec("XMSS", "signature", "survives", 5, 256, "SP 800-208 XMSS", "Stateful hash-based signature (SP 800-208)", "", "STATEFUL-HBS"),
    "XMSSMT": AlgoSpec("XMSS^MT", "signature", "survives", 5, 256, "SP 800-208 XMSS^MT", "Multi-tree stateful hash-based signature (SP 800-208)", "", "STATEFUL-HBS"),

    # --- Other post-quantum schemes shipped by liboqs and friends ---
    "FN-DSA-512": AlgoSpec("FN-DSA-512", "signature", "survives", 1, 128, "FIPS 204 ML-DSA (final standard)", "NTRU-lattice signature Falcon-512, selected by NIST as FN-DSA", "", "FN-DSA"),
    "FN-DSA-1024": AlgoSpec("FN-DSA-1024", "signature", "survives", 5, 256, "FIPS 204 ML-DSA (final standard)", "NTRU-lattice signature Falcon-1024, selected by NIST as FN-DSA", "", "FN-DSA"),
    "FN-DSA": AlgoSpec("FN-DSA", "signature", "survives", 1, 128, "FIPS 204 ML-DSA (final standard)", "NTRU-lattice signature family (Falcon), selected by NIST as FN-DSA", "", "FN-DSA"),
    "HQC": AlgoSpec("HQC", "kem", "survives", 1, 128, "FIPS 203 ML-KEM", "Code-based KEM selected by NIST in 2025", "", "HQC"),
    "FRODOKEM": AlgoSpec("FrodoKEM", "kem", "survives", 1, 128, "FIPS 203 ML-KEM", "Plain-LWE KEM, not a NIST standard", "", "PQC-OTHER"),
    "CLASSIC-MCELIECE": AlgoSpec("Classic-McEliece", "kem", "survives", 1, 128, "FIPS 203 ML-KEM", "Code-based KEM, not a NIST standard", "", "PQC-OTHER"),
    "BIKE": AlgoSpec("BIKE", "kem", "unknown", 0, 0, "FIPS 203 ML-KEM", "Code-based KEM, not selected by NIST", "", "PQC-OTHER"),
    "SNTRUP761": AlgoSpec("sntrup761", "kem", "survives", 1, 128, "FIPS 203 ML-KEM", "Streamlined NTRU Prime KEM, not a NIST standard", "", "PQC-OTHER"),
    "NTRU": AlgoSpec("NTRU", "kem", "survives", 1, 128, "FIPS 203 ML-KEM", "NTRU-lattice KEM, not a NIST standard", "", "PQC-OTHER"),
    "MAYO": AlgoSpec("MAYO", "signature", "unknown", 0, 0, "FIPS 204 ML-DSA", "Multivariate signature under NIST evaluation", "", "PQC-OTHER"),
    "CROSS": AlgoSpec("CROSS", "signature", "unknown", 0, 0, "FIPS 204 ML-DSA", "Code-based signature under NIST evaluation", "", "PQC-OTHER"),
    "UOV": AlgoSpec("UOV", "signature", "unknown", 0, 0, "FIPS 204 ML-DSA", "Multivariate signature under NIST evaluation", "", "PQC-OTHER"),
    "SNOVA": AlgoSpec("SNOVA", "signature", "unknown", 0, 0, "FIPS 204 ML-DSA", "Multivariate signature under NIST evaluation", "", "PQC-OTHER"),

    # --- Classical Public-Key Primitives (QUANTUM_VULNERABLE) ---
    "RSA": AlgoSpec("RSA", "pke", "broken", 0, 112, "FIPS 203 ML-KEM / FIPS 204 ML-DSA", "Integer factorization broken by Shor's algorithm", "1.2.840.113549.1.1.1", "RSA"),
    "RSA-1024": AlgoSpec("RSA-1024", "pke", "broken", 0, 80, "FIPS 203 ML-KEM / FIPS 204 ML-DSA", "Integer factorization broken classically and by Shor's algorithm", "1.2.840.113549.1.1.1", "RSA"),
    "RSA-2048": AlgoSpec("RSA-2048", "pke", "broken", 0, 112, "FIPS 203 ML-KEM-768 / FIPS 204 ML-DSA-65", "Premise: RSA-2048 integer factorization broken by quantum Shor", "1.2.840.113549.1.1.1", "RSA"),
    "RSA-3072": AlgoSpec("RSA-3072", "pke", "broken", 0, 128, "FIPS 203 ML-KEM-768 / FIPS 204 ML-DSA-65", "Integer factorization broken by Shor's algorithm", "1.2.840.113549.1.1.1", "RSA"),
    "RSA-4096": AlgoSpec("RSA-4096", "pke", "broken", 0, 140, "FIPS 203 ML-KEM-1024 / FIPS 204 ML-DSA-87", "Integer factorization broken by Shor's algorithm", "1.2.840.113549.1.1.1", "RSA"),
    "RSA-PSS": AlgoSpec("RSA-PSS", "signature", "broken", 0, 112, "FIPS 204 ML-DSA-65 + FIPS 205 SLH-DSA", "RSA signature broken by Shor's algorithm", "1.2.840.113549.1.1.10", "RSA"),
    "RSA-OAEP": AlgoSpec("RSA-OAEP", "pke", "broken", 0, 112, "FIPS 203 ML-KEM-768", "RSA encryption broken by Shor's algorithm", "1.2.840.113549.1.1.7", "RSA"),
    "DSA": AlgoSpec("DSA", "signature", "broken", 0, 112, "FIPS 204 ML-DSA-65", "Finite-field discrete logarithm broken by Shor's algorithm", "1.2.840.10040.4.1", "DSA"),
    "DH": AlgoSpec("DH", "kex", "broken", 0, 112, "RFC 10024 X25519MLKEM768 / FIPS 203 ML-KEM", "Finite-field discrete logarithm broken by Shor's algorithm", "", "DH"),
    "FFDHE2048": AlgoSpec("FFDHE2048", "kex", "broken", 0, 112, "RFC 10024 X25519MLKEM768", "Finite-field discrete logarithm broken by Shor's algorithm", "", "DH"),
    "ECDSA": AlgoSpec("ECDSA", "signature", "broken", 0, 128, "FIPS 204 ML-DSA-65 + FIPS 205 SLH-DSA", "Elliptic-curve discrete logarithm broken by Shor's algorithm", "1.2.840.10045.2.1", "ECDSA"),
    "ECDSA-P256": AlgoSpec("ECDSA-P256", "signature", "broken", 0, 128, "FIPS 204 ML-DSA-65 + FIPS 205 SLH-DSA", "ECDLP over secp256r1 broken by Shor's algorithm", "1.2.840.10045.4.3.2", "ECDSA"),
    "ECDSA-P384": AlgoSpec("ECDSA-P384", "signature", "broken", 0, 192, "FIPS 204 ML-DSA-87 + FIPS 205 SLH-DSA", "ECDLP over secp384r1 broken by Shor's algorithm", "1.2.840.10045.4.3.3", "ECDSA"),
    "ECDSA-P521": AlgoSpec("ECDSA-P521", "signature", "broken", 0, 256, "FIPS 204 ML-DSA-87 + FIPS 205 SLH-DSA", "ECDLP over secp521r1 broken by Shor's algorithm", "1.2.840.10045.4.3.4", "ECDSA"),
    "ECDSA-SECP256K1": AlgoSpec("ECDSA-secp256k1", "signature", "broken", 0, 128, "FIPS 204 ML-DSA-65", "ECDLP over secp256k1 broken by Shor's algorithm", "1.3.132.0.10", "ECDSA"),
    "ECDH": AlgoSpec("ECDH", "kex", "broken", 0, 128, "RFC 10024 X25519MLKEM768 / FIPS 203 ML-KEM", "Elliptic-curve discrete logarithm broken by Shor's algorithm", "", "ECDH"),
    "ECDHE-P256": AlgoSpec("ECDHE-P256", "kex", "broken", 0, 128, "RFC 10024 SecP256r1MLKEM768 / X25519MLKEM768", "ECDLP over P-256 broken by Shor's algorithm", "", "ECDH"),
    "ECDHE-P384": AlgoSpec("ECDHE-P384", "kex", "broken", 0, 192, "RFC 10024 SecP384r1MLKEM1024", "ECDLP over P-384 broken by Shor's algorithm", "", "ECDH"),
    "X25519": AlgoSpec("X25519", "kex", "broken", 0, 128, "RFC 10024 X25519MLKEM768", "Curve25519 ECDLP broken by Shor's algorithm", "1.3.101.110", "X25519"),
    "X448": AlgoSpec("X448", "kex", "broken", 0, 224, "RFC 10024 X25519MLKEM768 / FIPS 203 ML-KEM-1024", "Curve448 ECDLP broken by Shor's algorithm", "1.3.101.111", "X448"),
    "ED25519": AlgoSpec("Ed25519", "signature", "broken", 0, 128, "FIPS 204 ML-DSA-65 + FIPS 205 SLH-DSA", "Twisted Edwards Curve25519 ECDLP broken by Shor's algorithm", "1.3.101.112", "ED25519"),
    "ED448": AlgoSpec("Ed448", "signature", "broken", 0, 224, "FIPS 204 ML-DSA-87 + FIPS 205 SLH-DSA", "Curve448 ECDLP broken by Shor's algorithm", "1.3.101.113", "ED448"),

    # --- JWT / JWS Algorithms ---
    "RS256": AlgoSpec("RS256", "signature", "broken", 0, 112, "ML-DSA-65 (COSE/JOSE PQC) or HS256 (symmetric)", "JWS RSASSA-PKCS1-v1_5 SHA-256 broken by Shor's algorithm", "", "RSA"),
    "RS384": AlgoSpec("RS384", "signature", "broken", 0, 112, "ML-DSA-65 or HS384", "JWS RSASSA-PKCS1-v1_5 SHA-384 broken by Shor's algorithm", "", "RSA"),
    "RS512": AlgoSpec("RS512", "signature", "broken", 0, 112, "ML-DSA-87 or HS512", "JWS RSASSA-PKCS1-v1_5 SHA-512 broken by Shor's algorithm", "", "RSA"),
    "PS256": AlgoSpec("PS256", "signature", "broken", 0, 112, "ML-DSA-65", "JWS RSASSA-PSS SHA-256 broken by Shor's algorithm", "", "RSA"),
    "PS384": AlgoSpec("PS384", "signature", "broken", 0, 112, "ML-DSA-65", "JWS RSASSA-PSS SHA-384 broken by Shor's algorithm", "", "RSA"),
    "PS512": AlgoSpec("PS512", "signature", "broken", 0, 112, "ML-DSA-87", "JWS RSASSA-PSS SHA-512 broken by Shor's algorithm", "", "RSA"),
    "ES256": AlgoSpec("ES256", "signature", "broken", 0, 128, "ML-DSA-65", "JWS ECDSA P-256 SHA-256 broken by Shor's algorithm", "", "ECDSA"),
    "ES384": AlgoSpec("ES384", "signature", "broken", 0, 192, "ML-DSA-87", "JWS ECDSA P-384 SHA-384 broken by Shor's algorithm", "", "ECDSA"),
    "ES512": AlgoSpec("ES512", "signature", "broken", 0, 256, "ML-DSA-87", "JWS ECDSA P-521 SHA-512 broken by Shor's algorithm", "", "ECDSA"),
    "ES256K": AlgoSpec("ES256K", "signature", "broken", 0, 128, "ML-DSA-65", "JWS ECDSA secp256k1 broken by Shor's algorithm", "", "ECDSA"),
    "EDDSA": AlgoSpec("EdDSA", "signature", "broken", 0, 128, "ML-DSA-65 + SLH-DSA", "JWS Ed25519/Ed448 broken by Shor's algorithm", "", "ED25519"),
    "HS256": AlgoSpec("HS256", "mac", "survives", 1, 256, "Keep HS256/HS384 (>=256-bit random secret)", "JWS HMAC-SHA256 symmetric MAC survives Shor (Grover halves key search)", "", "HMAC"),
    "HS384": AlgoSpec("HS384", "mac", "survives", 3, 384, "Keep HS384", "JWS HMAC-SHA384 symmetric MAC survives quantum attacks", "", "HMAC"),
    "HS512": AlgoSpec("HS512", "mac", "survives", 5, 512, "Keep HS512", "JWS HMAC-SHA512 symmetric MAC survives quantum attacks", "", "HMAC"),
    "JWT-NONE": AlgoSpec("JWT-none", "signature", "broken", 0, 0, "HS256 or ML-DSA-65", "Unauthenticated JWT 'none' algorithm", "", "JWT-NONE"),

    # --- Symmetric Strong (SYMMETRIC_STRONG) ---
    "AES-256-GCM": AlgoSpec("AES-256-GCM", "ae", "survives", 5, 256, "Keep AES-256-GCM", "256-bit symmetric AEAD retains ~128-bit security under Grover", "2.16.840.1.101.3.4.1.46", "AES"),
    "AES-192-GCM": AlgoSpec("AES-192-GCM", "ae", "survives", 3, 192, "Keep or upgrade to AES-256-GCM", "192-bit symmetric AEAD retains ~96-bit security under Grover", "", "AES"),
    "AES-128-GCM": AlgoSpec("AES-128-GCM", "ae", "survives", 1, 128, "Prefer AES-256-GCM for CNSA 2.0", "Symmetric AEAD unaffected by Shor", "2.16.840.1.101.3.4.1.6", "AES"),
    "AES-256-CBC": AlgoSpec("AES-256-CBC", "block-cipher", "survives", 5, 256, "Keep AES-256 (prefer AEAD GCM)", "256-bit symmetric cipher survives Shor/Grover", "2.16.840.1.101.3.4.1.42", "AES"),
    "AES-128-CBC": AlgoSpec("AES-128-CBC", "block-cipher", "survives", 1, 128, "Prefer AES-256-GCM", "128-bit symmetric cipher unaffected by Shor", "", "AES"),
    "AES-256-CTR": AlgoSpec("AES-256-CTR", "block-cipher", "survives", 5, 256, "Keep AES-256 (prefer AEAD GCM)", "256-bit symmetric CTR cipher survives Shor/Grover", "", "AES"),
    "AES-256": AlgoSpec("AES-256", "block-cipher", "survives", 5, 256, "Keep AES-256", "256-bit symmetric cipher retains ~128-bit security under Grover", "", "AES"),
    "AES-128": AlgoSpec("AES-128", "block-cipher", "survives", 1, 128, "Prefer AES-256", "Symmetric cipher unaffected by Shor", "", "AES"),
    "AES-192": AlgoSpec("AES-192", "block-cipher", "survives", 3, 192, "Keep or upgrade to AES-256", "192-bit symmetric cipher retains ~96-bit security under Grover", "", "AES"),
    "CHACHA20-POLY1305": AlgoSpec("ChaCha20-Poly1305", "ae", "survives", 5, 256, "Keep ChaCha20-Poly1305", "256-bit symmetric AEAD retains ~128-bit security under Grover", "", "CHACHA20-POLY1305"),
    "HMAC-SHA256": AlgoSpec("HMAC-SHA256", "mac", "survives", 1, 256, "Keep HMAC-SHA256", "Symmetric MAC survives quantum attacks", "", "HMAC"),
    "HMAC-SHA384": AlgoSpec("HMAC-SHA384", "mac", "survives", 3, 384, "Keep HMAC-SHA384", "Symmetric MAC survives quantum attacks", "", "HMAC"),
    "HMAC-SHA512": AlgoSpec("HMAC-SHA512", "mac", "survives", 5, 512, "Keep HMAC-SHA512", "Symmetric MAC survives quantum attacks", "", "HMAC"),
    "HMAC": AlgoSpec("HMAC", "mac", "survives", 1, 256, "Keep HMAC with SHA-256+", "Symmetric MAC survives Shor", "", "HMAC"),
    "HKDF": AlgoSpec("HKDF", "kdf", "survives", 1, 256, "Keep HKDF-SHA256+", "Symmetric KDF survives quantum attacks", "", "KDF"),
    "PBKDF2": AlgoSpec("PBKDF2", "kdf", "survives", 1, 256, "Keep PBKDF2-HMAC-SHA256+", "Password KDF unaffected by Shor", "", "KDF"),
    "SCRYPT": AlgoSpec("scrypt", "kdf", "survives", 1, 256, "Keep scrypt", "Memory-hard KDF unaffected by Shor", "", "KDF"),
    "ARGON2": AlgoSpec("Argon2id", "kdf", "survives", 1, 256, "Keep Argon2id", "Memory-hard KDF unaffected by Shor", "", "KDF"),
    "BCRYPT": AlgoSpec("bcrypt", "kdf", "survives", 1, 192, "Keep bcrypt or Argon2id", "Password hashing KDF unaffected by Shor", "", "KDF"),

    # --- Hash Strong (HASH_STRONG) ---
    "SHA-256": AlgoSpec("SHA-256", "hash", "survives", 1, 256, "Keep SHA-256 / SHA3-256", "Cryptographic hash survives quantum attacks", "2.16.840.1.101.3.4.2.1", "SHA-2"),
    "SHA-384": AlgoSpec("SHA-384", "hash", "survives", 3, 384, "Keep SHA-384", "Cryptographic hash survives quantum attacks", "2.16.840.1.101.3.4.2.2", "SHA-2"),
    "SHA-512": AlgoSpec("SHA-512", "hash", "survives", 5, 512, "Keep SHA-512", "Cryptographic hash survives quantum attacks", "2.16.840.1.101.3.4.2.3", "SHA-2"),
    "SHA-224": AlgoSpec("SHA-224", "hash", "survives", 1, 224, "Prefer SHA-256", "SHA-2 hash survives Shor", "2.16.840.1.101.3.4.2.4", "SHA-2"),
    "SHA3-224": AlgoSpec("SHA3-224", "hash", "survives", 1, 224, "Keep SHA3-256", "Keccak sponge hash (FIPS 202) survives quantum attacks", "2.16.840.1.101.3.4.2.7", "SHA-3"),
    "SHA3-256": AlgoSpec("SHA3-256", "hash", "survives", 1, 256, "Keep SHA3-256", "Keccak sponge hash (FIPS 202) survives quantum attacks", "2.16.840.1.101.3.4.2.8", "SHA-3"),
    "SHA3-384": AlgoSpec("SHA3-384", "hash", "survives", 3, 384, "Keep SHA3-384", "Keccak sponge hash (FIPS 202) survives quantum attacks", "2.16.840.1.101.3.4.2.9", "SHA-3"),
    "SHA3-512": AlgoSpec("SHA3-512", "hash", "survives", 5, 512, "Keep SHA3-512", "Keccak sponge hash (FIPS 202) survives quantum attacks", "2.16.840.1.101.3.4.2.10", "SHA-3"),
    "SHAKE128": AlgoSpec("SHAKE128", "xof", "survives", 1, 128, "Keep SHAKE128/256", "FIPS 202 extendable-output function survives Shor", "2.16.840.1.101.3.4.2.11", "SHA-3"),
    "SHAKE256": AlgoSpec("SHAKE256", "xof", "survives", 5, 256, "Keep SHAKE256", "FIPS 202 extendable-output function survives quantum attacks", "2.16.840.1.101.3.4.2.12", "SHA-3"),
    "BLAKE2B": AlgoSpec("BLAKE2b", "hash", "survives", 5, 512, "Keep BLAKE2b", "Cryptographic hash survives quantum attacks", "", "BLAKE"),
    "BLAKE2S": AlgoSpec("BLAKE2s", "hash", "survives", 1, 256, "Keep BLAKE2s", "Cryptographic hash survives quantum attacks", "", "BLAKE"),
    "BLAKE3": AlgoSpec("BLAKE3", "hash", "survives", 1, 256, "Keep BLAKE3", "256-bit cryptographic hash survives quantum attacks", "", "BLAKE"),

    # --- Classically Weak Symmetric (SYMMETRIC_WEAK) ---
    "3DES": AlgoSpec("3DES", "block-cipher", "broken", 0, 112, "AES-256-GCM", "Deprecated 64-bit block cipher (Sweet32) and reduced quantum security", "", "3DES"),
    "DES": AlgoSpec("DES", "block-cipher", "broken", 0, 56, "AES-256-GCM", "56-bit key trivially broken", "", "DES"),
    "RC4": AlgoSpec("RC4", "stream-cipher", "broken", 0, 40, "AES-256-GCM / ChaCha20-Poly1305", "Broken stream cipher", "", "RC4"),
    "RC2": AlgoSpec("RC2", "block-cipher", "broken", 0, 64, "AES-256-GCM", "Deprecated 64-bit block cipher", "", "RC2"),
    "BLOWFISH": AlgoSpec("Blowfish", "block-cipher", "broken", 0, 64, "AES-256-GCM", "Deprecated 64-bit block cipher (Sweet32)", "", "BLOWFISH"),
    "AES-ECB": AlgoSpec("AES-ECB", "block-cipher", "broken", 0, 0, "AES-256-GCM", "Deterministic ECB mode leaks plaintext block equality", "", "AES-ECB"),

    # --- Classically Broken Hash (HASH_WEAK) ---
    "SHA-1": AlgoSpec("SHA-1", "hash", "broken", 0, 63, "SHA-256 or SHA3-256", "Collision-broken classically (SHAttered) and weak under quantum search", "1.3.14.3.2.26", "SHA-1"),
    "MD5": AlgoSpec("MD5", "hash", "broken", 0, 18, "SHA-256 or SHA3-256", "Collision-broken classically", "1.2.840.113549.2.5", "MD5"),

    "MD4": AlgoSpec("MD4", "hash", "broken", 0, 0, "SHA-256 or SHA3-256", "Collision-broken classically", "1.2.840.113549.2.4", "MD4"),

    # --- Unknown / Unresolved Dynamic ---
    "DYNAMIC-ALGO": AlgoSpec("Dynamic-Crypto-Algorithm", "unknown", "unknown", 0, 0, "Pin explicit PQC/symmetric allowlist", "Algorithm name resolved dynamically at runtime; static inspection cannot verify quantum resistance", "", "UNKNOWN"),
    "UNKNOWN-TLS": AlgoSpec("Unverified-TLS-Endpoint", "unknown", "unknown", 0, 0, "Inspect endpoint reachability and TLS config", "TLS handshake did not complete or returned unparsed group", "", "UNKNOWN"),
    "DNSSEC-UNSIGNED": AlgoSpec("DNSSEC-Unsigned-Zone", "unknown", "unknown", 0, 0, "Deploy PQC-ready DNSSEC or out-of-band integrity", "No DNSKEY record published in zone; DNS responses rely on transport security", "", "UNKNOWN"),
    "DKIM-UNOBSERVED": AlgoSpec("DKIM-Selector-Unobserved", "unknown", "unknown", 0, 0, "Supply active DKIM selector list from mail provider", "No public _domainkey TXT record found across standard selectors", "", "UNKNOWN"),
}

# Authoritative ASN.1 OID -> (key_alg, optional_hash_alg) mapping for X.509/SPKI DER inspection
OID_TO_ALGOS: dict[str, tuple[str, ...]] = {
    # Public key OIDs
    "1.2.840.113549.1.1.1": ("RSA",),
    "1.2.840.113549.1.3.1": ("DH",),
    "1.2.840.10046.2.1": ("DH",),
    "1.2.840.10040.4.1": ("DSA",),
    "1.2.840.10045.2.1": ("ECDSA",),
    "1.3.132.1.12": ("ECDH",),
    "1.2.840.10045.3.1.7": ("ECDSA-P256",),
    "1.3.132.0.34": ("ECDSA-P384",),
    "1.3.132.0.35": ("ECDSA-P521",),
    "1.3.132.0.10": ("ECDSA-SECP256K1",),
    "1.3.36.3.3.2.8.1.1.7": ("ECDSA",),
    "1.3.36.3.3.2.8.1.1.11": ("ECDSA",),
    "1.3.36.3.3.2.8.1.1.13": ("ECDSA",),
    "1.3.101.110": ("X25519",),
    "1.3.101.111": ("X448",),
    "1.3.101.112": ("ED25519",),
    "1.3.101.113": ("ED448",),
    # Classic signature OIDs
    "1.2.840.113549.1.1.2": ("RSA", "MD5"),
    "1.2.840.113549.1.1.3": ("RSA", "MD5"),
    "1.2.840.113549.1.1.4": ("RSA", "MD5"),
    "1.2.840.113549.1.1.5": ("RSA", "SHA-1"),
    "1.3.14.3.2.29": ("RSA", "SHA-1"),
    "1.2.840.113549.1.1.11": ("RSA", "SHA-256"),
    "1.2.840.113549.1.1.12": ("RSA", "SHA-384"),
    "1.2.840.113549.1.1.13": ("RSA", "SHA-512"),
    "1.2.840.113549.1.1.14": ("RSA", "SHA-224"),
    "1.2.840.113549.1.1.10": ("RSA-PSS",),
    "1.2.840.10040.4.3": ("DSA", "SHA-1"),
    "2.16.840.1.101.3.4.3.1": ("DSA", "SHA-224"),
    "2.16.840.1.101.3.4.3.2": ("DSA", "SHA-256"),
    "2.16.840.1.101.3.4.3.3": ("DSA", "SHA-384"),
    "2.16.840.1.101.3.4.3.4": ("DSA", "SHA-512"),
    "1.2.840.10045.4.1": ("ECDSA", "SHA-1"),
    "1.2.840.10045.4.3.1": ("ECDSA", "SHA-224"),
    "1.2.840.10045.4.3.2": ("ECDSA-P256", "SHA-256"),
    "1.2.840.10045.4.3.3": ("ECDSA-P384", "SHA-384"),
    "1.2.840.10045.4.3.4": ("ECDSA-P521", "SHA-512"),
    "2.16.840.1.101.3.4.3.9": ("ECDSA", "SHA3-224"),
    "2.16.840.1.101.3.4.3.10": ("ECDSA", "SHA3-256"),
    "2.16.840.1.101.3.4.3.11": ("ECDSA", "SHA3-384"),
    "2.16.840.1.101.3.4.3.12": ("ECDSA", "SHA3-512"),
    "2.16.840.1.101.3.4.3.13": ("RSA", "SHA3-224"),
    "2.16.840.1.101.3.4.3.14": ("RSA", "SHA3-256"),
    "2.16.840.1.101.3.4.3.15": ("RSA", "SHA3-384"),
    "2.16.840.1.101.3.4.3.16": ("RSA", "SHA3-512"),
    # RFC 8708 / RFC 9708 Stateful Hash-Based Signature (HSS/LMS) & RFC 8391 / SP 800-208 XMSS
    "1.2.840.113549.1.9.16.3.17": ("LMS",),
    "0.4.0.127.0.15.1.1.13": ("XMSS",),
    "0.4.0.127.0.15.1.1.13.0": ("XMSS",),
    "0.4.0.127.0.15.1.1.14": ("XMSSMT",),
    "0.4.0.127.0.15.1.1.14.0": ("XMSSMT",),
    # IBM QSC / OQS pre-FIPS PQC OIDs
    "1.3.6.1.4.1.2.267.7.4.4": ("ML-DSA-44",),
    "1.3.6.1.4.1.2.267.7.6.5": ("ML-DSA-65",),
    "1.3.6.1.4.1.2.267.7.8.7": ("ML-DSA-87",),
    "1.3.6.1.4.1.2.267.12.4.4": ("ML-DSA-44",),
    "1.3.6.1.4.1.2.267.12.6.5": ("ML-DSA-65",),
    "1.3.6.1.4.1.2.267.12.8.7": ("ML-DSA-87",),
    "1.3.6.1.4.1.2.267.8.2.2": ("ML-KEM-512",),
    "1.3.6.1.4.1.2.267.8.3.3": ("ML-KEM-768",),
    "1.3.6.1.4.1.2.267.8.4.4": ("ML-KEM-1024",),
    # NIST FIPS 203 ML-KEM OIDs
    "2.16.840.1.101.3.4.4.1": ("ML-KEM-512",),
    "2.16.840.1.101.3.4.4.2": ("ML-KEM-768",),
    "2.16.840.1.101.3.4.4.3": ("ML-KEM-1024",),
    # NIST FIPS 204 ML-DSA OIDs
    "2.16.840.1.101.3.4.3.17": ("ML-DSA-44",),
    "2.16.840.1.101.3.4.3.18": ("ML-DSA-65",),
    "2.16.840.1.101.3.4.3.19": ("ML-DSA-87",),
    # NIST FIPS 205 SLH-DSA OIDs
    "2.16.840.1.101.3.4.3.20": ("SLH-DSA-SHA2-128S",),
    "2.16.840.1.101.3.4.3.21": ("SLH-DSA-SHA2-128F",),
    "2.16.840.1.101.3.4.3.22": ("SLH-DSA-SHA2-192S",),
    "2.16.840.1.101.3.4.3.23": ("SLH-DSA-SHA2-192F",),
    "2.16.840.1.101.3.4.3.24": ("SLH-DSA-SHA2-256S",),
    "2.16.840.1.101.3.4.3.25": ("SLH-DSA-SHA2-256F",),
    "2.16.840.1.101.3.4.3.26": ("SLH-DSA-SHAKE-128S",),
    "2.16.840.1.101.3.4.3.27": ("SLH-DSA-SHAKE-128F",),
    "2.16.840.1.101.3.4.3.28": ("SLH-DSA-SHAKE-192S",),
    "2.16.840.1.101.3.4.3.29": ("SLH-DSA-SHAKE-192F",),
    "2.16.840.1.101.3.4.3.30": ("SLH-DSA-SHAKE-256S",),
    "2.16.840.1.101.3.4.3.31": ("SLH-DSA-SHAKE-256F",),
}

# Digest OIDs used inside parameterized X.509 signature algorithms (e.g. id-RSASSA-PSS / RSA-OAEP)
HASH_OID_TO_ALGO: dict[str, str] = {
    "2.16.840.1.101.3.4.2.1": "SHA-256",
    "2.16.840.1.101.3.4.2.2": "SHA-384",
    "2.16.840.1.101.3.4.2.3": "SHA-512",
    "2.16.840.1.101.3.4.2.4": "SHA-224",
    "2.16.840.1.101.3.4.2.7": "SHA3-224",
    "2.16.840.1.101.3.4.2.8": "SHA3-256",
    "2.16.840.1.101.3.4.2.9": "SHA3-384",
    "2.16.840.1.101.3.4.2.10": "SHA3-512",
    "1.3.14.3.2.26": "SHA-1",
    "1.2.840.113549.2.5": "MD5",
}

ALIASES: dict[str, str] = {
    "SHA256": "SHA-256",
    "SHA_256": "SHA-256",
    "SHA-2-256": "SHA-256",
    "SHA2-256": "SHA-256",
    "SHA2-512/256": "SHA-256",
    "SHA512-256": "SHA-256",
    "SHA384": "SHA-384",
    "SHA_384": "SHA-384",
    "SHA-2-384": "SHA-384",
    "SHA2-384": "SHA-384",
    "SHA512": "SHA-512",
    "SHA_512": "SHA-512",
    "SHA-2-512": "SHA-512",
    "SHA2-512": "SHA-512",
    "SHA224": "SHA-224",
    "SHA_224": "SHA-224",
    "SHA2-224": "SHA-224",
    "SHA2-512/224": "SHA-224",
    "SHA1": "SHA-1",
    "SHA_1": "SHA-1",
    "SHA3_224": "SHA3-224",
    "SHA3_256": "SHA3-256",
    "SHA3_384": "SHA3-384",
    "SHA3_512": "SHA3-512",
    "KECCAK256": "SHA3-256",
    "KECCAK-256": "SHA3-256",
    "KECCAK512": "SHA3-512",
    "SHAKE_128": "SHAKE128",
    "SHAKE-128": "SHAKE128",
    "SHAKE_256": "SHAKE256",
    "SHAKE-256": "SHAKE256",
    "BLAKE2B512": "BLAKE2B",
    "BLAKE2B-512": "BLAKE2B",
    "BLAKE2B-256": "BLAKE2B",
    "BLAKE2B_256": "BLAKE2B",
    "BLAKE2S256": "BLAKE2S",
    "BLAKE2S-256": "BLAKE2S",
    "BLAKE2": "BLAKE2B",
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
    "SSH-ED25519-CERT-V01@OPENSSH.COM": "ED25519",
    "SK-SSH-ED25519@OPENSSH.COM": "ED25519",
    "SK-SSH-ED25519-CERT-V01@OPENSSH.COM": "ED25519",
    "SSH-RSA": "RSA",
    "SSH-RSA-CERT-V01@OPENSSH.COM": "RSA",
    "RSA-SHA2-256": "RSA",
    "RSA-SHA2-512": "RSA",
    "RSA-SHA2-256-CERT-V01@OPENSSH.COM": "RSA",
    "RSA-SHA2-512-CERT-V01@OPENSSH.COM": "RSA",
    "SSH-DSS": "DSA",
    "SSH-DSS-CERT-V01@OPENSSH.COM": "DSA",
    "ECDSA-SHA2-NISTP256": "ECDSA-P256",
    "ECDSA-SHA2-NISTP384": "ECDSA-P384",
    "ECDSA-SHA2-NISTP521": "ECDSA-P521",
    "ECDSA-SHA2-NISTP256-CERT-V01@OPENSSH.COM": "ECDSA-P256",
    "ECDSA-SHA2-NISTP384-CERT-V01@OPENSSH.COM": "ECDSA-P384",
    "ECDSA-SHA2-NISTP521-CERT-V01@OPENSSH.COM": "ECDSA-P521",
    "SK-ECDSA-SHA2-NISTP256@OPENSSH.COM": "ECDSA-P256",
    "SK-ECDSA-SHA2-NISTP256-CERT-V01@OPENSSH.COM": "ECDSA-P256",
    "SHA256WITHRSAENCRYPTION": "RSA",
    "SHA384WITHRSAENCRYPTION": "RSA",
    "SHA512WITHRSAENCRYPTION": "RSA",
    "ECDSA-WITH-SHA256": "ECDSA-P256",
    "ECDSA-WITH-SHA384": "ECDSA-P384",
    "ECDSA-WITH-SHA512": "ECDSA-P521",
    "ECDSA_SECP256R1_SHA256": "ECDSA-P256",
    "ECDSA_SECP384R1_SHA384": "ECDSA-P384",
    "ECDSA_SECP521R1_SHA512": "ECDSA-P521",
    "RSA_PSS_RSAE_SHA256": "RSA-PSS",
    "RSA_PSS_RSAE_SHA384": "RSA-PSS",
    "RSA_PSS_RSAE_SHA512": "RSA-PSS",
    "RSA_PSS_PSS_SHA256": "RSA-PSS",
    "RSA_PSS_PSS_SHA384": "RSA-PSS",
    "RSA_PSS_PSS_SHA512": "RSA-PSS",
    "RSA_PKCS1_SHA256": "RSA",
    "RSA_PKCS1_SHA384": "RSA",
    "RSA_PKCS1_SHA512": "RSA",
    "PUREED25519": "ED25519",
    "PUREED448": "ED448",
    "BLOWFISH-CBC": "BLOWFISH",
    "TLS_AES_256_GCM_SHA384": "AES-256-GCM",
    "TLS_AES_128_GCM_SHA256": "AES-128-GCM",
    "TLS_CHACHA20_POLY1305_SHA256": "CHACHA20-POLY1305",
    "CHACHA20POLY1305": "CHACHA20-POLY1305",
    "CHACHA20": "CHACHA20-POLY1305",
    "AES256-GCM": "AES-256-GCM",
    "AES128-GCM": "AES-128-GCM",
    "AES-GCM": "AES-256-GCM",
    "AES-CBC": "AES-256-CBC",
    "AES-CTR": "AES-256-CTR",
    "AES-128-ECB": "AES-ECB",
    "AES-192-ECB": "AES-ECB",
    "AES-256-ECB": "AES-ECB",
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
    "FALCON-512": "FN-DSA-512",
    "FALCON512": "FN-DSA-512",
    "FALCON-PADDED-512": "FN-DSA-512",
    "FALCON-1024": "FN-DSA-1024",
    "FALCON1024": "FN-DSA-1024",
    "FALCON-PADDED-1024": "FN-DSA-1024",
    "FNDSA512": "FN-DSA-512",
    "FNDSA1024": "FN-DSA-1024",
    "ARGON2ID": "ARGON2",
    "ARGON2I": "ARGON2",
    "ARGON2D": "ARGON2",
    "DES-EDE3-CBC": "3DES",
    "DES-EDE3-ECB": "3DES",
    "DES-EDE3-CFB": "3DES",
    "DES-EDE3-OFB": "3DES",
    "DES-EDE3": "3DES",
    "DES-EDE-CBC": "3DES",
    "DES-EDE": "3DES",
    "DESEDE": "3DES",
    "DES3": "3DES",
    "3DES-CBC": "3DES",
    "TRIPLEDES": "3DES",
    "DES-CBC": "DES",
    "DES-ECB": "DES",
    "DES-CFB": "DES",
    "DES-OFB": "DES",
    "ARC4": "RC4",
    "ARCFOUR": "RC4",
    "ARCFOUR128": "RC4",
    "ARCFOUR256": "RC4",
    "RC4-40": "RC4",
    "BF-CBC": "BLOWFISH",
    "BF-ECB": "BLOWFISH",
    "BF-CFB": "BLOWFISH",
    "BF-OFB": "BLOWFISH",
    "RC2-CBC": "RC2",
    "RC2-ECB": "RC2",
    "RC2-CFB": "RC2",
    "RC2-OFB": "RC2",
    "RC2-40-CBC": "RC2",
    "DIFFIEHELLMAN": "DH",
    "CURVE25519-SHA256": "X25519",
    "CURVE25519-SHA256@LIBSSH.ORG": "X25519",
    "SNTRUP761X25519-SHA512@OPENSSH.COM": "SNTRUP761X25519-SHA512",
    "DIFFIE-HELLMAN-GROUP14-SHA256": "DH",
    "DIFFIE-HELLMAN-GROUP16-SHA512": "DH",
    "DIFFIE-HELLMAN-GROUP18-SHA512": "DH",
    "DIFFIE-HELLMAN-GROUP-EXCHANGE-SHA256": "DH",
    "DIFFIE-HELLMAN-GROUP-EXCHANGE-SHA1": "DH",
    "DIFFIE-HELLMAN-GROUP1-SHA1": "DH",
    "DIFFIE-HELLMAN-GROUP14-SHA1": "DH",
    "CHACHA20-POLY1305@OPENSSH.COM": "CHACHA20-POLY1305",
    "XCHACHA20-POLY1305": "CHACHA20-POLY1305",
    "AES256-GCM@OPENSSH.COM": "AES-256-GCM",
    "AES128-GCM@OPENSSH.COM": "AES-128-GCM",
    "AES256-CTR": "AES-256-CTR",
    "AES192-CTR": "AES-192",
    "AES128-CTR": "AES-128",
    "AES256-CBC": "AES-256-CBC",
    "AES192-CBC": "AES-192",
    "AES128-CBC": "AES-128-CBC",
    "AES-256-GCM-SIV": "AES-256-GCM",
    "AES-128-GCM-SIV": "AES-128-GCM",
    "HMAC-SHA2-256": "HMAC-SHA256",
    "HMAC-SHA2-512": "HMAC-SHA512",
    "HMAC-SHA2-256-ETM@OPENSSH.COM": "HMAC-SHA256",
    "HMAC-SHA2-512-ETM@OPENSSH.COM": "HMAC-SHA512",
    "HMAC-SHA1": "SHA-1",
    "HMAC-SHA1-96": "SHA-1",
    "HMAC-SHA1-ETM@OPENSSH.COM": "SHA-1",
    "HMAC-MD5": "MD5",
    "HMAC-MD5-96": "MD5",
    "HMAC-MD5-ETM@OPENSSH.COM": "MD5",
    "HMACSHA256": "HMAC-SHA256",
    "HMACSHA384": "HMAC-SHA384",
    "HMACSHA512": "HMAC-SHA512",
    "HMACSHA1": "SHA-1",
    "HMACMD5": "MD5",
    "ECDH-SHA2-NISTP256": "ECDHE-P256",
    "ECDH-SHA2-NISTP384": "ECDHE-P384",
    "ECDH-SHA2-NISTP521": "ECDH",
    "CURVEP256": "ECDSA-P256",
    "CURVEP384": "ECDSA-P384",
    "CURVEP521": "ECDSA-P521",
    "X9_62_PRIME256V1": "ECDSA-P256",
    "AES": "AES-256",
    "EC": "ECDSA",
    "X-WING": "XWING",
}

DNSSEC_ALG_MAP: dict[int, str] = {
    3: "DSA",
    5: "RSA",
    6: "DSA",
    7: "RSA",
    8: "RSA",
    10: "RSA",
    13: "ECDSA-P256",
    14: "ECDSA-P384",
    15: "ED25519",
    16: "ED448",
}


def resolve_algo(raw: str, surface: str = "") -> AlgoSpec:
    """Resolve an algorithm string/alias/cipher-suite into an AlgoSpec."""
    key = raw.strip().upper()
    if key in ALGO_CATALOG:
        return ALGO_CATALOG[key]
    if key in ALIASES:
        return ALGO_CATALOG[ALIASES[key]]

    # Normalize underscores/spaces to hyphens
    norm = re.sub(r"[\s_]+", "-", key)
    if norm in ALGO_CATALOG:
        return ALGO_CATALOG[norm]
    if norm in ALIASES:
        return ALGO_CATALOG[ALIASES[norm]]

    # RSA with explicit bit size (e.g. RSA-2048, RSA_4096)
    m_rsa = re.match(r"^RSA[-_ ]?(\d{3,4})$", key)
    if m_rsa:
        bits = int(m_rsa.group(1))
        if f"RSA-{bits}" in ALGO_CATALOG:
            return ALGO_CATALOG[f"RSA-{bits}"]
        return AlgoSpec(f"RSA-{bits}", "pke", "broken", 0, 112 if bits >= 2048 else 80, "FIPS 203 ML-KEM / FIPS 204 ML-DSA", f"RSA-{bits} broken by Shor's algorithm", "1.2.840.113549.1.1.1", "RSA")

    # Hybrid PQ / NIST PQC substrings
    if "XWING" in key or "X-WING" in norm:
        return ALGO_CATALOG["XWING"]
    if ("MLKEM768" in key or "ML-KEM-768" in norm or "KYBER768" in key) and "X25519" in key:
        return ALGO_CATALOG["X25519MLKEM768"]
    if ("MLKEM768" in key or "ML-KEM-768" in norm or "KYBER768" in key) and ("P256" in key or "SECP256" in key):
        return ALGO_CATALOG["SECP256R1MLKEM768"]
    if ("MLKEM1024" in key or "ML-KEM-1024" in norm or "KYBER1024" in key) and ("P384" in key or "SECP384" in key):
        return ALGO_CATALOG["SECP384R1MLKEM1024"]
    if "ML-KEM" in norm or "MLKEM" in key or "KYBER" in key:
        if "1024" in key:
            return ALGO_CATALOG["ML-KEM-1024"]
        if "512" in key:
            return ALGO_CATALOG["ML-KEM-512"]
        if "768" in key:
            return ALGO_CATALOG["ML-KEM-768"]
        return ALGO_CATALOG["ML-KEM"]
    if "ML-DSA" in norm or "MLDSA" in key or "DILITHIUM" in key:
        if "87" in key or "DILITHIUM5" in key:
            return ALGO_CATALOG["ML-DSA-87"]
        if "44" in key or "DILITHIUM2" in key:
            return ALGO_CATALOG["ML-DSA-44"]
        if "65" in key or "DILITHIUM3" in key:
            return ALGO_CATALOG["ML-DSA-65"]
        return ALGO_CATALOG["ML-DSA"]
    if "SLH-DSA" in norm or "SLHDSA" in key or "SPHINCS" in key:
        m_slh = re.search(r"(SHA2|SHAKE)[-_]?(128|192|256)[-_]?([SF])", key)
        if m_slh:
            return ALGO_CATALOG[f"SLH-DSA-{m_slh.group(1)}-{m_slh.group(2)}{m_slh.group(3)}"]
        return ALGO_CATALOG["SLH-DSA"]
    if "FN-DSA" in norm or "FNDSA" in key or "FALCON" in key:
        return ALGO_CATALOG["FN-DSA-1024" if "1024" in key else ("FN-DSA-512" if "512" in key else "FN-DSA")]
    if "XMSS" in key or re.search(r"\b(LMS|HSS)\b", norm):
        return ALGO_CATALOG["LMS"]

    # Weak symmetric (check 3DES before DES; AES-ECB before AES!)
    if any(k in norm for k in ("3DES", "TRIPLEDES", "DESEDE", "DES-EDE", "DES3", "TDES", "DES-CBC3")):
        return ALGO_CATALOG["3DES"]
    if re.search(r"\bDES\b", norm) or norm.startswith("DES-"):
        return ALGO_CATALOG["DES"]
    if "RC4" in norm or "ARC4" in norm or "ARCFOUR" in norm:
        return ALGO_CATALOG["RC4"]
    if re.search(r"\bRC2\b", norm) or norm.startswith("RC2-"):
        return ALGO_CATALOG["RC2"]
    if "BLOWFISH" in norm or norm.startswith("BF-"):
        return ALGO_CATALOG["BLOWFISH"]

    if "ECDHE" in key:
        return ALGO_CATALOG["ECDHE-P256"]
    if re.search(r"(^|-)DHE(-|$)", norm) or "DIFFIE-HELLMAN" in norm:
        return ALGO_CATALOG["DH"]
    if "AES" in key and "ECB" in key:
        return ALGO_CATALOG["AES-ECB"]
    if "AES" in key and "256" in key and "GCM" in key:
        return ALGO_CATALOG["AES-256-GCM"]
    if "AES" in key and "128" in key and "GCM" in key:
        return ALGO_CATALOG["AES-128-GCM"]
    if "AES" in key and "192" in key and "GCM" in key:
        return ALGO_CATALOG["AES-192-GCM"]
    if "AES" in key:
        return ALGO_CATALOG["AES-192" if "192" in key else ("AES-128" if "128" in key and "256" not in key else "AES-256")]
    if "CHACHA20" in key:
        return ALGO_CATALOG["CHACHA20-POLY1305"]
    if "RSA" in key:
        return ALGO_CATALOG["RSA"]
    if "ECDSA" in key:
        return ALGO_CATALOG["ECDSA"]
    if "ECDH" in key:
        return ALGO_CATALOG["ECDH"]
    if "ED25519" in key:
        return ALGO_CATALOG["ED25519"]
    if "ED448" in key:
        return ALGO_CATALOG["ED448"]
    if "X25519" in key:
        return ALGO_CATALOG["X25519"]
    if "X448" in key:
        return ALGO_CATALOG["X448"]
    if "HMAC" in norm and ("SHA1" in key or "SHA-1" in norm):
        return ALGO_CATALOG["SHA-1"]
    if "HMAC" in norm and "MD5" in key:
        return ALGO_CATALOG["MD5"]
    if "HMAC" in norm:
        return ALGO_CATALOG["HMAC"]
    if "HKDF" in norm:
        return ALGO_CATALOG["HKDF"]
    if "PBKDF2" in norm:
        return ALGO_CATALOG["PBKDF2"]
    if "SCRYPT" in norm:
        return ALGO_CATALOG["SCRYPT"]
    if "ARGON2" in norm:
        return ALGO_CATALOG["ARGON2"]
    if "BCRYPT" in norm:
        return ALGO_CATALOG["BCRYPT"]
    if "BLAKE3" in key:
        return ALGO_CATALOG["BLAKE3"]
    if "BLAKE2S" in key:
        return ALGO_CATALOG["BLAKE2S"]
    if "BLAKE2" in key:
        return ALGO_CATALOG["BLAKE2B"]
    if re.search(r"SHA-?3(?:$|[-_])|SHAKE|KECCAK", norm):
        return ALGO_CATALOG["SHA3-256"]
    if "SHA512" in key or "SHA-512" in norm or "SHA2-512" in norm:
        return ALGO_CATALOG["SHA-512"]
    if "SHA384" in key or "SHA-384" in norm or "SHA2-384" in norm:
        return ALGO_CATALOG["SHA-384"]
    if "SHA256" in key or "SHA-256" in norm or "SHA2-256" in norm:
        return ALGO_CATALOG["SHA-256"]
    if "SHA224" in key or "SHA-224" in norm or "SHA2-224" in norm:
        return ALGO_CATALOG["SHA-224"]
    if "SHA1" in key or "SHA-1" in norm:
        return ALGO_CATALOG["SHA-1"]
    if "MD5" in key:
        return ALGO_CATALOG["MD5"]
    if "MD4" in key:
        return ALGO_CATALOG["MD4"]

    return AlgoSpec(
        canonical=raw.strip() or "Unknown",
        primitive="unknown",
        verdict_en="unknown",
        quantum_cat=0,
        classical_bits=0,
        replacement="Manual review against NIST FIPS 203/204/205 & IR 8547",
        reason=f"Unclassified algorithm token on {surface or 'target'}",
        family="UNKNOWN",
    )
