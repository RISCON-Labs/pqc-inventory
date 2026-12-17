"""Comprehensive v0.6.0 parser completeness, hard-negative suppression, and R1 normalizer unit tests.

Tests all 6 v0.6.0 general parser upgrades:
  1. OpenSSH public keys (*.pub, authorized_keys with quoted options, known_hosts with prefixes/@cert-authority/@revoked, *-cert.pub, RFC 4716, PEM .pub)
  2. X.509 / SPKI multi-PEM chains (fullchain.pem, bundle.pem), RSASSA-PSS hash extraction, Ed448/X448, all 12 SLH-DSA OIDs, ML-KEM/ML-DSA/LMS/XMSS
  3. Go x/crypto/ssh config arrays & constants, Rust jwt_simple & hmac_sha256::Hash vs HMAC, Java Auth0 package/classes & JCA string constants, C/C++ complete libsodium/OpenSSL 3/Crypto++/Botan/PSA, Python Django hashers/oqs/pqcrypto/hashlib
  4. YAML (Envoy, K8s ingress-nginx ConfigMap, cert-manager signatureAlgorithm), OpenSSL .cnf (default_md, SignatureAlgorithms, 3.5 Groups), Shell openssl kdf/mac/dgst/enc/genpkey/ssh -o/keytool/curl
  5. Shell echo/printf/logger/heredoc hard-negative FP suppression (ZERO FPs!)
  6. R1 competitor normalizer symmetry fixes in work/scripts/pqc_eval_common.py
"""
from __future__ import annotations

import base64
from pathlib import Path
import struct
import sys
import tempfile
import unittest

PKG_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = PKG_ROOT.parent / "scripts"
sys.path.insert(0, str(PKG_ROOT))
if SCRIPTS_DIR.is_dir():
    sys.path.insert(0, str(SCRIPTS_DIR))

from pqc_inventory import __version__
from pqc_inventory.scanners import scan_repository


def _fams_for(root: Path, filename: str, content: str) -> set[str]:
    p = root / filename
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    findings = scan_repository(root)
    return {f.spec.family for f in findings if f.location.split(":")[0].endswith(filename)}


def _der_tlv(tag: int, val: bytes) -> bytes:
    n = len(val)
    if n < 0x80:
        lb = bytes([n])
    else:
        enc = n.to_bytes((n.bit_length() + 7) // 8, "big")
        lb = bytes([0x80 | len(enc)]) + enc
    return bytes([tag]) + lb + val


def _encode_oid_tlv(oid_str: str) -> bytes:
    arcs = [int(x) for x in oid_str.split(".")]
    out = bytearray([arcs[0] * 40 + arcs[1]])
    for a in arcs[2:]:
        if a == 0:
            out.append(0)
        else:
            chunks = []
            while a:
                chunks.append(a & 0x7F)
                a >>= 7
            chunks.reverse()
            for idx, c in enumerate(chunks):
                out.append(c | (0x80 if idx + 1 < len(chunks) else 0))
    return _der_tlv(0x06, bytes(out))


def _pem_block(label: str, der: bytes) -> str:
    b64 = base64.b64encode(der).decode("ascii")
    return f"-----BEGIN {label}-----\n{b64}\n-----END {label}-----\n"


class TestV06Completeness(unittest.TestCase):
    def test_version_is_0_6_0(self) -> None:
        self.assertEqual(__version__, "0.6.0")

    # ------------------------------------------------------------------
    # 1. OPENSSH PUBLIC KEYS (.pub, authorized_keys, known_hosts, *-cert.pub)
    # ------------------------------------------------------------------
    def test_openssh_authorized_keys_options_known_hosts_and_certs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ak = (
                '# Commented key: ssh-dss AAAAB3NzaC1kc3MAAACBAAAA\n'
                'restrict,from="10.0.0.0/8",command="/bin/echo ssh-dss" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ops@prod\n'
                'cert-authority,principals="deploy" rsa-sha2-512 AAAAB3NzaC1yc2EAAAADAQABAAABAQDummyBlob1234567890 ca@prod\n'
                'no-pty ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQ= eng@prod\n'
                'sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20= yubikey@prod\n'
            )
            fams_ak = _fams_for(root, "ssh/authorized_keys", ak)
            self.assertEqual(fams_ak, {"ED25519", "RSA", "ECDSA"})
            self.assertNotIn("DSA", fams_ak)

            kh = (
                "# known_hosts comment\n"
                "@revoked legacy.example.com ssh-dss AAAAB3NzaC1kc3MAAACBAAAA\n"
                "@cert-authority *.internal.example ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIA==\n"
                "[git.example.com]:2222,192.0.2.5 rsa-sha2-256 AAAAB3NzaC1yc2EAAAADAQABAAABAQDummyBlob1234567890\n"
                "|1|F1E1a2b3c4d5=|a2b3c4d5e6f7= sk-ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIA==\n"
            )
            fams_kh = _fams_for(root, "ssh/known_hosts", kh)
            self.assertEqual(fams_kh, {"ED25519", "RSA"})
            self.assertNotIn("DSA", fams_kh)

            fams_dss = _fams_for(
                root,
                "ssh/legacy_dsa.pub",
                "ssh-dss AAAAB3NzaC1kc3MAAACBAP1/U4EddRIpUt9KnC7s5Of2EbdSPO9EAMMeP4C2USZpRV1AIlH7WT2NWPq/xfW6MPbLm1Vs14E7gB00b/JmYLdrmVClpJ+f6AR7ECLCT7up1/63xhv4O1fnxqimFQ8E+4P208UewwI1VBNaFpEy9nXzrith1yrv8iIDGZ3RSAHHA== legacy@host\n",
            )
            self.assertEqual(fams_dss, {"DSA"})

            fams_rsa_cert = _fams_for(
                root,
                "ssh/host_rsa-cert.pub",
                "ssh-rsa-cert-v01@openssh.com AAAAHHNzaC1yc2EtY2VydC12MDFAb3BlbnNzaC5jb20= host@prod\n",
            )
            self.assertEqual(fams_rsa_cert, {"RSA"})

            # RFC 4716 SSH2 public key format
            wire = struct.pack(">I", len(b"ssh-ed25519")) + b"ssh-ed25519" + struct.pack(">I", 32) + (b"\x01" * 32)
            rfc4716 = (
                "---- BEGIN SSH2 PUBLIC KEY ----\n"
                'Comment: "RFC4716 Ed25519"\n'
                + base64.b64encode(wire).decode("ascii")
                + "\n---- END SSH2 PUBLIC KEY ----\n"
            )
            fams_rfc4716 = _fams_for(root, "ssh/rfc4716_key.pub", rfc4716)
            self.assertEqual(fams_rfc4716, {"ED25519"})

            # PEM SPKI public key stored with .pub extension
            ed448_spki = _der_tlv(0x30, _der_tlv(0x30, _encode_oid_tlv("1.3.101.113")))
            fams_pem_pub = _fams_for(root, "ssh/ed448_spki.pub", _pem_block("PUBLIC KEY", ed448_spki))
            self.assertEqual(fams_pem_pub, {"ED448"})

    # ------------------------------------------------------------------
    # 2. MULTI-PEM CHAINS, RSASSA-PSS HASH, ED448/X448, ALL 12 SLH-DSA & PQC OIDS
    # ------------------------------------------------------------------
    def test_multi_pem_chain_rsassa_pss_and_complete_pqc_oids(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Multi-PEM fullchain.pem (filename has no 'cert'/'ca' substring!) with 3 different cert blocks:
            # Block 1: ECDSA-P256 + ecdsa-with-SHA256
            cert1 = _der_tlv(0x30, _encode_oid_tlv("1.2.840.10045.4.3.2") + _encode_oid_tlv("1.2.840.10045.2.1") + _encode_oid_tlv("1.2.840.10045.3.1.7"))
            # Block 2: RSA-PSS with SHA-384 parameter OID
            pss_params = _der_tlv(0x30, _der_tlv(0xA0, _der_tlv(0x30, _encode_oid_tlv("2.16.840.1.101.3.4.2.2"))))
            cert2 = _der_tlv(0x30, _der_tlv(0x30, _encode_oid_tlv("1.2.840.113549.1.1.10") + pss_params) + _encode_oid_tlv("1.2.840.113549.1.1.1"))
            # Block 3: Ed448 root
            cert3 = _der_tlv(0x30, _encode_oid_tlv("1.3.101.113"))
            fullchain = "# Leaf + Intermediate + Root\n" + _pem_block("CERTIFICATE", cert1) + _pem_block("CERTIFICATE", cert2) + _pem_block("CERTIFICATE", cert3)
            fams_chain = _fams_for(root, "tls/fullchain.pem", fullchain)
            self.assertEqual(fams_chain, {"ECDSA", "RSA", "SHA-2", "ED448"})

            # Pure RSA-PSS cert with SHA-256 emits RSA + SHA-2
            pss256 = _der_tlv(0x30, _der_tlv(0xA0, _der_tlv(0x30, _encode_oid_tlv("2.16.840.1.101.3.4.2.1"))))
            cert_pss = _der_tlv(0x30, _der_tlv(0x30, _encode_oid_tlv("1.2.840.113549.1.1.10") + pss256))
            fams_pss = _fams_for(root, "tls/pss_leaf.crt", _pem_block("CERTIFICATE", cert_pss))
            self.assertEqual(fams_pss, {"RSA", "SHA-2"})

            # Pure Ed448 & ML-DSA certs must NOT emit spurious SHA-2
            fams_ed448 = _fams_for(root, "tls/ed448.pem", _pem_block("CERTIFICATE", _der_tlv(0x30, _encode_oid_tlv("1.3.101.113"))))
            self.assertEqual(fams_ed448, {"ED448"})

            # Verify ALL 12 NIST FIPS 205 SLH-DSA OIDs (.20..31), all 3 ML-KEM, all 3 ML-DSA, X25519, X448, LMS/XMSS
            for sub in range(20, 32):
                oid = f"2.16.840.1.101.3.4.3.{sub}"
                der = _der_tlv(0x30, _encode_oid_tlv(oid))
                fams = _fams_for(root, f"pqc/slh_{sub}.pem", _pem_block("PUBLIC KEY", der))
                self.assertEqual(fams, {"SLH-DSA"}, f"Failed on SLH-DSA OID {oid}")

            for oid, expected_fam in [
                ("1.3.101.110", "X25519"),
                ("1.3.101.111", "X448"),
                ("1.3.101.112", "ED25519"),
                ("1.3.101.113", "ED448"),
                ("2.16.840.1.101.3.4.4.1", "ML-KEM"),
                ("2.16.840.1.101.3.4.4.2", "ML-KEM"),
                ("2.16.840.1.101.3.4.4.3", "ML-KEM"),
                ("2.16.840.1.101.3.4.3.17", "ML-DSA"),
                ("2.16.840.1.101.3.4.3.18", "ML-DSA"),
                ("2.16.840.1.101.3.4.3.19", "ML-DSA"),
                ("1.2.840.113549.1.9.16.3.17", "STATEFUL-HBS"),
                ("0.4.0.127.0.15.1.1.13.0", "STATEFUL-HBS"),
                ("1.3.6.1.4.1.2.267.12.6.5", "ML-DSA"),
            ]:
                der = _der_tlv(0x30, _encode_oid_tlv(oid))
                fams = _fams_for(root, f"pqc/oid_{oid.replace('.', '_')}.pem", _pem_block("PUBLIC KEY", der))
                self.assertEqual(fams, {expected_fam}, f"Failed on OID {oid}")

            # Fail-closed: combined cert + PRIVATE KEY PEM must NEVER be parsed
            mixed = _pem_block("CERTIFICATE", cert3) + "-----BEGIN " + "PRIVATE KEY-----\nMIIB\n-----END " + "PRIVATE KEY-----\n"
            fams_mixed = _fams_for(root, "tls/mixed_secret.pem", mixed)
            self.assertEqual(fams_mixed, set())

    # ------------------------------------------------------------------
    # 3. GO x/crypto/ssh, RUST jwt_simple & hmac_sha256, JAVA Auth0/JCA, C/C++ libsodium, PYTHON Django
    # ------------------------------------------------------------------
    def test_go_x_crypto_ssh_and_legacy_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            go_src = '''
package sshcfg

import "golang.org/x/crypto/ssh"

func BuildClientConfig() *ssh.ClientConfig {
    // Commented legacy: "arcfour" "hmac-md5"
    _ = "Log banner mentioning 3des-cbc and ssh-dss as prose"
    return &ssh.ClientConfig{
        Config: ssh.Config{
            KeyExchanges: []string{
                "mlkem768x25519-sha256",
                "sntrup761x25519-sha512@openssh.com",
                "curve25519-sha256",
                "ecdh-sha2-nistp256",
                "diffie-hellman-group14-sha256",
            },
            Ciphers: []string{
                "aes256-gcm@openssh.com",
                "chacha20-poly1305@openssh.com",
                "aes128-ctr",
                "3des-cbc",
            },
            MACs: []string{
                "hmac-sha2-256-etm@openssh.com",
                "hmac-sha1",
            },
        },
        HostKeyAlgorithms: []string{
            "ssh-ed25519",
            "rsa-sha2-512",
            "ecdsa-sha2-nistp384",
        },
    }
}
'''
            # Explicitly test under legacy/ directory to confirm legacy/ is never skipped!
            fams = _fams_for(root, "legacy/ssh_client.go", go_src)
            self.assertEqual(
                fams,
                {"PQC-HYBRID-KEX", "X25519", "ECDH", "DH", "AES", "CHACHA20-POLY1305", "3DES", "HMAC", "SHA-2", "SHA-1", "ED25519", "RSA", "ECDSA"},
            )
            self.assertFalse(fams & {"RC4", "MD5", "DSA"})

    def test_rust_jwt_simple_hmac_sha256_hash_vs_hmac_and_rustcrypto(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # hmac_sha256::Hash ONLY -> must emit SHA-2 and NOT HMAC!
            fams_hash_only = _fams_for(root, "src/hash_only.rs", """
use hmac_sha256::Hash;
pub fn digest(data: &[u8]) -> [u8; 32] {
    Hash::hash(data)
}
""")
            self.assertEqual(fams_hash_only, {"SHA-2"})
            self.assertNotIn("HMAC", fams_hash_only)

            # hmac_sha256::HMAC -> must emit BOTH HMAC and SHA-2!
            fams_hmac = _fams_for(root, "src/hmac_mac.rs", """
use hmac_sha256::HMAC;
pub fn tag(msg: &[u8], key: &[u8]) -> [u8; 32] {
    HMAC::mac(msg, key)
}
""")
            self.assertEqual(fams_hmac, {"HMAC", "SHA-2"})

            # jwt_simple::prelude::* glob import + RustCrypto KDF/SHA-3/BLAKE2/PQC
            fams_jwts = _fams_for(root, "src/jwt_simple_mod.rs", """
use jwt_simple::prelude::*;
use hkdf::Hkdf;
use pbkdf2::pbkdf2_hmac;
use sha3::Shake256;
use blake2::Blake2s256;
use ml_kem::MlKem1024;
use ml_dsa::MlDsa87;
use slh_dsa::Shake128f;

pub fn run() {
    let _k1 = HS256Key::generate();
    let _k2 = RS256KeyPair::generate(2048);
    let _k3 = ES256kKeyPair::generate();
    let _k4 = Ed25519KeyPair::generate();
    let _k5 = Blake2bKey::generate();
    let _hk = Hkdf::<sha2::Sha256>::new(None, b"ikm");
    pbkdf2_hmac::<sha2::Sha256>(b"pw", b"salt", 1000, &mut [0u8; 32]);
    let _s3 = std::any::type_name::<Shake256>();
    let _b2 = std::any::type_name::<Blake2s256>();
    let _kem = std::any::type_name::<MlKem1024>();
    let _dsa = std::any::type_name::<MlDsa87>();
    let _slh = std::any::type_name::<Shake128f>();
}
""")
            self.assertEqual(
                fams_jwts,
                {"HMAC", "RSA", "ECDSA", "ED25519", "BLAKE", "KDF", "SHA-2", "SHA-3", "ML-KEM", "ML-DSA", "SLH-DSA"},
            )

    def test_java_auth0_package_classes_and_jca_string_constants(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fams_auth0_pkg = _fams_for(root, "com/auth0/jwt/algorithms/Factory.java", """
package com.auth0.jwt.algorithms;
public class Factory {
    Algorithm make() {
        RSAAlgorithm r = null;
        ECDSAAlgorithm e = null;
        HMACAlgorithm h = null;
        NoneAlgorithm n = new NoneAlgorithm();
        return n;
    }
}
""")
            self.assertEqual(fams_auth0_pkg, {"RSA", "ECDSA", "HMAC", "JWT-NONE"})

            fams_const = _fams_for(root, "ConstJca.java", """
import java.security.*;
import javax.crypto.*;
public class ConstJca {
    private static final String CIPHER_ALG = "AES/GCM/NoPadding";
    private static final String HASH_ALG = "SHA3-256";
    private static final String KEX_ALG = "XDH";
    private static final String KDF_ALG = "PBKDF2WithHmacSHA256";
    void run() throws Exception {
        Cipher.getInstance(CIPHER_ALG);
        MessageDigest.getInstance(HASH_ALG);
        KeyAgreement.getInstance(KEX_ALG);
        SecretKeyFactory.getInstance(KDF_ALG);
    }
}
""")
            self.assertEqual(fams_const, {"AES", "SHA-3", "X25519", "KDF", "SHA-2"})

    def test_c_cpp_complete_libsodium_openssl3_and_cryptopp(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fams_sod = _fams_for(root, "sodium_full.c", """
#include <sodium.h>
void all_sodium(void) {
    crypto_hash_sha256(out, in, n);
    crypto_auth_hmacsha512(mac, in, n, k);
    crypto_scalarmult_curve25519(q, n, p);
    crypto_generichash_blake2b(out, 32, in, n, NULL, 0);
    crypto_kdf_hkdf_sha256_extract(prk, salt, 16, ikm, 32);
    crypto_pwhash_scryptsalsa208sha256(out, 32, pw, 4, salt, 1, 1);
    crypto_aead_aes256gcm_encrypt(c, NULL, m, 0, NULL, 0, NULL, npub, k);
    crypto_aead_chacha20poly1305_ietf_encrypt(c, NULL, m, 0, NULL, 0, NULL, npub, k);
    crypto_sign_ed25519(sm, NULL, m, 0, sk);
    crypto_kem_mlkem768_keypair(pk, sk);
    crypto_sign_mldsa65_keypair(pk, sk);
    crypto_hash_sha3256(out, in, n);
}
""")
            self.assertEqual(
                fams_sod,
                {"SHA-2", "HMAC", "X25519", "BLAKE", "KDF", "AES", "CHACHA20-POLY1305", "ED25519", "ML-KEM", "ML-DSA", "SHA-3"},
            )

            fams_cpp = _fams_for(root, "cryptopp_using.cpp", """
#include <cryptopp/blake2.h>
#include <cryptopp/sha3.h>
#include <cryptopp/sha.h>
#include <cryptopp/hkdf.h>
#include <cryptopp/pwdbased.h>
using CryptoPP::BLAKE2b;
using CryptoPP::SHA3_256;
using CryptoPP::SHA256;
using CryptoPP::HKDF;
void run() {
    BLAKE2b b;
    SHA3_256 s3;
    HKDF<SHA256> kdf;
}
""")
            self.assertEqual(fams_cpp, {"BLAKE", "SHA-3", "KDF", "SHA-2"})

    def test_python_django_hashers_and_crypto_completeness(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fams_dj = _fams_for(root, "settings_auth.py", """
from django.contrib.auth.hashers import PBKDF2PasswordHasher, Argon2PasswordHasher, MD5PasswordHasher
PASSWORD_HASHERS = [
    "django.contrib.auth.hashers.ScryptPasswordHasher",
    "django.contrib.auth.hashers.BCryptSHA256PasswordHasher",
]
def check():
    h1 = PBKDF2PasswordHasher()
    h2 = Argon2PasswordHasher()
    h3 = MD5PasswordHasher()
    return (h1, h2, h3)
""")
            self.assertEqual(fams_dj, {"KDF", "SHA-2", "MD5"})

            fams_py = _fams_for(root, "modern_py.py", """
import hashlib
import pqcrypto.kem.ml_kem_768
from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PrivateKey
from cryptography.hazmat.primitives.asymmetric.x448 import X448PrivateKey
from cryptography.hazmat.decrepit.ciphers import algorithms
def run(fh, key):
    hashlib.file_digest(fh, "sha3_256")
    hashlib.shake_128(b"x").digest(16)
    Ed448PrivateKey.generate()
    X448PrivateKey.generate()
    algorithms.TripleDES(key)
""")
            self.assertEqual(fams_py, {"ML-KEM", "SHA-3", "ED448", "X448", "3DES"})

    # ------------------------------------------------------------------
    # 4. YAML, OPENSSL .cnf, AND SHELL openssl CLI
    # ------------------------------------------------------------------
    def test_yaml_openssl_cnf_and_shell_openssl_cli(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fams_k8s_cm = _fams_for(root, "k8s_configmap.yaml", """
apiVersion: v1
kind: ConfigMap
metadata:
  name: ingress-nginx-controller
data:
  # ssl-ciphers: "RC4-MD5"
  ssl-ciphers: "ECDHE-RSA-AES256-GCM-SHA384:!aNULL:!MD5"
  ssl-ecdh-curve: "X25519MLKEM768:X25519:prime256v1"
---
apiVersion: cert-manager.io/v1
kind: Certificate
spec:
  privateKey: { algorithm: Ed25519 }
  signatureAlgorithm: SHA384WithECDSA
""")
            self.assertEqual(fams_k8s_cm, {"ECDH", "RSA", "AES", "SHA-2", "PQC-HYBRID-KEX", "X25519", "ED25519", "ECDSA"})
            self.assertNotIn("RC4", fams_k8s_cm)
            self.assertNotIn("MD5", fams_k8s_cm)

            fams_cnf = _fams_for(root, "openssl_v35.cnf", """
[default_sect]
Groups = *X25519MLKEM768:X25519/P-256:?SecP256r1MLKEM768
Ciphersuites = TLS_AES_256_GCM_SHA384
default_md = sha3-256
ClientSignatureAlgorithms = mldsa65:RSA-PSS+SHA256:ed448
MinProtocol = TLSv1.3
""")
            self.assertEqual(fams_cnf, {"PQC-HYBRID-KEX", "X25519", "ECDH", "AES", "SHA-2", "SHA-3", "ML-DSA", "RSA", "ED448"})

            fams_sh = _fams_for(root, "pqc_ops.sh", """
#!/usr/bin/env bash
set -euo pipefail
openssl genpkey -algorithm ML-DSA-65 -out sig.pem
openssl genpkey -algorithm ED448 -out ed448.pem
openssl dgst -blake2b512 artifact.bin
openssl kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt pass:pw HKDF
openssl enc -aes-128-ecb -in a -out b
openssl enc -des-ede3-cbc -in a -out c
ssh-keygen -t ecdsa -b 384 -f key
""")
            self.assertEqual(fams_sh, {"ML-DSA", "ED448", "BLAKE", "KDF", "SHA-2", "AES-ECB", "3DES", "ECDSA"})
            self.assertNotIn("AES", fams_sh)
            self.assertNotIn("DES", fams_sh)

    # ------------------------------------------------------------------
    # 5. SHELL echo / printf / logger / heredoc HARD-NEGATIVE TRAPS (ZERO FPs!)
    # ------------------------------------------------------------------
    def test_shell_echo_printf_logger_heredoc_zero_fp(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            trap_sh = """#!/usr/bin/env bash
# Active-looking directives in comments:
# ssl_ciphers RC4-MD5:DES-CBC3-SHA;
# Groups = X25519MLKEM768:X25519
echo "Current TLS policy: Groups = X25519MLKEM768:X25519; CipherString = ECDHE-RSA-AES256-GCM-SHA384"
echo 'Example: openssl genpkey -algorithm ML-KEM-768 -out k.pem && ssh-keygen -t rsa -b 2048'
printf "Deprecated commands: openssl dgst -md5; openssl enc -des-ede3-cbc; openssl kdf HKDF\\n"
logger -t pqc-audit "Audit notice: ssl_ecdh_curve secp384r1; KexAlgorithms diffie-hellman-group1-sha1"
cat <<EOF
Migration Runbook:
  openssl genpkey -algorithm ML-DSA-65 -out key.pem
  openssl enc -aes-128-ecb -in old.dat
  ssh-keygen -t ed25519 -f deploy
  Groups = X25519MLKEM768:X25519
  CipherString = ECDHE-ECDSA-AES256-GCM-SHA384
EOF
cat <<'BANNER'
  keytool -genkeypair -keyalg RSA
  openssl dgst -sha1 file.bin
BANNER
"""
            fams = _fams_for(root, "scripts/clean_banner.sh", trap_sh)
            self.assertEqual(fams, set(), f"Shell hard-negative produced FPs: {fams}")

    # ------------------------------------------------------------------
    # 6. R1 COMPETITOR NORMALIZER SYMMETRY FIXES (pqc_eval_common.py)
    # ------------------------------------------------------------------
    def test_r1_competitor_normalizer_fixes(self) -> None:
        if not SCRIPTS_DIR.is_dir():
            self.skipTest("scripts dir not present")
        import pqc_eval_common as ev

        cases = {
            "X25519MLKEM768:X25519:prime256v1": {"PQC-HYBRID-KEX", "X25519", "ECC_GENERIC"},
            "X25519MLKEM768": {"PQC-HYBRID-KEX"},
            "ECDHE-RSA-AES256-GCM-SHA384:DHE-RSA-AES256-GCM-SHA384": {"ECDH", "DH", "RSA", "AES", "SHA-2"},
            "ECDHE-RSA-AES256-GCM-SHA384": {"ECDH", "RSA", "AES", "SHA-2"},
            "crypto.createDiffieHellman(2048)": {"DH"},
            'jwt.encode(p, k, algorithm="none")': {"JWT-NONE"},
            "Aes256Gcm": {"AES"},
            "ecb::Encryptor<Aes128>": {"AES-ECB"},
            'KeyAgreement.getInstance("XDH")': {"X25519"},
        }
        for raw, exp in cases.items():
            with self.subTest(raw=raw):
                got = set(ev.normalize_algo_to_families(raw))
                self.assertEqual(got, exp, f"normalizer mismatch for {raw!r}: got={got}, exp={exp}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
