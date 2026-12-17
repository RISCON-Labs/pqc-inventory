"""Comprehensive v0.5.0 ecosystem generalization & hard-negative unit tests.

Covers all 7 public cryptographic ecosystems + precision refinements + hard-negative traps:
  1. Rust (RustCrypto imports & brace trees, ring, aws_lc_rs, jsonwebtoken, rustls, oqs, sodiumoxide, dryoc, orion, openssl-rs, lifetimes & raw strings)
  2. C / C++ (OpenSSL 3 EVP fetch/Q_keygen/Q_digest/OSSL_PARAM, classic OpenSSL low-level headers, Botan, wolfSSL, mbedTLS, liboqs, libsodium, Crypto++)
  3. Java (JCA/JCE classic + PQC, BouncyCastle, Nimbus JOSE+JWT, Google Tink, Auth0 java-jwt, JJWT, Spring Security)
  4. JS / TS (node:crypto, WebCrypto subtle, @noble/*, @simplewebauthn/COSE, tweetnacl, libsodium-wrappers, node-forge, jose, jsonwebtoken, CryptoJS ECB)
  5. Python (cryptography, pycryptodome, passlib, authlib, pynacl, ecdsa, rsa, blake3, oqs, pqcrypto, stateful-HBS)
  6. Go (crypto/* incl. mlkem/sha3/hkdf/pbkdf2/des vs 3DES, x/crypto/*, circl, lestrrat-go/jwx, smallstep/crypto)
  7. Infra configs & cert/key artifacts (K8s ingress-nginx, cert-manager, Nginx, Apache, HAProxy, Caddy, Envoy, OpenSSL, OpenSSH with `-` removals, DH PEM, OpenSSH certs, PQC ASN.1 OIDs)
  8. Precision & Hard-Negative traps (3DES without DES, AES-ECB without AES, `!MD5`/`!RC4` exclusions, multi-line java.security disabledAlgorithms, prose/log/comment/lifetime/raw-string decoys)
"""
from __future__ import annotations

import base64
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pqc_inventory import __version__
from pqc_inventory.scanners import scan_repository


def _fams_for(root: Path, filename: str, content: str) -> set[str]:
    p = root / filename
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    findings = scan_repository(root)
    return {f.spec.family for f in findings if f.location.split(":")[0].endswith(filename)}


class TestEcosystemsV05(unittest.TestCase):
    def test_version_is_0_5_0(self) -> None:
        self.assertEqual(__version__, "0.6.0")

    # ------------------------------------------------------------------
    # 1. RUST ECOSYSTEM
    # ------------------------------------------------------------------
    def test_rust_rustcrypto_brace_imports_and_lifetimes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src = """
use rsa::{RsaPrivateKey, Oaep};
use p256::{ecdsa::{SigningKey as P256Sig}, ecdh::EphemeralSecret};
use ed25519_dalek::{SigningKey, VerifyingKey};
use x25519_dalek::{StaticSecret, PublicKey};
use ml_kem::{MlKem768, KemCore};
use ml_dsa::{MlDsa65, KeyGen};
use slh_dsa::Sha2_128f;
use aes_gcm::{Aes256Gcm, KeyInit};
use chacha20poly1305::ChaCha20Poly1305;
use sha2::{Digest, Sha256};
use sha3::Sha3_256;
use blake3::Hasher;
use hmac::Hmac;
use argon2::Argon2;

pub fn sign_all<'a>(msg: &'a [u8], key: &'static [u8]) {
    // Comment with lifetime: 'a md5::Md5::digest(msg);
    let _k = RsaPrivateKey::new(&mut rng, 2048);
    let _p = P256Sig::random(&mut rng);
    let _dh = EphemeralSecret::random(&mut rng);
    let _ed = SigningKey::from_bytes(&[0u8; 32]);
    let _x = StaticSecret::from([0u8; 32]);
    let _kem = MlKem768::generate(&mut rng);
    let _dsa = MlDsa65::key_gen(&mut rng);
    let _slh = std::any::type_name::<Sha2_128f>();
    let _a = Aes256Gcm::new_from_slice(key);
    let _c = ChaCha20Poly1305::new_from_slice(key);
    let _h = Sha256::digest(msg);
    let _h3 = Sha3_256::digest(msg);
    let _b = Hasher::new();
    let _m = std::any::type_name::<Hmac<Sha256>>();
    let _ar = Argon2::default();
}
"""
            fams = _fams_for(root, "src/rustcrypto.rs", src)
            expected = {
                "RSA", "ECDSA", "ECDH", "ED25519", "X25519",
                "ML-KEM", "ML-DSA", "SLH-DSA",
                "AES", "CHACHA20-POLY1305", "SHA-2", "SHA-3", "BLAKE", "HMAC", "KDF",
            }
            self.assertEqual(fams, expected)

    def test_rust_ring_awslc_jwt_rustls_oqs_sodium(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fams_ring = _fams_for(root, "src/ring_mod.rs", """
use ring::{aead, agreement, digest, hmac, pbkdf2, signature};
pub fn run() {
    let _a = &aead::AES_256_GCM;
    let _x = &agreement::X25519;
    let _d = &digest::SHA256;
    let _m = hmac::HMAC_SHA256;
    let _p = pbkdf2::PBKDF2_HMAC_SHA256;
    let _s = &signature::ED25519;
}
""")
            self.assertEqual(fams_ring, {"AES", "X25519", "SHA-2", "HMAC", "KDF", "ED25519"})

            fams_jwt = _fams_for(root, "src/jwt_tls.rs", """
use jsonwebtoken::{Algorithm, Header, EncodingKey};
use rustls::crypto::aws_lc_rs::{cipher_suite::TLS13_AES_256_GCM_SHA384, kx_group::X25519MLKEM768};
use oqs::kem::{Kem, Algorithm as KemAlg};
pub fn run() {
    let _h1 = Header::new(Algorithm::RS256);
    let _h2 = Header::new(Algorithm::ES256);
    let _h3 = Header::new(Algorithm::EdDSA);
    let _h4 = Header::new(Algorithm::HS256);
    let _cs = TLS13_AES_256_GCM_SHA384;
    let _kx = X25519MLKEM768;
    let _kem = Kem::new(KemAlg::MlKem768);
}
""")
            self.assertEqual(fams_jwt, {"RSA", "ECDSA", "ED25519", "HMAC", "AES", "SHA-2", "PQC-HYBRID-KEX", "ML-KEM"})

            fams_ecb = _fams_for(root, "src/ecb_only.rs", """
use aes::Aes128;
use ecb::Encryptor;
use des::TdesEde3;
pub fn weak() {
    let _e = std::any::type_name::<Encryptor<Aes128>>();
    let _t = std::any::type_name::<TdesEde3>();
}
""")
            self.assertEqual(fams_ecb, {"AES-ECB", "3DES"})
            self.assertNotIn("AES", fams_ecb)
            self.assertNotIn("DES", fams_ecb)

    # ------------------------------------------------------------------
    # 2. C / C++ ECOSYSTEM
    # ------------------------------------------------------------------
    def test_c_openssl3_provider_and_lowlevel_des_vs_3des(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fams_evp = _fams_for(root, "ossl3.c", """
#include <openssl/evp.h>
#include <openssl/core_names.h>
void run(void) {
    EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768");
    EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-65");
    EVP_SIGNATURE_fetch(NULL, "SLH-DSA-SHA2-128f", NULL);
    EVP_PKEY_new_raw_public_key_ex(NULL, "ED25519", NULL, NULL, 0);
    EVP_Q_digest(NULL, "SHA2-256", NULL, NULL, 0, NULL, NULL);
    EVP_MAC_fetch(NULL, "HMAC", NULL);
    EVP_KDF_fetch(NULL, "HKDF", NULL);
    EVP_CIPHER_fetch(NULL, "AES-256-GCM", NULL);
    EVP_MD_fetch(NULL, "BLAKE2b512", NULL);
}
""")
            self.assertEqual(fams_evp, {"ML-KEM", "ML-DSA", "SLH-DSA", "ED25519", "SHA-2", "HMAC", "KDF", "AES", "BLAKE"})

            # Low-level 3DES must NOT emit single DES; low-level RC4/Blowfish/RC2/MD5 must trigger
            fams_3des = _fams_for(root, "legacy3des.c", """
#include <openssl/des.h>
#include <openssl/rc4.h>
#include <openssl/rc2.h>
#include <openssl/blowfish.h>
#include <openssl/md5.h>
void f(void) {
    DES_set_key_unchecked(NULL, NULL);
    DES_ede3_cbc_encrypt(NULL, NULL, 0, NULL, NULL, NULL, NULL, 1);
    RC4_set_key(NULL, 16, NULL);
    RC2_set_key(NULL, 16, NULL, 128);
    BF_set_key(NULL, 16, NULL);
    MD5(NULL, 0, NULL);
}
""")
            self.assertEqual(fams_3des, {"3DES", "RC4", "RC2", "BLOWFISH", "MD5"})
            self.assertNotIn("DES", fams_3des)

    def test_cpp_botan_wolfssl_mbedtls_liboqs_libsodium_cryptopp(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fams_botan = _fams_for(root, "botan_mod.cpp", """
#include <botan/pubkey.h>
#include <botan/hash.h>
#include <botan/cipher_mode.h>
void run() {
    auto h = Botan::HashFunction::create_or_throw("SHA-3(256)");
    auto c = Botan::Cipher_Mode::create_or_throw("AES-128/ECB");
    Botan::ML_KEM_Mode mode(Botan::ML_KEM_Mode::ML_KEM_768);
    Botan::XMSS_Parameters xmss(Botan::XMSS_Parameters::XMSS_SHA2_10_256);
    Botan::Ed25519_PrivateKey ed(rng);
}
""")
            self.assertEqual(fams_botan, {"SHA-3", "AES-ECB", "ML-KEM", "STATEFUL-HBS", "ED25519"})
            self.assertNotIn("AES", fams_botan)

            fams_wolf = _fams_for(root, "wolf_mod.c", """
#include <wolfssl/wolfcrypt/aes.h>
#include <wolfssl/wolfcrypt/ed25519.h>
#include <wolfssl/wolfcrypt/sha256.h>
#include <oqs/oqs.h>
void run(void) {
    wc_AesInit(&aes, NULL, 0);
    wc_AesEcbEncrypt(&aes, out, in, 16);
    wc_ed25519_make_key(&rng, 32, &key);
    wc_InitSha256(&sha);
    OQS_KEM *k = OQS_KEM_new(OQS_KEM_alg_ml_kem_1024);
    OQS_SIG *s = OQS_SIG_new(OQS_SIG_alg_ml_dsa_87);
}
""")
            self.assertEqual(fams_wolf, {"AES-ECB", "ED25519", "SHA-2", "ML-KEM", "ML-DSA"})
            self.assertNotIn("AES", fams_wolf)

            fams_sodium = _fams_for(root, "sodium_cryptopp.cpp", """
#include <sodium.h>
#include <cryptopp/aes.h>
#include <cryptopp/gcm.h>
#include <cryptopp/sha.h>
void run() {
    crypto_sign_ed25519_keypair(pk, sk);
    crypto_aead_xchacha20poly1305_ietf_encrypt(c, NULL, m, 0, NULL, 0, NULL, npub, k);
    crypto_pwhash_argon2id(out, 32, pw, 4, salt, 2, 65536, 2);
    CryptoPP::GCM<CryptoPP::AES>::Encryption enc;
    CryptoPP::SHA256 hash;
}
""")
            self.assertEqual(fams_sodium, {"ED25519", "CHACHA20-POLY1305", "KDF", "AES", "SHA-2"})

    # ------------------------------------------------------------------
    # 3. JAVA ECOSYSTEM
    # ------------------------------------------------------------------
    def test_java_nimbus_tink_bc_auth0_and_ecb_refinement(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fams_nimbus = _fams_for(root, "NimbusAuth.java", """
import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.*;
public class NimbusAuth {
    void sign() throws Exception {
        JWSSigner s1 = new RSASSASigner(rsaKey);
        JWSSigner s2 = new ECDSASigner(ecKey);
        JWSSigner s3 = new Ed25519Signer(okp);
        JWSSigner s4 = new MACSigner(secret);
        JWSHeader h = new JWSHeader(JWSAlgorithm.ES256);
        JWEHeader eh = new JWEHeader(JWEAlgorithm.ECDH_ES, EncryptionMethod.A256GCM);
    }
}
""")
            self.assertEqual(fams_nimbus, {"RSA", "ECDSA", "ED25519", "HMAC", "ECDH", "AES"})

            fams_tink = _fams_for(root, "TinkSvc.java", """
import com.google.crypto.tink.subtle.*;
import com.google.crypto.tink.KeyTemplates;
public class TinkSvc {
    void run() throws Exception {
        Ed25519Sign s = new Ed25519Sign(priv);
        RsaSsaPssSignJce r = new RsaSsaPssSignJce(pk, null, null, 32);
        AesGcmJce a = new AesGcmJce(key);
        ChaCha20Poly1305 c = new ChaCha20Poly1305(key);
        Hkdf.computeHkdf("HMACSHA256", ikm, salt, info, 32);
        KeyTemplates.get("ECDSA_P256");
    }
}
""")
            self.assertEqual(fams_tink, {"ED25519", "RSA", "AES", "CHACHA20-POLY1305", "KDF", "ECDSA"})

            fams_bc_ecb = _fams_for(root, "BcPqcEcb.java", """
import javax.crypto.*;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.pqc.jcajce.spec.MLKEMParameterSpec;
import org.bouncycastle.crypto.signers.LMSSigner;
public class BcPqcEcb {
    void run(byte[] raw) throws Exception {
        SecretKeySpec k = new SecretKeySpec(raw, "AES");
        Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");
        Object spec = MLKEMParameterSpec.ml_kem_768;
        LMSSigner lms = new LMSSigner();
    }
}
""")
            self.assertEqual(fams_bc_ecb, {"AES-ECB", "ML-KEM", "STATEFUL-HBS"})
            self.assertNotIn("AES", fams_bc_ecb)

            fams_auth0 = _fams_for(root, "Auth0Jwt.java", """
import com.auth0.jwt.algorithms.Algorithm;
public class Auth0Jwt {
    void run() {
        Algorithm a1 = Algorithm.RSA256(pub, priv);
        Algorithm a2 = Algorithm.ECDSA384(ecPub, ecPriv);
        Algorithm a3 = Algorithm.HMAC256("sec");
        Algorithm a4 = Algorithm.none();
    }
}
""")
            self.assertEqual(fams_auth0, {"RSA", "ECDSA", "HMAC", "JWT-NONE"})

    # ------------------------------------------------------------------
    # 4. JS / TS ECOSYSTEM
    # ------------------------------------------------------------------
    def test_js_ts_noble_webauthn_forge_tweetnacl_jose(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fams_noble = _fams_for(root, "noble.ts", """
import { ed25519, x25519 } from '@noble/curves/ed25519';
import { p256 } from '@noble/curves/p256';
import { gcm } from '@noble/ciphers/aes';
import { chacha20poly1305 } from '@noble/ciphers/chacha';
import { sha256 } from '@noble/hashes/sha256';
import { sha3_256 } from '@noble/hashes/sha3';
import { blake3 } from '@noble/hashes/blake3';
import { hkdf } from '@noble/hashes/hkdf';
import { ml_kem768 } from '@noble/post-quantum/ml-kem';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa';

export function run(k: Uint8Array, n: Uint8Array, msg: Uint8Array) {
    ed25519.sign(msg, k);
    x25519.getSharedSecret(k, n);
    p256.getSharedSecret(k, n);
    p256.sign(msg, k);
    gcm(k, n).encrypt(msg);
    chacha20poly1305(k, n).encrypt(msg);
    sha256(msg);
    sha3_256(msg);
    blake3(msg);
    hkdf(sha256, k, n, msg, 32);
    ml_kem768.keygen();
    ml_dsa65.keygen();
}
""")
            self.assertEqual(
                fams_noble,
                {"ED25519", "X25519", "ECDH", "ECDSA", "AES", "CHACHA20-POLY1305", "SHA-2", "SHA-3", "BLAKE", "KDF", "ML-KEM", "ML-DSA"},
            )

            fams_misc = _fams_for(root, "webauthn_forge.ts", """
import { generateRegistrationOptions } from '@simplewebauthn/server';
import * as forge from 'node-forge';
import nacl from 'tweetnacl';
import { SignJWT, CompactEncrypt } from 'jose';

export async function run() {
    await generateRegistrationOptions({
        rpName: 'demo',
        supportedAlgorithmIDs: [-7, -8, -257],
    });
    forge.cipher.createCipher('3DES-CBC', 'k');
    forge.md.md5.create();
    nacl.box.keyPair();
    new CompactEncrypt(new Uint8Array()).setProtectedHeader({ alg: 'ECDH-ES', enc: 'A256GCM' });
}
""")
            self.assertEqual(fams_misc, {"ECDSA", "ED25519", "RSA", "3DES", "MD5", "X25519", "ECDH", "AES"})
            self.assertNotIn("DES", fams_misc)

    # ------------------------------------------------------------------
    # 5. PYTHON ECOSYSTEM
    # ------------------------------------------------------------------
    def test_python_passlib_authlib_pynacl_ecdsa_rsa_hbs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fams = _fams_for(root, "py_ecosys.py", """
from passlib.hash import argon2, des_crypt
from authlib.jose import jwt
import ecdsa, rsa, blake3
from nacl.public import PrivateKey
from nacl.signing import SigningKey
from pyhss import LMSPrivateKey

def run(payload, key):
    argon2.hash("pw")
    des_crypt.hash("pw")
    jwt.encode({"alg": "PS256"}, payload, key)
    ecdsa.SigningKey.generate(curve=ecdsa.NIST256p)
    rsa.newkeys(2048)
    blake3.blake3(b"data").digest()
    PrivateKey.generate()
    SigningKey.generate()
    LMSPrivateKey()
""")
            self.assertEqual(fams, {"KDF", "DES", "RSA", "ECDSA", "BLAKE", "X25519", "ED25519", "STATEFUL-HBS"})

    # ------------------------------------------------------------------
    # 6. GO ECOSYSTEM
    # ------------------------------------------------------------------
    def test_go_circl_jwx_stdlib_des_vs_3des(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fams = _fams_for(root, "go_ecosys.go", """
package svc
import (
    "crypto/des"
    "crypto/mlkem"
    "crypto/sha3"
    "crypto/hkdf"
    "github.com/cloudflare/circl/sign/mldsa/mldsa65"
    "github.com/cloudflare/circl/sign/slhdsa"
    "github.com/lestrrat-go/jwx/v2/jwa"
)
func run(k []byte) {
    _, _ = des.NewTripleDESCipher(k)
    _, _ = mlkem.GenerateKey768()
    _ = sha3.Sum256(k)
    _, _ = hkdf.Key(sha3.New256, k, nil, "", 32)
    _, _, _ = mldsa65.GenerateKey(nil)
    _ = slhdsa.SHA2_128s
    _ = jwa.ES256
    _ = jwa.EdDSA
    _ = jwa.RS256
}
""")
            self.assertEqual(fams, {"3DES", "ML-KEM", "SHA-3", "KDF", "ML-DSA", "SLH-DSA", "ECDSA", "ED25519", "RSA"})
            self.assertNotIn("DES", fams)

    # ------------------------------------------------------------------
    # 7. INFRA CONFIGS & CERT / KEY ARTIFACTS
    # ------------------------------------------------------------------
    def test_infra_k8s_certmanager_apache_haproxy_ssh_negation_dhpem_sshcert(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fams_k8s = _fams_for(root, "k8s-cert.yaml", """
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  annotations:
    nginx.ingress.kubernetes.io/ssl-ciphers: "ECDHE-RSA-AES256-GCM-SHA384:!aNULL:!MD5:!RC4:!3DES:!DES"
    nginx.ingress.kubernetes.io/ssl-ecdh-curve: "X25519MLKEM768:X25519"
spec:
  privateKey:
    algorithm: ECDSA
    size: 256
""")
            self.assertEqual(fams_k8s, {"ECDH", "RSA", "AES", "SHA-2", "PQC-HYBRID-KEX", "X25519", "ECDSA"})
            self.assertFalse(fams_k8s & {"MD5", "RC4", "3DES", "DES"})

            fams_ssh = _fams_for(root, "sshd_config", """
# KexAlgorithms diffie-hellman-group1-sha1
KexAlgorithms mlkem768x25519-sha256,-diffie-hellman-group1-sha1
Ciphers aes256-gcm@openssh.com,-3des-cbc
MACs hmac-sha2-256-etm@openssh.com,-hmac-sha1
""")
            self.assertEqual(fams_ssh, {"PQC-HYBRID-KEX", "AES", "HMAC", "SHA-2"})
            self.assertFalse(fams_ssh & {"DH", "3DES", "SHA-1"})

            fams_dh = _fams_for(root, "dhparam.pem", (
                "-----BEGIN DH PARAMETERS-----\n"
                + base64.b64encode(b"\x30\x06\x02\x01\x05\x02\x01\x02").decode()
                + "\n-----END DH PARAMETERS-----\n"
            ))
            self.assertEqual(fams_dh, {"DH"})

            fams_ssh_cert = _fams_for(
                root,
                "host-cert.pub",
                "ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIA== host@demo\n",
            )
            self.assertEqual(fams_ssh_cert, {"ED25519"})

    # ------------------------------------------------------------------
    # 8. HARD-NEGATIVE TRAPS (MUST BE ZERO FINDINGS!)
    # ------------------------------------------------------------------
    def test_hard_negative_traps_across_all_languages(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            traps = {
                "trap_rust.rs": '''
/// Doc mentions ed25519_dalek::SigningKey, sha2::Sha256, ring::aead::AES_256_GCM
pub fn banner<'a>(s: &'a str) -> &'static str {
    // let _ = ml_kem::MlKem768::generate;
    let _msg = "Do not call EVP_md5() or sha2::Sha256::digest or Algorithm::RS256 here";
    let _raw = r#"aes_gcm::Aes256Gcm::new_from_slice(&key) and des::TdesEde3"#;
    let rsa_note = "RSA-2048 -> ML-KEM-768";
    rsa_note
}
''',
                "trap_c.c": '''
/* EVP_CIPHER_fetch(NULL, "AES-256-GCM", NULL); OQS_KEM_new("ML-KEM-768"); */
#include <stdio.h>
void log_policy(void) {
    // DES_ede3_cbc_encrypt(...); wc_AesGcmEncrypt(...); mbedtls_rsa_pkcs1_sign(...);
    printf("Deprecated: EVP_md5(), RC4_set_key(), Cipher.getInstance(\\"AES/ECB/PKCS5Padding\\")\\n");
}
''',
                "trap_java.java": '''
/** Policy guide: avoid Cipher.getInstance("AES/ECB/PKCS5Padding") and Algorithm.RSA256 */
public class TrapJava {
    public String doc() {
        String text = """
            Migrate from Cipher.getInstance("DES/CBC/PKCS5Padding")
            and new RSASSASigner(key) to ML-DSA-65.
            """;
        // MessageDigest.getInstance("MD5");
        return text;
    }
}
''',
                "trap_js.ts": '''
// crypto.createHash('md5'); ml_kem768.keygen();
export function showHelp(rsaCount: number): string {
    const note = "Avoid crypto.createHash('sha1') and alg: 'RS256' in legacy endpoints";
    const tpl = `Audit summary: RSA=${rsaCount}, replace AES-ECB and 3DES with AES-GCM`;
    return note + tpl;
}
''',
                "trap_go.go": '''
package ui
// rsa.GenerateKey(rand.Reader, 2048)
// des.NewTripleDESCipher(k)
func HelpText() string {
    return `Guidance: migrate rsa.GenerateKey, md5.Sum, sha1.New, mlkem.GenerateKey768 to FIPS 203`
}
''',
                "trap_java.security": '''
# Disabled algorithms blocklist (multi-line continuation MUST be ignored!)
jdk.tls.disabledAlgorithms=SSLv3, TLSv1, RC4, DES, \\
    MD5withRSA, 3DES_EDE_CBC, SHA1, ECDHE-RSA-AES128-CBC-SHA
''',
            }
            for fname, content in traps.items():
                p = root / fname
                p.write_text(content, encoding="utf-8")

            findings = scan_repository(root)
            self.assertEqual(findings, [], f"Hard-negative trap produced FPs: {[(f.location, f.spec.family, f.evidence) for f in findings]}")

    def test_rust_awslc_sodiumoxide_dryoc_orion_openssl_glob(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fams = _fams_for(root, "src/more_rust.rs", """
use aws_lc_rs::kem::ML_KEM_768;
use aws_lc_rs::cipher::AES_128_ECB;
use sodiumoxide::crypto::aead::xchacha20poly1305_ietf;
use dryoc::sign::SigningKeyPair;
use orion::hash;
use openssl::rsa::Rsa;
use sha2::*;

pub fn run(data: &[u8]) {
    let _k = &ML_KEM_768;
    let _e = &AES_128_ECB;
    let _c = xchacha20poly1305_ietf::gen_key();
    let _s = SigningKeyPair::gen_with_defaults();
    let _b = hash::digest(data);
    let _r = Rsa::generate(2048);
    let _h = Sha256::digest(data);
}
""")
            self.assertEqual(fams, {"ML-KEM", "AES-ECB", "CHACHA20-POLY1305", "ED25519", "BLAKE", "RSA", "SHA-2"})
            self.assertNotIn("AES", fams)

    def test_cpp_mbedtls_ecb_ossl_param_and_cryptopp_weak(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fams_mbed = _fams_for(root, "mbed_ecb.c", """
#include <mbedtls/aes.h>
#include <mbedtls/dhm.h>
void run(void) {
    mbedtls_aes_context ctx;
    mbedtls_aes_init(&ctx);
    mbedtls_aes_setkey_enc(&ctx, key, 128);
    mbedtls_aes_crypt_ecb(&ctx, MBEDTLS_AES_ENCRYPT, in, out);
    mbedtls_dhm_init(&dhm);
}
""")
            self.assertEqual(fams_mbed, {"AES-ECB", "DH"})
            self.assertNotIn("AES", fams_mbed)

            fams_ossl_param = _fams_for(root, "ossl_param.c", """
#include <openssl/evp.h>
#include <openssl/core_names.h>
void run(void) {
    EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, pub, 32);
    OSSL_PARAM p = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, "SHA3-256", 0);
    PKCS5_PBKDF2_HMAC_SHA1(pw, 4, salt, 8, 1000, 32, out);
}
""")
            self.assertEqual(fams_ossl_param, {"X25519", "SHA-3", "KDF", "SHA-1"})

            fams_cpp = _fams_for(root, "cryptopp_weak.cpp", """
#include <cryptopp/aes.h>
#include <cryptopp/modes.h>
#include <cryptopp/des.h>
#include <cryptopp/arc4.h>
#include <cryptopp/md5.h>
using namespace CryptoPP;
void run() {
    ECB_Mode<AES>::Encryption enc;
    DES_EDE3::Encryption tdes;
    Weak::ARC4 rc4;
    Weak::MD5 md5;
}
""")
            self.assertEqual(fams_cpp, {"AES-ECB", "3DES", "RC4", "MD5"})
            self.assertNotIn("AES", fams_cpp)
            self.assertNotIn("DES", fams_cpp)

    def test_java_jjwt_spring_codec_default_aes_ecb_and_multiline(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fams = _fams_for(root, "EnterpriseMore.java", """
import javax.crypto.Cipher;
import java.security.Signature;
import io.jsonwebtoken.SignatureAlgorithm;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.apache.commons.codec.digest.DigestUtils;
public class EnterpriseMore {
    void run() throws Exception {
        Cipher c = Cipher.getInstance("AES");
        Signature s = Signature.getInstance(
            "ML-DSA"
        );
        SignatureAlgorithm a1 = SignatureAlgorithm.PS256;
        SignatureAlgorithm a2 = SignatureAlgorithm.NONE;
        Argon2PasswordEncoder enc = new Argon2PasswordEncoder(16, 32, 1, 65536, 3);
        String h = DigestUtils.sha256Hex("ok");
    }
}
""")
            self.assertEqual(fams, {"AES-ECB", "ML-DSA", "RSA", "JWT-NONE", "KDF", "SHA-2"})
            self.assertNotIn("AES", fams)

    def test_js_node_libsodium_jwt_array_cryptojs_multiline_ecb(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fams = _fams_for(root, "more_js.ts", """
import crypto from 'node:crypto';
import sodium from 'libsodium-wrappers';
import jwt from 'jsonwebtoken';
import CryptoJS from 'crypto-js';

export function run(k: Buffer, d: Buffer) {
    crypto.hash('sha3-256', d);
    crypto.hkdfSync('sha256', k, d, d, 32);
    crypto.createSign('RSA-SHA256');
    sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(d, null, null, d, k);
    jwt.verify('tok', 'pub', { algorithms: ['ES256', 'EdDSA'] });
    CryptoJS.AES.encrypt('hi', 'pw', {
        mode: CryptoJS.mode.ECB,
    });
}
""")
            self.assertEqual(fams, {"SHA-3", "KDF", "SHA-2", "RSA", "CHACHA20-POLY1305", "ECDSA", "ED25519", "AES-ECB"})
            self.assertNotIn("AES", fams)

    def test_python_var_ecb_pycryptodome_hmac_passlib_oqs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fams_ecb = _fams_for(root, "var_ecb.py", """
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
def enc(k, data):
    alg = algorithms.AES(k)
    m = modes.ECB()
    return Cipher(alg, m).encryptor().update(data)
""")
            self.assertEqual(fams_ecb, {"AES-ECB"})
            self.assertNotIn("AES", fams_ecb)

            fams_more = _fams_for(root, "more_py.py", """
from Crypto.Hash import HMAC, SHA256
from passlib.context import CryptContext
import oqs
def run(k, msg):
    HMAC.new(k, msg, digestmod=SHA256)
    ctx = CryptContext(schemes=["argon2", "pbkdf2_sha256"])
    with oqs.KeyEncapsulation("ML-KEM-768") as kem:
        kem.generate_keypair()
    with oqs.Signature("SLH-DSA-SHA2-128f") as sig:
        sig.generate_keypair()
""")
            self.assertEqual(fams_more, {"HMAC", "SHA-2", "KDF", "ML-KEM", "SLH-DSA"})

    def test_go_aliased_imports_smallstep_and_x509(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fams = _fams_for(root, "aliased.go", """
package main
import (
    myaes "crypto/aes"
    "crypto/x509"
    "golang.org/x/crypto/bcrypt"
    "golang.org/x/crypto/blowfish"
    k768 "github.com/cloudflare/circl/kem/mlkem/mlkem768"
    "go.step.sm/crypto/keyutil"
    "github.com/golang-jwt/jwt/v5"
)
func run(k []byte) {
    _, _ = myaes.NewCipher(k)
    _ = x509.SHA256WithRSA
    _, _ = bcrypt.GenerateFromPassword(k, 12)
    _, _ = blowfish.NewCipher(k)
    _, _, _ = k768.GenerateKeyPair(nil)
    _, _, _ = keyutil.GenerateKeyPair("OKP", "Ed25519", 0)
    _ = jwt.SigningMethodNone
}
""")
            self.assertEqual(fams, {"AES", "RSA", "SHA-2", "KDF", "BLOWFISH", "ML-KEM", "ED25519", "JWT-NONE"})

    def test_infra_apache_haproxy_caddy_envoy_shell_and_pqc_der_oids(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fams_apache = _fams_for(root, "ssl.conf", """
SSLCipherSuite ECDHE-ECDSA-AES256-GCM-SHA384:!RC4:!MD5
SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519
""")
            self.assertEqual(fams_apache, {"ECDH", "ECDSA", "AES", "SHA-2", "PQC-HYBRID-KEX", "X25519"})

            fams_haproxy = _fams_for(root, "haproxy.cfg", """
global
    ssl-default-bind-ciphersuites TLS_CHACHA20_POLY1305_SHA256
    ssl-default-bind-curves X25519MLKEM768:P-384
frontend https
    bind *:443 ssl crt /etc/ssl/site.pem ciphers ECDHE-RSA-AES128-GCM-SHA256:!3DES
""")
            self.assertEqual(fams_haproxy, {"CHACHA20-POLY1305", "SHA-2", "PQC-HYBRID-KEX", "ECDH", "RSA", "AES"})

            fams_envoy = _fams_for(root, "envoy_inline.yaml", """
common_tls_context:
  tls_params:
    ecdh_curves: [X25519MLKEM768, X25519]
    cipher_suites: [TLS_AES_256_GCM_SHA384]
""")
            self.assertEqual(fams_envoy, {"PQC-HYBRID-KEX", "X25519", "AES", "SHA-2"})

            fams_sh = _fams_for(root, "ops.sh", """
#!/usr/bin/env bash
openssl dhparam -out dh2048.pem 2048
openssl genrsa 2048
keytool -genkeypair -keyalg Ed25519 -keystore store.p12
""")
            self.assertEqual(fams_sh, {"DH", "RSA", "ED25519"})

            # Minimal synthetic ASN.1 DER SEQUENCE containing NIST FIPS 203/204/205 + RFC 8708 OIDs
            # OID 2.16.840.1.101.3.4.4.2 (ML-KEM-768): 06 09 60 86 48 01 65 03 04 04 02
            # OID 2.16.840.1.101.3.4.3.18 (ML-DSA-65): 06 09 60 86 48 01 65 03 04 03 12
            # OID 2.16.840.1.101.3.4.3.21 (SLH-DSA-SHA2-128f): 06 09 60 86 48 01 65 03 04 03 15
            # OID 1.2.840.113549.1.9.16.3.17 (HSS/LMS): 06 0b 2a 86 48 86 f7 0d 01 09 10 03 11
            body = (
                b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x04\x02"
                b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x12"
                b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x15"
                b"\x06\x0b\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x03\x11"
            )
            der = b"\x30" + bytes([len(body)]) + body
            pem = "-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(der).decode() + "\n-----END PUBLIC KEY-----\n"
            fams_pqc_oid = _fams_for(root, "pqc_bundle_public.pem", pem)
            self.assertEqual(fams_pqc_oid, {"ML-KEM", "ML-DSA", "SLH-DSA", "STATEFUL-HBS"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
