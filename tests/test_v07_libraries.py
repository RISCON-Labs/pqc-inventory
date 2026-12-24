"""v0.7 library rules: every rule has one positive and one negative case, written for this file."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pqc_inventory.lang_scanners import scan_c_cpp, scan_go, scan_java
from pqc_inventory.library_rules import GO_SSH_CONSTS, expand_tink_template
from pqc_inventory.scanners import _scan_python_ast
from pqc_inventory.taxonomy import resolve_algo


def at(findings, line=None):
    """Canonical names found, on one line or in the whole file."""
    return {f.spec.canonical for f in findings if not f.surface.startswith("asset-") and (line is None or f.location.endswith(f":{line}"))}


class BoringSslRules(unittest.TestCase):
    def test_aead_pq_and_curve25519_calls(self):
        src = (
            "#include <openssl/aead.h>\n"
            "void f(void) {\n"
            "  EVP_AEAD_CTX_init(&ctx, EVP_aead_aes_128_gcm(), k, 16, 0, NULL);\n"
            "  MLKEM768_generate_key(pub, NULL, &priv);\n"
            "  MLDSA87_sign(sig, &priv, m, n, NULL, 0);\n"
            "  SLHDSA_SHA2_128S_generate_key(pub, priv);\n"
            "  XWING_encap(ct, ss, pub);\n"
            "  X25519_keypair(a, b);\n"
            "  ED25519_verify(m, n, sig, pub);\n"
            "  EVP_HPKE_KEY_generate(key, EVP_hpke_p256_hkdf_sha256());\n"
            "}\n"
        )
        f = scan_c_cpp(src, "a.c")
        self.assertEqual(at(f, 3), {"AES-128-GCM"})
        self.assertEqual(at(f, 4), {"ML-KEM-768"})
        self.assertEqual(at(f, 5), {"ML-DSA-87"})
        self.assertEqual(at(f, 6), {"SLH-DSA-SHA2-128s"})
        self.assertEqual(at(f, 7), {"X-Wing"})
        self.assertEqual(at(f, 8), {"X25519"})
        self.assertEqual(at(f, 9), {"Ed25519"})
        self.assertEqual(at(f, 10), {"ECDHE-P256", "HKDF", "SHA-256"})

    def test_declarations_types_and_foreign_functions_are_not_uses(self):
        src = (
            "#include <openssl/base.h>\n"
            "OPENSSL_EXPORT const EVP_AEAD *EVP_aead_aes_128_gcm(void);\n"
            "const EVP_MD *EVP_sha256(void);\n"
            "struct MLKEM768_private_key priv;\n"
            "size_t n = MLKEM768_PUBLIC_KEY_BYTES;\n"
        )
        self.assertEqual(at(scan_c_cpp(src, "a.h")), set())
        # Without an openssl include, X25519() belongs to somebody else's code
        self.assertEqual(at(scan_c_cpp("int g(void) { return X25519(a, b, c); }\n", "b.c")), set())

    def test_tls_group_ids(self):
        f = scan_c_cpp("uint16_t g[] = {SSL_GROUP_X25519_MLKEM768, SSL_GROUP_SECP384R1};\n", "a.c")
        self.assertEqual(at(f), {"X25519MLKEM768", "ECDHE-P384"})
        self.assertEqual(at(scan_c_cpp("int g = SSL_GROUP_FLAG_EQUAL_PREFERENCE_WITH_NEXT;\n", "a.c")), set())


class PsaMbedWolfOqsRules(unittest.TestCase):
    def test_psa_names(self):
        head = "#include <psa/crypto.h>\n"
        self.assertEqual(at(scan_c_cpp(head + "a = PSA_ALG_PBKDF2_HMAC(PSA_ALG_SHA_512);\n", "a.c"), 2), {"PBKDF2", "SHA-512"})
        self.assertEqual(at(scan_c_cpp(head + "a = PSA_ALG_CMAC; t = PSA_KEY_TYPE_AES;\n", "a.c"), 2), {"AES-256"})
        self.assertEqual(at(scan_c_cpp(head + "a = PSA_ALG_FFDH;\n", "a.c"), 2), {"DH"})

    def test_psa_queries_and_flags_name_no_algorithm(self):
        src = "#include <psa/crypto.h>\nif (PSA_ALG_IS_HKDF(alg) || alg == PSA_ALG_ANY_HASH) n = PSA_ALG_HMAC_GET_HASH(alg);\n"
        self.assertEqual(at(scan_c_cpp(src, "a.c")), set())

    def test_psa_ecdh_follows_the_curve_family(self):
        mont = "#include <psa/crypto.h>\nt = PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_MONTGOMERY);\nset(&a, PSA_ALG_ECDH);\n"
        self.assertEqual(at(scan_c_cpp(mont, "a.c")), {"X25519"})
        self.assertEqual(at(scan_c_cpp(mont + "psa_set_key_bits(&a, 448);\n", "a.c")), {"X448"})
        weier = mont.replace("MONTGOMERY", "SECP_R1")
        self.assertEqual(at(scan_c_cpp(weier, "a.c")), {"ECDH"})

    def test_mbedtls_suites_and_groups(self):
        f = scan_c_cpp("int s[] = {MBEDTLS_TLS1_3_AES_256_GCM_SHA384, MBEDTLS_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, 0};\n", "a.c")
        self.assertEqual(at(f), {"AES-256-GCM", "SHA-384", "ECDHE-P256", "RSA", "AES-128-GCM", "SHA-256"})
        self.assertEqual(at(scan_c_cpp("g = MBEDTLS_SSL_IANA_TLS_GROUP_X25519;\n", "a.c")), {"X25519"})
        self.assertEqual(at(scan_c_cpp("g = MBEDTLS_SSL_IANA_TLS_GROUP_NONE; e = MBEDTLS_TLS_EXT_KEY_SHARE;\n", "a.c")), set())

    def test_wolfssl_groups_and_hash_types(self):
        self.assertEqual(at(scan_c_cpp("wolfSSL_UseKeyShare(ssl, WOLFSSL_ECC_SECP256R1);\n", "a.c")), {"ECDHE-P256"})
        self.assertEqual(at(scan_c_cpp("wc_Hash(WC_HASH_TYPE_SHA, d, n, out, 20);\n", "a.c")), {"SHA-1"})
        self.assertEqual(at(scan_c_cpp("t = WC_HASH_TYPE_NONE; m = WOLFSSL_VERIFY_PEER;\n", "a.c")), set())

    def test_liboqs_falcon_and_others(self):
        self.assertEqual(at(scan_c_cpp("s = OQS_SIG_new(OQS_SIG_alg_falcon_1024);\n", "a.c")), {"FN-DSA-1024"})
        self.assertEqual(at(scan_c_cpp("OQS_KEM_hqc_128_keypair(p, s);\n", "a.c")), {"HQC"})
        self.assertEqual(at(scan_c_cpp("n = OQS_SIG_alg_count(); r = OQS_SUCCESS;\n", "a.c")), set())

    def test_sodium_secretstream(self):
        f = scan_c_cpp("#include <sodium.h>\ncrypto_secretstream_xchacha20poly1305_init_push(&st, h, k);\n", "a.c")
        self.assertEqual(at(f, 2), {"ChaCha20-Poly1305"})
        self.assertEqual(at(scan_c_cpp("#include <sodium.h>\ncrypto_secretstream_xchacha20poly1305_state st;\n", "a.c")), set())


class TinkRules(unittest.TestCase):
    def test_template_names_in_every_spelling(self):
        self.assertEqual(expand_tink_template("AES256_GCM"), ["AES-256-GCM"])  # "AES256" must not read as ES256
        self.assertEqual(expand_tink_template("ECDSAP384SHA512KeyTemplate"), ["ECDSA-P384", "SHA-512"])
        self.assertEqual(expand_tink_template("DHKEM_X25519_HKDF_SHA256_HKDF_SHA256_CHACHA20_POLY1305_Key_Template"),
                         ["X25519", "CHACHA20-POLY1305", "HKDF", "SHA-256"])
        self.assertEqual(expand_tink_template("raw_jwt_ps512_4096_f4_template"), ["PS512"])
        self.assertEqual(expand_tink_template("CustomKeyTemplate"), [])

    def test_python(self):
        src = "import tink\nfrom tink import mac\nh = tink.new_keyset_handle(mac.mac_key_templates.HMAC_SHA256_256BITTAG)\n"
        self.assertEqual(at(_scan_python_ast(src, "a.py"), 3), {"HMAC", "SHA-256"})
        self.assertEqual(at(_scan_python_ast("from shop import mac\nx = mac.mac_key_templates.HMAC_SHA256_256BITTAG\n", "a.py")), set())

    def test_go(self):
        src = 'package a\nimport "github.com/tink-crypto/tink-go/v2/signature"\nvar h = signature.ED25519KeyTemplate()\n'
        self.assertEqual(at(scan_go(src, "a.go"), 3), {"Ed25519"})
        self.assertEqual(at(scan_go(src.replace("github.com/tink-crypto/tink-go/v2/", "example.com/"), "a.go")), set())

    def test_java(self):
        src = (
            "import com.google.crypto.tink.signature.MlDsaParameters;\n"
            "class A { Object p = MlDsaParameters.create(MlDsaParameters.MlDsaInstance.ML_DSA_65, V);\n"
            " Object q = SlhDsaParameters.createSlhDsaWithSha2And128S(V);\n"
            " Object r = PredefinedAeadParameters.AES256_GCM; }\n"
        )
        f = scan_java(src, "A.java")
        self.assertEqual(at(f, 2), {"ML-DSA-65"})
        self.assertEqual(at(f, 3), {"SLH-DSA-SHA2-128s"})
        self.assertEqual(at(f, 4), {"AES-256-GCM"})
        self.assertEqual(at(scan_java("class A { int ML_DSA_65 = 3; }\n", "A.java")), set())


class GoRules(unittest.TestCase):
    def test_ssh_constants(self):
        src = 'package a\nimport "golang.org/x/crypto/ssh"\nvar c = ssh.Config{Ciphers: []string{ssh.CipherAES256CTR}, MACs: []string{ssh.HMACSHA512}}\n'
        self.assertEqual(at(scan_go(src, "a.go"), 3), {"AES-256-CTR", "HMAC-SHA512", "SHA-512"})
        self.assertEqual(at(scan_go(src.replace("golang.org/x/crypto/ssh", "example.com/ssh").replace("ssh.Config", "ssh.Opts"), "a.go")), set())

    def test_every_ssh_constant_resolves(self):
        for name in GO_SSH_CONSTS:
            with self.subTest(name):
                self.assertTrue(at(scan_go(f'package a\nimport "golang.org/x/crypto/ssh"\nvar c = ssh.{name}\n', "a.go")))

    def test_hpke(self):
        src = 'package a\nimport "crypto/hpke"\nvar s = hpke.Seal(pk, hpke.HKDFSHA384(), hpke.AES128GCM(), nil, m)\nvar k, _ = hpke.NewKEM(0x0041)\n'
        f = scan_go(src, "a.go")
        self.assertEqual(at(f, 3), {"HKDF", "SHA-384", "AES-128-GCM"})
        self.assertEqual(at(f, 4), {"ML-KEM-768"})
        self.assertEqual(at(scan_go('package a\nimport "crypto/hpke"\nvar k, _ = hpke.NewKEM(id)\nvar p hpke.PublicKey\n', "a.go")), set())

    def test_md4_is_not_md5(self):
        self.assertEqual(at(scan_go('package a\nimport "golang.org/x/crypto/md4"\nvar h = md4.New()\n', "a.go")), {"MD4"})
        self.assertEqual(at(scan_go('package a\nimport "crypto/md5"\nvar h = md5.New()\n', "a.go")), {"MD5"})
        self.assertEqual(resolve_algo("md4").quantum_status, "HASH_WEAK")

    def test_tls_curve_is_key_exchange(self):
        src = 'package a\nimport "crypto/tls"\nvar c = tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP256}}\n'
        self.assertEqual(at(scan_go(src, "a.go")), {"ECDHE-P256"})
        sig = 'package a\nimport "crypto/elliptic"\nvar c = elliptic.P256()\n'
        self.assertEqual(at(scan_go(sig, "a.go")), {"ECDSA-P256"})


class SpringAndJjwtRules(unittest.TestCase):
    def test_each_encoder_gets_its_own_name(self):
        for cls, want in (("BCryptPasswordEncoder", "bcrypt"), ("Argon2PasswordEncoder", "Argon2id"),
                          ("SCryptPasswordEncoder", "scrypt"), ("Pbkdf2PasswordEncoder", "PBKDF2")):
            with self.subTest(cls):
                src = f"import org.springframework.security.crypto.x.{cls};\nclass A {{ Object e = {cls}.make(); }}\n"
                self.assertEqual(at(scan_java(src, "A.java")), {want})
        self.assertEqual(at(scan_java("class A { Object e = new PlainPasswordEncoder(); }\n", "A.java")), set())

    def test_encryptors(self):
        src = "import org.springframework.security.crypto.encrypt.Encryptors;\nclass A { Object e = Encryptors.delux(p, s); }\n"
        self.assertEqual(at(scan_java(src, "A.java"), 2), {"AES-256-GCM", "PBKDF2", "HMAC", "SHA-1"})
        self.assertEqual(at(scan_java(src.replace("delux(p, s)", "noOpText()"), "A.java")), set())
        self.assertEqual(at(scan_java("class A { Object e = Encryptors.delux(p, s); }\n", "A.java")), set())

    def test_jjwt_content_and_key_algorithms(self):
        src = "import io.jsonwebtoken.Jwts;\nclass A { Object e = Jwts.ENC.A128CBC_HS256; Object k = Jwts.KEY.RSA_OAEP_256; }\n"
        self.assertEqual(at(scan_java(src, "A.java"), 2), {"AES-128-CBC", "HMAC", "RSA-OAEP"})
        self.assertEqual(at(scan_java(src.replace("io.jsonwebtoken", "com.example"), "A.java")), set())


if __name__ == "__main__":
    unittest.main()
