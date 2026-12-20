#include "mass/auth.hpp"
#include "mass/crypto.hpp"
#include "mass/db.hpp"
#include "mass/shell_session.hpp"

#include <array>
#include <filesystem>
#include <gtest/gtest.h>
#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <vector>

namespace {

std::vector<uint8_t> build_der_tlv(uint8_t tag, const std::vector<uint8_t>& content) {
    std::vector<uint8_t> out;
    out.push_back(tag);
    if (content.size() < 128) {
        out.push_back(static_cast<uint8_t>(content.size()));
    } else {
        out.push_back(0x82);
        out.push_back(static_cast<uint8_t>((content.size() >> 8) & 0xFF));
        out.push_back(static_cast<uint8_t>(content.size() & 0xFF));
    }
    out.insert(out.end(), content.begin(), content.end());
    return out;
}

std::vector<uint8_t> build_android_key_description_der(
    int attestation_sec_level,
    int keymaster_sec_level,
    const std::string& challenge) {
    std::vector<uint8_t> inner;
    auto push_int = [&](uint8_t tag, uint8_t val) {
        inner.push_back(tag);
        inner.push_back(0x01);
        inner.push_back(val);
    };
    push_int(0x02, 4);                                            // attestationVersion = 4
    push_int(0x0A, static_cast<uint8_t>(attestation_sec_level));  // attestationSecurityLevel
    push_int(0x02, 4);                                            // keymasterVersion = 4
    push_int(0x0A, static_cast<uint8_t>(keymaster_sec_level));    // keymasterSecurityLevel

    std::vector<uint8_t> chal_bytes(challenge.begin(), challenge.end());
    auto chal_tlv = build_der_tlv(0x04, chal_bytes);
    inner.insert(inner.end(), chal_tlv.begin(), chal_tlv.end());

    auto uid_tlv = build_der_tlv(0x04, {});
    inner.insert(inner.end(), uid_tlv.begin(), uid_tlv.end());
    auto sw_enf = build_der_tlv(0x30, {});
    inner.insert(inner.end(), sw_enf.begin(), sw_enf.end());
    auto tee_enf = build_der_tlv(0x30, {});
    inner.insert(inner.end(), tee_enf.begin(), tee_enf.end());
    return build_der_tlv(0x30, inner);
}

std::string x509_to_pem(X509* x) {
    BIO* bio = BIO_new(BIO_s_mem());
    PEM_write_bio_X509(bio, x);
    BUF_MEM* mem = nullptr;
    BIO_get_mem_ptr(bio, &mem);
    std::string out(mem->data, mem->length);
    BIO_free_all(bio);
    return out;
}

EVP_PKEY* pem_to_priv(const std::string& pem) {
    BIO* bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
    EVP_PKEY* k = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
    BIO_free_all(bio);
    return k;
}

EVP_PKEY* pem_to_pub(const std::string& pem) {
    BIO* bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
    EVP_PKEY* k = PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
    BIO_free_all(bio);
    return k;
}

std::string create_signed_cert_pem(
    EVP_PKEY* subject_pub,
    EVP_PKEY* issuer_priv,
    X509* issuer_cert_or_null,
    const char* cn,
    bool is_ca,
    const std::vector<uint8_t>* att_ext_der) {
    X509* cert = X509_new();
    X509_set_version(cert, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(cert), is_ca ? 1 : 2);
    X509_gmtime_adj(X509_getm_notBefore(cert), -300);
    X509_gmtime_adj(X509_getm_notAfter(cert), 86400);
    X509_set_pubkey(cert, subject_pub);

    X509_NAME* name = X509_get_subject_name(cert);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>(cn), -1, -1, 0);
    X509_set_issuer_name(cert, issuer_cert_or_null ? X509_get_subject_name(issuer_cert_or_null) : name);

    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, issuer_cert_or_null ? issuer_cert_or_null : cert, cert, nullptr, nullptr, 0);
    X509_EXTENSION* bc = X509V3_EXT_conf_nid(nullptr, &ctx, NID_basic_constraints,
                                             const_cast<char*>(is_ca ? "critical,CA:TRUE" : "critical,CA:FALSE"));
    X509_add_ext(cert, bc, -1);
    X509_EXTENSION_free(bc);

    if (att_ext_der) {
        ASN1_OBJECT* oid = OBJ_txt2obj("1.3.6.1.4.1.11129.2.1.17", 1);
        ASN1_OCTET_STRING* os = ASN1_OCTET_STRING_new();
        ASN1_OCTET_STRING_set(os, att_ext_der->data(), static_cast<int>(att_ext_der->size()));
        X509_EXTENSION* ext = X509_EXTENSION_create_by_OBJ(nullptr, oid, 0, os);
        X509_add_ext(cert, ext, -1);
        X509_EXTENSION_free(ext);
        ASN1_OCTET_STRING_free(os);
        ASN1_OBJECT_free(oid);
    }

    X509_sign(cert, issuer_priv, EVP_sha256());
    std::string pem = x509_to_pem(cert);
    X509_free(cert);
    return pem;
}

} // namespace

TEST(SecurityHardeningTest, ConstantTimeAndSecureZeroHelpers) {
    EXPECT_TRUE(mass::crypto::constant_time_equals("abcdef", "abcdef"));
    EXPECT_FALSE(mass::crypto::constant_time_equals("abcdef", "abcdeg"));
    EXPECT_FALSE(mass::crypto::constant_time_equals("abc", "abcd"));

    std::string secret = "SuperSecretSudoPassword!123";
    {
        mass::crypto::SecureStringGuard guard(secret);
        EXPECT_FALSE(secret.empty());
    }
    EXPECT_TRUE(secret.empty());
}

TEST(SecurityHardeningTest, E2eP256HkdfAes256GcmRoundTripAndTamperRejection) {
    auto server_kp = mass::crypto::generate_ecdsa_p256_keypair();
    ASSERT_TRUE(server_kp.has_value());

    const std::string plaintext = R"({"target_node_id":"node-1","command":"whoami","sudo_password":"p@ss"})";
    const std::string nonce = mass::crypto::generate_nonce_hex(16);
    const std::string aad = "POST\n/v1/console/exec\n" + nonce;

    auto enc = mass::crypto::encrypt_e2e_envelope_p256_aes_gcm(
        server_kp->public_pem,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(plaintext.data()), plaintext.size()),
        aad,
        nonce);
    ASSERT_TRUE(enc.has_value());
    EXPECT_EQ(enc->envelope_json.find("p@ss"), std::string::npos);
    EXPECT_EQ(enc->envelope_json.find("whoami"), std::string::npos);

    auto dec = mass::crypto::decrypt_e2e_envelope_p256_aes_gcm(
        server_kp->private_pem, enc->envelope_json, aad, nonce);
    ASSERT_TRUE(dec.ok) << dec.error;
    EXPECT_EQ(std::string(dec.plaintext.begin(), dec.plaintext.end()), plaintext);

    // Response round-trip back to client's ephemeral key
    const std::string resp_aad = "RESP\n/v1/console/exec\n" + nonce;
    const std::string resp_pt = R"({"ok":true,"output":"root"})";
    auto resp_wire = mass::crypto::encrypt_e2e_response_p256_aes_gcm(
        dec.peer_ephemeral_pub_pem,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(resp_pt.data()), resp_pt.size()),
        resp_aad,
        nonce);
    ASSERT_TRUE(resp_wire.has_value());

    auto resp_dec = mass::crypto::decrypt_e2e_envelope_p256_aes_gcm(
        enc->ephemeral_priv_pem, *resp_wire, resp_aad, nonce);
    ASSERT_TRUE(resp_dec.ok) << resp_dec.error;
    EXPECT_EQ(std::string(resp_dec.plaintext.begin(), resp_dec.plaintext.end()), resp_pt);

    // Wrong AAD must be rejected
    auto bad_aad = mass::crypto::decrypt_e2e_envelope_p256_aes_gcm(
        server_kp->private_pem, enc->envelope_json, "GET\n/v1/health\n" + nonce, nonce);
    EXPECT_FALSE(bad_aad.ok);

    // Tampered ciphertext must be rejected
    std::string tampered = enc->envelope_json;
    const auto ct_pos = tampered.find("ct_b64\":\"");
    ASSERT_NE(ct_pos, std::string::npos);
    const std::size_t flip = ct_pos + 12;
    tampered[flip] = (tampered[flip] == 'A') ? 'B' : 'A';
    auto bad_ct = mass::crypto::decrypt_e2e_envelope_p256_aes_gcm(
        server_kp->private_pem, tampered, aad, nonce);
    EXPECT_FALSE(bad_ct.ok);
}

TEST(SecurityHardeningTest, AndroidKeyAttestationVerification) {
    auto root_kp = mass::crypto::generate_ecdsa_p256_keypair();
    auto dev_kp  = mass::crypto::generate_ecdsa_p256_keypair();
    ASSERT_TRUE(root_kp.has_value());
    ASSERT_TRUE(dev_kp.has_value());

    EVP_PKEY* root_priv = pem_to_priv(root_kp->private_pem);
    EVP_PKEY* root_pub  = pem_to_pub(root_kp->public_pem);
    EVP_PKEY* dev_pub   = pem_to_pub(dev_kp->public_pem);

    const std::string root_pem = create_signed_cert_pem(root_pub, root_priv, nullptr, "Test-Hardware-Root", true, nullptr);
    BIO* rbio = BIO_new_mem_buf(root_pem.data(), static_cast<int>(root_pem.size()));
    X509* root_x509 = PEM_read_bio_X509(rbio, nullptr, nullptr, nullptr);
    BIO_free_all(rbio);

    const auto tee_ext = build_android_key_description_der(1, 1, "chal-123");
    const std::string leaf_tee = create_signed_cert_pem(dev_pub, root_priv, root_x509, "Android Keystore Key", false, &tee_ext);
    auto ok_res = mass::crypto::verify_android_key_attestation(
        {leaf_tee, root_pem}, "chal-123", dev_kp->public_pem, root_pem, false);
    EXPECT_TRUE(ok_res.ok) << ok_res.error;
    EXPECT_EQ(ok_res.security_level, 1);

    auto bad_chal = mass::crypto::verify_android_key_attestation(
        {leaf_tee, root_pem}, "wrong-chal", dev_kp->public_pem, root_pem, false);
    EXPECT_FALSE(bad_chal.ok);

    const auto sw_ext = build_android_key_description_der(0, 0, "chal-123");
    const std::string leaf_sw = create_signed_cert_pem(dev_pub, root_priv, root_x509, "Software Key", false, &sw_ext);
    auto bad_sw = mass::crypto::verify_android_key_attestation(
        {leaf_sw, root_pem}, "chal-123", dev_kp->public_pem, root_pem, false);
    EXPECT_FALSE(bad_sw.ok);

    auto other_kp = mass::crypto::generate_ecdsa_p256_keypair();
    EVP_PKEY* other_pub  = pem_to_pub(other_kp->public_pem);
    EVP_PKEY* other_priv = pem_to_priv(other_kp->private_pem);
    const std::string other_root = create_signed_cert_pem(other_pub, other_priv, nullptr, "Untrusted-Root", true, nullptr);
    auto bad_root = mass::crypto::verify_android_key_attestation(
        {leaf_tee, root_pem}, "chal-123", dev_kp->public_pem, other_root, false);
    EXPECT_FALSE(bad_root.ok);

    X509_free(root_x509);
    EVP_PKEY_free(other_pub);
    EVP_PKEY_free(other_priv);
    EVP_PKEY_free(root_priv);
    EVP_PKEY_free(root_pub);
    EVP_PKEY_free(dev_pub);
}

TEST(SecurityHardeningTest, AuditMaskingUsedNonceCacheAndShellAllowlist) {
    const std::string raw = "curl -H 'Authorization: Bearer tok_999' https://x?token=abc password=secret_pw";
    const std::string masked = mass::auth::mask_sensitive_command_for_audit(raw);
    EXPECT_EQ(masked.find("tok_999"), std::string::npos);
    EXPECT_EQ(masked.find("secret_pw"), std::string::npos);
    EXPECT_NE(masked.find("[REDACTED]"), std::string::npos);

    mass::auth::UsedNonceCache cache(std::chrono::seconds{60}, 8);
    EXPECT_TRUE(cache.mark_if_unused("n1"));
    EXPECT_FALSE(cache.mark_if_unused("n1"));

    std::vector<std::string> argv;
    std::string err;
    const std::vector<std::string> allow{"uname", "whoami"};
    EXPECT_TRUE(mass::node::ShellSession::parse_allowlisted_argv("uname -a", allow, argv, err));
    ASSERT_EQ(argv.size(), 2u);
    EXPECT_FALSE(mass::node::ShellSession::parse_allowlisted_argv("uname; rm -rf /", allow, argv, err));
    EXPECT_FALSE(mass::node::ShellSession::parse_allowlisted_argv("bash -c id", allow, argv, err));

    // Shells, script interpreters, and exec wrappers must be blocked even if listed in allowlist.
    const std::vector<std::string> unsafe_allow{
        "bash", "sh", "powershell", "pwsh", "cmd", "python3", "python3.12",
        "perl", "ruby", "node", "awk", "env", "xargs", "sudo"};
    for (const auto& bad : unsafe_allow) {
        EXPECT_TRUE(mass::node::ShellSession::is_dangerous_shell_interpreter(bad)) << bad;
        EXPECT_FALSE(mass::node::ShellSession::parse_allowlisted_argv(bad + " -h", unsafe_allow, argv, err))
            << "Interpreter should be blocked by default: " << bad;
    }
    EXPECT_FALSE(mass::node::ShellSession::is_dangerous_shell_interpreter("systemctl"));
    EXPECT_FALSE(mass::node::ShellSession::is_dangerous_shell_interpreter("uptime"));
}

TEST(SecurityHardeningTest, BoundE2eKeyAndDedicatedPerNodeCertificateIssuance) {
    auto ca_kp = mass::crypto::generate_ecdsa_p256_keypair();
    auto master_kp = mass::crypto::generate_ecdsa_p256_keypair();
    auto e2e_kp = mass::crypto::generate_ecdsa_p256_keypair();
    auto rogue_kp = mass::crypto::generate_ecdsa_p256_keypair();
    ASSERT_TRUE(ca_kp && master_kp && e2e_kp && rogue_kp);

    EVP_PKEY* ca_priv = pem_to_priv(ca_kp->private_pem);
    EVP_PKEY* ca_pub = pem_to_pub(ca_kp->public_pem);
    EVP_PKEY* master_pub = pem_to_pub(master_kp->public_pem);
    ASSERT_NE(ca_priv, nullptr);
    ASSERT_NE(ca_pub, nullptr);
    ASSERT_NE(master_pub, nullptr);

    const std::string ca_pem = create_signed_cert_pem(ca_pub, ca_priv, nullptr, "MASS-Internal-CA", true, nullptr);
    BIO* ca_bio = BIO_new_mem_buf(ca_pem.data(), static_cast<int>(ca_pem.size()));
    X509* ca_x509 = PEM_read_bio_X509(ca_bio, nullptr, nullptr, nullptr);
    BIO_free_all(ca_bio);
    ASSERT_NE(ca_x509, nullptr);

    const std::string master_pem = create_signed_cert_pem(master_pub, ca_priv, ca_x509, "mass-master", false, nullptr);

    // Master signs its E2E public key with master.key; client verifies against pinned CA.
    const std::string canonical = "MASS-E2E-KEY-V1\n" + e2e_kp->public_pem;
    auto sig = mass::crypto::sign_x509_private_key_sha256(
        master_kp->private_pem,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(canonical.data()), canonical.size()));
    ASSERT_TRUE(sig.has_value());
    const std::string sig_b64 = mass::crypto::base64_encode(*sig);

    const auto ok = mass::crypto::verify_bound_e2e_public_key(e2e_kp->public_pem, sig_b64, master_pem, ca_pem);
    EXPECT_TRUE(ok.ok) << ok.error;
    EXPECT_EQ(ok.master_cn, "mass-master");

    // Swapped E2E public key (MITM proxy attack) must fail.
    const auto swapped = mass::crypto::verify_bound_e2e_public_key(rogue_kp->public_pem, sig_b64, master_pem, ca_pem);
    EXPECT_FALSE(swapped.ok);

    // Per-node certificate issuance must enforce unique CN and block reserved controller CNs.
    const auto bad_reserved = mass::crypto::issue_node_mtls_certificate(ca_pem, ca_kp->private_pem, "mass-master");
    EXPECT_FALSE(bad_reserved.ok);
    const auto bad_ide = mass::crypto::issue_node_mtls_certificate(ca_pem, ca_kp->private_pem, "mass-ide");
    EXPECT_FALSE(bad_ide.ok);

    const auto node_a = mass::crypto::issue_node_mtls_certificate(
        ca_pem, ca_kp->private_pem, "rpi5-lab", {"10.10.0.5"}, {"rpi5.local"});
    ASSERT_TRUE(node_a.ok) << node_a.error;
    EXPECT_EQ(mass::crypto::extract_cert_cn_from_pem(node_a.cert_pem), "rpi5-lab");
    EXPECT_FALSE(node_a.fingerprint_sha256.empty());

    // Node certificate cannot impersonate mass-master to sign E2E keys.
    auto node_e2e_sig = mass::crypto::sign_x509_private_key_sha256(
        node_a.key_pem,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(canonical.data()), canonical.size()));
    ASSERT_TRUE(node_e2e_sig.has_value());
    const auto forged = mass::crypto::verify_bound_e2e_public_key(
        e2e_kp->public_pem, mass::crypto::base64_encode(*node_e2e_sig), node_a.cert_pem, ca_pem);
    EXPECT_FALSE(forged.ok);

    X509_free(ca_x509);
    EVP_PKEY_free(ca_priv);
    EVP_PKEY_free(ca_pub);
    EVP_PKEY_free(master_pub);
}

TEST(SecurityHardeningTest, PairCodeLockoutBurnsCodeAfterFiveFailedAttempts) {
    const auto db_path = std::filesystem::temp_directory_path() / "mass_test_pair_lockout.db";
    std::error_code ec;
    std::filesystem::remove(db_path, ec);
    {
        mass::storage::Database db(db_path);
        ASSERT_TRUE(db.init_schema());

        // 4 failed guesses still allow the real code; 5th burns it.
        ASSERT_TRUE(db.store_pair_code("482910", 60));
        for (int i = 0; i < 4; ++i) {
            EXPECT_FALSE(db.consume_pair_code("000000", 5));
        }
        EXPECT_TRUE(db.consume_pair_code("482910", 5));

        ASSERT_TRUE(db.store_pair_code("917352", 60));
        for (int i = 0; i < 5; ++i) {
            EXPECT_FALSE(db.consume_pair_code("111111", 5));
        }
        EXPECT_FALSE(db.consume_pair_code("917352", 5));
    }
    std::filesystem::remove(db_path, ec);
}

TEST(SecurityHardeningTest, NodeJoinTokenSingleUseAndFiveAttemptLockout) {
    const auto db_path = std::filesystem::temp_directory_path() / "mass_test_join_token.db";
    std::error_code ec;
    std::filesystem::remove(db_path, ec);
    {
        mass::storage::Database db(db_path);
        ASSERT_TRUE(db.init_schema());

        // Single-use token succeeds once, then rejects replay.
        ASSERT_TRUE(db.store_node_join_token("tok_alpha_1234567890", 600));
        EXPECT_TRUE(db.consume_node_join_token("tok_alpha_1234567890", 5));
        EXPECT_FALSE(db.consume_node_join_token("tok_alpha_1234567890", 5));

        // 5 failed attempts burn the active join token.
        ASSERT_TRUE(db.store_node_join_token("tok_beta_9876543210", 600));
        for (int i = 0; i < 5; ++i) {
            EXPECT_FALSE(db.consume_node_join_token("wrong_tok", 5));
        }
        EXPECT_FALSE(db.consume_node_join_token("tok_beta_9876543210", 5));
    }
    std::filesystem::remove(db_path, ec);
}
