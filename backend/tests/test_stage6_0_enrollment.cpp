#ifndef CPPHTTPLIB_OPENSSL_SUPPORT
#define CPPHTTPLIB_OPENSSL_SUPPORT
#endif

#include "mass/crypto.hpp"
#include "mass/db.hpp"
#include "mass/pc_control.hpp"
#include "mass/raii.hpp"

#include <gtest/gtest.h>
#include <httplib.h>
#include <nlohmann/json.hpp>
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <unistd.h>
#endif

namespace {

std::filesystem::path find_sibling_binary(const std::wstring& win_name, const std::string& posix_name) {
    std::filesystem::path self_dir;
#ifdef _WIN32
    wchar_t buf[32768]{};
    const DWORD n = GetModuleFileNameW(nullptr, buf, 32768);
    if (n > 0 && n < 32768) {
        self_dir = std::filesystem::path(std::wstring(buf, n)).parent_path();
    }
    const std::filesystem::path cand = self_dir / win_name;
    (void)posix_name;
#else
    (void)win_name;
    std::error_code ec;
    const auto exe = std::filesystem::read_symlink("/proc/self/exe", ec);
    if (!ec) self_dir = exe.parent_path();
    const std::filesystem::path cand = self_dir / posix_name;
#endif
    std::error_code ex_ec;
    if (!self_dir.empty() && std::filesystem::exists(cand, ex_ec)) {
        return cand;
    }
    return {};
}

struct TestCaBundle {
    std::string ca_cert_pem;
    std::string ca_key_pem;
    std::string ca_sha256_hex;
};

TestCaBundle make_test_ca(const std::string& cn = "MASS-Test-Root-CA") {
    TestCaBundle out;
    auto kp = mass::crypto::generate_ecdsa_p256_keypair();
    if (!kp) return out;
    out.ca_key_pem = kp->private_pem;

    mass::raii::BioPtr kbio(BIO_new_mem_buf(kp->private_pem.data(), static_cast<int>(kp->private_pem.size())));
    mass::raii::EvpPkeyPtr pkey(PEM_read_bio_PrivateKey(kbio.get(), nullptr, nullptr, nullptr));
    mass::raii::X509Ptr cert(X509_new());
    if (!pkey || !cert) return out;

    X509_set_version(cert.get(), 2);
    ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 1);
    X509_gmtime_adj(X509_getm_notBefore(cert.get()), -300);
    X509_gmtime_adj(X509_getm_notAfter(cert.get()), 365L * 86400L);
    X509_set_pubkey(cert.get(), pkey.get());

    X509_NAME* subj = X509_get_subject_name(cert.get());
    X509_NAME_add_entry_by_txt(subj, "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>(cn.c_str()), -1, -1, 0);
    X509_set_issuer_name(cert.get(), subj);

    auto add_ext = [&](int nid, const char* val) {
        X509V3_CTX ctx;
        X509V3_set_ctx_nodb(&ctx);
        X509V3_set_ctx(&ctx, cert.get(), cert.get(), nullptr, nullptr, 0);
        X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, &ctx, nid, const_cast<char*>(val));
        if (ext) {
            X509_add_ext(cert.get(), ext, -1);
            X509_EXTENSION_free(ext);
        }
    };
    add_ext(NID_basic_constraints, "critical,CA:TRUE");
    add_ext(NID_key_usage, "critical,keyCertSign,cRLSign");
    add_ext(NID_subject_key_identifier, "hash");

    if (X509_sign(cert.get(), pkey.get(), EVP_sha256()) <= 0) return out;

    mass::raii::BioPtr cbio(BIO_new(BIO_s_mem()));
    if (PEM_write_bio_X509(cbio.get(), cert.get()) != 1) return out;
    BUF_MEM* bptr = nullptr;
    BIO_get_mem_ptr(cbio.get(), &bptr);
    if (bptr && bptr->data && bptr->length > 0) {
        out.ca_cert_pem.assign(bptr->data, bptr->length);
    }
    if (auto fp = mass::crypto::cert_sha256_fingerprint_colon(out.ca_cert_pem)) {
        out.ca_sha256_hex = mass::crypto::normalize_sha256_hex(*fp);
    }
    return out;
}

bool write_text_file(const std::filesystem::path& p, const std::string& content) {
    std::error_code ec;
    if (p.has_parent_path()) std::filesystem::create_directories(p.parent_path(), ec);
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    if (!ofs.is_open()) return false;
    ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
    ofs.close();
    return static_cast<bool>(ofs);
}

std::string read_text_file(const std::filesystem::path& p) {
    std::ifstream ifs(p, std::ios::binary);
    if (!ifs.is_open()) return {};
    std::ostringstream ss;
    ss << ifs.rdbuf();
    return ss.str();
}

} // namespace

TEST(Stage60EnrollmentTest, CsrSigningShortValidityAndCrossNodeCsrRejection) {
    const auto ca = make_test_ca();
    ASSERT_FALSE(ca.ca_cert_pem.empty());
    ASSERT_EQ(ca.ca_sha256_hex.size(), 64u);

    const auto csr = mass::crypto::generate_node_key_and_csr("edge-node-01");
    ASSERT_TRUE(csr.ok) << csr.error;
    ASSERT_FALSE(csr.key_pem.empty());
    ASSERT_FALSE(csr.csr_pem.empty());
    EXPECT_EQ(csr.csr_pem.find("PRIVATE KEY"), std::string::npos);

    const auto signed_cert = mass::crypto::sign_node_csr_mtls_certificate(
        ca.ca_cert_pem, ca.ca_key_pem, csr.csr_pem, "edge-node-01", {"127.0.0.1"}, {}, 90);
    ASSERT_TRUE(signed_cert.ok) << signed_cert.error;
    EXPECT_EQ(mass::crypto::extract_cert_cn_from_pem(signed_cert.cert_pem), "edge-node-01");
    EXPECT_TRUE(mass::crypto::cert_matches_private_key(signed_cert.cert_pem, csr.key_pem));

    const auto days = mass::crypto::cert_validity_days(signed_cert.cert_pem);
    ASSERT_TRUE(days.has_value());
    EXPECT_LE(*days, 91);
    EXPECT_LT(*days, 825);

    const auto clamped = mass::crypto::sign_node_csr_mtls_certificate(
        ca.ca_cert_pem, ca.ca_key_pem, csr.csr_pem, "edge-node-01", {}, {}, 825);
    ASSERT_TRUE(clamped.ok);
    const auto clamped_days = mass::crypto::cert_validity_days(clamped.cert_pem);
    ASSERT_TRUE(clamped_days.has_value());
    EXPECT_LE(*clamped_days, 181);
    EXPECT_LT(*clamped_days, 825);

    const auto wrong_cn = mass::crypto::sign_node_csr_mtls_certificate(
        ca.ca_cert_pem, ca.ca_key_pem, csr.csr_pem, "edge-node-02", {}, {}, 90);
    EXPECT_FALSE(wrong_cn.ok);

    const std::string oversized(20000, 'A');
    EXPECT_FALSE(mass::crypto::sign_node_csr_mtls_certificate(
        ca.ca_cert_pem, ca.ca_key_pem, oversized, "edge-node-01").ok);
    EXPECT_FALSE(mass::crypto::sign_node_csr_mtls_certificate(
        ca.ca_cert_pem, ca.ca_key_pem, "-----BEGIN CERTIFICATE REQUEST-----\nBAD\n-----END CERTIFICATE REQUEST-----",
        "edge-node-01").ok);

    EXPECT_FALSE(mass::crypto::generate_node_key_and_csr("mass-master").ok);
    EXPECT_FALSE(mass::crypto::generate_node_key_and_csr("mass-ide").ok);
}

TEST(Stage60EnrollmentTest, PrivateKeyFileHasStrictSystemOwnerDacl) {
    const auto tmp_dir = std::filesystem::temp_directory_path() / "mass_stage60_dacl_test";
    std::error_code ec;
    std::filesystem::remove_all(tmp_dir, ec);
    const auto key_path = tmp_dir / "node.key";

    const auto csr = mass::crypto::generate_node_key_and_csr("dacl-node-01");
    ASSERT_TRUE(csr.ok);

    std::string err;
    ASSERT_TRUE(mass::crypto::write_private_key_file_restricted(key_path, csr.key_pem, &err)) << err;
    std::string detail;
    EXPECT_TRUE(mass::crypto::verify_private_key_file_restricted(key_path, &detail)) << detail;

    std::filesystem::remove_all(tmp_dir, ec);
}

TEST(Stage60EnrollmentTest, TokenNodeBindingExistingNodeHijackAndTokenReplay) {
    const auto temp_db = std::filesystem::temp_directory_path() / "mass_stage60_tokens.db";
    std::error_code ec;
    std::filesystem::remove(temp_db, ec);

    {
        mass::storage::Database db(temp_db);
        ASSERT_TRUE(db.init_schema());

        ASSERT_TRUE(db.store_node_join_token("tok_bound_alpha", 600, "node-alpha", false));
        bool allow_reenroll = true;
        EXPECT_FALSE(db.consume_node_join_token("tok_bound_alpha", 5, "node-beta", &allow_reenroll));

        EXPECT_TRUE(db.consume_node_join_token("tok_bound_alpha", 5, "node-alpha", &allow_reenroll));
        EXPECT_FALSE(allow_reenroll);

        EXPECT_FALSE(db.consume_node_join_token("tok_bound_alpha", 5, "node-alpha", &allow_reenroll));

        ASSERT_TRUE(db.store_node_join_token("tok_reenroll_alpha", 600, "node-alpha", true));
        EXPECT_FALSE(db.consume_node_join_token("tok_reenroll_alpha", 5, "node-gamma", &allow_reenroll));
        EXPECT_TRUE(db.consume_node_join_token("tok_reenroll_alpha", 5, "node-alpha", &allow_reenroll));
        EXPECT_TRUE(allow_reenroll);
        EXPECT_FALSE(db.consume_node_join_token("tok_reenroll_alpha", 5, "node-alpha", &allow_reenroll));
    }

    std::filesystem::remove(temp_db, ec);
}

TEST(Stage60EnrollmentTest, LiveTlsHandshakeCaPinningAndEndToEndNodeEnrollment) {
    const auto node_bin = find_sibling_binary(L"mass_node.exe", "mass_node");
    ASSERT_FALSE(node_bin.empty()) << "mass_node binary must be built alongside mass_tests";

    const auto tmp_dir = std::filesystem::temp_directory_path() / "mass_stage60_live_enroll";
    std::error_code ec;
    std::filesystem::remove_all(tmp_dir, ec);
    ASSERT_TRUE(std::filesystem::create_directories(tmp_dir, ec));

    const auto ca = make_test_ca("MASS-Enroll-Test-CA");
    ASSERT_FALSE(ca.ca_cert_pem.empty());
    ASSERT_EQ(ca.ca_sha256_hex.size(), 64u);

    auto srv_kp = mass::crypto::generate_ecdsa_p256_keypair();
    ASSERT_TRUE(srv_kp.has_value());
    std::string srv_cert_pem;
    {
        mass::raii::BioPtr ca_cbio(BIO_new_mem_buf(ca.ca_cert_pem.data(), static_cast<int>(ca.ca_cert_pem.size())));
        mass::raii::X509Ptr ca_x509_obj(PEM_read_bio_X509(ca_cbio.get(), nullptr, nullptr, nullptr));
        mass::raii::BioPtr ca_kbio(BIO_new_mem_buf(ca.ca_key_pem.data(), static_cast<int>(ca.ca_key_pem.size())));
        mass::raii::EvpPkeyPtr ca_pkey(PEM_read_bio_PrivateKey(ca_kbio.get(), nullptr, nullptr, nullptr));
        mass::raii::BioPtr skbio(BIO_new_mem_buf(srv_kp->private_pem.data(), static_cast<int>(srv_kp->private_pem.size())));
        mass::raii::EvpPkeyPtr srv_pkey(PEM_read_bio_PrivateKey(skbio.get(), nullptr, nullptr, nullptr));
        mass::raii::X509Ptr scert(X509_new());
        ASSERT_TRUE(ca_x509_obj && ca_pkey && srv_pkey && scert);
        X509_set_version(scert.get(), 2);
        ASN1_INTEGER_set(X509_get_serialNumber(scert.get()), 2);
        X509_gmtime_adj(X509_getm_notBefore(scert.get()), -300);
        X509_gmtime_adj(X509_getm_notAfter(scert.get()), 90L * 86400L);
        X509_set_pubkey(scert.get(), srv_pkey.get());
        X509_NAME* subj = X509_get_subject_name(scert.get());
        X509_NAME_add_entry_by_txt(subj, "CN", MBSTRING_ASC,
                                   reinterpret_cast<const unsigned char*>("mass-master"), -1, -1, 0);
        X509_set_issuer_name(scert.get(), X509_get_subject_name(ca_x509_obj.get()));
        auto add_s_ext = [&](int nid, const char* val) {
            X509V3_CTX ctx;
            X509V3_set_ctx_nodb(&ctx);
            X509V3_set_ctx(&ctx, ca_x509_obj.get(), scert.get(), nullptr, nullptr, 0);
            X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, &ctx, nid, const_cast<char*>(val));
            if (ext) {
                X509_add_ext(scert.get(), ext, -1);
                X509_EXTENSION_free(ext);
            }
        };
        add_s_ext(NID_basic_constraints, "critical,CA:FALSE");
        add_s_ext(NID_key_usage, "critical,digitalSignature,keyEncipherment");
        add_s_ext(NID_ext_key_usage, "serverAuth,clientAuth");
        add_s_ext(NID_subject_alt_name, "DNS:localhost,DNS:mass-master,IP:127.0.0.1");
        ASSERT_GT(X509_sign(scert.get(), ca_pkey.get(), EVP_sha256()), 0);
        mass::raii::BioPtr obio(BIO_new(BIO_s_mem()));
        ASSERT_EQ(PEM_write_bio_X509(obio.get(), scert.get()), 1);
        BUF_MEM* bptr = nullptr;
        BIO_get_mem_ptr(obio.get(), &bptr);
        srv_cert_pem.assign(bptr->data, bptr->length);
    }

    const auto srv_crt_path = tmp_dir / "master.crt";
    const auto srv_key_path = tmp_dir / "master.key";
    ASSERT_TRUE(write_text_file(srv_crt_path, srv_cert_pem));
    ASSERT_TRUE(write_text_file(srv_key_path, srv_kp->private_pem));

    const auto db_path = tmp_dir / "enroll_state.db";
    mass::storage::Database db(db_path);
    ASSERT_TRUE(db.init_schema());

    mass::storage::NodeRecord existing_rec{"existing-node-01", "existing-host", "10.0.0.99", "server", "online", "pk-old", ""};
    ASSERT_EQ(db.register_or_update_node(existing_rec), mass::storage::NodeRegisterResult::Registered);

    httplib::SSLServer svr(mass::node::path_to_utf8(srv_crt_path).c_str(),
                           mass::node::path_to_utf8(srv_key_path).c_str());
    ASSERT_TRUE(svr.is_valid());
    SSL_CTX* sctx = svr.ssl_context();
    ASSERT_NE(sctx, nullptr);
    SSL_CTX_set_min_proto_version(sctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(sctx, TLS1_3_VERSION);
    {
        mass::raii::BioPtr cbio(BIO_new_mem_buf(ca.ca_cert_pem.data(), static_cast<int>(ca.ca_cert_pem.size())));
        X509* ca_x509 = PEM_read_bio_X509(cbio.get(), nullptr, nullptr, nullptr);
        ASSERT_NE(ca_x509, nullptr);
        ASSERT_EQ(SSL_CTX_add_extra_chain_cert(sctx, ca_x509), 1);
    }

    std::atomic<int> enroll_http_hits{0};
    std::atomic<bool> saw_private_key_in_request{false};

    svr.Post("/v1/nodes/enroll", [&](const httplib::Request& req, httplib::Response& res) {
        enroll_http_hits.fetch_add(1);
        if (req.body.find("PRIVATE KEY") != std::string::npos) {
            saw_private_key_in_request.store(true);
        }
        const auto body = nlohmann::json::parse(req.body, nullptr, false);
        if (!body.is_object()) {
            res.status = 400;
            res.set_content(R"({"ok":false,"error":"invalid json"})", "application/json");
            return;
        }
        const std::string tok = body.value("token", "");
        const std::string nid = body.value("node_id", "");
        const std::string csr_pem = body.value("csr_pem", "");
        if (tok.empty() || nid.empty() || csr_pem.empty()) {
            res.status = 400;
            res.set_content(R"({"ok":false,"error":"csr_pem required"})", "application/json");
            return;
        }
        const bool already_exists = db.get_node(nid).has_value();
        bool allow_reenroll = false;
        if (!db.consume_node_join_token(tok, 5, nid, &allow_reenroll)) {
            res.status = 401;
            res.set_content(R"({"ok":false,"error":"invalid, reused, or wrong-node token"})", "application/json");
            return;
        }
        if (already_exists && !allow_reenroll) {
            res.status = 409;
            res.set_content(R"({"ok":false,"error":"node_id already registered; admin re-enroll approval required"})", "application/json");
            return;
        }
        const auto sc = mass::crypto::sign_node_csr_mtls_certificate(
            ca.ca_cert_pem, ca.ca_key_pem, csr_pem, nid, {"127.0.0.1"}, {}, 90);
        if (!sc.ok) {
            res.status = 400;
            res.set_content(nlohmann::json({{"ok", false}, {"error", sc.error}}).dump(), "application/json");
            return;
        }
        res.status = 200;
        res.set_content(nlohmann::json({
            {"ok", true},
            {"node_id", nid},
            {"master_mtls_port", 6279},
            {"ca_crt", ca.ca_cert_pem},
            {"node_crt", sc.cert_pem},
            {"validity_days", 90},
            {"fingerprint_sha256", sc.fingerprint_sha256},
            {"ca_sha256", ca.ca_sha256_hex}
        }).dump(), "application/json");
    });

    const int port = svr.bind_to_any_port("127.0.0.1");
    ASSERT_GT(port, 0);
    std::thread srv_thread([&]() { svr.listen_after_bind(); });
    std::this_thread::sleep_for(std::chrono::milliseconds(100));

    const std::string node_exe = mass::node::path_to_utf8(node_bin);
    const std::string work_dir = mass::node::path_to_utf8(tmp_dir);

    ASSERT_TRUE(db.store_node_join_token("tok_missing_pin", 600, "fresh-node-01", false));
    {
        const std::string uri = "mass-join://127.0.0.1:" + std::to_string(port) + "/tok_missing_pin";
        const std::string cmd = "\"" + node_exe + "\" --node-id fresh-node-01 --join \"" + uri + "\" --enroll-only";
        const auto r = mass::node::execute_timed_shell(cmd, work_dir, 15);
        EXPECT_FALSE(r.ok) << "Enrollment without ca_sha256 MUST fail";
        EXPECT_NE((r.stdout_text + r.stderr_text).find("ca_sha256"), std::string::npos);
        EXPECT_EQ(enroll_http_hits.load(), 0) << "No HTTP traffic should occur when ca_sha256 is missing";
    }

    {
        const std::string wrong_sha(64, 'a');
        const std::string uri = "mass-join://127.0.0.1:" + std::to_string(port) + "/tok_missing_pin/" + wrong_sha;
        const std::string cmd = "\"" + node_exe + "\" --node-id fresh-node-01 --join \"" + uri + "\" --enroll-only";
        const auto r = mass::node::execute_timed_shell(cmd, work_dir, 15);
        EXPECT_FALSE(r.ok) << "Enrollment with wrong ca_sha256 MUST fail inside TLS handshake";
        EXPECT_NE((r.stdout_text + r.stderr_text).find("TLS Handshake CA Pinning"), std::string::npos)
            << r.stdout_text << "\n" << r.stderr_text;
        EXPECT_EQ(enroll_http_hits.load(), 0) << "TLS handshake MUST abort BEFORE sending HTTP join token!";
    }

    ASSERT_TRUE(db.store_node_join_token("tok_hijack_existing", 600, "", false));
    {
        const std::string uri = "mass-join://127.0.0.1:" + std::to_string(port) + "/tok_hijack_existing/" + ca.ca_sha256_hex;
        const std::string cmd = "\"" + node_exe + "\" --node-id existing-node-01 --join \"" + uri + "\" --enroll-only";
        const auto r = mass::node::execute_timed_shell(cmd, work_dir, 15);
        EXPECT_FALSE(r.ok) << "Hijacking existing node_id without admin re-enroll flag MUST fail";
        EXPECT_NE((r.stdout_text + r.stderr_text).find("already registered"), std::string::npos);
    }

    {
        const std::string uri = "mass-join://127.0.0.1:" + std::to_string(port) + "/tok_missing_pin/" + ca.ca_sha256_hex;
        const std::string cmd = "\"" + node_exe + "\" --node-id wrong-node-99 --join \"" + uri + "\" --enroll-only";
        const auto r = mass::node::execute_timed_shell(cmd, work_dir, 15);
        EXPECT_FALSE(r.ok) << "Enrolling with another node's bound token MUST fail";
    }

    const auto out_ca = tmp_dir / "enrolled" / "ca.crt";
    const auto out_crt = tmp_dir / "enrolled" / "node.crt";
    const auto out_key = tmp_dir / "enrolled" / "node.key";
    {
        const std::string uri = "mass-join://127.0.0.1:" + std::to_string(port) + "/tok_missing_pin/" + ca.ca_sha256_hex;
        const std::string cmd = "\"" + node_exe + "\" --node-id fresh-node-01 --join \"" + uri +
            "\" --enroll-only --ca \"" + mass::node::path_to_utf8(out_ca) +
            "\" --cert \"" + mass::node::path_to_utf8(out_crt) +
            "\" --key \"" + mass::node::path_to_utf8(out_key) + "\"";
        const auto r = mass::node::execute_timed_shell(cmd, work_dir, 15);
        EXPECT_TRUE(r.ok) << "Valid CSR enrollment failed:\n" << r.stdout_text << "\n" << r.stderr_text;
        EXPECT_FALSE(saw_private_key_in_request.load()) << "node.key MUST NEVER be transmitted to Master!";

        const std::string saved_crt = read_text_file(out_crt);
        const std::string saved_key = read_text_file(out_key);
        ASSERT_FALSE(saved_crt.empty());
        ASSERT_FALSE(saved_key.empty());
        EXPECT_EQ(mass::crypto::extract_cert_cn_from_pem(saved_crt), "fresh-node-01");
        EXPECT_TRUE(mass::crypto::cert_matches_private_key(saved_crt, saved_key));
        const auto d = mass::crypto::cert_validity_days(saved_crt);
        ASSERT_TRUE(d.has_value());
        EXPECT_LE(*d, 91);
        std::string acl_detail;
        EXPECT_TRUE(mass::crypto::verify_private_key_file_restricted(out_key, &acl_detail)) << acl_detail;
    }

    {
        const std::string uri = "mass-join://127.0.0.1:" + std::to_string(port) + "/tok_missing_pin/" + ca.ca_sha256_hex;
        const std::string cmd = "\"" + node_exe + "\" --node-id fresh-node-01 --join \"" + uri + "\" --enroll-only";
        const auto r = mass::node::execute_timed_shell(cmd, work_dir, 15);
        EXPECT_FALSE(r.ok) << "Reused join token MUST fail";
    }

    svr.stop();
    if (srv_thread.joinable()) srv_thread.join();
    std::filesystem::remove_all(tmp_dir, ec);
}

TEST(Stage60EnrollmentTest, MassCliIssueCertDisabledByDefaultUnlessUnsafeFlagPassed) {
    const auto cli_bin = find_sibling_binary(L"mass-cli.exe", "mass-cli");
    ASSERT_FALSE(cli_bin.empty()) << "mass-cli binary must be built alongside mass_tests";

    const auto tmp_dir = std::filesystem::temp_directory_path() / "mass_stage60_cli_test";
    std::error_code ec;
    std::filesystem::remove_all(tmp_dir, ec);
    ASSERT_TRUE(std::filesystem::create_directories(tmp_dir, ec));

    const auto ca = make_test_ca("MASS-CLI-Test-CA");
    const auto ca_crt_p = tmp_dir / "ca.crt";
    const auto ca_key_p = tmp_dir / "ca.key";
    ASSERT_TRUE(write_text_file(ca_crt_p, ca.ca_cert_pem));
    ASSERT_TRUE(write_text_file(ca_key_p, ca.ca_key_pem));

    const std::string cli_exe = mass::node::path_to_utf8(cli_bin);
    const std::string work_dir = mass::node::path_to_utf8(tmp_dir);

    {
        const std::string cmd = "\"" + cli_exe + "\" node issue-cert --node-id cli-node-01 --ca-cert \"" +
            mass::node::path_to_utf8(ca_crt_p) + "\" --ca-key \"" + mass::node::path_to_utf8(ca_key_p) + "\"";
        const auto r = mass::node::execute_timed_shell(cmd, work_dir, 15);
        EXPECT_FALSE(r.ok) << "issue-cert MUST fail closed without --unsafe-server-keygen";
        EXPECT_NE((r.stdout_text + r.stderr_text).find("disabled by default"), std::string::npos);
    }

    {
        const auto out_dir = tmp_dir / "out_node";
        const std::string cmd = "\"" + cli_exe + "\" node issue-cert --unsafe-server-keygen --node-id cli-node-01 --ca-cert \"" +
            mass::node::path_to_utf8(ca_crt_p) + "\" --ca-key \"" + mass::node::path_to_utf8(ca_key_p) +
            "\" --out-dir \"" + mass::node::path_to_utf8(out_dir) + "\"";
        const auto r = mass::node::execute_timed_shell(cmd, work_dir, 15);
        EXPECT_TRUE(r.ok) << r.stdout_text << "\n" << r.stderr_text;
        const auto days = mass::crypto::cert_validity_days(read_text_file(out_dir / "node.crt"));
        ASSERT_TRUE(days.has_value());
        EXPECT_LE(*days, 91);
        std::string acl_detail;
        EXPECT_TRUE(mass::crypto::verify_private_key_file_restricted(out_dir / "node.key", &acl_detail)) << acl_detail;
    }

    std::filesystem::remove_all(tmp_dir, ec);
}

TEST(Stage60EnrollmentTest, ScopedJoinTokensAreHashedRevocableAndTenantBound) {
    const auto tmp_dir = std::filesystem::temp_directory_path() / "mass_stage60_scoped_tok_test";
    std::error_code ec;
    std::filesystem::remove_all(tmp_dir, ec);
    ASSERT_TRUE(std::filesystem::create_directories(tmp_dir, ec));
    const auto db_path = tmp_dir / "mass_state.db";

    mass::storage::Database db(db_path);
    ASSERT_TRUE(db.init_schema());

    const std::string raw_tok = "tok_secret_plaintext_987654321";
    mass::storage::JoinTokenSpec spec;
    spec.ttl_seconds = 600;
    spec.bound_node_id = "rack-01";
    spec.org_id = 2;
    spec.client_id = 3;
    spec.site_id = 4;
    spec.group_id = 5;
    spec.created_by = "alice_admin";
    std::string tok_id;
    ASSERT_TRUE(db.store_node_join_token_scoped(raw_tok, spec, &tok_id));
    EXPECT_EQ(tok_id.rfind("jt_", 0), 0u);

    const std::string db_bytes = read_text_file(db_path);
    EXPECT_EQ(db_bytes.find(raw_tok), std::string::npos);

    EXPECT_EQ(db.list_active_join_tokens(99).size(), 0u);
    const auto scoped = db.list_active_join_tokens(3);
    ASSERT_EQ(scoped.size(), 1u);
    EXPECT_EQ(scoped[0].id, tok_id);
    EXPECT_EQ(scoped[0].created_by, "alice_admin");
    EXPECT_EQ(scoped[0].site_id, 4);
    EXPECT_EQ(scoped[0].group_id, 5);

    EXPECT_FALSE(db.revoke_node_join_token(tok_id, 99));
    EXPECT_TRUE(db.revoke_node_join_token(tok_id, 3));
    mass::storage::ConsumedJoinToken consumed;
    EXPECT_FALSE(db.consume_node_join_token_scoped(raw_tok, 5, "rack-01", &consumed));

    const std::string raw_tok2 = "tok_secret_second_1234567890";
    ASSERT_TRUE(db.store_node_join_token_scoped(raw_tok2, spec, &tok_id));
    EXPECT_TRUE(db.consume_node_join_token_scoped(raw_tok2, 5, "rack-01", &consumed));
    EXPECT_EQ(consumed.org_id, 2);
    EXPECT_EQ(consumed.client_id, 3);
    EXPECT_EQ(consumed.site_id, 4);
    EXPECT_EQ(consumed.group_id, 5);
    EXPECT_EQ(consumed.created_by, "alice_admin");
    EXPECT_FALSE(db.consume_node_join_token_scoped(raw_tok2, 5, "rack-01", &consumed));

    EXPECT_FALSE(db.is_cert_revoked("ABCD1234"));
    ASSERT_TRUE(db.revoke_cert("ABCD1234", "rack-01", "admin_revoke"));
    EXPECT_TRUE(db.is_cert_revoked("ABCD1234"));
    const auto crl = db.list_revoked_certs();
    ASSERT_EQ(crl.size(), 1u);
    EXPECT_EQ(crl[0].node_id, "rack-01");

    std::filesystem::remove_all(tmp_dir, ec);
}
