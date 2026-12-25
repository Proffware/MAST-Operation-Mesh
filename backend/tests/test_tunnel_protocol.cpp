#include "mass/crypto.hpp"
#include "mass/tunnel_client.hpp"
#include "mass/tunnel_manager.hpp"
#include "mass/tunnel_protocol.hpp"

#include <gtest/gtest.h>
#include <openssl/bio.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <arpa/inet.h>
#include <csignal>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

TEST(TunnelProtocolTest, RoundTripAndFailClosedLimits) {
    mass::tunnel::TunnelFrame f;
    f.channel_type = mass::tunnel::ChannelType::Control;
    f.flags = mass::tunnel::kFlagAck;
    f.stream_id = 42;
    f.seq = 7;
    const std::string body = R"({"status":200,"body":"ok"})";
    f.payload.assign(body.begin(), body.end());

    const auto wire = mass::tunnel::encode_frame(f);
    ASSERT_EQ(wire.size(), mass::tunnel::kFrameHeaderSize + body.size());

    const auto trunc = mass::tunnel::decode_frame(wire.data(), wire.size() - 1);
    EXPECT_FALSE(trunc.ok);
    EXPECT_TRUE(trunc.need_more_data);

    const auto dec = mass::tunnel::decode_frame(wire.data(), wire.size());
    ASSERT_TRUE(dec.ok) << dec.error;
    EXPECT_EQ(dec.consumed_bytes, wire.size());
    EXPECT_EQ(dec.frame.channel_type, mass::tunnel::ChannelType::Control);
    EXPECT_EQ(dec.frame.flags, mass::tunnel::kFlagAck);
    EXPECT_EQ(dec.frame.stream_id, 42u);
    EXPECT_EQ(dec.frame.seq, 7u);
    EXPECT_EQ(std::string(dec.frame.payload.begin(), dec.frame.payload.end()), body);

    auto bad_magic = wire;
    bad_magic[0] = 0x00;
    EXPECT_FALSE(mass::tunnel::decode_frame(bad_magic.data(), bad_magic.size()).ok);

    auto bad_ver = wire;
    bad_ver[2] = 9;
    EXPECT_FALSE(mass::tunnel::decode_frame(bad_ver.data(), bad_ver.size()).ok);

    auto bad_flags = wire;
    bad_flags[4] = 0x80;
    EXPECT_FALSE(mass::tunnel::decode_frame(bad_flags.data(), bad_flags.size()).ok);

    auto huge = wire;
    huge[10] = 0xFF;
    huge[11] = 0xFF;
    huge[12] = 0xFF;
    huge[13] = 0xFF;
    const auto huge_res = mass::tunnel::decode_frame(huge.data(), huge.size());
    EXPECT_FALSE(huge_res.ok);
    EXPECT_FALSE(huge_res.need_more_data);

    mass::tunnel::TunnelFrame too_big;
    too_big.channel_type = mass::tunnel::ChannelType::Control;
    too_big.payload.resize(mass::tunnel::kMaxControlPayloadBytes + 1, 0x41);
    EXPECT_TRUE(mass::tunnel::encode_frame(too_big).empty());
}

TEST(TunnelProtocolTest, CreditWindowBoundsAndOverflowSafety) {
    mass::tunnel::StreamCreditWindow win(1024);
    EXPECT_TRUE(win.consume(600));
    EXPECT_EQ(win.available(), 424u);
    EXPECT_FALSE(win.consume(500));
    EXPECT_TRUE(win.add_credit(500));
    EXPECT_FALSE(win.add_credit(200)); // exceeds max_window_
    EXPECT_FALSE(win.add_credit(0));
    EXPECT_FALSE(win.add_credit(static_cast<std::size_t>(-1)));
}

TEST(TunnelProtocolTest, ProxyV2Ipv4RoundTripAndTamperRejection) {
    const auto hdr = mass::tunnel::build_proxy_v2_header_ipv4("203.0.113.42", 54321, "10.0.0.5", 8447);
    ASSERT_EQ(hdr.size(), 28u);
    const auto parsed = mass::tunnel::parse_proxy_v2_header(hdr.data(), hdr.size());
    ASSERT_TRUE(parsed.ok) << parsed.error;
    EXPECT_FALSE(parsed.is_local);
    EXPECT_EQ(parsed.header_len, 28u);
    EXPECT_EQ(parsed.src_ip, "203.0.113.42");
    EXPECT_EQ(parsed.src_port, 54321u);
    EXPECT_EQ(parsed.dst_ip, "10.0.0.5");
    EXPECT_EQ(parsed.dst_port, 8447u);

    auto bad = hdr;
    bad[0] = 0xAA;
    EXPECT_FALSE(mass::tunnel::parse_proxy_v2_header(bad.data(), bad.size()).ok);
}

TEST(TunnelProtocolTest, TlsClientHelloSniExtraction) {
    const std::string host = "relay.example.com";
    std::vector<std::uint8_t> sni_ext;
    const std::uint16_t name_len = static_cast<std::uint16_t>(host.size());
    const std::uint16_t list_len = static_cast<std::uint16_t>(1 + 2 + name_len);
    sni_ext.push_back(0x00); sni_ext.push_back(0x00); // ext_type = server_name
    sni_ext.push_back(static_cast<std::uint8_t>(((2 + list_len) >> 8) & 0xFF));
    sni_ext.push_back(static_cast<std::uint8_t>((2 + list_len) & 0xFF));
    sni_ext.push_back(static_cast<std::uint8_t>((list_len >> 8) & 0xFF));
    sni_ext.push_back(static_cast<std::uint8_t>(list_len & 0xFF));
    sni_ext.push_back(0x00); // host_name
    sni_ext.push_back(static_cast<std::uint8_t>((name_len >> 8) & 0xFF));
    sni_ext.push_back(static_cast<std::uint8_t>(name_len & 0xFF));
    sni_ext.insert(sni_ext.end(), host.begin(), host.end());

    std::vector<std::uint8_t> body;
    body.push_back(0x03); body.push_back(0x03); // TLS 1.2 legacy version
    body.insert(body.end(), 32, 0x11);          // random
    body.push_back(0x00);                       // session_id len
    body.push_back(0x00); body.push_back(0x02); // cipher_suites len
    body.push_back(0x13); body.push_back(0x01); // TLS_AES_128_GCM_SHA256
    body.push_back(0x01); body.push_back(0x00); // compression_methods
    body.push_back(static_cast<std::uint8_t>((sni_ext.size() >> 8) & 0xFF));
    body.push_back(static_cast<std::uint8_t>(sni_ext.size() & 0xFF));
    body.insert(body.end(), sni_ext.begin(), sni_ext.end());

    std::vector<std::uint8_t> hs;
    hs.push_back(0x01); // ClientHello
    hs.push_back(static_cast<std::uint8_t>((body.size() >> 16) & 0xFF));
    hs.push_back(static_cast<std::uint8_t>((body.size() >> 8) & 0xFF));
    hs.push_back(static_cast<std::uint8_t>(body.size() & 0xFF));
    hs.insert(hs.end(), body.begin(), body.end());

    std::vector<std::uint8_t> rec = {0x16, 0x03, 0x01,
        static_cast<std::uint8_t>((hs.size() >> 8) & 0xFF),
        static_cast<std::uint8_t>(hs.size() & 0xFF)};
    rec.insert(rec.end(), hs.begin(), hs.end());

    const auto sni = mass::tunnel::extract_tls_sni_from_client_hello(rec.data(), rec.size());
    ASSERT_TRUE(sni.has_value());
    EXPECT_EQ(*sni, host);

    EXPECT_FALSE(mass::tunnel::extract_tls_sni_from_client_hello(rec.data(), 10).has_value());
}

TEST(TunnelProtocolTest, MassRelayOpaqueTcpPassthrough) {
    std::filesystem::path self_dir;
#ifdef _WIN32
    WSADATA wsa{};
    ASSERT_EQ(WSAStartup(MAKEWORD(2, 2), &wsa), 0);
    wchar_t buf[32768]{};
    const DWORD n = GetModuleFileNameW(nullptr, buf, 32768);
    ASSERT_GT(n, 0u);
    self_dir = std::filesystem::path(std::wstring(buf, n)).parent_path();
    const std::filesystem::path relay_bin = self_dir / L"mass_relay.exe";
    using SockT = SOCKET;
    constexpr SockT kBad = INVALID_SOCKET;
    auto cls = [](SockT s) { if (s != INVALID_SOCKET) closesocket(s); };
#else
    std::error_code ec;
    self_dir = std::filesystem::read_symlink("/proc/self/exe", ec).parent_path();
    const std::filesystem::path relay_bin = self_dir / "mass_relay";
    using SockT = int;
    constexpr SockT kBad = -1;
    auto cls = [](SockT s) { if (s >= 0) close(s); };
#endif
    std::error_code ex_ec;
    ASSERT_TRUE(std::filesystem::exists(relay_bin, ex_ec)) << relay_bin.string();

    SockT srv = socket(AF_INET, SOCK_STREAM, 0);
    ASSERT_NE(srv, kBad);
    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    ASSERT_EQ(bind(srv, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)), 0);
    socklen_t slen = sizeof(sa);
    ASSERT_EQ(getsockname(srv, reinterpret_cast<sockaddr*>(&sa), &slen), 0);
    const int up_port = ntohs(sa.sin_port);
    ASSERT_EQ(listen(srv, 1), 0);

    SockT probe = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in ra{};
    ra.sin_family = AF_INET;
    ra.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ra.sin_port = 0;
    ASSERT_EQ(bind(probe, reinterpret_cast<sockaddr*>(&ra), sizeof(ra)), 0);
    socklen_t rlen = sizeof(ra);
    ASSERT_EQ(getsockname(probe, reinterpret_cast<sockaddr*>(&ra), &rlen), 0);
    const int relay_port = ntohs(ra.sin_port);
    cls(probe);

    const std::vector<std::uint8_t> payload = {
        0x16, 0x03, 0x03, 0x00, 0x10, 0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE,
        0x17, 0x03, 0x03, 0x01, 0x02, 0x03, 0x04, 0x05
    };
    std::vector<std::uint8_t> received;
    std::thread up_thread([&]() {
        SockT c = accept(srv, nullptr, nullptr);
        if (c == kBad) return;
        std::uint8_t tmp[256];
        while (received.size() < payload.size()) {
            const int got = static_cast<int>(recv(c, reinterpret_cast<char*>(tmp), sizeof(tmp), 0));
            if (got <= 0) break;
            received.insert(received.end(), tmp, tmp + got);
        }
        (void)send(c, reinterpret_cast<const char*>(received.data()), static_cast<int>(received.size()), 0);
        cls(c);
    });

#ifdef _WIN32
    std::wstring cmd = L"\"" + relay_bin.wstring() +
        L"\" --listen-host 127.0.0.1 --listen-port " + std::to_wstring(relay_port) +
        L" --upstream-host 127.0.0.1 --upstream-port " + std::to_wstring(up_port) +
        L" --idle-timeout 10";
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    ASSERT_TRUE(CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi));
#else
    const std::string rp_s = std::to_string(relay_port);
    const std::string up_s = std::to_string(up_port);
    const std::string rb_s = relay_bin.string();
    const pid_t pid = fork();
    ASSERT_GE(pid, 0);
    if (pid == 0) {
        execl(rb_s.c_str(), rb_s.c_str(),
              "--listen-host", "127.0.0.1", "--listen-port", rp_s.c_str(),
              "--upstream-host", "127.0.0.1", "--upstream-port", up_s.c_str(),
              "--idle-timeout", "10", static_cast<char*>(nullptr));
        _exit(127);
    }
#endif

    SockT cli = kBad;
    for (int i = 0; i < 30; ++i) {
        cli = socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in dst{};
        dst.sin_family = AF_INET;
        dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        dst.sin_port = htons(static_cast<uint16_t>(relay_port));
        if (connect(cli, reinterpret_cast<sockaddr*>(&dst), sizeof(dst)) == 0) break;
        cls(cli);
        cli = kBad;
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    ASSERT_NE(cli, kBad);
    ASSERT_EQ(send(cli, reinterpret_cast<const char*>(payload.data()), static_cast<int>(payload.size()), 0),
              static_cast<int>(payload.size()));
    std::vector<std::uint8_t> echoed;
    std::uint8_t ebuf[256];
    while (echoed.size() < payload.size()) {
        const int got = static_cast<int>(recv(cli, reinterpret_cast<char*>(ebuf), sizeof(ebuf), 0));
        if (got <= 0) break;
        echoed.insert(echoed.end(), ebuf, ebuf + got);
    }
    cls(cli);
    up_thread.join();
    cls(srv);

#ifdef _WIN32
    TerminateProcess(pi.hProcess, 0);
    WaitForSingleObject(pi.hProcess, 2000);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    WSACleanup();
#else
    kill(pid, SIGTERM);
    int st = 0;
    waitpid(pid, &st, 0);
#endif

    EXPECT_EQ(received, payload);
    EXPECT_EQ(echoed, payload);
}

namespace {

int pick_free_loopback_port() {
#ifdef _WIN32
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) return 0;
#else
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return 0;
#endif
    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    int port = 0;
    if (bind(s, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) == 0) {
        socklen_t len = sizeof(sa);
        if (getsockname(s, reinterpret_cast<sockaddr*>(&sa), &len) == 0) {
            port = ntohs(sa.sin_port);
        }
    }
#ifdef _WIN32
    closesocket(s);
#else
    close(s);
#endif
    return port;
}

bool write_text_file(const std::filesystem::path& p, const std::string& content) {
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    if (!ofs.is_open()) return false;
    ofs << content;
    return ofs.good();
}

std::string bio_to_string(BIO* bio) {
    BUF_MEM* bptr = nullptr;
    BIO_get_mem_ptr(bio, &bptr);
    if (!bptr || !bptr->data || bptr->length == 0) return {};
    return std::string(bptr->data, bptr->length);
}

struct EphemeralTestCa {
    std::string ca_cert_pem;
    std::string ca_key_pem;
    std::string master_cert_pem;
    std::string master_key_pem;
    std::string node_cert_pem;
    std::string node_key_pem;
    std::filesystem::path dir;

    bool init(const std::string& tag, const std::string& node_cn) {
        dir = std::filesystem::temp_directory_path() / ("mass_tun_test_" + tag + "_" + mass::crypto::generate_nonce_hex(4));
        std::error_code ec;
        std::filesystem::create_directories(dir, ec);

        EVP_PKEY* ca_pkey = EVP_EC_gen("P-256");
        X509* ca_cert = X509_new();
        if (!ca_pkey || !ca_cert) {
            if (ca_pkey) EVP_PKEY_free(ca_pkey);
            if (ca_cert) X509_free(ca_cert);
            return false;
        }
        X509_set_version(ca_cert, 2);
        ASN1_INTEGER_set(X509_get_serialNumber(ca_cert), 1);
        X509_gmtime_adj(X509_get_notBefore(ca_cert), -60);
        X509_gmtime_adj(X509_get_notAfter(ca_cert), 86400);
        X509_NAME* cn = X509_get_subject_name(ca_cert);
        X509_NAME_add_entry_by_txt(cn, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("MAST-Test-CA"), -1, -1, 0);
        X509_set_issuer_name(ca_cert, cn);
        X509_set_pubkey(ca_cert, ca_pkey);
        X509V3_CTX vctx{};
        X509V3_set_ctx_nodb(&vctx);
        X509V3_set_ctx(&vctx, ca_cert, ca_cert, nullptr, nullptr, 0);
        X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, &vctx, NID_basic_constraints, "critical,CA:TRUE");
        if (ext) { X509_add_ext(ca_cert, ext, -1); X509_EXTENSION_free(ext); }
        X509_sign(ca_cert, ca_pkey, EVP_sha256());

        BIO* cbio = BIO_new(BIO_s_mem());
        PEM_write_bio_X509(cbio, ca_cert);
        ca_cert_pem = bio_to_string(cbio);
        BIO_free(cbio);
        BIO* kbio = BIO_new(BIO_s_mem());
        PEM_write_bio_PrivateKey(kbio, ca_pkey, nullptr, nullptr, 0, nullptr, nullptr);
        ca_key_pem = bio_to_string(kbio);
        BIO_free(kbio);

        EVP_PKEY* srv_pkey = EVP_EC_gen("P-256");
        X509* srv_cert = X509_new();
        bool master_ok = false;
        if (srv_pkey && srv_cert) {
            X509_set_version(srv_cert, 2);
            ASN1_INTEGER_set(X509_get_serialNumber(srv_cert), 2);
            X509_gmtime_adj(X509_get_notBefore(srv_cert), -60);
            X509_gmtime_adj(X509_get_notAfter(srv_cert), 86400);
            X509_NAME* scn = X509_get_subject_name(srv_cert);
            X509_NAME_add_entry_by_txt(scn, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("mass-master"), -1, -1, 0);
            X509_set_issuer_name(srv_cert, X509_get_subject_name(ca_cert));
            X509_set_pubkey(srv_cert, srv_pkey);
            X509V3_CTX svctx{};
            X509V3_set_ctx_nodb(&svctx);
            X509V3_set_ctx(&svctx, ca_cert, srv_cert, nullptr, nullptr, 0);
            auto add_ext = [&](int nid, const char* val) {
                X509_EXTENSION* e = X509V3_EXT_conf_nid(nullptr, &svctx, nid, val);
                if (e) { X509_add_ext(srv_cert, e, -1); X509_EXTENSION_free(e); }
            };
            add_ext(NID_basic_constraints, "CA:FALSE");
            add_ext(NID_key_usage, "digitalSignature,keyEncipherment");
            add_ext(NID_ext_key_usage, "serverAuth,clientAuth");
            add_ext(NID_subject_alt_name, "IP:127.0.0.1,DNS:localhost");
            if (X509_sign(srv_cert, ca_pkey, EVP_sha256()) > 0) {
                BIO* scbio = BIO_new(BIO_s_mem());
                PEM_write_bio_X509(scbio, srv_cert);
                master_cert_pem = bio_to_string(scbio);
                BIO_free(scbio);
                BIO* skbio = BIO_new(BIO_s_mem());
                PEM_write_bio_PrivateKey(skbio, srv_pkey, nullptr, nullptr, 0, nullptr, nullptr);
                master_key_pem = bio_to_string(skbio);
                BIO_free(skbio);
                master_ok = !master_cert_pem.empty() && !master_key_pem.empty();
            }
        }
        if (srv_cert) X509_free(srv_cert);
        if (srv_pkey) EVP_PKEY_free(srv_pkey);

        auto node = mass::crypto::issue_node_mtls_certificate(ca_cert_pem, ca_key_pem, node_cn, {"127.0.0.1"}, {}, 7);
        X509_free(ca_cert);
        EVP_PKEY_free(ca_pkey);
        if (!master_ok || !node.ok) return false;
        node_cert_pem = node.cert_pem;
        node_key_pem = node.key_pem;

        return write_text_file(dir / "ca.crt", ca_cert_pem) &&
               write_text_file(dir / "master.crt", master_cert_pem) &&
               write_text_file(dir / "master.key", master_key_pem) &&
               write_text_file(dir / "node.crt", node_cert_pem) &&
               write_text_file(dir / "node.key", node_key_pem);
    }

    ~EphemeralTestCa() {
        std::error_code ec;
        if (!dir.empty()) std::filesystem::remove_all(dir, ec);
    }
};

} // namespace

TEST(TunnelProtocolTest, DirectMtlsChunkedRpcHeadersRevocationAndEvent) {
#ifdef _WIN32
    WSADATA wsa{};
    ASSERT_EQ(WSAStartup(MAKEWORD(2, 2), &wsa), 0);
#endif
    EphemeralTestCa ca;
    ASSERT_TRUE(ca.init("direct", "node-tun-01"));
    const int tport = pick_free_loopback_port();
    ASSERT_GT(tport, 0);

    std::atomic<bool> revoked{false};
    std::atomic<int> telemetry_events{0};
    mass::master::TunnelManagerConfig mcfg;
    mcfg.listen_host = "127.0.0.1";
    mcfg.listen_port = tport;
    mcfg.ca_cert_path = (ca.dir / "ca.crt").string();
    mcfg.server_cert_path = (ca.dir / "master.crt").string();
    mcfg.server_key_path = (ca.dir / "master.key").string();
    mcfg.is_cert_revoked = [&revoked](const std::string&) { return revoked.load(); };
    mcfg.on_node_event = [&telemetry_events](const std::string& nid, const std::string& ev, const nlohmann::json&, const std::string&) -> nlohmann::json {
        if (nid == "node-tun-01" && ev == "telemetry") telemetry_events.fetch_add(1);
        return {{"ok", true}};
    };

    mass::master::TunnelManager mgr(std::move(mcfg));
    ASSERT_TRUE(mgr.start());

    std::atomic<bool> saw_sig_header{false};
    const std::string large_payload(180 * 1024, 'M');
    mass::tunnel::TunnelClientConfig ccfg;
    ccfg.host = "127.0.0.1";
    ccfg.port = tport;
    ccfg.sni_hostname = "localhost";
    ccfg.ca_cert_path = (ca.dir / "ca.crt").string();
    ccfg.client_cert_path = (ca.dir / "node.crt").string();
    ccfg.client_key_path = (ca.dir / "node.key").string();
    ccfg.allowed_controller_cns = {"mass-master"};
    ccfg.on_rpc = [&saw_sig_header, &large_payload](const mass::tunnel::TunnelRpcRequest& req) -> mass::tunnel::TunnelRpcReply {
        if (auto it = req.headers.find("X-MASS-Cmd-Signature"); it != req.headers.end() && it->second == "sig-check-ok") {
            saw_sig_header.store(true);
        }
        if (req.path == "/node/large") {
            return {200, large_payload, "text/plain", {}};
        }
        return {200, R"({"ok":true,"via":"tunnel"})", "application/json", {}};
    };

    mass::tunnel::TunnelClient cli(std::move(ccfg));
    cli.start();
    for (int i = 0; i < 40 && !mgr.is_node_connected("node-tun-01"); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    ASSERT_TRUE(mgr.is_node_connected("node-tun-01"));

    const auto small_r = mgr.send_rpc(
        "node-tun-01", "POST", "/node/action", R"({"action":"system.info"})", 5000,
        {{"X-MASS-Cmd-Signature", "sig-check-ok"}});
    EXPECT_TRUE(small_r.ok);
    EXPECT_EQ(small_r.status, 200);
    EXPECT_TRUE(saw_sig_header.load());

    const auto big_r = mgr.send_rpc("node-tun-01", "GET", "/node/large", "", 10000);
    EXPECT_TRUE(big_r.ok);
    EXPECT_EQ(big_r.body.size(), large_payload.size());
    EXPECT_EQ(big_r.body, large_payload);

    ASSERT_TRUE(cli.send_node_event("telemetry", {{"cpu_percent", 12.5}}, true, 5000));
    EXPECT_GE(telemetry_events.load(), 1);

    revoked.store(true);
    mgr.sweep_revoked_certs();
    for (int i = 0; i < 30 && mgr.is_node_connected("node-tun-01"); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    EXPECT_FALSE(mgr.is_node_connected("node-tun-01"));

    cli.stop();
    mgr.stop();
#ifdef _WIN32
    WSACleanup();
#endif
}

TEST(TunnelProtocolTest, RelayedMtlsThroughMassRelayProxyV2) {
    std::filesystem::path self_dir;
#ifdef _WIN32
    WSADATA wsa{};
    ASSERT_EQ(WSAStartup(MAKEWORD(2, 2), &wsa), 0);
    wchar_t buf[32768]{};
    const DWORD n = GetModuleFileNameW(nullptr, buf, 32768);
    ASSERT_GT(n, 0u);
    self_dir = std::filesystem::path(std::wstring(buf, n)).parent_path();
    const std::filesystem::path relay_bin = self_dir / L"mass_relay.exe";
#else
    std::error_code ec;
    self_dir = std::filesystem::read_symlink("/proc/self/exe", ec).parent_path();
    const std::filesystem::path relay_bin = self_dir / "mass_relay";
#endif
    std::error_code ex_ec;
    ASSERT_TRUE(std::filesystem::exists(relay_bin, ex_ec)) << relay_bin.string();

    EphemeralTestCa ca;
    ASSERT_TRUE(ca.init("relayed", "node-relay-01"));
    const int master_port = pick_free_loopback_port();
    const int relay_port = pick_free_loopback_port();
    ASSERT_GT(master_port, 0);
    ASSERT_GT(relay_port, 0);

    mass::master::TunnelManagerConfig mcfg;
    mcfg.listen_host = "127.0.0.1";
    mcfg.listen_port = master_port;
    mcfg.ca_cert_path = (ca.dir / "ca.crt").string();
    mcfg.server_cert_path = (ca.dir / "master.crt").string();
    mcfg.server_key_path = (ca.dir / "master.key").string();
    mcfg.trusted_relay_ips = {"127.0.0.1"};
    mass::master::TunnelManager mgr(std::move(mcfg));
    ASSERT_TRUE(mgr.start());

#ifdef _WIN32
    std::wstring cmd = L"\"" + relay_bin.wstring() +
        L"\" --listen-host 127.0.0.1 --listen-port " + std::to_wstring(relay_port) +
        L" --upstream-host 127.0.0.1 --upstream-port " + std::to_wstring(master_port) +
        L" --proxy-v2 --idle-timeout 15";
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    ASSERT_TRUE(CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi));
#else
    const std::string rp_s = std::to_string(relay_port);
    const std::string mp_s = std::to_string(master_port);
    const std::string rb_s = relay_bin.string();
    const pid_t pid = fork();
    ASSERT_GE(pid, 0);
    if (pid == 0) {
        execl(rb_s.c_str(), rb_s.c_str(),
              "--listen-host", "127.0.0.1", "--listen-port", rp_s.c_str(),
              "--upstream-host", "127.0.0.1", "--upstream-port", mp_s.c_str(),
              "--proxy-v2", "--idle-timeout", "15", static_cast<char*>(nullptr));
        _exit(127);
    }
#endif
    std::this_thread::sleep_for(std::chrono::milliseconds(300));

    mass::tunnel::TunnelClientConfig ccfg;
    ccfg.host = "127.0.0.1";
    ccfg.port = relay_port;
    ccfg.sni_hostname = "localhost";
    ccfg.ca_cert_path = (ca.dir / "ca.crt").string();
    ccfg.client_cert_path = (ca.dir / "node.crt").string();
    ccfg.client_key_path = (ca.dir / "node.key").string();
    ccfg.allowed_controller_cns = {"mass-master"};
    ccfg.on_rpc = [](const mass::tunnel::TunnelRpcRequest&) -> mass::tunnel::TunnelRpcReply {
        return {200, R"({"ok":true,"via":"relay_proxy_v2"})", "application/json", {}};
    };

    mass::tunnel::TunnelClient cli(std::move(ccfg));
    cli.start();
    for (int i = 0; i < 40 && !mgr.is_node_connected("node-relay-01"); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    ASSERT_TRUE(mgr.is_node_connected("node-relay-01"));

    const auto r = mgr.send_rpc("node-relay-01", "GET", "/node/ping", "", 5000);
    EXPECT_TRUE(r.ok);
    EXPECT_NE(r.body.find("relay_proxy_v2"), std::string::npos);

    cli.stop();
    mgr.stop();
#ifdef _WIN32
    TerminateProcess(pi.hProcess, 0);
    WaitForSingleObject(pi.hProcess, 2000);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    WSACleanup();
#else
    kill(pid, SIGTERM);
    int st = 0;
    waitpid(pid, &st, 0);
#endif
}
