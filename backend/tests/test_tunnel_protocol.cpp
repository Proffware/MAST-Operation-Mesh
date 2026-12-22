#include "mass/tunnel_protocol.hpp"

#include <gtest/gtest.h>

#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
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
