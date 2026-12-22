
#include "mass/tunnel_protocol.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstring>
#include <deque>
#include <iostream>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
using SockFd = SOCKET;
inline constexpr SockFd kBadSock = INVALID_SOCKET;
inline void close_sock(SockFd s) { if (s != INVALID_SOCKET) closesocket(s); }
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
using SockFd = int;
inline constexpr SockFd kBadSock = -1;
inline void close_sock(SockFd s) { if (s >= 0) close(s); }
#endif

namespace {

std::atomic<bool> g_stop{false};
std::atomic<int> g_active_conns{0};

void on_sig(int) { g_stop.store(true); }

struct RelayConfig {
    std::string listen_host = "0.0.0.0";
    int listen_port = 8446;
    std::string upstream_host = "127.0.0.1";
    int upstream_port = 8447;
    int max_connections = 256;
    int rate_limit_per_min = 30;
    int idle_timeout_sec = 180;
    bool emit_proxy_v2 = false;
};

class RelayRateLimiter {
public:
    explicit RelayRateLimiter(int max_per_min) : max_per_min_(std::max(1, max_per_min)) {}

    bool allow(const std::string& ip) {
        std::lock_guard<std::mutex> lk(mu_);
        const auto now = std::chrono::steady_clock::now();
        const auto cutoff = now - std::chrono::seconds(60);
        if (buckets_.size() > 1024) {
            for (auto it = buckets_.begin(); it != buckets_.end();) {
                while (!it->second.empty() && it->second.front() <= cutoff) it->second.pop_front();
                if (it->second.empty()) it = buckets_.erase(it);
                else ++it;
            }
        }
        auto& q = buckets_[ip];
        while (!q.empty() && q.front() <= cutoff) q.pop_front();
        if (static_cast<int>(q.size()) >= max_per_min_) return false;
        q.push_back(now);
        return true;
    }

private:
    int max_per_min_;
    std::mutex mu_;
    std::unordered_map<std::string, std::deque<std::chrono::steady_clock::time_point>> buckets_;
};

std::pair<std::string, std::uint16_t> peer_ip_port(SockFd fd) {
    sockaddr_storage ss{};
    socklen_t len = sizeof(ss);
    if (getpeername(fd, reinterpret_cast<sockaddr*>(&ss), &len) != 0) return {"", 0};
    char buf[INET6_ADDRSTRLEN]{};
    if (ss.ss_family == AF_INET) {
        const auto* s4 = reinterpret_cast<const sockaddr_in*>(&ss);
        if (inet_ntop(AF_INET, &s4->sin_addr, buf, sizeof(buf))) {
            return {buf, ntohs(s4->sin_port)};
        }
    } else if (ss.ss_family == AF_INET6) {
        const auto* s6 = reinterpret_cast<const sockaddr_in6*>(&ss);
        if (inet_ntop(AF_INET6, &s6->sin6_addr, buf, sizeof(buf))) {
            return {buf, ntohs(s6->sin6_port)};
        }
    }
    return {"", 0};
}

SockFd connect_upstream(const std::string& host, int port) {
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    const std::string port_s = std::to_string(port);
    if (getaddrinfo(host.c_str(), port_s.c_str(), &hints, &res) != 0 || !res) return kBadSock;
    SockFd fd = kBadSock;
    for (addrinfo* p = res; p != nullptr; p = p->ai_next) {
        fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd == kBadSock) continue;
        if (connect(fd, p->ai_addr, static_cast<socklen_t>(p->ai_addrlen)) == 0) break;
        close_sock(fd);
        fd = kBadSock;
    }
    freeaddrinfo(res);
    return fd;
}

bool send_all(SockFd fd, const std::uint8_t* buf, std::size_t len) {
    std::size_t off = 0;
    while (off < len) {
        const int sent = static_cast<int>(send(
            fd, reinterpret_cast<const char*>(buf + off),
            static_cast<int>(std::min<std::size_t>(len - off, 65536)), 0));
        if (sent <= 0) return false;
        off += static_cast<std::size_t>(sent);
    }
    return true;
}

void pump_opaque_bidirectional(SockFd client_fd, SockFd up_fd, int idle_timeout_sec) {
    std::uint8_t buf[32768];
    while (!g_stop.load()) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(client_fd, &rfds);
        FD_SET(up_fd, &rfds);
        const int maxfd = static_cast<int>(std::max(client_fd, up_fd)) + 1;
        timeval tv{};
        tv.tv_sec = std::clamp(idle_timeout_sec, 10, 600);
        tv.tv_usec = 0;
        const int sel = select(maxfd, &rfds, nullptr, nullptr, &tv);
        if (sel <= 0) break;

        if (FD_ISSET(client_fd, &rfds)) {
            const int n = static_cast<int>(recv(client_fd, reinterpret_cast<char*>(buf), sizeof(buf), 0));
            if (n <= 0 || !send_all(up_fd, buf, static_cast<std::size_t>(n))) break;
        }
        if (FD_ISSET(up_fd, &rfds)) {
            const int n = static_cast<int>(recv(up_fd, reinterpret_cast<char*>(buf), sizeof(buf), 0));
            if (n <= 0 || !send_all(client_fd, buf, static_cast<std::size_t>(n))) break;
        }
    }
}

void handle_relay_conn(SockFd client_fd, const RelayConfig& cfg, const std::string& client_ip, std::uint16_t client_port) {
    struct Guard {
        SockFd c;
        ~Guard() {
            close_sock(c);
            g_active_conns.fetch_sub(1);
        }
    } guard{client_fd};

    SockFd up_fd = connect_upstream(cfg.upstream_host, cfg.upstream_port);
    if (up_fd == kBadSock) return;

    if (cfg.emit_proxy_v2) {
        const auto pv2 = mass::tunnel::build_proxy_v2_header_ipv4(
            client_ip, client_port, cfg.upstream_host, static_cast<std::uint16_t>(cfg.upstream_port));
        if (!pv2.empty() && !send_all(up_fd, pv2.data(), pv2.size())) {
            close_sock(up_fd);
            return;
        }
    }
    pump_opaque_bidirectional(client_fd, up_fd, cfg.idle_timeout_sec);
    close_sock(up_fd);
}

} // namespace

int main(int argc, char** argv) {
    RelayConfig cfg;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        auto next_arg = [&]() -> std::string { return (i + 1 < argc) ? argv[++i] : ""; };
        if (a == "--listen-host") cfg.listen_host = next_arg();
        else if (a == "--listen-port") cfg.listen_port = std::clamp(std::stoi(next_arg()), 1, 65535);
        else if (a == "--upstream-host") cfg.upstream_host = next_arg();
        else if (a == "--upstream-port") cfg.upstream_port = std::clamp(std::stoi(next_arg()), 1, 65535);
        else if (a == "--max-connections") cfg.max_connections = std::clamp(std::stoi(next_arg()), 1, 4096);
        else if (a == "--rate-limit-per-min") cfg.rate_limit_per_min = std::clamp(std::stoi(next_arg()), 1, 1000);
        else if (a == "--idle-timeout") cfg.idle_timeout_sec = std::clamp(std::stoi(next_arg()), 10, 600);
        else if (a == "--proxy-v2") cfg.emit_proxy_v2 = true;
        else if (a == "-h" || a == "--help") {
            std::cout << "Usage: mass_relay [--listen-host 0.0.0.0] [--listen-port 8446] "
                         "[--upstream-host 127.0.0.1] [--upstream-port 8447] "
                         "[--max-connections 256] [--rate-limit-per-min 30] [--proxy-v2]\n";
            return 0;
        }
    }

#ifdef _WIN32
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        std::cerr << "[MASS Relay] WSAStartup failed\n";
        return 1;
    }
#endif
    std::signal(SIGINT, on_sig);
    std::signal(SIGTERM, on_sig);

    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;
    addrinfo* res = nullptr;
    const std::string port_s = std::to_string(cfg.listen_port);
    if (getaddrinfo(cfg.listen_host.c_str(), port_s.c_str(), &hints, &res) != 0 || !res) {
        std::cerr << "[MASS Relay] Failed to resolve listen address\n";
        return 1;
    }
    SockFd lfd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (lfd == kBadSock) {
        freeaddrinfo(res);
        std::cerr << "[MASS Relay] socket() failed\n";
        return 1;
    }
    int opt = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&opt), sizeof(opt));
    if (bind(lfd, res->ai_addr, static_cast<socklen_t>(res->ai_addrlen)) != 0 || listen(lfd, 64) != 0) {
        freeaddrinfo(res);
        close_sock(lfd);
        std::cerr << "[MASS Relay] bind/listen failed on " << cfg.listen_host << ":" << cfg.listen_port << "\n";
        return 1;
    }
    freeaddrinfo(res);

    RelayRateLimiter limiter(cfg.rate_limit_per_min);
    std::cout << "[MASS Relay] Opaque TLS passthrough listening on " << cfg.listen_host << ":" << cfg.listen_port
              << " -> " << cfg.upstream_host << ":" << cfg.upstream_port
              << " (max_conns=" << cfg.max_connections << ", proxy_v2=" << (cfg.emit_proxy_v2 ? "on" : "off") << ")\n";

    while (!g_stop.load()) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(lfd, &rfds);
        timeval tv{1, 0};
        const int sel = select(static_cast<int>(lfd) + 1, &rfds, nullptr, nullptr, &tv);
        if (sel <= 0) continue;

        SockFd cfd = accept(lfd, nullptr, nullptr);
        if (cfd == kBadSock) continue;
        const auto [ip, port] = peer_ip_port(cfd);
        if (g_active_conns.load() >= cfg.max_connections || !limiter.allow(ip.empty() ? "unknown" : ip)) {
            close_sock(cfd);
            continue;
        }
        g_active_conns.fetch_add(1);
        std::thread(handle_relay_conn, cfd, cfg, ip, port).detach();
    }

    close_sock(lfd);
#ifdef _WIN32
    WSACleanup();
#endif
    return 0;
}
