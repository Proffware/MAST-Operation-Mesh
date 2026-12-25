#include "mass/tunnel_protocol.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <cstdint>
#include <cstring>
#include <deque>
#include <iostream>
#include <limits>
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
inline int poll_fds(WSAPOLLFD* fds, ULONG nfds, int timeout_ms) { return WSAPoll(fds, nfds, timeout_ms); }
using PollFd = WSAPOLLFD;
inline bool set_nonblocking(SockFd s, bool nb) {
    u_long mode = nb ? 1 : 0;
    return ioctlsocket(s, FIONBIO, &mode) == 0;
}
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
using SockFd = int;
inline constexpr SockFd kBadSock = -1;
inline void close_sock(SockFd s) { if (s >= 0) close(s); }
inline int poll_fds(pollfd* fds, nfds_t nfds, int timeout_ms) { return poll(fds, nfds, timeout_ms); }
using PollFd = pollfd;
inline bool set_nonblocking(SockFd s, bool nb) {
    const int flags = fcntl(s, F_GETFL, 0);
    if (flags < 0) return false;
    return fcntl(s, F_SETFL, nb ? (flags | O_NONBLOCK) : (flags & ~O_NONBLOCK)) == 0;
}
#endif

namespace {

std::atomic<bool> g_stop{false};
std::atomic<int> g_active_conns{0};

std::mutex g_workers_mu;
std::condition_variable g_workers_cv;
int g_workers_alive = 0;

std::mutex g_ip_conn_mu;
std::unordered_map<std::string, int> g_ip_conns;

void on_sig(int) { g_stop.store(true); }

struct RelayConfig {
    std::string listen_host = "0.0.0.0";
    int listen_port = 6282;
    std::string upstream_host = "127.0.0.1";
    int upstream_port = 6283;
    int max_connections = 256;
    int max_per_ip = 32;
    int rate_limit_per_min = 30;
    int idle_timeout_sec = 180;
    int handshake_timeout_sec = 10;
    bool emit_proxy_v2 = false;
    bool require_tls_client_hello = true;
};

int parse_clamped_int(const std::string& raw, int fallback, int lo, int hi) {
    if (raw.empty()) return fallback;
    try {
        std::size_t idx = 0;
        const long long v = std::stoll(raw, &idx);
        if (idx != raw.size()) return fallback;
        return static_cast<int>(std::clamp<long long>(v, lo, hi));
    } catch (...) {
        return fallback;
    }
}

void set_socket_io_timeout(SockFd s, int timeout_sec) {
#ifdef _WIN32
    const DWORD ms = static_cast<DWORD>(std::clamp(timeout_sec, 1, 120) * 1000);
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&ms), sizeof(ms));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&ms), sizeof(ms));
#else
    timeval tv{};
    tv.tv_sec = std::clamp(timeout_sec, 1, 120);
    tv.tv_usec = 0;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
}

class RelayRateLimiter {
public:
    explicit RelayRateLimiter(int max_per_min) : max_per_min_(std::max(1, max_per_min)) {}

    bool allow(const std::string& ip) {
        std::lock_guard<std::mutex> lk(mu_);
        const auto now = std::chrono::steady_clock::now();
        const auto cutoff = now - std::chrono::seconds(60);
        if (buckets_.size() >= kMaxBuckets) {
            for (auto it = buckets_.begin(); it != buckets_.end();) {
                while (!it->second.empty() && it->second.front() <= cutoff) it->second.pop_front();
                if (it->second.empty()) it = buckets_.erase(it);
                else ++it;
            }
            if (buckets_.size() >= kMaxBuckets && buckets_.find(ip) == buckets_.end()) {
                return false;
            }
        }
        auto& q = buckets_[ip];
        while (!q.empty() && q.front() <= cutoff) q.pop_front();
        if (static_cast<int>(q.size()) >= max_per_min_) return false;
        q.push_back(now);
        return true;
    }

private:
    static constexpr std::size_t kMaxBuckets = 4096;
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

SockFd connect_upstream(const std::string& host, int port, int timeout_sec) {
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    const std::string port_s = std::to_string(port);
    if (getaddrinfo(host.c_str(), port_s.c_str(), &hints, &res) != 0 || !res) return kBadSock;
    SockFd fd = kBadSock;
    const int wait_ms = std::clamp(timeout_sec, 1, 30) * 1000;
    for (addrinfo* p = res; p != nullptr; p = p->ai_next) {
        fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd == kBadSock) continue;
        set_nonblocking(fd, true);
        const int rc = connect(fd, p->ai_addr, static_cast<socklen_t>(p->ai_addrlen));
        bool connected = (rc == 0);
        if (!connected) {
#ifdef _WIN32
            const bool in_prog = (WSAGetLastError() == WSAEWOULDBLOCK || WSAGetLastError() == WSAEINPROGRESS);
#else
            const bool in_prog = (errno == EINPROGRESS);
#endif
            if (in_prog) {
                PollFd pfd{};
                pfd.fd = fd;
                pfd.events = POLLOUT;
                if (poll_fds(&pfd, 1, wait_ms) > 0 && (pfd.revents & POLLOUT)) {
                    int so_err = 0;
                    socklen_t elen = sizeof(so_err);
                    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&so_err), &elen) == 0 && so_err == 0) {
                        connected = true;
                    }
                }
            }
        }
        if (connected) {
            set_nonblocking(fd, false);
            set_socket_io_timeout(fd, 15);
            break;
        }
        close_sock(fd);
        fd = kBadSock;
    }
    freeaddrinfo(res);
    return fd;
}

bool send_all(SockFd fd, const std::uint8_t* buf, std::size_t len) {
    std::size_t off = 0;
    while (off < len && !g_stop.load()) {
        const int sent = static_cast<int>(send(
            fd, reinterpret_cast<const char*>(buf + off),
            static_cast<int>(std::min<std::size_t>(len - off, 65536)), 0));
        if (sent <= 0) return false;
        off += static_cast<std::size_t>(sent);
    }
    return off == len;
}

bool wait_tls_client_hello_peek(SockFd client_fd, int timeout_sec) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(std::clamp(timeout_sec, 1, 30));
    while (!g_stop.load()) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) return false;
        const int remain_ms = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
        PollFd pfd{};
        pfd.fd = client_fd;
        pfd.events = POLLIN;
        const int pr = poll_fds(&pfd, 1, std::min(remain_ms, 500));
        if (pr < 0) return false;
        if (pr == 0) continue;
        std::uint8_t hdr[2]{};
        const int n = static_cast<int>(recv(client_fd, reinterpret_cast<char*>(hdr), sizeof(hdr), MSG_PEEK));
        if (n <= 0) return false;
        if (n == 1) return hdr[0] == 0x16;
        return hdr[0] == 0x16 && hdr[1] == 0x03;
    }
    return false;
}

void pump_opaque_bidirectional(SockFd client_fd, SockFd up_fd, int idle_timeout_sec) {
    std::uint8_t buf[32768];
    const auto idle_limit = std::chrono::seconds(std::clamp(idle_timeout_sec, 10, 600));
    auto last_io = std::chrono::steady_clock::now();
    while (!g_stop.load()) {
        PollFd fds[2]{};
        fds[0].fd = client_fd;
        fds[0].events = POLLIN;
        fds[1].fd = up_fd;
        fds[1].events = POLLIN;
        const int pr = poll_fds(fds, 2, 1000);
        if (pr < 0) break;
        if (pr == 0) {
            if (std::chrono::steady_clock::now() - last_io >= idle_limit) break;
            continue;
        }
        bool did_io = false;
        if (fds[0].revents & (POLLERR | POLLNVAL)) break;
        if (fds[1].revents & (POLLERR | POLLNVAL)) break;
        if (fds[0].revents & (POLLIN | POLLHUP)) {
            const int n = static_cast<int>(recv(client_fd, reinterpret_cast<char*>(buf), sizeof(buf), 0));
            if (n <= 0 || !send_all(up_fd, buf, static_cast<std::size_t>(n))) break;
            did_io = true;
        }
        if (fds[1].revents & (POLLIN | POLLHUP)) {
            const int n = static_cast<int>(recv(up_fd, reinterpret_cast<char*>(buf), sizeof(buf), 0));
            if (n <= 0 || !send_all(client_fd, buf, static_cast<std::size_t>(n))) break;
            did_io = true;
        }
        if (did_io) last_io = std::chrono::steady_clock::now();
    }
}

void handle_relay_conn(SockFd client_fd, const RelayConfig& cfg, const std::string& client_ip, std::uint16_t client_port) {
    struct Guard {
        SockFd c;
        std::string ip;
        ~Guard() {
            close_sock(c);
            g_active_conns.fetch_sub(1);
            {
                std::lock_guard<std::mutex> lk(g_ip_conn_mu);
                auto it = g_ip_conns.find(ip);
                if (it != g_ip_conns.end()) {
                    if (--it->second <= 0) g_ip_conns.erase(it);
                }
            }
            {
                std::lock_guard<std::mutex> lk(g_workers_mu);
                --g_workers_alive;
            }
            g_workers_cv.notify_all();
        }
    } guard{client_fd, client_ip.empty() ? std::string("unknown") : client_ip};

    set_socket_io_timeout(client_fd, 15);
    if (cfg.require_tls_client_hello && !wait_tls_client_hello_peek(client_fd, cfg.handshake_timeout_sec)) {
        return;
    }

    SockFd up_fd = connect_upstream(cfg.upstream_host, cfg.upstream_port, 5);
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

}

int main(int argc, char** argv) {
    RelayConfig cfg;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        auto next_arg = [&]() -> std::string { return (i + 1 < argc) ? argv[++i] : ""; };
        if (a == "--listen-host") cfg.listen_host = next_arg();
        else if (a == "--listen-port") cfg.listen_port = parse_clamped_int(next_arg(), cfg.listen_port, 1, 65535);
        else if (a == "--upstream-host") cfg.upstream_host = next_arg();
        else if (a == "--upstream-port") cfg.upstream_port = parse_clamped_int(next_arg(), cfg.upstream_port, 1, 65535);
        else if (a == "--max-connections") cfg.max_connections = parse_clamped_int(next_arg(), cfg.max_connections, 1, 4096);
        else if (a == "--max-per-ip") cfg.max_per_ip = parse_clamped_int(next_arg(), cfg.max_per_ip, 1, 512);
        else if (a == "--rate-limit-per-min") cfg.rate_limit_per_min = parse_clamped_int(next_arg(), cfg.rate_limit_per_min, 1, 1000);
        else if (a == "--idle-timeout") cfg.idle_timeout_sec = parse_clamped_int(next_arg(), cfg.idle_timeout_sec, 10, 600);
        else if (a == "--handshake-timeout") cfg.handshake_timeout_sec = parse_clamped_int(next_arg(), cfg.handshake_timeout_sec, 1, 30);
        else if (a == "--proxy-v2") cfg.emit_proxy_v2 = true;
        else if (a == "--allow-non-tls") cfg.require_tls_client_hello = false;
        else if (a == "-h" || a == "--help") {
            std::cout << "Usage: mass_relay [--listen-host 0.0.0.0] [--listen-port 6282] "
                         "[--upstream-host 127.0.0.1] [--upstream-port 6283] "
                         "[--max-connections 256] [--max-per-ip 32] [--rate-limit-per-min 30] "
                         "[--idle-timeout 180] [--handshake-timeout 10] [--proxy-v2] [--allow-non-tls]\n";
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
#ifdef _WIN32
        WSACleanup();
#endif
        return 1;
    }
    SockFd lfd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (lfd == kBadSock) {
        freeaddrinfo(res);
        std::cerr << "[MASS Relay] socket() failed\n";
#ifdef _WIN32
        WSACleanup();
#endif
        return 1;
    }
    int opt = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&opt), sizeof(opt));
    if (bind(lfd, res->ai_addr, static_cast<socklen_t>(res->ai_addrlen)) != 0 || listen(lfd, 64) != 0) {
        freeaddrinfo(res);
        close_sock(lfd);
        std::cerr << "[MASS Relay] bind/listen failed on " << cfg.listen_host << ":" << cfg.listen_port << "\n";
#ifdef _WIN32
        WSACleanup();
#endif
        return 1;
    }
    freeaddrinfo(res);

    RelayRateLimiter limiter(cfg.rate_limit_per_min);
    std::cout << "[MASS Relay] Opaque TLS passthrough listening on " << cfg.listen_host << ":" << cfg.listen_port
              << " -> " << cfg.upstream_host << ":" << cfg.upstream_port
              << " (max_conns=" << cfg.max_connections << ", max_per_ip=" << cfg.max_per_ip
              << ", proxy_v2=" << (cfg.emit_proxy_v2 ? "on" : "off")
              << ", tls_peek=" << (cfg.require_tls_client_hello ? "on" : "off") << ")\n";

    while (!g_stop.load()) {
        PollFd pfd{};
        pfd.fd = lfd;
        pfd.events = POLLIN;
        const int pr = poll_fds(&pfd, 1, 500);
        if (pr <= 0) continue;

        SockFd cfd = accept(lfd, nullptr, nullptr);
        if (cfd == kBadSock) continue;
        const auto [ip, port] = peer_ip_port(cfd);
        const std::string key = ip.empty() ? "unknown" : ip;
        if (g_active_conns.load() >= cfg.max_connections || !limiter.allow(key)) {
            close_sock(cfd);
            continue;
        }
        bool ip_ok = false;
        {
            std::lock_guard<std::mutex> lk(g_ip_conn_mu);
            int& cur = g_ip_conns[key];
            if (cur < cfg.max_per_ip) {
                ++cur;
                ip_ok = true;
            }
        }
        if (!ip_ok) {
            close_sock(cfd);
            continue;
        }
        g_active_conns.fetch_add(1);
        {
            std::lock_guard<std::mutex> lk(g_workers_mu);
            ++g_workers_alive;
        }
        std::thread(handle_relay_conn, cfd, cfg, ip, port).detach();
    }

    close_sock(lfd);
    {
        std::unique_lock<std::mutex> lk(g_workers_mu);
        g_workers_cv.wait_for(lk, std::chrono::seconds(5), [] { return g_workers_alive == 0; });
    }
#ifdef _WIN32
    WSACleanup();
#endif
    return 0;
}
