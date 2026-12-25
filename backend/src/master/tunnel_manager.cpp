#include "mass/tunnel_manager.hpp"

#include "mass/crypto.hpp"

#include <openssl/bn.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <deque>
#include <iostream>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
using SockFd = SOCKET;
inline constexpr SockFd kInvalidFd = INVALID_SOCKET;
inline void close_fd(SockFd s) { if (s != INVALID_SOCKET) closesocket(s); }
using PollFd = WSAPOLLFD;
inline int poll_fds(PollFd* fds, unsigned long nfds, int timeout_ms) { return WSAPoll(fds, nfds, timeout_ms); }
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
inline constexpr SockFd kInvalidFd = -1;
inline void close_fd(SockFd s) { if (s >= 0) close(s); }
using PollFd = pollfd;
inline int poll_fds(PollFd* fds, nfds_t nfds, int timeout_ms) { return poll(fds, nfds, timeout_ms); }
inline bool set_nonblocking(SockFd s, bool nb) {
    const int flags = fcntl(s, F_GETFL, 0);
    if (flags < 0) return false;
    return fcntl(s, F_SETFL, nb ? (flags | O_NONBLOCK) : (flags & ~O_NONBLOCK)) == 0;
}
#endif

namespace mass::master {
namespace {

std::int64_t now_unix_sec() {
    return std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

std::string peer_ip_str(SockFd fd) {
    sockaddr_storage ss{};
    socklen_t len = sizeof(ss);
    if (getpeername(fd, reinterpret_cast<sockaddr*>(&ss), &len) != 0) return "";
    char buf[INET6_ADDRSTRLEN]{};
    if (ss.ss_family == AF_INET) {
        const auto* s4 = reinterpret_cast<const sockaddr_in*>(&ss);
        if (inet_ntop(AF_INET, &s4->sin_addr, buf, sizeof(buf))) return buf;
    } else if (ss.ss_family == AF_INET6) {
        const auto* s6 = reinterpret_cast<const sockaddr_in6*>(&ss);
        if (inet_ntop(AF_INET6, &s6->sin6_addr, buf, sizeof(buf))) return buf;
    }
    return "";
}

std::string extract_peer_cn(X509* cert) {
    if (!cert) return "";
    X509_NAME* subj = X509_get_subject_name(cert);
    if (!subj) return "";
    char buf[256]{};
    const int n = X509_NAME_get_text_by_NID(subj, NID_commonName, buf, sizeof(buf) - 1);
    return (n > 0) ? std::string(buf, static_cast<std::size_t>(n)) : "";
}

std::string extract_cert_serial_hex(X509* cert) {
    if (!cert) return "";
    const ASN1_INTEGER* sn = X509_get0_serialNumber(cert);
    if (!sn) return "";
    BIGNUM* bn = ASN1_INTEGER_to_BN(sn, nullptr);
    if (!bn) return "";
    char* hex = BN_bn2hex(bn);
    std::string out = hex ? std::string(hex) : "";
    if (hex) OPENSSL_free(hex);
    BN_free(bn);
    for (char& c : out) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    return out;
}

struct WakePair {
    SockFd read_fd = kInvalidFd;
    SockFd write_fd = kInvalidFd;

    bool init() {
#ifdef _WIN32
        SockFd l = socket(AF_INET, SOCK_STREAM, 0);
        if (l == kInvalidFd) return false;
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        if (bind(l, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 || listen(l, 1) != 0) {
            close_fd(l);
            return false;
        }
        int alen = sizeof(addr);
        if (getsockname(l, reinterpret_cast<sockaddr*>(&addr), &alen) != 0) {
            close_fd(l);
            return false;
        }
        SockFd w = socket(AF_INET, SOCK_STREAM, 0);
        if (w == kInvalidFd) {
            close_fd(l);
            return false;
        }
        if (connect(w, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
            close_fd(w);
            close_fd(l);
            return false;
        }
        SockFd r = accept(l, nullptr, nullptr);
        close_fd(l);
        if (r == kInvalidFd) {
            close_fd(w);
            return false;
        }
        set_nonblocking(r, true);
        set_nonblocking(w, true);
        read_fd = r;
        write_fd = w;
        return true;
#else
        int fds[2]{-1, -1};
        if (pipe(fds) != 0) return false;
        set_nonblocking(fds[0], true);
        set_nonblocking(fds[1], true);
        read_fd = fds[0];
        write_fd = fds[1];
        return true;
#endif
    }

    void wake() const {
        if (write_fd == kInvalidFd) return;
        const char b = 1;
#ifdef _WIN32
        (void)send(write_fd, &b, 1, 0);
#else
        const auto ignored = write(write_fd, &b, 1);
        (void)ignored;
#endif
    }

    void drain() const {
        if (read_fd == kInvalidFd) return;
        char buf[64];
        for (;;) {
#ifdef _WIN32
            const int n = recv(read_fd, buf, sizeof(buf), 0);
#else
            const ssize_t n = read(read_fd, buf, sizeof(buf));
#endif
            if (n <= 0) break;
        }
    }

    void close() {
        close_fd(read_fd);
        close_fd(write_fd);
        read_fd = kInvalidFd;
        write_fd = kInvalidFd;
    }

    ~WakePair() { close(); }
};

void set_sock_timeout(SockFd fd, int sec) {
#ifdef _WIN32
    const DWORD ms = static_cast<DWORD>(std::clamp(sec, 1, 60) * 1000);
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&ms), sizeof(ms));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&ms), sizeof(ms));
#else
    timeval tv{std::clamp(sec, 1, 60), 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
}

std::vector<std::uint8_t> build_window_update(std::uint32_t stream_id, std::uint32_t delta) {
    tunnel::TunnelFrame wf;
    wf.channel_type = tunnel::ChannelType::WindowUpdate;
    wf.stream_id = stream_id;
    wf.payload = {
        static_cast<std::uint8_t>((delta >> 24) & 0xFFU),
        static_cast<std::uint8_t>((delta >> 16) & 0xFFU),
        static_cast<std::uint8_t>((delta >> 8) & 0xFFU),
        static_cast<std::uint8_t>(delta & 0xFFU)
    };
    return tunnel::encode_frame(wf);
}

std::vector<std::vector<std::uint8_t>> encode_chunked_control(
    std::uint16_t seq,
    std::uint32_t stream_id,
    std::uint16_t base_flags,
    const std::string& payload) {
    std::vector<std::vector<std::uint8_t>> frames;
    if (payload.empty()) {
        tunnel::TunnelFrame f;
        f.channel_type = tunnel::ChannelType::Control;
        f.flags = static_cast<std::uint16_t>(base_flags | tunnel::kFlagStreamOpen | tunnel::kFlagStreamClose);
        f.stream_id = stream_id;
        f.seq = seq;
        frames.push_back(tunnel::encode_frame(f));
        return frames;
    }
    const std::size_t chunk_max = std::min<std::size_t>(tunnel::kMaxControlPayloadBytes, 48 * 1024);
    std::size_t off = 0;
    bool first = true;
    while (off < payload.size()) {
        const std::size_t n = std::min(chunk_max, payload.size() - off);
        const bool last = (off + n == payload.size());
        tunnel::TunnelFrame f;
        f.channel_type = tunnel::ChannelType::Control;
        std::uint16_t fl = base_flags;
        if (first) fl |= tunnel::kFlagStreamOpen;
        if (last) fl |= tunnel::kFlagStreamClose;
        f.flags = fl;
        f.stream_id = stream_id;
        f.seq = seq;
        f.payload.assign(payload.begin() + static_cast<std::ptrdiff_t>(off),
                         payload.begin() + static_cast<std::ptrdiff_t>(off + n));
        frames.push_back(tunnel::encode_frame(f));
        off += n;
        first = false;
    }
    return frames;
}

bool read_exact_timeout(SockFd fd, std::uint8_t* dst, std::size_t n, int timeout_sec) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(timeout_sec);
    std::size_t off = 0;
    while (off < n) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) return false;
        const int rem = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
        PollFd pfd{};
        pfd.fd = fd;
        pfd.events = POLLIN;
        const int pr = poll_fds(&pfd, 1, std::min(rem, 500));
        if (pr < 0) return false;
        if (pr == 0) continue;
        const int r = static_cast<int>(recv(fd, reinterpret_cast<char*>(dst + off), static_cast<int>(n - off), 0));
        if (r <= 0) return false;
        off += static_cast<std::size_t>(r);
    }
    return true;
}

}

struct TunnelManager::ActiveSession {
    std::string node_id;
    std::string peer_ip;
    std::string cert_serial;
    std::int64_t connected_at = 0;
    std::atomic<std::int64_t> last_pong_at{0};
    std::atomic<bool> closed{false};
    WakePair wake;

    std::mutex tx_mu;
    std::deque<std::vector<std::uint8_t>> tx_queue;
    std::size_t tx_queued_bytes = 0;
    bool tx_want_close = false;

    std::mutex pending_mu;
    std::unordered_map<std::uint16_t, std::shared_ptr<PendingRpc>> pending;

    bool enqueue_frames(std::vector<std::vector<std::uint8_t>> frames, bool close_after = false) {
        if (closed.load()) return false;
        std::size_t add_bytes = 0;
        for (const auto& f : frames) add_bytes += f.size();
        {
            std::lock_guard<std::mutex> lk(tx_mu);
            if (closed.load()) return false;
            if (tx_queued_bytes + add_bytes > kMaxTunnelRpcBytes * 2) return false;
            for (auto& f : frames) {
                tx_queued_bytes += f.size();
                tx_queue.push_back(std::move(f));
            }
            if (close_after) tx_want_close = true;
        }
        wake.wake();
        return true;
    }

    void request_close() {
        closed.store(true);
        wake.wake();
        fail_all_pending("Tunnel closed");
    }

    void fail_all_pending(const std::string& reason) {
        std::lock_guard<std::mutex> lk(pending_mu);
        for (auto& [seq, pr] : pending) {
            std::lock_guard<std::mutex> plk(pr->mu);
            if (!pr->done) {
                pr->resp = {false, 502, "", "application/json", {}, reason};
                pr->done = true;
                pr->cv.notify_all();
            }
        }
        pending.clear();
    }
};

TunnelManager::TunnelManager(TunnelManagerConfig cfg) : cfg_(std::move(cfg)) {}

TunnelManager::~TunnelManager() {
    stop();
}

bool TunnelManager::is_trusted_relay_ip(const std::string& ip) const {
    return std::find(cfg_.trusted_relay_ips.begin(), cfg_.trusted_relay_ips.end(), ip) !=
           cfg_.trusted_relay_ips.end();
}

bool TunnelManager::start() {
    if (cfg_.listen_port <= 0) return false;
    if (running_.load()) return true;

    SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) return false;
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);

    if (SSL_CTX_use_certificate_chain_file(ctx, cfg_.server_cert_path.c_str()) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, cfg_.server_key_path.c_str(), SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1 ||
        SSL_CTX_load_verify_locations(ctx, cfg_.ca_cert_path.c_str(), nullptr) != 1) {
        SSL_CTX_free(ctx);
        return false;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
    ssl_ctx_ = ctx;

    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;
    addrinfo* res = nullptr;
    const std::string ps = std::to_string(cfg_.listen_port);
    if (getaddrinfo(cfg_.listen_host.c_str(), ps.c_str(), &hints, &res) != 0 || !res) {
        SSL_CTX_free(ctx);
        ssl_ctx_ = nullptr;
        return false;
    }
    SockFd lfd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (lfd == kInvalidFd) {
        freeaddrinfo(res);
        SSL_CTX_free(ctx);
        ssl_ctx_ = nullptr;
        return false;
    }
    int opt = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&opt), sizeof(opt));
    if (bind(lfd, res->ai_addr, static_cast<socklen_t>(res->ai_addrlen)) != 0 || listen(lfd, 64) != 0) {
        freeaddrinfo(res);
        close_fd(lfd);
        SSL_CTX_free(ctx);
        ssl_ctx_ = nullptr;
        return false;
    }
    freeaddrinfo(res);
    listen_sock_ = static_cast<std::uintptr_t>(lfd);
    running_.store(true);

    accept_thread_ = std::thread(&TunnelManager::accept_loop, this);
    sweep_thread_ = std::thread(&TunnelManager::sweep_loop, this);
    std::cout << "[MASS Master] mTLS Tunnel Listener active on " << cfg_.listen_host << ":" << cfg_.listen_port << " (TLS 1.3)\n";
    return true;
}

void TunnelManager::stop() {
    if (!running_.exchange(false)) return;
    if (listen_sock_ != static_cast<std::uintptr_t>(~0ULL)) {
        close_fd(static_cast<SockFd>(listen_sock_));
        listen_sock_ = static_cast<std::uintptr_t>(~0ULL);
    }
    if (accept_thread_.joinable()) accept_thread_.join();
    {
        std::lock_guard<std::mutex> lk(sessions_mu_);
        for (auto& [id, s] : sessions_) {
            s->request_close();
        }
        sessions_.clear();
    }
    {
        std::lock_guard<std::mutex> wlk(workers_mu_);
        for (auto& s : all_sessions_) {
            s->request_close();
        }
    }
    if (sweep_thread_.joinable()) sweep_thread_.join();
    {
        std::unique_lock<std::mutex> wlk(workers_mu_);
        workers_cv_.wait(wlk, [this] { return active_workers_ == 0; });
        all_sessions_.clear();
    }
    if (ssl_ctx_) {
        SSL_CTX_free(static_cast<SSL_CTX*>(ssl_ctx_));
        ssl_ctx_ = nullptr;
    }
}

void TunnelManager::accept_loop() {
    const SockFd lfd = static_cast<SockFd>(listen_sock_);
    while (running_.load()) {
        PollFd pfd{};
        pfd.fd = lfd;
        pfd.events = POLLIN;
        const int pr = poll_fds(&pfd, 1, 250);
        if (pr <= 0) continue;
        SockFd cfd = accept(lfd, nullptr, nullptr);
        if (cfd == kInvalidFd) continue;
        bool allowed = false;
        {
            std::lock_guard<std::mutex> wlk(workers_mu_);
            if (active_workers_ < std::max<std::size_t>(1, cfg_.max_sessions)) {
                ++active_workers_;
                allowed = true;
            }
        }
        if (!allowed) {
            close_fd(cfd);
            continue;
        }
        std::thread(&TunnelManager::handle_client, this, static_cast<std::uintptr_t>(cfd)).detach();
    }
}

void TunnelManager::sweep_loop() {
    while (running_.load()) {
        for (int i = 0; i < 60 && running_.load(); ++i) {
            std::this_thread::sleep_for(std::chrono::seconds(1));
        }
        if (running_.load()) sweep_revoked_certs();
    }
}

void TunnelManager::sweep_revoked_certs() {
    const std::int64_t now = now_unix_sec();
    std::vector<std::pair<std::shared_ptr<ActiveSession>, std::string>> to_drop;
    {
        std::lock_guard<std::mutex> lk(sessions_mu_);
        for (auto it = sessions_.begin(); it != sessions_.end();) {
            const bool revoked = cfg_.is_cert_revoked && !it->second->cert_serial.empty() &&
                                 cfg_.is_cert_revoked(it->second->cert_serial);
            const bool stale = (cfg_.stale_timeout_sec > 0) &&
                               (now - it->second->last_pong_at.load() > cfg_.stale_timeout_sec);
            if (revoked || stale) {
                to_drop.emplace_back(it->second, revoked ? "tunnel.close_revoked" : "tunnel.close_stale");
                it = sessions_.erase(it);
            } else {
                ++it;
            }
        }
    }
    for (auto& [s, ev] : to_drop) {
        if (cfg_.on_audit_event) {
            cfg_.on_audit_event(s->node_id, ev, "serial=" + s->cert_serial);
        }
        s->request_close();
    }
}

void TunnelManager::handle_client(std::uintptr_t raw_sock) {
    struct WorkerGuard {
        TunnelManager* self;
        std::shared_ptr<ActiveSession> sess;
        ~WorkerGuard() {
            std::lock_guard<std::mutex> lk(self->workers_mu_);
            if (sess) {
                auto it = std::find(self->all_sessions_.begin(), self->all_sessions_.end(), sess);
                if (it != self->all_sessions_.end()) self->all_sessions_.erase(it);
            }
            if (self->active_workers_ > 0) --self->active_workers_;
            self->workers_cv_.notify_all();
        }
    } wguard{this, nullptr};

    SockFd fd = static_cast<SockFd>(raw_sock);
    set_sock_timeout(fd, cfg_.handshake_timeout_sec);
    std::string direct_ip = peer_ip_str(fd);
    std::string effective_ip = direct_ip;

    if (!direct_ip.empty() && is_trusted_relay_ip(direct_ip)) {
        std::array<std::uint8_t, 16> hdr_peek{};
        if (read_exact_timeout(fd, hdr_peek.data(), 16, cfg_.handshake_timeout_sec)) {
            static constexpr std::uint8_t kPv2Sig[12] = {
                0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A
            };
            if (std::memcmp(hdr_peek.data(), kPv2Sig, 12) == 0) {
                const std::uint16_t addr_len =
                    static_cast<std::uint16_t>((static_cast<std::uint16_t>(hdr_peek[14]) << 8) | hdr_peek[15]);
                if (addr_len <= 512) {
                    std::vector<std::uint8_t> full_pv2(16 + addr_len);
                    std::memcpy(full_pv2.data(), hdr_peek.data(), 16);
                    if (addr_len == 0 || read_exact_timeout(fd, full_pv2.data() + 16, addr_len, cfg_.handshake_timeout_sec)) {
                        const auto pv2 = tunnel::parse_proxy_v2_header(full_pv2.data(), full_pv2.size());
                        if (pv2.ok && !pv2.is_local && !pv2.src_ip.empty()) {
                            effective_ip = pv2.src_ip;
                        }
                    }
                }
            } else {
                close_fd(fd);
                return;
            }
        } else {
            close_fd(fd);
            return;
        }
    }

    SSL_CTX* ctx = static_cast<SSL_CTX*>(ssl_ctx_);
    if (!ctx || !running_.load()) {
        close_fd(fd);
        return;
    }
    SSL* ssl = SSL_new(ctx);
    if (!ssl) {
        close_fd(fd);
        return;
    }
    SSL_set_fd(ssl, static_cast<int>(fd));
    if (SSL_accept(ssl) != 1) {
        SSL_free(ssl);
        close_fd(fd);
        return;
    }
    X509* peer = SSL_get1_peer_certificate(ssl);
    const std::string node_id = extract_peer_cn(peer);
    const std::string serial = extract_cert_serial_hex(peer);
    if (peer) X509_free(peer);

    if (node_id.empty() || crypto::is_reserved_controller_cn(node_id)) {
        SSL_shutdown(ssl);
        SSL_free(ssl);
        close_fd(fd);
        return;
    }
    if (cfg_.is_cert_revoked && !serial.empty() && cfg_.is_cert_revoked(serial)) {
        if (cfg_.on_audit_event) cfg_.on_audit_event(node_id, "tunnel.rejected_revoked", "serial=" + serial);
        tunnel::TunnelFrame rej;
        rej.channel_type = tunnel::ChannelType::Control;
        rej.flags = tunnel::kFlagError | tunnel::kFlagStreamClose;
        const std::string msg = R"({"error":"CLOSE_REVOKED"})";
        rej.payload.assign(msg.begin(), msg.end());
        const auto enc = tunnel::encode_frame(rej);
        (void)SSL_write(ssl, enc.data(), static_cast<int>(enc.size()));
        SSL_shutdown(ssl);
        SSL_free(ssl);
        close_fd(fd);
        return;
    }

    const std::int64_t now = now_unix_sec();
    auto session = std::make_shared<ActiveSession>();
    if (!session->wake.init()) {
        SSL_shutdown(ssl);
        SSL_free(ssl);
        close_fd(fd);
        return;
    }
    session->node_id = node_id;
    session->peer_ip = effective_ip;
    session->cert_serial = serial;
    session->connected_at = now;
    session->last_pong_at.store(now);
    wguard.sess = session;
    {
        std::lock_guard<std::mutex> wlk(workers_mu_);
        all_sessions_.push_back(session);
    }

    {
        std::lock_guard<std::mutex> lk(sessions_mu_);
        auto it = sessions_.find(node_id);
        if (it != sessions_.end() && !it->second->closed.load()) {
            const auto& existing = it->second;
            const bool healthy = (now - existing->last_pong_at.load()) <= 45;
            if (existing->peer_ip != effective_ip && healthy) {
                if (cfg_.on_audit_event) {
                    cfg_.on_audit_event(
                        node_id, "tunnel.conflict_rejected",
                        "active_ip=" + existing->peer_ip + " rejected_ip=" + effective_ip);
                }
                tunnel::TunnelFrame reject_f;
                reject_f.channel_type = tunnel::ChannelType::Control;
                reject_f.flags = tunnel::kFlagError | tunnel::kFlagStreamClose;
                const std::string msg = R"({"error":"CLOSE_CONFLICT"})";
                reject_f.payload.assign(msg.begin(), msg.end());
                const auto enc = tunnel::encode_frame(reject_f);
                (void)SSL_write(ssl, enc.data(), static_cast<int>(enc.size()));
                SSL_shutdown(ssl);
                SSL_free(ssl);
                close_fd(fd);
                return;
            }
            existing->request_close();
        }
        sessions_[node_id] = session;
    }

    set_nonblocking(fd, true);
    if (cfg_.on_audit_event) {
        cfg_.on_audit_event(node_id, "tunnel.connected", "ip=" + effective_ip + " serial=" + serial);
    }

    std::vector<std::uint8_t> rx;
    rx.reserve(65536);
    std::vector<std::uint8_t> tx_active;
    std::size_t tx_active_off = 0;
    std::unordered_map<std::uint32_t, std::string> reassembly;
    std::array<std::uint8_t, 16384> chunk{};

    auto handle_complete_control = [&](std::uint16_t seq, std::uint16_t flags, const std::string& body) {
        if (flags & tunnel::kFlagAck) {
            std::shared_ptr<PendingRpc> pr;
            {
                std::lock_guard<std::mutex> plk(session->pending_mu);
                auto pit = session->pending.find(seq);
                if (pit != session->pending.end()) {
                    pr = pit->second;
                    session->pending.erase(pit);
                }
            }
            if (pr) {
                const auto j = nlohmann::json::parse(body, nullptr, false);
                std::lock_guard<std::mutex> rlk(pr->mu);
                if (j.is_object()) {
                    pr->resp.status = j.value("status", 200);
                    pr->resp.body = j.value("body", "");
                    pr->resp.content_type = j.value("content_type", "application/json");
                    if (j.contains("headers") && j["headers"].is_object()) {
                        for (auto it = j["headers"].begin(); it != j["headers"].end(); ++it) {
                            if (it.value().is_string()) pr->resp.headers[it.key()] = it.value().get<std::string>();
                        }
                    }
                    pr->resp.ok = (pr->resp.status >= 200 && pr->resp.status < 300);
                } else {
                    pr->resp.ok = false;
                    pr->resp.status = 502;
                    pr->resp.error = "Malformed tunnel RPC response";
                }
                pr->done = true;
                pr->cv.notify_all();
            }
        } else if (body == "PING") {
            tunnel::TunnelFrame pong;
            pong.channel_type = tunnel::ChannelType::Control;
            pong.seq = seq;
            const std::string p = "PONG";
            pong.payload.assign(p.begin(), p.end());
            session->enqueue_frames({tunnel::encode_frame(pong)});
        } else if (!body.empty() && body.front() == '{') {
            const auto j = nlohmann::json::parse(body, nullptr, false);
            if (j.is_object() && j.contains("event") && j["event"].is_string() && cfg_.on_node_event) {
                const std::string ev = j["event"].get<std::string>();
                const nlohmann::json pl = j.contains("payload") ? j["payload"] : nlohmann::json::object();
                const nlohmann::json resp = cfg_.on_node_event(node_id, ev, pl, effective_ip);
                if (seq != 0) {
                    const nlohmann::json ack_j = {{"status", 200}, {"body", resp.dump()}};
                    auto ack_frames = encode_chunked_control(seq, 0, tunnel::kFlagAck, ack_j.dump());
                    session->enqueue_frames(std::move(ack_frames));
                }
            }
        }
    };

    bool ssl_want_read_for_write = false;
    bool ssl_want_write_for_read = false;

    while (running_.load()) {
        if (tx_active_off >= tx_active.size()) {
            std::lock_guard<std::mutex> lk(session->tx_mu);
            tx_active.clear();
            tx_active_off = 0;
            if (!session->tx_queue.empty()) {
                tx_active = std::move(session->tx_queue.front());
                session->tx_queue.pop_front();
                session->tx_queued_bytes = session->tx_queued_bytes >= tx_active.size()
                    ? session->tx_queued_bytes - tx_active.size() : 0;
            } else if (session->closed.load() || session->tx_want_close) {
                break;
            }
        }
        if (session->closed.load() && tx_active_off >= tx_active.size()) break;

        PollFd fds[2]{};
        fds[0].fd = fd;
        fds[0].events = POLLIN;
        if (tx_active_off < tx_active.size() || ssl_want_write_for_read) {
            fds[0].events |= POLLOUT;
        }
        if (ssl_want_read_for_write) {
            fds[0].events |= POLLIN;
        }
        fds[1].fd = session->wake.read_fd;
        fds[1].events = POLLIN;

        const int pr = poll_fds(fds, 2, 500);
        if (pr < 0) break;
        if (fds[1].revents & POLLIN) {
            session->wake.drain();
        }
        if (fds[0].revents & (POLLERR | POLLNVAL)) break;

        if (tx_active_off < tx_active.size()) {
            const int to_write = static_cast<int>(std::min<std::size_t>(tx_active.size() - tx_active_off, 32768));
            const int w = SSL_write(ssl, tx_active.data() + tx_active_off, to_write);
            if (w > 0) {
                tx_active_off += static_cast<std::size_t>(w);
                ssl_want_read_for_write = false;
            } else {
                const int err = SSL_get_error(ssl, w);
                if (err == SSL_ERROR_WANT_WRITE) {
                    ssl_want_read_for_write = false;
                } else if (err == SSL_ERROR_WANT_READ) {
                    ssl_want_read_for_write = true;
                } else {
                    break;
                }
            }
        }

        if ((fds[0].revents & (POLLIN | POLLHUP)) || SSL_pending(ssl) > 0 || ssl_want_write_for_read) {
            bool fatal_read = false;
            for (;;) {
                const int n = SSL_read(ssl, chunk.data(), static_cast<int>(chunk.size()));
                if (n > 0) {
                    ssl_want_write_for_read = false;
                    rx.insert(rx.end(), chunk.begin(), chunk.begin() + n);
                    if (rx.size() > tunnel::kNodeBufferCapBytes) {
                        fatal_read = true;
                        break;
                    }
                    continue;
                }
                const int err = SSL_get_error(ssl, n);
                if (err == SSL_ERROR_WANT_READ) {
                    ssl_want_write_for_read = false;
                    break;
                }
                if (err == SSL_ERROR_WANT_WRITE) {
                    ssl_want_write_for_read = true;
                    break;
                }
                fatal_read = true;
                break;
            }
            if (fatal_read) break;

            bool bad_frame = false;
            while (!rx.empty()) {
                auto dec = tunnel::decode_frame(rx.data(), rx.size());
                if (dec.need_more_data) break;
                if (!dec.ok) {
                    bad_frame = true;
                    break;
                }
                rx.erase(rx.begin(), rx.begin() + static_cast<std::ptrdiff_t>(dec.consumed_bytes));
                session->last_pong_at.store(now_unix_sec());

                if (dec.frame.channel_type == tunnel::ChannelType::WindowUpdate) {
                    continue;
                }
                if (dec.frame.channel_type == tunnel::ChannelType::Control) {
                    const std::string part(dec.frame.payload.begin(), dec.frame.payload.end());
                    const bool is_open = (dec.frame.flags & tunnel::kFlagStreamOpen) != 0;
                    const bool is_close = (dec.frame.flags & tunnel::kFlagStreamClose) != 0;
                    if (!is_open && !is_close && dec.frame.stream_id == 0) {
                        handle_complete_control(dec.frame.seq, dec.frame.flags, part);
                    } else if (is_open && is_close) {
                        handle_complete_control(dec.frame.seq, dec.frame.flags, part);
                    } else {
                        auto& buf = reassembly[dec.frame.stream_id];
                        if (is_open) buf.clear();
                        if (buf.size() + part.size() > kMaxTunnelRpcBytes) {
                            bad_frame = true;
                            break;
                        }
                        buf.append(part);
                        if (!part.empty()) {
                            session->enqueue_frames({build_window_update(dec.frame.stream_id, static_cast<std::uint32_t>(part.size()))});
                        }
                        if (is_close) {
                            std::string full = std::move(buf);
                            reassembly.erase(dec.frame.stream_id);
                            handle_complete_control(dec.frame.seq, dec.frame.flags, full);
                        }
                    }
                }
            }
            if (bad_frame) break;
        }
    }

    {
        std::lock_guard<std::mutex> lk(sessions_mu_);
        auto it = sessions_.find(node_id);
        if (it != sessions_.end() && it->second == session) {
            sessions_.erase(it);
        }
    }
    session->request_close();
    SSL_shutdown(ssl);
    SSL_free(ssl);
    close_fd(fd);
    if (cfg_.on_audit_event) {
        cfg_.on_audit_event(node_id, "tunnel.disconnected", "ip=" + effective_ip);
    }
}

bool TunnelManager::is_node_connected(const std::string& node_id) const {
    std::lock_guard<std::mutex> lk(sessions_mu_);
    auto it = sessions_.find(node_id);
    return it != sessions_.end() && !it->second->closed.load();
}

std::vector<TunnelSessionInfo> TunnelManager::list_sessions() const {
    std::vector<TunnelSessionInfo> out;
    std::lock_guard<std::mutex> lk(sessions_mu_);
    for (const auto& [id, s] : sessions_) {
        if (s->closed.load()) continue;
        out.push_back(TunnelSessionInfo{
            s->node_id, s->peer_ip, s->cert_serial, s->connected_at, s->last_pong_at.load()});
    }
    return out;
}

bool TunnelManager::disconnect_node(const std::string& node_id, const std::string& reason) {
    std::shared_ptr<ActiveSession> target;
    {
        std::lock_guard<std::mutex> lk(sessions_mu_);
        auto it = sessions_.find(node_id);
        if (it == sessions_.end()) return false;
        target = it->second;
        sessions_.erase(it);
    }
    if (cfg_.on_audit_event) cfg_.on_audit_event(node_id, "tunnel.disconnected", reason);
    target->request_close();
    return true;
}

TunnelRpcResponse TunnelManager::send_rpc(
    const std::string& node_id,
    const std::string& method,
    const std::string& path,
    const std::string& body,
    int timeout_ms,
    const std::map<std::string, std::string>& headers) {
    std::shared_ptr<ActiveSession> session;
    {
        std::lock_guard<std::mutex> lk(sessions_mu_);
        auto it = sessions_.find(node_id);
        if (it == sessions_.end() || it->second->closed.load()) {
            return {false, 404, "", "application/json", {}, "Node not connected over tunnel"};
        }
        session = it->second;
    }

    nlohmann::json hdr_j = nlohmann::json::object();
    for (const auto& [k, v] : headers) hdr_j[k] = v;
    const nlohmann::json req_json = {
        {"method", method},
        {"path", path},
        {"body", body},
        {"headers", std::move(hdr_j)}
    };
    const std::string wire = req_json.dump();
    if (wire.size() > kMaxTunnelRpcBytes) {
        return {false, 413, "", "application/json", {}, "Tunneled control RPC exceeds 8 MB limit"};
    }

    std::uint16_t seq = next_seq_.fetch_add(1);
    if (seq == 0) seq = next_seq_.fetch_add(1);
    const std::uint32_t stream_id = next_stream_id_.fetch_add(1);

    auto pr = std::make_shared<PendingRpc>();
    {
        std::lock_guard<std::mutex> plk(session->pending_mu);
        session->pending[seq] = pr;
    }

    auto frames = encode_chunked_control(seq, stream_id, tunnel::kFlagNone, wire);
    if (!session->enqueue_frames(std::move(frames))) {
        std::lock_guard<std::mutex> plk(session->pending_mu);
        session->pending.erase(seq);
        return {false, 502, "", "application/json", {}, "Failed queuing frame to tunnel"};
    }

    std::unique_lock<std::mutex> rlk(pr->mu);
    const bool ok_wait = pr->cv.wait_for(
        rlk, std::chrono::milliseconds(std::clamp(timeout_ms, 500, 60000)),
        [&]() { return pr->done; });
    if (!ok_wait) {
        std::lock_guard<std::mutex> plk(session->pending_mu);
        session->pending.erase(seq);
        return {false, 504, "", "application/json", {}, "Tunnel RPC timed out"};
    }
    return pr->resp;
}

}
