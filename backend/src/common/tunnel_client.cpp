#include "mass/tunnel_client.hpp"

#include "mass/crypto.hpp"

#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <iostream>
#include <queue>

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

namespace mass::tunnel {
namespace {

inline constexpr std::size_t kMaxClientRpcBytes = 8 * 1024 * 1024;

std::vector<std::vector<std::uint8_t>> encode_chunked_control(
    std::uint16_t seq,
    std::uint32_t stream_id,
    std::uint16_t base_flags,
    const std::string& payload) {
    std::vector<std::vector<std::uint8_t>> frames;
    if (payload.empty()) {
        TunnelFrame f;
        f.channel_type = ChannelType::Control;
        f.flags = static_cast<std::uint16_t>(base_flags | kFlagStreamOpen | kFlagStreamClose);
        f.stream_id = stream_id;
        f.seq = seq;
        frames.push_back(encode_frame(f));
        return frames;
    }
    const std::size_t chunk_max = std::min<std::size_t>(kMaxControlPayloadBytes, 48 * 1024);
    std::size_t off = 0;
    bool first = true;
    while (off < payload.size()) {
        const std::size_t n = std::min(chunk_max, payload.size() - off);
        const bool last = (off + n == payload.size());
        TunnelFrame f;
        f.channel_type = ChannelType::Control;
        std::uint16_t fl = base_flags;
        if (first) fl |= kFlagStreamOpen;
        if (last) fl |= kFlagStreamClose;
        f.flags = fl;
        f.stream_id = stream_id;
        f.seq = seq;
        f.payload.assign(payload.begin() + static_cast<std::ptrdiff_t>(off),
                         payload.begin() + static_cast<std::ptrdiff_t>(off + n));
        frames.push_back(encode_frame(f));
        off += n;
        first = false;
    }
    return frames;
}

std::vector<std::uint8_t> build_window_update(std::uint32_t stream_id, std::uint32_t delta) {
    TunnelFrame wf;
    wf.channel_type = ChannelType::WindowUpdate;
    wf.stream_id = stream_id;
    wf.payload = {
        static_cast<std::uint8_t>((delta >> 24) & 0xFFU),
        static_cast<std::uint8_t>((delta >> 16) & 0xFFU),
        static_cast<std::uint8_t>((delta >> 8) & 0xFFU),
        static_cast<std::uint8_t>(delta & 0xFFU)
    };
    return encode_frame(wf);
}

SockFd connect_tcp_timeout(const std::string& host, int port, int timeout_sec) {
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    const std::string ps = std::to_string(port);
    if (getaddrinfo(host.c_str(), ps.c_str(), &hints, &res) != 0 || !res) return kInvalidFd;
    SockFd fd = kInvalidFd;
    const int wait_ms = std::clamp(timeout_sec, 1, 15) * 1000;
    for (addrinfo* p = res; p != nullptr; p = p->ai_next) {
        fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd == kInvalidFd) continue;
        set_nonblocking(fd, true);
        const int rc = connect(fd, p->ai_addr, static_cast<socklen_t>(p->ai_addrlen));
        bool ok = (rc == 0);
        if (!ok) {
#ifdef _WIN32
            const bool inp = (WSAGetLastError() == WSAEWOULDBLOCK || WSAGetLastError() == WSAEINPROGRESS);
#else
            const bool inp = (errno == EINPROGRESS);
#endif
            if (inp) {
                PollFd pfd{};
                pfd.fd = fd;
                pfd.events = POLLOUT;
                if (poll_fds(&pfd, 1, wait_ms) > 0 && (pfd.revents & POLLOUT)) {
                    int so_err = 0;
                    socklen_t elen = sizeof(so_err);
                    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&so_err), &elen) == 0 && so_err == 0) {
                        ok = true;
                    }
                }
            }
        }
        if (ok) break;
        close_fd(fd);
        fd = kInvalidFd;
    }
    freeaddrinfo(res);
    return fd;
}

class BoundedRpcPool {
public:
    explicit BoundedRpcPool(std::size_t n = 4) {
        for (std::size_t i = 0; i < n; ++i) {
            workers_.emplace_back([this] { worker_loop(); });
        }
    }
    ~BoundedRpcPool() {
        {
            std::lock_guard<std::mutex> lk(mu_);
            stop_ = true;
        }
        cv_.notify_all();
        for (auto& t : workers_) {
            if (t.joinable()) t.join();
        }
    }
    void submit(std::function<void()> fn) {
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (stop_ || jobs_.size() >= 64) return;
            jobs_.push(std::move(fn));
        }
        cv_.notify_one();
    }
private:
    void worker_loop() {
        for (;;) {
            std::function<void()> job;
            {
                std::unique_lock<std::mutex> lk(mu_);
                cv_.wait(lk, [this] { return stop_ || !jobs_.empty(); });
                if (stop_ && jobs_.empty()) return;
                job = std::move(jobs_.front());
                jobs_.pop();
            }
            if (job) job();
        }
    }
    std::mutex mu_;
    std::condition_variable cv_;
    bool stop_ = false;
    std::queue<std::function<void()>> jobs_;
    std::vector<std::thread> workers_;
};

}

struct TunnelClient::WakeState {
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

    ~WakeState() {
        close_fd(read_fd);
        close_fd(write_fd);
    }
};

TunnelClient::TunnelClient(TunnelClientConfig cfg) : cfg_(std::move(cfg)) {
    wake_ = new WakeState();
    wake_->init();
}

TunnelClient::~TunnelClient() {
    stop();
    delete wake_;
    wake_ = nullptr;
}

void TunnelClient::start() {
    if (running_.exchange(true)) return;
    revoked_.store(false);
    io_thread_ = std::thread(&TunnelClient::run_loop, this);
}

void TunnelClient::stop() {
    if (!running_.exchange(false)) return;
    if (wake_) wake_->wake();
    {
        std::lock_guard<std::mutex> lk(ack_mu_);
        for (auto& [k, v] : ack_done_) v = true;
    }
    ack_cv_.notify_all();
    if (io_thread_.joinable()) io_thread_.join();
    connected_.store(false);
}

void TunnelClient::enqueue_frames(std::vector<std::vector<std::uint8_t>> frames) {
    std::size_t add = 0;
    for (const auto& f : frames) add += f.size();
    {
        std::lock_guard<std::mutex> lk(tx_mu_);
        if (tx_bytes_ + add > kMaxClientRpcBytes * 2) return;
        for (auto& f : frames) {
            tx_bytes_ += f.size();
            tx_queue_.push_back(std::move(f));
        }
    }
    if (wake_) wake_->wake();
}

bool TunnelClient::send_node_event(const std::string& event_type, const nlohmann::json& payload, bool wait_ack, int timeout_ms) {
    if (!connected_.load()) return false;
    std::uint16_t seq = 0;
    if (wait_ack) {
        seq = next_seq_.fetch_add(1);
        if (seq == 0) seq = next_seq_.fetch_add(1);
        std::lock_guard<std::mutex> lk(ack_mu_);
        ack_done_[seq] = false;
    }
    const nlohmann::json msg = {{"event", event_type}, {"payload", payload}};
    const std::uint32_t sid = next_stream_id_.fetch_add(1);
    enqueue_frames(encode_chunked_control(seq, sid, kFlagNone, msg.dump()));
    if (!wait_ack) return true;
    std::unique_lock<std::mutex> lk(ack_mu_);
    const bool ok = ack_cv_.wait_for(lk, std::chrono::milliseconds(std::clamp(timeout_ms, 500, 30000)),
                                     [&] { return ack_done_[seq]; });
    ack_done_.erase(seq);
    return ok && connected_.load();
}

void TunnelClient::run_loop() {
    int backoff_sec = 1;
    BoundedRpcPool rpc_pool(4);

    while (running_.load() && !revoked_.load()) {
        SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
        if (!ctx) {
            std::this_thread::sleep_for(std::chrono::seconds(2));
            continue;
        }
        SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
        SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
        if (SSL_CTX_load_verify_locations(ctx, cfg_.ca_cert_path.c_str(), nullptr) != 1 ||
            SSL_CTX_use_certificate_chain_file(ctx, cfg_.client_cert_path.c_str()) != 1 ||
            SSL_CTX_use_PrivateKey_file(ctx, cfg_.client_key_path.c_str(), SSL_FILETYPE_PEM) != 1 ||
            SSL_CTX_check_private_key(ctx) != 1) {
            SSL_CTX_free(ctx);
            if (cfg_.on_state_change) cfg_.on_state_change(false, "tls_config_error");
            for (int i = 0; i < backoff_sec * 4 && running_.load(); ++i) {
                std::this_thread::sleep_for(std::chrono::milliseconds(250));
            }
            backoff_sec = std::min(backoff_sec * 2, 30);
            continue;
        }
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);

        SockFd fd = connect_tcp_timeout(cfg_.host, cfg_.port, 5);
        if (fd == kInvalidFd) {
            SSL_CTX_free(ctx);
            if (cfg_.on_state_change) cfg_.on_state_change(false, "connect_failed");
            for (int i = 0; i < backoff_sec * 4 && running_.load(); ++i) {
                std::this_thread::sleep_for(std::chrono::milliseconds(250));
            }
            backoff_sec = std::min(backoff_sec * 2, 30);
            continue;
        }

        SSL* ssl = SSL_new(ctx);
        if (!ssl) {
            close_fd(fd);
            SSL_CTX_free(ctx);
            continue;
        }
        const std::string sni = cfg_.sni_hostname.empty() ? cfg_.host : cfg_.sni_hostname;
        if (!sni.empty()) SSL_set_tlsext_host_name(ssl, sni.c_str());
        SSL_set_fd(ssl, static_cast<int>(fd));

        set_nonblocking(fd, false);
        bool hs_ok = (SSL_connect(ssl) == 1 && SSL_get_verify_result(ssl) == X509_V_OK);
        std::string controller_cn;
        if (hs_ok) {
            controller_cn = crypto::extract_peer_cert_cn(ssl);
            hs_ok = !controller_cn.empty() &&
                    std::find(cfg_.allowed_controller_cns.begin(), cfg_.allowed_controller_cns.end(), controller_cn) !=
                    cfg_.allowed_controller_cns.end();
        }
        if (!hs_ok) {
            SSL_free(ssl);
            close_fd(fd);
            SSL_CTX_free(ctx);
            if (cfg_.on_state_change) cfg_.on_state_change(false, "mtls_verify_failed");
            for (int i = 0; i < backoff_sec * 4 && running_.load(); ++i) {
                std::this_thread::sleep_for(std::chrono::milliseconds(250));
            }
            backoff_sec = std::min(backoff_sec * 2, 30);
            continue;
        }

        set_nonblocking(fd, true);
        {
            std::lock_guard<std::mutex> lk(tx_mu_);
            tx_queue_.clear();
            tx_bytes_ = 0;
        }
        connected_.store(true);
        backoff_sec = 1;
        if (cfg_.on_state_change) cfg_.on_state_change(true, "connected");

        auto last_rx = std::chrono::steady_clock::now();
        auto last_ping = std::chrono::steady_clock::now();
        std::vector<std::uint8_t> rx;
        rx.reserve(65536);
        std::vector<std::uint8_t> tx_active;
        std::size_t tx_active_off = 0;
        std::unordered_map<std::uint32_t, std::string> reassembly;
        std::array<std::uint8_t, 16384> chunk{};
        bool ssl_want_read_for_write = false;
        bool ssl_want_write_for_read = false;

        auto dispatch_control = [&](std::uint16_t seq, std::uint16_t flags, const std::string& body) {
            if (flags & kFlagError) {
                if (body.find("CLOSE_REVOKED") != std::string::npos) {
                    revoked_.store(true);
                    if (cfg_.on_state_change) cfg_.on_state_change(false, "revoked");
                } else if (body.find("CLOSE_CONFLICT") != std::string::npos) {
                    if (cfg_.on_state_change) cfg_.on_state_change(false, "conflict");
                }
                return;
            }
            if (flags & kFlagAck) {
                std::lock_guard<std::mutex> lk(ack_mu_);
                auto it = ack_done_.find(seq);
                if (it != ack_done_.end()) {
                    it->second = true;
                    ack_cv_.notify_all();
                }
                return;
            }
            if (body == "PONG") return;
            if (body == "PING") {
                TunnelFrame pong;
                pong.channel_type = ChannelType::Control;
                pong.seq = seq;
                const std::string p = "PONG";
                pong.payload.assign(p.begin(), p.end());
                enqueue_frames({encode_frame(pong)});
                return;
            }
            if (!cfg_.on_rpc) return;
            const auto j = nlohmann::json::parse(body, nullptr, false);
            if (!j.is_object() || !j.contains("method") || !j.contains("path")) return;
            TunnelRpcRequest req;
            req.method = j.value("method", "GET");
            req.path = j.value("path", "/");
            req.body = j.value("body", "");
            req.controller_cn = controller_cn;
            if (j.contains("headers") && j["headers"].is_object()) {
                for (auto it = j["headers"].begin(); it != j["headers"].end(); ++it) {
                    if (it.value().is_string()) req.headers[it.key()] = it.value().get<std::string>();
                }
            }
            rpc_pool.submit([this, seq, req = std::move(req)]() {
                TunnelRpcReply rep;
                try {
                    rep = cfg_.on_rpc(req);
                } catch (...) {
                    rep.status = 500;
                    rep.body = R"({"error":"Internal RPC handler exception"})";
                }
                nlohmann::json hdrs = nlohmann::json::object();
                for (const auto& [k, v] : rep.headers) hdrs[k] = v;
                const nlohmann::json out = {
                    {"status", rep.status},
                    {"body", rep.body},
                    {"content_type", rep.content_type},
                    {"headers", std::move(hdrs)}
                };
                const std::uint32_t rsid = next_stream_id_.fetch_add(1);
                enqueue_frames(encode_chunked_control(seq, rsid, kFlagAck, out.dump()));
            });
        };

        while (running_.load() && !revoked_.load()) {
            const auto now = std::chrono::steady_clock::now();
            if (now - last_ping >= std::chrono::seconds(std::max(5, cfg_.heartbeat_interval_sec))) {
                last_ping = now;
                TunnelFrame pf;
                pf.channel_type = ChannelType::Control;
                pf.seq = next_seq_.fetch_add(1);
                const std::string p = "PING";
                pf.payload.assign(p.begin(), p.end());
                enqueue_frames({encode_frame(pf)});
            }
            if (now - last_rx >= std::chrono::seconds(std::max(15, cfg_.dead_peer_timeout_sec))) {
                break;
            }

            if (tx_active_off >= tx_active.size()) {
                std::lock_guard<std::mutex> lk(tx_mu_);
                tx_active.clear();
                tx_active_off = 0;
                if (!tx_queue_.empty()) {
                    tx_active = std::move(tx_queue_.front());
                    tx_queue_.erase(tx_queue_.begin());
                    tx_bytes_ = tx_bytes_ >= tx_active.size() ? tx_bytes_ - tx_active.size() : 0;
                }
            }

            PollFd fds[2]{};
            fds[0].fd = fd;
            fds[0].events = POLLIN;
            if (tx_active_off < tx_active.size() || ssl_want_write_for_read) fds[0].events |= POLLOUT;
            if (ssl_want_read_for_write) fds[0].events |= POLLIN;
            fds[1].fd = wake_ ? wake_->read_fd : kInvalidFd;
            fds[1].events = POLLIN;
#ifdef _WIN32
            const ULONG nfds = (wake_ && wake_->read_fd != kInvalidFd) ? 2UL : 1UL;
#else
            const nfds_t nfds = (wake_ && wake_->read_fd != kInvalidFd) ? 2 : 1;
#endif
            const int pr = poll_fds(fds, nfds, 250);
            if (pr < 0) break;
            if (nfds == 2 && (fds[1].revents & POLLIN)) wake_->drain();
            if (fds[0].revents & (POLLERR | POLLNVAL)) break;

            if (tx_active_off < tx_active.size()) {
                const int to_write = static_cast<int>(std::min<std::size_t>(tx_active.size() - tx_active_off, 32768));
                const int w = SSL_write(ssl, tx_active.data() + tx_active_off, to_write);
                if (w > 0) {
                    tx_active_off += static_cast<std::size_t>(w);
                    ssl_want_read_for_write = false;
                } else {
                    const int err = SSL_get_error(ssl, w);
                    if (err == SSL_ERROR_WANT_WRITE) ssl_want_read_for_write = false;
                    else if (err == SSL_ERROR_WANT_READ) ssl_want_read_for_write = true;
                    else break;
                }
            }

            if ((fds[0].revents & (POLLIN | POLLHUP)) || SSL_pending(ssl) > 0 || ssl_want_write_for_read) {
                bool fatal_read = false;
                for (;;) {
                    const int n = SSL_read(ssl, chunk.data(), static_cast<int>(chunk.size()));
                    if (n > 0) {
                        ssl_want_write_for_read = false;
                        last_rx = std::chrono::steady_clock::now();
                        rx.insert(rx.end(), chunk.begin(), chunk.begin() + n);
                        if (rx.size() > kNodeBufferCapBytes) {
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
                    auto dec = decode_frame(rx.data(), rx.size());
                    if (dec.need_more_data) break;
                    if (!dec.ok) {
                        bad_frame = true;
                        break;
                    }
                    rx.erase(rx.begin(), rx.begin() + static_cast<std::ptrdiff_t>(dec.consumed_bytes));
                    if (dec.frame.channel_type == ChannelType::WindowUpdate) continue;
                    if (dec.frame.channel_type == ChannelType::Control) {
                        const std::string part(dec.frame.payload.begin(), dec.frame.payload.end());
                        const bool is_open = (dec.frame.flags & kFlagStreamOpen) != 0;
                        const bool is_close = (dec.frame.flags & kFlagStreamClose) != 0;
                        if (dec.frame.flags & kFlagError) {
                            dispatch_control(dec.frame.seq, dec.frame.flags, part);
                            bad_frame = true;
                            break;
                        }
                        if ((!is_open && !is_close && dec.frame.stream_id == 0) || (is_open && is_close)) {
                            dispatch_control(dec.frame.seq, dec.frame.flags, part);
                        } else {
                            auto& buf = reassembly[dec.frame.stream_id];
                            if (is_open) buf.clear();
                            if (buf.size() + part.size() > kMaxClientRpcBytes) {
                                bad_frame = true;
                                break;
                            }
                            buf.append(part);
                            if (!part.empty()) {
                                enqueue_frames({build_window_update(dec.frame.stream_id, static_cast<std::uint32_t>(part.size()))});
                            }
                            if (is_close) {
                                std::string full = std::move(buf);
                                reassembly.erase(dec.frame.stream_id);
                                dispatch_control(dec.frame.seq, dec.frame.flags, full);
                            }
                        }
                    }
                }
                if (bad_frame) break;
            }
        }

        connected_.store(false);
        {
            std::lock_guard<std::mutex> lk(ack_mu_);
            for (auto& [k, v] : ack_done_) v = true;
        }
        ack_cv_.notify_all();
        SSL_shutdown(ssl);
        SSL_free(ssl);
        close_fd(fd);
        SSL_CTX_free(ctx);

        if (running_.load() && !revoked_.load()) {
            if (cfg_.on_state_change) cfg_.on_state_change(false, "disconnected");
            for (int i = 0; i < backoff_sec * 4 && running_.load(); ++i) {
                std::this_thread::sleep_for(std::chrono::milliseconds(250));
            }
            backoff_sec = std::min(backoff_sec * 2, 30);
        }
    }
    connected_.store(false);
}

}
