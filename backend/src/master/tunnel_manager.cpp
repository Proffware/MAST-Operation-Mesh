#include "mass/tunnel_manager.hpp"

#include "mass/crypto.hpp"

#include <openssl/bn.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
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
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
using SockFd = int;
inline constexpr SockFd kInvalidFd = -1;
inline void close_fd(SockFd s) { if (s >= 0) close(s); }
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

bool ssl_write_all(SSL* ssl, std::mutex& write_mu, const std::vector<std::uint8_t>& bytes) {
    std::lock_guard<std::mutex> lk(write_mu);
    std::size_t off = 0;
    while (off < bytes.size()) {
        const int chunk = static_cast<int>(std::min<std::size_t>(bytes.size() - off, 32768));
        const int w = SSL_write(ssl, bytes.data() + off, chunk);
        if (w <= 0) return false;
        off += static_cast<std::size_t>(w);
    }
    return true;
}

} // namespace

struct TunnelManager::ActiveSession {
    std::string node_id;
    std::string peer_ip;
    std::string cert_serial;
    std::int64_t connected_at = 0;
    std::atomic<std::int64_t> last_pong_at{0};
    std::atomic<bool> closed{false};
    SockFd fd = kInvalidFd;
    SSL* ssl = nullptr;
    std::mutex write_mu;
    std::mutex pending_mu;
    std::unordered_map<std::uint16_t, std::shared_ptr<PendingRpc>> pending;

    void close_socket() {
        closed.store(true);
        if (fd != kInvalidFd) {
#ifdef _WIN32
            shutdown(fd, SD_BOTH);
#else
            shutdown(fd, SHUT_RDWR);
#endif
        }
        std::lock_guard<std::mutex> lk(pending_mu);
        for (auto& [seq, pr] : pending) {
            std::lock_guard<std::mutex> plk(pr->mu);
            pr->resp = {false, 502, "", "Tunnel closed"};
            pr->done = true;
            pr->cv.notify_all();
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
    {
        std::lock_guard<std::mutex> lk(sessions_mu_);
        for (auto& [id, s] : sessions_) {
            s->close_socket();
        }
        sessions_.clear();
    }
    if (accept_thread_.joinable()) accept_thread_.join();
    if (sweep_thread_.joinable()) sweep_thread_.join();
    if (ssl_ctx_) {
        SSL_CTX_free(static_cast<SSL_CTX*>(ssl_ctx_));
        ssl_ctx_ = nullptr;
    }
}

void TunnelManager::accept_loop() {
    const SockFd lfd = static_cast<SockFd>(listen_sock_);
    while (running_.load()) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(lfd, &rfds);
        timeval tv{1, 0};
        const int sel = select(static_cast<int>(lfd) + 1, &rfds, nullptr, nullptr, &tv);
        if (sel <= 0) continue;
        SockFd cfd = accept(lfd, nullptr, nullptr);
        if (cfd == kInvalidFd) continue;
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
    if (!cfg_.is_cert_revoked) return;
    std::vector<std::shared_ptr<ActiveSession>> to_drop;
    {
        std::lock_guard<std::mutex> lk(sessions_mu_);
        for (auto it = sessions_.begin(); it != sessions_.end();) {
            if (!it->second->cert_serial.empty() && cfg_.is_cert_revoked(it->second->cert_serial)) {
                to_drop.push_back(it->second);
                it = sessions_.erase(it);
            } else {
                ++it;
            }
        }
    }
    for (auto& s : to_drop) {
        if (cfg_.on_audit_event) {
            cfg_.on_audit_event(s->node_id, "tunnel.close_revoked", "serial=" + s->cert_serial);
        }
        s->close_socket();
    }
}

void TunnelManager::handle_client(std::uintptr_t raw_sock) {
    SockFd fd = static_cast<SockFd>(raw_sock);
    std::string direct_ip = peer_ip_str(fd);
    std::string effective_ip = direct_ip;

    if (!direct_ip.empty() && is_trusted_relay_ip(direct_ip)) {
        std::array<std::uint8_t, 128> peek_buf{};
        const int peeked = static_cast<int>(recv(fd, reinterpret_cast<char*>(peek_buf.data()),
                                                 static_cast<int>(peek_buf.size()), MSG_PEEK));
        if (peeked >= 16) {
            const auto pv2 = tunnel::parse_proxy_v2_header(peek_buf.data(), static_cast<std::size_t>(peeked));
            if (pv2.ok && pv2.header_len > 0) {
                std::vector<std::uint8_t> drain(pv2.header_len);
                (void)recv(fd, reinterpret_cast<char*>(drain.data()), static_cast<int>(drain.size()), 0);
                if (!pv2.is_local && !pv2.src_ip.empty()) {
                    effective_ip = pv2.src_ip; // Informational only (never used for auth/RBAC)
                }
            }
        }
    }

    SSL_CTX* ctx = static_cast<SSL_CTX*>(ssl_ctx_);
    if (!ctx) {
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
    X509* peer = SSL_get_peer_certificate(ssl);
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
        SSL_shutdown(ssl);
        SSL_free(ssl);
        close_fd(fd);
        return;
    }

    const std::int64_t now = now_unix_sec();
    auto session = std::make_shared<ActiveSession>();
    session->node_id = node_id;
    session->peer_ip = effective_ip;
    session->cert_serial = serial;
    session->connected_at = now;
    session->last_pong_at.store(now);
    session->fd = fd;
    session->ssl = ssl;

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
                (void)ssl_write_all(ssl, session->write_mu, tunnel::encode_frame(reject_f));
                SSL_shutdown(ssl);
                SSL_free(ssl);
                close_fd(fd);
                return;
            }
            existing->close_socket();
        }
        sessions_[node_id] = session;
    }

    if (cfg_.on_audit_event) {
        cfg_.on_audit_event(node_id, "tunnel.connected", "ip=" + effective_ip + " serial=" + serial);
    }

    std::vector<std::uint8_t> rx;
    rx.reserve(65536);
    std::array<std::uint8_t, 16384> chunk{};
    while (running_.load() && !session->closed.load()) {
        const int n = SSL_read(ssl, chunk.data(), static_cast<int>(chunk.size()));
        if (n <= 0) break;
        rx.insert(rx.end(), chunk.begin(), chunk.begin() + n);
        if (rx.size() > tunnel::kNodeBufferCapBytes) break;

        while (!rx.empty()) {
            auto dec = tunnel::decode_frame(rx.data(), rx.size());
            if (dec.need_more_data) break;
            if (!dec.ok) {
                session->close_socket();
                break;
            }
            rx.erase(rx.begin(), rx.begin() + static_cast<std::ptrdiff_t>(dec.consumed_bytes));
            session->last_pong_at.store(now_unix_sec());

            if (dec.frame.channel_type == tunnel::ChannelType::Control) {
                const std::string body(dec.frame.payload.begin(), dec.frame.payload.end());
                if (dec.frame.flags & tunnel::kFlagAck) {
                    std::shared_ptr<PendingRpc> pr;
                    {
                        std::lock_guard<std::mutex> plk(session->pending_mu);
                        auto pit = session->pending.find(dec.frame.seq);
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
                    pong.seq = dec.frame.seq;
                    const std::string p = "PONG";
                    pong.payload.assign(p.begin(), p.end());
                    if (!ssl_write_all(ssl, session->write_mu, tunnel::encode_frame(pong))) {
                        session->close_socket();
                        break;
                    }
                }
            }
        }
    }

    {
        std::lock_guard<std::mutex> lk(sessions_mu_);
        auto it = sessions_.find(node_id);
        if (it != sessions_.end() && it->second == session) {
            sessions_.erase(it);
        }
    }
    session->close_socket();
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
    target->close_socket();
    return true;
}

TunnelRpcResponse TunnelManager::send_rpc(
    const std::string& node_id,
    const std::string& method,
    const std::string& path,
    const std::string& body,
    int timeout_ms) {
    std::shared_ptr<ActiveSession> session;
    {
        std::lock_guard<std::mutex> lk(sessions_mu_);
        auto it = sessions_.find(node_id);
        if (it == sessions_.end() || it->second->closed.load()) {
            return {false, 404, "", "Node not connected over tunnel"};
        }
        session = it->second;
    }

    const nlohmann::json req_json = {
        {"method", method},
        {"path", path},
        {"body", body}
    };
    const std::string wire = req_json.dump();
    if (wire.size() > tunnel::kMaxControlPayloadBytes) {
        return {false, 413, "", "Tunneled control RPC exceeds 64 KB limit"};
    }

    const std::uint16_t seq = next_seq_.fetch_add(1);
    auto pr = std::make_shared<PendingRpc>();
    {
        std::lock_guard<std::mutex> plk(session->pending_mu);
        session->pending[seq] = pr;
    }

    tunnel::TunnelFrame f;
    f.channel_type = tunnel::ChannelType::Control;
    f.flags = tunnel::kFlagNone;
    f.seq = seq;
    f.payload.assign(wire.begin(), wire.end());
    if (!ssl_write_all(session->ssl, session->write_mu, tunnel::encode_frame(f))) {
        std::lock_guard<std::mutex> plk(session->pending_mu);
        session->pending.erase(seq);
        session->close_socket();
        return {false, 502, "", "Failed writing frame to tunnel"};
    }

    std::unique_lock<std::mutex> rlk(pr->mu);
    const bool ok_wait = pr->cv.wait_for(
        rlk, std::chrono::milliseconds(std::clamp(timeout_ms, 500, 60000)),
        [&]() { return pr->done; });
    if (!ok_wait) {
        std::lock_guard<std::mutex> plk(session->pending_mu);
        session->pending.erase(seq);
        return {false, 504, "", "Tunnel RPC timed out"};
    }
    return pr->resp;
}

} // namespace mass::master
