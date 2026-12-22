#pragma once

#include "mass/tunnel_protocol.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <nlohmann/json.hpp>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace mass::master {

struct TunnelRpcResponse {
    bool ok = false;
    int status = 0;
    std::string body;
    std::string error;
};

struct TunnelSessionInfo {
    std::string node_id;
    std::string peer_ip;
    std::string cert_serial;
    std::int64_t connected_at = 0;
    std::int64_t last_pong_at = 0;
};

struct TunnelManagerConfig {
    std::string listen_host = "0.0.0.0";
    int listen_port = 0; // 0 = disabled
    std::string ca_cert_path;
    std::string server_cert_path;
    std::string server_key_path;
    std::vector<std::string> trusted_relay_ips;
    std::function<bool(const std::string& serial)> is_cert_revoked;
    std::function<void(const std::string& node_id, const std::string& event, const std::string& detail)> on_audit_event;
};

class TunnelManager {
public:
    explicit TunnelManager(TunnelManagerConfig cfg);
    ~TunnelManager();

    TunnelManager(const TunnelManager&) = delete;
    TunnelManager& operator=(const TunnelManager&) = delete;

    bool start();
    void stop();

    bool is_node_connected(const std::string& node_id) const;
    std::vector<TunnelSessionInfo> list_sessions() const;
    bool disconnect_node(const std::string& node_id, const std::string& reason = "revoked");
    void sweep_revoked_certs();

    TunnelRpcResponse send_rpc(
        const std::string& node_id,
        const std::string& method,
        const std::string& path,
        const std::string& body = "",
        int timeout_ms = 10000);

private:
    struct PendingRpc {
        std::mutex mu;
        std::condition_variable cv;
        bool done = false;
        TunnelRpcResponse resp;
    };

    struct ActiveSession;

    void accept_loop();
    void sweep_loop();
    void handle_client(std::uintptr_t raw_sock);
    bool is_trusted_relay_ip(const std::string& ip) const;

    TunnelManagerConfig cfg_;
    void* ssl_ctx_ = nullptr; // SSL_CTX*
    std::atomic<bool> running_{false};
    std::uintptr_t listen_sock_ = static_cast<std::uintptr_t>(~0ULL);
    std::thread accept_thread_;
    std::thread sweep_thread_;

    mutable std::mutex sessions_mu_;
    std::unordered_map<std::string, std::shared_ptr<ActiveSession>> sessions_;
    std::atomic<std::uint16_t> next_seq_{1};
};

} // namespace mass::master
