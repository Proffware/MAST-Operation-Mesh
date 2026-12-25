#pragma once

#include "mass/tunnel_protocol.hpp"

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <nlohmann/json.hpp>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace mass::tunnel {

struct TunnelRpcRequest {
    std::string method;
    std::string path;
    std::string body;
    std::map<std::string, std::string> headers;
    std::string controller_cn;
};

struct TunnelRpcReply {
    int status = 200;
    std::string body;
    std::string content_type = "application/json";
    std::map<std::string, std::string> headers;
};

struct TunnelClientConfig {
    std::string host;
    int port = 6282;
    std::string sni_hostname;
    std::string ca_cert_path;
    std::string client_cert_path;
    std::string client_key_path;
    std::vector<std::string> allowed_controller_cns = {"mass-master"};
    int heartbeat_interval_sec = 15;
    int dead_peer_timeout_sec = 45;
    std::function<TunnelRpcReply(const TunnelRpcRequest&)> on_rpc;
    std::function<void(bool connected, const std::string& reason)> on_state_change;
};

class TunnelClient {
public:
    explicit TunnelClient(TunnelClientConfig cfg);
    ~TunnelClient();

    TunnelClient(const TunnelClient&) = delete;
    TunnelClient& operator=(const TunnelClient&) = delete;
    TunnelClient(TunnelClient&&) = delete;
    TunnelClient& operator=(TunnelClient&&) = delete;

    void start();
    void stop();
    bool is_connected() const noexcept { return connected_.load(); }
    bool send_node_event(const std::string& event_type, const nlohmann::json& payload, bool wait_ack = false, int timeout_ms = 5000);

private:
    struct WakeState;
    void run_loop();
    void enqueue_frames(std::vector<std::vector<std::uint8_t>> frames);

    TunnelClientConfig cfg_;
    std::atomic<bool> running_{false};
    std::atomic<bool> connected_{false};
    std::atomic<bool> revoked_{false};
    std::thread io_thread_;

    std::mutex tx_mu_;
    std::vector<std::vector<std::uint8_t>> tx_queue_;
    std::size_t tx_bytes_ = 0;

    std::mutex ack_mu_;
    std::condition_variable ack_cv_;
    std::unordered_map<std::uint16_t, bool> ack_done_;
    std::atomic<std::uint16_t> next_seq_{1};
    std::atomic<std::uint32_t> next_stream_id_{1};

    WakeState* wake_ = nullptr;
};

}
