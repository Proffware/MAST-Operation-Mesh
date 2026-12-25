#pragma once

#include "mass/auth.hpp"
#include "mass/crypto.hpp"
#include "mass/db.hpp"
#include "mass/rmm.hpp"
#include "mass/rmm_store.hpp"
#include "mass/ssa.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <mutex>
#include <nlohmann/json.hpp>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace mass::master {

struct MasterConfig {
  std::string bind_host = "0.0.0.0";
  int portal_port = 6278;        // Android Portal HTTPS (TLS 1.3)
  int node_mtls_port = 6279;     // Node Daemon mTLS (TLS 1.3)
  int tunnel_port = 0;           // Optional NAT-friendly mTLS tunnel listener (0 = disabled, e.g. 6282)
  std::vector<std::string> trusted_relay_ips; // Verified relay IPs allowed to send PROXY v2 headers
  bool enable_discovery = false; // Opt-in UDP LAN discovery on portal_port
  std::string db_path = "mass_state.db";
  std::string server_cert_path = "certs/master.crt";
  std::string server_key_path = "certs/master.key";
  std::string ca_cert_path = "certs/ca.crt";
  std::size_t max_payload_bytes = 8 * 1024 * 1024;
  std::size_t pair_rate_limit_per_min = 5;
  std::size_t challenge_rate_limit_per_min = 2400;
  std::string remote_url_override;
  std::string log_file;
  std::size_t log_max_bytes = 10 * 1024 * 1024;
  bool require_e2e = true;
  bool allow_plaintext_tunnel = false;
  bool require_attestation = false;
  std::string attestation_roots_path;
  std::string cf_access_client_id;
  std::string cf_access_client_secret;
  bool require_ide_sig = true;
  bool enforce_node_cert_cn = true;
  std::vector<std::string> allowed_ide_cns = {"mass-ide", "mass-master",
                                              "mass-e2e-client"};
  bool enable_webui = true;
  std::string webui_bind_host = "127.0.0.1";
  int webui_port = 6280;
  std::string webui_token;
  std::string webui_dir = "webui";
  std::vector<std::string> ai_endpoints;
};

struct GpuInfo {
  std::string name;
  std::string kind = "dedicated"; // "dedicated" | "integrated"
  double util_percent = 0.0;
  double temp_c = 0.0;
  double vram_used_gb = 0.0;
  double vram_total_gb = 0.0;
};

struct DiskInfo {
  std::string device;
  std::string mount;
  double used_gb = 0.0;
  double total_gb = 0.0;
  double percent = 0.0;
};

struct PortStatusInfo {
  std::string name;
  std::string detail;
  bool active = false;
};

struct SiModelStatus {
  bool ollama_online = false;
  std::string state = "idle"; // "active" | "idle" | "offline"
  std::string loaded_model;
  double vram_used_gb = 0.0;
  int available_models_count = 0;
  double inference_gpu_percent = 0.0;
  double inference_gpu_temp_c = 0.0;
};

struct NodeTelemetrySnapshot {
  std::string node_id;
  std::string hostname;
  std::string ip;
  std::string role = "server";
  double cpu_percent = 0.0;
  double cpu_temp_c = 0.0;
  double gpu_percent = 0.0;
  double gpu_temp_c = 0.0;
  double gpu_vram_used_gb = 0.0;
  double gpu_vram_total_gb = 0.0;
  std::string gpu_name = "N/A";
  double ram_used_gb = 0.0;
  double ram_total_gb = 0.0;
  double disk_used_gb = 0.0;
  double disk_total_gb = 0.0;
  uint64_t uptime = 0;
  std::string os_info;
  std::string platform;
  std::string username;
  std::string home_dir;
  std::string desktop_dir;
  std::string last_sync;
  std::string mac_address;
  SiModelStatus si_info;
  std::vector<GpuInfo> gpus;
  std::vector<DiskInfo> disks;
  std::vector<PortStatusInfo> network_ports;
};

struct FileTransferRequest {
  std::string source_node_id;
  std::string target_node_id;
  std::string source_path;
  std::string target_path;
  std::string expected_sha256;
};

struct FileTransferResult {
  bool ok = false;
  std::string transfer_id;
  std::string sha256;
  uint64_t bytes_transferred = 0;
  std::string error;
};

struct FileTransferJob {
  std::string transfer_id;
  std::string source_node_id;
  std::string target_node_id;
  std::string source_path;
  std::string target_path;
  uint64_t bytes_transferred = 0;
  uint64_t total_bytes = 0;
  std::string sha256;
  std::string status; // "running" | "completed" | "failed"
  std::string error;
  int64_t updated_at = 0;
};

FileTransferResult execute_node_file_transfer(
    const FileTransferRequest &req,
    const std::unordered_map<std::string, std::string> &node_endpoints,
    const std::string &ca_cert_path, const std::string &client_cert_path,
    const std::string &client_key_path,
    const std::function<void(uint64_t, uint64_t)> &on_progress = nullptr);

struct LocalNetworkIdentity {
  std::string mac_address;
  std::string ip_address;
  std::string hostname;
};

bool parse_mac_address(const std::string &mac_str,
                       std::array<uint8_t, 6> &out_bytes);
std::array<uint8_t, 102>
build_wol_magic_packet(const std::array<uint8_t, 6> &mac_bytes);
bool send_wol_magic_packet(const std::string &mac_str,
                           const std::string &subnet_ip_hint = "");
LocalNetworkIdentity detect_local_network_identity();

void run_opt_in_lan_discovery(int udp_port, int portal_port,
                              std::atomic<bool> &running);

class MasterServer {
public:
  MasterServer(MasterConfig config, storage::Database &db,
               std::string machine_id);
  ~MasterServer();

  int run();

private:
  MasterConfig config_;
  storage::Database &db_;
  storage::RmmStore rmm_store_;
  std::string machine_id_;
  auth::NonceStore nonce_store_;
  auth::NonceStore ide_nonce_store_;
  auth::NonceStore attestation_challenge_store_;
  std::optional<crypto::KeyPairPem> e2e_keypair_;
  std::optional<crypto::KeyPairPem> webui_signer_keypair_;
  std::string master_cert_pem_;
  std::string e2e_key_sig_b64_;
  std::string trusted_attestation_roots_pem_;

  std::mutex telemetry_mutex_;
  std::unordered_map<std::string, NodeTelemetrySnapshot> live_telemetry_;
  std::unordered_map<std::string, std::string> node_control_urls_;
  std::unordered_map<std::string, std::chrono::steady_clock::time_point>
      node_last_heartbeat_;

  std::mutex transfer_mutex_;
  std::vector<FileTransferJob> transfer_jobs_;

  struct SsaSessionTurn {
    std::string user_query;
    std::string assistant_answer;
  };

  struct SsaSessionState {
    std::string session_id;
    std::string model_id;
    std::vector<SsaSessionTurn> history;
    std::vector<ssa::ExecutedActionRecord> turn_executed_actions;
  };

  std::mutex ssa_mutex_;
  std::uint64_t next_ssa_session_seq_{1};
  std::uint64_t next_ssa_action_seq_{1};
  std::unordered_map<std::string, SsaSessionState> ssa_sessions_;
  std::vector<ssa::PendingActionRecord> pending_ssa_actions_;
  std::vector<ssa::ExecutedActionRecord> recent_ssa_actions_;
  std::unordered_set<std::string> decided_ssa_action_ids_;
};

} // namespace mass::master
