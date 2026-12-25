#pragma once

#include <cstddef>
#include <string>
#include <vector>

namespace mass::node {

struct NodeConfig {
    std::string node_id = "node-01";
    std::string role = "workstation";
    std::string master_host = "127.0.0.1";
    int master_mtls_port = 6279;
    int master_tunnel_port = 0;
    std::string listen_host = "0.0.0.0";
    int listen_port = 6281;
    std::string advertised_ip = "127.0.0.1";
    std::string cert_path = "certs/node.crt";
    std::string key_path = "certs/node.key";
    std::string ca_cert_path = "certs/ca.crt";
    int telemetry_interval_sec = 5;
    std::vector<std::string> allowed_roots;
    std::string log_file;
    std::size_t log_max_bytes = 10 * 1024 * 1024;
    bool require_cmd_sig = true;
    std::string pinned_phone_pubkey_path;
    std::string pinned_ide_pubkey_path;
    std::vector<std::string> allowed_controller_cns = {"mass-master"};
    std::vector<std::string> shell_allowlist;
    bool allow_unsafe_shell_interpreters = false;
    std::vector<std::string> ai_endpoints;
    std::string transport_mode = "auto";
    std::string relay_endpoint;
};

int run_node_daemon(const NodeConfig& cfg);
bool enroll_node_with_join_uri(NodeConfig& cfg, const std::string& join_uri);

}
