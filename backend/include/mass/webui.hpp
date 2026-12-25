#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <nlohmann/json.hpp>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace httplib {
struct Request;
struct Response;
}

namespace mass::master {

struct WebUiIdentity {
    std::string username = "admin";
    std::string role = "admin"; // admin | technician | readonly | client_portal
    std::int64_t client_scope_id = 0; // 0 = all clients
    bool is_api_key = false;
};

struct WebUiConfig {
    std::string bind_host = "127.0.0.1";
    int port = 6280;
    std::string access_token;
    std::string webui_dir = "webui";
    std::string tls_cert_path;
    std::string tls_key_path;
};

struct WebUiCallbacks {
    std::function<nlohmann::json(const WebUiIdentity&)> list_nodes;
    std::function<std::pair<int, nlohmann::json>(const std::string&)> delete_node;
    std::function<std::pair<int, nlohmann::json>(const nlohmann::json&, const WebUiIdentity&)> create_node_join_token;
    std::function<nlohmann::json(const WebUiIdentity&)> list_node_join_tokens;
    std::function<std::pair<int, nlohmann::json>(const std::string&, const WebUiIdentity&)> revoke_node_join_token;
    std::function<nlohmann::json()> list_mesh_models;
    std::function<std::pair<int, nlohmann::json>(const nlohmann::json&, const WebUiIdentity&)> run_mesh_query;
    std::function<nlohmann::json(const std::string&)> get_session_memory;
    std::function<std::pair<int, nlohmann::json>(const std::string&, const std::string&)> save_session_memory;
    std::function<std::pair<int, nlohmann::json>(const std::string&)> delete_session_memory;
    std::function<nlohmann::json(const WebUiIdentity&)> list_approvals;
    std::function<std::pair<int, nlohmann::json>(const std::string&, bool, const WebUiIdentity&)> decide_approval;
    std::function<std::pair<int, nlohmann::json>(
        const std::string& node_id,
        const std::string& action,
        const nlohmann::json& params,
        const WebUiIdentity& ident,
        const std::string& source,
        const std::string& requested_mode)> direct_node_action;
    std::function<std::pair<int, nlohmann::json>(const nlohmann::json&, const WebUiIdentity&)> console_exec;
    std::function<std::pair<int, nlohmann::json>(const std::string&, const WebUiIdentity&)> get_node_monitors;
    std::function<std::pair<int, nlohmann::json>(const std::string&, int, int, const WebUiIdentity&)> get_node_screenshot;
    std::function<void(const httplib::Request&, httplib::Response&, const WebUiIdentity&)> stream_node_desktop;
    std::function<void(const httplib::Request&, httplib::Response&, const WebUiIdentity&)> stream_node_desktop_tiles;
    std::function<std::pair<int, nlohmann::json>(const nlohmann::json&, const WebUiIdentity&)> desktop_clipboard;
    std::function<std::pair<int, nlohmann::json>(const nlohmann::json&, const WebUiIdentity&)> send_desktop_input;
    std::function<std::pair<int, nlohmann::json>(const nlohmann::json&, const WebUiIdentity&)> list_files;
    std::function<void(const httplib::Request&, httplib::Response&, const WebUiIdentity&)> download_file;
    std::function<void(const httplib::Request&, httplib::Response&, const WebUiIdentity&)> upload_file_chunk;
    std::function<nlohmann::json(const WebUiIdentity&)> list_file_transfers;
    std::function<std::pair<int, nlohmann::json>(const nlohmann::json&, const WebUiIdentity&)> start_file_transfer;
    std::function<nlohmann::json(int)> get_audit_log;
    std::function<nlohmann::json()> get_ai_endpoints;
    std::function<std::pair<int, nlohmann::json>(const std::vector<std::string>&)> set_ai_endpoints;
    std::function<nlohmann::json()> get_settings;
    std::function<std::pair<int, nlohmann::json>(const nlohmann::json&)> update_settings;
    std::function<std::pair<int, nlohmann::json>(const nlohmann::json&)> patch_settings;
    std::function<std::pair<int, nlohmann::json>(const nlohmann::json&)> reset_settings;
    std::function<nlohmann::json()> export_settings;
    std::function<std::pair<int, nlohmann::json>(const nlohmann::json&)> import_settings;
    std::function<std::pair<int, nlohmann::json>()> request_restart;
    std::function<nlohmann::json()> get_mesh_status;
    std::function<std::string()> get_password_hash;
    std::function<bool(const std::string&)> set_password_hash;
    std::function<void(const std::string&, const std::string&)> on_auth_audit;
    std::function<std::optional<WebUiIdentity>(const std::string&, const std::string&)> authenticate_rbac_user;
    std::function<std::optional<WebUiIdentity>(const std::string&)> authenticate_api_key;
    std::function<nlohmann::json(const std::string& username)> get_user_mfa;
    std::function<bool(const std::string& username, bool enabled, const std::string& secret_enc, const std::string& recovery_codes_json)> set_user_mfa;
    std::function<bool(const std::string& username, std::int64_t step)> update_user_totp_last_step;
    std::function<bool(const std::string& username, const std::string& expected_hash, const std::string& new_recovery_codes_json)> consume_user_recovery_code;
    std::function<nlohmann::json()> get_oidc_public_status;
    std::function<nlohmann::json()> get_oidc_full_config;
    std::function<void(std::function<void(const std::string&)>)> bind_session_revoker;
    std::function<std::pair<int, nlohmann::json>(
        const std::string& method,
        const std::string& subpath,
        const std::map<std::string, std::string>& query,
        const nlohmann::json& body,
        const WebUiIdentity& ident)> handle_rmm_api;
};

std::string hash_password_pbkdf2(const std::string& password);
bool verify_password_pbkdf2(const std::string& password, const std::string& encoded);
bool validate_strong_password(const std::string& password, std::string& error_out);

void run_master_webui_server(
    const WebUiConfig& cfg,
    const WebUiCallbacks& callbacks,
    std::atomic<bool>& stop_flag);

} // namespace mass::master
