#include "mass/config_schema.hpp"
#include "mass/db.hpp"
#include "mass/machine_id.hpp"
#include "mass/master_server.hpp"
#include "mass/rotating_log.hpp"

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <memory>
#include <string>

#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#endif

namespace {

int parse_safe_int(const std::string& s, int fallback, int lo = 1, int hi = 65535) {
    if (s.empty()) return fallback;
    try {
        std::size_t idx = 0;
        const long long v = std::stoll(s, &idx);
        if (idx != s.size()) return fallback;
        return static_cast<int>(std::clamp<long long>(v, lo, hi));
    } catch (...) {
        return fallback;
    }
}

std::size_t parse_safe_size(const std::string& s, std::size_t fallback) {
    if (s.empty()) return fallback;
    try {
        std::size_t idx = 0;
        const unsigned long long v = std::stoull(s, &idx);
        if (idx != s.size()) return fallback;
        return static_cast<std::size_t>(v);
    } catch (...) {
        return fallback;
    }
}

#ifdef _WIN32
struct WinsockGuard {
    bool ok = false;
    WinsockGuard() {
        SetConsoleOutputCP(CP_UTF8);
        SetConsoleCP(CP_UTF8);
        WSADATA wsa{};
        ok = (WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
    }
    ~WinsockGuard() {
        if (ok) WSACleanup();
    }
};
#endif

} // namespace

#ifndef MASS_VERSION_TAG
#define MASS_VERSION_TAG "V6.0.0"
#endif

int main(int argc, char* argv[]) {
#ifdef _WIN32
    WinsockGuard wsa_guard;
    if (!wsa_guard.ok) {
        std::cerr << "[MASS Master " MASS_VERSION_TAG "] WSAStartup failed.\n";
        return 1;
    }
#endif

    bool reset_webui_password = false;
    mass::master::MasterConfig cfg;

    auto read_env_opt = [](const char* name) -> std::string {
#ifdef _WIN32
        char* val = nullptr;
        std::size_t len = 0;
        if (_dupenv_s(&val, &len, name) == 0 && val != nullptr) {
            const std::unique_ptr<char, decltype(&std::free)> guard(val, &std::free);
            return std::string(val);
        }
        return {};
#else
        if (const char* val = std::getenv(name)) {
            return std::string(val);
        }
        return {};
#endif
    };

    {
        mass::config::ConfigStore boot_cfg("config.json");
        boot_cfg.load();
        cfg.bind_host = boot_cfg.get_string("startup.bind_host");
        cfg.portal_port = boot_cfg.get_int("startup.portal_port");
        cfg.node_mtls_port = boot_cfg.get_int("startup.node_mtls_port");
        cfg.tunnel_port = boot_cfg.get_int("network.tunnel_port");
        cfg.enable_webui = boot_cfg.get_bool("startup.webui_enabled");
        cfg.webui_bind_host = boot_cfg.get_string("startup.webui_bind_host");
        cfg.webui_port = boot_cfg.get_int("startup.webui_port");
        cfg.enable_discovery = boot_cfg.get_bool("network.enable_discovery");
        cfg.remote_url_override = boot_cfg.get_string("network.remote_url_override");
        cfg.max_payload_bytes = static_cast<std::size_t>(std::max(1, boot_cfg.get_int("network.max_payload_mb"))) * 1024ULL * 1024ULL;
        cfg.pair_rate_limit_per_min = static_cast<std::size_t>(std::max(1, boot_cfg.get_int("network.pair_rate_limit_per_min")));
        cfg.challenge_rate_limit_per_min = static_cast<std::size_t>(std::max(10, boot_cfg.get_int("network.challenge_rate_limit_per_min")));
        cfg.log_max_bytes = static_cast<std::size_t>(std::max(1, boot_cfg.get_int("runtime.log_max_mb"))) * 1024ULL * 1024ULL;
        cfg.require_e2e = boot_cfg.get_bool("security.require_e2e");
        cfg.require_ide_sig = boot_cfg.get_bool("security.require_ide_sig");
        cfg.enforce_node_cert_cn = boot_cfg.get_bool("security.enforce_node_cert_cn");
        cfg.require_attestation = boot_cfg.get_bool("security.require_attestation");
        cfg.cf_access_client_id = boot_cfg.get_string("security.cf_access_client_id");
        cfg.cf_access_client_secret = boot_cfg.get_string("security.cf_access_client_secret");
        const auto ai_eps = boot_cfg.get_effective("advanced.ai_endpoints_json");
        if (ai_eps.is_array()) {
            for (const auto& ep : ai_eps) {
                if (ep.is_string() && !ep.get<std::string>().empty()) cfg.ai_endpoints.push_back(ep.get<std::string>());
            }
        }
    }

    if (read_env_opt("MASS_ALLOW_SHARED_NODE_CERT") == "1") cfg.enforce_node_cert_cn = false;
    if (const std::string ar = read_env_opt("MASS_ATTESTATION_ROOTS"); !ar.empty()) {
        cfg.attestation_roots_path = ar;
        cfg.require_attestation = true;
    }
    if (read_env_opt("MASS_DISABLE_WEBUI") == "1") cfg.enable_webui = false;
    if (const std::string wt = read_env_opt("MASS_WEBUI_TOKEN"); !wt.empty()) cfg.webui_token = wt;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        auto next = [&]() -> std::string {
            return (i + 1 < argc) ? std::string(argv[++i]) : "";
        };
        if (arg == "--port") cfg.portal_port = parse_safe_int(next(), cfg.portal_port);
        else if (arg == "--bind") cfg.bind_host = next();
        else if (arg == "--node-port") cfg.node_mtls_port = parse_safe_int(next(), cfg.node_mtls_port);
        else if (arg == "--tunnel-port") cfg.tunnel_port = parse_safe_int(next(), cfg.tunnel_port, 0, 65535);
        else if (arg == "--trusted-relay-ips") {
            cfg.trusted_relay_ips.clear();
            std::string cur;
            for (char ch : next()) {
                if (ch == ',' || ch == ';') {
                    if (!cur.empty()) { cfg.trusted_relay_ips.push_back(cur); cur.clear(); }
                } else {
                    cur.push_back(ch);
                }
            }
            if (!cur.empty()) cfg.trusted_relay_ips.push_back(cur);
        }
        else if (arg == "--db") cfg.db_path = next();
        else if (arg == "--license") (void)next(); // Deprecated no-op: silently ignored (free & open source, no license key)
        else if (arg == "--pubkey") (void)next();  // Deprecated no-op: silently ignored
        else if (arg == "--cert") cfg.server_cert_path = next();
        else if (arg == "--key") cfg.server_key_path = next();
        else if (arg == "--ca") cfg.ca_cert_path = next();
        else if (arg == "--enable-discovery") cfg.enable_discovery = true;
        else if (arg == "--log-file") cfg.log_file = next();
        else if (arg == "--log-max-bytes") cfg.log_max_bytes = parse_safe_size(next(), cfg.log_max_bytes);
        else if (arg == "--remote-url") cfg.remote_url_override = next();
        else if (arg == "--max-payload-mb") cfg.max_payload_bytes = parse_safe_size(next(), cfg.max_payload_bytes / (1024ULL * 1024ULL)) * 1024ULL * 1024ULL;
        else if (arg == "--pair-rate-limit") cfg.pair_rate_limit_per_min = parse_safe_size(next(), cfg.pair_rate_limit_per_min);
        else if (arg == "--challenge-rate-limit") cfg.challenge_rate_limit_per_min = parse_safe_size(next(), cfg.challenge_rate_limit_per_min);
        else if (arg == "--require-e2e") cfg.require_e2e = true;
        else if (arg == "--allow-plaintext-e2e") cfg.require_e2e = false;
        else if (arg == "--allow-plaintext-tunnel") cfg.allow_plaintext_tunnel = true;
        else if (arg == "--require-attestation") cfg.require_attestation = true;
        else if (arg == "--attestation-roots") {
            cfg.attestation_roots_path = next();
            if (!cfg.attestation_roots_path.empty()) cfg.require_attestation = true;
        }
        else if (arg == "--cf-access-client-id") cfg.cf_access_client_id = next();
        else if (arg == "--cf-access-client-secret") cfg.cf_access_client_secret = next();
        else if (arg == "--require-ide-sig") cfg.require_ide_sig = true;
        else if (arg == "--allow-unsigned-ide") cfg.require_ide_sig = false;
        else if (arg == "--allow-shared-node-cert") cfg.enforce_node_cert_cn = false;
        else if (arg == "--disable-webui") cfg.enable_webui = false;
        else if (arg == "--webui-port") cfg.webui_port = parse_safe_int(next(), cfg.webui_port);
        else if (arg == "--webui-bind") cfg.webui_bind_host = next();
        else if (arg == "--webui-token") cfg.webui_token = next();
        else if (arg == "--webui-dir") cfg.webui_dir = next();
        else if (arg == "--reset-webui-password") reset_webui_password = true;
        else if (arg == "--ai-endpoints") {
            std::string cur;
            for (char ch : next()) {
                if (ch == ',' || ch == ';') {
                    if (!cur.empty()) { cfg.ai_endpoints.push_back(cur); cur.clear(); }
                } else {
                    cur.push_back(ch);
                }
            }
            if (!cur.empty()) cfg.ai_endpoints.push_back(cur);
        }
        else if (arg == "--allowed-ide-cns") {
            cfg.allowed_ide_cns.clear();
            std::string cur;
            for (char ch : next()) {
                if (ch == ',' || ch == ';') {
                    if (!cur.empty()) { cfg.allowed_ide_cns.push_back(cur); cur.clear(); }
                } else {
                    cur.push_back(ch);
                }
            }
            if (!cur.empty()) cfg.allowed_ide_cns.push_back(cur);
        }
    }

    if (cfg.require_attestation) {
        std::error_code ec;
        if (cfg.attestation_roots_path.empty() || !std::filesystem::is_regular_file(cfg.attestation_roots_path, ec)) {
            std::cerr << "[MASS Master " MASS_VERSION_TAG "] ERROR: --require-attestation requires a readable --attestation-roots PEM bundle (fail-closed).\n";
            return 1;
        }
    }

    std::unique_ptr<mass::logging::RotatingFileTee> log_tee;
    if (!cfg.log_file.empty()) {
        log_tee = std::make_unique<mass::logging::RotatingFileTee>(cfg.log_file, cfg.log_max_bytes);
    }

    const std::string machine_id = mass::hw::get_master_machine_id();
    std::cout << "[MASS Master " MASS_VERSION_TAG "] Host Identity: " << machine_id << "\n";
    std::cout << "[MASS Master " MASS_VERSION_TAG "] Mast Operation Mesh: free, open source (GNU AGPLv3), no license key, no device limit.\n";

    mass::storage::Database db(cfg.db_path);
    if (!db.init_schema()) {
        std::cerr << "[MASS Master " MASS_VERSION_TAG "] Failed to initialize SQLite schema at " << cfg.db_path << "\n";
        return 1;
    }
    if (reset_webui_password) {
        db.delete_setting("webui_password_hash");
        std::cout << "[MASS Master " MASS_VERSION_TAG "] WebUI Master password reset. First-time setup is enabled.\n";
    }

    mass::master::MasterServer server(cfg, db, machine_id);
    return server.run();
}
