#include "mass/pc_control.hpp"
#include "mass/rmm_tools.hpp"
#include "mass/rotating_log.hpp"
#include "mass/shell_session.hpp"

#include <cstddef>
#include <fstream>
#include <iostream>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#endif

namespace mass::node {
struct NodeConfig {
    std::string node_id = "node-01";
    std::string role = "workstation";
    std::string master_host = "127.0.0.1";
    int master_mtls_port = 8444;
    std::string listen_host = "0.0.0.0";
    int listen_port = 8445;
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
    std::string transport_mode = "auto"; // auto | direct | tunnel-only
    std::string relay_endpoint;          // optional host:port for outbound mTLS tunnel
};

int run_node_daemon(const NodeConfig& cfg);
bool enroll_node_with_join_uri(NodeConfig& cfg, const std::string& join_uri);
} // namespace mass::node

#ifdef _WIN32
namespace {
void enable_per_monitor_dpi_awareness() {
    HMODULE user32 = GetModuleHandleW(L"user32.dll");
    if (user32) {
        using SetDpiCtxFn = BOOL(WINAPI*)(DPI_AWARENESS_CONTEXT);
        auto fn = reinterpret_cast<SetDpiCtxFn>(
            reinterpret_cast<void*>(GetProcAddress(user32, "SetProcessDpiAwarenessContext")));
        if (fn && fn(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2)) {
            return;
        }
    }
    SetProcessDPIAware();
}

struct WinsockGuard {
    bool ok = false;
    WinsockGuard() {
        enable_per_monitor_dpi_awareness();
        SetConsoleOutputCP(CP_UTF8);
        SetConsoleCP(CP_UTF8);
        WSADATA wsa{};
        ok = (WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
    }
    ~WinsockGuard() {
        if (ok) WSACleanup();
    }
};
} // namespace
#endif

#ifndef MASS_VERSION_TAG
#define MASS_VERSION_TAG "V6.1.0"
#endif

int main(int argc, char* argv[]) {
#ifdef _WIN32
    WinsockGuard wsa_guard;
    if (!wsa_guard.ok) {
        std::cerr << "[MASS Node " MASS_VERSION_TAG "] WSAStartup failed.\n";
        return 1;
    }
#endif

    mass::node::NodeConfig cfg;
    std::string enroll_uri;
    std::string update_pubkey_path;
    bool enroll_only = false;

#ifdef _WIN32
    {
        char* env_cs = nullptr;
        std::size_t env_len = 0;
        if (_dupenv_s(&env_cs, &env_len, "MASS_REQUIRE_CMD_SIG") == 0 && env_cs != nullptr) {
            const std::unique_ptr<char, decltype(&std::free)> guard(env_cs, &std::free);
            if (std::string(env_cs) == "0") cfg.require_cmd_sig = false;
            else if (std::string(env_cs) == "1") cfg.require_cmd_sig = true;
        }
        char* env_ai = nullptr;
        std::size_t ai_len = 0;
        if (_dupenv_s(&env_ai, &ai_len, "MASS_AI_ENDPOINTS") == 0 && env_ai != nullptr) {
            const std::unique_ptr<char, decltype(&std::free)> guard(env_ai, &std::free);
            std::string cur;
            for (char ch : std::string(env_ai)) {
                if (ch == ';' || ch == ',') {
                    if (!cur.empty()) { cfg.ai_endpoints.push_back(cur); cur.clear(); }
                } else {
                    cur.push_back(ch);
                }
            }
            if (!cur.empty()) cfg.ai_endpoints.push_back(cur);
        }
    }
#else
    if (const char* env_cs = std::getenv("MASS_REQUIRE_CMD_SIG")) {
        if (std::string(env_cs) == "0") cfg.require_cmd_sig = false;
        else if (std::string(env_cs) == "1") cfg.require_cmd_sig = true;
    }
    if (const char* env_ai = std::getenv("MASS_AI_ENDPOINTS")) {
        std::string cur;
        for (char ch : std::string(env_ai)) {
            if (ch == ';' || ch == ',') {
                if (!cur.empty()) { cfg.ai_endpoints.push_back(cur); cur.clear(); }
            } else {
                cur.push_back(ch);
            }
        }
        if (!cur.empty()) cfg.ai_endpoints.push_back(cur);
    }
#endif

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        auto next = [&]() -> std::string {
            return (i + 1 < argc) ? std::string(argv[++i]) : "";
        };
        if (arg == "--node-id") cfg.node_id = next();
        else if (arg == "--role") cfg.role = next();
        else if (arg == "--enroll" || arg == "--join") enroll_uri = next();
        else if (arg == "--enroll-only") enroll_only = true;
        else if (arg == "--master-host") cfg.master_host = next();
        else if (arg == "--master-port") cfg.master_mtls_port = std::stoi(next());
        else if (arg == "--transport-mode") cfg.transport_mode = next();
        else if (arg == "--relay" || arg == "--tunnel-endpoint") cfg.relay_endpoint = next();
        else if (arg == "--listen-host") cfg.listen_host = next();
        else if (arg == "--port") cfg.listen_port = std::stoi(next());
        else if (arg == "--ip") cfg.advertised_ip = next();
        else if (arg == "--cert") cfg.cert_path = next();
        else if (arg == "--key") cfg.key_path = next();
        else if (arg == "--ca") cfg.ca_cert_path = next();
        else if (arg == "--log-file") cfg.log_file = next();
        else if (arg == "--log-max-bytes") cfg.log_max_bytes = static_cast<std::size_t>(std::stoull(next()));
        else if (arg == "--require-cmd-sig") cfg.require_cmd_sig = true;
        else if (arg == "--allow-unsigned-cmd") cfg.require_cmd_sig = false;
        else if (arg == "--allow-unsafe-shell-interpreters") cfg.allow_unsafe_shell_interpreters = true;
        else if (arg == "--paired-pubkey") cfg.pinned_phone_pubkey_path = next();
        else if (arg == "--ide-pubkey") cfg.pinned_ide_pubkey_path = next();
        else if (arg == "--update-pubkey") update_pubkey_path = next();
        else if (arg == "--allowed-controllers") {
            cfg.allowed_controller_cns.clear();
            std::string cur;
            for (char ch : next()) {
                if (ch == ';' || ch == ',') {
                    if (!cur.empty()) { cfg.allowed_controller_cns.push_back(cur); cur.clear(); }
                } else {
                    cur.push_back(ch);
                }
            }
            if (!cur.empty()) cfg.allowed_controller_cns.push_back(cur);
        } else if (arg == "--shell-allowlist") {
            const std::string raw = next();
            std::string cur;
            for (char ch : raw) {
                if (ch == ';' || ch == ',') {
                    if (!cur.empty()) { cfg.shell_allowlist.push_back(cur); cur.clear(); }
                } else {
                    cur.push_back(ch);
                }
            }
            if (!cur.empty()) cfg.shell_allowlist.push_back(cur);
        }
        else if (arg == "--ai-endpoints") {
            const std::string raw = next();
            std::string cur;
            for (char ch : raw) {
                if (ch == ';' || ch == ',') {
                    if (!cur.empty()) { cfg.ai_endpoints.push_back(cur); cur.clear(); }
                } else {
                    cur.push_back(ch);
                }
            }
            if (!cur.empty()) cfg.ai_endpoints.push_back(cur);
        }
        else if (arg == "--allowed-roots") {
            const std::string raw = next();
            std::string cur;
            for (char ch : raw) {
                if (ch == ';' || ch == ',') {
                    if (!cur.empty()) { cfg.allowed_roots.push_back(cur); cur.clear(); }
                } else {
                    cur.push_back(ch);
                }
            }
            if (!cur.empty()) cfg.allowed_roots.push_back(cur);
        }
    }
    mass::node::set_allowed_roots(cfg.allowed_roots);
    if (!cfg.shell_allowlist.empty() && !cfg.allow_unsafe_shell_interpreters) {
        for (const auto& entry : cfg.shell_allowlist) {
            if (mass::node::ShellSession::is_dangerous_shell_interpreter(entry)) {
                std::cerr << "[MASS Node] Refusing unsafe --shell-allowlist entry '" << entry
                          << "': shells, script interpreters, and exec wrappers defeat allowlisting.\n"
                          << "  List only specific leaf binaries (e.g. systemctl, df, uptime), or pass\n"
                          << "  --allow-unsafe-shell-interpreters if you explicitly accept the risk.\n";
                return 1;
            }
        }
    }
    std::unique_ptr<mass::logging::RotatingFileTee> log_tee;
    if (!cfg.log_file.empty()) {
        log_tee = std::make_unique<mass::logging::RotatingFileTee>(cfg.log_file, cfg.log_max_bytes);
    }
    if (!update_pubkey_path.empty()) {
        std::ifstream upf(update_pubkey_path, std::ios::binary);
        if (!upf.is_open()) {
            std::cerr << "[MASS Node " MASS_VERSION_TAG "] Failed to read --update-pubkey file: " << update_pubkey_path << "\n";
            return 1;
        }
        std::ostringstream upss;
        upss << upf.rdbuf();
        mass::node::set_pinned_update_public_key_pem(upss.str());
    }
    if (!enroll_uri.empty()) {
        if (!mass::node::enroll_node_with_join_uri(cfg, enroll_uri)) {
            return 1;
        }
        if (enroll_only) {
            return 0;
        }
    }
    return mass::node::run_node_daemon(cfg);
}
