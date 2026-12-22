#include "mass/config_schema.hpp"
#include "mass/rmm.hpp"

#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <fstream>
#include <memory>
#include <regex>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace mass::config {

namespace {

std::string read_env_raw(const std::string& name) {
    if (name.empty()) return {};
#ifdef _WIN32
    char* val = nullptr;
    std::size_t len = 0;
    if (_dupenv_s(&val, &len, name.c_str()) == 0 && val != nullptr) {
        const std::unique_ptr<char, decltype(&std::free)> guard(val, &std::free);
        return std::string(val);
    }
    return {};
#else
    if (const char* val = std::getenv(name.c_str())) {
        return std::string(val);
    }
    return {};
#endif
}

} // namespace

nlohmann::json SettingDef::to_schema_json() const {
    nlohmann::json v = nlohmann::json::object();
    if (min_val.has_value()) v["min"] = *min_val;
    if (max_val.has_value()) v["max"] = *max_val;
    if (!regex_pattern.empty()) v["regex"] = regex_pattern;
    if (!enum_values.empty()) v["enum"] = enum_values;
    return {
        {"key", key},
        {"label", label},
        {"category", category},
        {"scope", scope},
        {"type", type},
        {"defaultValue", is_secret ? nlohmann::json("") : default_value},
        {"validation", std::move(v)},
        {"envVar", env_var},
        {"description", description},
        {"requiresRestart", requires_restart},
        {"isSecret", is_secret}
    };
}

const std::vector<SettingDef>& global_config_schema() {
    static const std::vector<SettingDef> kSchema = {
        {"startup.bind_host", "Master Bind Host", "Startup", "backend", "string", "0.0.0.0",
         std::nullopt, std::nullopt, R"(^[0-9a-zA-Z.:\-]+$)", {}, "MASS_BIND_HOST",
         "Interface address for Portal HTTPS (:6277) and Node mTLS (:8444) listeners.", true, false},
        {"startup.portal_port", "Portal HTTPS Port", "Startup", "backend", "number", 6277,
         1.0, 65535.0, "", {}, "MASS_PORTAL_PORT",
         "TLS 1.3 HTTPS port used by Android companion app and node enrollment.", true, false},
        {"startup.node_mtls_port", "Node mTLS Port", "Startup", "backend", "number", 8444,
         1.0, 65535.0, "", {}, "MASS_NODE_PORT",
         "Mutual-TLS port for persistent edge node heartbeats and telemetry.", true, false},
        {"startup.webui_enabled", "Enable Master WebUI", "Startup", "backend", "boolean", true,
         std::nullopt, std::nullopt, "", {}, "MASS_WEBUI_ENABLED",
         "Serve the local Mast Operation Mesh control panel.", true, false},
        {"startup.webui_bind_host", "WebUI Bind Host", "Startup", "backend", "string", "127.0.0.1",
         std::nullopt, std::nullopt, R"(^[0-9a-zA-Z.:\-]+$)", {}, "MASS_WEBUI_BIND",
         "Bind address for the WebUI server (keep 127.0.0.1 unless behind WireGuard/Tailscale).", true, false},
        {"startup.webui_port", "WebUI Port", "Startup", "backend", "number", 6280,
         1.0, 65535.0, "", {}, "MASS_WEBUI_PORT",
         "HTTP/HTTPS port for the Master Control Panel WebUI.", true, false},

        {"network.enable_discovery", "LAN UDP Discovery", "Network", "backend", "boolean", true,
         std::nullopt, std::nullopt, "", {}, "MASS_ENABLE_DISCOVERY",
         "Respond to LAN UDP broadcast discovery probes on the Portal port.", true, false},
        {"network.remote_url_override", "Public / VPN URL Override", "Network", "backend", "string", "",
         std::nullopt, std::nullopt, R"(^(|https?://[A-Za-z0-9.\-:\[\]/_]+)$)", {}, "MASS_REMOTE_URL",
         "Optional external URL advertised in pairing codes (e.g. Tailscale MagicDNS URL).", false, false},
        {"network.max_payload_mb", "Max Request Payload (MB)", "Network", "backend", "number", 8,
         1.0, 128.0, "", {}, "MASS_MAX_PAYLOAD_MB",
         "Maximum HTTP request body size accepted by Master APIs.", true, false},
        {"network.pair_rate_limit_per_min", "Pairing Rate Limit (/min)", "Network", "backend", "number", 5,
         1.0, 600.0, "", {}, "MASS_PAIR_RATE_LIMIT",
         "Maximum device pairing attempts allowed per source IP per minute.", true, false},
        {"network.challenge_rate_limit_per_min", "Challenge Rate Limit (/min)", "Network", "backend", "number", 2400,
         10.0, 20000.0, "", {}, "MASS_CHALLENGE_RATE_LIMIT",
         "Maximum auth challenge requests per source IP per minute.", true, false},
        {"network.tunnel_port", "NAT Tunnel mTLS Port", "Network", "backend", "number", 0,
         0.0, 65535.0, "", {}, "MASS_TUNNEL_PORT",
         "Optional dedicated TLS 1.3 mTLS tunnel port for nodes behind NAT/relays (0 = disabled, e.g. 8446).", true, false},

        {"runtime.log_level", "Log Level", "Backend/Runtime", "backend", "enum", "info",
         std::nullopt, std::nullopt, "", {"error", "warn", "info", "debug"}, "MASS_LOG_LEVEL",
         "Server verbosity written to logs/master.log.", false, false},
        {"runtime.log_max_mb", "Max Log File Size (MB)", "Backend/Runtime", "backend", "number", 10,
         1.0, 500.0, "", {}, "MASS_LOG_MAX_MB",
         "Maximum size before rotating master.log.", true, false},
        {"runtime.ai_max_concurrent", "Max Concurrent AI Requests", "Backend/Runtime", "backend", "number", 2,
         1.0, 16.0, "", {}, "MASS_AI_MAX_CONCURRENT",
         "Maximum simultaneous local LLM inference requests handled by SI Mesh.", false, false},
        {"runtime.llm_num_ctx", "LLM Context Window", "Backend/Runtime", "backend", "number", 0,
         0.0, std::nullopt, "", {}, "MASS_LLM_NUM_CTX",
         "Context window token count passed to Ollama / llama.cpp (0 = unlimited / model native).", false, false},
        {"runtime.llm_num_predict", "LLM Max Output Tokens", "Backend/Runtime", "backend", "number", 0,
         0.0, std::nullopt, "", {}, "MASS_LLM_NUM_PREDICT",
         "Maximum output tokens per SI Mesh turn (0 = unlimited).", false, false},
        {"runtime.llm_temperature", "LLM Temperature", "Backend/Runtime", "backend", "number", 0.3,
         0.0, 2.0, "", {}, "MASS_LLM_TEMPERATURE",
         "Sampling temperature for local AI orchestration (lower is more deterministic).", false, false},
        {"runtime.llama_cpp_autostart", "Auto-Start llama.cpp Server", "Backend/Runtime", "backend", "boolean", true,
         std::nullopt, std::nullopt, "", {}, "MASS_LLAMA_CPP_AUTOSTART",
         "Automatically launch llama-server when installed with a local GGUF model and no llama.cpp server is running.", false, false},
        {"runtime.llama_cpp_bin", "llama-server Binary Path", "Backend/Runtime", "backend", "string", "",
         std::nullopt, std::nullopt, "", {}, "MASS_LLAMA_CPP_BIN",
         "Optional full path to llama-server.exe / llama-server (blank = auto-detect from PATH and WinGet).", false, false},
        {"runtime.llama_cpp_model", "llama.cpp Model (.gguf or hf:repo)", "Backend/Runtime", "backend", "string", "",
         std::nullopt, std::nullopt, "", {}, "MASS_LLAMA_CPP_MODEL",
         "Path to a local .gguf model or hf:<org/repo[:quant]> (blank = auto-discover local GGUF models).", false, false},
        {"runtime.llama_cpp_port", "llama.cpp Auto-Start Port", "Backend/Runtime", "backend", "number", 18080,
         1024.0, 65535.0, "", {}, "MASS_LLAMA_CPP_PORT",
         "Localhost TCP port used when Master auto-starts llama-server.", false, false},
        {"runtime.llama_cpp_extra_args", "llama.cpp Extra Arguments", "Backend/Runtime", "backend", "string", "-ngl 99 -c 0 --jinja",
         std::nullopt, std::nullopt, "", {}, "MASS_LLAMA_CPP_ARGS",
         "Extra CLI flags passed to llama-server (-c 0 uses model full native context; --jinja enables tool calling).", false, false},
        {"si.alert_triage_enabled", "Auto-Triage Critical Alerts (SI Mesh)", "Backend/Runtime", "backend", "boolean", false,
         std::nullopt, std::nullopt, "", {}, "MASS_SI_ALERT_TRIAGE",
         "When enabled, qualifying alerts trigger read-only diagnostics + local LLM triage (proposed fixes ALWAYS require human approval).", false, false},
        {"si.alert_triage_timeout_sec", "SI Alert Triage Timeout (sec)", "Backend/Runtime", "backend", "number", 30,
         5.0, 90.0, "", {}, "MASS_SI_TRIAGE_TIMEOUT",
         "Hard timeout per alert triage LLM request so alert storms never stall Master.", false, false},
        {"si.alert_triage_max_concurrent", "SI Alert Triage Max Concurrent", "Backend/Runtime", "backend", "number", 2,
         1.0, 4.0, "", {}, "MASS_SI_TRIAGE_CONC",
         "Maximum concurrent background alert triage workers.", false, false},
        {"si.alert_triage_min_severity", "SI Alert Triage Min Severity", "Backend/Runtime", "backend", "enum", "critical",
         std::nullopt, std::nullopt, "", {"warn", "critical"}, "MASS_SI_TRIAGE_SEV",
         "Minimum alert severity eligible for automatic SI Mesh triage.", false, false},
        {"security.webhook_allow_private_cidrs", "Webhook Private CIDR Allowlist", "Security", "backend", "string", "",
         std::nullopt, std::nullopt, "", {}, "MASS_WEBHOOK_ALLOW_CIDRS",
         "Optional comma-separated private CIDRs allowed for self-hosted webhooks (cloud metadata 169.254.169.254 is always blocked).", false, false},

        {"security.full_access_default", "Full Access Mode (Master Default)", "Security", "backend", "boolean", false,
         std::nullopt, std::nullopt, "", {}, "MASS_FULL_ACCESS_DEFAULT",
         "When disabled (Restricted/Hybrid), write and shell actions require manual approval.", false, false},
        {"security.require_e2e", "Require End-to-End Encryption", "Security", "backend", "boolean", true,
         std::nullopt, std::nullopt, "", {}, "MASS_REQUIRE_E2E",
         "Require AES-GCM end-to-end payload encryption for paired mobile portal requests.", true, false},
        {"security.require_ide_sig", "Require Signed Command Origin", "Security", "backend", "boolean", true,
         std::nullopt, std::nullopt, "", {}, "MASS_REQUIRE_IDE_SIG",
         "Require ECDSA P-256 origin signatures on node actions.", true, false},
        {"security.enforce_node_cert_cn", "Enforce Node Cert CN Binding", "Security", "backend", "boolean", true,
         std::nullopt, std::nullopt, "", {}, "MASS_ENFORCE_NODE_CN",
         "Verify every node mTLS client certificate CN matches its registered node_id.", true, false},
        {"security.require_attestation", "Require Device Attestation", "Security", "backend", "boolean", false,
         std::nullopt, std::nullopt, "", {}, "MASS_REQUIRE_ATTESTATION",
         "Require hardware key attestation when pairing mobile devices.", true, false},
        {"security.power_grace_sec", "Power Countdown Grace (sec)", "Security", "backend", "number", 15,
         0.0, 600.0, "", {}, "MASS_POWER_GRACE_SEC",
         "Default cancellable countdown window before shutdown or restart executes.", false, false},
        {"security.cf_access_client_id", "Cloudflare Access Client ID", "Security", "backend", "string", "",
         std::nullopt, std::nullopt, "", {}, "MASS_CF_ACCESS_CLIENT_ID",
         "Optional service token Client ID when running behind Cloudflare Access.", true, true},
        {"security.cf_access_client_secret", "Cloudflare Access Client Secret", "Security", "backend", "string", "",
         std::nullopt, std::nullopt, "", {}, "MASS_CF_ACCESS_CLIENT_SECRET",
         "Optional service token secret (DPAPI-encrypted at rest, never returned plaintext).", true, true},

        {"ui.theme", "Appearance Theme", "Frontend/UI", "frontend", "enum", "dark",
         std::nullopt, std::nullopt, "", {"dark", "light"}, "",
         "Switch between OLED Dark and crisp Light appearance.", false, false},
        {"ui.liquid_physics", "Liquid Spring Physics", "Frontend/UI", "frontend", "boolean", true,
         std::nullopt, std::nullopt, "", {}, "",
         "Enable elastic spring motion on buttons, switches, and segmented pills.", false, false},
        {"ui.liquid_glass", "Frosted Liquid Glass", "Frontend/UI", "frontend", "boolean", true,
         std::nullopt, std::nullopt, "", {}, "",
         "Enable visionOS translucent backdrop blur surfaces and specular rims.", false, false},
        {"ui.corner_gap_px", "Concentric Corner Gap (px)", "Frontend/UI", "frontend", "number", 1.33,
         0.0, 8.0, "", {}, "",
         "Uniform inset gap around segmented thumbs, switches, and power slider.", false, false},
        {"ui.card_radius_px", "Card Corner Radius (px)", "Frontend/UI", "frontend", "number", 22,
         8.0, 32.0, "", {}, "",
         "Outer corner curvature for top-level bento surfaces and panels.", false, false},
        {"ui.compact_cards", "Compact Node Cards", "Frontend/UI", "frontend", "boolean", false,
         std::nullopt, std::nullopt, "", {}, "",
         "Tighter card density for large homelab and rack fleets.", false, false},
        {"ui.show_activity_panel", "Show Recent Activity Panel", "Frontend/UI", "frontend", "boolean", true,
         std::nullopt, std::nullopt, "", {}, "",
         "Display the live audit feed beside the fleet node grid.", false, false},
        {"ui.slide_to_power", "Slide-to-Power Confirmation", "Frontend/UI", "frontend", "boolean", true,
         std::nullopt, std::nullopt, "", {}, "",
         "Require dragging the iOS power slider before shutdown, restart, or sleep.", false, false},
        {"ui.auto_sync", "Auto-Sync Telemetry", "Frontend/UI", "frontend", "boolean", true,
         std::nullopt, std::nullopt, "", {}, "",
         "Continuously poll fleet telemetry, approvals, and alerts.", false, false},
        {"ui.auto_sync_interval_sec", "Auto-Sync Interval (sec)", "Frontend/UI", "frontend", "number", 5,
         2.0, 120.0, "", {}, "",
         "Polling cadence in seconds for live dashboard updates.", false, false},
        {"ui.desktop_default_fps", "Remote Desktop Default FPS", "Frontend/UI", "frontend", "number", 12,
         1.0, 30.0, "", {}, "",
         "Default MJPEG frame rate when opening Remote Desktop.", false, false},
        {"ui.desktop_default_quality", "Remote Desktop JPEG Quality (%)", "Frontend/UI", "frontend", "number", 70,
         10.0, 100.0, "", {}, "",
         "Default JPEG compression quality (lower saves bandwidth on 5G/WAN).", false, false},

        {"thresholds.cpu_warn_pct", "CPU Warning Threshold (%)", "Thresholds", "frontend", "number", 80,
         40.0, 99.0, "", {}, "", "CPU percentage that highlights the bar in amber.", false, false},
        {"thresholds.cpu_crit_pct", "CPU Critical Threshold (%)", "Thresholds", "frontend", "number", 92,
         50.0, 100.0, "", {}, "", "CPU percentage that highlights the bar in red.", false, false},
        {"thresholds.ram_warn_pct", "RAM Warning Threshold (%)", "Thresholds", "frontend", "number", 80,
         40.0, 99.0, "", {}, "", "RAM utilization percentage for amber warning.", false, false},
        {"thresholds.ram_crit_pct", "RAM Critical Threshold (%)", "Thresholds", "frontend", "number", 92,
         50.0, 100.0, "", {}, "", "RAM utilization percentage for red critical alert.", false, false},
        {"thresholds.disk_warn_pct", "Disk Warning Threshold (%)", "Thresholds", "frontend", "number", 80,
         40.0, 99.0, "", {}, "", "Peak disk utilization percentage for amber warning.", false, false},
        {"thresholds.disk_crit_pct", "Disk Critical Threshold (%)", "Thresholds", "frontend", "number", 92,
         50.0, 100.0, "", {}, "", "Peak disk utilization percentage for red critical alert.", false, false},
        {"thresholds.temp_warn_c", "Temperature Warning (°C)", "Thresholds", "frontend", "number", 75,
         50.0, 100.0, "", {}, "", "CPU/GPU thermal warning threshold in Celsius.", false, false},
        {"thresholds.temp_crit_c", "Temperature Critical (°C)", "Thresholds", "frontend", "number", 88,
         60.0, 110.0, "", {}, "", "CPU/GPU thermal critical threshold in Celsius.", false, false},

        {"advanced.ai_endpoints_json", "Custom Local AI Endpoints (JSON)", "Advanced", "backend", "json", nlohmann::json::array(),
         std::nullopt, std::nullopt, "", {}, "MASS_AI_ENDPOINTS",
         "JSON array of local OpenAI/Ollama base URLs (e.g. [\"http://127.0.0.1:11434\"]).", false, false},
        {"advanced.audit_fetch_limit", "Audit Log Fetch Limit", "Advanced", "frontend", "number", 100,
         10.0, 1000.0, "", {}, "",
         "Maximum number of audit log entries loaded per request in WebUI.", false, false},
        {"advanced.backup_default_retention_days", "Default Backup Retention (days)", "Advanced", "backend", "number", 30,
         1.0, 3650.0, "", {}, "MASS_BACKUP_RETENTION_DAYS",
         "Default retention period for newly created Cloud Backup targets.", false, false}
    };
    return kSchema;
}

const SettingDef* find_setting_def(const std::string& key) {
    for (const auto& d : global_config_schema()) {
        if (d.key == key) return &d;
    }
    return nullptr;
}

ConfigStore::ConfigStore(std::filesystem::path config_path)
    : path_(std::move(config_path)) {}

bool ConfigStore::load() {
    std::lock_guard<std::mutex> lk(mu_);
    user_overrides_.clear();
    std::error_code ec;
    if (!std::filesystem::is_regular_file(path_, ec)) return true;
    std::ifstream ifs(path_, std::ios::binary);
    if (!ifs) return false;
    auto parsed = nlohmann::json::parse(ifs, nullptr, false);
    if (!parsed.is_object()) return false;
    const auto& src = (parsed.contains("settings") && parsed["settings"].is_object()) ? parsed["settings"] : parsed;
    for (auto it = src.begin(); it != src.end(); ++it) {
        const auto* def = find_setting_def(it.key());
        if (!def) continue;
        if (def->is_secret) {
            if (it.value().is_string() && !it.value().get<std::string>().empty()) {
                user_overrides_[it.key()] = it.value();
            }
        } else if (validate_value(*def, it.value()).empty()) {
            user_overrides_[it.key()] = it.value();
        }
    }
    return true;
}

bool ConfigStore::save_atomic() const {
    std::lock_guard<std::mutex> lk(mu_);
    return save_atomic_locked();
}

bool ConfigStore::save_atomic_locked() const {
    nlohmann::json root = {
        {"schema_version", 1},
        {"settings", nlohmann::json::object()}
    };
    for (const auto& [k, v] : user_overrides_) {
        root["settings"][k] = v;
    }
    std::error_code ec;
    if (path_.has_parent_path()) {
        std::filesystem::create_directories(path_.parent_path(), ec);
    }
    auto tmp = path_;
    tmp += ".tmp";
    {
        std::ofstream ofs(tmp, std::ios::binary | std::ios::trunc);
        if (!ofs) return false;
        const std::string dumped = root.dump(2) + "\n";
        ofs.write(dumped.data(), static_cast<std::streamsize>(dumped.size()));
        ofs.flush();
        if (!ofs.good()) return false;
    }
#ifdef _WIN32
    if (!MoveFileExW(tmp.wstring().c_str(), path_.wstring().c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        std::filesystem::remove(tmp, ec);
        return false;
    }
    return true;
#else
    std::filesystem::rename(tmp, path_, ec);
    if (ec) {
        std::filesystem::remove(tmp, ec);
        return false;
    }
    return true;
#endif
}

std::optional<nlohmann::json> ConfigStore::read_env_typed(const SettingDef& def) const {
    const std::string raw = read_env_raw(def.env_var);
    if (raw.empty()) return std::nullopt;
    if (def.type == "boolean") {
        if (raw == "1" || raw == "true" || raw == "TRUE" || raw == "yes") return true;
        if (raw == "0" || raw == "false" || raw == "FALSE" || raw == "no") return false;
        return std::nullopt;
    }
    if (def.type == "number") {
        try {
            const double d = std::stod(raw);
            if (!std::isfinite(d)) return std::nullopt;
            if (validate_value(def, d).empty()) return d;
        } catch (...) {}
        return std::nullopt;
    }
    if (def.type == "json") {
        auto parsed = nlohmann::json::parse(raw, nullptr, false);
        if (!parsed.is_discarded()) return parsed;
        nlohmann::json arr = nlohmann::json::array();
        std::string cur;
        for (char c : raw) {
            if (c == ',' || c == ';') {
                if (!cur.empty()) { arr.push_back(cur); cur.clear(); }
            } else cur.push_back(c);
        }
        if (!cur.empty()) arr.push_back(cur);
        return arr;
    }
    if (validate_value(def, raw).empty()) return raw;
    return std::nullopt;
}

std::string ConfigStore::validate_value(const SettingDef& def, const nlohmann::json& val) const {
    if (def.type == "boolean") {
        if (!val.is_boolean()) return "Expected boolean value";
        return {};
    }
    if (def.type == "number") {
        if (!val.is_number()) return "Expected numeric value";
        const double d = val.get<double>();
        if (!std::isfinite(d)) return "Number must be finite";
        if (def.min_val.has_value() && d < *def.min_val) {
            return "Value below minimum (" + std::to_string(*def.min_val) + ")";
        }
        if (def.max_val.has_value() && d > *def.max_val) {
            return "Value exceeds maximum (" + std::to_string(*def.max_val) + ")";
        }
        return {};
    }
    if (def.type == "enum") {
        if (!val.is_string()) return "Expected string enum value";
        const std::string s = val.get<std::string>();
        if (std::find(def.enum_values.begin(), def.enum_values.end(), s) == def.enum_values.end()) {
            return "Invalid option '" + s + "'";
        }
        return {};
    }
    if (def.type == "string") {
        if (!val.is_string()) return "Expected string value";
        const std::string s = val.get<std::string>();
        if (s.size() > 4096) return "String exceeds 4096 characters";
        if (!def.regex_pattern.empty()) {
            try {
                if (!std::regex_match(s, std::regex(def.regex_pattern))) {
                    return "Value does not match required format";
                }
            } catch (...) {}
        }
        return {};
    }
    if (def.type == "json") {
        if (!val.is_array() && !val.is_object()) return "Expected JSON array or object";
        return {};
    }
    return "Unknown setting type";
}

nlohmann::json ConfigStore::get_effective_locked(const std::string& key) const {
    const auto* def = find_setting_def(key);
    if (!def) return nullptr;
    if (auto it = user_overrides_.find(key); it != user_overrides_.end()) {
        if (def->is_secret && it->second.is_string()) {
            return rmm::unprotect_secret(it->second.get<std::string>()).value_or("");
        }
        return it->second;
    }
    if (auto env_v = read_env_typed(*def); env_v.has_value()) {
        return *env_v;
    }
    return def->default_value;
}

std::string ConfigStore::get_source_locked(const std::string& key) const {
    if (user_overrides_.count(key)) return "user";
    const auto* def = find_setting_def(key);
    if (def && read_env_typed(*def).has_value()) return "env";
    return "default";
}

nlohmann::json ConfigStore::get_effective(const std::string& key) const {
    std::lock_guard<std::mutex> lk(mu_);
    return get_effective_locked(key);
}

std::string ConfigStore::get_source(const std::string& key) const {
    std::lock_guard<std::mutex> lk(mu_);
    return get_source_locked(key);
}

std::string ConfigStore::get_string(const std::string& key) const {
    const auto v = get_effective(key);
    return v.is_string() ? v.get<std::string>() : "";
}

double ConfigStore::get_number(const std::string& key) const {
    const auto v = get_effective(key);
    return v.is_number() ? v.get<double>() : 0.0;
}

int ConfigStore::get_int(const std::string& key) const {
    return static_cast<int>(std::llround(get_number(key)));
}

bool ConfigStore::get_bool(const std::string& key) const {
    const auto v = get_effective(key);
    return v.is_boolean() ? v.get<bool>() : false;
}

PatchResult ConfigStore::patch(const nlohmann::json& updates) {
    std::lock_guard<std::mutex> lk(mu_);
    PatchResult res;
    if (!updates.is_object()) {
        res.error_summary = "Settings payload must be a JSON object";
        return res;
    }

    std::unordered_map<std::string, nlohmann::json> staged = user_overrides_;
    for (auto it = updates.begin(); it != updates.end(); ++it) {
        const auto* def = find_setting_def(it.key());
        if (!def) {
            res.errors[it.key()] = "Unknown setting key";
            continue;
        }
        if (def->is_secret) {
            if (!it.value().is_string()) {
                res.errors[it.key()] = "Secret must be a string";
                continue;
            }
            const std::string s = it.value().get<std::string>();
            if (s.empty() || s == kSecretMask) continue;
            staged[it.key()] = rmm::protect_secret(s);
            res.applied_keys.push_back(it.key());
            if (def->requires_restart) res.restart_keys.push_back(it.key());
            continue;
        }
        const std::string err = validate_value(*def, it.value());
        if (!err.empty()) {
            res.errors[it.key()] = err;
            continue;
        }
        staged[it.key()] = it.value();
        res.applied_keys.push_back(it.key());
        if (def->requires_restart) res.restart_keys.push_back(it.key());
    }

    auto eff_int = [&](const std::string& k) -> int {
        if (auto it = staged.find(k); it != staged.end() && it->second.is_number()) return static_cast<int>(it->second.get<double>());
        return static_cast<int>(get_effective_locked(k).get<double>());
    };
    const int p_portal = eff_int("startup.portal_port");
    const int p_node = eff_int("startup.node_mtls_port");
    const int p_webui = eff_int("startup.webui_port");
    if (p_portal == p_node) res.errors["startup.node_mtls_port"] = "Node mTLS port cannot equal Portal HTTPS port";
    if (p_webui == p_portal || p_webui == p_node) res.errors["startup.webui_port"] = "WebUI port collides with Portal or Node port";

    for (const auto& [wk, ck] : std::vector<std::pair<std::string, std::string>>{
             {"thresholds.cpu_warn_pct", "thresholds.cpu_crit_pct"},
             {"thresholds.ram_warn_pct", "thresholds.ram_crit_pct"},
             {"thresholds.disk_warn_pct", "thresholds.disk_crit_pct"},
             {"thresholds.temp_warn_c", "thresholds.temp_crit_c"}}) {
        if (eff_int(wk) >= eff_int(ck)) {
            res.errors[wk] = "Warning threshold must be strictly less than Critical threshold";
        }
    }

    if (!res.errors.empty()) {
        res.ok = false;
        res.error_summary = "Validation failed for " + std::to_string(res.errors.size()) + " setting(s)";
        return res;
    }

    user_overrides_ = std::move(staged);
    for (const auto& rk : res.restart_keys) pending_restart_.insert(rk);
    if (!save_atomic_locked()) {
        res.ok = false;
        res.error_summary = "Failed to persist config.json atomically";
        return res;
    }
    res.ok = true;
    return res;
}

PatchResult ConfigStore::reset(const std::string& key, const std::string& category, bool reset_all) {
    std::lock_guard<std::mutex> lk(mu_);
    PatchResult res;
    for (const auto& def : global_config_schema()) {
        const bool match = reset_all ||
            (!key.empty() && def.key == key) ||
            (!category.empty() && def.category == category);
        if (!match) continue;
        if (user_overrides_.erase(def.key) > 0) {
            res.applied_keys.push_back(def.key);
            if (def.requires_restart) {
                pending_restart_.insert(def.key);
                res.restart_keys.push_back(def.key);
            }
        }
    }
    if (!save_atomic_locked()) {
        res.ok = false;
        res.error_summary = "Failed to persist config.json after reset";
        return res;
    }
    res.ok = true;
    return res;
}

nlohmann::json ConfigStore::to_api_json() const {
    std::lock_guard<std::mutex> lk(mu_);
    nlohmann::json schema_arr = nlohmann::json::array();
    nlohmann::json values_obj = nlohmann::json::object();
    nlohmann::json sources_obj = nlohmann::json::object();
    nlohmann::json secrets_set = nlohmann::json::object();

    for (const auto& def : global_config_schema()) {
        schema_arr.push_back(def.to_schema_json());
        const auto val = get_effective_locked(def.key);
        const auto src = get_source_locked(def.key);
        sources_obj[def.key] = src;
        if (def.is_secret) {
            const bool has = val.is_string() && !val.get<std::string>().empty();
            secrets_set[def.key] = has;
            values_obj[def.key] = has ? kSecretMask : "";
        } else {
            values_obj[def.key] = val;
        }
    }
    nlohmann::json pr = nlohmann::json::array();
    for (const auto& k : pending_restart_) pr.push_back(k);

    return {
        {"ok", true},
        {"schema", std::move(schema_arr)},
        {"values", std::move(values_obj)},
        {"sources", std::move(sources_obj)},
        {"secrets_configured", std::move(secrets_set)},
        {"restart_required", !pending_restart_.empty()},
        {"pending_restart_keys", std::move(pr)}
    };
}

nlohmann::json ConfigStore::export_non_secret_json() const {
    std::lock_guard<std::mutex> lk(mu_);
    nlohmann::json out = {
        {"format", "mast-config-v1"},
        {"secrets_excluded", true},
        {"settings", nlohmann::json::object()}
    };
    for (const auto& def : global_config_schema()) {
        if (def.is_secret) continue;
        out["settings"][def.key] = get_effective_locked(def.key);
    }
    return out;
}

PatchResult ConfigStore::import_json(const nlohmann::json& payload) {
    const nlohmann::json& src = (payload.is_object() && payload.contains("settings") && payload["settings"].is_object())
        ? payload["settings"] : payload;
    nlohmann::json filtered = nlohmann::json::object();
    if (src.is_object()) {
        for (auto it = src.begin(); it != src.end(); ++it) {
            const auto* def = find_setting_def(it.key());
            if (!def || def->is_secret) continue;
            filtered[it.key()] = it.value();
        }
    }
    return patch(filtered);
}

bool ConfigStore::restart_required() const {
    std::lock_guard<std::mutex> lk(mu_);
    return !pending_restart_.empty();
}

std::vector<std::string> ConfigStore::pending_restart_keys() const {
    std::lock_guard<std::mutex> lk(mu_);
    return std::vector<std::string>(pending_restart_.begin(), pending_restart_.end());
}

} // namespace mass::config
