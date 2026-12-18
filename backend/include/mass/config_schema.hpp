#pragma once

#include <filesystem>
#include <mutex>
#include <nlohmann/json.hpp>
#include <optional>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

namespace mass::config {

struct SettingDef {
    std::string key;
    std::string label;
    std::string category;        // Startup | Network | Backend/Runtime | Security | Frontend/UI | Thresholds | Advanced
    std::string scope;           // "backend" | "frontend"
    std::string type;            // "string" | "number" | "boolean" | "enum" | "json"
    nlohmann::json default_value;
    std::optional<double> min_val;
    std::optional<double> max_val;
    std::string regex_pattern;
    std::vector<std::string> enum_values;
    std::string env_var;
    std::string description;
    bool requires_restart = false;
    bool is_secret = false;

    nlohmann::json to_schema_json() const;
};

struct PatchResult {
    bool ok = false;
    std::vector<std::string> applied_keys;
    std::vector<std::string> restart_keys;
    std::unordered_map<std::string, std::string> errors;
    std::string error_summary;
};

const std::vector<SettingDef>& global_config_schema();
const SettingDef* find_setting_def(const std::string& key);

class ConfigStore {
public:
    static constexpr const char* kSecretMask = "••••••••";

    explicit ConfigStore(std::filesystem::path config_path = "config.json");

    bool load();
    bool save_atomic() const;

    // Effective value with strict precedence: Saved User Setting > Env Var > Schema Default
    nlohmann::json get_effective(const std::string& key) const;
    std::string get_source(const std::string& key) const; // "user" | "env" | "default"

    std::string get_string(const std::string& key) const;
    double get_number(const std::string& key) const;
    int get_int(const std::string& key) const;
    bool get_bool(const std::string& key) const;

    // Validate & apply partial update; persists atomically if valid
    PatchResult patch(const nlohmann::json& updates);

    // Reset single key, category, or "all" back to defaults (clears saved user overrides)
    PatchResult reset(const std::string& key, const std::string& category, bool reset_all);

    // Full API payload: schema + masked values + sources + restart_required + pending_restart_keys
    nlohmann::json to_api_json() const;

    // Export/import JSON strictly excluding isSecret fields
    nlohmann::json export_non_secret_json() const;
    PatchResult import_json(const nlohmann::json& payload);

    bool restart_required() const;
    std::vector<std::string> pending_restart_keys() const;

private:
    nlohmann::json get_effective_locked(const std::string& key) const;
    std::string get_source_locked(const std::string& key) const;
    std::optional<nlohmann::json> read_env_typed(const SettingDef& def) const;
    std::string validate_value(const SettingDef& def, const nlohmann::json& val) const;
    bool save_atomic_locked() const;

    std::filesystem::path path_;
    mutable std::mutex mu_;
    std::unordered_map<std::string, nlohmann::json> user_overrides_; // secrets stored DPAPI-encrypted
    std::set<std::string> pending_restart_;
};

} // namespace mass::config
