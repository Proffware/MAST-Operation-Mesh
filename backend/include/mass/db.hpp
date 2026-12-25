#pragma once

#include <cstdint>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

struct sqlite3;

namespace mass::storage {

struct SqliteDeleter {
    void operator()(sqlite3* db) const noexcept;
};

using SqlitePtr = std::unique_ptr<sqlite3, SqliteDeleter>;

struct PairedDevice {
    int id = 1;
    std::string device_public_key_pem;
    std::string paired_at;
};

struct NodeRecord {
    std::string node_id;
    std::string hostname;
    std::string ip;
    std::string role;
    std::string status;
    std::string public_key;
    std::string last_seen;
    std::string mac_address = "";
};

struct AuditLogEntry {
    int64_t id = 0;
    std::string actor;
    std::string action;
    std::string target_node;
    std::string status;
    std::string created_at;
};

enum class PairResult {
    Success,
    AlreadyPaired, // 409 Conflict
    InvalidKey,    // 400 Bad Request
    DbError        // 500 Internal Server Error
};

enum class NodeRegisterResult {
    Registered,
    Updated,
    DbError
};

struct JoinTokenSpec {
    int ttl_seconds = 600;
    std::string bound_node_id;
    bool allow_reenroll = false;
    std::int64_t org_id = 1;
    std::int64_t client_id = 1;
    std::int64_t site_id = 1;
    std::int64_t group_id = 1;
    std::string created_by;
};

struct JoinTokenMeta {
    std::string id;
    std::string bound_node_id;
    bool allow_reenroll = false;
    std::int64_t org_id = 1;
    std::int64_t client_id = 1;
    std::int64_t site_id = 1;
    std::int64_t group_id = 1;
    std::string created_by;
    std::int64_t created_at = 0;
    std::int64_t expires_at = 0;
    bool revoked = false;
};

struct ConsumedJoinToken {
    std::string id;
    std::string bound_node_id;
    bool allow_reenroll = false;
    std::int64_t org_id = 1;
    std::int64_t client_id = 1;
    std::int64_t site_id = 1;
    std::int64_t group_id = 1;
    std::string created_by;
};

struct RevokedCertRecord {
    std::string serial;
    std::string node_id;
    std::int64_t revoked_at = 0;
    std::string reason;
};

class Database {
public:
    explicit Database(const std::filesystem::path& db_path);
    ~Database() = default;

    Database(const Database&) = delete;
    Database& operator=(const Database&) = delete;
    Database(Database&&) noexcept = delete;
    Database& operator=(Database&&) noexcept = delete;

    bool init_schema();

    std::optional<PairedDevice> get_paired_device();
    PairResult pair_device_exclusive(const std::string& device_public_key_pem);
    bool revoke_paired_device();

    std::optional<std::string> get_ide_public_key();
    PairResult register_ide_public_key(const std::string& device_public_key_pem,
                                       const std::string& label = "DynaMicPlato");
    bool revoke_ide_client();

    bool store_pair_code(const std::string& code, int ttl_seconds = 60);
    bool consume_pair_code(const std::string& code, int max_failed_attempts = 5);

    bool store_node_join_token(const std::string& token, int ttl_seconds = 600,
                               const std::string& bound_node_id = "",
                               bool allow_reenroll = false);
    bool store_node_join_token_scoped(const std::string& token,
                                      const JoinTokenSpec& spec,
                                      std::string* out_token_id = nullptr);
    bool consume_node_join_token(const std::string& token, int max_failed_attempts = 5,
                                 const std::string& requested_node_id = "",
                                 bool* out_allow_reenroll = nullptr);
    bool consume_node_join_token_scoped(const std::string& token,
                                        int max_failed_attempts,
                                        const std::string& requested_node_id,
                                        ConsumedJoinToken* out_consumed);
    std::vector<JoinTokenMeta> list_active_join_tokens(std::int64_t client_scope_id = 0);
    bool revoke_node_join_token(const std::string& token_id, std::int64_t client_scope_id = 0);

    bool revoke_cert(const std::string& serial, const std::string& node_id, const std::string& reason = "");
    bool is_cert_revoked(const std::string& serial) const;
    std::vector<RevokedCertRecord> list_revoked_certs();

    NodeRegisterResult register_or_update_node(const NodeRecord& node, int deprecated_max_nodes = 0);
    std::vector<NodeRecord> list_nodes();
    std::optional<NodeRecord> get_node(const std::string& node_id);
    bool delete_node(const std::string& node_id);
    int mark_stale_nodes_offline(int stale_seconds = 20);
    int count_active_nodes();

    bool append_audit_log(
        const std::string& actor,
        const std::string& action,
        const std::string& target_node,
        const std::string& status);
    std::vector<AuditLogEntry> list_recent_audit_logs(int limit = 50);

    bool get_full_access();
    bool set_full_access(bool enabled);

    std::optional<std::string> get_setting(const std::string& key);
    bool set_setting(const std::string& key, const std::string& value);
    bool delete_setting(const std::string& key);

private:
    SqlitePtr db_;
    mutable std::mutex mutex_;
};

} // namespace mass::storage
