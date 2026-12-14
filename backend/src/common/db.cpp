#include "mass/db.hpp"
#include "mass/crypto.hpp"

#include <sqlite3.h>

namespace mass::storage {

namespace {

struct StmtDeleter {
    void operator()(sqlite3_stmt* stmt) const noexcept {
        if (stmt) sqlite3_finalize(stmt);
    }
};

using StmtPtr = std::unique_ptr<sqlite3_stmt, StmtDeleter>;

StmtPtr prepare(sqlite3* db, const char* sql) {
    sqlite3_stmt* raw = nullptr;
    if (sqlite3_prepare_v2(db, sql, -1, &raw, nullptr) != SQLITE_OK) {
        if (raw) sqlite3_finalize(raw);
        return nullptr;
    }
    return StmtPtr(raw);
}

std::string col_text(sqlite3_stmt* stmt, int col) {
    const unsigned char* txt = sqlite3_column_text(stmt, col);
    return txt ? reinterpret_cast<const char*>(txt) : "";
}

} // namespace

void SqliteDeleter::operator()(sqlite3* db) const noexcept {
    if (db) sqlite3_close_v2(db);
}

Database::Database(const std::filesystem::path& db_path) {
    sqlite3* raw = nullptr;
    if (sqlite3_open_v2(
            db_path.string().c_str(),
            &raw,
            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
            nullptr) == SQLITE_OK) {
        db_.reset(raw);
        sqlite3_busy_timeout(db_.get(), 5000);
        sqlite3_exec(db_.get(), "PRAGMA journal_mode=WAL; PRAGMA secure_delete=ON;", nullptr, nullptr, nullptr);
    } else if (raw) {
        sqlite3_close_v2(raw);
    }
}

bool Database::init_schema() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!db_) return false;

    const char* ddl = R"SQL(
        CREATE TABLE IF NOT EXISTS paired_device (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            device_public_key_pem TEXT NOT NULL,
            paired_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
        );

        CREATE TABLE IF NOT EXISTS pair_codes (
            code TEXT PRIMARY KEY,
            expires_at INTEGER NOT NULL,
            failed_attempts INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS node_join_tokens (
            token TEXT PRIMARY KEY,
            expires_at INTEGER NOT NULL,
            failed_attempts INTEGER NOT NULL DEFAULT 0,
            bound_node_id TEXT NOT NULL DEFAULT '',
            allow_reenroll INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS nodes (
            node_id TEXT PRIMARY KEY,
            hostname TEXT NOT NULL,
            ip TEXT NOT NULL,
            role TEXT NOT NULL,
            status TEXT NOT NULL,
            public_key TEXT NOT NULL,
            last_seen TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
            mac_address TEXT NOT NULL DEFAULT ''
        );

        CREATE INDEX IF NOT EXISTS idx_nodes_ip_hostname ON nodes(ip, hostname);

        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            actor TEXT NOT NULL,
            action TEXT NOT NULL,
            target_node TEXT NOT NULL,
            status TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
        );

        CREATE TABLE IF NOT EXISTS portal_settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL,
            updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
        );

        CREATE TABLE IF NOT EXISTS ide_clients (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            public_key_pem TEXT NOT NULL,
            label TEXT NOT NULL DEFAULT 'DynaMicPlato',
            registered_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
        );
    )SQL";

    if (sqlite3_exec(db_.get(), ddl, nullptr, nullptr, nullptr) != SQLITE_OK) {
        return false;
    }

    // Best-effort schema migration for existing mass_state.db files (fails silently if column exists)
    sqlite3_exec(
        db_.get(),
        "ALTER TABLE nodes ADD COLUMN mac_address TEXT NOT NULL DEFAULT '';",
        nullptr, nullptr, nullptr);
    sqlite3_exec(
        db_.get(),
        "ALTER TABLE pair_codes ADD COLUMN failed_attempts INTEGER NOT NULL DEFAULT 0;",
        nullptr, nullptr, nullptr);
    sqlite3_exec(
        db_.get(),
        "ALTER TABLE node_join_tokens ADD COLUMN bound_node_id TEXT NOT NULL DEFAULT '';",
        nullptr, nullptr, nullptr);
    sqlite3_exec(
        db_.get(),
        "ALTER TABLE node_join_tokens ADD COLUMN allow_reenroll INTEGER NOT NULL DEFAULT 0;",
        nullptr, nullptr, nullptr);
    return true;
}

std::optional<PairedDevice> Database::get_paired_device() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!db_) return std::nullopt;

    auto stmt = prepare(db_.get(),
        "SELECT id, device_public_key_pem, paired_at FROM paired_device WHERE id = 1;");
    if (!stmt) return std::nullopt;

    if (sqlite3_step(stmt.get()) == SQLITE_ROW) {
        PairedDevice dev;
        dev.id = sqlite3_column_int(stmt.get(), 0);
        dev.device_public_key_pem = col_text(stmt.get(), 1);
        dev.paired_at = col_text(stmt.get(), 2);
        return dev;
    }
    return std::nullopt;
}

PairResult Database::pair_device_exclusive(const std::string& device_public_key_pem) {
    if (!crypto::is_valid_ecdsa_p256_public_key_pem(device_public_key_pem)) {
        return PairResult::InvalidKey;
    }

    std::lock_guard<std::mutex> lock(mutex_);
    if (!db_) return PairResult::DbError;

    auto check_stmt = prepare(db_.get(), "SELECT COUNT(*) FROM paired_device;");
    if (!check_stmt || sqlite3_step(check_stmt.get()) != SQLITE_ROW) {
        return PairResult::DbError;
    }
    if (sqlite3_column_int(check_stmt.get(), 0) >= 1) {
        return PairResult::AlreadyPaired;
    }

    auto ins_stmt = prepare(db_.get(),
        "INSERT INTO paired_device (id, device_public_key_pem) VALUES (1, ?);");
    if (!ins_stmt) return PairResult::DbError;

    sqlite3_bind_text(ins_stmt.get(), 1, device_public_key_pem.c_str(), -1, SQLITE_TRANSIENT);
    const int rc = sqlite3_step(ins_stmt.get());
    if (rc == SQLITE_CONSTRAINT) {
        return PairResult::AlreadyPaired;
    }
    return (rc == SQLITE_DONE) ? PairResult::Success : PairResult::DbError;
}

bool Database::revoke_paired_device() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!db_) return false;
    return sqlite3_exec(db_.get(), "DELETE FROM paired_device;", nullptr, nullptr, nullptr) == SQLITE_OK;
}

std::optional<std::string> Database::get_ide_public_key() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!db_) return std::nullopt;
    auto stmt = prepare(db_.get(),
        "SELECT public_key_pem FROM ide_clients WHERE id = 1;");
    if (!stmt) return std::nullopt;
    if (sqlite3_step(stmt.get()) == SQLITE_ROW) {
        return col_text(stmt.get(), 0);
    }
    return std::nullopt;
}

PairResult Database::register_ide_public_key(
    const std::string& device_public_key_pem,
    const std::string& label) {
    if (!crypto::is_valid_ecdsa_p256_public_key_pem(device_public_key_pem)) {
        return PairResult::InvalidKey;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    if (!db_) return PairResult::DbError;

    auto cur_stmt = prepare(db_.get(), "SELECT public_key_pem FROM ide_clients WHERE id = 1;");
    if (!cur_stmt) return PairResult::DbError;
    if (sqlite3_step(cur_stmt.get()) == SQLITE_ROW) {
        const std::string existing = col_text(cur_stmt.get(), 0);
        return crypto::constant_time_equals(existing, device_public_key_pem)
            ? PairResult::Success
            : PairResult::AlreadyPaired;
    }

    auto ins_stmt = prepare(db_.get(),
        "INSERT INTO ide_clients (id, public_key_pem, label) VALUES (1, ?, ?);");
    if (!ins_stmt) return PairResult::DbError;
    sqlite3_bind_text(ins_stmt.get(), 1, device_public_key_pem.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(ins_stmt.get(), 2, label.c_str(), -1, SQLITE_TRANSIENT);
    const int rc = sqlite3_step(ins_stmt.get());
    if (rc == SQLITE_CONSTRAINT) return PairResult::AlreadyPaired;
    return (rc == SQLITE_DONE) ? PairResult::Success : PairResult::DbError;
}

bool Database::revoke_ide_client() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!db_) return false;
    return sqlite3_exec(db_.get(), "DELETE FROM ide_clients;", nullptr, nullptr, nullptr) == SQLITE_OK;
}

bool Database::store_pair_code(const std::string& code, int ttl_seconds) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!db_) return false;

    sqlite3_exec(db_.get(), "DELETE FROM pair_codes WHERE expires_at <= unixepoch('now');",
                 nullptr, nullptr, nullptr);

    auto stmt = prepare(db_.get(),
        "INSERT OR REPLACE INTO pair_codes (code, expires_at, failed_attempts) VALUES (?, unixepoch('now') + ?, 0);");
    if (!stmt) return false;
    sqlite3_bind_text(stmt.get(), 1, code.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt.get(), 2, ttl_seconds);
    return sqlite3_step(stmt.get()) == SQLITE_DONE;
}

bool Database::consume_pair_code(const std::string& code, int max_failed_attempts) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!db_ || code.empty()) return false;

    const int attempt_limit = (max_failed_attempts > 0) ? max_failed_attempts : 5;
    sqlite3_exec(db_.get(), "DELETE FROM pair_codes WHERE expires_at <= unixepoch('now');",
                 nullptr, nullptr, nullptr);

    auto sel = prepare(db_.get(),
        "SELECT code FROM pair_codes WHERE expires_at > unixepoch('now') AND failed_attempts < ?;");
    if (!sel) return false;
    sqlite3_bind_int(sel.get(), 1, attempt_limit);

    std::string matched_code;
    while (sqlite3_step(sel.get()) == SQLITE_ROW) {
        const std::string cand = col_text(sel.get(), 0);
        if (crypto::constant_time_equals(cand, code) && matched_code.empty()) {
            matched_code = cand;
        }
    }
    if (matched_code.empty()) {
        // Count failed guesses globally across active codes and burn any code reaching the limit.
        sqlite3_exec(db_.get(),
            "UPDATE pair_codes SET failed_attempts = failed_attempts + 1 WHERE expires_at > unixepoch('now');",
            nullptr, nullptr, nullptr);
        auto burn = prepare(db_.get(), "DELETE FROM pair_codes WHERE failed_attempts >= ?;");
        if (burn) {
            sqlite3_bind_int(burn.get(), 1, attempt_limit);
            sqlite3_step(burn.get());
        }
        return false;
    }

    auto del = prepare(db_.get(), "DELETE FROM pair_codes WHERE code = ?;");
    if (!del) return false;
    sqlite3_bind_text(del.get(), 1, matched_code.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(del.get()) != SQLITE_DONE) return false;
    return sqlite3_changes(db_.get()) > 0;
}

bool Database::store_node_join_token(const std::string& token, int ttl_seconds,
                                     const std::string& bound_node_id,
                                     bool allow_reenroll) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!db_ || token.empty()) return false;

    const int ttl = (ttl_seconds > 0) ? ttl_seconds : 600;
    sqlite3_exec(db_.get(), "DELETE FROM node_join_tokens WHERE expires_at <= unixepoch('now');",
                 nullptr, nullptr, nullptr);

    auto stmt = prepare(db_.get(),
        "INSERT OR REPLACE INTO node_join_tokens (token, expires_at, failed_attempts, bound_node_id, allow_reenroll) "
        "VALUES (?, unixepoch('now') + ?, 0, ?, ?);");
    if (!stmt) return false;
    sqlite3_bind_text(stmt.get(), 1, token.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt.get(), 2, ttl);
    sqlite3_bind_text(stmt.get(), 3, bound_node_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt.get(), 4, allow_reenroll ? 1 : 0);
    return sqlite3_step(stmt.get()) == SQLITE_DONE;
}

bool Database::consume_node_join_token(const std::string& token, int max_failed_attempts,
                                       const std::string& requested_node_id,
                                       bool* out_allow_reenroll) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!db_ || token.empty()) return false;
    if (out_allow_reenroll) *out_allow_reenroll = false;

    const int attempt_limit = (max_failed_attempts > 0) ? max_failed_attempts : 5;
    sqlite3_exec(db_.get(), "DELETE FROM node_join_tokens WHERE expires_at <= unixepoch('now');",
                 nullptr, nullptr, nullptr);

    auto sel = prepare(db_.get(),
        "SELECT token, bound_node_id, allow_reenroll FROM node_join_tokens "
        "WHERE expires_at > unixepoch('now') AND failed_attempts < ?;");
    if (!sel) return false;
    sqlite3_bind_int(sel.get(), 1, attempt_limit);

    std::string matched;
    std::string matched_bound_node;
    bool matched_reenroll = false;
    while (sqlite3_step(sel.get()) == SQLITE_ROW) {
        const std::string cand = col_text(sel.get(), 0);
        if (crypto::constant_time_equals(cand, token) && matched.empty()) {
            matched = cand;
            matched_bound_node = col_text(sel.get(), 1);
            matched_reenroll = (sqlite3_column_int(sel.get(), 2) != 0);
        }
    }
    if (matched.empty()) {
        sqlite3_exec(db_.get(),
            "UPDATE node_join_tokens SET failed_attempts = failed_attempts + 1 WHERE expires_at > unixepoch('now');",
            nullptr, nullptr, nullptr);
        auto burn = prepare(db_.get(), "DELETE FROM node_join_tokens WHERE failed_attempts >= ?;");
        if (burn) {
            sqlite3_bind_int(burn.get(), 1, attempt_limit);
            sqlite3_step(burn.get());
        }
        return false;
    }

    // Reject enrollment attempt for a DIFFERENT node_id than the token's bound_node_id
    if (!matched_bound_node.empty() && requested_node_id != matched_bound_node) {
        auto bump = prepare(db_.get(), "UPDATE node_join_tokens SET failed_attempts = failed_attempts + 1 WHERE token = ?;");
        if (bump) {
            sqlite3_bind_text(bump.get(), 1, matched.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_step(bump.get());
        }
        auto burn = prepare(db_.get(), "DELETE FROM node_join_tokens WHERE failed_attempts >= ?;");
        if (burn) {
            sqlite3_bind_int(burn.get(), 1, attempt_limit);
            sqlite3_step(burn.get());
        }
        return false;
    }

    auto del = prepare(db_.get(), "DELETE FROM node_join_tokens WHERE token = ?;");
    if (!del) return false;
    sqlite3_bind_text(del.get(), 1, matched.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(del.get()) != SQLITE_DONE) return false;
    if (sqlite3_changes(db_.get()) <= 0) return false;
    if (out_allow_reenroll) *out_allow_reenroll = matched_reenroll;
    return true;
}

NodeRegisterResult Database::register_or_update_node(const NodeRecord& node, int deprecated_max_nodes) {
    (void)deprecated_max_nodes; // Mast Operation Mesh is free & open source with zero device limits.
    std::lock_guard<std::mutex> lock(mutex_);
    if (!db_) return NodeRegisterResult::DbError;

    // Key strictly on authenticated node_id; never delete another node_id based on
    // attacker-supplied ip/hostname to prevent cross-node deletion by a compromised node.
    auto dedup_stmt = prepare(db_.get(),
        "SELECT node_id FROM nodes WHERE node_id = ? LIMIT 1;");
    if (!dedup_stmt) return NodeRegisterResult::DbError;
    sqlite3_bind_text(dedup_stmt.get(), 1, node.node_id.c_str(), -1, SQLITE_TRANSIENT);

    const bool already_exists = (sqlite3_step(dedup_stmt.get()) == SQLITE_ROW);

    auto upsert = prepare(db_.get(), R"SQL(
        INSERT INTO nodes (node_id, hostname, ip, role, status, public_key, last_seen, mac_address)
        VALUES (?, ?, ?, ?, ?, ?, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'), ?)
        ON CONFLICT(node_id) DO UPDATE SET
            hostname = excluded.hostname,
            ip = excluded.ip,
            role = excluded.role,
            status = excluded.status,
            public_key = excluded.public_key,
            last_seen = strftime('%Y-%m-%dT%H:%M:%SZ', 'now'),
            mac_address = CASE
                WHEN excluded.mac_address != '' THEN excluded.mac_address
                ELSE nodes.mac_address
            END;
    )SQL");
    if (!upsert) return NodeRegisterResult::DbError;

    sqlite3_bind_text(upsert.get(), 1, node.node_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(upsert.get(), 2, node.hostname.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(upsert.get(), 3, node.ip.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(upsert.get(), 4, node.role.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(upsert.get(), 5, node.status.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(upsert.get(), 6, node.public_key.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(upsert.get(), 7, node.mac_address.c_str(), -1, SQLITE_TRANSIENT);

    if (sqlite3_step(upsert.get()) != SQLITE_DONE) return NodeRegisterResult::DbError;
    return already_exists ? NodeRegisterResult::Updated : NodeRegisterResult::Registered;
}

std::vector<NodeRecord> Database::list_nodes() {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<NodeRecord> out;
    if (!db_) return out;

    auto stmt = prepare(db_.get(),
        "SELECT node_id, hostname, ip, role, status, public_key, last_seen, mac_address FROM nodes ORDER BY node_id;");
    if (!stmt) return out;

    while (sqlite3_step(stmt.get()) == SQLITE_ROW) {
        out.push_back(NodeRecord{
            col_text(stmt.get(), 0),
            col_text(stmt.get(), 1),
            col_text(stmt.get(), 2),
            col_text(stmt.get(), 3),
            col_text(stmt.get(), 4),
            col_text(stmt.get(), 5),
            col_text(stmt.get(), 6),
            col_text(stmt.get(), 7)
        });
    }
    return out;
}

std::optional<NodeRecord> Database::get_node(const std::string& node_id) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!db_) return std::nullopt;

    auto stmt = prepare(db_.get(),
        "SELECT node_id, hostname, ip, role, status, public_key, last_seen, mac_address FROM nodes WHERE node_id = ?;");
    if (!stmt) return std::nullopt;
    sqlite3_bind_text(stmt.get(), 1, node_id.c_str(), -1, SQLITE_TRANSIENT);

    if (sqlite3_step(stmt.get()) == SQLITE_ROW) {
        return NodeRecord{
            col_text(stmt.get(), 0),
            col_text(stmt.get(), 1),
            col_text(stmt.get(), 2),
            col_text(stmt.get(), 3),
            col_text(stmt.get(), 4),
            col_text(stmt.get(), 5),
            col_text(stmt.get(), 6),
            col_text(stmt.get(), 7)
        };
    }
    return std::nullopt;
}

bool Database::delete_node(const std::string& node_id) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!db_ || node_id.empty()) return false;

    auto stmt = prepare(db_.get(), "DELETE FROM nodes WHERE node_id = ?;");
    if (!stmt) return false;
    sqlite3_bind_text(stmt.get(), 1, node_id.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(stmt.get()) != SQLITE_DONE) return false;
    return sqlite3_changes(db_.get()) > 0;
}

int Database::mark_stale_nodes_offline(int stale_seconds) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!db_) return 0;

    if (stale_seconds < 1) stale_seconds = 1;
    const std::string offset = "-" + std::to_string(stale_seconds) + " seconds";
    auto stmt = prepare(db_.get(),
        "UPDATE nodes SET status = 'offline' "
        "WHERE status != 'offline' "
        "AND (last_seen IS NULL OR last_seen = '' OR datetime(last_seen) < datetime('now', ?));");
    if (!stmt) return 0;
    sqlite3_bind_text(stmt.get(), 1, offset.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(stmt.get()) != SQLITE_DONE) return 0;
    return sqlite3_changes(db_.get());
}

int Database::count_active_nodes() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!db_) return 0;

    auto stmt = prepare(db_.get(),
        "SELECT COUNT(*) FROM nodes WHERE (status = 'online' OR status = 'active') "
        "AND datetime(last_seen) >= datetime('now', '-20 seconds');");
    if (!stmt || sqlite3_step(stmt.get()) != SQLITE_ROW) return 0;
    return sqlite3_column_int(stmt.get(), 0);
}

bool Database::append_audit_log(
    const std::string& actor,
    const std::string& action,
    const std::string& target_node,
    const std::string& status) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!db_) return false;

    auto stmt = prepare(db_.get(),
        "INSERT INTO audit_logs (actor, action, target_node, status) VALUES (?, ?, ?, ?);");
    if (!stmt) return false;

    sqlite3_bind_text(stmt.get(), 1, actor.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt.get(), 2, action.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt.get(), 3, target_node.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt.get(), 4, status.c_str(), -1, SQLITE_TRANSIENT);
    return sqlite3_step(stmt.get()) == SQLITE_DONE;
}

std::vector<AuditLogEntry> Database::list_recent_audit_logs(int limit) {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<AuditLogEntry> out;
    if (!db_) return out;

    auto stmt = prepare(db_.get(),
        "SELECT id, actor, action, target_node, status, created_at FROM audit_logs ORDER BY id DESC LIMIT ?;");
    if (!stmt) return out;
    sqlite3_bind_int(stmt.get(), 1, limit);

    while (sqlite3_step(stmt.get()) == SQLITE_ROW) {
        out.push_back(AuditLogEntry{
            sqlite3_column_int64(stmt.get(), 0),
            col_text(stmt.get(), 1),
            col_text(stmt.get(), 2),
            col_text(stmt.get(), 3),
            col_text(stmt.get(), 4),
            col_text(stmt.get(), 5)
        });
    }
    return out;
}

bool Database::get_full_access() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!db_) return false;

    auto stmt = prepare(db_.get(),
        "SELECT value FROM portal_settings WHERE key = 'full_access' LIMIT 1;");
    if (!stmt) return false;

    if (sqlite3_step(stmt.get()) == SQLITE_ROW) {
        const std::string val = col_text(stmt.get(), 0);
        return (val == "true" || val == "1");
    }
    return false;
}

bool Database::set_full_access(bool enabled) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!db_) return false;

    auto stmt = prepare(db_.get(), R"SQL(
        INSERT INTO portal_settings (key, value, updated_at)
        VALUES ('full_access', ?, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
        ON CONFLICT(key) DO UPDATE SET
            value = excluded.value,
            updated_at = excluded.updated_at;
    )SQL");
    if (!stmt) return false;

    const char* val_str = enabled ? "true" : "false";
    sqlite3_bind_text(stmt.get(), 1, val_str, -1, SQLITE_STATIC);
    return sqlite3_step(stmt.get()) == SQLITE_DONE;
}

std::optional<std::string> Database::get_setting(const std::string& key) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!db_ || key.empty()) return std::nullopt;
    auto stmt = prepare(db_.get(),
        "SELECT value FROM portal_settings WHERE key = ? LIMIT 1;");
    if (!stmt) return std::nullopt;
    sqlite3_bind_text(stmt.get(), 1, key.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(stmt.get()) == SQLITE_ROW) {
        return col_text(stmt.get(), 0);
    }
    return std::nullopt;
}

bool Database::set_setting(const std::string& key, const std::string& value) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!db_ || key.empty()) return false;
    auto stmt = prepare(db_.get(), R"SQL(
        INSERT INTO portal_settings (key, value, updated_at)
        VALUES (?, ?, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
        ON CONFLICT(key) DO UPDATE SET
            value = excluded.value,
            updated_at = excluded.updated_at;
    )SQL");
    if (!stmt) return false;
    sqlite3_bind_text(stmt.get(), 1, key.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt.get(), 2, value.c_str(), -1, SQLITE_TRANSIENT);
    return sqlite3_step(stmt.get()) == SQLITE_DONE;
}

bool Database::delete_setting(const std::string& key) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!db_ || key.empty()) return false;
    auto stmt = prepare(db_.get(), "DELETE FROM portal_settings WHERE key = ?;");
    if (!stmt) return false;
    sqlite3_bind_text(stmt.get(), 1, key.c_str(), -1, SQLITE_TRANSIENT);
    return sqlite3_step(stmt.get()) == SQLITE_DONE;
}

} // namespace mass::storage
