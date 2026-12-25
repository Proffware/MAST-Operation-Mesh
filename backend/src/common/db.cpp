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
            allow_reenroll INTEGER NOT NULL DEFAULT 0,
            id TEXT NOT NULL DEFAULT '',
            token_hash TEXT NOT NULL DEFAULT '',
            bound_org_id INTEGER NOT NULL DEFAULT 1,
            bound_client_id INTEGER NOT NULL DEFAULT 1,
            bound_site_id INTEGER NOT NULL DEFAULT 1,
            bound_group_id INTEGER NOT NULL DEFAULT 1,
            created_by TEXT NOT NULL DEFAULT '',
            created_at INTEGER NOT NULL DEFAULT 0,
            revoked_at INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS revoked_certs (
            serial TEXT PRIMARY KEY,
            node_id TEXT NOT NULL,
            revoked_at INTEGER NOT NULL DEFAULT (unixepoch('now')),
            reason TEXT NOT NULL DEFAULT ''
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
    sqlite3_exec(
        db_.get(),
        "ALTER TABLE node_join_tokens ADD COLUMN id TEXT NOT NULL DEFAULT '';",
        nullptr, nullptr, nullptr);
    sqlite3_exec(
        db_.get(),
        "ALTER TABLE node_join_tokens ADD COLUMN token_hash TEXT NOT NULL DEFAULT '';",
        nullptr, nullptr, nullptr);
    sqlite3_exec(
        db_.get(),
        "ALTER TABLE node_join_tokens ADD COLUMN bound_org_id INTEGER NOT NULL DEFAULT 1;",
        nullptr, nullptr, nullptr);
    sqlite3_exec(
        db_.get(),
        "ALTER TABLE node_join_tokens ADD COLUMN bound_client_id INTEGER NOT NULL DEFAULT 1;",
        nullptr, nullptr, nullptr);
    sqlite3_exec(
        db_.get(),
        "ALTER TABLE node_join_tokens ADD COLUMN bound_site_id INTEGER NOT NULL DEFAULT 1;",
        nullptr, nullptr, nullptr);
    sqlite3_exec(
        db_.get(),
        "ALTER TABLE node_join_tokens ADD COLUMN bound_group_id INTEGER NOT NULL DEFAULT 1;",
        nullptr, nullptr, nullptr);
    sqlite3_exec(
        db_.get(),
        "ALTER TABLE node_join_tokens ADD COLUMN created_by TEXT NOT NULL DEFAULT '';",
        nullptr, nullptr, nullptr);
    sqlite3_exec(
        db_.get(),
        "ALTER TABLE node_join_tokens ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0;",
        nullptr, nullptr, nullptr);
    sqlite3_exec(
        db_.get(),
        "ALTER TABLE node_join_tokens ADD COLUMN revoked_at INTEGER NOT NULL DEFAULT 0;",
        nullptr, nullptr, nullptr);
    sqlite3_exec(
        db_.get(),
        "DELETE FROM node_join_tokens WHERE token_hash = '' OR expires_at <= unixepoch('now');",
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
    JoinTokenSpec spec;
    spec.ttl_seconds = ttl_seconds;
    spec.bound_node_id = bound_node_id;
    spec.allow_reenroll = allow_reenroll;
    return store_node_join_token_scoped(token, spec, nullptr);
}

bool Database::store_node_join_token_scoped(const std::string& token,
                                            const JoinTokenSpec& spec,
                                            std::string* out_token_id) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!db_ || token.empty()) return false;

    const int ttl = (spec.ttl_seconds > 0) ? spec.ttl_seconds : 600;
    const std::string tok_hash = crypto::sha256_hex(token);
    if (tok_hash.size() != 64) return false;
    const std::string tok_id = "jt_" + crypto::generate_nonce_hex(8);
    if (tok_id.size() <= 3) return false;

    sqlite3_exec(db_.get(), "DELETE FROM node_join_tokens WHERE expires_at <= unixepoch('now');",
                 nullptr, nullptr, nullptr);

    auto stmt = prepare(db_.get(),
        "INSERT OR REPLACE INTO node_join_tokens "
        "(token, token_hash, id, expires_at, failed_attempts, bound_node_id, allow_reenroll, "
        " bound_org_id, bound_client_id, bound_site_id, bound_group_id, created_by, created_at, revoked_at) "
        "VALUES (?, ?, ?, unixepoch('now') + ?, 0, ?, ?, ?, ?, ?, ?, ?, unixepoch('now'), 0);");
    if (!stmt) return false;
    sqlite3_bind_text(stmt.get(), 1, tok_hash.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt.get(), 2, tok_hash.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt.get(), 3, tok_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt.get(), 4, ttl);
    sqlite3_bind_text(stmt.get(), 5, spec.bound_node_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt.get(), 6, spec.allow_reenroll ? 1 : 0);
    sqlite3_bind_int64(stmt.get(), 7, spec.org_id > 0 ? spec.org_id : 1);
    sqlite3_bind_int64(stmt.get(), 8, spec.client_id > 0 ? spec.client_id : 1);
    sqlite3_bind_int64(stmt.get(), 9, spec.site_id > 0 ? spec.site_id : 1);
    sqlite3_bind_int64(stmt.get(), 10, spec.group_id > 0 ? spec.group_id : 1);
    sqlite3_bind_text(stmt.get(), 11, spec.created_by.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(stmt.get()) != SQLITE_DONE) return false;
    if (out_token_id) *out_token_id = tok_id;
    return true;
}

bool Database::consume_node_join_token(const std::string& token, int max_failed_attempts,
                                       const std::string& requested_node_id,
                                       bool* out_allow_reenroll) {
    ConsumedJoinToken consumed;
    const bool ok = consume_node_join_token_scoped(token, max_failed_attempts, requested_node_id, &consumed);
    if (out_allow_reenroll) *out_allow_reenroll = ok ? consumed.allow_reenroll : false;
    return ok;
}

bool Database::consume_node_join_token_scoped(const std::string& token,
                                              int max_failed_attempts,
                                              const std::string& requested_node_id,
                                              ConsumedJoinToken* out_consumed) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!db_ || token.empty()) return false;
    if (out_consumed) *out_consumed = ConsumedJoinToken{};

    const std::string presented_hash = crypto::sha256_hex(token);
    if (presented_hash.size() != 64) return false;

    const int attempt_limit = (max_failed_attempts > 0) ? max_failed_attempts : 5;
    sqlite3_exec(db_.get(), "DELETE FROM node_join_tokens WHERE expires_at <= unixepoch('now');",
                 nullptr, nullptr, nullptr);

    auto sel = prepare(db_.get(),
        "SELECT token_hash, id, bound_node_id, allow_reenroll, "
        "       bound_org_id, bound_client_id, bound_site_id, bound_group_id, created_by "
        "FROM node_join_tokens "
        "WHERE expires_at > unixepoch('now') AND failed_attempts < ? AND revoked_at = 0;");
    if (!sel) return false;
    sqlite3_bind_int(sel.get(), 1, attempt_limit);

    std::string matched_hash;
    ConsumedJoinToken cand_meta;
    while (sqlite3_step(sel.get()) == SQLITE_ROW) {
        const std::string row_hash = col_text(sel.get(), 0);
        if (!row_hash.empty() && crypto::constant_time_equals(row_hash, presented_hash) && matched_hash.empty()) {
            matched_hash = row_hash;
            cand_meta.id = col_text(sel.get(), 1);
            cand_meta.bound_node_id = col_text(sel.get(), 2);
            cand_meta.allow_reenroll = (sqlite3_column_int(sel.get(), 3) != 0);
            cand_meta.org_id = sqlite3_column_int64(sel.get(), 4);
            cand_meta.client_id = sqlite3_column_int64(sel.get(), 5);
            cand_meta.site_id = sqlite3_column_int64(sel.get(), 6);
            cand_meta.group_id = sqlite3_column_int64(sel.get(), 7);
            cand_meta.created_by = col_text(sel.get(), 8);
        }
    }
    if (matched_hash.empty()) {
        sqlite3_exec(db_.get(),
            "UPDATE node_join_tokens SET failed_attempts = failed_attempts + 1 WHERE expires_at > unixepoch('now') AND revoked_at = 0;",
            nullptr, nullptr, nullptr);
        auto burn = prepare(db_.get(), "DELETE FROM node_join_tokens WHERE failed_attempts >= ?;");
        if (burn) {
            sqlite3_bind_int(burn.get(), 1, attempt_limit);
            sqlite3_step(burn.get());
        }
        return false;
    }

    if (!cand_meta.bound_node_id.empty() && requested_node_id != cand_meta.bound_node_id) {
        auto bump = prepare(db_.get(), "UPDATE node_join_tokens SET failed_attempts = failed_attempts + 1 WHERE token_hash = ?;");
        if (bump) {
            sqlite3_bind_text(bump.get(), 1, matched_hash.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_step(bump.get());
        }
        auto burn = prepare(db_.get(), "DELETE FROM node_join_tokens WHERE failed_attempts >= ?;");
        if (burn) {
            sqlite3_bind_int(burn.get(), 1, attempt_limit);
            sqlite3_step(burn.get());
        }
        return false;
    }

    auto del = prepare(db_.get(), "DELETE FROM node_join_tokens WHERE token_hash = ? AND revoked_at = 0;");
    if (!del) return false;
    sqlite3_bind_text(del.get(), 1, matched_hash.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(del.get()) != SQLITE_DONE) return false;
    if (sqlite3_changes(db_.get()) <= 0) return false;
    if (out_consumed) *out_consumed = std::move(cand_meta);
    return true;
}

std::vector<JoinTokenMeta> Database::list_active_join_tokens(std::int64_t client_scope_id) {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<JoinTokenMeta> out;
    if (!db_) return out;

    sqlite3_exec(db_.get(), "DELETE FROM node_join_tokens WHERE expires_at <= unixepoch('now');",
                 nullptr, nullptr, nullptr);

    const char* sql = (client_scope_id > 0)
        ? "SELECT id, bound_node_id, allow_reenroll, bound_org_id, bound_client_id, bound_site_id, "
          "       bound_group_id, created_by, created_at, expires_at, revoked_at "
          "FROM node_join_tokens WHERE expires_at > unixepoch('now') AND bound_client_id = ? "
          "ORDER BY created_at DESC;"
        : "SELECT id, bound_node_id, allow_reenroll, bound_org_id, bound_client_id, bound_site_id, "
          "       bound_group_id, created_by, created_at, expires_at, revoked_at "
          "FROM node_join_tokens WHERE expires_at > unixepoch('now') "
          "ORDER BY created_at DESC;";
    auto stmt = prepare(db_.get(), sql);
    if (!stmt) return out;
    if (client_scope_id > 0) sqlite3_bind_int64(stmt.get(), 1, client_scope_id);

    while (sqlite3_step(stmt.get()) == SQLITE_ROW) {
        JoinTokenMeta m;
        m.id = col_text(stmt.get(), 0);
        m.bound_node_id = col_text(stmt.get(), 1);
        m.allow_reenroll = (sqlite3_column_int(stmt.get(), 2) != 0);
        m.org_id = sqlite3_column_int64(stmt.get(), 3);
        m.client_id = sqlite3_column_int64(stmt.get(), 4);
        m.site_id = sqlite3_column_int64(stmt.get(), 5);
        m.group_id = sqlite3_column_int64(stmt.get(), 6);
        m.created_by = col_text(stmt.get(), 7);
        m.created_at = sqlite3_column_int64(stmt.get(), 8);
        m.expires_at = sqlite3_column_int64(stmt.get(), 9);
        m.revoked = (sqlite3_column_int64(stmt.get(), 10) > 0);
        out.push_back(std::move(m));
    }
    return out;
}

bool Database::revoke_node_join_token(const std::string& token_id, std::int64_t client_scope_id) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!db_ || token_id.empty()) return false;

    const char* sql = (client_scope_id > 0)
        ? "UPDATE node_join_tokens SET revoked_at = unixepoch('now') WHERE id = ? AND bound_client_id = ? AND revoked_at = 0;"
        : "UPDATE node_join_tokens SET revoked_at = unixepoch('now') WHERE id = ? AND revoked_at = 0;";
    auto stmt = prepare(db_.get(), sql);
    if (!stmt) return false;
    sqlite3_bind_text(stmt.get(), 1, token_id.c_str(), -1, SQLITE_TRANSIENT);
    if (client_scope_id > 0) sqlite3_bind_int64(stmt.get(), 2, client_scope_id);
    if (sqlite3_step(stmt.get()) != SQLITE_DONE) return false;
    return sqlite3_changes(db_.get()) > 0;
}

bool Database::revoke_cert(const std::string& serial, const std::string& node_id, const std::string& reason) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!db_ || serial.empty()) return false;
    std::string norm_serial = serial;
    for (char& c : norm_serial) {
        if (c >= 'a' && c <= 'f') c = static_cast<char>(c - 'a' + 'A');
    }
    auto stmt = prepare(db_.get(),
        "INSERT OR REPLACE INTO revoked_certs (serial, node_id, revoked_at, reason) "
        "VALUES (?, ?, unixepoch('now'), ?);");
    if (!stmt) return false;
    sqlite3_bind_text(stmt.get(), 1, norm_serial.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt.get(), 2, node_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt.get(), 3, reason.c_str(), -1, SQLITE_TRANSIENT);
    return sqlite3_step(stmt.get()) == SQLITE_DONE;
}

bool Database::is_cert_revoked(const std::string& serial) const {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!db_ || serial.empty()) return false;
    auto stmt = prepare(db_.get(), "SELECT 1 FROM revoked_certs WHERE serial = ? COLLATE NOCASE LIMIT 1;");
    if (!stmt) return false;
    sqlite3_bind_text(stmt.get(), 1, serial.c_str(), -1, SQLITE_TRANSIENT);
    return sqlite3_step(stmt.get()) == SQLITE_ROW;
}

std::vector<RevokedCertRecord> Database::list_revoked_certs() {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<RevokedCertRecord> out;
    if (!db_) return out;
    auto stmt = prepare(db_.get(),
        "SELECT serial, node_id, revoked_at, reason FROM revoked_certs ORDER BY revoked_at DESC;");
    if (!stmt) return out;
    while (sqlite3_step(stmt.get()) == SQLITE_ROW) {
        RevokedCertRecord r;
        r.serial = col_text(stmt.get(), 0);
        r.node_id = col_text(stmt.get(), 1);
        r.revoked_at = sqlite3_column_int64(stmt.get(), 2);
        r.reason = col_text(stmt.get(), 3);
        out.push_back(std::move(r));
    }
    return out;
}

NodeRegisterResult Database::register_or_update_node(const NodeRecord& node, int deprecated_max_nodes) {
    (void)deprecated_max_nodes; // Mast Operation Mesh is free & open source with zero device limits.
    std::lock_guard<std::mutex> lock(mutex_);
    if (!db_) return NodeRegisterResult::DbError;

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
