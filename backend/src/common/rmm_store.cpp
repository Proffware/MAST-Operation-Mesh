#include "mass/rmm_store.hpp"
#include "mass/crypto.hpp"

#include <sqlite3.h>
#include <algorithm>
#include <chrono>
#include <ctime>
#include <iomanip>
#include <sstream>

namespace mass::storage {
namespace {

std::string utc_now_iso() {
    const auto now = std::chrono::system_clock::now();
    const auto t = std::chrono::system_clock::to_time_t(now);
    std::tm tm_utc{};
#ifdef _WIN32
    gmtime_s(&tm_utc, &t);
#else
    gmtime_r(&t, &tm_utc);
#endif
    std::ostringstream oss;
    oss << std::put_time(&tm_utc, "%Y-%m-%dT%H:%M:%SZ");
    return oss.str();
}

std::string col_text(sqlite3_stmt* st, int idx) {
    const unsigned char* p = sqlite3_column_text(st, idx);
    return p ? reinterpret_cast<const char*>(p) : std::string{};
}

} // namespace

nlohmann::json RmmPolicyRecord::to_json() const {
    auto ws = nlohmann::json::parse(watched_services_json, nullptr, false);
    if (!ws.is_array()) ws = nlohmann::json::array();
    return {
        {"id", id},
        {"name", name},
        {"execution_mode", execution_mode},
        {"cpu_warn_pct", cpu_warn_pct},
        {"cpu_crit_pct", cpu_crit_pct},
        {"ram_warn_pct", ram_warn_pct},
        {"ram_crit_pct", ram_crit_pct},
        {"disk_warn_pct", disk_warn_pct},
        {"disk_crit_pct", disk_crit_pct},
        {"temp_warn_c", temp_warn_c},
        {"temp_crit_c", temp_crit_c},
        {"patch_schedule", patch_schedule},
        {"patch_auto_critical", patch_auto_critical},
        {"patch_require_reboot_approval", patch_require_reboot_approval},
        {"watched_services", ws}
    };
}

RmmStore::RmmStore(const std::filesystem::path& db_path) : db_path_(db_path) {
    sqlite3* raw = nullptr;
    if (sqlite3_open(db_path.string().c_str(), &raw) == SQLITE_OK && raw) {
        sqlite3_busy_timeout(raw, 5000);
        sqlite3_exec(raw,
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON; "
            "PRAGMA secure_delete=ON; PRAGMA wal_autocheckpoint=1000; PRAGMA journal_size_limit=16777216;",
            nullptr, nullptr, nullptr);
        db_.reset(raw);
        if (!db_path.empty() && db_path.string() != ":memory:") {
            (void)crypto::restrict_private_key_file_permissions(db_path);
            std::error_code ec;
            auto wal = db_path; wal += "-wal";
            auto shm = db_path; shm += "-shm";
            if (std::filesystem::exists(wal, ec)) (void)crypto::restrict_private_key_file_permissions(wal);
            if (std::filesystem::exists(shm, ec)) (void)crypto::restrict_private_key_file_permissions(shm);
        }
    } else if (raw) {
        sqlite3_close(raw);
    }
}

bool RmmStore::exec_sql(const char* sql) {
    if (!db_) return false;
    char* err = nullptr;
    const int rc = sqlite3_exec(db_.get(), sql, nullptr, nullptr, &err);
    if (err) sqlite3_free(err);
    return rc == SQLITE_OK;
}

bool RmmStore::init_schema() {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_) return false;

    constexpr int kTargetSchemaVersion = 7;
    int cur_ver = 0;
    {
        sqlite3_stmt* vst = nullptr;
        if (sqlite3_prepare_v2(db_.get(), "PRAGMA user_version;", -1, &vst, nullptr) == SQLITE_OK) {
            if (sqlite3_step(vst) == SQLITE_ROW) cur_ver = sqlite3_column_int(vst, 0);
            sqlite3_finalize(vst);
        }
    }
    if (cur_ver > 0 && cur_ver < kTargetSchemaVersion && !db_path_.empty()) {
        std::error_code ec;
        if (std::filesystem::is_regular_file(db_path_, ec) && std::filesystem::file_size(db_path_, ec) > 0) {
            auto pre_bak = db_path_;
            pre_bak += ".pre_migrate_v" + std::to_string(cur_ver) + ".bak";
            std::filesystem::copy_file(db_path_, pre_bak, std::filesystem::copy_options::overwrite_existing, ec);
            if (!ec) (void)crypto::restrict_private_key_file_permissions(pre_bak);
        }
    }

    const char* ddl = R"SQL(
CREATE TABLE IF NOT EXISTS organizations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS clients (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL DEFAULT 1,
    name TEXT NOT NULL,
    contact_email TEXT NOT NULL DEFAULT '',
    sla_target_pct REAL NOT NULL DEFAULT 99.5,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sites (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    client_id INTEGER NOT NULL DEFAULT 1,
    name TEXT NOT NULL,
    location TEXT NOT NULL DEFAULT '',
    timezone TEXT NOT NULL DEFAULT 'UTC',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rmm_policies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    execution_mode TEXT NOT NULL DEFAULT 'hybrid',
    cpu_warn_pct INTEGER NOT NULL DEFAULT 80,
    cpu_crit_pct INTEGER NOT NULL DEFAULT 92,
    ram_warn_pct INTEGER NOT NULL DEFAULT 80,
    ram_crit_pct INTEGER NOT NULL DEFAULT 92,
    disk_warn_pct INTEGER NOT NULL DEFAULT 80,
    disk_crit_pct INTEGER NOT NULL DEFAULT 92,
    temp_warn_c INTEGER NOT NULL DEFAULT 75,
    temp_crit_c INTEGER NOT NULL DEFAULT 88,
    patch_schedule TEXT NOT NULL DEFAULT 'Tue 03:00',
    patch_auto_critical INTEGER NOT NULL DEFAULT 0,
    patch_require_reboot_approval INTEGER NOT NULL DEFAULT 1,
    watched_services_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS device_groups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    site_id INTEGER NOT NULL DEFAULT 1,
    name TEXT NOT NULL,
    policy_id INTEGER NOT NULL DEFAULT 1,
    description TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS node_tenants (
    node_id TEXT PRIMARY KEY,
    org_id INTEGER NOT NULL DEFAULT 1,
    client_id INTEGER NOT NULL DEFAULT 1,
    site_id INTEGER NOT NULL DEFAULT 1,
    group_id INTEGER NOT NULL DEFAULT 1,
    tags_json TEXT NOT NULL DEFAULT '[]',
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rbac_users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL DEFAULT 'readonly',
    password_hash TEXT NOT NULL,
    client_scope_id INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    last_login_at TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS rmm_api_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    key_prefix TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'readonly',
    client_scope_id INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rmm_audit_chain (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    actor TEXT NOT NULL,
    actor_role TEXT NOT NULL,
    action TEXT NOT NULL,
    target_node TEXT NOT NULL,
    approver TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS rmm_audit_no_update
BEFORE UPDATE ON rmm_audit_chain
BEGIN
    SELECT RAISE(ABORT, 'rmm_audit_chain is append-only');
END;
CREATE TRIGGER IF NOT EXISTS rmm_audit_no_delete
BEFORE DELETE ON rmm_audit_chain
BEGIN
    SELECT RAISE(ABORT, 'rmm_audit_chain is append-only');
END;
CREATE TABLE IF NOT EXISTS rmm_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'info',
    node_id TEXT NOT NULL DEFAULT '',
    client_id INTEGER NOT NULL DEFAULT 1,
    title TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rmm_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_key TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'warn',
    node_id TEXT NOT NULL,
    client_id INTEGER NOT NULL DEFAULT 1,
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    ack_by TEXT NOT NULL DEFAULT '',
    resolved_at TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS rmm_channels (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    config_json TEXT NOT NULL DEFAULT '{}',
    min_severity TEXT NOT NULL DEFAULT 'warn',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rmm_scripts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    language TEXT NOT NULL DEFAULT 'powershell',
    content TEXT NOT NULL,
    risk TEXT NOT NULL DEFAULT 'mutating',
    description TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rmm_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    script_id INTEGER NOT NULL DEFAULT 0,
    action TEXT NOT NULL DEFAULT '',
    params_json TEXT NOT NULL DEFAULT '{}',
    target_type TEXT NOT NULL DEFAULT 'node',
    target_id TEXT NOT NULL DEFAULT '',
    interval_minutes INTEGER NOT NULL DEFAULT 60,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_run_epoch INTEGER NOT NULL DEFAULT 0,
    next_run_epoch INTEGER NOT NULL DEFAULT 0,
    last_status TEXT NOT NULL DEFAULT 'pending',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rmm_job_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id INTEGER NOT NULL,
    node_id TEXT NOT NULL,
    ok INTEGER NOT NULL DEFAULT 0,
    output TEXT NOT NULL DEFAULT '',
    ran_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rmm_tickets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    client_id INTEGER NOT NULL DEFAULT 1,
    node_id TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    priority TEXT NOT NULL DEFAULT 'medium',
    status TEXT NOT NULL DEFAULT 'open',
    assignee TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT 'system',
    external_ref TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rmm_ticket_comments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ticket_id INTEGER NOT NULL,
    author TEXT NOT NULL DEFAULT 'operator',
    author_role TEXT NOT NULL DEFAULT 'admin',
    body TEXT NOT NULL,
    internal_note INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rmm_backup_targets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    client_id INTEGER NOT NULL DEFAULT 1,
    name TEXT NOT NULL,
    provider TEXT NOT NULL DEFAULT 's3',
    endpoint_url TEXT NOT NULL DEFAULT '',
    bucket TEXT NOT NULL DEFAULT '',
    prefix TEXT NOT NULL DEFAULT '',
    region TEXT NOT NULL DEFAULT 'us-east-1',
    access_key_enc TEXT NOT NULL DEFAULT '',
    secret_key_enc TEXT NOT NULL DEFAULT '',
    retention_days INTEGER NOT NULL DEFAULT 30,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rmm_backup_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    client_id INTEGER NOT NULL DEFAULT 1,
    node_id TEXT NOT NULL DEFAULT 'master',
    target_id INTEGER NOT NULL DEFAULT 0,
    name TEXT NOT NULL,
    source_paths_json TEXT NOT NULL DEFAULT '[]',
    schedule_expr TEXT NOT NULL DEFAULT 'Daily 02:00',
    retention_count INTEGER NOT NULL DEFAULT 14,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_run_at TEXT NOT NULL DEFAULT '',
    last_status TEXT NOT NULL DEFAULT 'never',
    last_size_bytes INTEGER NOT NULL DEFAULT 0,
    last_snapshot_id TEXT NOT NULL DEFAULT '',
    last_error TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rmm_backup_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id INTEGER NOT NULL DEFAULT 0,
    node_id TEXT NOT NULL DEFAULT '',
    target_id INTEGER NOT NULL DEFAULT 0,
    snapshot_id TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'ok',
    bytes_backed_up INTEGER NOT NULL DEFAULT 0,
    files_count INTEGER NOT NULL DEFAULT 0,
    sha256 TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    error TEXT NOT NULL DEFAULT '',
    ran_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rmm_integrations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    provider TEXT NOT NULL UNIQUE,
    base_url TEXT NOT NULL DEFAULT '',
    api_token TEXT NOT NULL DEFAULT '',
    project_key TEXT NOT NULL DEFAULT '',
    auto_sync_critical INTEGER NOT NULL DEFAULT 1,
    enabled INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rmm_telemetry_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    node_id TEXT NOT NULL,
    ts_epoch INTEGER NOT NULL,
    cpu_pct REAL NOT NULL DEFAULT 0,
    ram_pct REAL NOT NULL DEFAULT 0,
    disk_pct REAL NOT NULL DEFAULT 0,
    gpu_temp_c REAL NOT NULL DEFAULT 0,
    cpu_temp_c REAL NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_rmm_telem_node_ts ON rmm_telemetry_history(node_id, ts_epoch);
CREATE TABLE IF NOT EXISTS rmm_snapshots (
    node_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (node_id, kind)
);
CREATE TABLE IF NOT EXISTS rmm_network_devices (
    ip TEXT PRIMARY KEY,
    mac TEXT NOT NULL DEFAULT '',
    hostname TEXT NOT NULL DEFAULT '',
    discovered_by TEXT NOT NULL DEFAULT '',
    snmp_descr TEXT NOT NULL DEFAULT '',
    ports_json TEXT NOT NULL DEFAULT '[]',
    last_seen TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rmm_agent_releases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    version TEXT NOT NULL,
    platform TEXT NOT NULL,
    download_url TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    ed25519_sig_b64 TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rmm_plugins (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    action TEXT NOT NULL UNIQUE,
    risk TEXT NOT NULL DEFAULT 'read_only',
    command_template TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rmm_pending_power (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    node_id TEXT NOT NULL,
    mode TEXT NOT NULL,
    delay_sec INTEGER NOT NULL DEFAULT 15,
    execute_at_epoch INTEGER NOT NULL,
    approver TEXT NOT NULL DEFAULT '',
    actor TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'scheduled',
    created_at_epoch INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    cancel_note TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_rmm_pending_power_status ON rmm_pending_power(status, node_id, execute_at_epoch);
CREATE TABLE IF NOT EXISTS rmm_job_preapprovals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id INTEGER NOT NULL REFERENCES rmm_jobs(id) ON DELETE CASCADE,
    binding_hash TEXT NOT NULL,
    member_set_hash TEXT NOT NULL,
    approved_member_nodes_json TEXT NOT NULL DEFAULT '[]',
    membership_policy TEXT NOT NULL DEFAULT 'reapprove_on_change',
    approved_by TEXT NOT NULL,
    approved_by_user_id INTEGER NOT NULL,
    approved_by_role TEXT NOT NULL,
    require_dual_approval INTEGER NOT NULL DEFAULT 0,
    second_approved_by TEXT NOT NULL DEFAULT '',
    second_approved_by_user_id INTEGER NOT NULL DEFAULT 0,
    second_approved_at TEXT NOT NULL DEFAULT '',
    approval_state TEXT NOT NULL DEFAULT 'active',
    approved_risk TEXT NOT NULL,
    valid_from_epoch INTEGER NOT NULL,
    valid_until_epoch INTEGER NOT NULL,
    max_runs INTEGER NOT NULL DEFAULT 0,
    runs_used INTEGER NOT NULL DEFAULT 0,
    revoked INTEGER NOT NULL DEFAULT 0,
    revoked_by TEXT NOT NULL DEFAULT '',
    revoked_reason TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_rmm_job_preapp_job ON rmm_job_preapprovals(job_id, approval_state, revoked, valid_until_epoch);
CREATE TABLE IF NOT EXISTS rmm_node_meta (
    node_id TEXT PRIMARY KEY,
    notes TEXT NOT NULL DEFAULT '',
    asset_tag TEXT NOT NULL DEFAULT '',
    serial_number TEXT NOT NULL DEFAULT '',
    purchase_date TEXT NOT NULL DEFAULT '',
    warranty_end TEXT NOT NULL DEFAULT '',
    asset_status TEXT NOT NULL DEFAULT 'active',
    custom_fields_json TEXT NOT NULL DEFAULT '{}',
    maintenance_until_epoch INTEGER NOT NULL DEFAULT 0,
    maintenance_reason TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS rmm_docs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL DEFAULT 0,
    kind TEXT NOT NULL DEFAULT 'article',
    title TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'General',
    content_md TEXT NOT NULL DEFAULT '',
    checklist_json TEXT NOT NULL DEFAULT '[]',
    updated_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rmm_vault (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL DEFAULT 0,
    node_id TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL,
    username TEXT NOT NULL DEFAULT '',
    secret_enc TEXT NOT NULL DEFAULT '',
    totp_secret_enc TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    updated_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rmm_patch_approvals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    policy_id INTEGER NOT NULL DEFAULT 1,
    kb_or_pkg TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'os',
    manager TEXT NOT NULL DEFAULT 'auto',
    decision TEXT NOT NULL DEFAULT 'pending',
    defer_until TEXT NOT NULL DEFAULT '',
    decided_by TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL,
    UNIQUE(policy_id, kb_or_pkg, kind)
);
CREATE TABLE IF NOT EXISTS rmm_maintenance_windows (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    policy_id INTEGER NOT NULL DEFAULT 1,
    name TEXT NOT NULL,
    day_of_week_mask INTEGER NOT NULL DEFAULT 127,
    start_hhmm TEXT NOT NULL DEFAULT '03:00',
    duration_min INTEGER NOT NULL DEFAULT 120,
    allow_reboot INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rmm_report_schedules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    client_id INTEGER NOT NULL DEFAULT 1,
    org_id INTEGER NOT NULL DEFAULT 1,
    template TEXT NOT NULL DEFAULT 'executive',
    format TEXT NOT NULL DEFAULT 'csv',
    cron_expr TEXT NOT NULL DEFAULT '0 8 * * 1',
    channel_id INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_run_at TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rmm_report_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    schedule_id INTEGER NOT NULL DEFAULT 0,
    client_id INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'ok',
    summary_json TEXT NOT NULL DEFAULT '{}',
    delivered_at TEXT NOT NULL,
    error TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS rmm_alert_triage (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER NOT NULL DEFAULT 0,
    node_id TEXT NOT NULL,
    client_id INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'completed',
    diag_summary_json TEXT NOT NULL DEFAULT '{}',
    root_cause TEXT NOT NULL DEFAULT '',
    proposed_action_id TEXT NOT NULL DEFAULT '',
    model_used TEXT NOT NULL DEFAULT '',
    error TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rmm_oidc_config (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    enabled INTEGER NOT NULL DEFAULT 0,
    issuer_url TEXT NOT NULL DEFAULT '',
    client_id TEXT NOT NULL DEFAULT '',
    client_secret_enc TEXT NOT NULL DEFAULT '',
    redirect_uri TEXT NOT NULL DEFAULT '',
    scopes TEXT NOT NULL DEFAULT 'openid profile email',
    group_claim TEXT NOT NULL DEFAULT 'groups',
    role_map_json TEXT NOT NULL DEFAULT '{}',
    updated_at TEXT NOT NULL
);
)SQL";

    if (!exec_sql(ddl)) return false;

    exec_sql("ALTER TABLE rmm_api_keys ADD COLUMN last_used_at TEXT NOT NULL DEFAULT '';");
    exec_sql("ALTER TABLE rbac_users ADD COLUMN totp_secret_enc TEXT NOT NULL DEFAULT '';");
    exec_sql("ALTER TABLE rbac_users ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0;");
    exec_sql("ALTER TABLE rbac_users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0;");
    exec_sql("ALTER TABLE rbac_users ADD COLUMN recovery_codes_json TEXT NOT NULL DEFAULT '[]';");
    exec_sql("CREATE INDEX IF NOT EXISTS idx_rmm_events_node_id ON rmm_events(node_id, id DESC);");
    exec_sql("CREATE INDEX IF NOT EXISTS idx_rmm_alerts_status_node ON rmm_alerts(status, node_id);");
    exec_sql("CREATE INDEX IF NOT EXISTS idx_rmm_tel_hist_node_ts ON rmm_telemetry_history(node_id, ts_epoch);");
    exec_sql("PRAGMA user_version = 7;");

    const std::string now = utc_now_iso();
    auto seed_one = [&](const char* sql) {
        sqlite3_stmt* st = nullptr;
        if (sqlite3_prepare_v2(db_.get(), sql, -1, &st, nullptr) == SQLITE_OK) {
            sqlite3_bind_text(st, 1, now.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_step(st);
            sqlite3_finalize(st);
        }
    };

    seed_one("INSERT OR IGNORE INTO organizations(id, name, created_at) VALUES (1, 'Default Organization', ?);");
    seed_one("INSERT OR IGNORE INTO clients(id, org_id, name, contact_email, sla_target_pct, created_at) VALUES (1, 1, 'Default Client', '', 99.5, ?);");
    seed_one("INSERT OR IGNORE INTO sites(id, client_id, name, location, timezone, created_at) VALUES (1, 1, 'Primary Site', 'HQ', 'UTC', ?);");
    seed_one("INSERT OR IGNORE INTO rmm_policies(id, name, execution_mode, created_at) VALUES (1, 'Default Hybrid Policy', 'hybrid', ?);");
    seed_one("INSERT OR IGNORE INTO device_groups(id, site_id, name, policy_id, description, created_at) VALUES (1, 1, 'Default Fleet', 1, 'Default managed device group', ?);");
    seed_one("INSERT OR IGNORE INTO rmm_scripts(name, language, content, risk, description, created_at) VALUES ('Disk & Temp Cleanup', 'powershell', 'Get-ChildItem $env:TEMP -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum', 'read_only', 'Inspect temporary folder size', ?);");
    seed_one("INSERT OR IGNORE INTO rmm_scripts(name, language, content, risk, description, created_at) VALUES ('Windows Security Quick Check', 'powershell', 'Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureLastUpdated | ConvertTo-Json', 'read_only', 'Inspect Defender status', ?);");
    seed_one("INSERT OR IGNORE INTO rmm_scripts(name, language, content, risk, description, created_at) VALUES ('Linux Uptime & Failed Units', 'bash', 'uptime && systemctl --failed --no-pager || true', 'read_only', 'Inspect Linux uptime and failed systemd services', ?);");
    {
        std::vector<std::pair<std::int64_t, std::string>> plain_ch;
        sqlite3_stmt* st = nullptr;
        if (sqlite3_prepare_v2(db_.get(), "SELECT id, config_json FROM rmm_channels WHERE config_json != '';", -1, &st, nullptr) == SQLITE_OK) {
            while (sqlite3_step(st) == SQLITE_ROW) {
                const std::string raw = col_text(st, 1);
                if (!raw.empty() && !rmm::is_secret_protected(raw)) {
                    plain_ch.emplace_back(sqlite3_column_int64(st, 0), raw);
                }
            }
            sqlite3_finalize(st);
        }
        for (const auto& [id, raw] : plain_ch) {
            const std::string enc = rmm::protect_secret(raw);
            if (!enc.empty() && sqlite3_prepare_v2(db_.get(), "UPDATE rmm_channels SET config_json=? WHERE id=?;", -1, &st, nullptr) == SQLITE_OK) {
                sqlite3_bind_text(st, 1, enc.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_int64(st, 2, id);
                sqlite3_step(st);
                sqlite3_finalize(st);
            }
        }
        std::vector<std::pair<std::int64_t, std::string>> plain_psa;
        if (sqlite3_prepare_v2(db_.get(), "SELECT id, api_token FROM rmm_integrations WHERE api_token != '';", -1, &st, nullptr) == SQLITE_OK) {
            while (sqlite3_step(st) == SQLITE_ROW) {
                const std::string raw = col_text(st, 1);
                if (!raw.empty() && !rmm::is_secret_protected(raw)) {
                    plain_psa.emplace_back(sqlite3_column_int64(st, 0), raw);
                }
            }
            sqlite3_finalize(st);
        }
        for (const auto& [id, raw] : plain_psa) {
            const std::string enc = rmm::protect_secret(raw);
            if (!enc.empty() && sqlite3_prepare_v2(db_.get(), "UPDATE rmm_integrations SET api_token=? WHERE id=?;", -1, &st, nullptr) == SQLITE_OK) {
                sqlite3_bind_text(st, 1, enc.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_int64(st, 2, id);
                sqlite3_step(st);
                sqlite3_finalize(st);
            }
        }
    }
    return true;
}

nlohmann::json RmmStore::get_tenant_tree() {
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json orgs = nlohmann::json::array();
    nlohmann::json clients = nlohmann::json::array();
    nlohmann::json sites = nlohmann::json::array();
    nlohmann::json groups = nlohmann::json::array();
    if (!db_) return {{"organizations", orgs}, {"clients", clients}, {"sites", sites}, {"groups", groups}};

    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(), "SELECT id, name, created_at FROM organizations ORDER BY id ASC;", -1, &st, nullptr) == SQLITE_OK) {
        while (sqlite3_step(st) == SQLITE_ROW) {
            orgs.push_back({{"id", sqlite3_column_int64(st, 0)}, {"name", col_text(st, 1)}, {"created_at", col_text(st, 2)}});
        }
        sqlite3_finalize(st);
    }
    if (sqlite3_prepare_v2(db_.get(), "SELECT id, org_id, name, contact_email, sla_target_pct, created_at FROM clients ORDER BY id ASC;", -1, &st, nullptr) == SQLITE_OK) {
        while (sqlite3_step(st) == SQLITE_ROW) {
            clients.push_back({
                {"id", sqlite3_column_int64(st, 0)},
                {"org_id", sqlite3_column_int64(st, 1)},
                {"name", col_text(st, 2)},
                {"contact_email", col_text(st, 3)},
                {"sla_target_pct", sqlite3_column_double(st, 4)},
                {"created_at", col_text(st, 5)}
            });
        }
        sqlite3_finalize(st);
    }
    if (sqlite3_prepare_v2(db_.get(), "SELECT id, client_id, name, location, timezone, created_at FROM sites ORDER BY id ASC;", -1, &st, nullptr) == SQLITE_OK) {
        while (sqlite3_step(st) == SQLITE_ROW) {
            sites.push_back({
                {"id", sqlite3_column_int64(st, 0)},
                {"client_id", sqlite3_column_int64(st, 1)},
                {"name", col_text(st, 2)},
                {"location", col_text(st, 3)},
                {"timezone", col_text(st, 4)},
                {"created_at", col_text(st, 5)}
            });
        }
        sqlite3_finalize(st);
    }
    if (sqlite3_prepare_v2(db_.get(), "SELECT id, site_id, name, policy_id, description, created_at FROM device_groups ORDER BY id ASC;", -1, &st, nullptr) == SQLITE_OK) {
        while (sqlite3_step(st) == SQLITE_ROW) {
            groups.push_back({
                {"id", sqlite3_column_int64(st, 0)},
                {"site_id", sqlite3_column_int64(st, 1)},
                {"name", col_text(st, 2)},
                {"policy_id", sqlite3_column_int64(st, 3)},
                {"description", col_text(st, 4)},
                {"created_at", col_text(st, 5)}
            });
        }
        sqlite3_finalize(st);
    }
    return {{"organizations", orgs}, {"clients", clients}, {"sites", sites}, {"groups", groups}};
}

std::int64_t RmmStore::create_organization(const std::string& name) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || name.empty()) return 0;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(), "INSERT OR IGNORE INTO organizations(name, created_at) VALUES(?, ?);", -1, &st, nullptr) == SQLITE_OK) {
        const std::string now = utc_now_iso();
        sqlite3_bind_text(st, 1, name.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 2, now.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_step(st);
        sqlite3_finalize(st);
    }
    if (sqlite3_prepare_v2(db_.get(), "SELECT id FROM organizations WHERE name=?;", -1, &st, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, name.c_str(), -1, SQLITE_TRANSIENT);
        std::int64_t id = (sqlite3_step(st) == SQLITE_ROW) ? sqlite3_column_int64(st, 0) : 0;
        sqlite3_finalize(st);
        return id;
    }
    return 0;
}

std::int64_t RmmStore::create_client(std::int64_t org_id, const std::string& name,
                                     const std::string& contact_email, double sla_target_pct) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || name.empty()) return 0;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(), "SELECT id FROM clients WHERE org_id=? AND name=?;", -1, &st, nullptr) == SQLITE_OK) {
        sqlite3_bind_int64(st, 1, org_id > 0 ? org_id : 1);
        sqlite3_bind_text(st, 2, name.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(st) == SQLITE_ROW) {
            const std::int64_t id = sqlite3_column_int64(st, 0);
            sqlite3_finalize(st);
            return id;
        }
        sqlite3_finalize(st);
    }
    if (sqlite3_prepare_v2(db_.get(),
        "INSERT INTO clients(org_id, name, contact_email, sla_target_pct, created_at) VALUES(?, ?, ?, ?, ?);",
        -1, &st, nullptr) == SQLITE_OK) {
        const std::string now = utc_now_iso();
        sqlite3_bind_int64(st, 1, org_id > 0 ? org_id : 1);
        sqlite3_bind_text(st, 2, name.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 3, contact_email.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_double(st, 4, std::clamp(sla_target_pct, 50.0, 100.0));
        sqlite3_bind_text(st, 5, now.c_str(), -1, SQLITE_TRANSIENT);
        const bool ok = sqlite3_step(st) == SQLITE_DONE;
        sqlite3_finalize(st);
        return ok ? sqlite3_last_insert_rowid(db_.get()) : 0;
    }
    return 0;
}

std::int64_t RmmStore::create_site(std::int64_t client_id, const std::string& name,
                                   const std::string& location, const std::string& tz) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || name.empty()) return 0;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(), "SELECT id FROM sites WHERE client_id=? AND name=?;", -1, &st, nullptr) == SQLITE_OK) {
        sqlite3_bind_int64(st, 1, client_id > 0 ? client_id : 1);
        sqlite3_bind_text(st, 2, name.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(st) == SQLITE_ROW) {
            const std::int64_t id = sqlite3_column_int64(st, 0);
            sqlite3_finalize(st);
            return id;
        }
        sqlite3_finalize(st);
    }
    if (sqlite3_prepare_v2(db_.get(),
        "INSERT INTO sites(client_id, name, location, timezone, created_at) VALUES(?, ?, ?, ?, ?);",
        -1, &st, nullptr) == SQLITE_OK) {
        const std::string now = utc_now_iso();
        sqlite3_bind_int64(st, 1, client_id > 0 ? client_id : 1);
        sqlite3_bind_text(st, 2, name.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 3, location.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 4, tz.empty() ? "UTC" : tz.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 5, now.c_str(), -1, SQLITE_TRANSIENT);
        const bool ok = sqlite3_step(st) == SQLITE_DONE;
        sqlite3_finalize(st);
        return ok ? sqlite3_last_insert_rowid(db_.get()) : 0;
    }
    return 0;
}

std::int64_t RmmStore::create_device_group(std::int64_t site_id, const std::string& name,
                                           std::int64_t policy_id, const std::string& description) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || name.empty()) return 0;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(), "SELECT id FROM device_groups WHERE site_id=? AND name=?;", -1, &st, nullptr) == SQLITE_OK) {
        sqlite3_bind_int64(st, 1, site_id > 0 ? site_id : 1);
        sqlite3_bind_text(st, 2, name.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(st) == SQLITE_ROW) {
            const std::int64_t id = sqlite3_column_int64(st, 0);
            sqlite3_finalize(st);
            return id;
        }
        sqlite3_finalize(st);
    }
    if (sqlite3_prepare_v2(db_.get(),
        "INSERT INTO device_groups(site_id, name, policy_id, description, created_at) VALUES(?, ?, ?, ?, ?);",
        -1, &st, nullptr) == SQLITE_OK) {
        const std::string now = utc_now_iso();
        sqlite3_bind_int64(st, 1, site_id > 0 ? site_id : 1);
        sqlite3_bind_text(st, 2, name.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(st, 3, policy_id > 0 ? policy_id : 1);
        sqlite3_bind_text(st, 4, description.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 5, now.c_str(), -1, SQLITE_TRANSIENT);
        const bool ok = sqlite3_step(st) == SQLITE_DONE;
        sqlite3_finalize(st);
        return ok ? sqlite3_last_insert_rowid(db_.get()) : 0;
    }
    return 0;
}

bool RmmStore::assign_node_tenant(const std::string& node_id, std::int64_t org_id,
                                  std::int64_t client_id, std::int64_t site_id,
                                  std::int64_t group_id, const std::string& tags_json) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || node_id.empty()) return false;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "INSERT INTO node_tenants(node_id, org_id, client_id, site_id, group_id, tags_json, updated_at) "
        "VALUES(?, ?, ?, ?, ?, ?, ?) "
        "ON CONFLICT(node_id) DO UPDATE SET org_id=excluded.org_id, client_id=excluded.client_id, "
        "site_id=excluded.site_id, group_id=excluded.group_id, tags_json=excluded.tags_json, updated_at=excluded.updated_at;",
        -1, &st, nullptr) != SQLITE_OK) return false;
    const std::string now = utc_now_iso();
    sqlite3_bind_text(st, 1, node_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 2, org_id > 0 ? org_id : 1);
    sqlite3_bind_int64(st, 3, client_id > 0 ? client_id : 1);
    sqlite3_bind_int64(st, 4, site_id > 0 ? site_id : 1);
    sqlite3_bind_int64(st, 5, group_id > 0 ? group_id : 1);
    sqlite3_bind_text(st, 6, tags_json.empty() ? "[]" : tags_json.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 7, now.c_str(), -1, SQLITE_TRANSIENT);
    const bool ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok;
}

nlohmann::json RmmStore::get_node_tenant(const std::string& node_id) {
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json def = {{"node_id", node_id}, {"org_id", 1}, {"client_id", 1}, {"site_id", 1}, {"group_id", 1},
                          {"org_name", "Default Organization"}, {"client_name", "Default Client"},
                          {"site_name", "Primary Site"}, {"group_name", "Default Fleet"}, {"policy_id", 1}};
    if (!db_ || node_id.empty()) return def;
    const char* sql =
        "SELECT nt.org_id, nt.client_id, nt.site_id, nt.group_id, nt.tags_json, "
        "COALESCE(o.name,'Default Organization'), COALESCE(c.name,'Default Client'), "
        "COALESCE(s.name,'Primary Site'), COALESCE(g.name,'Default Fleet'), COALESCE(g.policy_id,1) "
        "FROM node_tenants nt "
        "LEFT JOIN organizations o ON o.id=nt.org_id "
        "LEFT JOIN clients c ON c.id=nt.client_id "
        "LEFT JOIN sites s ON s.id=nt.site_id "
        "LEFT JOIN device_groups g ON g.id=nt.group_id "
        "WHERE nt.node_id=?;";
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(), sql, -1, &st, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, node_id.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(st) == SQLITE_ROW) {
            auto tags = nlohmann::json::parse(col_text(st, 4), nullptr, false);
            if (!tags.is_array()) tags = nlohmann::json::array();
            def = {
                {"node_id", node_id},
                {"org_id", sqlite3_column_int64(st, 0)},
                {"client_id", sqlite3_column_int64(st, 1)},
                {"site_id", sqlite3_column_int64(st, 2)},
                {"group_id", sqlite3_column_int64(st, 3)},
                {"tags", tags},
                {"org_name", col_text(st, 5)},
                {"client_name", col_text(st, 6)},
                {"site_name", col_text(st, 7)},
                {"group_name", col_text(st, 8)},
                {"policy_id", sqlite3_column_int64(st, 9)}
            };
        }
        sqlite3_finalize(st);
    }
    return def;
}

nlohmann::json RmmStore::list_all_node_tenants() {
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json out = nlohmann::json::object();
    if (!db_) return out;
    const char* sql =
        "SELECT nt.node_id, nt.org_id, nt.client_id, nt.site_id, nt.group_id, "
        "COALESCE(o.name,'Default Organization'), COALESCE(c.name,'Default Client'), "
        "COALESCE(s.name,'Primary Site'), COALESCE(g.name,'Default Fleet'), COALESCE(g.policy_id,1) "
        "FROM node_tenants nt "
        "LEFT JOIN organizations o ON o.id=nt.org_id "
        "LEFT JOIN clients c ON c.id=nt.client_id "
        "LEFT JOIN sites s ON s.id=nt.site_id "
        "LEFT JOIN device_groups g ON g.id=nt.group_id;";
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(), sql, -1, &st, nullptr) == SQLITE_OK) {
        while (sqlite3_step(st) == SQLITE_ROW) {
            const std::string nid = col_text(st, 0);
            out[nid] = {
                {"org_id", sqlite3_column_int64(st, 1)},
                {"client_id", sqlite3_column_int64(st, 2)},
                {"site_id", sqlite3_column_int64(st, 3)},
                {"group_id", sqlite3_column_int64(st, 4)},
                {"org_name", col_text(st, 5)},
                {"client_name", col_text(st, 6)},
                {"site_name", col_text(st, 7)},
                {"group_name", col_text(st, 8)},
                {"policy_id", sqlite3_column_int64(st, 9)}
            };
        }
        sqlite3_finalize(st);
    }
    return out;
}

std::vector<std::string> RmmStore::list_nodes_in_group(std::int64_t group_id) {
    std::lock_guard<std::mutex> lk(mutex_);
    std::vector<std::string> out;
    if (!db_) return out;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(), "SELECT node_id FROM node_tenants WHERE group_id=?;", -1, &st, nullptr) == SQLITE_OK) {
        sqlite3_bind_int64(st, 1, group_id);
        while (sqlite3_step(st) == SQLITE_ROW) out.push_back(col_text(st, 0));
        sqlite3_finalize(st);
    }
    return out;
}

std::vector<std::string> RmmStore::list_nodes_in_client(std::int64_t client_id) {
    std::lock_guard<std::mutex> lk(mutex_);
    std::vector<std::string> out;
    if (!db_) return out;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(), "SELECT node_id FROM node_tenants WHERE client_id=?;", -1, &st, nullptr) == SQLITE_OK) {
        sqlite3_bind_int64(st, 1, client_id);
        while (sqlite3_step(st) == SQLITE_ROW) out.push_back(col_text(st, 0));
        sqlite3_finalize(st);
    }
    return out;
}

std::optional<RbacUserRecord> RmmStore::get_rbac_user(const std::string& username) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || username.empty()) return std::nullopt;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "SELECT id, username, role, password_hash, client_scope_id, enabled, created_at, last_login_at "
        "FROM rbac_users WHERE lower(username)=lower(?);", -1, &st, nullptr) != SQLITE_OK) return std::nullopt;
    sqlite3_bind_text(st, 1, username.c_str(), -1, SQLITE_TRANSIENT);
    std::optional<RbacUserRecord> out;
    if (sqlite3_step(st) == SQLITE_ROW) {
        RbacUserRecord u;
        u.id = sqlite3_column_int64(st, 0);
        u.username = col_text(st, 1);
        u.role = col_text(st, 2);
        u.password_hash = col_text(st, 3);
        u.client_scope_id = sqlite3_column_int64(st, 4);
        u.enabled = sqlite3_column_int(st, 5) != 0;
        u.created_at = col_text(st, 6);
        u.last_login_at = col_text(st, 7);
        out = std::move(u);
    }
    sqlite3_finalize(st);
    return out;
}

nlohmann::json RmmStore::list_rbac_users() {
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json arr = nlohmann::json::array();
    if (!db_) return arr;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "SELECT id, username, role, client_scope_id, enabled, created_at, last_login_at FROM rbac_users ORDER BY id ASC;",
        -1, &st, nullptr) == SQLITE_OK) {
        while (sqlite3_step(st) == SQLITE_ROW) {
            arr.push_back({
                {"id", sqlite3_column_int64(st, 0)},
                {"username", col_text(st, 1)},
                {"role", col_text(st, 2)},
                {"client_scope_id", sqlite3_column_int64(st, 3)},
                {"enabled", sqlite3_column_int(st, 4) != 0},
                {"created_at", col_text(st, 5)},
                {"last_login_at", col_text(st, 6)}
            });
        }
        sqlite3_finalize(st);
    }
    return arr;
}

std::int64_t RmmStore::create_rbac_user(const std::string& username, const std::string& role,
                                        const std::string& password_hash, std::int64_t client_scope_id) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || username.empty() || password_hash.empty()) return 0;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "INSERT INTO rbac_users(username, role, password_hash, client_scope_id, enabled, created_at) VALUES(?, ?, ?, ?, 1, ?);",
        -1, &st, nullptr) != SQLITE_OK) return 0;
    const std::string now = utc_now_iso();
    sqlite3_bind_text(st, 1, username.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 2, role.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 3, password_hash.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 4, client_scope_id);
    sqlite3_bind_text(st, 5, now.c_str(), -1, SQLITE_TRANSIENT);
    const bool ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok ? sqlite3_last_insert_rowid(db_.get()) : 0;
}

bool RmmStore::update_rbac_user(std::int64_t id, const std::string& role,
                                std::int64_t client_scope_id, bool enabled,
                                const std::string& new_password_hash) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || id <= 0) return false;
    sqlite3_stmt* st = nullptr;
    const char* sql = new_password_hash.empty()
        ? "UPDATE rbac_users SET role=?, client_scope_id=?, enabled=? WHERE id=?;"
        : "UPDATE rbac_users SET role=?, client_scope_id=?, enabled=?, password_hash=? WHERE id=?;";
    if (sqlite3_prepare_v2(db_.get(), sql, -1, &st, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_text(st, 1, role.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 2, client_scope_id);
    sqlite3_bind_int(st, 3, enabled ? 1 : 0);
    if (new_password_hash.empty()) {
        sqlite3_bind_int64(st, 4, id);
    } else {
        sqlite3_bind_text(st, 4, new_password_hash.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(st, 5, id);
    }
    const bool ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok;
}

bool RmmStore::delete_rbac_user(std::int64_t id) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || id <= 0) return false;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(), "DELETE FROM rbac_users WHERE id=?;", -1, &st, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_int64(st, 1, id);
    const bool ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok;
}

void RmmStore::touch_rbac_login(const std::string& username) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || username.empty()) return;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(), "UPDATE rbac_users SET last_login_at=? WHERE lower(username)=lower(?);", -1, &st, nullptr) == SQLITE_OK) {
        const std::string now = utc_now_iso();
        sqlite3_bind_text(st, 1, now.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 2, username.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_step(st);
        sqlite3_finalize(st);
    }
}

nlohmann::json RmmStore::list_api_keys() {
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json arr = nlohmann::json::array();
    if (!db_) return arr;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "SELECT id, name, key_prefix, role, client_scope_id, enabled, created_at, last_used_at FROM rmm_api_keys ORDER BY id DESC;",
        -1, &st, nullptr) == SQLITE_OK) {
        while (sqlite3_step(st) == SQLITE_ROW) {
            const bool en = sqlite3_column_int(st, 5) != 0;
            arr.push_back({
                {"id", sqlite3_column_int64(st, 0)},
                {"name", col_text(st, 1)},
                {"key_prefix", col_text(st, 2)},
                {"role", col_text(st, 3)},
                {"client_scope_id", sqlite3_column_int64(st, 4)},
                {"enabled", en},
                {"revoked", !en},
                {"created_at", col_text(st, 6)},
                {"last_used_at", col_text(st, 7)}
            });
        }
        sqlite3_finalize(st);
    }
    return arr;
}

std::int64_t RmmStore::create_api_key(const std::string& name, const std::string& key_hash,
                                      const std::string& key_prefix, const std::string& role,
                                      std::int64_t client_scope_id) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || name.empty() || key_hash.empty()) return 0;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "INSERT INTO rmm_api_keys(name, key_hash, key_prefix, role, client_scope_id, enabled, created_at, last_used_at) VALUES(?, ?, ?, ?, ?, 1, ?, '');",
        -1, &st, nullptr) != SQLITE_OK) return 0;
    const std::string now = utc_now_iso();
    sqlite3_bind_text(st, 1, name.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 2, key_hash.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 3, key_prefix.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 4, role.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 5, client_scope_id);
    sqlite3_bind_text(st, 6, now.c_str(), -1, SQLITE_TRANSIENT);
    const bool ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok ? sqlite3_last_insert_rowid(db_.get()) : 0;
}

bool RmmStore::rotate_api_key(std::int64_t id, const std::string& new_key_hash, const std::string& new_prefix) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || id <= 0 || new_key_hash.empty()) return false;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "UPDATE rmm_api_keys SET key_hash=?, key_prefix=? WHERE id=? AND enabled=1;",
        -1, &st, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_text(st, 1, new_key_hash.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 2, new_prefix.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 3, id);
    const bool ok = sqlite3_step(st) == SQLITE_DONE && sqlite3_changes(db_.get()) > 0;
    sqlite3_finalize(st);
    return ok;
}

bool RmmStore::revoke_api_key(std::int64_t id) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || id <= 0) return false;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(), "UPDATE rmm_api_keys SET enabled=0 WHERE id=?;", -1, &st, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_int64(st, 1, id);
    const bool ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok;
}

std::optional<RbacUserRecord> RmmStore::authenticate_api_key(const std::string& key_hash) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || key_hash.empty()) return std::nullopt;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "SELECT id, name, role, client_scope_id FROM rmm_api_keys WHERE key_hash=? AND enabled=1;",
        -1, &st, nullptr) != SQLITE_OK) return std::nullopt;
    sqlite3_bind_text(st, 1, key_hash.c_str(), -1, SQLITE_TRANSIENT);
    std::optional<RbacUserRecord> out;
    if (sqlite3_step(st) == SQLITE_ROW) {
        RbacUserRecord u;
        u.id = sqlite3_column_int64(st, 0);
        u.username = "apikey:" + col_text(st, 1);
        u.role = col_text(st, 2);
        u.client_scope_id = sqlite3_column_int64(st, 3);
        u.enabled = true;
        out = std::move(u);
    }
    sqlite3_finalize(st);
    if (out) {
        sqlite3_stmt* up = nullptr;
        if (sqlite3_prepare_v2(db_.get(), "UPDATE rmm_api_keys SET last_used_at=? WHERE id=?;", -1, &up, nullptr) == SQLITE_OK) {
            const std::string now = utc_now_iso();
            sqlite3_bind_text(up, 1, now.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_int64(up, 2, out->id);
            sqlite3_step(up);
            sqlite3_finalize(up);
        }
    }
    return out;
}

nlohmann::json RmmStore::list_policies() {
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json arr = nlohmann::json::array();
    if (!db_) return arr;
    sqlite3_stmt* st = nullptr;
    const char* sql =
        "SELECT id, name, execution_mode, cpu_warn_pct, cpu_crit_pct, ram_warn_pct, ram_crit_pct, "
        "disk_warn_pct, disk_crit_pct, temp_warn_c, temp_crit_c, patch_schedule, patch_auto_critical, "
        "patch_require_reboot_approval, watched_services_json FROM rmm_policies ORDER BY id ASC;";
    if (sqlite3_prepare_v2(db_.get(), sql, -1, &st, nullptr) == SQLITE_OK) {
        while (sqlite3_step(st) == SQLITE_ROW) {
            RmmPolicyRecord p;
            p.id = sqlite3_column_int64(st, 0);
            p.name = col_text(st, 1);
            p.execution_mode = col_text(st, 2);
            p.cpu_warn_pct = sqlite3_column_int(st, 3);
            p.cpu_crit_pct = sqlite3_column_int(st, 4);
            p.ram_warn_pct = sqlite3_column_int(st, 5);
            p.ram_crit_pct = sqlite3_column_int(st, 6);
            p.disk_warn_pct = sqlite3_column_int(st, 7);
            p.disk_crit_pct = sqlite3_column_int(st, 8);
            p.temp_warn_c = sqlite3_column_int(st, 9);
            p.temp_crit_c = sqlite3_column_int(st, 10);
            p.patch_schedule = col_text(st, 11);
            p.patch_auto_critical = sqlite3_column_int(st, 12) != 0;
            p.patch_require_reboot_approval = sqlite3_column_int(st, 13) != 0;
            p.watched_services_json = col_text(st, 14);
            arr.push_back(p.to_json());
        }
        sqlite3_finalize(st);
    }
    return arr;
}

std::optional<RmmPolicyRecord> RmmStore::get_policy(std::int64_t id) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_) return std::nullopt;
    sqlite3_stmt* st = nullptr;
    const char* sql =
        "SELECT id, name, execution_mode, cpu_warn_pct, cpu_crit_pct, ram_warn_pct, ram_crit_pct, "
        "disk_warn_pct, disk_crit_pct, temp_warn_c, temp_crit_c, patch_schedule, patch_auto_critical, "
        "patch_require_reboot_approval, watched_services_json FROM rmm_policies WHERE id=?;";
    if (sqlite3_prepare_v2(db_.get(), sql, -1, &st, nullptr) != SQLITE_OK) return std::nullopt;
    sqlite3_bind_int64(st, 1, id);
    std::optional<RmmPolicyRecord> out;
    if (sqlite3_step(st) == SQLITE_ROW) {
        RmmPolicyRecord p;
        p.id = sqlite3_column_int64(st, 0);
        p.name = col_text(st, 1);
        p.execution_mode = col_text(st, 2);
        p.cpu_warn_pct = sqlite3_column_int(st, 3);
        p.cpu_crit_pct = sqlite3_column_int(st, 4);
        p.ram_warn_pct = sqlite3_column_int(st, 5);
        p.ram_crit_pct = sqlite3_column_int(st, 6);
        p.disk_warn_pct = sqlite3_column_int(st, 7);
        p.disk_crit_pct = sqlite3_column_int(st, 8);
        p.temp_warn_c = sqlite3_column_int(st, 9);
        p.temp_crit_c = sqlite3_column_int(st, 10);
        p.patch_schedule = col_text(st, 11);
        p.patch_auto_critical = sqlite3_column_int(st, 12) != 0;
        p.patch_require_reboot_approval = sqlite3_column_int(st, 13) != 0;
        p.watched_services_json = col_text(st, 14);
        out = std::move(p);
    }
    sqlite3_finalize(st);
    return out;
}

RmmPolicyRecord RmmStore::get_effective_policy_for_node(const std::string& node_id) {
    std::int64_t pol_id = 1;
    {
        std::lock_guard<std::mutex> lk(mutex_);
        if (db_ && !node_id.empty()) {
            sqlite3_stmt* st = nullptr;
            if (sqlite3_prepare_v2(db_.get(),
                "SELECT COALESCE(g.policy_id, 1) FROM node_tenants nt "
                "LEFT JOIN device_groups g ON g.id = nt.group_id WHERE nt.node_id=?;",
                -1, &st, nullptr) == SQLITE_OK) {
                sqlite3_bind_text(st, 1, node_id.c_str(), -1, SQLITE_TRANSIENT);
                if (sqlite3_step(st) == SQLITE_ROW) pol_id = sqlite3_column_int64(st, 0);
                sqlite3_finalize(st);
            }
        }
    }
    if (auto p = get_policy(pol_id)) return *p;
    if (auto def = get_policy(1)) return *def;
    RmmPolicyRecord fallback;
    fallback.id = 1;
    fallback.name = "Default Hybrid Policy";
    return fallback;
}

std::int64_t RmmStore::upsert_policy(const RmmPolicyRecord& p) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || p.name.empty()) return 0;
    sqlite3_stmt* st = nullptr;
    if (p.id > 0) {
        const char* sql =
            "UPDATE rmm_policies SET name=?, execution_mode=?, cpu_warn_pct=?, cpu_crit_pct=?, "
            "ram_warn_pct=?, ram_crit_pct=?, disk_warn_pct=?, disk_crit_pct=?, temp_warn_c=?, temp_crit_c=?, "
            "patch_schedule=?, patch_auto_critical=?, patch_require_reboot_approval=?, watched_services_json=? WHERE id=?;";
        if (sqlite3_prepare_v2(db_.get(), sql, -1, &st, nullptr) != SQLITE_OK) return 0;
        sqlite3_bind_text(st, 1, p.name.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 2, p.execution_mode.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(st, 3, p.cpu_warn_pct);
        sqlite3_bind_int(st, 4, p.cpu_crit_pct);
        sqlite3_bind_int(st, 5, p.ram_warn_pct);
        sqlite3_bind_int(st, 6, p.ram_crit_pct);
        sqlite3_bind_int(st, 7, p.disk_warn_pct);
        sqlite3_bind_int(st, 8, p.disk_crit_pct);
        sqlite3_bind_int(st, 9, p.temp_warn_c);
        sqlite3_bind_int(st, 10, p.temp_crit_c);
        sqlite3_bind_text(st, 11, p.patch_schedule.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(st, 12, p.patch_auto_critical ? 1 : 0);
        sqlite3_bind_int(st, 13, p.patch_require_reboot_approval ? 1 : 0);
        sqlite3_bind_text(st, 14, p.watched_services_json.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(st, 15, p.id);
        const bool ok = sqlite3_step(st) == SQLITE_DONE;
        sqlite3_finalize(st);
        return ok ? p.id : 0;
    }
    const char* sql =
        "INSERT INTO rmm_policies(name, execution_mode, cpu_warn_pct, cpu_crit_pct, ram_warn_pct, ram_crit_pct, "
        "disk_warn_pct, disk_crit_pct, temp_warn_c, temp_crit_c, patch_schedule, patch_auto_critical, "
        "patch_require_reboot_approval, watched_services_json, created_at) "
        "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);";
    if (sqlite3_prepare_v2(db_.get(), sql, -1, &st, nullptr) != SQLITE_OK) return 0;
    const std::string now = utc_now_iso();
    sqlite3_bind_text(st, 1, p.name.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 2, p.execution_mode.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(st, 3, p.cpu_warn_pct);
    sqlite3_bind_int(st, 4, p.cpu_crit_pct);
    sqlite3_bind_int(st, 5, p.ram_warn_pct);
    sqlite3_bind_int(st, 6, p.ram_crit_pct);
    sqlite3_bind_int(st, 7, p.disk_warn_pct);
    sqlite3_bind_int(st, 8, p.disk_crit_pct);
    sqlite3_bind_int(st, 9, p.temp_warn_c);
    sqlite3_bind_int(st, 10, p.temp_crit_c);
    sqlite3_bind_text(st, 11, p.patch_schedule.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(st, 12, p.patch_auto_critical ? 1 : 0);
    sqlite3_bind_int(st, 13, p.patch_require_reboot_approval ? 1 : 0);
    sqlite3_bind_text(st, 14, p.watched_services_json.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 15, now.c_str(), -1, SQLITE_TRANSIENT);
    const bool ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok ? sqlite3_last_insert_rowid(db_.get()) : 0;
}

bool RmmStore::delete_policy(std::int64_t id) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || id <= 1) return false;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(), "UPDATE device_groups SET policy_id=1 WHERE policy_id=?;", -1, &st, nullptr) == SQLITE_OK) {
        sqlite3_bind_int64(st, 1, id);
        sqlite3_step(st);
        sqlite3_finalize(st);
    }
    if (sqlite3_prepare_v2(db_.get(), "DELETE FROM rmm_policies WHERE id=?;", -1, &st, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_int64(st, 1, id);
    const bool ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok;
}

bool RmmStore::append_immutable_audit(const std::string& actor, const std::string& actor_role,
                                      const std::string& action, const std::string& target_node,
                                      const std::string& approver, const std::string& status,
                                      const std::string& detail) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_) return false;
    std::int64_t next_id = 1;
    std::string prev_hash = "GENESIS";
    sqlite3_stmt* q = nullptr;
    if (sqlite3_prepare_v2(db_.get(), "SELECT id, entry_hash FROM rmm_audit_chain ORDER BY id DESC LIMIT 1;", -1, &q, nullptr) == SQLITE_OK) {
        if (sqlite3_step(q) == SQLITE_ROW) {
            next_id = sqlite3_column_int64(q, 0) + 1;
            prev_hash = col_text(q, 1);
        }
        sqlite3_finalize(q);
    }
    const std::string now = utc_now_iso();
    const std::string hash = rmm::compute_audit_chain_hash(
        next_id, now, actor, actor_role, action, target_node, approver, status, prev_hash);

    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "INSERT INTO rmm_audit_chain(id, created_at, actor, actor_role, action, target_node, approver, status, detail, prev_hash, entry_hash) "
        "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);", -1, &st, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_int64(st, 1, next_id);
    sqlite3_bind_text(st, 2, now.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 3, actor.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 4, actor_role.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 5, action.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 6, target_node.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 7, approver.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 8, status.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 9, detail.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 10, prev_hash.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 11, hash.c_str(), -1, SQLITE_TRANSIENT);
    const bool ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok;
}

nlohmann::json RmmStore::list_immutable_audit(int limit) {
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json arr = nlohmann::json::array();
    if (!db_) return arr;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "SELECT id, created_at, actor, actor_role, action, target_node, approver, status, detail, entry_hash "
        "FROM rmm_audit_chain ORDER BY id DESC LIMIT ?;", -1, &st, nullptr) == SQLITE_OK) {
        sqlite3_bind_int(st, 1, std::clamp(limit, 1, 500));
        while (sqlite3_step(st) == SQLITE_ROW) {
            arr.push_back({
                {"id", sqlite3_column_int64(st, 0)},
                {"created_at", col_text(st, 1)},
                {"actor", col_text(st, 2)},
                {"actor_role", col_text(st, 3)},
                {"action", col_text(st, 4)},
                {"target_node", col_text(st, 5)},
                {"approver", col_text(st, 6)},
                {"status", col_text(st, 7)},
                {"detail", col_text(st, 8)},
                {"entry_hash", col_text(st, 9)}
            });
        }
        sqlite3_finalize(st);
    }
    return arr;
}

nlohmann::json RmmStore::verify_audit_chain() {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_) return {{"valid", false}, {"checked", 0}, {"error", "DB unavailable"}};
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "SELECT id, created_at, actor, actor_role, action, target_node, approver, status, prev_hash, entry_hash "
        "FROM rmm_audit_chain ORDER BY id ASC;", -1, &st, nullptr) != SQLITE_OK) {
        return {{"valid", false}, {"checked", 0}, {"error", "Query failed"}};
    }
    std::string expected_prev = "GENESIS";
    int checked = 0;
    bool valid = true;
    std::int64_t broken_id = 0;
    std::string head_hash = "GENESIS";
    while (sqlite3_step(st) == SQLITE_ROW) {
        const std::int64_t id = sqlite3_column_int64(st, 0);
        const std::string created_at = col_text(st, 1);
        const std::string actor = col_text(st, 2);
        const std::string actor_role = col_text(st, 3);
        const std::string action = col_text(st, 4);
        const std::string target_node = col_text(st, 5);
        const std::string approver = col_text(st, 6);
        const std::string status = col_text(st, 7);
        const std::string prev_hash = col_text(st, 8);
        const std::string entry_hash = col_text(st, 9);

        const std::string calc = rmm::compute_audit_chain_hash(
            id, created_at, actor, actor_role, action, target_node, approver, status, prev_hash);
        if (prev_hash != expected_prev || calc != entry_hash) {
            valid = false;
            broken_id = id;
            break;
        }
        expected_prev = entry_hash;
        head_hash = entry_hash;
        checked++;
    }
    sqlite3_finalize(st);
    return {{"valid", valid}, {"checked", checked}, {"total_entries", checked}, {"broken_id", broken_id}, {"broken_at_id", broken_id}, {"head_hash", head_hash}};
}

std::int64_t RmmStore::record_event(const std::string& event_type, const std::string& severity,
                                    const std::string& node_id, std::int64_t client_id,
                                    const std::string& title, const nlohmann::json& details) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_) return 0;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "INSERT INTO rmm_events(event_type, severity, node_id, client_id, title, details_json, created_at) "
        "VALUES(?, ?, ?, ?, ?, ?, ?);", -1, &st, nullptr) != SQLITE_OK) return 0;
    const std::string now = utc_now_iso();
    const std::string dj = details.dump();
    sqlite3_bind_text(st, 1, event_type.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 2, severity.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 3, node_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 4, client_id > 0 ? client_id : 1);
    sqlite3_bind_text(st, 5, title.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 6, dj.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 7, now.c_str(), -1, SQLITE_TRANSIENT);
    const bool ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok ? sqlite3_last_insert_rowid(db_.get()) : 0;
}

nlohmann::json RmmStore::list_events(int limit, const std::string& node_id, std::int64_t client_scope_id) {
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json arr = nlohmann::json::array();
    if (!db_ || client_scope_id < 0) return arr; // negative client_scope_id => default-deny
    std::ostringstream sql;
    sql << "SELECT id, event_type, severity, node_id, client_id, title, details_json, created_at FROM rmm_events WHERE 1=1";
    if (!node_id.empty()) sql << " AND node_id=?";
    if (client_scope_id > 0) sql << " AND client_id=?";
    sql << " ORDER BY id DESC LIMIT ?;";
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(), sql.str().c_str(), -1, &st, nullptr) == SQLITE_OK) {
        int b = 1;
        if (!node_id.empty()) sqlite3_bind_text(st, b++, node_id.c_str(), -1, SQLITE_TRANSIENT);
        if (client_scope_id > 0) sqlite3_bind_int64(st, b++, client_scope_id);
        sqlite3_bind_int(st, b, std::clamp(limit, 1, 500));
        while (sqlite3_step(st) == SQLITE_ROW) {
            auto d = nlohmann::json::parse(col_text(st, 6), nullptr, false);
            if (!d.is_object()) d = nlohmann::json::object();
            arr.push_back({
                {"id", sqlite3_column_int64(st, 0)},
                {"event_type", col_text(st, 1)},
                {"severity", col_text(st, 2)},
                {"node_id", col_text(st, 3)},
                {"client_id", sqlite3_column_int64(st, 4)},
                {"title", col_text(st, 5)},
                {"summary", col_text(st, 5)},
                {"details", d},
                {"created_at", col_text(st, 7)}
            });
        }
        sqlite3_finalize(st);
    }
    return arr;
}

std::int64_t RmmStore::open_or_update_alert(const std::string& rule_key, const std::string& severity,
                                            const std::string& node_id, std::int64_t client_id,
                                            const std::string& title, const std::string& message) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_) return 0;
    const std::string now = utc_now_iso();
    sqlite3_stmt* q = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "SELECT id FROM rmm_alerts WHERE rule_key=? AND node_id=? AND status IN ('open','ack') LIMIT 1;",
        -1, &q, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(q, 1, rule_key.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(q, 2, node_id.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(q) == SQLITE_ROW) {
            const std::int64_t existing_id = sqlite3_column_int64(q, 0);
            sqlite3_finalize(q);
            sqlite3_stmt* up = nullptr;
            if (sqlite3_prepare_v2(db_.get(),
                "UPDATE rmm_alerts SET severity=?, message=?, updated_at=? WHERE id=?;",
                -1, &up, nullptr) == SQLITE_OK) {
                sqlite3_bind_text(up, 1, severity.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_text(up, 2, message.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_text(up, 3, now.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_int64(up, 4, existing_id);
                sqlite3_step(up);
                sqlite3_finalize(up);
            }
            return 0; // deduplicated
        }
        sqlite3_finalize(q);
    }

    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "INSERT INTO rmm_alerts(rule_key, severity, node_id, client_id, title, message, status, created_at, updated_at) "
        "VALUES(?, ?, ?, ?, ?, ?, 'open', ?, ?);", -1, &st, nullptr) != SQLITE_OK) return 0;
    sqlite3_bind_text(st, 1, rule_key.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 2, severity.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 3, node_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 4, client_id > 0 ? client_id : 1);
    sqlite3_bind_text(st, 5, title.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 6, message.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 7, now.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 8, now.c_str(), -1, SQLITE_TRANSIENT);
    const bool ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok ? sqlite3_last_insert_rowid(db_.get()) : 0;
}

bool RmmStore::resolve_alert_by_rule(const std::string& rule_key, const std::string& node_id) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_) return false;
    const std::string now = utc_now_iso();
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "UPDATE rmm_alerts SET status='resolved', resolved_at=?, updated_at=? WHERE rule_key=? AND node_id=? AND status IN ('open','ack');",
        -1, &st, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_text(st, 1, now.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 2, now.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 3, rule_key.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 4, node_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_step(st);
    const int changes = sqlite3_changes(db_.get());
    sqlite3_finalize(st);
    return changes > 0;
}

bool RmmStore::update_alert_status(std::int64_t id, const std::string& status, const std::string& actor,
                                   std::int64_t client_scope_id) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || id <= 0 || client_scope_id < 0) return false;
    const std::string now = utc_now_iso();
    sqlite3_stmt* st = nullptr;
    const char* sql = (status == "resolved")
        ? "UPDATE rmm_alerts SET status='resolved', ack_by=?, resolved_at=?, updated_at=? WHERE id=? AND (? = 0 OR client_id = ?);"
        : "UPDATE rmm_alerts SET status=?, ack_by=?, updated_at=? WHERE id=? AND (? = 0 OR client_id = ?);";
    if (sqlite3_prepare_v2(db_.get(), sql, -1, &st, nullptr) != SQLITE_OK) return false;
    if (status == "resolved") {
        sqlite3_bind_text(st, 1, actor.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 2, now.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 3, now.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(st, 4, id);
        sqlite3_bind_int64(st, 5, client_scope_id);
        sqlite3_bind_int64(st, 6, client_scope_id);
    } else {
        sqlite3_bind_text(st, 1, status.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 2, actor.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 3, now.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(st, 4, id);
        sqlite3_bind_int64(st, 5, client_scope_id);
        sqlite3_bind_int64(st, 6, client_scope_id);
    }
    const bool ok = sqlite3_step(st) == SQLITE_DONE && sqlite3_changes(db_.get()) > 0;
    sqlite3_finalize(st);
    return ok;
}

nlohmann::json RmmStore::list_alerts(const std::string& status_filter, std::int64_t client_scope_id, int limit) {
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json arr = nlohmann::json::array();
    if (!db_ || client_scope_id < 0) return arr;
    std::ostringstream sql;
    sql << "SELECT id, rule_key, severity, node_id, client_id, title, message, status, created_at, updated_at, ack_by, resolved_at "
        << "FROM rmm_alerts WHERE 1=1";
    if (!status_filter.empty() && status_filter != "all") sql << " AND status=?";
    if (client_scope_id > 0) sql << " AND client_id=?";
    sql << " ORDER BY CASE status WHEN 'open' THEN 0 WHEN 'ack' THEN 1 ELSE 2 END, id DESC LIMIT ?;";
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(), sql.str().c_str(), -1, &st, nullptr) == SQLITE_OK) {
        int bind_i = 1;
        if (!status_filter.empty() && status_filter != "all") sqlite3_bind_text(st, bind_i++, status_filter.c_str(), -1, SQLITE_TRANSIENT);
        if (client_scope_id > 0) sqlite3_bind_int64(st, bind_i++, client_scope_id);
        sqlite3_bind_int(st, bind_i, std::clamp(limit, 1, 500));
        while (sqlite3_step(st) == SQLITE_ROW) {
            arr.push_back({
                {"id", sqlite3_column_int64(st, 0)},
                {"rule_key", col_text(st, 1)},
                {"severity", col_text(st, 2)},
                {"node_id", col_text(st, 3)},
                {"client_id", sqlite3_column_int64(st, 4)},
                {"title", col_text(st, 5)},
                {"message", col_text(st, 6)},
                {"status", col_text(st, 7)},
                {"created_at", col_text(st, 8)},
                {"updated_at", col_text(st, 9)},
                {"ack_by", col_text(st, 10)},
                {"resolved_at", col_text(st, 11)}
            });
        }
        sqlite3_finalize(st);
    }
    return arr;
}

nlohmann::json RmmStore::list_channels() {
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json arr = nlohmann::json::array();
    if (!db_) return arr;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "SELECT id, name, kind, config_json, min_severity, enabled, created_at FROM rmm_channels ORDER BY id DESC;",
        -1, &st, nullptr) == SQLITE_OK) {
        while (sqlite3_step(st) == SQLITE_ROW) {
            const std::string raw = col_text(st, 3);
            const bool has_secret = !raw.empty() && raw != "{}";
            arr.push_back({
                {"id", sqlite3_column_int64(st, 0)},
                {"name", col_text(st, 1)},
                {"kind", col_text(st, 2)},
                {"configured", has_secret},
                {"min_severity", col_text(st, 4)},
                {"enabled", sqlite3_column_int(st, 5) != 0},
                {"created_at", col_text(st, 6)}
            });
        }
        sqlite3_finalize(st);
    }
    return arr;
}

nlohmann::json RmmStore::list_channels_for_delivery() {
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json arr = nlohmann::json::array();
    if (!db_) return arr;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "SELECT id, name, kind, config_json, min_severity, enabled FROM rmm_channels WHERE enabled=1 ORDER BY id ASC;",
        -1, &st, nullptr) == SQLITE_OK) {
        while (sqlite3_step(st) == SQLITE_ROW) {
            const std::string stored = col_text(st, 3);
            const std::string plain = rmm::unprotect_secret(stored).value_or("");
            arr.push_back({
                {"id", sqlite3_column_int64(st, 0)},
                {"name", col_text(st, 1)},
                {"kind", col_text(st, 2)},
                {"config_raw", plain},
                {"min_severity", col_text(st, 4)},
                {"enabled", sqlite3_column_int(st, 5) != 0}
            });
        }
        sqlite3_finalize(st);
    }
    return arr;
}

bool RmmStore::set_channel_enabled(std::int64_t id, bool enabled) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || id <= 0) return false;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(), "UPDATE rmm_channels SET enabled=? WHERE id=?;", -1, &st, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_int(st, 1, enabled ? 1 : 0);
    sqlite3_bind_int64(st, 2, id);
    const bool ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok;
}

std::int64_t RmmStore::create_channel(const std::string& name, const std::string& kind,
                                      const nlohmann::json& config, const std::string& min_severity) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || name.empty() || kind.empty()) return 0;
    const std::string cj_plain = config.dump();
    const std::string cj_protected = cj_plain.empty() ? std::string{} : rmm::protect_secret(cj_plain);
    if (!cj_plain.empty() && cj_protected.empty()) return 0; // Fail-closed if secret encryption fails
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "INSERT INTO rmm_channels(name, kind, config_json, min_severity, enabled, created_at) VALUES(?, ?, ?, ?, 1, ?);",
        -1, &st, nullptr) != SQLITE_OK) return 0;
    const std::string now = utc_now_iso();
    sqlite3_bind_text(st, 1, name.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 2, kind.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 3, cj_protected.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 4, min_severity.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 5, now.c_str(), -1, SQLITE_TRANSIENT);
    const bool ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok ? sqlite3_last_insert_rowid(db_.get()) : 0;
}

bool RmmStore::delete_channel(std::int64_t id) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || id <= 0) return false;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(), "DELETE FROM rmm_channels WHERE id=?;", -1, &st, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_int64(st, 1, id);
    const bool ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok;
}

nlohmann::json RmmStore::list_scripts() {
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json arr = nlohmann::json::array();
    if (!db_) return arr;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "SELECT id, name, language, content, risk, description, created_at FROM rmm_scripts ORDER BY id DESC;",
        -1, &st, nullptr) == SQLITE_OK) {
        while (sqlite3_step(st) == SQLITE_ROW) {
            arr.push_back({
                {"id", sqlite3_column_int64(st, 0)},
                {"name", col_text(st, 1)},
                {"language", col_text(st, 2)},
                {"content", col_text(st, 3)},
                {"risk", col_text(st, 4)},
                {"description", col_text(st, 5)},
                {"created_at", col_text(st, 6)}
            });
        }
        sqlite3_finalize(st);
    }
    return arr;
}

std::int64_t RmmStore::create_script(const std::string& name, const std::string& language,
                                     const std::string& content, const std::string& risk,
                                     const std::string& description) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || name.empty() || content.empty()) return 0;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "INSERT INTO rmm_scripts(name, language, content, risk, description, created_at) VALUES(?, ?, ?, ?, ?, ?);",
        -1, &st, nullptr) != SQLITE_OK) return 0;
    const std::string now = utc_now_iso();
    sqlite3_bind_text(st, 1, name.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 2, language.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 3, content.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 4, risk.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 5, description.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 6, now.c_str(), -1, SQLITE_TRANSIENT);
    const bool ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok ? sqlite3_last_insert_rowid(db_.get()) : 0;
}

bool RmmStore::delete_script(std::int64_t id) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || id <= 0) return false;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(), "DELETE FROM rmm_scripts WHERE id=?;", -1, &st, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_int64(st, 1, id);
    const bool ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok;
}

std::optional<nlohmann::json> RmmStore::get_script(std::int64_t id) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || id <= 0) return std::nullopt;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "SELECT id, name, language, content, risk, description FROM rmm_scripts WHERE id=?;",
        -1, &st, nullptr) != SQLITE_OK) return std::nullopt;
    sqlite3_bind_int64(st, 1, id);
    std::optional<nlohmann::json> out;
    if (sqlite3_step(st) == SQLITE_ROW) {
        out = nlohmann::json{
            {"id", sqlite3_column_int64(st, 0)},
            {"name", col_text(st, 1)},
            {"language", col_text(st, 2)},
            {"content", col_text(st, 3)},
            {"risk", col_text(st, 4)},
            {"description", col_text(st, 5)}
        };
    }
    sqlite3_finalize(st);
    return out;
}

nlohmann::json RmmStore::list_jobs() {
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json arr = nlohmann::json::array();
    if (!db_) return arr;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "SELECT id, name, script_id, action, params_json, target_type, target_id, interval_minutes, enabled, last_run_epoch, next_run_epoch, last_status, created_at "
        "FROM rmm_jobs ORDER BY id DESC;", -1, &st, nullptr) == SQLITE_OK) {
        while (sqlite3_step(st) == SQLITE_ROW) {
            auto pj = nlohmann::json::parse(col_text(st, 4), nullptr, false);
            if (!pj.is_object()) pj = nlohmann::json::object();
            arr.push_back({
                {"id", sqlite3_column_int64(st, 0)},
                {"name", col_text(st, 1)},
                {"script_id", sqlite3_column_int64(st, 2)},
                {"action", col_text(st, 3)},
                {"params", pj},
                {"target_type", col_text(st, 5)},
                {"target_id", col_text(st, 6)},
                {"interval_minutes", sqlite3_column_int(st, 7)},
                {"enabled", sqlite3_column_int(st, 8) != 0},
                {"last_run_epoch", sqlite3_column_int64(st, 9)},
                {"next_run_epoch", sqlite3_column_int64(st, 10)},
                {"last_status", col_text(st, 11)},
                {"created_at", col_text(st, 12)}
            });
        }
        sqlite3_finalize(st);
    }
    return arr;
}

std::int64_t RmmStore::create_job(const ScheduledJobRecord& job) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || job.name.empty()) return 0;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "INSERT INTO rmm_jobs(name, script_id, action, params_json, target_type, target_id, interval_minutes, enabled, last_run_epoch, next_run_epoch, last_status, created_at) "
        "VALUES(?, ?, ?, ?, ?, ?, ?, ?, 0, ?, 'scheduled', ?);", -1, &st, nullptr) != SQLITE_OK) return 0;
    const std::string now = utc_now_iso();
    const std::string pj = job.params.dump();
    const auto now_ep = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    const int iv = std::max(1, job.interval_minutes);
    const std::int64_t next_ep = job.next_run_epoch > 0 ? job.next_run_epoch : (now_ep + iv * 60);
    sqlite3_bind_text(st, 1, job.name.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 2, job.script_id);
    sqlite3_bind_text(st, 3, job.action.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 4, pj.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 5, job.target_type.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 6, job.target_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(st, 7, iv);
    sqlite3_bind_int(st, 8, job.enabled ? 1 : 0);
    sqlite3_bind_int64(st, 9, next_ep);
    sqlite3_bind_text(st, 10, now.c_str(), -1, SQLITE_TRANSIENT);
    const bool ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok ? sqlite3_last_insert_rowid(db_.get()) : 0;
}

bool RmmStore::toggle_job(std::int64_t id, bool enabled) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || id <= 0) return false;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(), "UPDATE rmm_jobs SET enabled=? WHERE id=?;", -1, &st, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_int(st, 1, enabled ? 1 : 0);
    sqlite3_bind_int64(st, 2, id);
    const bool ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok;
}

bool RmmStore::delete_job(std::int64_t id) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || id <= 0) return false;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(), "DELETE FROM rmm_jobs WHERE id=?;", -1, &st, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_int64(st, 1, id);
    const bool ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok;
}

std::vector<ScheduledJobRecord> RmmStore::list_due_jobs(std::int64_t now_epoch) {
    std::lock_guard<std::mutex> lk(mutex_);
    std::vector<ScheduledJobRecord> out;
    if (!db_) return out;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "SELECT id, name, script_id, action, params_json, target_type, target_id, interval_minutes, last_run_epoch, next_run_epoch "
        "FROM rmm_jobs WHERE enabled=1 AND next_run_epoch<=?;", -1, &st, nullptr) == SQLITE_OK) {
        sqlite3_bind_int64(st, 1, now_epoch);
        while (sqlite3_step(st) == SQLITE_ROW) {
            ScheduledJobRecord j;
            j.id = sqlite3_column_int64(st, 0);
            j.name = col_text(st, 1);
            j.script_id = sqlite3_column_int64(st, 2);
            j.action = col_text(st, 3);
            j.params = nlohmann::json::parse(col_text(st, 4), nullptr, false);
            if (!j.params.is_object()) j.params = nlohmann::json::object();
            j.target_type = col_text(st, 5);
            j.target_id = col_text(st, 6);
            j.interval_minutes = std::max(1, sqlite3_column_int(st, 7));
            j.enabled = true;
            j.last_run_epoch = sqlite3_column_int64(st, 8);
            j.next_run_epoch = sqlite3_column_int64(st, 9);
            out.push_back(std::move(j));
        }
        sqlite3_finalize(st);
    }
    return out;
}

bool RmmStore::record_job_run(std::int64_t job_id, const std::string& node_id,
                              bool ok, const std::string& output, std::int64_t now_epoch) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || job_id <= 0) return false;
    const std::string now = utc_now_iso();
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "INSERT INTO rmm_job_runs(job_id, node_id, ok, output, ran_at) VALUES(?, ?, ?, ?, ?);",
        -1, &st, nullptr) == SQLITE_OK) {
        sqlite3_bind_int64(st, 1, job_id);
        sqlite3_bind_text(st, 2, node_id.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(st, 3, ok ? 1 : 0);
        sqlite3_bind_text(st, 4, output.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 5, now.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_step(st);
        sqlite3_finalize(st);
    }
    if (sqlite3_prepare_v2(db_.get(),
        "UPDATE rmm_jobs SET last_run_epoch=?, next_run_epoch=? + (interval_minutes * 60), last_status=? WHERE id=?;",
        -1, &st, nullptr) == SQLITE_OK) {
        sqlite3_bind_int64(st, 1, now_epoch);
        sqlite3_bind_int64(st, 2, now_epoch);
        sqlite3_bind_text(st, 3, ok ? "ok" : "failed", -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(st, 4, job_id);
        sqlite3_step(st);
        sqlite3_finalize(st);
    }
    return true;
}

nlohmann::json RmmStore::list_job_runs(int limit) {
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json arr = nlohmann::json::array();
    if (!db_) return arr;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "SELECT r.id, r.job_id, COALESCE(j.name,'Job'), r.node_id, r.ok, r.output, r.ran_at "
        "FROM rmm_job_runs r LEFT JOIN rmm_jobs j ON j.id=r.job_id ORDER BY r.id DESC LIMIT ?;",
        -1, &st, nullptr) == SQLITE_OK) {
        sqlite3_bind_int(st, 1, std::clamp(limit, 1, 200));
        while (sqlite3_step(st) == SQLITE_ROW) {
            arr.push_back({
                {"id", sqlite3_column_int64(st, 0)},
                {"job_id", sqlite3_column_int64(st, 1)},
                {"job_name", col_text(st, 2)},
                {"node_id", col_text(st, 3)},
                {"ok", sqlite3_column_int(st, 4) != 0},
                {"output", col_text(st, 5)},
                {"ran_at", col_text(st, 6)}
            });
        }
        sqlite3_finalize(st);
    }
    return arr;
}

nlohmann::json RmmStore::list_tickets(std::int64_t client_scope_id, int limit) {
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json arr = nlohmann::json::array();
    if (!db_ || client_scope_id < 0) return arr;
    sqlite3_stmt* st = nullptr;
    const char* sql = (client_scope_id > 0)
        ? "SELECT id, client_id, node_id, title, description, priority, status, assignee, created_by, external_ref, created_at, updated_at FROM rmm_tickets WHERE client_id=? ORDER BY id DESC LIMIT ?;"
        : "SELECT id, client_id, node_id, title, description, priority, status, assignee, created_by, external_ref, created_at, updated_at FROM rmm_tickets ORDER BY id DESC LIMIT ?;";
    if (sqlite3_prepare_v2(db_.get(), sql, -1, &st, nullptr) == SQLITE_OK) {
        if (client_scope_id > 0) {
            sqlite3_bind_int64(st, 1, client_scope_id);
            sqlite3_bind_int(st, 2, std::clamp(limit, 1, 300));
        } else {
            sqlite3_bind_int(st, 1, std::clamp(limit, 1, 300));
        }
        while (sqlite3_step(st) == SQLITE_ROW) {
            arr.push_back({
                {"id", sqlite3_column_int64(st, 0)},
                {"client_id", sqlite3_column_int64(st, 1)},
                {"node_id", col_text(st, 2)},
                {"title", col_text(st, 3)},
                {"description", col_text(st, 4)},
                {"priority", col_text(st, 5)},
                {"status", col_text(st, 6)},
                {"assignee", col_text(st, 7)},
                {"created_by", col_text(st, 8)},
                {"external_ref", col_text(st, 9)},
                {"created_at", col_text(st, 10)},
                {"updated_at", col_text(st, 11)}
            });
        }
        sqlite3_finalize(st);
    }
    return arr;
}

std::int64_t RmmStore::create_ticket(std::int64_t client_id, const std::string& node_id,
                                     const std::string& title, const std::string& description,
                                     const std::string& priority, const std::string& created_by,
                                     const std::string& external_ref) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || title.empty()) return 0;
    const std::string now = utc_now_iso();
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "INSERT INTO rmm_tickets(client_id, node_id, title, description, priority, status, created_by, external_ref, created_at, updated_at) "
        "VALUES(?, ?, ?, ?, ?, 'open', ?, ?, ?, ?);", -1, &st, nullptr) != SQLITE_OK) return 0;
    sqlite3_bind_int64(st, 1, client_id > 0 ? client_id : 1);
    sqlite3_bind_text(st, 2, node_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 3, title.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 4, description.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 5, priority.empty() ? "medium" : priority.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 6, created_by.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 7, external_ref.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 8, now.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 9, now.c_str(), -1, SQLITE_TRANSIENT);
    const bool ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok ? sqlite3_last_insert_rowid(db_.get()) : 0;
}

bool RmmStore::update_ticket_status(std::int64_t id, const std::string& status, const std::string& assignee,
                                    std::int64_t client_scope_id) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || id <= 0 || client_scope_id < 0) return false;
    const std::string now = utc_now_iso();
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "UPDATE rmm_tickets SET status=?, assignee=CASE WHEN ?!='' THEN ? ELSE assignee END, updated_at=? "
        "WHERE id=? AND (? = 0 OR client_id = ?);",
        -1, &st, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_text(st, 1, status.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 2, assignee.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 3, assignee.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 4, now.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 5, id);
    sqlite3_bind_int64(st, 6, client_scope_id);
    sqlite3_bind_int64(st, 7, client_scope_id);
    const bool ok = sqlite3_step(st) == SQLITE_DONE && sqlite3_changes(db_.get()) > 0;
    sqlite3_finalize(st);
    return ok;
}

nlohmann::json RmmStore::list_psa_integrations() {
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json arr = nlohmann::json::array();
    if (!db_) return arr;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "SELECT id, provider, base_url, project_key, auto_sync_critical, enabled, updated_at FROM rmm_integrations ORDER BY id ASC;",
        -1, &st, nullptr) == SQLITE_OK) {
        while (sqlite3_step(st) == SQLITE_ROW) {
            arr.push_back({
                {"id", sqlite3_column_int64(st, 0)},
                {"provider", col_text(st, 1)},
                {"base_url", col_text(st, 2)},
                {"project_key", col_text(st, 3)},
                {"auto_sync_critical", sqlite3_column_int(st, 4) != 0},
                {"enabled", sqlite3_column_int(st, 5) != 0},
                {"updated_at", col_text(st, 6)}
            });
        }
        sqlite3_finalize(st);
    }
    return arr;
}

nlohmann::json RmmStore::list_psa_integrations_for_sync() {
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json arr = nlohmann::json::array();
    if (!db_) return arr;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "SELECT id, provider, base_url, api_token, project_key, auto_sync_critical, enabled FROM rmm_integrations WHERE enabled=1 ORDER BY id ASC;",
        -1, &st, nullptr) == SQLITE_OK) {
        while (sqlite3_step(st) == SQLITE_ROW) {
            const std::string stored = col_text(st, 3);
            const std::string plain = rmm::unprotect_secret(stored).value_or("");
            arr.push_back({
                {"id", sqlite3_column_int64(st, 0)},
                {"provider", col_text(st, 1)},
                {"base_url", col_text(st, 2)},
                {"api_token", plain},
                {"project_key", col_text(st, 4)},
                {"auto_sync_critical", sqlite3_column_int(st, 5) != 0},
                {"enabled", sqlite3_column_int(st, 6) != 0}
            });
        }
        sqlite3_finalize(st);
    }
    return arr;
}

std::int64_t RmmStore::upsert_psa_integration(const std::string& provider, const std::string& base_url,
                                              const std::string& api_token, const std::string& project_key,
                                              bool auto_sync_critical) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || provider.empty()) return 0;
    std::string protected_tok;
    if (!api_token.empty()) {
        protected_tok = rmm::protect_secret(api_token);
        if (protected_tok.empty()) return 0; // Fail-closed if secret encryption fails
    }
    const std::string now = utc_now_iso();
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "INSERT INTO rmm_integrations(provider, base_url, api_token, project_key, auto_sync_critical, enabled, updated_at) "
        "VALUES(?, ?, ?, ?, ?, 1, ?) "
        "ON CONFLICT(provider) DO UPDATE SET base_url=excluded.base_url, "
        "api_token=CASE WHEN excluded.api_token!='' THEN excluded.api_token ELSE rmm_integrations.api_token END, "
        "project_key=excluded.project_key, auto_sync_critical=excluded.auto_sync_critical, updated_at=excluded.updated_at;",
        -1, &st, nullptr) != SQLITE_OK) return 0;
    sqlite3_bind_text(st, 1, provider.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 2, base_url.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 3, protected_tok.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 4, project_key.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(st, 5, auto_sync_critical ? 1 : 0);
    sqlite3_bind_text(st, 6, now.c_str(), -1, SQLITE_TRANSIENT);
    const bool ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok ? sqlite3_last_insert_rowid(db_.get()) : 0;
}

int RmmStore::migrate_plaintext_secrets() {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_) return 0;
    int migrated = 0;
    sqlite3_stmt* st = nullptr;
    std::vector<std::pair<std::int64_t, std::string>> plain_ch;
    if (sqlite3_prepare_v2(db_.get(), "SELECT id, config_json FROM rmm_channels WHERE config_json != '';", -1, &st, nullptr) == SQLITE_OK) {
        while (sqlite3_step(st) == SQLITE_ROW) {
            const std::string raw = col_text(st, 1);
            if (!raw.empty() && !rmm::is_secret_protected(raw)) {
                plain_ch.emplace_back(sqlite3_column_int64(st, 0), raw);
            }
        }
        sqlite3_finalize(st);
    }
    for (const auto& [id, raw] : plain_ch) {
        const std::string enc = rmm::protect_secret(raw);
        if (!enc.empty() && sqlite3_prepare_v2(db_.get(), "UPDATE rmm_channels SET config_json=? WHERE id=?;", -1, &st, nullptr) == SQLITE_OK) {
            sqlite3_bind_text(st, 1, enc.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_int64(st, 2, id);
            if (sqlite3_step(st) == SQLITE_DONE) ++migrated;
            sqlite3_finalize(st);
        }
    }
    std::vector<std::pair<std::int64_t, std::string>> plain_psa;
    if (sqlite3_prepare_v2(db_.get(), "SELECT id, api_token FROM rmm_integrations WHERE api_token != '';", -1, &st, nullptr) == SQLITE_OK) {
        while (sqlite3_step(st) == SQLITE_ROW) {
            const std::string raw = col_text(st, 1);
            if (!raw.empty() && !rmm::is_secret_protected(raw)) {
                plain_psa.emplace_back(sqlite3_column_int64(st, 0), raw);
            }
        }
        sqlite3_finalize(st);
    }
    for (const auto& [id, raw] : plain_psa) {
        const std::string enc = rmm::protect_secret(raw);
        if (!enc.empty() && sqlite3_prepare_v2(db_.get(), "UPDATE rmm_integrations SET api_token=? WHERE id=?;", -1, &st, nullptr) == SQLITE_OK) {
            sqlite3_bind_text(st, 1, enc.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_int64(st, 2, id);
            if (sqlite3_step(st) == SQLITE_DONE) ++migrated;
            sqlite3_finalize(st);
        }
    }
    if (migrated > 0) {
        exec_sql("PRAGMA secure_delete=ON;");
        exec_sql("PRAGMA wal_checkpoint(TRUNCATE);");
        exec_sql("VACUUM;");
        exec_sql("PRAGMA wal_checkpoint(TRUNCATE);");
    }
    return migrated;
}

bool RmmStore::flush_wal_and_vacuum() {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_) return false;
    exec_sql("PRAGMA secure_delete=ON;");
    const bool ok1 = exec_sql("PRAGMA wal_checkpoint(TRUNCATE);");
    const bool ok2 = exec_sql("VACUUM;");
    const bool ok3 = exec_sql("PRAGMA wal_checkpoint(TRUNCATE);");
    return ok1 && ok2 && ok3;
}

nlohmann::json RmmStore::audit_secret_readability() {
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json out = {
        {"ok", true},
        {"unreadable_count", 0},
        {"items", nlohmann::json::array()}
    };
    if (!db_) {
        out["ok"] = false;
        return out;
    }
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(), "SELECT id, name, config_json FROM rmm_channels WHERE config_json != '';", -1, &st, nullptr) == SQLITE_OK) {
        while (sqlite3_step(st) == SQLITE_ROW) {
            const auto id = sqlite3_column_int64(st, 0);
            const std::string name = col_text(st, 1);
            const std::string raw = col_text(st, 2);
            auto chk = rmm::unprotect_secret_checked(raw);
            if (!chk.ok && chk.requires_reentry) {
                out["items"].push_back({{"table", "rmm_channels"}, {"id", id}, {"name", name}, {"status", "requires_reentry"}});
            }
            crypto::secure_zero_string(chk.plaintext);
        }
        sqlite3_finalize(st);
    }
    if (sqlite3_prepare_v2(db_.get(), "SELECT id, provider, api_token FROM rmm_integrations WHERE api_token != '';", -1, &st, nullptr) == SQLITE_OK) {
        while (sqlite3_step(st) == SQLITE_ROW) {
            const auto id = sqlite3_column_int64(st, 0);
            const std::string name = col_text(st, 1);
            const std::string raw = col_text(st, 2);
            auto chk = rmm::unprotect_secret_checked(raw);
            if (!chk.ok && chk.requires_reentry) {
                out["items"].push_back({{"table", "rmm_integrations"}, {"id", id}, {"name", name}, {"status", "requires_reentry"}});
            }
            crypto::secure_zero_string(chk.plaintext);
        }
        sqlite3_finalize(st);
    }
    out["unreadable_count"] = out["items"].size();
    return out;
}

nlohmann::json RmmStore::export_portable_secrets_bundle(const std::string& passphrase) {
    if (passphrase.size() < 16) {
        return {{"ok", false}, {"error", "Recovery passphrase must be at least 16 characters"}};
    }
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_) return {{"ok", false}, {"error", "Database not open"}};

    nlohmann::json bundle = {
        {"ok", true},
        {"format", "bkp_v1"},
        {"created_at", utc_now_iso()},
        {"channels", nlohmann::json::array()},
        {"integrations", nlohmann::json::array()}
    };
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(), "SELECT id, name, config_json FROM rmm_channels WHERE config_json != '';", -1, &st, nullptr) == SQLITE_OK) {
        while (sqlite3_step(st) == SQLITE_ROW) {
            const auto id = sqlite3_column_int64(st, 0);
            const std::string name = col_text(st, 1);
            const std::string raw = col_text(st, 2);
            auto chk = rmm::unprotect_secret_checked(raw);
            if (!chk.ok) continue;
            const std::string aad = "rmm_channels:" + std::to_string(id) + ":config_json";
            const std::string enc = rmm::export_portable_secret_bkp_v1(chk.plaintext, passphrase, aad);
            crypto::secure_zero_string(chk.plaintext);
            if (!enc.empty()) {
                bundle["channels"].push_back({{"id", id}, {"name", name}, {"blob", enc}});
            }
        }
        sqlite3_finalize(st);
    }
    if (sqlite3_prepare_v2(db_.get(), "SELECT id, provider, api_token FROM rmm_integrations WHERE api_token != '';", -1, &st, nullptr) == SQLITE_OK) {
        while (sqlite3_step(st) == SQLITE_ROW) {
            const auto id = sqlite3_column_int64(st, 0);
            const std::string name = col_text(st, 1);
            const std::string raw = col_text(st, 2);
            auto chk = rmm::unprotect_secret_checked(raw);
            if (!chk.ok) continue;
            const std::string aad = "rmm_integrations:" + std::to_string(id) + ":api_token";
            const std::string enc = rmm::export_portable_secret_bkp_v1(chk.plaintext, passphrase, aad);
            crypto::secure_zero_string(chk.plaintext);
            if (!enc.empty()) {
                bundle["integrations"].push_back({{"id", id}, {"name", name}, {"blob", enc}});
            }
        }
        sqlite3_finalize(st);
    }
    return bundle;
}

nlohmann::json RmmStore::import_portable_secrets_bundle(const nlohmann::json& bundle, const std::string& passphrase) {
    if (passphrase.size() < 16 || !bundle.is_object() || bundle.value("format", "") != "bkp_v1") {
        return {{"ok", false}, {"error", "Invalid bkp_v1 bundle or passphrase (< 16 chars)"}};
    }
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_) return {{"ok", false}, {"error", "Database not open"}};

    int restored = 0;
    int failed = 0;
    exec_sql("BEGIN IMMEDIATE;");
    if (bundle.contains("channels") && bundle["channels"].is_array()) {
        for (const auto& item : bundle["channels"]) {
            const std::int64_t id = item.value("id", static_cast<std::int64_t>(0));
            const std::string blob = item.value("blob", "");
            const std::string aad = "rmm_channels:" + std::to_string(id) + ":config_json";
            auto plain = rmm::restore_portable_secret_bkp_v1(blob, passphrase, aad);
            if (!plain) { ++failed; continue; }
            const std::string resealed = rmm::protect_secret(*plain);
            crypto::secure_zero_string(*plain);
            sqlite3_stmt* st = nullptr;
            if (!resealed.empty() && sqlite3_prepare_v2(db_.get(), "UPDATE rmm_channels SET config_json=? WHERE id=?;", -1, &st, nullptr) == SQLITE_OK) {
                sqlite3_bind_text(st, 1, resealed.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_int64(st, 2, id);
                if (sqlite3_step(st) == SQLITE_DONE && sqlite3_changes(db_.get()) > 0) ++restored;
                sqlite3_finalize(st);
            }
        }
    }
    if (bundle.contains("integrations") && bundle["integrations"].is_array()) {
        for (const auto& item : bundle["integrations"]) {
            const std::int64_t id = item.value("id", static_cast<std::int64_t>(0));
            const std::string blob = item.value("blob", "");
            const std::string aad = "rmm_integrations:" + std::to_string(id) + ":api_token";
            auto plain = rmm::restore_portable_secret_bkp_v1(blob, passphrase, aad);
            if (!plain) { ++failed; continue; }
            const std::string resealed = rmm::protect_secret(*plain);
            crypto::secure_zero_string(*plain);
            sqlite3_stmt* st = nullptr;
            if (!resealed.empty() && sqlite3_prepare_v2(db_.get(), "UPDATE rmm_integrations SET api_token=? WHERE id=?;", -1, &st, nullptr) == SQLITE_OK) {
                sqlite3_bind_text(st, 1, resealed.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_int64(st, 2, id);
                if (sqlite3_step(st) == SQLITE_DONE && sqlite3_changes(db_.get()) > 0) ++restored;
                sqlite3_finalize(st);
            }
        }
    }
    if (failed > 0 && restored == 0) {
        exec_sql("ROLLBACK;");
        return {{"ok", false}, {"restored", 0}, {"failed", failed}, {"error", "Wrong passphrase or tampered backup bundle"}};
    }
    exec_sql("COMMIT;");
    exec_sql("PRAGMA wal_checkpoint(TRUNCATE);");
    return {{"ok", failed == 0}, {"restored", restored}, {"failed", failed}};
}

RmmStore::JobPreApprovalResult RmmStore::create_job_preapproval(
    std::int64_t job_id,
    const RbacUserRecord& admin_user,
    const std::string& binding_hash,
    const std::string& member_set_hash,
    const std::vector<std::string>& approved_member_nodes,
    const std::string& membership_policy,
    const std::string& approved_risk,
    std::int64_t valid_from_epoch,
    int valid_days,
    int max_runs,
    bool require_dual_approval) {
    JobPreApprovalResult res;
    if (job_id <= 0 || binding_hash.size() != 64) {
        res.error = "Invalid job_id or binding_hash";
        return res;
    }
    if (admin_user.id <= 0 || !admin_user.enabled || admin_user.role != "admin") {
        res.error = "Only an active Admin user can create scheduled job pre-approvals";
        return res;
    }
    if (valid_days <= 0) valid_days = 30; // Rev 3 explicit 30-day default
    if (valid_days > 90) {
        res.error = "Pre-approval validity cannot exceed 90 days";
        return res;
    }
    const std::string mem_pol = (membership_policy == "pinned_subset_only")
        ? "pinned_subset_only" : "reapprove_on_change";
    const std::int64_t valid_until = valid_from_epoch + static_cast<std::int64_t>(valid_days) * 86400LL;
    const std::string state = require_dual_approval ? "pending_second_approval" : "active";
    nlohmann::json members_arr = nlohmann::json::array();
    for (const auto& nid : approved_member_nodes) members_arr.push_back(nid);

    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_) { res.error = "Database not open"; return res; }
    const std::string now = utc_now_iso();
    sqlite3_stmt* st = nullptr;
    const char* sql =
        "INSERT INTO rmm_job_preapprovals("
        "job_id, binding_hash, member_set_hash, approved_member_nodes_json, membership_policy, "
        "approved_by, approved_by_user_id, approved_by_role, require_dual_approval, "
        "approval_state, approved_risk, valid_from_epoch, valid_until_epoch, max_runs, "
        "runs_used, revoked, created_at, updated_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,0,0,?,?);";
    if (sqlite3_prepare_v2(db_.get(), sql, -1, &st, nullptr) != SQLITE_OK) {
        res.error = "Failed to prepare pre-approval insert";
        return res;
    }
    const std::string members_s = members_arr.dump();
    sqlite3_bind_int64(st, 1, job_id);
    sqlite3_bind_text(st, 2, binding_hash.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 3, member_set_hash.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 4, members_s.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 5, mem_pol.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 6, admin_user.username.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 7, admin_user.id);
    sqlite3_bind_text(st, 8, admin_user.role.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(st, 9, require_dual_approval ? 1 : 0);
    sqlite3_bind_text(st, 10, state.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 11, approved_risk.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 12, valid_from_epoch);
    sqlite3_bind_int64(st, 13, valid_until);
    sqlite3_bind_int(st, 14, std::max(0, max_runs));
    sqlite3_bind_text(st, 15, now.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 16, now.c_str(), -1, SQLITE_TRANSIENT);
    const bool ok = (sqlite3_step(st) == SQLITE_DONE);
    sqlite3_finalize(st);
    if (!ok) {
        res.error = "Failed to insert job pre-approval";
        return res;
    }
    res.ok = true;
    res.id = sqlite3_last_insert_rowid(db_.get());
    res.approval_state = state;
    res.approver = admin_user.username;
    return res;
}

RmmStore::JobPreApprovalResult RmmStore::cosign_job_preapproval(
    std::int64_t preapproval_id,
    const RbacUserRecord& second_admin_user,
    const std::string& live_binding_hash,
    const std::string& live_member_set_hash) {
    JobPreApprovalResult res;
    if (second_admin_user.id <= 0 || !second_admin_user.enabled || second_admin_user.role != "admin") {
        res.error = "Only a distinct active Admin user can co-sign dual-control pre-approvals";
        return res;
    }
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_) { res.error = "Database not open"; return res; }
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
            "SELECT approved_by_user_id, approved_by, binding_hash, member_set_hash, approval_state, revoked "
            "FROM rmm_job_preapprovals WHERE id=?;", -1, &st, nullptr) != SQLITE_OK) {
        res.error = "DB query failed";
        return res;
    }
    sqlite3_bind_int64(st, 1, preapproval_id);
    if (sqlite3_step(st) != SQLITE_ROW) {
        sqlite3_finalize(st);
        res.error = "Pre-approval record not found";
        return res;
    }
    const std::int64_t first_uid = sqlite3_column_int64(st, 0);
    const std::string first_user = col_text(st, 1);
    const std::string stored_bh = col_text(st, 2);
    const std::string stored_mh = col_text(st, 3);
    const std::string cur_state = col_text(st, 4);
    const int revoked = sqlite3_column_int(st, 5);
    sqlite3_finalize(st);

    if (revoked != 0 || cur_state != "pending_second_approval") {
        res.error = "Pre-approval is not awaiting second Admin co-sign (state=" + cur_state + ")";
        return res;
    }
    if (second_admin_user.id == first_uid) {
        res.error = "Dual-control violation: second approver MUST be a distinct Admin user_id";
        return res;
    }
    if (!crypto::constant_time_equals(live_binding_hash, stored_bh) ||
        !crypto::constant_time_equals(live_member_set_hash, stored_mh)) {
        res.error = "Job definition or group membership changed since first Admin approval; re-create pre-approval";
        return res;
    }

    const std::string now = utc_now_iso();
    if (sqlite3_prepare_v2(db_.get(),
            "UPDATE rmm_job_preapprovals SET second_approved_by=?, second_approved_by_user_id=?, "
            "second_approved_at=?, approval_state='active', updated_at=? "
            "WHERE id=? AND approval_state='pending_second_approval' AND revoked=0;",
            -1, &st, nullptr) != SQLITE_OK) {
        res.error = "Failed to prepare co-sign update";
        return res;
    }
    sqlite3_bind_text(st, 1, second_admin_user.username.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 2, second_admin_user.id);
    sqlite3_bind_text(st, 3, now.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 4, now.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 5, preapproval_id);
    const bool ok = (sqlite3_step(st) == SQLITE_DONE && sqlite3_changes(db_.get()) > 0);
    sqlite3_finalize(st);
    if (!ok) {
        res.error = "Failed to activate dual-control pre-approval";
        return res;
    }
    res.ok = true;
    res.id = preapproval_id;
    res.approval_state = "active";
    res.approver = first_user;
    res.second_approver = second_admin_user.username;
    return res;
}

bool RmmStore::revoke_job_preapproval(std::int64_t preapproval_id, const std::string& actor, const std::string& reason) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || preapproval_id <= 0) return false;
    const std::string now = utc_now_iso();
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
            "UPDATE rmm_job_preapprovals SET revoked=1, approval_state='revoked', revoked_by=?, revoked_reason=?, updated_at=? WHERE id=?;",
            -1, &st, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_text(st, 1, actor.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 2, reason.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 3, now.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 4, preapproval_id);
    const bool ok = (sqlite3_step(st) == SQLITE_DONE && sqlite3_changes(db_.get()) > 0);
    sqlite3_finalize(st);
    return ok;
}

nlohmann::json RmmStore::list_job_preapprovals(std::int64_t job_id) {
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json arr = nlohmann::json::array();
    if (!db_) return arr;
    sqlite3_stmt* st = nullptr;
    const char* sql = (job_id > 0)
        ? "SELECT id, job_id, binding_hash, member_set_hash, membership_policy, approved_by, require_dual_approval, "
          "second_approved_by, approval_state, approved_risk, valid_from_epoch, valid_until_epoch, max_runs, runs_used, "
          "revoked, revoked_by, revoked_reason, created_at FROM rmm_job_preapprovals WHERE job_id=? ORDER BY id DESC;"
        : "SELECT id, job_id, binding_hash, member_set_hash, membership_policy, approved_by, require_dual_approval, "
          "second_approved_by, approval_state, approved_risk, valid_from_epoch, valid_until_epoch, max_runs, runs_used, "
          "revoked, revoked_by, revoked_reason, created_at FROM rmm_job_preapprovals ORDER BY id DESC LIMIT 100;";
    if (sqlite3_prepare_v2(db_.get(), sql, -1, &st, nullptr) != SQLITE_OK) return arr;
    if (job_id > 0) sqlite3_bind_int64(st, 1, job_id);
    while (sqlite3_step(st) == SQLITE_ROW) {
        arr.push_back({
            {"id", sqlite3_column_int64(st, 0)},
            {"job_id", sqlite3_column_int64(st, 1)},
            {"binding_hash", col_text(st, 2)},
            {"member_set_hash", col_text(st, 3)},
            {"membership_policy", col_text(st, 4)},
            {"approved_by", col_text(st, 5)},
            {"require_dual_approval", sqlite3_column_int(st, 6) != 0},
            {"second_approved_by", col_text(st, 7)},
            {"approval_state", col_text(st, 8)},
            {"approved_risk", col_text(st, 9)},
            {"valid_from_epoch", sqlite3_column_int64(st, 10)},
            {"valid_until_epoch", sqlite3_column_int64(st, 11)},
            {"max_runs", sqlite3_column_int(st, 12)},
            {"runs_used", sqlite3_column_int(st, 13)},
            {"revoked", sqlite3_column_int(st, 14) != 0},
            {"revoked_by", col_text(st, 15)},
            {"revoked_reason", col_text(st, 16)},
            {"created_at", col_text(st, 17)}
        });
    }
    sqlite3_finalize(st);
    return arr;
}

RmmStore::JobPreApprovalResult RmmStore::verify_and_consume_job_preapproval(
    std::int64_t job_id,
    const std::string& target_node_id,
    const std::string& target_node_group_policy,
    const std::string& live_binding_hash,
    const std::string& live_member_set_hash,
    std::int64_t now_epoch) {
    JobPreApprovalResult res;
    std::string gp_low = target_node_group_policy;
    for (char& c : gp_low) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (gp_low == "strict" || gp_low == "restricted") {
        res.error = "Strict group policy overrides job pre-approval (live human approval required)";
        return res;
    }

    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_) { res.error = "Database not open"; return res; }

    auto admin_active = [&](std::int64_t uid) -> bool {
        if (uid <= 0) return false;
        sqlite3_stmt* ust = nullptr;
        bool active = false;
        if (sqlite3_prepare_v2(db_.get(),
                "SELECT role, enabled FROM rbac_users WHERE id=?;", -1, &ust, nullptr) == SQLITE_OK) {
            sqlite3_bind_int64(ust, 1, uid);
            if (sqlite3_step(ust) == SQLITE_ROW) {
                active = (col_text(ust, 0) == "admin" && sqlite3_column_int(ust, 1) != 0);
            }
            sqlite3_finalize(ust);
        }
        return active;
    };

    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
            "SELECT id, binding_hash, member_set_hash, approved_member_nodes_json, membership_policy, "
            "approved_by, approved_by_user_id, require_dual_approval, second_approved_by, second_approved_by_user_id, "
            "approval_state, approved_risk, valid_from_epoch, valid_until_epoch, max_runs, runs_used, revoked "
            "FROM rmm_job_preapprovals WHERE job_id=? AND revoked=0 ORDER BY id DESC LIMIT 1;",
            -1, &st, nullptr) != SQLITE_OK) {
        res.error = "DB query error";
        return res;
    }
    sqlite3_bind_int64(st, 1, job_id);
    if (sqlite3_step(st) != SQLITE_ROW) {
        sqlite3_finalize(st);
        res.error = "No active pre-approval found for job";
        return res;
    }
    const std::int64_t id = sqlite3_column_int64(st, 0);
    const std::string stored_bh = col_text(st, 1);
    const std::string stored_mh = col_text(st, 2);
    const std::string members_json = col_text(st, 3);
    const std::string mem_pol = col_text(st, 4);
    const std::string approver = col_text(st, 5);
    const std::int64_t first_uid = sqlite3_column_int64(st, 6);
    const bool dual_req = (sqlite3_column_int(st, 7) != 0);
    const std::string second_approver = col_text(st, 8);
    const std::int64_t second_uid = sqlite3_column_int64(st, 9);
    const std::string state = col_text(st, 10);
    const std::string risk = col_text(st, 11);
    const std::int64_t v_from = sqlite3_column_int64(st, 12);
    const std::int64_t v_until = sqlite3_column_int64(st, 13);
    const int max_runs = sqlite3_column_int(st, 14);
    const int runs_used = sqlite3_column_int(st, 15);
    const int revoked = sqlite3_column_int(st, 16);
    sqlite3_finalize(st);

    if (revoked != 0 || state != "active") {
        res.error = "Pre-approval is not active (state=" + state + ")";
        return res;
    }
    if (!admin_active(first_uid)) {
        res.error = "Approving Admin account is disabled or deleted";
        return res;
    }
    if (dual_req && (second_uid <= 0 || second_uid == first_uid || !admin_active(second_uid))) {
        res.error = "Dual-control second Admin approval is missing, identical, or disabled";
        return res;
    }
    if (now_epoch < v_from || now_epoch > v_until) {
        res.error = "Pre-approval is outside its valid time window";
        return res;
    }
    if (max_runs > 0 && runs_used >= max_runs) {
        res.error = "Pre-approval run budget exhausted";
        return res;
    }
    if (mem_pol == "reapprove_on_change") {
        if (!crypto::constant_time_equals(live_member_set_hash, stored_mh)) {
            const std::string now = utc_now_iso();
            sqlite3_stmt* rev = nullptr;
            if (sqlite3_prepare_v2(db_.get(),
                    "UPDATE rmm_job_preapprovals SET revoked=1, approval_state='revoked', revoked_by='system', "
                    "revoked_reason='group_membership_drift', updated_at=? WHERE id=?;",
                    -1, &rev, nullptr) == SQLITE_OK) {
                sqlite3_bind_text(rev, 1, now.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_int64(rev, 2, id);
                sqlite3_step(rev);
                sqlite3_finalize(rev);
            }
            res.error = "Group membership changed since approval (reapprove_on_change suspended pre-approval)";
            return res;
        }
    } else if (mem_pol == "pinned_subset_only") {
        const auto arr = nlohmann::json::parse(members_json, nullptr, false);
        bool in_pinned = false;
        if (arr.is_array()) {
            for (const auto& item : arr) {
                if (item.is_string() && item.get<std::string>() == target_node_id) {
                    in_pinned = true;
                    break;
                }
            }
        }
        if (!in_pinned) {
            res.error = "Target node '" + target_node_id + "' is not in approved pinned_subset_only node set";
            return res;
        }
    }
    if (!crypto::constant_time_equals(live_binding_hash, stored_bh)) {
        res.error = "Pre-approval binding_hash mismatch (job, script, or params modified)";
        return res;
    }

    const std::string now = utc_now_iso();
    sqlite3_stmt* upd = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
            "UPDATE rmm_job_preapprovals SET runs_used = runs_used + 1, updated_at=? "
            "WHERE id=? AND approval_state='active' AND revoked=0 AND (max_runs=0 OR runs_used < max_runs);",
            -1, &upd, nullptr) != SQLITE_OK) {
        res.error = "Failed to consume pre-approval run budget";
        return res;
    }
    sqlite3_bind_text(upd, 1, now.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(upd, 2, id);
    const bool consumed = (sqlite3_step(upd) == SQLITE_DONE && sqlite3_changes(db_.get()) > 0);
    sqlite3_finalize(upd);
    if (!consumed) {
        res.error = "Concurrent run budget exhaustion or revocation";
        return res;
    }

    res.ok = true;
    res.id = id;
    res.approval_state = "active";
    res.approver = approver;
    res.second_approver = second_approver;
    res.min_countdown_sec = (risk == "destructive") ? 60 : 0;
    return res;
}

bool RmmStore::delete_psa_integration(std::int64_t id) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || id <= 0) return false;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(), "DELETE FROM rmm_integrations WHERE id=?;", -1, &st, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_int64(st, 1, id);
    const bool ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok;
}

void RmmStore::append_telemetry_sample(const std::string& node_id, const rmm::TelemetrySample& s) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || node_id.empty()) return;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "INSERT INTO rmm_telemetry_history(node_id, ts_epoch, cpu_pct, ram_pct, disk_pct, gpu_temp_c, cpu_temp_c) "
        "VALUES(?, ?, ?, ?, ?, ?, ?);", -1, &st, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, node_id.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(st, 2, s.timestamp_epoch);
        sqlite3_bind_double(st, 3, s.cpu_pct);
        sqlite3_bind_double(st, 4, s.ram_pct);
        sqlite3_bind_double(st, 5, s.disk_pct);
        sqlite3_bind_double(st, 6, s.gpu_temp_c);
        sqlite3_bind_double(st, 7, s.cpu_temp_c);
        sqlite3_step(st);
        sqlite3_finalize(st);
    }
    if (sqlite3_prepare_v2(db_.get(),
        "DELETE FROM rmm_telemetry_history WHERE node_id=? AND id NOT IN "
        "(SELECT id FROM rmm_telemetry_history WHERE node_id=? ORDER BY id DESC LIMIT 1000);",
        -1, &st, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, node_id.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 2, node_id.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_step(st);
        sqlite3_finalize(st);
    }
}

std::vector<rmm::TelemetrySample> RmmStore::get_telemetry_history(const std::string& node_id, int limit) {
    std::lock_guard<std::mutex> lk(mutex_);
    std::vector<rmm::TelemetrySample> out;
    if (!db_ || node_id.empty()) return out;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "SELECT ts_epoch, cpu_pct, ram_pct, disk_pct, gpu_temp_c, cpu_temp_c "
        "FROM rmm_telemetry_history WHERE node_id=? ORDER BY id DESC LIMIT ?;", -1, &st, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, node_id.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(st, 2, std::clamp(limit, 1, 1000));
        while (sqlite3_step(st) == SQLITE_ROW) {
            rmm::TelemetrySample s;
            s.timestamp_epoch = sqlite3_column_int64(st, 0);
            s.cpu_pct = sqlite3_column_double(st, 1);
            s.ram_pct = sqlite3_column_double(st, 2);
            s.disk_pct = sqlite3_column_double(st, 3);
            s.gpu_temp_c = sqlite3_column_double(st, 4);
            s.cpu_temp_c = sqlite3_column_double(st, 5);
            out.push_back(s);
        }
        sqlite3_finalize(st);
    }
    std::reverse(out.begin(), out.end());
    return out;
}

bool RmmStore::save_node_snapshot(const std::string& node_id, const std::string& kind, const nlohmann::json& payload) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || node_id.empty() || kind.empty()) return false;
    const std::string now = utc_now_iso();
    const std::string pj = payload.dump();
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "INSERT INTO rmm_snapshots(node_id, kind, payload_json, updated_at) VALUES(?, ?, ?, ?) "
        "ON CONFLICT(node_id, kind) DO UPDATE SET payload_json=excluded.payload_json, updated_at=excluded.updated_at;",
        -1, &st, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_text(st, 1, node_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 2, kind.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 3, pj.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 4, now.c_str(), -1, SQLITE_TRANSIENT);
    const bool ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok;
}

nlohmann::json RmmStore::get_node_snapshot(const std::string& node_id, const std::string& kind) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || node_id.empty()) return nlohmann::json::object();
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "SELECT payload_json, updated_at FROM rmm_snapshots WHERE node_id=? AND kind=?;",
        -1, &st, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, node_id.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 2, kind.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(st) == SQLITE_ROW) {
            auto j = nlohmann::json::parse(col_text(st, 0), nullptr, false);
            const std::string upd = col_text(st, 1);
            sqlite3_finalize(st);
            if (j.is_object()) { j["updated_at"] = upd; return j; }
            return {{"data", j}, {"updated_at", upd}};
        }
        sqlite3_finalize(st);
    }
    return nlohmann::json::object();
}

nlohmann::json RmmStore::list_snapshots_by_kind(const std::string& kind) {
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json out = nlohmann::json::object();
    if (!db_) return out;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "SELECT node_id, payload_json, updated_at FROM rmm_snapshots WHERE kind=?;",
        -1, &st, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, kind.c_str(), -1, SQLITE_TRANSIENT);
        while (sqlite3_step(st) == SQLITE_ROW) {
            auto j = nlohmann::json::parse(col_text(st, 1), nullptr, false);
            if (!j.is_object()) j = nlohmann::json{{"data", j}};
            j["updated_at"] = col_text(st, 2);
            out[col_text(st, 0)] = std::move(j);
        }
        sqlite3_finalize(st);
    }
    return out;
}

void RmmStore::upsert_network_device(const std::string& ip, const std::string& mac,
                                     const std::string& hostname, const std::string& discovered_by,
                                     const std::string& snmp_descr, const std::string& ports_json) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || ip.empty()) return;
    const std::string now = utc_now_iso();
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "INSERT INTO rmm_network_devices(ip, mac, hostname, discovered_by, snmp_descr, ports_json, last_seen) "
        "VALUES(?, ?, ?, ?, ?, ?, ?) "
        "ON CONFLICT(ip) DO UPDATE SET "
        "mac=CASE WHEN excluded.mac!='' THEN excluded.mac ELSE rmm_network_devices.mac END, "
        "hostname=CASE WHEN excluded.hostname!='' THEN excluded.hostname ELSE rmm_network_devices.hostname END, "
        "discovered_by=excluded.discovered_by, "
        "snmp_descr=CASE WHEN excluded.snmp_descr!='' THEN excluded.snmp_descr ELSE rmm_network_devices.snmp_descr END, "
        "ports_json=CASE WHEN excluded.ports_json!='[]' THEN excluded.ports_json ELSE rmm_network_devices.ports_json END, "
        "last_seen=excluded.last_seen;", -1, &st, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, ip.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 2, mac.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 3, hostname.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 4, discovered_by.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 5, snmp_descr.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 6, ports_json.empty() ? "[]" : ports_json.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 7, now.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_step(st);
        sqlite3_finalize(st);
    }
}

nlohmann::json RmmStore::list_network_devices() {
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json arr = nlohmann::json::array();
    if (!db_) return arr;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "SELECT ip, mac, hostname, discovered_by, snmp_descr, ports_json, last_seen FROM rmm_network_devices ORDER BY last_seen DESC;",
        -1, &st, nullptr) == SQLITE_OK) {
        while (sqlite3_step(st) == SQLITE_ROW) {
            auto ports = nlohmann::json::parse(col_text(st, 5), nullptr, false);
            if (!ports.is_array()) ports = nlohmann::json::array();
            arr.push_back({
                {"ip", col_text(st, 0)},
                {"mac", col_text(st, 1)},
                {"hostname", col_text(st, 2)},
                {"discovered_by", col_text(st, 3)},
                {"snmp_descr", col_text(st, 4)},
                {"ports", ports},
                {"last_seen", col_text(st, 6)}
            });
        }
        sqlite3_finalize(st);
    }
    return arr;
}

nlohmann::json RmmStore::list_agent_releases() {
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json arr = nlohmann::json::array();
    if (!db_) return arr;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "SELECT id, version, platform, download_url, sha256, ed25519_sig_b64, notes, created_at FROM rmm_agent_releases ORDER BY id DESC;",
        -1, &st, nullptr) == SQLITE_OK) {
        while (sqlite3_step(st) == SQLITE_ROW) {
            arr.push_back({
                {"id", sqlite3_column_int64(st, 0)},
                {"version", col_text(st, 1)},
                {"platform", col_text(st, 2)},
                {"download_url", col_text(st, 3)},
                {"sha256", col_text(st, 4)},
                {"ed25519_sig_b64", col_text(st, 5)},
                {"notes", col_text(st, 6)},
                {"created_at", col_text(st, 7)}
            });
        }
        sqlite3_finalize(st);
    }
    return arr;
}

std::int64_t RmmStore::register_agent_release(const std::string& version, const std::string& platform,
                                              const std::string& download_url, const std::string& sha256,
                                              const std::string& ed25519_sig_b64, const std::string& notes) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || version.empty() || download_url.empty()) return 0;
    const std::string now = utc_now_iso();
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "INSERT INTO rmm_agent_releases(version, platform, download_url, sha256, ed25519_sig_b64, notes, created_at) "
        "VALUES(?, ?, ?, ?, ?, ?, ?);", -1, &st, nullptr) != SQLITE_OK) return 0;
    sqlite3_bind_text(st, 1, version.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 2, platform.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 3, download_url.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 4, sha256.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 5, ed25519_sig_b64.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 6, notes.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 7, now.c_str(), -1, SQLITE_TRANSIENT);
    const bool ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok ? sqlite3_last_insert_rowid(db_.get()) : 0;
}

nlohmann::json RmmStore::list_plugins() {
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json arr = nlohmann::json::array();
    if (!db_) return arr;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "SELECT id, name, action, risk, command_template, description, enabled, created_at FROM rmm_plugins ORDER BY id DESC;",
        -1, &st, nullptr) == SQLITE_OK) {
        while (sqlite3_step(st) == SQLITE_ROW) {
            arr.push_back({
                {"id", sqlite3_column_int64(st, 0)},
                {"name", col_text(st, 1)},
                {"action", col_text(st, 2)},
                {"risk", col_text(st, 3)},
                {"command_template", col_text(st, 4)},
                {"description", col_text(st, 5)},
                {"enabled", sqlite3_column_int(st, 6) != 0},
                {"created_at", col_text(st, 7)}
            });
        }
        sqlite3_finalize(st);
    }
    return arr;
}

std::int64_t RmmStore::register_plugin(const std::string& name, const std::string& action,
                                       const std::string& risk, const std::string& command_template,
                                       const std::string& description) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || name.empty() || action.empty() || command_template.empty()) return 0;
    const std::string now = utc_now_iso();
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "INSERT INTO rmm_plugins(name, action, risk, command_template, description, enabled, created_at) "
        "VALUES(?, ?, ?, ?, ?, 1, ?);", -1, &st, nullptr) != SQLITE_OK) return 0;
    sqlite3_bind_text(st, 1, name.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 2, action.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 3, risk.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 4, command_template.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 5, description.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 6, now.c_str(), -1, SQLITE_TRANSIENT);
    const bool ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok ? sqlite3_last_insert_rowid(db_.get()) : 0;
}

bool RmmStore::delete_plugin(std::int64_t id) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || id <= 0) return false;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(), "DELETE FROM rmm_plugins WHERE id=?;", -1, &st, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_int64(st, 1, id);
    const bool ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok;
}

nlohmann::json RmmStore::build_client_sla_report(std::int64_t client_id) {
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json rep = {
        {"client_id", client_id},
        {"client_name", "Default Client"},
        {"sla_target_pct", 99.5},
        {"generated_at", utc_now_iso()},
        {"total_nodes", 0},
        {"online_nodes", 0},
        {"availability_pct", 100.0},
        {"open_alerts", 0},
        {"critical_alerts", 0},
        {"open_tickets", 0},
        {"resolved_tickets", 0},
        {"audit_events", 0}
    };
    if (!db_) return rep;

    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(), "SELECT name, sla_target_pct FROM clients WHERE id=?;", -1, &st, nullptr) == SQLITE_OK) {
        sqlite3_bind_int64(st, 1, client_id > 0 ? client_id : 1);
        if (sqlite3_step(st) == SQLITE_ROW) {
            rep["client_name"] = col_text(st, 0);
            rep["sla_target_pct"] = sqlite3_column_double(st, 1);
        }
        sqlite3_finalize(st);
    }

    auto count_q = [&](const char* sql, bool bind_client) -> int {
        sqlite3_stmt* q = nullptr;
        int v = 0;
        if (sqlite3_prepare_v2(db_.get(), sql, -1, &q, nullptr) == SQLITE_OK) {
            if (bind_client) sqlite3_bind_int64(q, 1, client_id > 0 ? client_id : 1);
            if (sqlite3_step(q) == SQLITE_ROW) v = sqlite3_column_int(q, 0);
            sqlite3_finalize(q);
        }
        return v;
    };

    const int open_al = count_q("SELECT COUNT(*) FROM rmm_alerts WHERE client_id=? AND status!='resolved';", true);
    const int crit_al = count_q("SELECT COUNT(*) FROM rmm_alerts WHERE client_id=? AND status!='resolved' AND severity='critical';", true);
    const int open_tk = count_q("SELECT COUNT(*) FROM rmm_tickets WHERE client_id=? AND status!='resolved';", true);
    const int res_tk  = count_q("SELECT COUNT(*) FROM rmm_tickets WHERE client_id=? AND status='resolved';", true);
    const int aud_cnt = count_q("SELECT COUNT(*) FROM rmm_audit_chain;", false);

    rep["open_alerts"] = open_al;
    rep["critical_alerts"] = crit_al;
    rep["open_tickets"] = open_tk;
    rep["resolved_tickets"] = res_tk;
    rep["audit_events"] = aud_cnt;
    return rep;
}

std::int64_t RmmStore::create_pending_power(
    const std::string& node_id,
    const std::string& mode,
    int delay_sec,
    std::int64_t execute_at_epoch,
    const std::string& approver,
    const std::string& actor,
    const std::string& source) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || node_id.empty() || mode.empty()) return 0;
    const std::string now = utc_now_iso();
    const std::int64_t created_ep = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    {
        sqlite3_stmt* up = nullptr;
        if (sqlite3_prepare_v2(db_.get(),
            "UPDATE rmm_pending_power SET status='superseded', updated_at=?, cancel_note='Replaced by newer scheduled power action' "
            "WHERE node_id=? AND status='scheduled';", -1, &up, nullptr) == SQLITE_OK) {
            sqlite3_bind_text(up, 1, now.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(up, 2, node_id.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_step(up);
            sqlite3_finalize(up);
        }
    }
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "INSERT INTO rmm_pending_power(node_id, mode, delay_sec, execute_at_epoch, approver, actor, source, status, created_at_epoch, created_at, updated_at) "
        "VALUES(?, ?, ?, ?, ?, ?, ?, 'scheduled', ?, ?, ?);", -1, &st, nullptr) != SQLITE_OK) return 0;
    sqlite3_bind_text(st, 1, node_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 2, mode.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(st, 3, std::max(0, delay_sec));
    sqlite3_bind_int64(st, 4, execute_at_epoch);
    sqlite3_bind_text(st, 5, approver.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 6, actor.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 7, source.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 8, created_ep);
    sqlite3_bind_text(st, 9, now.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 10, now.c_str(), -1, SQLITE_TRANSIENT);
    const bool ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok ? sqlite3_last_insert_rowid(db_.get()) : 0;
}

nlohmann::json RmmStore::list_pending_power(bool active_only, std::int64_t client_scope_id, std::int64_t now_epoch) {
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json arr = nlohmann::json::array();
    if (!db_ || client_scope_id < 0) return arr;
    const std::int64_t now_ep = now_epoch > 0 ? now_epoch : std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    std::ostringstream sql;
    if (client_scope_id > 0) {
        sql << "SELECT p.id, p.node_id, p.mode, p.delay_sec, p.execute_at_epoch, p.approver, p.actor, p.source, "
               "p.status, p.created_at_epoch, p.created_at, p.updated_at, p.cancel_note "
               "FROM rmm_pending_power p "
               "INNER JOIN node_tenants nt ON nt.node_id = p.node_id WHERE nt.client_id=?";
    } else {
        sql << "SELECT p.id, p.node_id, p.mode, p.delay_sec, p.execute_at_epoch, p.approver, p.actor, p.source, "
               "p.status, p.created_at_epoch, p.created_at, p.updated_at, p.cancel_note "
               "FROM rmm_pending_power p WHERE 1=1";
    }
    if (active_only) sql << " AND p.status='scheduled'";
    sql << " ORDER BY p.execute_at_epoch ASC, p.id DESC LIMIT 100;";
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(), sql.str().c_str(), -1, &st, nullptr) == SQLITE_OK) {
        if (client_scope_id > 0) sqlite3_bind_int64(st, 1, client_scope_id);
        while (sqlite3_step(st) == SQLITE_ROW) {
            const std::int64_t exec_at = sqlite3_column_int64(st, 4);
            const std::int64_t rem = std::max<std::int64_t>(0, exec_at - now_ep);
            arr.push_back({
                {"id", sqlite3_column_int64(st, 0)},
                {"node_id", col_text(st, 1)},
                {"mode", col_text(st, 2)},
                {"delay_sec", sqlite3_column_int(st, 3)},
                {"execute_at_epoch", exec_at},
                {"remaining_sec", rem},
                {"approver", col_text(st, 5)},
                {"actor", col_text(st, 6)},
                {"source", col_text(st, 7)},
                {"status", col_text(st, 8)},
                {"created_at_epoch", sqlite3_column_int64(st, 9)},
                {"created_at", col_text(st, 10)},
                {"updated_at", col_text(st, 11)},
                {"cancel_note", col_text(st, 12)}
            });
        }
        sqlite3_finalize(st);
    }
    return arr;
}

std::optional<nlohmann::json> RmmStore::get_pending_power(std::int64_t id) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || id <= 0) return std::nullopt;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "SELECT id, node_id, mode, delay_sec, execute_at_epoch, approver, actor, source, status, created_at_epoch, created_at, updated_at, cancel_note "
        "FROM rmm_pending_power WHERE id=?;", -1, &st, nullptr) != SQLITE_OK) return std::nullopt;
    sqlite3_bind_int64(st, 1, id);
    std::optional<nlohmann::json> res;
    if (sqlite3_step(st) == SQLITE_ROW) {
        res = nlohmann::json{
            {"id", sqlite3_column_int64(st, 0)},
            {"node_id", col_text(st, 1)},
            {"mode", col_text(st, 2)},
            {"delay_sec", sqlite3_column_int(st, 3)},
            {"execute_at_epoch", sqlite3_column_int64(st, 4)},
            {"approver", col_text(st, 5)},
            {"actor", col_text(st, 6)},
            {"source", col_text(st, 7)},
            {"status", col_text(st, 8)},
            {"created_at_epoch", sqlite3_column_int64(st, 9)},
            {"created_at", col_text(st, 10)},
            {"updated_at", col_text(st, 11)},
            {"cancel_note", col_text(st, 12)}
        };
    }
    sqlite3_finalize(st);
    return res;
}

bool RmmStore::update_pending_power_status(std::int64_t id, const std::string& status, const std::string& note) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || id <= 0 || status.empty()) return false;
    const std::string now = utc_now_iso();
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "UPDATE rmm_pending_power SET status=?, updated_at=?, cancel_note=CASE WHEN ?!='' THEN ? ELSE cancel_note END WHERE id=?;",
        -1, &st, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_text(st, 1, status.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 2, now.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 3, note.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 4, note.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 5, id);
    const bool ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok;
}

int RmmStore::cancel_pending_power_for_node(const std::string& node_id, const std::string& note) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || node_id.empty()) return 0;
    const std::string now = utc_now_iso();
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "UPDATE rmm_pending_power SET status='cancelled', updated_at=?, cancel_note=? WHERE node_id=? AND status='scheduled';",
        -1, &st, nullptr) != SQLITE_OK) return 0;
    sqlite3_bind_text(st, 1, now.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 2, note.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 3, node_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_step(st);
    const int changed = sqlite3_changes(db_.get());
    sqlite3_finalize(st);
    return changed;
}

int RmmStore::reconcile_expired_pending_power(std::int64_t now_epoch) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_) return 0;
    const std::string now = utc_now_iso();
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "UPDATE rmm_pending_power SET status='reconciled_expired', updated_at=?, cancel_note='Countdown elapsed' "
        "WHERE status='scheduled' AND execute_at_epoch + 15 <= ?;",
        -1, &st, nullptr) != SQLITE_OK) return 0;
    sqlite3_bind_text(st, 1, now.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 2, now_epoch);
    sqlite3_step(st);
    const int changed = sqlite3_changes(db_.get());
    sqlite3_finalize(st);
    return changed;
}

int RmmStore::reconcile_node_reconnect_pending_power(
    const std::string& node_id, std::uint64_t node_uptime_sec, std::int64_t now_epoch) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || node_id.empty()) return 0;
    const std::string now = utc_now_iso();
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "UPDATE rmm_pending_power SET status='executed', updated_at=?, cancel_note='Reconciled on node reconnect (reboot detected)' "
        "WHERE node_id=? AND status='scheduled' AND created_at_epoch > 0 AND (? - created_at_epoch) > ?;",
        -1, &st, nullptr) != SQLITE_OK) return 0;
    sqlite3_bind_text(st, 1, now.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 2, node_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 3, now_epoch);
    sqlite3_bind_int64(st, 4, static_cast<std::int64_t>(node_uptime_sec));
    sqlite3_step(st);
    const int changed = sqlite3_changes(db_.get());
    sqlite3_finalize(st);
    return changed;
}


int RmmStore::schema_version() const {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_) return 0;
    sqlite3_stmt* st = nullptr;
    int ver = 0;
    if (sqlite3_prepare_v2(db_.get(), "PRAGMA user_version;", -1, &st, nullptr) == SQLITE_OK) {
        if (sqlite3_step(st) == SQLITE_ROW) ver = sqlite3_column_int(st, 0);
        sqlite3_finalize(st);
    }
    return ver;
}

nlohmann::json RmmStore::run_maintenance(int event_retention_days, int telemetry_retention_days) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_) return {{"ok", false}, {"error", "Database not open"}};
    const int ev_days = std::clamp(event_retention_days, 1, 3650);
    const int tel_days = std::clamp(telemetry_retention_days, 1, 365);
    const auto now_ep = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    const std::int64_t tel_cutoff = now_ep - static_cast<std::int64_t>(tel_days) * 86400;

    int pruned_tel = 0;
    int pruned_ev = 0;
    int pruned_runs = 0;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(), "DELETE FROM rmm_telemetry_history WHERE ts_epoch < ?;", -1, &st, nullptr) == SQLITE_OK) {
        sqlite3_bind_int64(st, 1, tel_cutoff);
        sqlite3_step(st);
        pruned_tel = sqlite3_changes(db_.get());
        sqlite3_finalize(st);
    }
    const std::string ev_sql = "DELETE FROM rmm_events WHERE created_at < datetime('now', '-" + std::to_string(ev_days) + " days');";
    if (sqlite3_prepare_v2(db_.get(), ev_sql.c_str(), -1, &st, nullptr) == SQLITE_OK) {
        sqlite3_step(st);
        pruned_ev = sqlite3_changes(db_.get());
        sqlite3_finalize(st);
    }
    if (sqlite3_prepare_v2(db_.get(),
        "DELETE FROM rmm_job_runs WHERE id NOT IN (SELECT id FROM rmm_job_runs ORDER BY id DESC LIMIT 500);",
        -1, &st, nullptr) == SQLITE_OK) {
        sqlite3_step(st);
        pruned_runs = sqlite3_changes(db_.get());
        sqlite3_finalize(st);
    }

    int wal_log = 0, wal_ckpt = 0;
    const int ckpt_rc = sqlite3_wal_checkpoint_v2(db_.get(), nullptr, SQLITE_CHECKPOINT_TRUNCATE, &wal_log, &wal_ckpt);

    std::uint64_t db_bytes = 0, wal_bytes = 0;
    std::error_code ec;
    if (!db_path_.empty()) {
        if (std::filesystem::is_regular_file(db_path_, ec)) db_bytes = std::filesystem::file_size(db_path_, ec);
        auto wal_p = db_path_;
        wal_p += "-wal";
        ec.clear();
        if (std::filesystem::is_regular_file(wal_p, ec)) wal_bytes = std::filesystem::file_size(wal_p, ec);
    }
    return {
        {"ok", ckpt_rc == SQLITE_OK},
        {"pruned_telemetry", pruned_tel},
        {"pruned_events", pruned_ev},
        {"pruned_job_runs", pruned_runs},
        {"wal_frames_total", wal_log},
        {"wal_frames_checkpointed", wal_ckpt},
        {"db_bytes", db_bytes},
        {"wal_bytes", wal_bytes}
    };
}

nlohmann::json RmmStore::create_backup_snapshot(const std::filesystem::path& dest_dir) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_) return {{"ok", false}, {"error", "Database not open"}};
    std::error_code ec;
    std::filesystem::create_directories(dest_dir, ec);
    if (ec) return {{"ok", false}, {"error", "Failed to create backup directory: " + ec.message()}};

    const auto now = std::chrono::system_clock::now();
    const auto t = std::chrono::system_clock::to_time_t(now);
    std::tm tm_utc{};
#ifdef _WIN32
    gmtime_s(&tm_utc, &t);
#else
    gmtime_r(&t, &tm_utc);
#endif
    std::ostringstream fn;
    fn << "mast_mesh_backup_" << std::put_time(&tm_utc, "%Y%m%d_%H%M%S") << ".db";
    const auto out_path = dest_dir / fn.str();

    sqlite3* dst_db = nullptr;
    if (sqlite3_open(out_path.string().c_str(), &dst_db) != SQLITE_OK || !dst_db) {
        if (dst_db) sqlite3_close(dst_db);
        return {{"ok", false}, {"error", "Failed to open destination backup SQLite file"}};
    }
    sqlite3_backup* bkp = sqlite3_backup_init(dst_db, "main", db_.get(), "main");
    if (!bkp) {
        sqlite3_close(dst_db);
        return {{"ok", false}, {"error", "sqlite3_backup_init failed"}};
    }
    const int step_rc = sqlite3_backup_step(bkp, -1);
    const int fin_rc = sqlite3_backup_finish(bkp);
    sqlite3_close(dst_db);
    if (step_rc != SQLITE_DONE || fin_rc != SQLITE_OK) {
        std::filesystem::remove(out_path, ec);
        return {{"ok", false}, {"error", "SQLite online backup failed"}};
    }
    (void)crypto::restrict_private_key_file_permissions(out_path);
    const auto sz = std::filesystem::file_size(out_path, ec);
    return {
        {"ok", true},
        {"filename", fn.str()},
        {"path", out_path.string()},
        {"bytes", sz},
        {"created_at", utc_now_iso()}
    };
}

nlohmann::json RmmStore::list_backups(const std::filesystem::path& dest_dir) const {
    nlohmann::json arr = nlohmann::json::array();
    std::error_code ec;
    if (!std::filesystem::is_directory(dest_dir, ec)) return arr;
    for (const auto& entry : std::filesystem::directory_iterator(dest_dir, ec)) {
        if (!entry.is_regular_file(ec)) continue;
        const auto name = entry.path().filename().string();
        if (name.rfind("mast_mesh_backup_", 0) == 0 && name.size() > 3 && name.substr(name.size() - 3) == ".db") {
            arr.push_back({
                {"filename", name},
                {"bytes", entry.file_size(ec)}
            });
        }
    }
    return arr;
}

nlohmann::json RmmStore::get_storage_stats() const {
    std::lock_guard<std::mutex> lk(mutex_);
    std::uint64_t db_bytes = 0, wal_bytes = 0;
    std::error_code ec;
    if (!db_path_.empty()) {
        if (std::filesystem::is_regular_file(db_path_, ec)) db_bytes = std::filesystem::file_size(db_path_, ec);
        auto wal_p = db_path_;
        wal_p += "-wal";
        ec.clear();
        if (std::filesystem::is_regular_file(wal_p, ec)) wal_bytes = std::filesystem::file_size(wal_p, ec);
    }
    int ver = 0;
    if (db_) {
        sqlite3_stmt* st = nullptr;
        if (sqlite3_prepare_v2(db_.get(), "PRAGMA user_version;", -1, &st, nullptr) == SQLITE_OK) {
            if (sqlite3_step(st) == SQLITE_ROW) ver = sqlite3_column_int(st, 0);
            sqlite3_finalize(st);
        }
    }
    return {
        {"schema_version", ver},
        {"db_bytes", db_bytes},
        {"wal_bytes", wal_bytes}
    };
}

bool RmmStore::delete_ticket(std::int64_t id, std::int64_t client_scope_id) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || id <= 0) return false;
    sqlite3_stmt* st = nullptr;
    const char* sql = (client_scope_id > 0)
        ? "DELETE FROM rmm_tickets WHERE id=? AND client_id=?;"
        : "DELETE FROM rmm_tickets WHERE id=?;";
    if (sqlite3_prepare_v2(db_.get(), sql, -1, &st, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_int64(st, 1, id);
    if (client_scope_id > 0) sqlite3_bind_int64(st, 2, client_scope_id);
    const bool ok = (sqlite3_step(st) == SQLITE_DONE) && (sqlite3_changes(db_.get()) > 0);
    sqlite3_finalize(st);
    if (ok) {
        sqlite3_stmt* cst = nullptr;
        if (sqlite3_prepare_v2(db_.get(), "DELETE FROM rmm_ticket_comments WHERE ticket_id=?;", -1, &cst, nullptr) == SQLITE_OK) {
            sqlite3_bind_int64(cst, 1, id);
            sqlite3_step(cst);
            sqlite3_finalize(cst);
        }
    }
    return ok;
}

nlohmann::json RmmStore::list_ticket_comments(std::int64_t ticket_id, std::int64_t client_scope_id) {
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json arr = nlohmann::json::array();
    if (!db_ || ticket_id <= 0) return arr;
    if (client_scope_id > 0) {
        sqlite3_stmt* chk = nullptr;
        bool allowed = false;
        if (sqlite3_prepare_v2(db_.get(), "SELECT 1 FROM rmm_tickets WHERE id=? AND client_id=?;", -1, &chk, nullptr) == SQLITE_OK) {
            sqlite3_bind_int64(chk, 1, ticket_id);
            sqlite3_bind_int64(chk, 2, client_scope_id);
            allowed = (sqlite3_step(chk) == SQLITE_ROW);
            sqlite3_finalize(chk);
        }
        if (!allowed) return arr;
    }
    sqlite3_stmt* st = nullptr;
    const char* sql = (client_scope_id > 0)
        ? "SELECT id, ticket_id, author, author_role, body, internal_note, created_at FROM rmm_ticket_comments WHERE ticket_id=? AND internal_note=0 ORDER BY id ASC;"
        : "SELECT id, ticket_id, author, author_role, body, internal_note, created_at FROM rmm_ticket_comments WHERE ticket_id=? ORDER BY id ASC;";
    if (sqlite3_prepare_v2(db_.get(), sql, -1, &st, nullptr) == SQLITE_OK) {
        sqlite3_bind_int64(st, 1, ticket_id);
        while (sqlite3_step(st) == SQLITE_ROW) {
            arr.push_back({
                {"id", sqlite3_column_int64(st, 0)},
                {"ticket_id", sqlite3_column_int64(st, 1)},
                {"author", col_text(st, 2)},
                {"author_role", col_text(st, 3)},
                {"body", col_text(st, 4)},
                {"internal_note", sqlite3_column_int(st, 5) != 0},
                {"created_at", col_text(st, 6)}
            });
        }
        sqlite3_finalize(st);
    }
    return arr;
}

std::int64_t RmmStore::add_ticket_comment(
    std::int64_t ticket_id,
    const std::string& author,
    const std::string& author_role,
    const std::string& body,
    bool internal_note,
    std::int64_t client_scope_id) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || ticket_id <= 0 || body.empty()) return 0;
    {
        sqlite3_stmt* chk = nullptr;
        const char* csql = (client_scope_id > 0)
            ? "SELECT 1 FROM rmm_tickets WHERE id=? AND client_id=?;"
            : "SELECT 1 FROM rmm_tickets WHERE id=?;";
        bool exists = false;
        if (sqlite3_prepare_v2(db_.get(), csql, -1, &chk, nullptr) == SQLITE_OK) {
            sqlite3_bind_int64(chk, 1, ticket_id);
            if (client_scope_id > 0) sqlite3_bind_int64(chk, 2, client_scope_id);
            exists = (sqlite3_step(chk) == SQLITE_ROW);
            sqlite3_finalize(chk);
        }
        if (!exists) return 0;
    }
    const std::string now = utc_now_iso();
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "INSERT INTO rmm_ticket_comments(ticket_id, author, author_role, body, internal_note, created_at) VALUES(?,?,?,?,?,?);",
        -1, &st, nullptr) != SQLITE_OK) return 0;
    sqlite3_bind_int64(st, 1, ticket_id);
    sqlite3_bind_text(st, 2, author.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 3, author_role.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 4, body.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(st, 5, (client_scope_id > 0) ? 0 : (internal_note ? 1 : 0));
    sqlite3_bind_text(st, 6, now.c_str(), -1, SQLITE_TRANSIENT);
    const bool ok = (sqlite3_step(st) == SQLITE_DONE);
    sqlite3_finalize(st);
    if (!ok) return 0;
    const std::int64_t cid = sqlite3_last_insert_rowid(db_.get());
    sqlite3_stmt* up = nullptr;
    if (sqlite3_prepare_v2(db_.get(), "UPDATE rmm_tickets SET updated_at=? WHERE id=?;", -1, &up, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(up, 1, now.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(up, 2, ticket_id);
        sqlite3_step(up);
        sqlite3_finalize(up);
    }
    return cid;
}

nlohmann::json RmmStore::list_backup_targets(std::int64_t client_scope_id) {
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json arr = nlohmann::json::array();
    if (!db_) return arr;
    sqlite3_stmt* st = nullptr;
    const char* sql = (client_scope_id > 0)
        ? "SELECT id, client_id, name, provider, endpoint_url, bucket, prefix, region, access_key_enc, secret_key_enc, retention_days, enabled, created_at, updated_at FROM rmm_backup_targets WHERE client_id=? ORDER BY id DESC;"
        : "SELECT id, client_id, name, provider, endpoint_url, bucket, prefix, region, access_key_enc, secret_key_enc, retention_days, enabled, created_at, updated_at FROM rmm_backup_targets ORDER BY id DESC;";
    if (sqlite3_prepare_v2(db_.get(), sql, -1, &st, nullptr) == SQLITE_OK) {
        if (client_scope_id > 0) sqlite3_bind_int64(st, 1, client_scope_id);
        while (sqlite3_step(st) == SQLITE_ROW) {
            const std::string ak_enc = col_text(st, 8);
            const std::string sk_enc = col_text(st, 9);
            std::string ak_mask;
            if (!ak_enc.empty()) {
                const std::string plain = rmm::unprotect_secret(ak_enc).value_or("");
                ak_mask = plain.size() > 4 ? (plain.substr(0, 4) + "****") : "****";
            }
            arr.push_back({
                {"id", sqlite3_column_int64(st, 0)},
                {"client_id", sqlite3_column_int64(st, 1)},
                {"name", col_text(st, 2)},
                {"provider", col_text(st, 3)},
                {"endpoint_url", col_text(st, 4)},
                {"bucket", col_text(st, 5)},
                {"prefix", col_text(st, 6)},
                {"region", col_text(st, 7)},
                {"access_key_masked", ak_mask},
                {"has_secret_key", !sk_enc.empty()},
                {"retention_days", sqlite3_column_int(st, 10)},
                {"enabled", sqlite3_column_int(st, 11) != 0},
                {"created_at", col_text(st, 12)},
                {"updated_at", col_text(st, 13)}
            });
        }
        sqlite3_finalize(st);
    }
    return arr;
}

std::optional<nlohmann::json> RmmStore::get_backup_target_for_run(std::int64_t id) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || id <= 0) return std::nullopt;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "SELECT id, client_id, name, provider, endpoint_url, bucket, prefix, region, access_key_enc, secret_key_enc, retention_days, enabled FROM rmm_backup_targets WHERE id=?;",
        -1, &st, nullptr) != SQLITE_OK) return std::nullopt;
    sqlite3_bind_int64(st, 1, id);
    std::optional<nlohmann::json> out;
    if (sqlite3_step(st) == SQLITE_ROW) {
        const std::string ak_enc = col_text(st, 8);
        const std::string sk_enc = col_text(st, 9);
        out = nlohmann::json{
            {"id", sqlite3_column_int64(st, 0)},
            {"client_id", sqlite3_column_int64(st, 1)},
            {"name", col_text(st, 2)},
            {"provider", col_text(st, 3)},
            {"endpoint_url", col_text(st, 4)},
            {"bucket", col_text(st, 5)},
            {"prefix", col_text(st, 6)},
            {"region", col_text(st, 7)},
            {"access_key", ak_enc.empty() ? "" : rmm::unprotect_secret(ak_enc).value_or("")},
            {"secret_key", sk_enc.empty() ? "" : rmm::unprotect_secret(sk_enc).value_or("")},
            {"retention_days", sqlite3_column_int(st, 10)},
            {"enabled", sqlite3_column_int(st, 11) != 0}
        };
    }
    sqlite3_finalize(st);
    return out;
}

std::int64_t RmmStore::upsert_backup_target(
    std::int64_t id, std::int64_t client_id,
    const std::string& name, const std::string& provider,
    const std::string& endpoint_url, const std::string& bucket,
    const std::string& prefix, const std::string& region,
    const std::string& access_key, const std::string& secret_key,
    int retention_days, bool enabled) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || name.empty()) return 0;
    const std::string now = utc_now_iso();
    const std::string ak_enc = access_key.empty() ? "" : rmm::protect_secret(access_key);
    const std::string sk_enc = secret_key.empty() ? "" : rmm::protect_secret(secret_key);
    const int ret = std::clamp(retention_days, 1, 3650);
    if (id > 0) {
        sqlite3_stmt* st = nullptr;
        const char* sql =
            "UPDATE rmm_backup_targets SET name=?, provider=?, endpoint_url=?, bucket=?, prefix=?, region=?, "
            "access_key_enc=CASE WHEN ?!='' THEN ? ELSE access_key_enc END, "
            "secret_key_enc=CASE WHEN ?!='' THEN ? ELSE secret_key_enc END, "
            "retention_days=?, enabled=?, updated_at=? WHERE id=?;";
        if (sqlite3_prepare_v2(db_.get(), sql, -1, &st, nullptr) != SQLITE_OK) return 0;
        sqlite3_bind_text(st, 1, name.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 2, provider.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 3, endpoint_url.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 4, bucket.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 5, prefix.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 6, region.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 7, ak_enc.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 8, ak_enc.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 9, sk_enc.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 10, sk_enc.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(st, 11, ret);
        sqlite3_bind_int(st, 12, enabled ? 1 : 0);
        sqlite3_bind_text(st, 13, now.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(st, 14, id);
        const bool ok = sqlite3_step(st) == SQLITE_DONE;
        sqlite3_finalize(st);
        return ok ? id : 0;
    }
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "INSERT INTO rmm_backup_targets(client_id, name, provider, endpoint_url, bucket, prefix, region, access_key_enc, secret_key_enc, retention_days, enabled, created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?);",
        -1, &st, nullptr) != SQLITE_OK) return 0;
    sqlite3_bind_int64(st, 1, client_id > 0 ? client_id : 1);
    sqlite3_bind_text(st, 2, name.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 3, provider.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 4, endpoint_url.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 5, bucket.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 6, prefix.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 7, region.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 8, ak_enc.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 9, sk_enc.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(st, 10, ret);
    sqlite3_bind_int(st, 11, enabled ? 1 : 0);
    sqlite3_bind_text(st, 12, now.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 13, now.c_str(), -1, SQLITE_TRANSIENT);
    const bool ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok ? sqlite3_last_insert_rowid(db_.get()) : 0;
}

bool RmmStore::delete_backup_target(std::int64_t id, std::int64_t client_scope_id) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || id <= 0) return false;
    sqlite3_stmt* st = nullptr;
    const char* sql = (client_scope_id > 0)
        ? "DELETE FROM rmm_backup_targets WHERE id=? AND client_id=?;"
        : "DELETE FROM rmm_backup_targets WHERE id=?;";
    if (sqlite3_prepare_v2(db_.get(), sql, -1, &st, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_int64(st, 1, id);
    if (client_scope_id > 0) sqlite3_bind_int64(st, 2, client_scope_id);
    const bool ok = (sqlite3_step(st) == SQLITE_DONE) && (sqlite3_changes(db_.get()) > 0);
    sqlite3_finalize(st);
    return ok;
}

nlohmann::json RmmStore::list_backup_jobs(std::int64_t client_scope_id) {
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json arr = nlohmann::json::array();
    if (!db_) return arr;
    sqlite3_stmt* st = nullptr;
    const char* sql = (client_scope_id > 0)
        ? "SELECT j.id, j.client_id, j.node_id, j.target_id, COALESCE(t.name,'Local Staging'), COALESCE(t.provider,'local'), j.name, j.source_paths_json, j.schedule_expr, j.retention_count, j.enabled, j.last_run_at, j.last_status, j.last_size_bytes, j.last_snapshot_id, j.last_error, j.created_at FROM rmm_backup_jobs j LEFT JOIN rmm_backup_targets t ON t.id=j.target_id WHERE j.client_id=? ORDER BY j.id DESC;"
        : "SELECT j.id, j.client_id, j.node_id, j.target_id, COALESCE(t.name,'Local Staging'), COALESCE(t.provider,'local'), j.name, j.source_paths_json, j.schedule_expr, j.retention_count, j.enabled, j.last_run_at, j.last_status, j.last_size_bytes, j.last_snapshot_id, j.last_error, j.created_at FROM rmm_backup_jobs j LEFT JOIN rmm_backup_targets t ON t.id=j.target_id ORDER BY j.id DESC;";
    if (sqlite3_prepare_v2(db_.get(), sql, -1, &st, nullptr) == SQLITE_OK) {
        if (client_scope_id > 0) sqlite3_bind_int64(st, 1, client_scope_id);
        while (sqlite3_step(st) == SQLITE_ROW) {
            auto paths = nlohmann::json::parse(col_text(st, 7), nullptr, false);
            if (!paths.is_array()) paths = nlohmann::json::array();
            arr.push_back({
                {"id", sqlite3_column_int64(st, 0)},
                {"client_id", sqlite3_column_int64(st, 1)},
                {"node_id", col_text(st, 2)},
                {"target_id", sqlite3_column_int64(st, 3)},
                {"target_name", col_text(st, 4)},
                {"target_provider", col_text(st, 5)},
                {"name", col_text(st, 6)},
                {"source_paths", std::move(paths)},
                {"schedule_expr", col_text(st, 8)},
                {"retention_count", sqlite3_column_int(st, 9)},
                {"enabled", sqlite3_column_int(st, 10) != 0},
                {"last_run_at", col_text(st, 11)},
                {"last_status", col_text(st, 12)},
                {"last_size_bytes", sqlite3_column_int64(st, 13)},
                {"last_snapshot_id", col_text(st, 14)},
                {"last_error", col_text(st, 15)},
                {"created_at", col_text(st, 16)}
            });
        }
        sqlite3_finalize(st);
    }
    return arr;
}

std::int64_t RmmStore::upsert_backup_job(
    std::int64_t id, std::int64_t client_id,
    const std::string& node_id, std::int64_t target_id,
    const std::string& name, const std::string& source_paths_json,
    const std::string& schedule_expr, int retention_count, bool enabled) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || name.empty() || node_id.empty()) return 0;
    const int ret = std::clamp(retention_count, 1, 365);
    const std::string now = utc_now_iso();
    if (id > 0) {
        sqlite3_stmt* st = nullptr;
        if (sqlite3_prepare_v2(db_.get(),
            "UPDATE rmm_backup_jobs SET node_id=?, target_id=?, name=?, source_paths_json=?, schedule_expr=?, retention_count=?, enabled=? WHERE id=?;",
            -1, &st, nullptr) != SQLITE_OK) return 0;
        sqlite3_bind_text(st, 1, node_id.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(st, 2, target_id);
        sqlite3_bind_text(st, 3, name.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 4, source_paths_json.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 5, schedule_expr.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(st, 6, ret);
        sqlite3_bind_int(st, 7, enabled ? 1 : 0);
        sqlite3_bind_int64(st, 8, id);
        const bool ok = sqlite3_step(st) == SQLITE_DONE;
        sqlite3_finalize(st);
        return ok ? id : 0;
    }
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "INSERT INTO rmm_backup_jobs(client_id, node_id, target_id, name, source_paths_json, schedule_expr, retention_count, enabled, created_at) VALUES(?,?,?,?,?,?,?,?,?);",
        -1, &st, nullptr) != SQLITE_OK) return 0;
    sqlite3_bind_int64(st, 1, client_id > 0 ? client_id : 1);
    sqlite3_bind_text(st, 2, node_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 3, target_id);
    sqlite3_bind_text(st, 4, name.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 5, source_paths_json.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 6, schedule_expr.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(st, 7, ret);
    sqlite3_bind_int(st, 8, enabled ? 1 : 0);
    sqlite3_bind_text(st, 9, now.c_str(), -1, SQLITE_TRANSIENT);
    const bool ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok ? sqlite3_last_insert_rowid(db_.get()) : 0;
}

bool RmmStore::delete_backup_job(std::int64_t id, std::int64_t client_scope_id) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || id <= 0) return false;
    sqlite3_stmt* st = nullptr;
    const char* sql = (client_scope_id > 0)
        ? "DELETE FROM rmm_backup_jobs WHERE id=? AND client_id=?;"
        : "DELETE FROM rmm_backup_jobs WHERE id=?;";
    if (sqlite3_prepare_v2(db_.get(), sql, -1, &st, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_int64(st, 1, id);
    if (client_scope_id > 0) sqlite3_bind_int64(st, 2, client_scope_id);
    const bool ok = (sqlite3_step(st) == SQLITE_DONE) && (sqlite3_changes(db_.get()) > 0);
    sqlite3_finalize(st);
    return ok;
}

std::int64_t RmmStore::record_backup_run(
    std::int64_t job_id, const std::string& node_id, std::int64_t target_id,
    const std::string& snapshot_id, const std::string& status,
    std::uint64_t bytes_backed_up, int files_count, const std::string& sha256,
    const std::string& summary, const std::string& error) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_) return 0;
    const std::string now = utc_now_iso();
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "INSERT INTO rmm_backup_runs(job_id, node_id, target_id, snapshot_id, status, bytes_backed_up, files_count, sha256, summary, error, ran_at) VALUES(?,?,?,?,?,?,?,?,?,?,?);",
        -1, &st, nullptr) != SQLITE_OK) return 0;
    sqlite3_bind_int64(st, 1, job_id);
    sqlite3_bind_text(st, 2, node_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 3, target_id);
    sqlite3_bind_text(st, 4, snapshot_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 5, status.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 6, static_cast<sqlite3_int64>(bytes_backed_up));
    sqlite3_bind_int(st, 7, files_count);
    sqlite3_bind_text(st, 8, sha256.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 9, summary.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 10, error.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 11, now.c_str(), -1, SQLITE_TRANSIENT);
    const bool ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    if (!ok) return 0;
    const std::int64_t rid = sqlite3_last_insert_rowid(db_.get());
    if (job_id > 0) {
        sqlite3_stmt* up = nullptr;
        if (sqlite3_prepare_v2(db_.get(),
            "UPDATE rmm_backup_jobs SET last_run_at=?, last_status=?, last_size_bytes=?, last_snapshot_id=?, last_error=? WHERE id=?;",
            -1, &up, nullptr) == SQLITE_OK) {
            sqlite3_bind_text(up, 1, now.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(up, 2, status.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_int64(up, 3, static_cast<sqlite3_int64>(bytes_backed_up));
            sqlite3_bind_text(up, 4, snapshot_id.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(up, 5, error.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_int64(up, 6, job_id);
            sqlite3_step(up);
            sqlite3_finalize(up);
        }
    }
    return rid;
}

nlohmann::json RmmStore::list_backup_runs(std::int64_t client_scope_id, int limit) {
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json arr = nlohmann::json::array();
    if (!db_) return arr;
    const int lim = std::clamp(limit, 1, 500);
    sqlite3_stmt* st = nullptr;
    const char* sql = (client_scope_id > 0)
        ? "SELECT r.id, r.job_id, COALESCE(j.name,'Ad-hoc Backup'), r.node_id, r.target_id, COALESCE(t.name,'Local Staging'), r.snapshot_id, r.status, r.bytes_backed_up, r.files_count, r.sha256, r.summary, r.error, r.ran_at FROM rmm_backup_runs r LEFT JOIN rmm_backup_jobs j ON j.id=r.job_id LEFT JOIN rmm_backup_targets t ON t.id=r.target_id WHERE COALESCE(j.client_id,1)=? ORDER BY r.id DESC LIMIT ?;"
        : "SELECT r.id, r.job_id, COALESCE(j.name,'Ad-hoc Backup'), r.node_id, r.target_id, COALESCE(t.name,'Local Staging'), r.snapshot_id, r.status, r.bytes_backed_up, r.files_count, r.sha256, r.summary, r.error, r.ran_at FROM rmm_backup_runs r LEFT JOIN rmm_backup_jobs j ON j.id=r.job_id LEFT JOIN rmm_backup_targets t ON t.id=r.target_id ORDER BY r.id DESC LIMIT ?;";
    if (sqlite3_prepare_v2(db_.get(), sql, -1, &st, nullptr) == SQLITE_OK) {
        int idx = 1;
        if (client_scope_id > 0) sqlite3_bind_int64(st, idx++, client_scope_id);
        sqlite3_bind_int(st, idx, lim);
        while (sqlite3_step(st) == SQLITE_ROW) {
            arr.push_back({
                {"id", sqlite3_column_int64(st, 0)},
                {"job_id", sqlite3_column_int64(st, 1)},
                {"job_name", col_text(st, 2)},
                {"node_id", col_text(st, 3)},
                {"target_id", sqlite3_column_int64(st, 4)},
                {"target_name", col_text(st, 5)},
                {"snapshot_id", col_text(st, 6)},
                {"status", col_text(st, 7)},
                {"bytes_backed_up", sqlite3_column_int64(st, 8)},
                {"files_count", sqlite3_column_int(st, 9)},
                {"sha256", col_text(st, 10)},
                {"summary", col_text(st, 11)},
                {"error", col_text(st, 12)},
                {"ran_at", col_text(st, 13)}
            });
        }
        sqlite3_finalize(st);
    }
    return arr;
}

namespace {
std::int64_t current_epoch_sec() {
    return std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

nlohmann::json row_to_node_meta_json(sqlite3_stmt* st, std::int64_t now_epoch) {
    const std::int64_t m_until = sqlite3_column_int64(st, 8);
    nlohmann::json cf = nlohmann::json::object();
    try {
        auto parsed = nlohmann::json::parse(col_text(st, 7));
        if (parsed.is_object()) cf = std::move(parsed);
    } catch (...) {}
    return {
        {"node_id", col_text(st, 0)},
        {"notes", col_text(st, 1)},
        {"asset_tag", col_text(st, 2)},
        {"serial_number", col_text(st, 3)},
        {"purchase_date", col_text(st, 4)},
        {"warranty_end", col_text(st, 5)},
        {"asset_status", col_text(st, 6)},
        {"custom_fields", std::move(cf)},
        {"maintenance_until_epoch", m_until},
        {"maintenance_reason", col_text(st, 9)},
        {"in_maintenance", m_until > now_epoch},
        {"updated_at", col_text(st, 10)}
    };
}
} // namespace

nlohmann::json RmmStore::list_node_meta(std::int64_t now_epoch) {
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json obj = nlohmann::json::object();
    if (!db_) return obj;
    if (now_epoch <= 0) now_epoch = current_epoch_sec();
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "SELECT node_id, notes, asset_tag, serial_number, purchase_date, warranty_end, asset_status, custom_fields_json, maintenance_until_epoch, maintenance_reason, updated_at FROM rmm_node_meta;",
        -1, &st, nullptr) == SQLITE_OK) {
        while (sqlite3_step(st) == SQLITE_ROW) {
            auto j = row_to_node_meta_json(st, now_epoch);
            const std::string nid = j.value("node_id", std::string{});
            if (!nid.empty()) obj[nid] = std::move(j);
        }
        sqlite3_finalize(st);
    }
    return obj;
}

nlohmann::json RmmStore::get_node_meta(const std::string& node_id, std::int64_t now_epoch) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (now_epoch <= 0) now_epoch = current_epoch_sec();
    nlohmann::json out = {
        {"node_id", node_id},
        {"notes", ""},
        {"asset_tag", ""},
        {"serial_number", ""},
        {"purchase_date", ""},
        {"warranty_end", ""},
        {"asset_status", "active"},
        {"custom_fields", nlohmann::json::object()},
        {"maintenance_until_epoch", 0},
        {"maintenance_reason", ""},
        {"in_maintenance", false},
        {"updated_at", ""}
    };
    if (!db_ || node_id.empty()) return out;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "SELECT node_id, notes, asset_tag, serial_number, purchase_date, warranty_end, asset_status, custom_fields_json, maintenance_until_epoch, maintenance_reason, updated_at FROM rmm_node_meta WHERE node_id=?;",
        -1, &st, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, node_id.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(st) == SQLITE_ROW) {
            out = row_to_node_meta_json(st, now_epoch);
        }
        sqlite3_finalize(st);
    }
    return out;
}

bool RmmStore::upsert_node_meta(const std::string& node_id, const nlohmann::json& fields) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || node_id.empty() || !fields.is_object()) return false;

    std::string notes, asset_tag, serial_number, purchase_date, warranty_end, asset_status = "active";
    std::string cf_json = "{}";
    std::int64_t m_until = 0;
    std::string m_reason;

    sqlite3_stmt* sel = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "SELECT notes, asset_tag, serial_number, purchase_date, warranty_end, asset_status, custom_fields_json, maintenance_until_epoch, maintenance_reason FROM rmm_node_meta WHERE node_id=?;",
        -1, &sel, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(sel, 1, node_id.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(sel) == SQLITE_ROW) {
            notes = col_text(sel, 0);
            asset_tag = col_text(sel, 1);
            serial_number = col_text(sel, 2);
            purchase_date = col_text(sel, 3);
            warranty_end = col_text(sel, 4);
            asset_status = col_text(sel, 5);
            cf_json = col_text(sel, 6);
            m_until = sqlite3_column_int64(sel, 7);
            m_reason = col_text(sel, 8);
        }
        sqlite3_finalize(sel);
    }

    if (fields.contains("notes") && fields["notes"].is_string()) notes = fields["notes"].get<std::string>();
    if (fields.contains("asset_tag") && fields["asset_tag"].is_string()) asset_tag = fields["asset_tag"].get<std::string>();
    if (fields.contains("serial_number") && fields["serial_number"].is_string()) serial_number = fields["serial_number"].get<std::string>();
    if (fields.contains("purchase_date") && fields["purchase_date"].is_string()) purchase_date = fields["purchase_date"].get<std::string>();
    if (fields.contains("warranty_end") && fields["warranty_end"].is_string()) warranty_end = fields["warranty_end"].get<std::string>();
    if (fields.contains("asset_status") && fields["asset_status"].is_string()) asset_status = fields["asset_status"].get<std::string>();
    if (fields.contains("custom_fields")) {
        if (fields["custom_fields"].is_object()) {
            cf_json = fields["custom_fields"].dump();
        } else if (fields["custom_fields"].is_string()) {
            try {
                auto parsed = nlohmann::json::parse(fields["custom_fields"].get<std::string>());
                if (parsed.is_object()) cf_json = parsed.dump();
            } catch (...) {}
        }
    }
    if (fields.contains("maintenance_until_epoch") && fields["maintenance_until_epoch"].is_number_integer()) {
        m_until = fields["maintenance_until_epoch"].get<std::int64_t>();
    }
    if (fields.contains("maintenance_reason") && fields["maintenance_reason"].is_string()) {
        m_reason = fields["maintenance_reason"].get<std::string>();
    }

    const std::string now = utc_now_iso();
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "INSERT INTO rmm_node_meta(node_id, notes, asset_tag, serial_number, purchase_date, warranty_end, asset_status, custom_fields_json, maintenance_until_epoch, maintenance_reason, updated_at) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?) "
        "ON CONFLICT(node_id) DO UPDATE SET notes=excluded.notes, asset_tag=excluded.asset_tag, serial_number=excluded.serial_number, "
        "purchase_date=excluded.purchase_date, warranty_end=excluded.warranty_end, asset_status=excluded.asset_status, "
        "custom_fields_json=excluded.custom_fields_json, maintenance_until_epoch=excluded.maintenance_until_epoch, "
        "maintenance_reason=excluded.maintenance_reason, updated_at=excluded.updated_at;",
        -1, &st, nullptr) != SQLITE_OK) {
        return false;
    }
    sqlite3_bind_text(st, 1, node_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 2, notes.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 3, asset_tag.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 4, serial_number.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 5, purchase_date.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 6, warranty_end.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 7, asset_status.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 8, cf_json.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 9, m_until);
    sqlite3_bind_text(st, 10, m_reason.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 11, now.c_str(), -1, SQLITE_TRANSIENT);
    const bool ok = (sqlite3_step(st) == SQLITE_DONE);
    sqlite3_finalize(st);
    return ok;
}

bool RmmStore::set_node_maintenance(const std::string& node_id, std::int64_t until_epoch, const std::string& reason) {
    nlohmann::json fields = {
        {"maintenance_until_epoch", std::max<std::int64_t>(0, until_epoch)},
        {"maintenance_reason", (until_epoch > 0) ? reason : std::string{}}
    };
    return upsert_node_meta(node_id, fields);
}

bool RmmStore::is_node_in_maintenance(const std::string& node_id, std::int64_t now_epoch) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || node_id.empty()) return false;
    if (now_epoch <= 0) now_epoch = current_epoch_sec();
    bool active = false;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(), "SELECT maintenance_until_epoch FROM rmm_node_meta WHERE node_id=?;", -1, &st, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, node_id.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(st) == SQLITE_ROW) {
            active = (sqlite3_column_int64(st, 0) > now_epoch);
        }
        sqlite3_finalize(st);
    }
    return active;
}

nlohmann::json RmmStore::list_docs(std::int64_t org_id_filter) {
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json arr = nlohmann::json::array();
    if (!db_) return arr;
    const std::string today = utc_now_iso().substr(0, 10);
    const char* sql = (org_id_filter >= 0)
        ? "SELECT id, org_id, kind, title, category, content_md, checklist_json, updated_by, created_at, updated_at FROM rmm_docs WHERE org_id=? ORDER BY updated_at DESC, id DESC;"
        : "SELECT id, org_id, kind, title, category, content_md, checklist_json, updated_by, created_at, updated_at FROM rmm_docs ORDER BY updated_at DESC, id DESC;";
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(), sql, -1, &st, nullptr) == SQLITE_OK) {
        if (org_id_filter >= 0) sqlite3_bind_int64(st, 1, org_id_filter);
        while (sqlite3_step(st) == SQLITE_ROW) {
            nlohmann::json items = nlohmann::json::array();
            try {
                auto parsed = nlohmann::json::parse(col_text(st, 6));
                if (parsed.is_array()) items = std::move(parsed);
            } catch (...) {}
            int total = 0, done = 0, overdue = 0;
            for (const auto& it : items) {
                if (!it.is_object()) continue;
                ++total;
                const bool is_done = it.value("done", false);
                if (is_done) {
                    ++done;
                } else {
                    const std::string due = it.value("due_at", std::string{});
                    if (!due.empty() && due.size() >= 10 && due.substr(0, 10) < today) {
                        ++overdue;
                    }
                }
            }
            arr.push_back({
                {"id", sqlite3_column_int64(st, 0)},
                {"org_id", sqlite3_column_int64(st, 1)},
                {"kind", col_text(st, 2)},
                {"title", col_text(st, 3)},
                {"category", col_text(st, 4)},
                {"content_md", col_text(st, 5)},
                {"checklist", std::move(items)},
                {"checklist_total", total},
                {"checklist_done", done},
                {"checklist_overdue", overdue},
                {"updated_by", col_text(st, 7)},
                {"created_at", col_text(st, 8)},
                {"updated_at", col_text(st, 9)}
            });
        }
        sqlite3_finalize(st);
    }
    return arr;
}

std::int64_t RmmStore::upsert_doc(
    std::int64_t id,
    std::int64_t org_id,
    const std::string& kind,
    const std::string& title,
    const std::string& category,
    const std::string& content_md,
    const std::string& checklist_json,
    const std::string& updated_by) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || title.empty()) return 0;
    const std::string safe_kind = (kind == "template" || kind == "checklist") ? kind : "article";
    const std::string safe_cat = category.empty() ? "General" : category;
    std::string safe_chk = "[]";
    try {
        auto p = nlohmann::json::parse(checklist_json.empty() ? "[]" : checklist_json);
        if (p.is_array()) safe_chk = p.dump();
    } catch (...) {}
    const std::string now = utc_now_iso();

    if (id > 0) {
        sqlite3_stmt* st = nullptr;
        if (sqlite3_prepare_v2(db_.get(),
            "UPDATE rmm_docs SET org_id=?, kind=?, title=?, category=?, content_md=?, checklist_json=?, updated_by=?, updated_at=? WHERE id=?;",
            -1, &st, nullptr) != SQLITE_OK) return 0;
        sqlite3_bind_int64(st, 1, std::max<std::int64_t>(0, org_id));
        sqlite3_bind_text(st, 2, safe_kind.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 3, title.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 4, safe_cat.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 5, content_md.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 6, safe_chk.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 7, updated_by.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 8, now.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(st, 9, id);
        const bool ok = (sqlite3_step(st) == SQLITE_DONE);
        sqlite3_finalize(st);
        return ok ? id : 0;
    }

    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "INSERT INTO rmm_docs(org_id, kind, title, category, content_md, checklist_json, updated_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?);",
        -1, &st, nullptr) != SQLITE_OK) return 0;
    sqlite3_bind_int64(st, 1, std::max<std::int64_t>(0, org_id));
    sqlite3_bind_text(st, 2, safe_kind.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 3, title.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 4, safe_cat.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 5, content_md.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 6, safe_chk.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 7, updated_by.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 8, now.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 9, now.c_str(), -1, SQLITE_TRANSIENT);
    const bool ok = (sqlite3_step(st) == SQLITE_DONE);
    sqlite3_finalize(st);
    return ok ? sqlite3_last_insert_rowid(db_.get()) : 0;
}

bool RmmStore::delete_doc(std::int64_t id) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || id <= 0) return false;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(), "DELETE FROM rmm_docs WHERE id=?;", -1, &st, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_int64(st, 1, id);
    const bool ok = (sqlite3_step(st) == SQLITE_DONE);
    sqlite3_finalize(st);
    return ok;
}

nlohmann::json RmmStore::list_vault_items(std::int64_t reveal_id, std::int64_t now_epoch) {
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json arr = nlohmann::json::array();
    if (!db_) return arr;
    if (now_epoch <= 0) now_epoch = current_epoch_sec();
    const int rem_sec = 30 - static_cast<int>(now_epoch % 30);

    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "SELECT id, org_id, node_id, title, username, secret_enc, totp_secret_enc, notes, updated_by, created_at, updated_at FROM rmm_vault ORDER BY title COLLATE NOCASE ASC, id DESC;",
        -1, &st, nullptr) == SQLITE_OK) {
        while (sqlite3_step(st) == SQLITE_ROW) {
            const std::int64_t vid = sqlite3_column_int64(st, 0);
            const std::string sec_enc = col_text(st, 5);
            const std::string totp_enc = col_text(st, 6);
            const bool has_secret = !sec_enc.empty();
            std::string secret_out = has_secret ? "••••••••" : "";
            if (reveal_id > 0 && vid == reveal_id && has_secret) {
                if (auto plain = rmm::unprotect_secret(sec_enc)) {
                    secret_out = *plain;
                } else {
                    secret_out = "[DECRYPT_ERROR]";
                }
            }
            bool has_totp = !totp_enc.empty();
            std::string totp_code;
            if (has_totp) {
                if (auto plain_seed = rmm::unprotect_secret(totp_enc)) {
                    if (auto code = rmm::generate_totp_sha1(*plain_seed, now_epoch, 30, 6)) {
                        totp_code = *code;
                    }
                }
            }
            arr.push_back({
                {"id", vid},
                {"org_id", sqlite3_column_int64(st, 1)},
                {"node_id", col_text(st, 2)},
                {"title", col_text(st, 3)},
                {"username", col_text(st, 4)},
                {"has_secret", has_secret},
                {"secret", secret_out},
                {"has_totp", has_totp},
                {"totp_code", totp_code},
                {"totp_remaining_sec", has_totp ? rem_sec : 0},
                {"notes", col_text(st, 7)},
                {"updated_by", col_text(st, 8)},
                {"created_at", col_text(st, 9)},
                {"updated_at", col_text(st, 10)}
            });
        }
        sqlite3_finalize(st);
    }
    return arr;
}

std::int64_t RmmStore::upsert_vault_item(
    std::int64_t id,
    std::int64_t org_id,
    const std::string& node_id,
    const std::string& title,
    const std::string& username,
    const std::string& plaintext_secret,
    const std::string& plaintext_totp_secret,
    const std::string& notes,
    const std::string& updated_by) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || title.empty()) return 0;
    const std::string now = utc_now_iso();

    std::string sec_enc = plaintext_secret.empty() ? std::string{} : rmm::protect_secret(plaintext_secret);
    std::string totp_enc = plaintext_totp_secret.empty() ? std::string{} : rmm::protect_secret(plaintext_totp_secret);

    if (id > 0) {
        sqlite3_stmt* sel = nullptr;
        if (sqlite3_prepare_v2(db_.get(), "SELECT secret_enc, totp_secret_enc FROM rmm_vault WHERE id=?;", -1, &sel, nullptr) == SQLITE_OK) {
            sqlite3_bind_int64(sel, 1, id);
            if (sqlite3_step(sel) == SQLITE_ROW) {
                if (plaintext_secret.empty()) sec_enc = col_text(sel, 0);
                if (plaintext_totp_secret.empty()) totp_enc = col_text(sel, 1);
            }
            sqlite3_finalize(sel);
        }
        sqlite3_stmt* st = nullptr;
        if (sqlite3_prepare_v2(db_.get(),
            "UPDATE rmm_vault SET org_id=?, node_id=?, title=?, username=?, secret_enc=?, totp_secret_enc=?, notes=?, updated_by=?, updated_at=? WHERE id=?;",
            -1, &st, nullptr) != SQLITE_OK) return 0;
        sqlite3_bind_int64(st, 1, std::max<std::int64_t>(0, org_id));
        sqlite3_bind_text(st, 2, node_id.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 3, title.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 4, username.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 5, sec_enc.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 6, totp_enc.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 7, notes.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 8, updated_by.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 9, now.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(st, 10, id);
        const bool ok = (sqlite3_step(st) == SQLITE_DONE);
        sqlite3_finalize(st);
        return ok ? id : 0;
    }

    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "INSERT INTO rmm_vault(org_id, node_id, title, username, secret_enc, totp_secret_enc, notes, updated_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?);",
        -1, &st, nullptr) != SQLITE_OK) return 0;
    sqlite3_bind_int64(st, 1, std::max<std::int64_t>(0, org_id));
    sqlite3_bind_text(st, 2, node_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 3, title.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 4, username.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 5, sec_enc.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 6, totp_enc.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 7, notes.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 8, updated_by.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 9, now.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 10, now.c_str(), -1, SQLITE_TRANSIENT);
    const bool ok = (sqlite3_step(st) == SQLITE_DONE);
    sqlite3_finalize(st);
    return ok ? sqlite3_last_insert_rowid(db_.get()) : 0;
}

bool RmmStore::delete_vault_item(std::int64_t id) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || id <= 0) return false;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(), "DELETE FROM rmm_vault WHERE id=?;", -1, &st, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_int64(st, 1, id);
    const bool ok = (sqlite3_step(st) == SQLITE_DONE);
    sqlite3_finalize(st);
    return ok;
}

nlohmann::json RmmStore::get_fleet_inventory_summary() {
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json sw_items = nlohmann::json::array();
    nlohmann::json av_posture = nlohmann::json::array();
    nlohmann::json hw_nodes = nlohmann::json::array();
    nlohmann::json patch_nodes = nlohmann::json::array();
    if (!db_) {
        return {
            {"software_items", sw_items},
            {"av_posture", av_posture},
            {"hardware_nodes", hw_nodes},
            {"patch_nodes", patch_nodes}
        };
    }

    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "SELECT node_id, kind, payload_json, updated_at FROM rmm_snapshots WHERE kind IN ('inventory.software','security.av_status','inventory.hardware','patch.scan');",
        -1, &st, nullptr) == SQLITE_OK) {
        while (sqlite3_step(st) == SQLITE_ROW) {
            const std::string nid = col_text(st, 0);
            const std::string kind = col_text(st, 1);
            const std::string raw = col_text(st, 2);
            const std::string upd = col_text(st, 3);
            nlohmann::json payload;
            try { payload = nlohmann::json::parse(raw); } catch (...) { continue; }
            if (!payload.is_object()) continue;

            if (kind == "inventory.software") {
                const auto* arr = (payload.contains("packages") && payload["packages"].is_array()) ? &payload["packages"]
                    : (payload.contains("software") && payload["software"].is_array()) ? &payload["software"]
                    : (payload.contains("items") && payload["items"].is_array()) ? &payload["items"] : nullptr;
                if (arr) {
                    for (const auto& item : *arr) {
                        if (!item.is_object()) continue;
                        sw_items.push_back({
                            {"node_id", nid},
                            {"name", item.value("name", item.value("DisplayName", std::string{}))},
                            {"version", item.value("version", item.value("DisplayVersion", std::string{}))},
                            {"publisher", item.value("publisher", item.value("Publisher", std::string{}))},
                            {"source", item.value("source", item.value("manager", std::string{}))},
                            {"collected_at", upd}
                        });
                    }
                }
            } else if (kind == "security.av_status") {
                av_posture.push_back({
                    {"node_id", nid},
                    {"collected_at", upd},
                    {"data", std::move(payload)}
                });
            } else if (kind == "inventory.hardware") {
                hw_nodes.push_back({
                    {"node_id", nid},
                    {"collected_at", upd},
                    {"data", std::move(payload)}
                });
            } else if (kind == "patch.scan") {
                patch_nodes.push_back({
                    {"node_id", nid},
                    {"collected_at", upd},
                    {"data", std::move(payload)}
                });
            }
        }
        sqlite3_finalize(st);
    }

    return {
        {"software_items", std::move(sw_items)},
        {"av_posture", std::move(av_posture)},
        {"hardware_nodes", std::move(hw_nodes)},
        {"patch_nodes", std::move(patch_nodes)}
    };
}


nlohmann::json RmmStore::list_patch_approvals(std::int64_t policy_id) {
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json arr = nlohmann::json::array();
    if (!db_) return arr;
    const char* sql = (policy_id > 0)
        ? "SELECT id, policy_id, kb_or_pkg, kind, manager, decision, defer_until, decided_by, updated_at "
          "FROM rmm_patch_approvals WHERE policy_id = ? ORDER BY updated_at DESC;"
        : "SELECT id, policy_id, kb_or_pkg, kind, manager, decision, defer_until, decided_by, updated_at "
          "FROM rmm_patch_approvals ORDER BY updated_at DESC;";
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(), sql, -1, &st, nullptr) != SQLITE_OK) return arr;
    if (policy_id > 0) sqlite3_bind_int64(st, 1, policy_id);
    while (sqlite3_step(st) == SQLITE_ROW) {
        arr.push_back({
            {"id", sqlite3_column_int64(st, 0)},
            {"policy_id", sqlite3_column_int64(st, 1)},
            {"kb_or_pkg", col_text(st, 2)},
            {"kind", col_text(st, 3)},
            {"manager", col_text(st, 4)},
            {"decision", col_text(st, 5)},
            {"defer_until", col_text(st, 6)},
            {"decided_by", col_text(st, 7)},
            {"updated_at", col_text(st, 8)}
        });
    }
    sqlite3_finalize(st);
    return arr;
}

std::int64_t RmmStore::upsert_patch_approval(
    std::int64_t policy_id, const std::string& kb_or_pkg, const std::string& kind,
    const std::string& manager, const std::string& decision, const std::string& defer_until,
    const std::string& decided_by) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || kb_or_pkg.empty()) return 0;
    const std::string now = utc_now_iso();
    const char* sql =
        "INSERT INTO rmm_patch_approvals (policy_id, kb_or_pkg, kind, manager, decision, defer_until, decided_by, updated_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
        "ON CONFLICT(policy_id, kb_or_pkg, kind) DO UPDATE SET "
        "manager=excluded.manager, decision=excluded.decision, defer_until=excluded.defer_until, "
        "decided_by=excluded.decided_by, updated_at=excluded.updated_at;";
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(), sql, -1, &st, nullptr) != SQLITE_OK) return 0;
    sqlite3_bind_int64(st, 1, policy_id > 0 ? policy_id : 1);
    sqlite3_bind_text(st, 2, kb_or_pkg.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 3, kind.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 4, manager.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 5, decision.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 6, defer_until.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 7, decided_by.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 8, now.c_str(), -1, SQLITE_TRANSIENT);
    const bool ok = (sqlite3_step(st) == SQLITE_DONE);
    sqlite3_finalize(st);
    return ok ? static_cast<std::int64_t>(sqlite3_last_insert_rowid(db_.get())) : 0;
}

nlohmann::json RmmStore::list_maintenance_windows(std::int64_t policy_id) {
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json arr = nlohmann::json::array();
    if (!db_) return arr;
    const char* sql = (policy_id > 0)
        ? "SELECT id, policy_id, name, day_of_week_mask, start_hhmm, duration_min, allow_reboot, enabled, created_at "
          "FROM rmm_maintenance_windows WHERE policy_id = ? ORDER BY id DESC;"
        : "SELECT id, policy_id, name, day_of_week_mask, start_hhmm, duration_min, allow_reboot, enabled, created_at "
          "FROM rmm_maintenance_windows ORDER BY id DESC;";
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(), sql, -1, &st, nullptr) != SQLITE_OK) return arr;
    if (policy_id > 0) sqlite3_bind_int64(st, 1, policy_id);
    while (sqlite3_step(st) == SQLITE_ROW) {
        arr.push_back({
            {"id", sqlite3_column_int64(st, 0)},
            {"policy_id", sqlite3_column_int64(st, 1)},
            {"name", col_text(st, 2)},
            {"day_of_week_mask", sqlite3_column_int(st, 3)},
            {"start_hhmm", col_text(st, 4)},
            {"duration_min", sqlite3_column_int(st, 5)},
            {"allow_reboot", sqlite3_column_int(st, 6) != 0},
            {"enabled", sqlite3_column_int(st, 7) != 0},
            {"created_at", col_text(st, 8)}
        });
    }
    sqlite3_finalize(st);
    return arr;
}

std::int64_t RmmStore::upsert_maintenance_window(
    std::int64_t id, std::int64_t policy_id, const std::string& name,
    int day_of_week_mask, const std::string& start_hhmm, int duration_min,
    bool allow_reboot, bool enabled) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || name.empty()) return 0;
    const std::string now = utc_now_iso();
    sqlite3_stmt* st = nullptr;
    if (id > 0) {
        const char* sql =
            "UPDATE rmm_maintenance_windows SET policy_id=?, name=?, day_of_week_mask=?, "
            "start_hhmm=?, duration_min=?, allow_reboot=?, enabled=? WHERE id=?;";
        if (sqlite3_prepare_v2(db_.get(), sql, -1, &st, nullptr) != SQLITE_OK) return 0;
        sqlite3_bind_int64(st, 1, policy_id > 0 ? policy_id : 1);
        sqlite3_bind_text(st, 2, name.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(st, 3, day_of_week_mask & 127);
        sqlite3_bind_text(st, 4, start_hhmm.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(st, 5, std::clamp(duration_min, 15, 1440));
        sqlite3_bind_int(st, 6, allow_reboot ? 1 : 0);
        sqlite3_bind_int(st, 7, enabled ? 1 : 0);
        sqlite3_bind_int64(st, 8, id);
        const bool ok = (sqlite3_step(st) == SQLITE_DONE);
        sqlite3_finalize(st);
        return ok ? id : 0;
    }
    const char* sql =
        "INSERT INTO rmm_maintenance_windows (policy_id, name, day_of_week_mask, start_hhmm, duration_min, allow_reboot, enabled, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?);";
    if (sqlite3_prepare_v2(db_.get(), sql, -1, &st, nullptr) != SQLITE_OK) return 0;
    sqlite3_bind_int64(st, 1, policy_id > 0 ? policy_id : 1);
    sqlite3_bind_text(st, 2, name.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(st, 3, day_of_week_mask & 127);
    sqlite3_bind_text(st, 4, start_hhmm.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(st, 5, std::clamp(duration_min, 15, 1440));
    sqlite3_bind_int(st, 6, allow_reboot ? 1 : 0);
    sqlite3_bind_int(st, 7, enabled ? 1 : 0);
    sqlite3_bind_text(st, 8, now.c_str(), -1, SQLITE_TRANSIENT);
    const bool ok = (sqlite3_step(st) == SQLITE_DONE);
    sqlite3_finalize(st);
    return ok ? static_cast<std::int64_t>(sqlite3_last_insert_rowid(db_.get())) : 0;
}

bool RmmStore::delete_maintenance_window(std::int64_t id) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || id <= 0) return false;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(), "DELETE FROM rmm_maintenance_windows WHERE id=?;", -1, &st, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_int64(st, 1, id);
    const bool ok = (sqlite3_step(st) == SQLITE_DONE && sqlite3_changes(db_.get()) > 0);
    sqlite3_finalize(st);
    return ok;
}

bool RmmStore::is_policy_in_maintenance_window(std::int64_t policy_id, int utc_wday, int utc_hour, int utc_min) {
    const auto wins = list_maintenance_windows(policy_id);
    if (!wins.is_array() || wins.empty()) return true; // No windows defined -> unrestricted unless policy gates
    const int cur_total = utc_wday * 1440 + utc_hour * 60 + utc_min;
    for (const auto& w : wins) {
        if (!w.value("enabled", true)) continue;
        const int mask = w.value("day_of_week_mask", 127);
        const std::string hhmm = w.value("start_hhmm", "03:00");
        if (hhmm.size() < 5 || hhmm[2] != ':') continue;
        int sh = 0, sm = 0;
        try { sh = std::stoi(hhmm.substr(0, 2)); sm = std::stoi(hhmm.substr(3, 2)); } catch (...) { continue; }
        const int dur = std::clamp(w.value("duration_min", 120), 15, 1440);
        for (int d = 0; d < 7; ++d) {
            if ((mask & (1 << d)) == 0) continue;
            const int start = d * 1440 + sh * 60 + sm;
            const int end = start + dur;
            if (cur_total >= start && cur_total < end) return true;
            if (end > 10080 && cur_total < (end - 10080)) return true; // week wraparound
        }
    }
    return false;
}


nlohmann::json RmmStore::list_report_schedules(std::int64_t client_scope_id) {
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json arr = nlohmann::json::array();
    if (!db_) return arr;
    const char* sql = (client_scope_id > 0)
        ? "SELECT id, name, client_id, org_id, template, format, cron_expr, channel_id, enabled, last_run_at, created_by, created_at "
          "FROM rmm_report_schedules WHERE client_id = ? ORDER BY id DESC;"
        : "SELECT id, name, client_id, org_id, template, format, cron_expr, channel_id, enabled, last_run_at, created_by, created_at "
          "FROM rmm_report_schedules ORDER BY id DESC;";
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(), sql, -1, &st, nullptr) != SQLITE_OK) return arr;
    if (client_scope_id > 0) sqlite3_bind_int64(st, 1, client_scope_id);
    while (sqlite3_step(st) == SQLITE_ROW) {
        arr.push_back({
            {"id", sqlite3_column_int64(st, 0)},
            {"name", col_text(st, 1)},
            {"client_id", sqlite3_column_int64(st, 2)},
            {"org_id", sqlite3_column_int64(st, 3)},
            {"template", col_text(st, 4)},
            {"format", col_text(st, 5)},
            {"cron_expr", col_text(st, 6)},
            {"channel_id", sqlite3_column_int64(st, 7)},
            {"enabled", sqlite3_column_int(st, 8) != 0},
            {"last_run_at", col_text(st, 9)},
            {"created_by", col_text(st, 10)},
            {"created_at", col_text(st, 11)}
        });
    }
    sqlite3_finalize(st);
    return arr;
}

std::int64_t RmmStore::upsert_report_schedule(
    std::int64_t id, const std::string& name, std::int64_t client_id, std::int64_t org_id,
    const std::string& tpl, const std::string& format, const std::string& cron_expr,
    std::int64_t channel_id, bool enabled, const std::string& created_by) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || name.empty()) return 0;
    const std::string now = utc_now_iso();
    sqlite3_stmt* st = nullptr;
    if (id > 0) {
        const char* sql =
            "UPDATE rmm_report_schedules SET name=?, client_id=?, org_id=?, template=?, format=?, cron_expr=?, channel_id=?, enabled=? WHERE id=?;";
        if (sqlite3_prepare_v2(db_.get(), sql, -1, &st, nullptr) != SQLITE_OK) return 0;
        sqlite3_bind_text(st, 1, name.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(st, 2, client_id > 0 ? client_id : 1);
        sqlite3_bind_int64(st, 3, org_id > 0 ? org_id : 1);
        sqlite3_bind_text(st, 4, tpl.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 5, format.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 6, cron_expr.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(st, 7, channel_id);
        sqlite3_bind_int(st, 8, enabled ? 1 : 0);
        sqlite3_bind_int64(st, 9, id);
        const bool ok = (sqlite3_step(st) == SQLITE_DONE);
        sqlite3_finalize(st);
        return ok ? id : 0;
    }
    const char* sql =
        "INSERT INTO rmm_report_schedules (name, client_id, org_id, template, format, cron_expr, channel_id, enabled, created_by, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);";
    if (sqlite3_prepare_v2(db_.get(), sql, -1, &st, nullptr) != SQLITE_OK) return 0;
    sqlite3_bind_text(st, 1, name.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 2, client_id > 0 ? client_id : 1);
    sqlite3_bind_int64(st, 3, org_id > 0 ? org_id : 1);
    sqlite3_bind_text(st, 4, tpl.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 5, format.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 6, cron_expr.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 7, channel_id);
    sqlite3_bind_int(st, 8, enabled ? 1 : 0);
    sqlite3_bind_text(st, 9, created_by.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 10, now.c_str(), -1, SQLITE_TRANSIENT);
    const bool ok = (sqlite3_step(st) == SQLITE_DONE);
    sqlite3_finalize(st);
    return ok ? static_cast<std::int64_t>(sqlite3_last_insert_rowid(db_.get())) : 0;
}

bool RmmStore::delete_report_schedule(std::int64_t id, std::int64_t client_scope_id) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || id <= 0) return false;
    const char* sql = (client_scope_id > 0)
        ? "DELETE FROM rmm_report_schedules WHERE id=? AND client_id=?;"
        : "DELETE FROM rmm_report_schedules WHERE id=?;";
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(), sql, -1, &st, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_int64(st, 1, id);
    if (client_scope_id > 0) sqlite3_bind_int64(st, 2, client_scope_id);
    const bool ok = (sqlite3_step(st) == SQLITE_DONE && sqlite3_changes(db_.get()) > 0);
    sqlite3_finalize(st);
    return ok;
}

void RmmStore::record_report_run(
    std::int64_t schedule_id, std::int64_t client_id, const std::string& status,
    const std::string& summary_json, const std::string& error) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_) return;
    const std::string now = utc_now_iso();
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "INSERT INTO rmm_report_runs (schedule_id, client_id, status, summary_json, delivered_at, error) "
        "VALUES (?, ?, ?, ?, ?, ?);", -1, &st, nullptr) == SQLITE_OK) {
        sqlite3_bind_int64(st, 1, schedule_id);
        sqlite3_bind_int64(st, 2, client_id > 0 ? client_id : 1);
        sqlite3_bind_text(st, 3, status.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 4, summary_json.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 5, now.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 6, error.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_step(st);
        sqlite3_finalize(st);
    }
    if (schedule_id > 0 && sqlite3_prepare_v2(db_.get(),
        "UPDATE rmm_report_schedules SET last_run_at=? WHERE id=?;", -1, &st, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, now.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(st, 2, schedule_id);
        sqlite3_step(st);
        sqlite3_finalize(st);
    }
}

nlohmann::json RmmStore::list_report_runs(std::int64_t client_scope_id, int limit) {
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json arr = nlohmann::json::array();
    if (!db_) return arr;
    const char* sql = (client_scope_id > 0)
        ? "SELECT id, schedule_id, client_id, status, summary_json, delivered_at, error "
          "FROM rmm_report_runs WHERE client_id=? ORDER BY id DESC LIMIT ?;"
        : "SELECT id, schedule_id, client_id, status, summary_json, delivered_at, error "
          "FROM rmm_report_runs ORDER BY id DESC LIMIT ?;";
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(), sql, -1, &st, nullptr) != SQLITE_OK) return arr;
    if (client_scope_id > 0) {
        sqlite3_bind_int64(st, 1, client_scope_id);
        sqlite3_bind_int(st, 2, std::clamp(limit, 1, 200));
    } else {
        sqlite3_bind_int(st, 1, std::clamp(limit, 1, 200));
    }
    while (sqlite3_step(st) == SQLITE_ROW) {
        arr.push_back({
            {"id", sqlite3_column_int64(st, 0)},
            {"schedule_id", sqlite3_column_int64(st, 1)},
            {"client_id", sqlite3_column_int64(st, 2)},
            {"status", col_text(st, 3)},
            {"summary_json", col_text(st, 4)},
            {"delivered_at", col_text(st, 5)},
            {"error", col_text(st, 6)}
        });
    }
    sqlite3_finalize(st);
    return arr;
}


std::int64_t RmmStore::record_alert_triage(
    std::int64_t alert_id, const std::string& node_id, std::int64_t client_id,
    const std::string& status, const std::string& diag_summary_json,
    const std::string& root_cause, const std::string& proposed_action_id,
    const std::string& model_used, const std::string& error) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_) return 0;
    const std::string now = utc_now_iso();
    sqlite3_stmt* st = nullptr;
    const char* sql =
        "INSERT INTO rmm_alert_triage (alert_id, node_id, client_id, status, diag_summary_json, root_cause, proposed_action_id, model_used, error, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);";
    if (sqlite3_prepare_v2(db_.get(), sql, -1, &st, nullptr) != SQLITE_OK) return 0;
    sqlite3_bind_int64(st, 1, alert_id);
    sqlite3_bind_text(st, 2, node_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 3, client_id > 0 ? client_id : 1);
    sqlite3_bind_text(st, 4, status.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 5, diag_summary_json.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 6, root_cause.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 7, proposed_action_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 8, model_used.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 9, error.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 10, now.c_str(), -1, SQLITE_TRANSIENT);
    const bool ok = (sqlite3_step(st) == SQLITE_DONE);
    sqlite3_finalize(st);
    return ok ? static_cast<std::int64_t>(sqlite3_last_insert_rowid(db_.get())) : 0;
}

nlohmann::json RmmStore::list_alert_triage(std::int64_t alert_id, std::int64_t client_scope_id) {
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json arr = nlohmann::json::array();
    if (!db_) return arr;
    const char* sql = (client_scope_id > 0)
        ? "SELECT id, alert_id, node_id, client_id, status, diag_summary_json, root_cause, proposed_action_id, model_used, error, created_at "
          "FROM rmm_alert_triage WHERE alert_id=? AND client_id=? ORDER BY id DESC LIMIT 10;"
        : "SELECT id, alert_id, node_id, client_id, status, diag_summary_json, root_cause, proposed_action_id, model_used, error, created_at "
          "FROM rmm_alert_triage WHERE alert_id=? ORDER BY id DESC LIMIT 10;";
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(), sql, -1, &st, nullptr) != SQLITE_OK) return arr;
    sqlite3_bind_int64(st, 1, alert_id);
    if (client_scope_id > 0) sqlite3_bind_int64(st, 2, client_scope_id);
    while (sqlite3_step(st) == SQLITE_ROW) {
        arr.push_back({
            {"id", sqlite3_column_int64(st, 0)},
            {"alert_id", sqlite3_column_int64(st, 1)},
            {"node_id", col_text(st, 2)},
            {"client_id", sqlite3_column_int64(st, 3)},
            {"status", col_text(st, 4)},
            {"diag_summary_json", col_text(st, 5)},
            {"root_cause", col_text(st, 6)},
            {"proposed_action_id", col_text(st, 7)},
            {"model_used", col_text(st, 8)},
            {"error", col_text(st, 9)},
            {"created_at", col_text(st, 10)}
        });
    }
    sqlite3_finalize(st);
    return arr;
}


nlohmann::json RmmStore::get_rbac_user_mfa(const std::string& username) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || username.empty()) return {{"enabled", false}};
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "SELECT totp_enabled, totp_secret_enc, totp_last_step, recovery_codes_json FROM rbac_users WHERE username=? LIMIT 1;",
        -1, &st, nullptr) != SQLITE_OK) {
        return {{"enabled", false}};
    }
    sqlite3_bind_text(st, 1, username.c_str(), -1, SQLITE_TRANSIENT);
    nlohmann::json out = {{"enabled", false}};
    if (sqlite3_step(st) == SQLITE_ROW) {
        out = {
            {"enabled", sqlite3_column_int(st, 0) != 0},
            {"secret_enc", col_text(st, 1)},
            {"last_step", sqlite3_column_int64(st, 2)},
            {"recovery_codes_json", col_text(st, 3)}
        };
    }
    sqlite3_finalize(st);
    return out;
}

bool RmmStore::set_rbac_user_mfa(
    const std::string& username, bool enabled,
    const std::string& secret_enc, const std::string& recovery_codes_json) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || username.empty()) return false;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "UPDATE rbac_users SET totp_enabled=?, totp_secret_enc=?, recovery_codes_json=? WHERE username=?;",
        -1, &st, nullptr) != SQLITE_OK) {
        return false;
    }
    sqlite3_bind_int(st, 1, enabled ? 1 : 0);
    sqlite3_bind_text(st, 2, secret_enc.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 3, recovery_codes_json.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 4, username.c_str(), -1, SQLITE_TRANSIENT);
    const bool ok = (sqlite3_step(st) == SQLITE_DONE && sqlite3_changes(db_.get()) > 0);
    sqlite3_finalize(st);
    return ok;
}

bool RmmStore::update_rbac_user_totp_last_step(const std::string& username, std::int64_t step) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_ || username.empty()) return false;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "UPDATE rbac_users SET totp_last_step=? WHERE username=? AND totp_last_step < ?;",
        -1, &st, nullptr) != SQLITE_OK) {
        return false;
    }
    sqlite3_bind_int64(st, 1, step);
    sqlite3_bind_text(st, 2, username.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 3, step);
    const bool ok = (sqlite3_step(st) == SQLITE_DONE && sqlite3_changes(db_.get()) > 0);
    sqlite3_finalize(st);
    return ok;
}

nlohmann::json RmmStore::get_oidc_config(bool include_secret) {
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json out = {
        {"enabled", false}, {"issuer_url", ""}, {"client_id", ""},
        {"redirect_uri", ""}, {"scopes", "openid profile email"},
        {"group_claim", "groups"}, {"role_map", nlohmann::json::object()},
        {"has_client_secret", false}
    };
    if (!db_) return out;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_.get(),
        "SELECT enabled, issuer_url, client_id, client_secret_enc, redirect_uri, scopes, group_claim, role_map_json "
        "FROM rmm_oidc_config WHERE id=1;", -1, &st, nullptr) != SQLITE_OK) {
        return out;
    }
    if (sqlite3_step(st) == SQLITE_ROW) {
        const std::string sec_enc = col_text(st, 3);
        const auto rmap = nlohmann::json::parse(col_text(st, 7), nullptr, false);
        out = {
            {"enabled", sqlite3_column_int(st, 0) != 0},
            {"issuer_url", col_text(st, 1)},
            {"client_id", col_text(st, 2)},
            {"redirect_uri", col_text(st, 4)},
            {"scopes", col_text(st, 5)},
            {"group_claim", col_text(st, 6)},
            {"role_map", rmap.is_object() ? rmap : nlohmann::json::object()},
            {"has_client_secret", !sec_enc.empty()}
        };
        if (include_secret && !sec_enc.empty()) {
            out["client_secret"] = rmm::unprotect_secret(sec_enc).value_or("");
        }
    }
    sqlite3_finalize(st);
    return out;
}

bool RmmStore::save_oidc_config(const nlohmann::json& cfg) {
    const auto existing = get_oidc_config(true);
    std::string secret_plain = cfg.value("client_secret", "");
    if (secret_plain.empty() && existing.value("has_client_secret", false)) {
        secret_plain = existing.value("client_secret", "");
    }
    const std::string secret_enc = secret_plain.empty() ? "" : rmm::protect_secret(secret_plain);
    const std::string role_map_s = (cfg.contains("role_map") && cfg["role_map"].is_object())
        ? cfg["role_map"].dump() : existing.value("role_map", nlohmann::json::object()).dump();
    const std::string now = utc_now_iso();

    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_) return false;
    sqlite3_stmt* st = nullptr;
    const char* sql =
        "INSERT OR REPLACE INTO rmm_oidc_config "
        "(id, enabled, issuer_url, client_id, client_secret_enc, redirect_uri, scopes, group_claim, role_map_json, updated_at) "
        "VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?);";
    if (sqlite3_prepare_v2(db_.get(), sql, -1, &st, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_int(st, 1, cfg.value("enabled", false) ? 1 : 0);
    sqlite3_bind_text(st, 2, cfg.value("issuer_url", existing.value("issuer_url", "")).c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 3, cfg.value("client_id", existing.value("client_id", "")).c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 4, secret_enc.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 5, cfg.value("redirect_uri", existing.value("redirect_uri", "")).c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 6, cfg.value("scopes", existing.value("scopes", "openid profile email")).c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 7, cfg.value("group_claim", existing.value("group_claim", "groups")).c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 8, role_map_s.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 9, now.c_str(), -1, SQLITE_TRANSIENT);
    const bool ok = (sqlite3_step(st) == SQLITE_DONE);
    sqlite3_finalize(st);
    return ok;
}

} // namespace mass::storage
