#pragma once

#include "mass/db.hpp"
#include "mass/rmm.hpp"

#include <cstdint>
#include <filesystem>
#include <mutex>
#include <nlohmann/json.hpp>
#include <optional>
#include <string>
#include <vector>

namespace mass::storage {

struct RbacUserRecord {
    std::int64_t id = 0;
    std::string username;
    std::string role = "readonly"; // admin | technician | readonly | client_portal
    std::string password_hash;
    std::int64_t client_scope_id = 0; // 0 = all clients
    bool enabled = true;
    std::string created_at;
    std::string last_login_at;
};

struct RmmPolicyRecord {
    std::int64_t id = 0;
    std::string name;
    std::string execution_mode = "hybrid"; // strict | hybrid | autonomous
    int cpu_warn_pct = 80;
    int cpu_crit_pct = 92;
    int ram_warn_pct = 80;
    int ram_crit_pct = 92;
    int disk_warn_pct = 80;
    int disk_crit_pct = 92;
    int temp_warn_c = 75;
    int temp_crit_c = 88;
    std::string patch_schedule = "Tue 03:00";
    bool patch_auto_critical = false;
    bool patch_require_reboot_approval = true;
    std::string watched_services_json = "[]";
    nlohmann::json to_json() const;
};

struct ScheduledJobRecord {
    std::int64_t id = 0;
    std::string name;
    std::int64_t script_id = 0;
    std::string action;
    nlohmann::json params = nlohmann::json::object();
    std::string target_type = "node"; // node | group | client | all
    std::string target_id;
    int interval_minutes = 60;
    bool enabled = true;
    std::int64_t last_run_epoch = 0;
    std::int64_t next_run_epoch = 0;
    std::string last_status;
};

class RmmStore {
public:
    explicit RmmStore(const std::filesystem::path& db_path);
    ~RmmStore() = default;

    RmmStore(const RmmStore&) = delete;
    RmmStore& operator=(const RmmStore&) = delete;

    bool init_schema();

    nlohmann::json get_tenant_tree();
    std::int64_t create_organization(const std::string& name);
    std::int64_t create_client(std::int64_t org_id, const std::string& name,
                               const std::string& contact_email, double sla_target_pct = 99.5);
    std::int64_t create_site(std::int64_t client_id, const std::string& name,
                             const std::string& location = "", const std::string& tz = "UTC");
    std::int64_t create_device_group(std::int64_t site_id, const std::string& name,
                                     std::int64_t policy_id = 1, const std::string& description = "");
    bool assign_node_tenant(const std::string& node_id, std::int64_t org_id,
                            std::int64_t client_id, std::int64_t site_id, std::int64_t group_id,
                            const std::string& tags_json = "[]");
    nlohmann::json get_node_tenant(const std::string& node_id);
    nlohmann::json list_all_node_tenants();
    std::vector<std::string> list_nodes_in_group(std::int64_t group_id);
    std::vector<std::string> list_nodes_in_client(std::int64_t client_id);

    std::optional<RbacUserRecord> get_rbac_user(const std::string& username);
    nlohmann::json list_rbac_users();
    std::int64_t create_rbac_user(const std::string& username, const std::string& role,
                                  const std::string& password_hash, std::int64_t client_scope_id = 0);
    bool update_rbac_user(std::int64_t id, const std::string& role,
                          std::int64_t client_scope_id, bool enabled,
                          const std::string& new_password_hash = "");
    bool delete_rbac_user(std::int64_t id);
    void touch_rbac_login(const std::string& username);

    nlohmann::json list_api_keys();
    std::int64_t create_api_key(const std::string& name, const std::string& key_hash,
                                const std::string& key_prefix, const std::string& role,
                                std::int64_t client_scope_id = 0);
    bool rotate_api_key(std::int64_t id, const std::string& new_key_hash, const std::string& new_prefix);
    bool revoke_api_key(std::int64_t id);
    std::optional<RbacUserRecord> authenticate_api_key(const std::string& key_hash);

    nlohmann::json list_policies();
    std::optional<RmmPolicyRecord> get_policy(std::int64_t id);
    RmmPolicyRecord get_effective_policy_for_node(const std::string& node_id);
    std::int64_t upsert_policy(const RmmPolicyRecord& p);
    bool delete_policy(std::int64_t id);

    bool append_immutable_audit(const std::string& actor, const std::string& actor_role,
                                const std::string& action, const std::string& target_node,
                                const std::string& approver, const std::string& status,
                                const std::string& detail = "");
    nlohmann::json list_immutable_audit(int limit = 100);
    nlohmann::json verify_audit_chain();

    std::int64_t record_event(const std::string& event_type, const std::string& severity,
                              const std::string& node_id, std::int64_t client_id,
                              const std::string& title, const nlohmann::json& details = nlohmann::json::object());
    nlohmann::json list_events(int limit = 100, const std::string& node_id = "", std::int64_t client_scope_id = 0);

    std::int64_t open_or_update_alert(const std::string& rule_key, const std::string& severity,
                                      const std::string& node_id, std::int64_t client_id,
                                      const std::string& title, const std::string& message);
    bool resolve_alert_by_rule(const std::string& rule_key, const std::string& node_id);
    bool update_alert_status(std::int64_t id, const std::string& status, const std::string& actor,
                             std::int64_t client_scope_id = 0);
    nlohmann::json list_alerts(const std::string& status_filter = "", std::int64_t client_scope_id = 0, int limit = 100);

    nlohmann::json list_channels();              // ALWAYS masks secrets (bot_token / webhook_url) for API/UI
    nlohmann::json list_channels_for_delivery(); // Server-internal only (for outbound alert dispatch)
    std::int64_t create_channel(const std::string& name, const std::string& kind,
                                const nlohmann::json& config, const std::string& min_severity = "warn");
    bool set_channel_enabled(std::int64_t id, bool enabled);
    bool delete_channel(std::int64_t id);

    nlohmann::json list_scripts();
    std::int64_t create_script(const std::string& name, const std::string& language,
                               const std::string& content, const std::string& risk,
                               const std::string& description = "");
    bool delete_script(std::int64_t id);
    std::optional<nlohmann::json> get_script(std::int64_t id);

    nlohmann::json list_jobs();
    std::int64_t create_job(const ScheduledJobRecord& job);
    bool toggle_job(std::int64_t id, bool enabled);
    bool delete_job(std::int64_t id);
    std::vector<ScheduledJobRecord> list_due_jobs(std::int64_t now_epoch);
    bool record_job_run(std::int64_t job_id, const std::string& node_id,
                        bool ok, const std::string& output, std::int64_t now_epoch);
    nlohmann::json list_job_runs(int limit = 50);

    nlohmann::json list_tickets(std::int64_t client_scope_id = 0, int limit = 100);
    std::int64_t create_ticket(std::int64_t client_id, const std::string& node_id,
                               const std::string& title, const std::string& description,
                               const std::string& priority, const std::string& created_by,
                               const std::string& external_ref = "");
    bool update_ticket_status(std::int64_t id, const std::string& status, const std::string& assignee = "",
                              std::int64_t client_scope_id = 0);
    bool delete_ticket(std::int64_t id, std::int64_t client_scope_id = 0);
    nlohmann::json list_ticket_comments(std::int64_t ticket_id, std::int64_t client_scope_id = 0);
    std::int64_t add_ticket_comment(std::int64_t ticket_id, const std::string& author,
                                    const std::string& author_role, const std::string& body,
                                    bool internal_note = false, std::int64_t client_scope_id = 0);

    nlohmann::json list_backup_targets(std::int64_t client_scope_id = 0);
    std::optional<nlohmann::json> get_backup_target_for_run(std::int64_t id);
    std::int64_t upsert_backup_target(std::int64_t id, std::int64_t client_id,
                                      const std::string& name, const std::string& provider,
                                      const std::string& endpoint_url, const std::string& bucket,
                                      const std::string& prefix, const std::string& region,
                                      const std::string& access_key, const std::string& secret_key,
                                      int retention_days, bool enabled);
    bool delete_backup_target(std::int64_t id, std::int64_t client_scope_id = 0);
    nlohmann::json list_backup_jobs(std::int64_t client_scope_id = 0);
    std::int64_t upsert_backup_job(std::int64_t id, std::int64_t client_id,
                                   const std::string& node_id, std::int64_t target_id,
                                   const std::string& name, const std::string& source_paths_json,
                                   const std::string& schedule_expr, int retention_count, bool enabled);
    bool delete_backup_job(std::int64_t id, std::int64_t client_scope_id = 0);
    std::int64_t record_backup_run(std::int64_t job_id, const std::string& node_id,
                                   std::int64_t target_id, const std::string& snapshot_id,
                                   const std::string& status, std::uint64_t bytes_backed_up,
                                   int files_count, const std::string& sha256,
                                   const std::string& summary, const std::string& error);
    nlohmann::json list_backup_runs(std::int64_t client_scope_id = 0, int limit = 100);
    nlohmann::json list_psa_integrations();
    nlohmann::json list_psa_integrations_for_sync(); // Server-internal only (decrypts DPAPI/AES-GCM api_token)
    std::int64_t upsert_psa_integration(const std::string& provider, const std::string& base_url,
                                        const std::string& api_token, const std::string& project_key,
                                        bool auto_sync_critical);
    bool delete_psa_integration(std::int64_t id);

    int migrate_plaintext_secrets();
    bool flush_wal_and_vacuum();
    nlohmann::json audit_secret_readability();
    nlohmann::json export_portable_secrets_bundle(const std::string& passphrase);
    nlohmann::json import_portable_secrets_bundle(const nlohmann::json& bundle, const std::string& passphrase);

    struct JobPreApprovalResult {
        bool ok = false;
        std::int64_t id = 0;
        std::string approval_state;
        std::string approver;
        std::string second_approver;
        int min_countdown_sec = 0;
        std::string error;
    };
    JobPreApprovalResult create_job_preapproval(
        std::int64_t job_id,
        const RbacUserRecord& admin_user,
        const std::string& binding_hash,
        const std::string& member_set_hash,
        const std::vector<std::string>& approved_member_nodes,
        const std::string& membership_policy,
        const std::string& approved_risk,
        std::int64_t valid_from_epoch,
        int valid_days = 30,
        int max_runs = 0,
        bool require_dual_approval = false);
    JobPreApprovalResult cosign_job_preapproval(
        std::int64_t preapproval_id,
        const RbacUserRecord& second_admin_user,
        const std::string& live_binding_hash,
        const std::string& live_member_set_hash);
    bool revoke_job_preapproval(std::int64_t preapproval_id, const std::string& actor, const std::string& reason);
    nlohmann::json list_job_preapprovals(std::int64_t job_id = 0);
    JobPreApprovalResult verify_and_consume_job_preapproval(
        std::int64_t job_id,
        const std::string& target_node_id,
        const std::string& target_node_group_policy,
        const std::string& live_binding_hash,
        const std::string& live_member_set_hash,
        std::int64_t now_epoch);

    void append_telemetry_sample(const std::string& node_id, const rmm::TelemetrySample& s);
    std::vector<rmm::TelemetrySample> get_telemetry_history(const std::string& node_id, int limit = 96);

    bool save_node_snapshot(const std::string& node_id, const std::string& kind, const nlohmann::json& payload);
    nlohmann::json get_node_snapshot(const std::string& node_id, const std::string& kind);
    nlohmann::json list_snapshots_by_kind(const std::string& kind);

    void upsert_network_device(const std::string& ip, const std::string& mac,
                               const std::string& hostname, const std::string& discovered_by,
                               const std::string& snmp_descr, const std::string& ports_json);
    nlohmann::json list_network_devices();

    nlohmann::json list_agent_releases();
    std::int64_t register_agent_release(const std::string& version, const std::string& platform,
                                        const std::string& download_url, const std::string& sha256,
                                        const std::string& ed25519_sig_b64, const std::string& notes);
    nlohmann::json list_plugins();
    std::int64_t register_plugin(const std::string& name, const std::string& action,
                                 const std::string& risk, const std::string& command_template,
                                 const std::string& description);
    bool delete_plugin(std::int64_t id);

    nlohmann::json build_client_sla_report(std::int64_t client_id);

    std::int64_t create_pending_power(
        const std::string& node_id,
        const std::string& mode,
        int delay_sec,
        std::int64_t execute_at_epoch,
        const std::string& approver,
        const std::string& actor,
        const std::string& source);
    nlohmann::json list_pending_power(bool active_only = true, std::int64_t client_scope_id = 0, std::int64_t now_epoch = 0);
    std::optional<nlohmann::json> get_pending_power(std::int64_t id);
    bool update_pending_power_status(std::int64_t id, const std::string& status, const std::string& note = "");
    int cancel_pending_power_for_node(const std::string& node_id, const std::string& note = "");
    int reconcile_expired_pending_power(std::int64_t now_epoch);
    int reconcile_node_reconnect_pending_power(const std::string& node_id, std::uint64_t node_uptime_sec, std::int64_t now_epoch);

    int schema_version() const;
    nlohmann::json run_maintenance(int event_retention_days = 30, int telemetry_retention_days = 14);
    nlohmann::json create_backup_snapshot(const std::filesystem::path& dest_dir);
    nlohmann::json list_backups(const std::filesystem::path& dest_dir) const;
    nlohmann::json get_storage_stats() const;

    nlohmann::json list_node_meta(std::int64_t now_epoch = 0);
    nlohmann::json get_node_meta(const std::string& node_id, std::int64_t now_epoch = 0);
    bool upsert_node_meta(const std::string& node_id, const nlohmann::json& fields);
    bool set_node_maintenance(const std::string& node_id, std::int64_t until_epoch, const std::string& reason);
    bool is_node_in_maintenance(const std::string& node_id, std::int64_t now_epoch = 0);

    nlohmann::json list_docs(std::int64_t org_id_filter = -1);
    std::int64_t upsert_doc(std::int64_t id, std::int64_t org_id, const std::string& kind,
                            const std::string& title, const std::string& category,
                            const std::string& content_md, const std::string& checklist_json,
                            const std::string& updated_by);
    bool delete_doc(std::int64_t id);

    nlohmann::json list_vault_items(std::int64_t reveal_id = 0, std::int64_t now_epoch = 0);
    std::int64_t upsert_vault_item(std::int64_t id, std::int64_t org_id, const std::string& node_id,
                                   const std::string& title, const std::string& username,
                                   const std::string& plaintext_secret, const std::string& plaintext_totp_secret,
                                   const std::string& notes, const std::string& updated_by);
    bool delete_vault_item(std::int64_t id);

    nlohmann::json get_fleet_inventory_summary();

    nlohmann::json list_patch_approvals(std::int64_t policy_id = 0);
    std::int64_t upsert_patch_approval(std::int64_t policy_id, const std::string& kb_or_pkg,
                                       const std::string& kind, const std::string& manager,
                                       const std::string& decision, const std::string& defer_until,
                                       const std::string& decided_by);
    nlohmann::json list_maintenance_windows(std::int64_t policy_id = 0);
    std::int64_t upsert_maintenance_window(std::int64_t id, std::int64_t policy_id, const std::string& name,
                                           int day_of_week_mask, const std::string& start_hhmm,
                                           int duration_min, bool allow_reboot, bool enabled);
    bool delete_maintenance_window(std::int64_t id);
    bool is_policy_in_maintenance_window(std::int64_t policy_id, int utc_wday, int utc_hour, int utc_min);

    nlohmann::json list_report_schedules(std::int64_t client_scope_id = 0);
    std::int64_t upsert_report_schedule(std::int64_t id, const std::string& name,
                                        std::int64_t client_id, std::int64_t org_id,
                                        const std::string& tpl, const std::string& format,
                                        const std::string& cron_expr, std::int64_t channel_id,
                                        bool enabled, const std::string& created_by);
    bool delete_report_schedule(std::int64_t id, std::int64_t client_scope_id = 0);
    void record_report_run(std::int64_t schedule_id, std::int64_t client_id,
                           const std::string& status, const std::string& summary_json,
                           const std::string& error);
    nlohmann::json list_report_runs(std::int64_t client_scope_id = 0, int limit = 50);

    std::int64_t record_alert_triage(std::int64_t alert_id, const std::string& node_id,
                                     std::int64_t client_id, const std::string& status,
                                     const std::string& diag_summary_json, const std::string& root_cause,
                                     const std::string& proposed_action_id, const std::string& model_used,
                                     const std::string& error);
    nlohmann::json list_alert_triage(std::int64_t alert_id, std::int64_t client_scope_id = 0);

    nlohmann::json get_rbac_user_mfa(const std::string& username);
    bool set_rbac_user_mfa(const std::string& username, bool enabled,
                           const std::string& secret_enc, const std::string& recovery_codes_json);
    bool update_rbac_user_totp_last_step(const std::string& username, std::int64_t step);
    nlohmann::json get_oidc_config(bool include_secret = false);
    bool save_oidc_config(const nlohmann::json& cfg);

private:
    bool exec_sql(const char* sql);
    std::filesystem::path db_path_;
    SqlitePtr db_;
    mutable std::mutex mutex_;
};

} // namespace mass::storage
