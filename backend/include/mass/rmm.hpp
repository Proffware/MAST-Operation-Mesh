#pragma once

#include <cstdint>
#include <functional>
#include <nlohmann/json.hpp>
#include <optional>
#include <string>
#include <vector>

namespace mass::rmm {

enum class ToolRisk {
    ReadOnly = 0,
    Mutating = 1,
    Destructive = 2
};

enum class RbacRole {
    ClientPortal = 0,
    ReadOnly = 1,
    Technician = 2,
    Admin = 3
};

struct ToolSpec {
    std::string action;
    ToolRisk risk = ToolRisk::Mutating;
    bool reversible = false;
    int timeout_sec = 60;
    RbacRole min_role = RbacRole::Technician;
    std::string category = "general";
    std::string summary;
};

struct TelemetrySample {
    std::int64_t timestamp_epoch = 0;
    double cpu_pct = 0.0;
    double ram_pct = 0.0;
    double disk_pct = 0.0;
    double gpu_temp_c = 0.0;
    double cpu_temp_c = 0.0;
};

struct PredictiveHealthReport {
    bool sufficient_data = false;
    std::string status = "collecting_data"; // "collecting_data" | "ready"
    int health_score = -1; // 0..100 when sufficient_data==true, -1 (N/A) otherwise
    double disk_daily_growth_pct = 0.0;
    int days_until_disk_full = -1; // -1 = stable/not filling
    double ram_slope_pct_per_hour = 0.0;
    bool cpu_anomaly = false;
    bool thermal_risk = false;
    std::vector<std::string> findings;
    nlohmann::json to_json() const;
};

struct ImportedRmmDevice {
    std::string source_rmm;
    std::string organization;
    std::string client;
    std::string site;
    std::string group_name;
    std::string hostname;
    std::string ip;
    std::string mac_address;
    std::string platform;
    std::string role;
};

struct ComplianceResult {
    std::string framework; // "KVKK" | "ISO27001" | "SOC2"
    int score = 0;         // 0..100
    int passed = 0;
    int total = 0;
    nlohmann::json controls = nlohmann::json::array();
    nlohmann::json to_json() const;
};

// Tool registry & policy engine helpers
struct ReadOnlyCommandSpec {
    bool allowed = false;
    std::vector<std::string> argv;          // shell-free executable + arguments (never passed to cmd/bash/powershell)
    int max_timeout_sec = 15;               // hard execution timeout cap for auto-read-only commands
    std::size_t max_output_bytes = 65536;   // hard 64 KiB stdout/stderr cap for auto-read-only commands
    std::string reject_reason;
};

const std::vector<ToolSpec>& all_tool_specs();
ToolSpec get_tool_spec(const std::string& action, const nlohmann::json& params = nlohmann::json::object());
std::string tool_risk_to_string(ToolRisk risk);
bool is_tool_read_only(const std::string& action, const nlohmann::json& params = nlohmann::json::object());
bool is_tool_destructive(const std::string& action, const nlohmann::json& params = nlohmann::json::object());
ReadOnlyCommandSpec parse_read_only_allowlisted_command(const std::string& command);
bool command_is_read_only_allowlisted(const std::string& command);
std::string truncate_command_output(const std::string& raw, std::size_t max_bytes = 65536);
bool policy_requires_approval(const std::string& policy_mode, const std::string& action,
                              const nlohmann::json& params = nlohmann::json::object());

// Stage 1 — Unbypassable Central Policy Gate, Approval Verification & Prompt-Injection Defense
enum class PolicyDecision {
    Allow = 0,
    AllowWithCountdown = 1,
    PendingApproval = 2,
    Denied = 3
};

std::string policy_decision_to_string(PolicyDecision d);

struct PolicyVerdict {
    PolicyDecision decision = PolicyDecision::Denied;
    std::string effective_policy = "strict";
    ToolRisk risk = ToolRisk::Mutating;
    int countdown_sec = 0; // >= 15 for destructive actions in autonomous mode
    bool untrusted_origin = false;
    std::string reason;
    nlohmann::json effective_params = nlohmann::json::object();
    nlohmann::json to_json() const;
};

// Server-side strictest-wins policy resolution: strict > hybrid > autonomous.
// Client/caller can NEVER loosen node_group_policy.
// Autonomous is ONLY permitted when actor_role == "admin" AND node_group_policy == "autonomous".
std::string resolve_effective_policy(const std::string& node_group_policy,
                                     const std::string& requested_mode,
                                     const std::string& actor_role = "technician");

// Detects destructive commands/scripts (shutdown, reboot, deletion, disk wipe, etc.)
bool command_is_destructive(const std::string& command_text);

// Canonical SHA-256 hash binding an approval strictly to (node_id, action, params).
std::string compute_action_params_hash(const std::string& node_id,
                                       const std::string& action,
                                       const nlohmann::json& params);

// Strips Markdown/HTML exfiltration vectors (external images, raw <img/<script/<iframe, javascript: links)
std::string sanitize_ai_markdown_exfiltration(const std::string& markdown);

// Single-use, parameter-hash-bound, expirable approval token record
struct ApprovalRecord {
    std::string action_id;
    std::string node_id;
    std::string action;
    std::string params_hash;
    std::int64_t created_at_epoch = 0;
    std::int64_t expires_at_epoch = 0;
    bool consumed = false;
};

struct ApprovalCheckResult {
    bool valid = false;
    std::string error;
};

ApprovalCheckResult verify_and_consume_approval(
    ApprovalRecord& record,
    const std::string& node_id,
    const std::string& action,
    const nlohmann::json& params,
    const std::string& approver_role,
    std::int64_t now_epoch);

// Single authoritative policy gate evaluated before EVERY action execution.
PolicyVerdict enforce_policy(
    const std::string& node,
    const std::string& action,
    const nlohmann::json& params,
    const std::string& actor,
    const std::string& source,
    const std::string& actor_role = "technician",
    const std::string& node_group_policy = "hybrid",
    const std::string& requested_mode = "hybrid",
    const std::string& approver = "",
    bool untrusted_origin = false);

// Strong password policy (>=12 chars, <=128 chars, at least 1 ASCII letter + 1 digit).
bool validate_strong_password(const std::string& password, std::string& error_out);

// Compile-time unbypassable execution gate:
// `execute_action_unchecked_` is strictly PRIVATE; callers can ONLY enter through `execute_action(...)`.
template <typename ExecResult>
class ActionExecutionGate {
public:
    struct Request {
        std::string action_id;
        std::string node_id;
        std::string action;
        nlohmann::json params = nlohmann::json::object();
        std::string actor = "unknown";
        std::string actor_role = "readonly";
        std::string source = "direct_api"; // chat | chat_react | scheduler | direct_api | action_cache | script | console | files | desktop | plugin | approved
        std::string node_group_policy = "hybrid";
        std::string requested_mode = "hybrid";
        std::string approver;              // non-empty ONLY when authorized by verified ApprovalRecord
        bool untrusted_origin = false;     // true when triggered after observing untrusted tool output
        std::string description;
    };

    struct Outcome {
        PolicyVerdict verdict;
        bool executed = false;
        std::string pending_action_id;
        ExecResult exec_result{};
    };

    using UncheckedFn = std::function<ExecResult(
        const std::string& action_id,
        const std::string& node_id,
        const std::string& action,
        const nlohmann::json& effective_params)>;
    using PendingQueueFn = std::function<std::string(const Request&, const PolicyVerdict&)>;
    using AuditFn = std::function<void(const Request&, const PolicyVerdict&, const std::string& status, const std::string& detail)>;

    ActionExecutionGate(UncheckedFn unchecked_fn, PendingQueueFn queue_fn, AuditFn audit_fn)
        : unchecked_fn_(std::move(unchecked_fn)),
          queue_fn_(std::move(queue_fn)),
          audit_fn_(std::move(audit_fn)) {}

    ActionExecutionGate(const ActionExecutionGate&) = delete;
    ActionExecutionGate& operator=(const ActionExecutionGate&) = delete;

    // Single public entry point: ALWAYS enforces policy, audits denied/pending/executed outcomes,
    // and only invokes private `execute_action_unchecked_` on Allow / AllowWithCountdown.
    Outcome execute_action(const Request& req) {
        Outcome out;
        out.verdict = enforce_policy(
            req.node_id,
            req.action,
            req.params,
            req.actor,
            req.source,
            req.actor_role,
            req.node_group_policy,
            req.requested_mode,
            req.approver,
            req.untrusted_origin);

        if (out.verdict.decision == PolicyDecision::Denied) {
            if (audit_fn_) {
                audit_fn_(req, out.verdict, "denied", "source=" + req.source + " | " + out.verdict.reason);
            }
            return out;
        }
        if (out.verdict.decision == PolicyDecision::PendingApproval) {
            if (queue_fn_) {
                out.pending_action_id = queue_fn_(req, out.verdict);
            }
            if (audit_fn_) {
                audit_fn_(req, out.verdict, "pending_approval",
                          "source=" + req.source + " | pending_id=" + out.pending_action_id + " | " + out.verdict.reason);
            }
            return out;
        }
        out.executed = true;
        out.exec_result = execute_action_unchecked_(req.action_id, req.node_id, req.action, out.verdict.effective_params);
        if (audit_fn_) {
            std::string det = "source=" + req.source + " | policy=" + out.verdict.effective_policy;
            if (out.verdict.countdown_sec > 0) {
                det += " | countdown_sec=" + std::to_string(out.verdict.countdown_sec);
            }
            audit_fn_(req, out.verdict, "executed", det);
        }
        return out;
    }

private:
    ExecResult execute_action_unchecked_(
        const std::string& action_id,
        const std::string& node_id,
        const std::string& action,
        const nlohmann::json& effective_params) {
        return unchecked_fn_(action_id, node_id, action, effective_params);
    }

    UncheckedFn unchecked_fn_;
    PendingQueueFn queue_fn_;
    AuditFn audit_fn_;
};

// RBAC helpers
std::optional<RbacRole> parse_rbac_role(const std::string& role_str);
std::string rbac_role_to_string(RbacRole role);
bool role_can_execute_action(RbacRole role, const std::string& action,
                             const nlohmann::json& params = nlohmann::json::object());
bool role_has_capability(RbacRole role, const std::string& capability);

// Append-only tamper-evident audit hash chain
std::string compute_audit_chain_hash(
    std::int64_t seq_id,
    const std::string& created_at,
    const std::string& actor,
    const std::string& actor_role,
    const std::string& action,
    const std::string& target_node,
    const std::string& approver,
    const std::string& status,
    const std::string& prev_hash);

// Predictive maintenance & anomaly detection
PredictiveHealthReport evaluate_predictive_health(
    const std::vector<TelemetrySample>& samples,
    double current_disk_pct,
    double current_ram_pct,
    double current_cpu_temp_c,
    double current_gpu_temp_c,
    bool smart_healthy = true);

// Compliance evaluation (KVKK, ISO 27001, SOC 2) from collected host + master evidence
nlohmann::json evaluate_compliance_frameworks(const nlohmann::json& evidence);

// Competitor RMM CSV/JSON device inventory parser (NinjaOne, Atera, Datto, ConnectWise, N-able)
std::vector<ImportedRmmDevice> parse_competitor_rmm_export(
    const std::string& raw_payload,
    const std::string& source_hint = "auto");

// Zero-dependency SNMP v2c BER codec for network device monitoring
bool parse_snmp_oid(const std::string& oid_str, std::vector<std::uint32_t>& out_arcs);
std::vector<std::uint8_t> encode_snmp_v2c_get(
    const std::string& community,
    std::int32_t request_id,
    const std::string& oid_str);
struct SnmpDecodedValue {
    bool ok = false;
    std::int32_t request_id = 0;
    std::int32_t error_status = 0;
    std::string oid;
    std::string type;
    std::string value;
    std::string error;
};
SnmpDecodedValue decode_snmp_v2c_response(const std::vector<std::uint8_t>& packet);

// Stage 4 + DPAPI DR Plan: Secret protection at rest + cross-machine portable backup (bkp_v1:)
bool is_secret_protected(const std::string& stored);
std::string protect_secret(const std::string& plaintext);
std::optional<std::string> unprotect_secret(const std::string& stored);

struct SecretUnprotectResult {
    bool ok = false;
    bool requires_reentry = false;
    std::string plaintext;
    std::string error;
};
SecretUnprotectResult unprotect_secret_checked(const std::string& stored);

std::string export_portable_secret_bkp_v1(
    const std::string& plaintext,
    const std::string& passphrase,
    const std::string& aad);
std::optional<std::string> restore_portable_secret_bkp_v1(
    const std::string& bkp_blob,
    const std::string& passphrase,
    const std::string& aad);

// Scheduled Job Pre-Approval (Rev 3): canonical node-set hash & binding hash
std::string compute_member_set_hash(const std::vector<std::string>& node_ids);
std::string compute_job_preapproval_binding_hash(
    std::int64_t job_id,
    const std::string& target_type,
    const std::string& target_id,
    const std::string& member_set_hash,
    const std::string& membership_policy,
    const std::string& resolved_action,
    const nlohmann::json& resolved_params,
    std::int64_t script_id,
    const std::string& script_content,
    const std::string& risk_str,
    int interval_minutes);

// Stage 4: Outbound URL SSRF protection (blocks loopback, RFC1918, link-local/metadata, non-HTTPS)
struct UrlValidationResult {
    bool allowed = false;
    std::string error;
    std::string scheme;
    std::string host;
    int port = 0;
    std::string path;
};
UrlValidationResult validate_outbound_url(
    const std::string& url,
    bool allow_local_http = false,
    bool resolve_dns = true);

// Stage 4 + P0 Hardening: Fail-closed signed agent update manifest V7.1 & SemVer anti-downgrade
int compare_semver(const std::string& a, const std::string& b);
std::string current_agent_platform();
std::string current_agent_arch();
std::string current_agent_version();

struct AgentUpdateManifestV71 {
    std::string product_id = "mast-operation-mesh";
    std::string version;
    std::string platform;
    std::string arch;
    std::string sha256;
    std::string expires_at; // ISO-8601 UTC: YYYY-MM-DDTHH:MM:SSZ
    std::string ed25519_sig_b64;
    std::string download_url;
};

std::string build_agent_update_manifest_v71(
    const std::string& product_id,
    const std::string& version,
    const std::string& platform,
    const std::string& arch,
    const std::string& sha256_hex,
    const std::string& expires_at);

struct AgentUpdateVerifyResult {
    bool ok = false;
    std::string error;
};

// V7.1 canonical manifest verifier binding product_id, version, platform, arch, sha256, and expiry (<=180d).
// Caller MUST supply pinned_public_key_pem from a node-local trust anchor (NEVER from RPC params).
AgentUpdateVerifyResult verify_agent_update_manifest_v71(
    const AgentUpdateManifestV71& manifest,
    const std::string& pinned_public_key_pem,
    const std::string& pinned_current_version,
    const std::string& pinned_platform,
    const std::string& pinned_arch,
    std::int64_t now_epoch = 0,
    bool resolve_dns = false);

AgentUpdateVerifyResult verify_agent_update_manifest(
    const std::string& current_version,
    const std::string& target_version,
    const std::string& sha256_expected,
    const std::string& ed25519_sig_b64,
    const std::string& signing_public_key_pem,
    const std::string& download_url = "",
    bool resolve_dns = false);

// Stage 5: Alert routing, quiet hours, and patch maintenance window helpers
bool severity_meets_minimum(const std::string& event_sev, const std::string& min_sev);
bool is_in_quiet_hours(int utc_hour, int quiet_start, int quiet_end);
bool matches_patch_schedule(const std::string& schedule, int utc_wday, int utc_hour);

// Stage 7: Sensitive data masking for operational logs (API keys, Bearer tokens, passwords, bot tokens)
std::string mask_sensitive_log_text(const std::string& input);

// Native SMTP / SMTPS / STARTTLS email notification client (OpenSSL, zero external deps)
struct SmtpConfig {
    std::string host;
    int port = 587;
    std::string tls_mode = "starttls"; // "starttls" | "smtps" | "none"
    std::string username;
    std::string password;
    std::string from_addr;
    std::vector<std::string> to_addrs;
    bool allow_private_relay = false;
};

struct SmtpValidationResult {
    bool ok = false;
    std::string error;
    SmtpConfig normalized;
};

std::string sanitize_smtp_header(const std::string& input);
SmtpValidationResult validate_smtp_config(const nlohmann::json& cfg, bool resolve_dns = false);
std::pair<bool, std::string> send_smtp_email(
    const SmtpConfig& cfg,
    const std::string& subject,
    const std::string& body_text);

// RFC 6238 TOTP (HMAC-SHA1) helper for Documentation Credential Vault
std::optional<std::string> generate_totp_sha1(
    const std::string& base32_secret,
    std::int64_t now_epoch = 0,
    int step_sec = 30,
    int digits = 6);

} // namespace mass::rmm
