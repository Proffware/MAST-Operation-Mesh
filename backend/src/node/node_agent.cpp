#include "mass/auth.hpp"
#include "mass/crypto.hpp"
#include "mass/master_server.hpp"
#include "mass/node_config.hpp"
#include "mass/pc_control.hpp"
#include "mass/remote_desktop.hpp"
#include "mass/rmm.hpp"
#include "mass/shell_session.hpp"
#include "mass/ssa.hpp"
#include "mass/tunnel_client.hpp"
#include "mass/tunnel_protocol.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <httplib.h>
#include <iostream>
#include <memory>
#include <nlohmann/json.hpp>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <span>
#include <thread>

#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace mass::node {

namespace {
thread_local std::string g_tunnel_verified_cn;

struct TunnelCnGuard {
    explicit TunnelCnGuard(const std::string& cn) { g_tunnel_verified_cn = cn; }
    ~TunnelCnGuard() { g_tunnel_verified_cn.clear(); }
    TunnelCnGuard(const TunnelCnGuard&) = delete;
    TunnelCnGuard& operator=(const TunnelCnGuard&) = delete;
};

std::pair<std::string, int> parse_relay_host_port(const std::string& ep, int default_port) {
    std::string s = ep;
    const auto scheme = s.find("://");
    if (scheme != std::string::npos) s = s.substr(scheme + 3);
    const auto slash = s.find('/');
    if (slash != std::string::npos) s.resize(slash);
    const auto colon = s.rfind(':');
    if (colon != std::string::npos) {
        try {
            return {s.substr(0, colon), std::clamp(std::stoi(s.substr(colon + 1)), 1, 65535)};
        } catch (...) {}
    }
    return {s, default_port};
}
} // namespace

master::NodeTelemetrySnapshot collect_local_telemetry(
    const std::string& node_id,
    const std::string& role,
    const std::string& advertised_ip);

int run_node_daemon(const NodeConfig& cfg) {
    if (!cfg.ai_endpoints.empty()) {
        ssa::set_custom_ai_endpoints(cfg.ai_endpoints);
    }
    if (!cfg.allowed_roots.empty()) {
        set_allowed_roots(cfg.allowed_roots);
    }
    if (!cfg.shell_allowlist.empty()) {
        set_shell_allowlist(cfg.shell_allowlist, cfg.allow_unsafe_shell_interpreters);
    }
    ShellSession shell_session;
    if (!cfg.shell_allowlist.empty()) {
        shell_session.set_shell_allowlist(cfg.shell_allowlist, cfg.allow_unsafe_shell_interpreters);
    }

    auto read_pem_opt = [](const std::string& p) -> std::string {
        if (p.empty()) return {};
        std::ifstream ifs(p, std::ios::binary);
        if (!ifs.is_open()) return {};
        std::ostringstream ss;
        ss << ifs.rdbuf();
        return ss.str();
    };

    std::mutex signer_keys_mu;
    const std::string file_phone_pub = read_pem_opt(cfg.pinned_phone_pubkey_path);
    const std::string file_ide_pub   = read_pem_opt(cfg.pinned_ide_pubkey_path);
    std::string trusted_phone_pub = file_phone_pub;
    std::string trusted_ide_pub   = file_ide_pub;
    std::string trusted_webui_pub;
    auth::UsedNonceCache origin_replay_guard(std::chrono::seconds{120}, 4096);

    auto sync_signers_from_master = [&](const std::string& resp_body) {
        const auto rj = nlohmann::json::parse(resp_body, nullptr, false);
        if (!rj.is_object()) return;
        std::lock_guard<std::mutex> lk(signer_keys_mu);
        if (file_phone_pub.empty()) {
            trusted_phone_pub = rj.value("paired_device_pubkey_pem", "");
        }
        if (file_ide_pub.empty()) {
            trusted_ide_pub = rj.value("ide_pubkey_pem", "");
        }
        if (rj.contains("webui_pubkey_pem") && rj["webui_pubkey_pem"].is_string()) {
            const std::string wp = rj["webui_pubkey_pem"].get<std::string>();
            if (!wp.empty() && crypto::is_valid_ecdsa_p256_public_key_pem(wp)) {
                trusted_webui_pub = wp;
            }
        }
    };

    auto require_controller_cn = [&](const httplib::Request& req, httplib::Response& res) -> bool {
        const std::string peer_cn = req.ssl ? crypto::extract_peer_cert_cn(req.ssl) : g_tunnel_verified_cn;
        if (peer_cn.empty()) {
            res.status = 403;
            res.set_content(R"({"ok":false,"error":"Missing client certificate Common Name"})", "application/json");
            return false;
        }
        const bool ok = std::find(
            cfg.allowed_controller_cns.begin(), cfg.allowed_controller_cns.end(), peer_cn) !=
            cfg.allowed_controller_cns.end();
        if (!ok) {
            res.status = 403;
            res.set_content(nlohmann::json({{"ok", false}, {"error", "Unauthorized controller CN: " + peer_cn}}).dump(), "application/json");
            return false;
        }
        return true;
    };

    auto verify_origin_cmd_sig = [&](const httplib::Request& req,
                                     httplib::Response& res,
                                     const std::string& action_name,
                                     const std::string& expected_cmd,
                                     const nlohmann::json& expected_params,
                                     bool force_require) -> bool {
        const std::string origin_nonce = req.get_header_value("X-MASS-Origin-Nonce");
        const std::string origin_sig   = req.get_header_value("X-MASS-Origin-Signature");
        const std::string cmd_sig      = req.get_header_value("X-MASS-Cmd-Signature");
        const bool has_any_sig = !origin_sig.empty() || !cmd_sig.empty();
        if (!has_any_sig) {
            if (!force_require) return true;
            res.status = 401;
            res.set_content(R"({"ok":false,"error":"Origin ECDSA P-256 signature is required by agent"})", "application/json");
            return false;
        }
        const std::string actor = req.get_header_value("X-MASS-Origin-Actor");
        std::string pub_pem;
        {
            std::lock_guard<std::mutex> lk(signer_keys_mu);
            if (actor == "ide") pub_pem = trusted_ide_pub;
            else if (actor == "webui") pub_pem = trusted_webui_pub;
            else pub_pem = trusted_phone_pub;
        }
        if (pub_pem.empty()) {
            res.status = 401;
            res.set_content(R"({"ok":false,"error":"No trusted signer public key registered on agent"})", "application/json");
            return false;
        }
        if (origin_nonce.empty()) {
            res.status = 401;
            res.set_content(R"({"ok":false,"error":"Missing origin nonce"})", "application/json");
            return false;
        }

        if (!cmd_sig.empty()) {
            auto sig_bytes = crypto::base64_decode(cmd_sig);
            const std::string payload = "CMD\n" + cfg.node_id + "\n" + expected_cmd + "\n" + origin_nonce;
            const std::span<const uint8_t> sp(reinterpret_cast<const uint8_t*>(payload.data()), payload.size());
            if (!sig_bytes || !crypto::verify_ecdsa_p256(pub_pem, sp, *sig_bytes)) {
                res.status = 401;
                res.set_content(R"({"ok":false,"error":"Agent X-MASS-Cmd-Signature verification failed"})", "application/json");
                return false;
            }
            if (!origin_replay_guard.mark_if_unused(origin_nonce)) {
                res.status = 401;
                res.set_content(R"({"ok":false,"error":"Replayed origin nonce"})", "application/json");
                return false;
            }
            return true;
        }

        const std::string omethod = req.get_header_value("X-MASS-Origin-Method");
        const std::string opath   = req.get_header_value("X-MASS-Origin-Path");
        const std::string obody64 = req.get_header_value("X-MASS-Origin-Body-B64");
        auto obody_bytes = crypto::base64_decode(obody64);
        auto osig_bytes  = crypto::base64_decode(origin_sig);
        if (!obody_bytes || !osig_bytes || omethod.empty() || opath.empty()) {
            res.status = 401;
            res.set_content(R"({"ok":false,"error":"Incomplete X-MASS-Origin-* authority headers"})", "application/json");
            return false;
        }
        const std::string obody_str(obody_bytes->begin(), obody_bytes->end());
        const std::string canonical = omethod + "\n" + opath + "\n" + origin_nonce + "\n" + crypto::sha256_hex(obody_str);
        const std::span<const uint8_t> cspan(reinterpret_cast<const uint8_t*>(canonical.data()), canonical.size());
        if (!crypto::verify_ecdsa_p256(pub_pem, cspan, *osig_bytes)) {
            res.status = 401;
            res.set_content(R"({"ok":false,"error":"Agent ECDSA P-256 origin signature verification failed"})", "application/json");
            return false;
        }
        if (!origin_replay_guard.mark_if_unused(origin_nonce)) {
            res.status = 401;
            res.set_content(R"({"ok":false,"error":"Replayed origin nonce"})", "application/json");
            return false;
        }

        const auto oj = nlohmann::json::parse(obody_str, nullptr, false);
        if (!oj.is_object()) {
            res.status = 401;
            res.set_content(R"({"ok":false,"error":"Signed origin payload must be a JSON object"})", "application/json");
            return false;
        }
        if (action_name == "shell.exec") {
            const bool phone_ok =
                (actor != "ide" && opath == "/v1/console/exec" && oj.value("command", "") == expected_cmd);
            const bool ide_ok =
                (actor == "ide" && opath == "/internal/nodes/action" &&
                 oj.value("action", "") == "shell.exec" &&
                 oj.value("params", nlohmann::json::object()).value("command", "") == expected_cmd);
            if (!phone_ok && !ide_ok) {
                res.status = 401;
                res.set_content(R"({"ok":false,"error":"Signed origin payload does not authorize shell.exec"})", "application/json");
                return false;
            }
        } else {
            const bool ide_ok =
                (actor == "ide" && opath == "/internal/nodes/action" &&
                 oj.value("action", "") == action_name &&
                 oj.value("params", nlohmann::json::object()) == expected_params);
            const bool power_ok =
                (actor != "ide" && opath == "/v1/nodes/power" && action_name == "power.control" &&
                 oj.value("mode", "") == expected_params.value("mode", ""));
            const bool ssa_ok =
                (actor != "ide" && opath == "/v1/ssa/approve" && !oj.value("action_id", "").empty());
            const bool files_del_ok =
                (actor != "ide" && opath == "/v1/files/delete" && action_name == "files.delete" &&
                 oj.value("path", "") == expected_params.value("path", ""));
            if (!ide_ok && !power_ok && !ssa_ok && !files_del_ok) {
                res.status = 401;
                res.set_content(R"({"ok":false,"error":"Signed origin payload does not authorize requested action"})", "application/json");
                return false;
            }
        }
        return true;
    };

    httplib::SSLServer node_svr(cfg.cert_path.c_str(), cfg.key_path.c_str(), cfg.ca_cert_path.c_str());
#ifndef MASS_VERSION_TAG
#define MASS_VERSION_TAG "V6.0.0"
#endif

    if (!node_svr.is_valid()) {
        std::cerr << "[MASS Node " MASS_VERSION_TAG "] Failed to start mTLS listener. Check certs:\n"
                  << "  cert=" << cfg.cert_path << " key=" << cfg.key_path << " ca=" << cfg.ca_cert_path << "\n";
        ERR_print_errors_fp(stderr);
        return 1;
    }
    node_svr.set_payload_max_length(8 * 1024 * 1024);
    node_svr.new_task_queue = [] { return new httplib::ThreadPool(16); };
    node_svr.set_read_timeout(620, 0);
    node_svr.set_write_timeout(620, 0);
    if (SSL_CTX* ctx = node_svr.ssl_context()) {
        SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
    }

    node_svr.set_keep_alive_max_count(10000);
    node_svr.set_keep_alive_timeout(30);

    using RpcHandler = std::function<void(const httplib::Request&, httplib::Response&)>;
    std::unordered_map<std::string, RpcHandler> rpc_routes;
    auto reg_post = [&](const std::string& path, RpcHandler fn) {
        rpc_routes["POST " + path] = fn;
        node_svr.Post(path, std::move(fn));
    };
    auto reg_get = [&](const std::string& path, RpcHandler fn) {
        rpc_routes["GET " + path] = fn;
        node_svr.Get(path, std::move(fn));
    };

    reg_post("/node/exec", [&](const httplib::Request& req, httplib::Response& res) {
        if (!require_controller_cn(req, res)) return;
        nlohmann::json body;
        try {
            body = nlohmann::json::parse(req.body);
        } catch (...) {
            res.status = 400;
            res.set_content(R"({"error":"Invalid JSON"})", "application/json");
            return;
        }
        const std::string cmd = body.value("command", "");
        if (!verify_origin_cmd_sig(req, res, "shell.exec", cmd, nlohmann::json::object(), cfg.require_cmd_sig)) {
            return;
        }

        std::optional<std::string> sudo_pw;
        if (body.contains("sudo_password") && body["sudo_password"].is_string()) {
            sudo_pw = body["sudo_password"].get<std::string>();
        }
        struct OptStrScrubber {
            std::optional<std::string>& s;
            ~OptStrScrubber() {
                if (s.has_value()) crypto::secure_zero_string(*s);
            }
        } sudo_scrub{sudo_pw};

        const auto exec_res = shell_session.execute(cmd, sudo_pw);
        if (sudo_pw.has_value()) crypto::secure_zero_string(*sudo_pw);
        if (!exec_res.ok) {
            res.status = 400;
            res.set_content(nlohmann::json({{"error", exec_res.error}}).dump(), "application/json");
            return;
        }
        if (exec_res.requires_password) {
            res.status = 200;
            res.set_content(nlohmann::json({
                {"requires_password", true},
                {"prompt", exec_res.prompt},
                {"cwd", exec_res.cwd}
            }).dump(), "application/json");
            return;
        }

        res.status = 200;
        res.set_content(nlohmann::json({
            {"requires_password", false},
            {"exit_code", exec_res.exit_code},
            {"cwd", exec_res.cwd},
            {"output", exec_res.output}
        }).dump(), "application/json");
    });

    reg_post("/node/action", [&](const httplib::Request& req, httplib::Response& res) {
        if (!require_controller_cn(req, res)) return;
        nlohmann::json body;
        try {
            body = nlohmann::json::parse(req.body);
        } catch (...) {
            ActionResult err;
            err.invalid_request = true;
            err.ok = false;
            err.exit_code = -1;
            err.platform = current_platform_name();
            err.summary = "Invalid JSON request body";
            err.error = "Invalid JSON";
            res.status = 400;
            res.set_content(action_result_to_json(err).dump(), "application/json");
            return;
        }
        const std::string act_name = body.value("action", "");
        const nlohmann::json act_params =
            (body.contains("params") && body["params"].is_object()) ? body["params"] : nlohmann::json::object();
        const auto tool_spec = rmm::get_tool_spec(act_name, act_params);
        const bool is_privileged_action = (tool_spec.risk != rmm::ToolRisk::ReadOnly);
        if (!verify_origin_cmd_sig(
                req,
                res,
                act_name,
                act_params.value("command", act_name),
                act_params,
                cfg.require_cmd_sig && is_privileged_action)) {
            return;
        }
        try {
            const ActionResult action_res = dispatch_action(body);
            const nlohmann::json payload = action_result_to_json(action_res);
            res.status = action_res.invalid_request ? 400 : 200;
            res.set_content(payload.dump(), "application/json");
        } catch (const std::exception& ex) {
            ActionResult err;
            err.invalid_request = false;
            err.ok = false;
            err.exit_code = -1;
            if (body.is_object() && body.contains("action") && body["action"].is_string()) {
                err.action = body["action"].get<std::string>();
            }
            err.platform = current_platform_name();
            err.summary = "Internal action execution error";
            err.error = ex.what();
            res.status = 500;
            res.set_content(
                action_result_to_json(err).dump(-1, ' ', false, nlohmann::json::error_handler_t::replace),
                "application/json");
        } catch (...) {
            ActionResult err;
            err.invalid_request = false;
            err.ok = false;
            err.exit_code = -1;
            if (body.is_object() && body.contains("action") && body["action"].is_string()) {
                err.action = body["action"].get<std::string>();
            }
            err.platform = current_platform_name();
            err.summary = "Internal action execution error";
            err.error = "Unknown internal error";
            res.status = 500;
            res.set_content(
                action_result_to_json(err).dump(-1, ' ', false, nlohmann::json::error_handler_t::replace),
                "application/json");
        }
    });

    reg_post("/node/sync-signers", [&](const httplib::Request& req, httplib::Response& res) {
        if (!require_controller_cn(req, res)) return;
        nlohmann::json body;
        try {
            body = nlohmann::json::parse(req.body);
        } catch (...) {
            res.status = 400;
            res.set_content(R"({"ok":false,"error":"Invalid JSON"})", "application/json");
            return;
        }
        if (!body.is_object()) {
            res.status = 400;
            res.set_content(R"({"ok":false,"error":"Expected JSON object"})", "application/json");
            return;
        }
        std::lock_guard<std::mutex> lk(signer_keys_mu);
        if (file_phone_pub.empty() && body.contains("paired_device_pubkey_pem") &&
            body["paired_device_pubkey_pem"].is_string()) {
            const std::string val = body["paired_device_pubkey_pem"].get<std::string>();
            if (val.empty() || crypto::is_valid_ecdsa_p256_public_key_pem(val)) {
                trusted_phone_pub = val;
            }
        }
        if (file_ide_pub.empty() && body.contains("ide_pubkey_pem") &&
            body["ide_pubkey_pem"].is_string()) {
            const std::string val = body["ide_pubkey_pem"].get<std::string>();
            if (val.empty() || crypto::is_valid_ecdsa_p256_public_key_pem(val)) {
                trusted_ide_pub = val;
            }
        }
        if (body.contains("webui_pubkey_pem") && body["webui_pubkey_pem"].is_string()) {
            const std::string val = body["webui_pubkey_pem"].get<std::string>();
            if (!val.empty() && crypto::is_valid_ecdsa_p256_public_key_pem(val)) {
                trusted_webui_pub = val;
            }
        }
        res.status = 200;
        res.set_content(R"({"ok":true})", "application/json");
    });

    reg_get("/node/ai/models", [&](const httplib::Request& req, httplib::Response& res) {
        if (!require_controller_cn(req, res)) return;
        const auto models = ssa::discover_local_models();
        nlohmann::json arr = nlohmann::json::array();
        for (const auto& m : models) {
            arr.push_back({
                {"id", m.id},
                {"name", m.name},
                {"runtime", m.runtime},
                {"quant", m.quant},
                {"context_window", m.context_window},
                {"running", m.running},
                {"vram_gb", m.vram_gb},
                {"status", m.status},
                {"endpoint_url", m.endpoint_url},
                {"compute_node_id", cfg.node_id}
            });
        }
        res.status = 200;
        res.set_content(nlohmann::json({
            {"ok", true},
            {"node_id", cfg.node_id},
            {"models", std::move(arr)}
        }).dump(), "application/json");
    });

    reg_post("/node/ai/query", [&](const httplib::Request& req, httplib::Response& res) {
        if (!require_controller_cn(req, res)) return;
        const auto body = nlohmann::json::parse(req.body, nullptr, false);
        if (!body.is_object()) {
            res.status = 400;
            res.set_content(R"({"ok":false,"error":"Invalid JSON"})", "application/json");
            return;
        }
        const std::string model_id = body.value("model_id", "");
        const std::string runtime_hint = body.value("runtime", "");
        const std::string endpoint_url = body.value("endpoint_url", "");
        const std::string telemetry_ctx = body.value("telemetry_context", "[]");
        const std::string query = body.value("query", "");
        const int timeout_sec = std::clamp(body.value("timeout_seconds", 900), 30, 1800);
        if (model_id.empty() || query.empty()) {
            res.status = 400;
            res.set_content(R"({"ok":false,"error":"model_id and query are required"})", "application/json");
            return;
        }
        if (!endpoint_url.empty()) {
            bool ep_ok = false;
            for (const auto& allowed_ep : ssa::get_custom_ai_endpoints()) {
                if (allowed_ep == endpoint_url) { ep_ok = true; break; }
            }
            if (!ep_ok) {
                for (const auto& dm : ssa::discover_local_models()) {
                    if (dm.endpoint_url == endpoint_url) { ep_ok = true; break; }
                }
            }
            if (!ep_ok) {
                res.status = 403;
                res.set_content(R"({"ok":false,"error":"Untrusted endpoint_url rejected by node SSRF policy"})", "application/json");
                return;
            }
        }
        std::vector<std::string> images_b64;
        if (body.contains("images_b64") && body["images_b64"].is_array()) {
            for (const auto& img : body["images_b64"]) {
                if (img.is_string()) images_b64.push_back(img.get<std::string>());
            }
        }
        if (body.contains("gen_config") && body["gen_config"].is_object()) {
            const auto& gc = body["gen_config"];
            ssa::LlmGenerationConfig lcfg = ssa::get_llm_generation_config();
            if (gc.contains("num_ctx") && gc["num_ctx"].is_number_integer()) lcfg.num_ctx = gc["num_ctx"].get<int>();
            if (gc.contains("max_tokens") && gc["max_tokens"].is_number_integer()) lcfg.max_tokens = gc["max_tokens"].get<int>();
            if (gc.contains("temperature") && gc["temperature"].is_number()) lcfg.temperature = gc["temperature"].get<double>();
            ssa::set_llm_generation_config(lcfg);
        }

        const auto ans = ssa::query_local_model_at(
            model_id, runtime_hint, endpoint_url, telemetry_ctx, query, images_b64, timeout_sec);
        res.status = ans.ok ? 200 : 502;
        res.set_content(nlohmann::json({
            {"ok", ans.ok},
            {"compute_node_id", cfg.node_id},
            {"model_id", ans.model_id.empty() ? model_id : ans.model_id},
            {"runtime", ans.runtime},
            {"answer", ans.answer},
            {"error", ans.error}
        }).dump(-1, ' ', false, nlohmann::json::error_handler_t::replace), "application/json");
    });

    reg_get("/node/desktop/monitors", [&](const httplib::Request& req, httplib::Response& res) {
        if (!require_controller_cn(req, res)) return;
        const auto mons = list_monitors();
        nlohmann::json arr = nlohmann::json::array();
        for (const auto& m : mons) {
            arr.push_back({
                {"index", m.index},
                {"name", m.name},
                {"x", m.x},
                {"y", m.y},
                {"width", m.width},
                {"height", m.height},
                {"primary", m.primary}
            });
        }
        res.status = 200;
        res.set_content(nlohmann::json({{"monitors", std::move(arr)}}).dump(), "application/json");
    });

    reg_get("/node/desktop/frame", [&](const httplib::Request& req, httplib::Response& res) {
        if (!require_controller_cn(req, res)) return;
        int quality = 65;
        int monitor_index = 0;
        if (req.has_param("quality")) {
            try { quality = std::stoi(req.get_param_value("quality")); } catch (...) {}
        }
        if (req.has_param("monitor")) {
            try { monitor_index = std::stoi(req.get_param_value("monitor")); } catch (...) {}
        }
        const std::string format = req.has_param("format") ? req.get_param_value("format") : "json";

        const auto frame = capture_desktop_jpeg(quality, monitor_index);
        if (!frame.ok) {
            res.status = 500;
            res.set_content(nlohmann::json({{"error", frame.error}}).dump(), "application/json");
            return;
        }

        if (format == "jpeg" || format == "raw") {
            res.status = 200;
            res.set_content(
                reinterpret_cast<const char*>(frame.jpeg_bytes.data()),
                frame.jpeg_bytes.size(),
                "image/jpeg");
            return;
        }

        res.status = 200;
        res.set_content(nlohmann::json({
            {"width", frame.width},
            {"height", frame.height},
            {"frame_b64", crypto::base64_encode(frame.jpeg_bytes)}
        }).dump(), "application/json");
    });

    node_svr.Get("/node/desktop/h264", [&](const httplib::Request& req, httplib::Response& res) {
        if (!require_controller_cn(req, res)) return;
        if (!is_h264_stream_available()) {
            res.status = 503;
            res.set_content(R"MASS({"error":"H.264 stream unavailable on node (requires ffmpeg on active display)"})MASS", "application/json");
            return;
        }
        int fps = 60;
        int bitrate = 4500;
        int max_width = 1920;
        int monitor_index = 0;
        if (req.has_param("fps")) { try { fps = std::stoi(req.get_param_value("fps")); } catch (...) {} }
        if (req.has_param("bitrate")) { try { bitrate = std::stoi(req.get_param_value("bitrate")); } catch (...) {} }
        if (req.has_param("scale")) { try { max_width = std::stoi(req.get_param_value("scale")); } catch (...) {} }
        if (req.has_param("monitor")) { try { monitor_index = std::stoi(req.get_param_value("monitor")); } catch (...) {} }

        res.set_header("Cache-Control", "no-store, no-cache");
        res.set_chunked_content_provider(
            "application/octet-stream",
            [fps, bitrate, max_width, monitor_index](size_t, httplib::DataSink& sink) -> bool {
                stream_desktop_h264(fps, bitrate, max_width, [&](const uint8_t* data, std::size_t len) -> bool {
                    if (!sink.is_writable()) return false;
                    return sink.write(reinterpret_cast<const char*>(data), len);
                }, monitor_index);
                sink.done();
                return true;
            });
    });

    node_svr.Get("/node/desktop/tiles", [&](const httplib::Request& req, httplib::Response& res) {
        if (!require_controller_cn(req, res)) return;
        static std::atomic<int> active_tile_streams{0};
        if (active_tile_streams.load() >= 2) {
            res.status = 429;
            res.set_content(R"({"ok":false,"error":"Max 2 concurrent desktop streams per node"})", "application/json");
            return;
        }
        int fps = 12;
        int quality = 70;
        int monitor_index = 0;
        if (req.has_param("fps")) { try { fps = std::clamp(std::stoi(req.get_param_value("fps")), 1, 30); } catch (...) {} }
        if (req.has_param("quality")) { try { quality = std::clamp(std::stoi(req.get_param_value("quality")), 25, 95); } catch (...) {} }
        if (req.has_param("monitor")) { try { monitor_index = std::max(0, std::stoi(req.get_param_value("monitor"))); } catch (...) {} }

        res.set_header("Cache-Control", "no-store");
        res.set_chunked_content_provider("application/x-ndjson",
            [fps, quality, monitor_index](std::size_t, httplib::DataSink& sink) {
                active_tile_streams.fetch_add(1);
                stream_desktop_tiles(fps, quality, [&](const DesktopTilePacket& pkt) -> bool {
                    nlohmann::json j = {
                        {"ok", pkt.ok},
                        {"keyframe", pkt.keyframe},
                        {"w", pkt.width},
                        {"h", pkt.height},
                        {"q", pkt.quality_used},
                        {"cursor", {{"x", pkt.cursor.x}, {"y", pkt.cursor.y}, {"visible", pkt.cursor.visible}}},
                        {"tiles", nlohmann::json::array()}
                    };
                    if (!pkt.ok) {
                        j["error"] = pkt.error;
                    } else {
                        for (const auto& t : pkt.tiles) {
                            j["tiles"].push_back({
                                {"x", t.x}, {"y", t.y}, {"w", t.width}, {"h", t.height},
                                {"jpeg_b64", crypto::base64_encode(t.jpeg_bytes)}
                            });
                        }
                    }
                    const std::string line = j.dump() + "\n";
                    return sink.is_writable() && sink.write(line.data(), line.size());
                }, monitor_index);
                active_tile_streams.fetch_sub(1);
                sink.done();
                return true;
            });
    });

    reg_post("/node/desktop/clipboard", [&](const httplib::Request& req, httplib::Response& res) {
        if (!require_controller_cn(req, res)) return;
        const auto body = nlohmann::json::parse(req.body, nullptr, false);
        if (!body.is_object()) {
            res.status = 400;
            res.set_content(R"({"ok":false,"error":"Invalid JSON"})", "application/json");
            return;
        }
        const std::string op = body.value("op", "get");
        const std::string act_name = (op == "set") ? "clipboard.set" : "clipboard.get";
        const nlohmann::json act_params = (op == "set")
            ? nlohmann::json{{"text", body.value("text", "")}}
            : nlohmann::json::object();
        if (op == "set" && body.value("text", "").size() > 65536) {
            res.status = 413;
            res.set_content(R"({"ok":false,"error":"Clipboard text exceeds 64 KB cap"})", "application/json");
            return;
        }
        if (!verify_origin_cmd_sig(req, res, act_name, act_name, act_params, cfg.require_cmd_sig && (op == "set"))) {
            return;
        }
        const ActionResult ar = dispatch_action({{"action", act_name}, {"params", act_params}});
        res.status = ar.ok ? 200 : 500;
        res.set_content(nlohmann::json({{"ok", ar.ok}, {"text", ar.output}, {"error", ar.error}}).dump(), "application/json");
    });

    node_svr.Get("/node/desktop/stream", [&](const httplib::Request& req, httplib::Response& res) {
        if (!require_controller_cn(req, res)) return;
        int fps = 30;
        int quality = 60;
        int max_width = 1280;
        int monitor_index = 0;
        if (req.has_param("fps")) {
            try { fps = std::stoi(req.get_param_value("fps")); } catch (...) {}
        }
        if (req.has_param("quality")) {
            try { quality = std::stoi(req.get_param_value("quality")); } catch (...) {}
        }
        if (req.has_param("scale")) {
            try { max_width = std::stoi(req.get_param_value("scale")); } catch (...) {}
        }
        if (req.has_param("monitor")) {
            try { monitor_index = std::stoi(req.get_param_value("monitor")); } catch (...) {}
        }

        res.set_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0");
        res.set_header("Pragma", "no-cache");

        res.set_chunked_content_provider(
            "multipart/x-mixed-replace; boundary=massframe",
            [fps, quality, max_width, monitor_index](size_t, httplib::DataSink& sink) -> bool {
                stream_desktop_mjpeg(fps, quality, max_width, [&](const std::vector<uint8_t>& jpeg) -> bool {
                    if (!sink.is_writable()) return false;
                    const std::string header =
                        "--massframe\r\n"
                        "Content-Type: image/jpeg\r\n"
                        "Content-Length: " + std::to_string(jpeg.size()) + "\r\n\r\n";
                    if (!sink.write(header.data(), header.size())) return false;
                    if (!sink.write(reinterpret_cast<const char*>(jpeg.data()), jpeg.size())) return false;
                    if (!sink.write("\r\n", 2)) return false;
                    return true;
                }, monitor_index);
                sink.done();
                return true;
            });
    });

    reg_post("/node/desktop/input", [&](const httplib::Request& req, httplib::Response& res) {
        if (!require_controller_cn(req, res)) return;
        nlohmann::json body;
        try {
            body = nlohmann::json::parse(req.body);
        } catch (...) {
            res.status = 400;
            res.set_content(R"({"error":"Invalid JSON"})", "application/json");
            return;
        }

        DesktopInputEvent ev;
        ev.type          = body.value("type", "");
        ev.x_norm        = body.value("x_norm", 0.0);
        ev.y_norm        = body.value("y_norm", 0.0);
        ev.button        = body.value("button", 1);
        ev.delta_y       = body.value("delta_y", 0);
        ev.key           = body.value("key", "");
        ev.text          = body.value("text", "");
        ev.monitor_index = body.value("monitor", 0);

        const auto r = inject_desktop_input(ev);
        res.status = r.ok ? 200 : 500;
        res.set_content(nlohmann::json({
            {"ok", r.ok},
            {"mapped_x", r.mapped_x},
            {"mapped_y", r.mapped_y},
            {"backend", r.backend},
            {"error", r.error}
        }).dump(), "application/json");
    });

    auto decode_path_from_req = [](const httplib::Request& req) -> std::string {
        if (req.has_header("X-MASS-Path-B64")) {
            const std::string b64 = req.get_header_value("X-MASS-Path-B64");
            if (!b64.empty()) {
                if (auto decoded = crypto::base64_decode(b64)) {
                    return std::string(decoded->begin(), decoded->end());
                }
                return {};
            }
        }
        if (req.has_param("path")) {
            return req.get_param_value("path");
        }
        return {};
    };

    node_svr.Get("/node/files/stream", [&, decode_path_from_req](const httplib::Request& req, httplib::Response& res) {
        if (!require_controller_cn(req, res)) return;
        const std::string path_utf8 = decode_path_from_req(req);
        if (path_utf8.empty()) {
            res.status = 400;
            res.set_content(R"({"error":"path or X-MASS-Path-B64 is required"})", "application/json");
            return;
        }
        const auto fspath = utf8_to_path(path_utf8);
        if (!is_path_allowed(fspath, false)) {
            res.status = 403;
            res.set_content(R"({"error":"Path is protected or outside allowed roots"})", "application/json");
            return;
        }
        std::error_code f_ec;
        const auto f_st = std::filesystem::symlink_status(fspath, f_ec);
        if (f_ec || !std::filesystem::is_regular_file(f_st)) {
            res.status = 404;
            res.set_content(R"({"error":"Regular file not found"})", "application/json");
            return;
        }
        std::error_code ec;
        if (!std::filesystem::exists(fspath, ec) || std::filesystem::is_directory(fspath, ec)) {
            res.status = 404;
            res.set_content(R"({"error":"File not found"})", "application/json");
            return;
        }

        uint64_t offset = 0;
        uint64_t req_len = 0;
        if (req.has_param("offset")) {
            try { offset = std::stoull(req.get_param_value("offset")); } catch (...) { offset = 0; }
        }
        if (req.has_param("length")) {
            try { req_len = std::stoull(req.get_param_value("length")); } catch (...) { req_len = 0; }
        }

        const uint64_t total_size = static_cast<uint64_t>(std::filesystem::file_size(fspath, ec));
        if (ec) {
            res.status = 500;
            res.set_content(R"({"error":"Failed to stat file"})", "application/json");
            return;
        }
        if (offset > total_size) {
            res.status = 416;
            res.set_content(R"({"error":"Offset past end of file"})", "application/json");
            return;
        }

        const uint64_t avail = total_size - offset;
        const uint64_t to_send = (req_len > 0 && req_len < avail) ? req_len : avail;
        res.set_header("X-MASS-File-Size", std::to_string(total_size));
        res.set_header("Cache-Control", "no-store");

        if (to_send == 0) {
            res.status = 200;
            res.set_content(std::string{}, "application/octet-stream");
            return;
        }

        auto ifs = std::make_shared<std::ifstream>(fspath, std::ios::binary);
        if (!ifs->is_open()) {
            res.status = 500;
            res.set_content(R"({"error":"Cannot open file for streaming"})", "application/json");
            return;
        }
        if (offset > 0) {
            ifs->seekg(static_cast<std::streamoff>(offset));
        }

        struct StreamBufState {
            std::shared_ptr<std::ifstream> ifs;
            uint64_t expected_pos = 0;
            std::vector<char> buf = std::vector<char>(262144);
        };
        auto st = std::make_shared<StreamBufState>();
        st->ifs = ifs;
        st->expected_pos = offset;

        res.status = 200;
        res.set_content_provider(
            static_cast<size_t>(to_send),
            "application/octet-stream",
            [st, offset](size_t pos, size_t len, httplib::DataSink& sink) -> bool {
                const uint64_t target_pos = offset + static_cast<uint64_t>(pos);
                if (target_pos != st->expected_pos) {
                    st->ifs->clear();
                    st->ifs->seekg(static_cast<std::streamoff>(target_pos));
                    st->expected_pos = target_pos;
                }
                const size_t slice = std::min<size_t>(len, st->buf.size());
                st->ifs->read(st->buf.data(), static_cast<std::streamsize>(slice));
                const auto got = static_cast<size_t>(st->ifs->gcount());
                if (got == 0) return false;
                st->expected_pos += got;
                return sink.write(st->buf.data(), got);
            });
    });

    reg_post("/node/files/chunk", [&, decode_path_from_req](const httplib::Request& req, httplib::Response& res) {
        if (!require_controller_cn(req, res)) return;
        const std::string path_utf8 = decode_path_from_req(req);
        if (path_utf8.empty()) {
            res.status = 400;
            res.set_content(R"({"error":"X-MASS-Path-B64 or path is required"})", "application/json");
            return;
        }

        uint64_t offset = 0;
        if (req.has_header("X-MASS-Offset")) {
            try { offset = std::stoull(req.get_header_value("X-MASS-Offset")); } catch (...) { offset = 0; }
        }
        constexpr uint64_t kMaxUploadOffset = 512ULL * 1024ULL * 1024ULL;
        if (offset > kMaxUploadOffset) {
            res.status = 413;
            res.set_content(R"({"error":"Upload offset exceeds 512 MB limit"})", "application/json");
            return;
        }
        const std::string trunc_hdr = req.get_header_value("X-MASS-Truncate");
        const bool truncate = (trunc_hdr == "1" || trunc_hdr == "true");
        const std::string expected_chunk_sha = req.get_header_value("X-MASS-Chunk-SHA256");

        if (!expected_chunk_sha.empty()) {
            const std::span<const uint8_t> body_span(
                reinterpret_cast<const uint8_t*>(req.body.data()), req.body.size());
            if (!crypto::constant_time_equals(crypto::sha256_hex(body_span), expected_chunk_sha)) {
                res.status = 400;
                res.set_content(R"({"error":"Chunk SHA-256 mismatch"})", "application/json");
                return;
            }
        }

        const auto fspath = utf8_to_path(path_utf8);
        std::error_code sym_ec;
        if (std::filesystem::is_symlink(std::filesystem::symlink_status(fspath, sym_ec))) {
            res.status = 403;
            res.set_content(R"({"error":"Destination path cannot be a symlink"})", "application/json");
            return;
        }
        if (!is_path_allowed(fspath, true)) {
            res.status = 403;
            res.set_content(R"({"error":"Path is protected or outside allowed roots"})", "application/json");
            return;
        }
        const auto partpath = utf8_to_path(path_utf8 + ".masspart");
        std::error_code ec;
        if (!is_path_allowed(partpath, true) ||
            std::filesystem::is_symlink(std::filesystem::symlink_status(partpath, ec))) {
            res.status = 403;
            res.set_content(R"({"error":"Staging path is protected, symlink, or outside allowed roots"})", "application/json");
            return;
        }
        if (!partpath.parent_path().empty()) {
            std::filesystem::create_directories(partpath.parent_path(), ec);
        }

        errno = 0;
        bool write_ok = false;
        if (offset == 0 && truncate) {
            std::ofstream ofs(partpath, std::ios::binary | std::ios::trunc);
            if (ofs.is_open()) {
                if (!req.body.empty()) {
                    ofs.write(req.body.data(), static_cast<std::streamsize>(req.body.size()));
                }
                ofs.flush();
                write_ok = ofs.good();
            }
        } else {
            if (!std::filesystem::exists(partpath, ec)) {
                std::ofstream create_ofs(partpath, std::ios::binary);
            }
            std::fstream fs(partpath, std::ios::binary | std::ios::in | std::ios::out);
            if (fs.is_open()) {
                fs.seekp(static_cast<std::streamoff>(offset));
                if (!req.body.empty()) {
                    fs.write(req.body.data(), static_cast<std::streamsize>(req.body.size()));
                }
                fs.flush();
                write_ok = fs.good();
            }
        }

        if (!write_ok) {
            const int saved_errno = errno;
            std::string errno_msg;
            if (saved_errno != 0) {
#ifdef _WIN32
                char ebuf[128] = {};
                if (strerror_s(ebuf, sizeof(ebuf), saved_errno) == 0) errno_msg = ebuf;
#else
                errno_msg = std::strerror(saved_errno);
#endif
            }
            const std::string err_detail = !errno_msg.empty()
                ? ("Failed to write staged chunk: " + errno_msg)
                : "Failed to write staged destination chunk";
            res.status = 500;
            res.set_content(nlohmann::json({{"error", err_detail}}).dump(), "application/json");
            return;
        }

        const uint64_t next_offset = offset + static_cast<uint64_t>(req.body.size());
        res.status = 200;
        res.set_content(nlohmann::json({
            {"ok", true},
            {"bytes_written", req.body.size()},
            {"next_offset", next_offset}
        }).dump(), "application/json");
    });

    reg_post("/node/files/finalize", [&](const httplib::Request& req, httplib::Response& res) {
        if (!require_controller_cn(req, res)) return;
        nlohmann::json body;
        try {
            body = nlohmann::json::parse(req.body);
        } catch (...) {
            res.status = 400;
            res.set_content(R"({"error":"Invalid JSON"})", "application/json");
            return;
        }
        const std::string path_utf8 = body.value("path", "");
        const std::string expected_sha = body.value("expected_sha256", "");
        if (path_utf8.empty()) {
            res.status = 400;
            res.set_content(R"({"error":"path is required"})", "application/json");
            return;
        }

        const auto fspath = utf8_to_path(path_utf8);
        std::error_code sym_ec;
        if (std::filesystem::is_symlink(std::filesystem::symlink_status(fspath, sym_ec))) {
            res.status = 403;
            res.set_content(R"({"error":"Destination path cannot be a symlink"})", "application/json");
            return;
        }
        if (!is_path_allowed(fspath, true)) {
            res.status = 403;
            res.set_content(R"({"error":"Path is protected or outside allowed roots"})", "application/json");
            return;
        }
        const auto partpath = utf8_to_path(path_utf8 + ".masspart");
        std::error_code ec;
        if (!is_path_allowed(partpath, true) ||
            std::filesystem::is_symlink(std::filesystem::symlink_status(partpath, ec))) {
            res.status = 403;
            res.set_content(R"({"error":"Staging path is protected, symlink, or outside allowed roots"})", "application/json");
            return;
        }
        const bool has_part = std::filesystem::exists(partpath, ec);
        const auto verify_path = has_part ? partpath : fspath;

        const auto computed = crypto::sha256_file_hex(verify_path);
        if (!computed) {
            res.status = 404;
            res.set_content(R"({"error":"File not found"})", "application/json");
            return;
        }
        if (!expected_sha.empty() && !crypto::constant_time_equals(*computed, expected_sha)) {
            if (has_part) {
                std::error_code rm_ec;
                std::filesystem::remove(partpath, rm_ec);
            }
            res.status = 400;
            res.set_content(nlohmann::json({
                {"error", "Final SHA-256 mismatch"},
                {"computed_sha256", *computed}
            }).dump(), "application/json");
            return;
        }

        if (has_part) {
            std::error_code mv_ec;
            std::filesystem::rename(partpath, fspath, mv_ec);
            if (mv_ec) {
                std::error_code rm_ec;
                std::filesystem::remove(fspath, rm_ec);
                mv_ec.clear();
                std::filesystem::rename(partpath, fspath, mv_ec);
                if (mv_ec) {
                    res.status = 500;
                    res.set_content(nlohmann::json({
                        {"error", "Failed to finalize destination file: " + mv_ec.message()}
                    }).dump(), "application/json");
                    return;
                }
            }
        }

        std::error_code sz_ec;
        const uint64_t sz = static_cast<uint64_t>(std::filesystem::file_size(fspath, sz_ec));
        res.status = 200;
        res.set_content(nlohmann::json({
            {"ok", true},
            {"sha256", *computed},
            {"size", sz}
        }).dump(), "application/json");
    });

    reg_post("/node/files/read", [&](const httplib::Request& req, httplib::Response& res) {
        if (!require_controller_cn(req, res)) return;
        nlohmann::json body;
        try { body = nlohmann::json::parse(req.body); } catch (...) { res.status = 400; return; }
        const std::string path = body.value("path", "");
        const auto fspath = utf8_to_path(path);
        if (!is_path_allowed(fspath, false)) {
            res.status = 403;
            res.set_content(R"({"error":"Path is protected or outside allowed roots"})", "application/json");
            return;
        }
        std::error_code f_ec;
        const auto f_st = std::filesystem::symlink_status(fspath, f_ec);
        if (f_ec || !std::filesystem::is_regular_file(f_st)) {
            res.status = 404;
            res.set_content(R"({"error":"Regular file not found"})", "application/json");
            return;
        }
        constexpr std::uintmax_t kMaxReadBytes = 16ULL * 1024ULL * 1024ULL;
        if (std::filesystem::file_size(fspath, f_ec) > kMaxReadBytes) {
            res.status = 413;
            res.set_content(R"({"error":"File exceeds 16 MB limit; use /node/files/stream"})", "application/json");
            return;
        }
        std::ifstream ifs(fspath, std::ios::binary);
        if (!ifs.is_open()) {
            res.status = 404;
            res.set_content(R"({"error":"File not found"})", "application/json");
            return;
        }
        std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
        res.status = 200;
        res.set_content(nlohmann::json({
            {"content_b64", crypto::base64_encode(bytes)},
            {"sha256", crypto::sha256_hex(bytes)}
        }).dump(), "application/json");
    });

    reg_post("/node/files/write", [&](const httplib::Request& req, httplib::Response& res) {
        if (!require_controller_cn(req, res)) return;
        nlohmann::json body;
        try { body = nlohmann::json::parse(req.body); } catch (...) { res.status = 400; return; }
        const std::string path = body.value("path", "");
        const std::string b64  = body.value("content_b64", "");
        const std::string expected_sha = body.value("sha256", "");

        auto bytes = crypto::base64_decode(b64);
        if (!bytes || !crypto::constant_time_equals(crypto::sha256_hex(*bytes), expected_sha)) {
            res.status = 400;
            res.set_content(R"({"error":"Invalid payload or SHA-256 mismatch"})", "application/json");
            return;
        }
        const auto fspath = utf8_to_path(path);
        std::error_code sym_ec;
        if (std::filesystem::is_symlink(std::filesystem::symlink_status(fspath, sym_ec))) {
            res.status = 403;
            res.set_content(R"({"error":"Destination path cannot be a symlink"})", "application/json");
            return;
        }
        if (!is_path_allowed(fspath, true)) {
            res.status = 403;
            res.set_content(R"({"error":"Path is protected or outside allowed roots"})", "application/json");
            return;
        }
        std::error_code ec;
        if (!fspath.parent_path().empty()) {
            std::filesystem::create_directories(fspath.parent_path(), ec);
        }
        std::ofstream ofs(fspath, std::ios::binary | std::ios::trunc);
        if (!ofs.is_open()) {
            res.status = 500;
            res.set_content(R"({"error":"Cannot write destination file"})", "application/json");
            return;
        }
        ofs.write(reinterpret_cast<const char*>(bytes->data()), static_cast<std::streamsize>(bytes->size()));
        res.status = 200;
        res.set_content(nlohmann::json({{"status", "written"}, {"sha256", expected_sha}}).dump(), "application/json");
    });

    std::atomic<bool> running{true};
    std::unique_ptr<tunnel::TunnelClient> tunnel_client;
    const bool want_tunnel = (cfg.transport_mode == "tunnel-only") ||
                             !cfg.relay_endpoint.empty() ||
                             (cfg.transport_mode == "auto" && cfg.master_tunnel_port > 0);
    if (want_tunnel) {
        tunnel::TunnelClientConfig tcc;
        if (!cfg.relay_endpoint.empty()) {
            const auto [rh, rp] = parse_relay_host_port(cfg.relay_endpoint, 6282);
            tcc.host = rh;
            tcc.port = rp;
        } else {
            tcc.host = cfg.master_host;
            tcc.port = (cfg.master_tunnel_port > 0) ? cfg.master_tunnel_port : 6282;
        }
        tcc.sni_hostname = cfg.master_host;
        tcc.ca_cert_path = cfg.ca_cert_path;
        tcc.client_cert_path = cfg.cert_path;
        tcc.client_key_path = cfg.key_path;
        tcc.allowed_controller_cns = cfg.allowed_controller_cns;
        tcc.on_rpc = [&rpc_routes](const tunnel::TunnelRpcRequest& treq) -> tunnel::TunnelRpcReply {
            tunnel::TunnelRpcReply reply;
            std::string path_only = treq.path;
            std::string query_str;
            const auto qpos = treq.path.find('?');
            if (qpos != std::string::npos) {
                path_only = treq.path.substr(0, qpos);
                query_str = treq.path.substr(qpos + 1);
            }
            const auto it = rpc_routes.find(treq.method + " " + path_only);
            if (it == rpc_routes.end()) {
                reply.status = 404;
                reply.body = R"({"error":"Unknown node RPC route"})";
                return reply;
            }
            httplib::Request hreq;
            hreq.method = treq.method;
            hreq.path = path_only;
            hreq.body = treq.body;
            hreq.ssl = nullptr;
            for (const auto& [hk, hv] : treq.headers) {
                hreq.headers.emplace(hk, hv);
            }
            if (!query_str.empty()) {
                std::size_t off = 0;
                while (off < query_str.size()) {
                    const auto amp = query_str.find('&', off);
                    const std::string kv = query_str.substr(off, amp == std::string::npos ? std::string::npos : amp - off);
                    const auto eq = kv.find('=');
                    if (eq != std::string::npos) {
                        hreq.params.emplace(kv.substr(0, eq), kv.substr(eq + 1));
                    }
                    if (amp == std::string::npos) break;
                    off = amp + 1;
                }
            }
            httplib::Response hres;
            hres.status = 200;
            {
                TunnelCnGuard cn_guard(treq.controller_cn);
                it->second(hreq, hres);
            }
            reply.status = hres.status;
            reply.body = hres.body;
            const std::string ct = hres.get_header_value("Content-Type");
            if (!ct.empty()) reply.content_type = ct;
            return reply;
        };
        tcc.on_state_change = [](bool connected, const std::string& reason) {
            std::cout << "[MASS Node " MASS_VERSION_TAG "] Outbound mTLS tunnel "
                      << (connected ? "CONNECTED" : "DISCONNECTED") << " (" << reason << ")\n";
        };
        tunnel_client = std::make_unique<tunnel::TunnelClient>(std::move(tcc));
        tunnel_client->start();
    }

    std::thread telemetry_thread([&]() {
        bool registered = false;
        int backoff_sec = 1;
        constexpr int kMaxBackoffSec = 30;

        while (running.load()) {
            const auto snap = collect_local_telemetry(cfg.node_id, cfg.role, cfg.advertised_ip);
            nlohmann::json reg_body = {
                {"node_id", cfg.node_id},
                {"hostname", snap.hostname},
                {"ip", cfg.advertised_ip},
                {"role", cfg.role},
                {"mac_address", snap.mac_address},
                {"public_key", "mTLS-X509"},
                {"control_url", cfg.transport_mode == "tunnel-only" ? "" : ("https://" + cfg.advertised_ip + ":" + std::to_string(cfg.listen_port))}
            };

            nlohmann::json tel = {
                {"node_id", snap.node_id},
                {"hostname", snap.hostname},
                {"ip", snap.ip},
                {"role", snap.role},
                {"mac_address", snap.mac_address},
                {"cpu_percent", snap.cpu_percent},
                {"cpu_temp_c", snap.cpu_temp_c},
                {"gpu_percent", snap.gpu_percent},
                {"gpu_temp_c", snap.gpu_temp_c},
                {"gpu_vram_used_gb", snap.gpu_vram_used_gb},
                {"gpu_vram_total_gb", snap.gpu_vram_total_gb},
                {"gpu_name", snap.gpu_name},
                {"ram_used_gb", snap.ram_used_gb},
                {"ram_total_gb", snap.ram_total_gb},
                {"disk_used_gb", snap.disk_used_gb},
                {"disk_total_gb", snap.disk_total_gb},
                {"uptime", snap.uptime},
                {"os_info", snap.os_info},
                {"platform", snap.platform},
                {"username", snap.username},
                {"home_dir", snap.home_dir},
                {"desktop_dir", snap.desktop_dir},
                {"last_sync", snap.last_sync},
                {"si_status", {
                    {"ollama_online", snap.si_info.ollama_online},
                    {"state", snap.si_info.state},
                    {"loaded_model", snap.si_info.loaded_model},
                    {"vram_used_gb", snap.si_info.vram_used_gb},
                    {"available_models_count", snap.si_info.available_models_count},
                    {"inference_gpu_percent", snap.si_info.inference_gpu_percent},
                    {"inference_gpu_temp_c", snap.si_info.inference_gpu_temp_c}
                }}
            };
            nlohmann::json gpus_j = nlohmann::json::array();
            for (const auto& g : snap.gpus) {
                gpus_j.push_back({
                    {"name", g.name}, {"kind", g.kind}, {"util_percent", g.util_percent},
                    {"temp_c", g.temp_c}, {"vram_used_gb", g.vram_used_gb}, {"vram_total_gb", g.vram_total_gb}
                });
            }
            nlohmann::json disks_j = nlohmann::json::array();
            for (const auto& d : snap.disks) {
                disks_j.push_back({
                    {"device", d.device}, {"mount", d.mount}, {"used_gb", d.used_gb},
                    {"total_gb", d.total_gb}, {"percent", d.percent}
                });
            }
            nlohmann::json ports_j = nlohmann::json::array();
            for (const auto& p : snap.network_ports) {
                ports_j.push_back({{"name", p.name}, {"detail", p.detail}, {"active", p.active}});
            }
            tel["gpus"] = std::move(gpus_j);
            tel["disks"] = std::move(disks_j);
            tel["network_ports"] = std::move(ports_j);

            if (cfg.transport_mode == "tunnel-only") {
                if (tunnel_client && tunnel_client->is_connected()) {
                    if (!registered) {
                        registered = tunnel_client->send_node_event("register", reg_body, true, 5000);
                    }
                    if (registered) {
                        (void)tunnel_client->send_node_event("telemetry", tel, false);
                    }
                    backoff_sec = 1;
                } else {
                    registered = false;
                }
                std::this_thread::sleep_for(std::chrono::seconds(cfg.telemetry_interval_sec));
                continue;
            }

            httplib::SSLClient master_cli(
                cfg.master_host, cfg.master_mtls_port, cfg.cert_path, cfg.key_path);
            master_cli.set_ca_cert_path(cfg.ca_cert_path);
            master_cli.enable_server_certificate_verification(true);
            master_cli.enable_server_hostname_verification(false);
            master_cli.set_server_certificate_verifier([](SSL* ssl) -> bool {
                if (!ssl) return false;
                if (SSL_get_verify_result(ssl) != X509_V_OK) return false;
                return crypto::extract_peer_cert_cn(ssl) == "mass-master";
            });
            master_cli.set_connection_timeout(3, 0);
            master_cli.set_read_timeout(5, 0);

            if (!registered) {
                auto reg_res = master_cli.Post("/internal/nodes/register", reg_body.dump(), "application/json");
                if (reg_res && reg_res->status == 200) {
                    sync_signers_from_master(reg_res->body);
                    registered = true;
                    backoff_sec = 1;
                    std::cout << "[MASS Node " MASS_VERSION_TAG "] Connected & registered with Master as " << cfg.node_id << "\n";
                } else {
                    if (tunnel_client && tunnel_client->is_connected()) {
                        if (tunnel_client->send_node_event("register", reg_body, true, 5000)) {
                            registered = true;
                            (void)tunnel_client->send_node_event("telemetry", tel, false);
                            backoff_sec = 1;
                            std::this_thread::sleep_for(std::chrono::seconds(cfg.telemetry_interval_sec));
                            continue;
                        }
                    }
                    std::string err_detail = reg_res
                        ? ("HTTP " + std::to_string(reg_res->status))
                        : httplib::to_string(reg_res.error());
                    if (reg_res && !reg_res->body.empty()) {
                        const auto ej = nlohmann::json::parse(reg_res->body, nullptr, false);
                        if (ej.is_object() && ej.contains("error") && ej["error"].is_string()) {
                            err_detail += " - " + ej["error"].get<std::string>();
                        }
                    }
                    std::cerr << "[MASS Node " MASS_VERSION_TAG "] Master mTLS unreachable ("
                              << err_detail
                              << "), retrying in " << backoff_sec << "s...\n";
                    std::this_thread::sleep_for(std::chrono::seconds(backoff_sec));
                    backoff_sec = std::min(backoff_sec * 2, kMaxBackoffSec);
                    continue;
                }
            }

            auto tel_res = master_cli.Post("/internal/nodes/telemetry", tel.dump(), "application/json");
            if (!tel_res || tel_res->status != 200) {
                if (tunnel_client && tunnel_client->is_connected()) {
                    (void)tunnel_client->send_node_event("telemetry", tel, false);
                    backoff_sec = 1;
                    std::this_thread::sleep_for(std::chrono::seconds(cfg.telemetry_interval_sec));
                    continue;
                }
                std::cerr << "[MASS Node " MASS_VERSION_TAG "] Telemetry push failed ("
                          << (tel_res ? ("HTTP " + std::to_string(tel_res->status)) : httplib::to_string(tel_res.error()))
                          << "); triggering auto-reconnect (backoff " << backoff_sec << "s)...\n";
                registered = false;
                std::this_thread::sleep_for(std::chrono::seconds(backoff_sec));
                backoff_sec = std::min(backoff_sec * 2, kMaxBackoffSec);
                continue;
            }
            sync_signers_from_master(tel_res->body);

            backoff_sec = 1;
            std::this_thread::sleep_for(std::chrono::seconds(cfg.telemetry_interval_sec));
        }
    });

    if (cfg.transport_mode == "tunnel-only") {
        std::cout << "[MASS Node " MASS_VERSION_TAG "] Running in tunnel-only mode (direct listener disabled; outbound mTLS tunnel active to "
                  << (cfg.relay_endpoint.empty() ? (cfg.master_host + ":" + std::to_string(cfg.master_tunnel_port > 0 ? cfg.master_tunnel_port : 6282)) : cfg.relay_endpoint) << ")\n";
        while (running.load()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(500));
        }
        if (tunnel_client) tunnel_client->stop();
        if (telemetry_thread.joinable()) telemetry_thread.join();
        return 0;
    }

    std::cout << "[MASS Node " MASS_VERSION_TAG "] mTLS Control Listener on https://"
              << cfg.listen_host << ":" << cfg.listen_port << "\n";
    const bool ok = node_svr.listen(cfg.listen_host, cfg.listen_port);
    running = false;
    if (tunnel_client) tunnel_client->stop();
    if (telemetry_thread.joinable()) telemetry_thread.join();
    return ok ? 0 : 1;
}

bool enroll_node_with_join_uri(NodeConfig& cfg, const std::string& raw_uri) {
    std::string uri = raw_uri;
    while (!uri.empty() && (uri.front() == ' ' || uri.front() == '\t' || uri.front() == '\r' || uri.front() == '\n' || uri.front() == '"' || uri.front() == '\'')) {
        uri.erase(uri.begin());
    }
    while (!uri.empty() && (uri.back() == ' ' || uri.back() == '\t' || uri.back() == '\r' || uri.back() == '\n' || uri.back() == '"' || uri.back() == '\'')) {
        uri.pop_back();
    }

    const std::string scheme = "mass-join://";
    if (uri.rfind(scheme, 0) != 0) {
        std::cerr << "[MASS Node] Invalid join URI (expected mass-join://<master_ip>:<port>/<token>/<ca_sha256>).\n";
        return false;
    }
    const std::string rest = uri.substr(scheme.size());
    const std::size_t slash1 = rest.find('/');
    if (slash1 == std::string::npos || slash1 == 0) {
        std::cerr << "[MASS Node] Join URI missing token path.\n";
        return false;
    }
    const std::string hostport = rest.substr(0, slash1);
    const std::string path_part = rest.substr(slash1 + 1);

    std::string host = hostport;
    int port = 6278;
    const std::size_t colon = hostport.rfind(':');
    if (colon != std::string::npos && colon > 0 && colon + 1 < hostport.size()) {
        host = hostport.substr(0, colon);
        try {
            port = std::stoi(hostport.substr(colon + 1));
        } catch (...) {
            std::cerr << "[MASS Node] Invalid port in join URI.\n";
            return false;
        }
    }

    std::string token = path_part;
    std::string expected_ca_sha;
    const std::size_t slash2 = path_part.find('/');
    if (slash2 != std::string::npos) {
        token = path_part.substr(0, slash2);
        expected_ca_sha = path_part.substr(slash2 + 1);
    }
    const std::string clean_expected_sha = crypto::normalize_sha256_hex(expected_ca_sha);
    if (host.empty() || token.empty()) {
        std::cerr << "[MASS Node] Join URI missing host or token.\n";
        return false;
    }
    if (clean_expected_sha.empty()) {
        std::cerr << "[MASS Node] SECURITY ERROR: Join URI is missing a valid 64-hex ca_sha256 pin. Refusing unauthenticated enrollment.\n";
        return false;
    }

    auto csr_gen = crypto::generate_node_key_and_csr(cfg.node_id);
    crypto::SecureStringGuard local_key_guard(csr_gen.key_pem);
    if (!csr_gen.ok) {
        std::cerr << "[MASS Node] Failed to generate local node private key / CSR: " << csr_gen.error << "\n";
        return false;
    }

    const auto local_snap = collect_local_telemetry(cfg.node_id, cfg.role, cfg.advertised_ip);
    const std::string local_hostname = local_snap.hostname.empty() ? cfg.node_id : local_snap.hostname;

    std::cout << "[MASS Node " MASS_VERSION_TAG "] Enrolling node '" << cfg.node_id
              << "' via CSR with Master https://" << host << ":" << port << " (TLS CA pin enforced)...\n";

    httplib::SSLClient cli(host, port);
    cli.enable_server_certificate_verification(false);
    cli.set_connection_timeout(10, 0);
    cli.set_read_timeout(20, 0);
    crypto::TlsCaPinContext pin_ctx;
    pin_ctx.expected_ca_sha256_hex = clean_expected_sha;
    if (SSL_CTX* ctx = cli.ssl_context()) {
        SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
        SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
        SSL_CTX_set_cert_verify_callback(
            ctx,
            [](X509_STORE_CTX* xctx, void* arg) -> int {
                return crypto::verify_tls_chain_against_pinned_ca(xctx, arg);
            },
            &pin_ctx);
    } else {
        std::cerr << "[MASS Node] Failed to access SSL_CTX for TLS CA pinning.\n";
        return false;
    }

    nlohmann::json req_body = {
        {"token", token},
        {"node_id", cfg.node_id},
        {"csr_pem", csr_gen.csr_pem},
        {"hostname", local_hostname},
        {"ip", cfg.advertised_ip},
        {"role", cfg.role}
    };
    auto res = cli.Post("/v1/nodes/enroll", req_body.dump(), "application/json");
    if (!res) {
        if (!pin_ctx.error.empty()) {
            std::cerr << "[MASS Node] SECURITY ERROR (TLS Handshake CA Pinning): " << pin_ctx.error << "\n";
        } else {
            std::cerr << "[MASS Node] Failed to reach Master enrollment endpoint: "
                      << httplib::to_string(res.error()) << "\n";
        }
        return false;
    }
    if (!pin_ctx.verified) {
        std::cerr << "[MASS Node] SECURITY ERROR: TLS handshake CA pin verification did not complete.\n";
        return false;
    }

    const auto resp = nlohmann::json::parse(res->body, nullptr, false);
    if (res->status != 200 || !resp.is_object() || !resp.value("ok", false)) {
        const std::string err = (resp.is_object() && resp.contains("error") && resp["error"].is_string())
            ? resp["error"].get<std::string>()
            : ("HTTP " + std::to_string(res->status));
        std::cerr << "[MASS Node] Enrollment rejected by Master: " << err << "\n";
        return false;
    }

    const std::string ca_crt = resp.value("ca_crt", "");
    const std::string node_crt = resp.value("node_crt", "");
    if (ca_crt.empty() || node_crt.empty()) {
        std::cerr << "[MASS Node] Enrollment response missing signed certificate or CA certificate.\n";
        return false;
    }

    const auto got_fp = crypto::cert_sha256_fingerprint_colon(ca_crt);
    const std::string got_hex = got_fp ? crypto::normalize_sha256_hex(*got_fp) : "";
    if (got_hex.empty() || !crypto::constant_time_equals(got_hex, clean_expected_sha)) {
        std::cerr << "[MASS Node] SECURITY ERROR: Returned CA certificate does not match pinned ca_sha256! Refusing.\n";
        return false;
    }

    const std::string issued_cn = crypto::extract_cert_cn_from_pem(node_crt);
    if (issued_cn != cfg.node_id) {
        std::cerr << "[MASS Node] Enrollment cert CN mismatch (got '" << issued_cn
                  << "', expected '" << cfg.node_id << "').\n";
        return false;
    }
    if (!crypto::cert_matches_private_key(node_crt, csr_gen.key_pem)) {
        std::cerr << "[MASS Node] SECURITY ERROR: Signed certificate public key does not match local node private key!\n";
        return false;
    }

    auto write_public_pem = [](const std::string& path_str, const std::string& data) -> bool {
        const std::filesystem::path p(path_str);
        std::error_code ec;
        if (p.has_parent_path()) std::filesystem::create_directories(p.parent_path(), ec);
        std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
        if (!ofs.is_open()) return false;
        ofs.write(data.data(), static_cast<std::streamsize>(data.size()));
        ofs.close();
        return static_cast<bool>(ofs);
    };

    std::string acl_err;
    if (!write_public_pem(cfg.ca_cert_path, ca_crt) ||
        !write_public_pem(cfg.cert_path, node_crt) ||
        !crypto::write_private_key_file_restricted(cfg.key_path, csr_gen.key_pem, &acl_err)) {
        std::cerr << "[MASS Node] Failed to save enrolled certificate/key files safely"
                  << (acl_err.empty() ? "" : (": " + acl_err)) << "\n";
        return false;
    }

    cfg.master_host = host;
    cfg.master_mtls_port = resp.value("master_mtls_port", cfg.master_mtls_port);
    std::cout << "[MASS Node " MASS_VERSION_TAG "] Enrolled successfully via CSR! Saved dedicated mTLS cert (CN="
              << issued_cn << ") and restricted local node.key for Master "
              << cfg.master_host << ":" << cfg.master_mtls_port << "\n";
    return true;
}

} // namespace mass::node
