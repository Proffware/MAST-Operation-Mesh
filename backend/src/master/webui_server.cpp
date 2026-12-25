#include "mass/webui.hpp"
#include "mass/crypto.hpp"
#include "mass/oidc.hpp"
#include "mass/rmm.hpp"

#include <algorithm>
#include <chrono>
#include <cctype>
#include <deque>
#include <filesystem>
#include <fstream>
#include <httplib.h>
#include <iostream>
#include <memory>
#include <mutex>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <optional>
#include <sstream>
#include <thread>
#include <unordered_map>

#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace mass::master {
namespace {

std::string random_hex(std::size_t num_bytes) {
    std::vector<uint8_t> buf(num_bytes, 0);
    if (RAND_bytes(buf.data(), static_cast<int>(buf.size())) != 1) {
        return {};
    }
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(num_bytes * 2);
    for (uint8_t b : buf) {
        out.push_back(kHex[(b >> 4) & 0xF]);
        out.push_back(kHex[b & 0xF]);
    }
    return out;
}

std::string random_setup_code(std::size_t len = 6) {
    static constexpr char kAlpha[] = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    std::vector<uint8_t> buf(len, 0);
    if (RAND_bytes(buf.data(), static_cast<int>(buf.size())) != 1) return {};
    std::string out;
    out.reserve(len);
    for (uint8_t b : buf) out.push_back(kAlpha[b % (sizeof(kAlpha) - 1)]);
    return out;
}

std::string bytes_to_hex(const uint8_t* data, std::size_t len) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (std::size_t i = 0; i < len; ++i) {
        out.push_back(kHex[(data[i] >> 4) & 0xF]);
        out.push_back(kHex[data[i] & 0xF]);
    }
    return out;
}

bool hex_to_bytes(const std::string& hex, std::vector<uint8_t>& out) {
    if (hex.size() % 2 != 0) return false;
    out.clear();
    out.reserve(hex.size() / 2);
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        const int hi = nib(hex[i]), lo = nib(hex[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return true;
}

std::string hash_webui_password(const std::string& password) {
    uint8_t salt[16]{};
    uint8_t dk[32]{};
    if (RAND_bytes(salt, sizeof(salt)) != 1) return {};
    if (PKCS5_PBKDF2_HMAC(
            password.data(), static_cast<int>(password.size()),
            salt, sizeof(salt), 210000, EVP_sha256(), sizeof(dk), dk) != 1) {
        return {};
    }
    return "pbkdf2_sha256$" + bytes_to_hex(salt, sizeof(salt)) + "$" + bytes_to_hex(dk, sizeof(dk));
}

bool verify_webui_password(const std::string& password, const std::string& stored) {
    if (stored.rfind("pbkdf2_sha256$", 0) != 0) return false;
    const std::size_t sep = stored.find('$', 14);
    if (sep == std::string::npos) return false;
    const std::string salt_hex = stored.substr(14, sep - 14);
    const std::string expected_hex = stored.substr(sep + 1);
    std::vector<uint8_t> salt;
    if (!hex_to_bytes(salt_hex, salt) || salt.size() < 8 || expected_hex.size() != 64) return false;
    uint8_t dk[32]{};
    if (PKCS5_PBKDF2_HMAC(
            password.data(), static_cast<int>(password.size()),
            salt.data(), static_cast<int>(salt.size()), 210000, EVP_sha256(), sizeof(dk), dk) != 1) {
        return false;
    }
    return crypto::constant_time_equals(bytes_to_hex(dk, sizeof(dk)), expected_hex);
}

bool is_loopback_host(const std::string& host) {
    return host == "127.0.0.1" || host == "::1" || host == "localhost" || host == "::ffff:127.0.0.1";
}

std::string extract_cookie(const httplib::Request& req, const std::string& name) {
    const std::string cookie_hdr = req.get_header_value("Cookie");
    if (cookie_hdr.empty()) return {};
    std::size_t pos = 0;
    while (pos < cookie_hdr.size()) {
        while (pos < cookie_hdr.size() && (cookie_hdr[pos] == ' ' || cookie_hdr[pos] == ';')) ++pos;
        const std::size_t eq = cookie_hdr.find('=', pos);
        if (eq == std::string::npos) break;
        const std::string key = cookie_hdr.substr(pos, eq - pos);
        const std::size_t semi = cookie_hdr.find(';', eq + 1);
        const std::string val = (semi == std::string::npos)
            ? cookie_hdr.substr(eq + 1)
            : cookie_hdr.substr(eq + 1, semi - (eq + 1));
        if (key == name) return val;
        if (semi == std::string::npos) break;
        pos = semi + 1;
    }
    return {};
}

std::string load_webui_index_html(const std::string& configured_dir) {
    const std::vector<std::filesystem::path> candidates = {
        std::filesystem::path(configured_dir) / "index.html",
        std::filesystem::path("webui") / "index.html",
        std::filesystem::path("../webui") / "index.html",
        std::filesystem::path("../../webui") / "index.html"
    };
    for (const auto& p : candidates) {
        std::error_code ec;
        if (std::filesystem::is_regular_file(p, ec)) {
            std::ifstream ifs(p, std::ios::binary);
            if (ifs.is_open()) {
                std::ostringstream ss;
                ss << ifs.rdbuf();
                return ss.str();
            }
        }
    }
    return R"(<!DOCTYPE html><html><body style="background:#0e1013;color:#e4e7ec;font-family:sans-serif;padding:32px">
<h2>MASS Portal Master Control Panel</h2><p>webui/index.html not found. Specify the folder via --webui-dir.</p></body></html>)";
}

std::optional<std::string> load_webui_root_asset(const std::string& configured_dir, const std::string& filename) {
    if (filename != "app.js") return std::nullopt;
    const std::vector<std::filesystem::path> candidates = {
        std::filesystem::path(configured_dir) / filename,
        std::filesystem::path("webui") / filename,
        std::filesystem::path("../webui") / filename,
        std::filesystem::path("../../webui") / filename
    };
    for (const auto& p : candidates) {
        std::error_code ec;
        if (std::filesystem::is_regular_file(p, ec)) {
            std::ifstream ifs(p, std::ios::binary);
            if (ifs.is_open()) {
                std::ostringstream ss;
                ss << ifs.rdbuf();
                return ss.str();
            }
        }
    }
    return std::nullopt;
}

std::optional<std::string> load_webui_vendor_asset(const std::string& configured_dir, const std::string& filename) {
    if (filename.empty() || filename.size() > 96) return std::nullopt;
    for (unsigned char ch : filename) {
        const bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                        (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-';
        if (!ok) return std::nullopt;
    }
    if (filename.find("..") != std::string::npos) return std::nullopt;
    const std::vector<std::filesystem::path> candidates = {
        std::filesystem::path(configured_dir) / "vendor" / filename,
        std::filesystem::path("webui") / "vendor" / filename,
        std::filesystem::path("../webui") / "vendor" / filename,
        std::filesystem::path("../../webui") / "vendor" / filename
    };
    for (const auto& p : candidates) {
        std::error_code ec;
        if (std::filesystem::is_regular_file(p, ec)) {
            std::ifstream ifs(p, std::ios::binary);
            if (ifs.is_open()) {
                std::ostringstream ss;
                ss << ifs.rdbuf();
                return ss.str();
            }
        }
    }
    return std::nullopt;
}

std::atomic<bool> g_webui_tls_active{false};

void apply_security_headers(httplib::Response& res, bool is_html = false) {
    res.set_header("X-Frame-Options", "DENY");
    res.set_header("X-Content-Type-Options", "nosniff");
    res.set_header("Referrer-Policy", "no-referrer");
    res.set_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
    res.set_header("Cross-Origin-Opener-Policy", "same-origin");
    res.set_header("Cross-Origin-Resource-Policy", "same-origin");
    res.set_header("Cache-Control", "no-store, max-age=0");
    if (g_webui_tls_active.load()) {
        res.set_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
    }
    if (is_html) {
        res.set_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "font-src 'self' data:; "
            "img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'");
    }
}

void send_webui_json(httplib::Response& res, int status, const nlohmann::json& j) {
    apply_security_headers(res, false);
    res.status = status;
    res.set_content(
        j.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace),
        "application/json; charset=utf-8");
}

bool verify_same_origin_post(const httplib::Request& req, httplib::Response& res) {
    const std::string sfs = req.get_header_value("Sec-Fetch-Site");
    if (!sfs.empty() && sfs != "same-origin" && sfs != "none") {
        send_webui_json(res, 403, {{"ok", false}, {"error", "Cross-site request blocked"}});
        return false;
    }
    const std::string origin = req.get_header_value("Origin");
    const std::string host = req.get_header_value("Host");
    if (!origin.empty() && !host.empty()) {
        const std::string expected_https = "https://" + host;
        if (g_webui_tls_active.load()) {
            if (origin != expected_https) {
                send_webui_json(res, 403, {{"ok", false}, {"error", "Origin mismatch (HTTPS required)"}});
                return false;
            }
        } else {
            const std::string expected_http = "http://" + host;
            if (origin != expected_http && origin != expected_https) {
                send_webui_json(res, 403, {{"ok", false}, {"error", "Origin mismatch"}});
                return false;
            }
        }
    }
    return true;
}

void write_token_file_safe(const std::string& token) {
    const std::string path = "webui_token.txt";
    (void)crypto::write_private_key_file_restricted(path, token + "\n");
}

struct SessionRecord {
    std::string csrf_token;
    WebUiIdentity ident;
    std::chrono::steady_clock::time_point expires_at;
};

struct MfaChallengeRecord {
    WebUiIdentity ident;
    std::chrono::steady_clock::time_point expires_at;
};

struct PendingMfaSetupRecord {
    std::string secret_b32;
    std::vector<std::string> recovery_hashes;
    std::chrono::steady_clock::time_point expires_at;
};

struct OidcStateRecord {
    std::string code_verifier;
    std::string nonce;
    std::chrono::steady_clock::time_point expires_at;
};

struct WebUiRuntimeState {
    std::string access_token;
    std::string setup_code;
    std::chrono::steady_clock::time_point recovery_expires_at;
    int recovery_uses_remaining = 3;
    bool use_tls = false;
    std::mutex mu;
    std::mutex mfa_mu;
    std::unordered_map<std::string, SessionRecord> sessions;
    std::unordered_map<std::string, MfaChallengeRecord> mfa_challenges;
    std::unordered_map<std::string, PendingMfaSetupRecord> pending_mfa_setups;
    std::unordered_map<std::string, OidcStateRecord> oidc_states;
    std::unordered_map<std::string, std::deque<std::chrono::steady_clock::time_point>> login_fails;
    std::unordered_map<std::string, std::chrono::steady_clock::time_point> locked_until;
    std::unordered_map<std::string, std::deque<std::chrono::steady_clock::time_point>> api_requests;

    static constexpr std::size_t kMaxRateMapEntries = 4096;

    void prune_rate_maps_locked(std::chrono::steady_clock::time_point now) {
        if (locked_until.size() >= kMaxRateMapEntries / 2) {
            for (auto it = locked_until.begin(); it != locked_until.end();) {
                if (it->second <= now) it = locked_until.erase(it);
                else ++it;
            }
        }
        if (login_fails.size() >= kMaxRateMapEntries / 2) {
            for (auto it = login_fails.begin(); it != login_fails.end();) {
                while (!it->second.empty() && now - it->second.front() > std::chrono::seconds(300)) {
                    it->second.pop_front();
                }
                if (it->second.empty()) it = login_fails.erase(it);
                else ++it;
            }
        }
        if (api_requests.size() >= kMaxRateMapEntries / 2) {
            for (auto it = api_requests.begin(); it != api_requests.end();) {
                while (!it->second.empty() && now - it->second.front() > std::chrono::seconds(60)) {
                    it->second.pop_front();
                }
                if (it->second.empty()) it = api_requests.erase(it);
                else ++it;
            }
        }
    }

    oidc::OidcDiscoveryCache oidc_cache;

    bool check_login_rate_limit(const std::string& key) {
        std::lock_guard<std::mutex> lk(mu);
        const auto now = std::chrono::steady_clock::now();
        prune_rate_maps_locked(now);
        if (auto it = locked_until.find(key); it != locked_until.end()) {
            if (it->second > now) return false;
            locked_until.erase(it);
        }
        auto it = login_fails.find(key);
        if (it == login_fails.end()) return true;
        auto& q = it->second;
        while (!q.empty() && now - q.front() > std::chrono::seconds(300)) {
            q.pop_front();
        }
        return q.size() < 5;
    }

    void record_login_failure(const std::string& key) {
        std::lock_guard<std::mutex> lk(mu);
        const auto now = std::chrono::steady_clock::now();
        prune_rate_maps_locked(now);
        if (login_fails.size() >= kMaxRateMapEntries && login_fails.find(key) == login_fails.end()) {
            return;
        }
        auto& q = login_fails[key];
        while (!q.empty() && now - q.front() > std::chrono::seconds(300)) {
            q.pop_front();
        }
        q.push_back(now);
        if (q.size() >= 5 && (locked_until.size() < kMaxRateMapEntries || locked_until.find(key) != locked_until.end())) {
            locked_until[key] = now + std::chrono::seconds(300);
        }
    }

    void clear_login_failures(const std::string& key) {
        std::lock_guard<std::mutex> lk(mu);
        login_fails.erase(key);
        locked_until.erase(key);
    }

    bool check_api_rate_limit(const std::string& ip) {
        std::lock_guard<std::mutex> lk(mu);
        const auto now = std::chrono::steady_clock::now();
        prune_rate_maps_locked(now);
        if (api_requests.size() >= kMaxRateMapEntries && api_requests.find(ip) == api_requests.end()) {
            return false;
        }
        auto& q = api_requests[ip];
        while (!q.empty() && now - q.front() > std::chrono::seconds(60)) {
            q.pop_front();
        }
        if (q.size() >= 180) return false;
        q.push_back(now);
        return true;
    }

    bool try_consume_recovery_token(const std::string& supplied) {
        std::lock_guard<std::mutex> lk(mu);
        if (access_token.empty() || recovery_uses_remaining <= 0) return false;
        if (std::chrono::steady_clock::now() > recovery_expires_at) return false;
        if (!crypto::constant_time_equals(supplied, access_token)) return false;
        --recovery_uses_remaining;
        return true;
    }

    std::string rotate_recovery_token(int ttl_hours = 24, int max_uses = 3) {
        const std::string next = random_hex(32);
        if (next.empty()) return {};
        {
            std::lock_guard<std::mutex> lk(mu);
            access_token = next;
            recovery_expires_at = std::chrono::steady_clock::now() + std::chrono::hours(std::clamp(ttl_hours, 1, 168));
            recovery_uses_remaining = std::clamp(max_uses, 1, 20);
        }
        write_token_file_safe(next);
        return next;
    }

    std::pair<bool, int> recovery_token_status() {
        std::lock_guard<std::mutex> lk(mu);
        const bool active = !access_token.empty() && recovery_uses_remaining > 0 &&
                            std::chrono::steady_clock::now() <= recovery_expires_at;
        return {active, active ? recovery_uses_remaining : 0};
    }

    std::pair<std::string, std::string> create_session(const WebUiIdentity& ident = WebUiIdentity{}) {
        std::lock_guard<std::mutex> lk(mu);
        const auto now = std::chrono::steady_clock::now();
        for (auto it = sessions.begin(); it != sessions.end();) {
            if (it->second.expires_at < now) it = sessions.erase(it);
            else ++it;
        }
        const std::string sid = random_hex(32);
        const std::string csrf = random_hex(24);
        sessions[sid] = SessionRecord{csrf, ident, now + std::chrono::hours(12)};
        return {sid, csrf};
    }

    std::optional<SessionRecord> validate_session_record(const std::string& sid) {
        if (sid.empty()) return std::nullopt;
        std::lock_guard<std::mutex> lk(mu);
        const auto it = sessions.find(sid);
        if (it == sessions.end()) return std::nullopt;
        if (it->second.expires_at < std::chrono::steady_clock::now()) {
            sessions.erase(it);
            return std::nullopt;
        }
        return it->second;
    }

    std::optional<std::string> validate_session(const std::string& sid) {
        auto rec = validate_session_record(sid);
        if (!rec) return std::nullopt;
        return rec->csrf_token;
    }

    void revoke_session(const std::string& sid) {
        if (sid.empty()) return;
        std::lock_guard<std::mutex> lk(mu);
        sessions.erase(sid);
    }

    void revoke_all_sessions() {
        std::lock_guard<std::mutex> lk(mu);
        sessions.clear();
    }

    void revoke_user_sessions(const std::string& username) {
        if (username.empty()) return;
        std::lock_guard<std::mutex> lk(mu);
        for (auto it = sessions.begin(); it != sessions.end();) {
            if (it->second.ident.username == username) it = sessions.erase(it);
            else ++it;
        }
        for (auto it = mfa_challenges.begin(); it != mfa_challenges.end();) {
            if (it->second.ident.username == username) it = mfa_challenges.erase(it);
            else ++it;
        }
        pending_mfa_setups.erase(username);
    }
};

std::string extract_api_key_header(const httplib::Request& req) {
    std::string k = req.get_header_value("X-MASS-API-Key");
    if (!k.empty()) return k;
    const std::string auth = req.get_header_value("Authorization");
    if (auth.rfind("Bearer ", 0) == 0 && auth.size() > 7) {
        return auth.substr(7);
    }
    return {};
}

bool require_webui_auth_ident(
    WebUiRuntimeState& state,
    const WebUiCallbacks& cb,
    const httplib::Request& req,
    httplib::Response& res,
    bool require_csrf,
    WebUiIdentity& out_ident,
    std::size_t max_body_bytes = 2 * 1024 * 1024) {
    const std::string ip = req.remote_addr.empty() ? "unknown" : req.remote_addr;
    const bool is_desktop_view = (req.path.rfind("/api/desktop/", 0) == 0);
    if (!is_desktop_view && !state.check_api_rate_limit(ip)) {
        send_webui_json(res, 429, {{"ok", false}, {"error", "API rate limit exceeded. Slow down and retry."}});
        return false;
    }
    if (max_body_bytes > 0 && req.body.size() > max_body_bytes) {
        send_webui_json(res, 413, {{"ok", false}, {"error", "Request body exceeds allowed size limit"}});
        return false;
    }
    const std::string api_key = extract_api_key_header(req);
    if (!api_key.empty() && cb.authenticate_api_key) {
        if (auto id = cb.authenticate_api_key(api_key)) {
            out_ident = *id;
            out_ident.is_api_key = true;
            return true;
        }
        send_webui_json(res, 401, {{"ok", false}, {"error", "Invalid or revoked API key"}});
        return false;
    }
    const std::string sid = extract_cookie(req, "mass_webui_sid");
    const auto rec = state.validate_session_record(sid);
    if (!rec) {
        send_webui_json(res, 401, {{"ok", false}, {"error", "Authentication required"}});
        return false;
    }
    if (require_csrf) {
        if (!verify_same_origin_post(req, res)) return false;
        const std::string got_csrf = req.get_header_value("X-MASS-CSRF");
        if (got_csrf.empty() || !crypto::constant_time_equals(got_csrf, rec->csrf_token)) {
            send_webui_json(res, 403, {{"ok", false}, {"error", "Invalid or missing CSRF token"}});
            return false;
        }
    }
    out_ident = rec->ident;
    return true;
}

bool require_webui_auth(
    WebUiRuntimeState& state,
    const WebUiCallbacks& cb,
    const httplib::Request& req,
    httplib::Response& res,
    bool require_csrf,
    const std::string& required_capability = "",
    WebUiIdentity* out_ident = nullptr,
    std::size_t max_body_bytes = 2 * 1024 * 1024) {
    WebUiIdentity ident;
    if (!require_webui_auth_ident(state, cb, req, res, require_csrf, ident, max_body_bytes)) {
        return false;
    }
    if (!required_capability.empty()) {
        const auto role = rmm::parse_rbac_role(ident.role).value_or(rmm::RbacRole::ReadOnly);
        if (!rmm::role_has_capability(role, required_capability)) {
            send_webui_json(res, 403, {
                {"ok", false},
                {"error", "Insufficient RBAC permission: " + required_capability + " (role=" + ident.role + ")"}
            });
            return false;
        }
    }
    if (out_ident) *out_ident = ident;
    return true;
}

template <typename ServerT>
void mount_webui_routes(
    ServerT& svr,
    const WebUiConfig& cfg,
    const WebUiCallbacks& cb,
    WebUiRuntimeState& state) {

    const std::string webui_dir = cfg.webui_dir;
    const WebUiCallbacks* cbp = &cb;
    WebUiRuntimeState* st = &state;

    svr.Get("/", [webui_dir](const httplib::Request&, httplib::Response& res) {
        apply_security_headers(res, true);
        res.status = 200;
        res.set_content(load_webui_index_html(webui_dir), "text/html; charset=utf-8");
    });

    svr.Get("/app.js", [webui_dir](const httplib::Request& /*req*/, httplib::Response& res) {
        auto asset = load_webui_root_asset(webui_dir, "app.js");
        if (!asset) {
            apply_security_headers(res, false);
            res.status = 404;
            res.set_content("Not found", "text/plain; charset=utf-8");
            return;
        }
        apply_security_headers(res, false);
        res.status = 200;
        res.set_content(*asset, "application/javascript; charset=utf-8");
    });

    svr.Get(R"(/vendor/([A-Za-z0-9._-]+))", [webui_dir](const httplib::Request& req, httplib::Response& res) {
        const std::string fname = req.matches.size() > 1 ? req.matches[1].str() : "";
        auto asset = load_webui_vendor_asset(webui_dir, fname);
        if (!asset) {
            apply_security_headers(res, false);
            res.status = 404;
            res.set_content("Not found", "text/plain; charset=utf-8");
            return;
        }
        apply_security_headers(res, false);
        res.set_header("Cache-Control", "public, max-age=86400");
        std::string mime = "application/octet-stream";
        if (fname.size() >= 3 && fname.substr(fname.size() - 3) == ".js") {
            mime = "application/javascript; charset=utf-8";
        } else if (fname.size() >= 4 && fname.substr(fname.size() - 4) == ".css") {
            mime = "text/css; charset=utf-8";
        }
        res.status = 200;
        res.set_content(std::move(*asset), mime);
    });

    svr.Get("/api/auth/status", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        const std::string sid = extract_cookie(req, "mass_webui_sid");
        const auto rec = st->validate_session_record(sid);
        const bool pwd_set = cbp->get_password_hash && !cbp->get_password_hash().empty();
        const bool is_proxied =
            req.has_header("CF-Ray") || req.has_header("CF-Connecting-IP") ||
            req.has_header("X-Forwarded-For") || req.has_header("Forwarded");
        const bool is_local = is_loopback_host(req.remote_addr) && !is_proxied;
        nlohmann::json out = {
            {"authenticated", rec.has_value()},
            {"password_configured", pwd_set},
            {"is_local_client", is_local}
        };
        if (rec) {
            out["csrf_token"] = rec->csrf_token;
            out["username"] = rec->ident.username;
            out["role"] = rec->ident.role;
            out["client_scope_id"] = rec->ident.client_scope_id;
            if (rec->ident.role == "admin") {
                const auto [rt_active, rt_uses] = st->recovery_token_status();
                out["recovery_token_active"] = rt_active;
                out["recovery_token_remaining_uses"] = rt_uses;
            }
        }
        send_webui_json(res, 200, out);
    });

    svr.Post("/api/auth/setup", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!verify_same_origin_post(req, res)) return;
        const std::string ip = req.remote_addr.empty() ? "unknown" : req.remote_addr;
        if (!st->check_login_rate_limit(ip)) {
            send_webui_json(res, 429, {{"ok", false}, {"error", "Too many attempts. Locked out for 5 minutes."}});
            return;
        }
        if (!cbp->get_password_hash || !cbp->set_password_hash) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "Password storage unavailable"}});
            return;
        }
        if (!cbp->get_password_hash().empty()) {
            send_webui_json(res, 409, {{"ok", false}, {"error", "Master password is already configured. Sign in instead."}});
            return;
        }
        const auto body = nlohmann::json::parse(req.body, nullptr, false);
        if (!body.is_object() || !body.contains("password") || !body["password"].is_string()) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "password is required"}});
            return;
        }
        const std::string pw = body["password"].get<std::string>();
        std::string pw_err;
        if (!validate_strong_password(pw, pw_err)) {
            send_webui_json(res, 400, {{"ok", false}, {"error", pw_err}});
            return;
        }
        const bool is_proxied =
            req.has_header("CF-Ray") || req.has_header("CF-Connecting-IP") ||
            req.has_header("X-Forwarded-For") || req.has_header("Forwarded");
        const bool is_local = is_loopback_host(ip) && !is_proxied;
        if (!is_local) {
            std::string code = body.value("setup_code", "");
            for (char& c : code) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
            if (code.empty() || !crypto::constant_time_equals(code, st->setup_code)) {
                st->record_login_failure(ip);
                send_webui_json(res, 401, {{"ok", false}, {"error", "Invalid 6-character Setup Code from Master terminal."}});
                return;
            }
        }
        const std::string hashed = hash_webui_password(pw);
        if (hashed.empty() || !cbp->set_password_hash(hashed)) {
            send_webui_json(res, 500, {{"ok", false}, {"error", "Failed to save Master password"}});
            return;
        }
        if (cbp->on_auth_audit) cbp->on_auth_audit("webui_password_setup", "ok");
        const auto [sid, csrf] = st->create_session();
        std::string cookie = "mass_webui_sid=" + sid + "; HttpOnly; SameSite=Strict; Path=/";
        if (st->use_tls) cookie += "; Secure";
        res.set_header("Set-Cookie", cookie);
        send_webui_json(res, 200, {{"ok", true}, {"csrf_token", csrf}, {"password_configured", true}});
    });

    svr.Post("/api/auth/login", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!verify_same_origin_post(req, res)) return;
        const std::string ip = req.remote_addr.empty() ? "unknown" : req.remote_addr;
        if (!st->check_login_rate_limit(ip)) {
            send_webui_json(res, 429, {{"ok", false}, {"error", "Too many failed attempts. Locked out for 5 minutes."}});
            return;
        }
        const auto body = nlohmann::json::parse(req.body, nullptr, false);
        if (!body.is_object()) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "Invalid JSON"}});
            return;
        }
        std::string supplied;
        if (body.contains("password") && body["password"].is_string()) {
            supplied = body["password"].get<std::string>();
        } else if (body.contains("token") && body["token"].is_string()) {
            supplied = body["token"].get<std::string>();
        }
        if (supplied.empty()) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "Password or recovery token is required"}});
            return;
        }
        const std::string username = body.value("username", "");
        const std::string acct_key = "acct:" + (username.empty() ? std::string("admin") : username);
        if (!st->check_login_rate_limit(acct_key)) {
            send_webui_json(res, 429, {{"ok", false}, {"error", "Account temporarily locked due to failed logins. Wait 5 minutes."}});
            return;
        }
        WebUiIdentity ident;
        bool authed = false;
        bool used_recovery = false;
        if (!username.empty() && username != "admin" && cbp->authenticate_rbac_user) {
            if (auto u = cbp->authenticate_rbac_user(username, supplied)) {
                ident = *u;
                authed = true;
            }
        } else {
            if (cbp->get_password_hash) {
                const std::string stored = cbp->get_password_hash();
                if (!stored.empty() && verify_webui_password(supplied, stored)) {
                    authed = true;
                }
            }
            if (!authed && st->try_consume_recovery_token(supplied)) {
                authed = true;
                used_recovery = true;
            }
            if (authed) {
                ident = WebUiIdentity{"admin", "admin", 0, false};
            }
        }
        if (!authed) {
            st->record_login_failure(ip);
            st->record_login_failure(acct_key);
            if (cbp->on_auth_audit) cbp->on_auth_audit("webui_login:" + acct_key, "rejected");
            send_webui_json(res, 401, {{"ok", false}, {"error", "Invalid credentials"}});
            return;
        }
        st->clear_login_failures(acct_key);
        if (!used_recovery && cbp->get_user_mfa) {
            const auto mfa = cbp->get_user_mfa(ident.username);
            if (mfa.value("enabled", false) && !mfa.value("secret_enc", "").empty()) {
                const std::string ch = crypto::generate_nonce_hex(16);
                {
                    std::lock_guard<std::mutex> lk(st->mu);
                    const auto now = std::chrono::steady_clock::now();
                    for (auto it = st->mfa_challenges.begin(); it != st->mfa_challenges.end();) {
                        if (it->second.expires_at < now) it = st->mfa_challenges.erase(it);
                        else ++it;
                    }
                    st->mfa_challenges[ch] = MfaChallengeRecord{ident, now + std::chrono::seconds(120)};
                }
                send_webui_json(res, 200, {
                    {"ok", true},
                    {"mfa_required", true},
                    {"mfa_challenge", ch},
                    {"expires_in_sec", 120}
                });
                return;
            }
        }
        if (cbp->on_auth_audit) {
            cbp->on_auth_audit(
                "webui_login:" + ident.username + ":" + ident.role + (used_recovery ? ":recovery_token" : ""), "ok");
        }
        const auto [sid, csrf] = st->create_session(ident);
        std::string cookie = "mass_webui_sid=" + sid + "; HttpOnly; SameSite=Strict; Path=/";
        if (st->use_tls) cookie += "; Secure";
        res.set_header("Set-Cookie", cookie);
        send_webui_json(res, 200, {
            {"ok", true},
            {"csrf_token", csrf},
            {"username", ident.username},
            {"role", ident.role},
            {"client_scope_id", ident.client_scope_id}
        });
    });

    svr.Post("/api/auth/mfa/verify", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!verify_same_origin_post(req, res)) return;
        const std::string ip = req.remote_addr.empty() ? "unknown" : req.remote_addr;
        if (!st->check_login_rate_limit("mfa:" + ip)) {
            send_webui_json(res, 429, {{"ok", false}, {"error", "Too many MFA attempts. Locked out for 5 minutes."}});
            return;
        }
        const auto body = nlohmann::json::parse(req.body, nullptr, false);
        if (!body.is_object()) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "Invalid JSON"}});
            return;
        }
        const std::string challenge = body.value("mfa_challenge", "");
        const std::string code = body.value("code", "");
        if (challenge.empty() || code.empty()) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "mfa_challenge and code are required"}});
            return;
        }
        WebUiIdentity ident;
        {
            std::lock_guard<std::mutex> lk(st->mu);
            const auto it = st->mfa_challenges.find(challenge);
            if (it == st->mfa_challenges.end() || it->second.expires_at < std::chrono::steady_clock::now()) {
                if (it != st->mfa_challenges.end()) st->mfa_challenges.erase(it);
                send_webui_json(res, 401, {{"ok", false}, {"error", "MFA challenge expired or invalid"}});
                return;
            }
            ident = it->second.ident;
            st->mfa_challenges.erase(it); // Single-use challenge
        }
        if (!cbp->get_user_mfa || !cbp->update_user_totp_last_step) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "MFA store unavailable"}});
            return;
        }
        const std::string acct_key = "mfa_acct:" + ident.username;
        if (!st->check_login_rate_limit(acct_key)) {
            send_webui_json(res, 429, {{"ok", false}, {"error", "Account MFA verification locked out for 5 minutes."}});
            return;
        }
        bool ok_mfa = false;
        {
            std::lock_guard<std::mutex> mfa_lk(st->mfa_mu);
            const auto mfa = cbp->get_user_mfa(ident.username);
            const auto secret_opt = rmm::unprotect_secret(mfa.value("secret_enc", ""));
            if (!mfa.value("enabled", false) || !secret_opt || secret_opt->empty()) {
                send_webui_json(res, 401, {{"ok", false}, {"error", "MFA secret unavailable"}});
                return;
            }
            std::int64_t matched_step = 0;
            if (rmm::verify_totp_sha1(*secret_opt, code, 0, 1, mfa.value("last_step", static_cast<std::int64_t>(0)), &matched_step)) {
                ok_mfa = cbp->update_user_totp_last_step(ident.username, matched_step);
            } else {
                const nlohmann::json rc_arr = nlohmann::json::parse(mfa.value("recovery_codes_json", "[]"), nullptr, false);
                if (rc_arr.is_array()) {
                    nlohmann::json remaining = nlohmann::json::array();
                    bool used_one = false;
                    for (const nlohmann::json& entry : rc_arr) {
                        if (!used_one && entry.is_string() && verify_password_pbkdf2(code, entry.get_ref<const std::string&>())) {
                            used_one = true;
                            continue;
                        }
                        remaining.push_back(entry);
                    }
                    if (used_one && cbp->set_user_mfa) {
                        ok_mfa = cbp->set_user_mfa(ident.username, true, mfa.value("secret_enc", ""), remaining.dump());
                    }
                }
            }
        }
        if (!ok_mfa) {
            st->record_login_failure("mfa:" + ip);
            st->record_login_failure(acct_key);
            if (cbp->on_auth_audit) cbp->on_auth_audit("webui_mfa:" + ident.username, "rejected");
            send_webui_json(res, 401, {{"ok", false}, {"error", "Invalid or replayed MFA code"}});
            return;
        }
        st->clear_login_failures("mfa:" + ip);
        st->clear_login_failures(acct_key);
        if (cbp->on_auth_audit) cbp->on_auth_audit("webui_mfa:" + ident.username, "ok");
        const auto [sid, csrf] = st->create_session(ident);
        std::string cookie = "mass_webui_sid=" + sid + "; HttpOnly; SameSite=Strict; Path=/";
        if (st->use_tls) cookie += "; Secure";
        res.set_header("Set-Cookie", cookie);
        send_webui_json(res, 200, {
            {"ok", true},
            {"csrf_token", csrf},
            {"username", ident.username},
            {"role", ident.role},
            {"client_scope_id", ident.client_scope_id}
        });
    });

    svr.Post("/api/auth/mfa/setup", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        WebUiIdentity ident;
        if (!require_webui_auth(*st, *cbp, req, res, true, "read_fleet", &ident)) return;
        const std::string acct_key = "mfa_setup:" + ident.username;
        if (!st->check_login_rate_limit(acct_key)) {
            send_webui_json(res, 429, {{"ok", false}, {"error", "Too many MFA setup attempts. Locked out for 5 minutes."}});
            return;
        }
        const auto body = req.body.empty() ? nlohmann::json::object() : nlohmann::json::parse(req.body, nullptr, false);
        if (cbp->get_user_mfa) {
            const auto existing = cbp->get_user_mfa(ident.username);
            if (existing.value("enabled", false)) {
                const std::string cur_code = body.is_object() ? body.value("current_code", body.value("code", "")) : "";
                const auto cur_secret = rmm::unprotect_secret(existing.value("secret_enc", ""));
                std::int64_t step = 0;
                std::lock_guard<std::mutex> mfa_lk(st->mfa_mu);
                if (!cur_secret || cur_code.empty() ||
                    !rmm::verify_totp_sha1(*cur_secret, cur_code, 0, 1, existing.value("last_step", static_cast<std::int64_t>(0)), &step)) {
                    st->record_login_failure(acct_key);
                    send_webui_json(res, 401, {{"ok", false}, {"error", "Current TOTP code required to replace existing MFA"}});
                    return;
                }
                if (cbp->update_user_totp_last_step) cbp->update_user_totp_last_step(ident.username, step);
            }
        }
        st->clear_login_failures(acct_key);
        const std::string secret_b32 = rmm::generate_totp_secret_base32(20);
        if (secret_b32.empty()) {
            send_webui_json(res, 500, {{"ok", false}, {"error", "Failed to generate TOTP secret"}});
            return;
        }
        nlohmann::json plain_codes = nlohmann::json::array();
        std::vector<std::string> hashes;
        for (int i = 0; i < 8; ++i) {
            const std::string rc = crypto::generate_nonce_hex(5);
            plain_codes.push_back(rc);
            hashes.push_back(hash_password_pbkdf2(rc));
        }
        {
            std::lock_guard<std::mutex> lk(st->mu);
            st->pending_mfa_setups[ident.username] = PendingMfaSetupRecord{
                secret_b32, std::move(hashes), std::chrono::steady_clock::now() + std::chrono::minutes(10)};
        }
        const std::string uri = "otpauth://totp/MAST:" + ident.username + "?secret=" + secret_b32 + "&issuer=MAST";
        send_webui_json(res, 200, {
            {"ok", true},
            {"secret_base32", secret_b32},
            {"otpauth_uri", uri},
            {"recovery_codes", std::move(plain_codes)}
        });
    });

    svr.Post("/api/auth/mfa/confirm", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        WebUiIdentity ident;
        if (!require_webui_auth(*st, *cbp, req, res, true, "read_fleet", &ident)) return;
        const std::string acct_key = "mfa_confirm:" + ident.username;
        if (!st->check_login_rate_limit(acct_key)) {
            send_webui_json(res, 429, {{"ok", false}, {"error", "Too many MFA confirm attempts. Locked out for 5 minutes."}});
            return;
        }
        if (!cbp->set_user_mfa) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "MFA store unavailable"}});
            return;
        }
        const auto body = nlohmann::json::parse(req.body, nullptr, false);
        const std::string code = body.is_object() ? body.value("code", "") : "";
        PendingMfaSetupRecord setup;
        {
            std::lock_guard<std::mutex> lk(st->mu);
            const auto it = st->pending_mfa_setups.find(ident.username);
            if (it == st->pending_mfa_setups.end() || it->second.expires_at < std::chrono::steady_clock::now()) {
                send_webui_json(res, 400, {{"ok", false}, {"error", "No pending MFA setup; call /api/auth/mfa/setup first"}});
                return;
            }
            setup = it->second;
        }
        std::int64_t step = 0;
        if (!rmm::verify_totp_sha1(setup.secret_b32, code, 0, 1, 0, &step)) {
            st->record_login_failure(acct_key);
            send_webui_json(res, 400, {{"ok", false}, {"error", "Invalid verification code"}});
            return;
        }
        {
            std::lock_guard<std::mutex> mfa_lk(st->mfa_mu);
            nlohmann::json hash_arr = nlohmann::json::array();
            for (const auto& h : setup.recovery_hashes) hash_arr.push_back(h);
            if (!cbp->set_user_mfa(ident.username, true, rmm::protect_secret(setup.secret_b32), hash_arr.dump())) {
                send_webui_json(res, 500, {{"ok", false}, {"error", "Failed to save MFA configuration"}});
                return;
            }
            if (cbp->update_user_totp_last_step) cbp->update_user_totp_last_step(ident.username, step);
        }
        st->clear_login_failures(acct_key);
        const std::string cur_sid = extract_cookie(req, "mass_webui_sid");
        {
            std::lock_guard<std::mutex> lk(st->mu);
            st->pending_mfa_setups.erase(ident.username);
            for (auto it = st->sessions.begin(); it != st->sessions.end();) {
                if (it->second.ident.username == ident.username && it->first != cur_sid) it = st->sessions.erase(it);
                else ++it;
            }
        }
        if (cbp->on_auth_audit) cbp->on_auth_audit("webui_mfa_enabled:" + ident.username, "ok");
        send_webui_json(res, 200, {{"ok", true}, {"mfa_enabled", true}});
    });

    svr.Post("/api/auth/mfa/disable", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        WebUiIdentity ident;
        if (!require_webui_auth(*st, *cbp, req, res, true, "read_fleet", &ident)) return;
        const std::string acct_key = "mfa_disable:" + ident.username;
        if (!st->check_login_rate_limit(acct_key)) {
            send_webui_json(res, 429, {{"ok", false}, {"error", "Too many MFA disable attempts. Locked out for 5 minutes."}});
            return;
        }
        if (!cbp->get_user_mfa || !cbp->set_user_mfa) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "MFA store unavailable"}});
            return;
        }
        const auto body = nlohmann::json::parse(req.body, nullptr, false);
        const std::string code = body.is_object() ? body.value("code", "") : "";
        bool disabled_ok = false;
        {
            std::lock_guard<std::mutex> mfa_lk(st->mfa_mu);
            const auto mfa = cbp->get_user_mfa(ident.username);
            const auto secret_opt = rmm::unprotect_secret(mfa.value("secret_enc", ""));
            std::int64_t matched_step = 0;
            if (!mfa.value("enabled", false) || !secret_opt ||
                !rmm::verify_totp_sha1(*secret_opt, code, 0, 1, mfa.value("last_step", static_cast<std::int64_t>(0)), &matched_step)) {
                disabled_ok = false;
            } else {
                if (cbp->update_user_totp_last_step) cbp->update_user_totp_last_step(ident.username, matched_step);
                disabled_ok = cbp->set_user_mfa(ident.username, false, "", "[]");
            }
        }
        if (!disabled_ok) {
            st->record_login_failure(acct_key);
            send_webui_json(res, 401, {{"ok", false}, {"error", "Valid current TOTP code required to disable MFA"}});
            return;
        }
        st->clear_login_failures(acct_key);
        const std::string cur_sid = extract_cookie(req, "mass_webui_sid");
        {
            std::lock_guard<std::mutex> lk(st->mu);
            for (auto it = st->sessions.begin(); it != st->sessions.end();) {
                if (it->second.ident.username == ident.username && it->first != cur_sid) it = st->sessions.erase(it);
                else ++it;
            }
        }
        if (cbp->on_auth_audit) cbp->on_auth_audit("webui_mfa_disabled:" + ident.username, "ok");
        send_webui_json(res, 200, {{"ok", true}, {"mfa_enabled", false}});
    });

    svr.Get("/api/auth/oidc/status", [cbp](const httplib::Request&, httplib::Response& res) {
        nlohmann::json out = cbp->get_oidc_public_status
            ? cbp->get_oidc_public_status()
            : nlohmann::json{{"ok", true}, {"enabled", false}};
        out["ok"] = true;
        out["experimental"] = false;
        out["callback_implemented"] = true;
        send_webui_json(res, 200, out);
    });

    svr.Get("/api/auth/oidc/login", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        const std::string ip = req.remote_addr.empty() ? "unknown" : req.remote_addr;
        if (!st->check_login_rate_limit("oidc:" + ip)) {
            send_webui_json(res, 429, {{"ok", false}, {"error", "Too many OIDC attempts. Retry shortly."}});
            return;
        }
        if (!cbp->get_oidc_full_config) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "OIDC store unavailable"}});
            return;
        }
        const nlohmann::json cfg = cbp->get_oidc_full_config();
        if (!cfg.value("enabled", false)) {
            send_webui_json(res, 404, {{"ok", false}, {"error", "OIDC SSO is not enabled"}});
            return;
        }
        const std::string issuer = cfg.value("issuer_url", "");
        const std::string client_id = cfg.value("client_id", "");
        const std::string redirect_uri = cfg.value("redirect_uri", "");
        const std::string scopes = cfg.value("scopes", "openid profile email");
        if (issuer.empty() || client_id.empty() || redirect_uri.empty()) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "OIDC configuration incomplete"}});
            return;
        }
        const bool allow_local_http = (issuer.rfind("http://127.0.0.1", 0) == 0 || issuer.rfind("http://localhost", 0) == 0);
        const auto disc = st->oidc_cache.fetch_discovery(issuer, allow_local_http);
        if (!disc.ok) {
            send_webui_json(res, 502, {{"ok", false}, {"error", "OIDC discovery failed: " + disc.error}});
            return;
        }
        const auto pkce = oidc::generate_pkce_s256();
        const std::string state_tok = random_hex(24);
        const std::string nonce = random_hex(24);
        const std::string bind_tok = random_hex(24);
        if (pkce.code_verifier.empty() || state_tok.empty() || nonce.empty() || bind_tok.empty()) {
            send_webui_json(res, 500, {{"ok", false}, {"error", "CSPRNG failure"}});
            return;
        }
        {
            std::lock_guard<std::mutex> lk(st->mu);
            const auto now = std::chrono::steady_clock::now();
            for (auto it = st->oidc_states.begin(); it != st->oidc_states.end();) {
                if (it->second.expires_at < now) it = st->oidc_states.erase(it);
                else ++it;
            }
            if (st->oidc_states.size() >= 512) {
                send_webui_json(res, 429, {{"ok", false}, {"error", "Too many concurrent OIDC logins"}});
                return;
            }
            st->oidc_states[state_tok] = OidcStateRecord{
                pkce.code_verifier, nonce + ":" + bind_tok, now + std::chrono::seconds(300)};
        }
        std::string bind_cookie = "mass_oidc_bind=" + bind_tok + "; HttpOnly; SameSite=Lax; Path=/api/auth/oidc/callback; Max-Age=300";
        if (st->use_tls) bind_cookie += "; Secure";
        res.set_header("Set-Cookie", bind_cookie);

        const std::string sep = (disc.authorization_endpoint.find('?') == std::string::npos) ? "?" : "&";
        const std::string auth_url =
            disc.authorization_endpoint + sep +
            "response_type=code" +
            "&client_id=" + oidc::url_encode_component(client_id) +
            "&redirect_uri=" + oidc::url_encode_component(redirect_uri) +
            "&scope=" + oidc::url_encode_component(scopes) +
            "&state=" + oidc::url_encode_component(state_tok) +
            "&nonce=" + oidc::url_encode_component(nonce) +
            "&code_challenge=" + oidc::url_encode_component(pkce.code_challenge) +
            "&code_challenge_method=S256";
        apply_security_headers(res, false);
        res.set_redirect(auth_url, 302);
    });

    svr.Get("/api/auth/oidc/callback", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        const std::string ip = req.remote_addr.empty() ? "unknown" : req.remote_addr;
        if (!st->check_login_rate_limit("oidc_cb:" + ip)) {
            send_webui_json(res, 429, {{"ok", false}, {"error", "Too many OIDC callback attempts"}});
            return;
        }
        std::string clear_bind = "mass_oidc_bind=; HttpOnly; SameSite=Lax; Path=/api/auth/oidc/callback; Max-Age=0";
        if (st->use_tls) clear_bind += "; Secure";
        res.set_header("Set-Cookie", clear_bind);

        if (!req.has_param("state") || !req.has_param("code")) {
            st->record_login_failure("oidc_cb:" + ip);
            send_webui_json(res, 400, {{"ok", false}, {"error", "Missing OIDC state or code"}});
            return;
        }
        const std::string state_tok = req.get_param_value("state");
        const std::string code = req.get_param_value("code");
        const std::string bind_cookie = extract_cookie(req, "mass_oidc_bind");
        OidcStateRecord rec;
        {
            std::lock_guard<std::mutex> lk(st->mu);
            auto it = st->oidc_states.find(state_tok);
            if (it == st->oidc_states.end() || it->second.expires_at < std::chrono::steady_clock::now()) {
                if (it != st->oidc_states.end()) st->oidc_states.erase(it);
                st->record_login_failure("oidc_cb:" + ip);
                send_webui_json(res, 401, {{"ok", false}, {"error", "Invalid or expired OIDC state"}});
                return;
            }
            rec = std::move(it->second);
            st->oidc_states.erase(it);
        }
        const auto sep_pos = rec.nonce.find(':');
        if (sep_pos == std::string::npos) {
            send_webui_json(res, 500, {{"ok", false}, {"error", "Malformed OIDC state record"}});
            return;
        }
        const std::string expected_nonce = rec.nonce.substr(0, sep_pos);
        const std::string expected_bind = rec.nonce.substr(sep_pos + 1);
        if (bind_cookie.empty() || !crypto::constant_time_equals(bind_cookie, expected_bind)) {
            st->record_login_failure("oidc_cb:" + ip);
            send_webui_json(res, 401, {{"ok", false}, {"error", "OIDC browser binding mismatch"}});
            return;
        }

        if (!cbp->get_oidc_full_config) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "OIDC store unavailable"}});
            return;
        }
        const nlohmann::json cfg = cbp->get_oidc_full_config();
        if (!cfg.value("enabled", false)) {
            send_webui_json(res, 404, {{"ok", false}, {"error", "OIDC SSO is disabled"}});
            return;
        }
        const std::string issuer = cfg.value("issuer_url", "");
        const std::string client_id = cfg.value("client_id", "");
        const std::string client_secret = cfg.value("client_secret", "");
        const std::string redirect_uri = cfg.value("redirect_uri", "");
        const std::string group_claim = cfg.value("group_claim", "groups");
        const nlohmann::json role_map = nlohmann::json::parse(cfg.value("role_map_json", "{}"), nullptr, false);
        const bool allow_local_http = (issuer.rfind("http://127.0.0.1", 0) == 0 || issuer.rfind("http://localhost", 0) == 0);

        const auto disc = st->oidc_cache.fetch_discovery(issuer, allow_local_http);
        if (!disc.ok) {
            send_webui_json(res, 502, {{"ok", false}, {"error", "OIDC discovery failed: " + disc.error}});
            return;
        }
        std::string tex_err;
        const auto token_res = st->oidc_cache.exchange_code(
            disc.token_endpoint, code, rec.code_verifier, redirect_uri,
            client_id, client_secret, allow_local_http, &tex_err);
        if (!token_res || !token_res->contains("id_token") || !(*token_res)["id_token"].is_string()) {
            st->record_login_failure("oidc_cb:" + ip);
            send_webui_json(res, 401, {{"ok", false}, {"error", tex_err.empty() ? "Token response missing id_token" : tex_err}});
            return;
        }
        const std::string id_token = (*token_res)["id_token"].get<std::string>();
        std::string jwks_err;
        auto jwks = st->oidc_cache.fetch_jwks(disc.jwks_uri, false, allow_local_http, &jwks_err);
        if (!jwks) {
            send_webui_json(res, 502, {{"ok", false}, {"error", "JWKS fetch failed: " + jwks_err}});
            return;
        }
        auto vr = oidc::verify_oidc_id_token(id_token, *jwks, issuer, client_id, expected_nonce, 0);
        if (!vr.ok && vr.error.find("No matching JWK") != std::string::npos) {
            if (auto jwks2 = st->oidc_cache.fetch_jwks(disc.jwks_uri, true, allow_local_http, &jwks_err)) {
                vr = oidc::verify_oidc_id_token(id_token, *jwks2, issuer, client_id, expected_nonce, 0);
            }
        }
        if (!vr.ok) {
            st->record_login_failure("oidc_cb:" + ip);
            if (cbp->on_auth_audit) cbp->on_auth_audit("webui_oidc:verify_failed", "rejected");
            send_webui_json(res, 401, {{"ok", false}, {"error", "ID token rejected: " + vr.error}});
            return;
        }
        const auto mapped = oidc::map_oidc_claims_to_rbac(vr.claims, group_claim, role_map);
        if (!mapped.ok) {
            if (cbp->on_auth_audit) cbp->on_auth_audit("webui_oidc:" + mapped.username, "denied_unmapped");
            send_webui_json(res, 403, {{"ok", false}, {"error", mapped.error}});
            return;
        }
        st->clear_login_failures("oidc_cb:" + ip);
        WebUiIdentity ident{mapped.username, mapped.role, mapped.client_scope_id, false};
        const auto [sid, csrf] = st->create_session(ident);
        (void)csrf;
        if (cbp->on_auth_audit) cbp->on_auth_audit("webui_oidc_login:" + ident.username + ":" + ident.role, "ok");
        std::string sid_cookie = "mass_webui_sid=" + sid + "; HttpOnly; SameSite=Strict; Path=/";
        if (st->use_tls) sid_cookie += "; Secure";
        res.headers.emplace("Set-Cookie", sid_cookie);
        apply_security_headers(res, false);
        res.set_redirect("/", 302);
    });

    svr.Post("/api/auth/change-password", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!require_webui_auth(*st, *cbp, req, res, true, "manage_rbac")) return;
        if (!cbp->get_password_hash || !cbp->set_password_hash) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "Password storage unavailable"}});
            return;
        }
        const auto body = nlohmann::json::parse(req.body, nullptr, false);
        if (!body.is_object() || !body.contains("new_password") || !body["new_password"].is_string()) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "new_password is required"}});
            return;
        }
        const std::string current = body.value("current_password", "");
        const std::string next_pw = body["new_password"].get<std::string>();
        std::string pw_err;
        if (!validate_strong_password(next_pw, pw_err)) {
            send_webui_json(res, 400, {{"ok", false}, {"error", pw_err}});
            return;
        }
        const std::string stored = cbp->get_password_hash();
        if (!stored.empty()) {
            const bool ok_cur = (!current.empty()) &&
                (verify_webui_password(current, stored) || st->try_consume_recovery_token(current));
            if (!ok_cur) {
                send_webui_json(res, 401, {{"ok", false}, {"error", "Current password or recovery token is incorrect"}});
                return;
            }
        }
        const std::string hashed = hash_webui_password(next_pw);
        if (hashed.empty() || !cbp->set_password_hash(hashed)) {
            send_webui_json(res, 500, {{"ok", false}, {"error", "Failed to update password"}});
            return;
        }
        if (cbp->on_auth_audit) cbp->on_auth_audit("webui_password_change", "ok");
        st->revoke_all_sessions();
        send_webui_json(res, 200, {{"ok", true}, {"password_configured", true}, {"sessions_revoked", true}});
    });

    svr.Post("/api/auth/recovery-token/rotate", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!require_webui_auth(*st, *cbp, req, res, true, "manage_rbac")) return;
        int ttl_h = 24;
        int max_uses = 3;
        if (!req.body.empty()) {
            const auto body = nlohmann::json::parse(req.body, nullptr, false);
            if (body.is_object()) {
                ttl_h = std::clamp(body.value("ttl_hours", 24), 1, 168);
                max_uses = std::clamp(body.value("max_uses", 3), 1, 20);
            }
        }
        const std::string next = st->rotate_recovery_token(ttl_h, max_uses);
        if (next.empty()) {
            send_webui_json(res, 500, {{"ok", false}, {"error", "Failed to rotate recovery token"}});
            return;
        }
        if (cbp->on_auth_audit) cbp->on_auth_audit("webui_recovery_token_rotate", "ok");
        send_webui_json(res, 200, {
            {"ok", true},
            {"ttl_hours", ttl_h},
            {"max_uses", max_uses},
            {"saved_to", "webui_token.txt"}
        });
    });

    svr.Post("/api/auth/logout", [st](const httplib::Request& req, httplib::Response& res) {
        if (!verify_same_origin_post(req, res)) return;
        const std::string sid = extract_cookie(req, "mass_webui_sid");
        if (!sid.empty()) {
            const auto rec = st->validate_session_record(sid);
            if (rec) {
                const std::string got_csrf = req.get_header_value("X-MASS-CSRF");
                if (!got_csrf.empty() && !crypto::constant_time_equals(got_csrf, rec->csrf_token)) {
                    send_webui_json(res, 403, {{"ok", false}, {"error", "Invalid CSRF token"}});
                    return;
                }
            }
            st->revoke_session(sid);
        }
        std::string cookie = "mass_webui_sid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0";
        if (st->use_tls) cookie += "; Secure";
        res.set_header("Set-Cookie", cookie);
        send_webui_json(res, 200, {{"ok", true}});
    });

    svr.Get("/api/mesh/status", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!require_webui_auth(*st, *cbp, req, res, false, "read_fleet")) return;
        send_webui_json(res, 200, cbp->get_mesh_status ? cbp->get_mesh_status() : nlohmann::json{{"ok", true}});
    });

    svr.Get("/api/nodes", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        WebUiIdentity ident;
        if (!require_webui_auth(*st, *cbp, req, res, false, "read_fleet", &ident)) return;
        send_webui_json(res, 200, cbp->list_nodes ? cbp->list_nodes(ident) : nlohmann::json{{"nodes", nlohmann::json::array()}});
    });

    svr.Post("/api/nodes/delete", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!require_webui_auth(*st, *cbp, req, res, true, "delete_nodes")) return;
        const auto body = nlohmann::json::parse(req.body, nullptr, false);
        const std::string node_id = body.is_object() ? body.value("node_id", "") : "";
        if (node_id.empty()) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "node_id is required"}});
            return;
        }
        if (!cbp->delete_node) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "Node deletion unavailable"}});
            return;
        }
        const auto [status, payload] = cbp->delete_node(node_id);
        send_webui_json(res, status, payload);
    });

    svr.Post("/api/nodes/join-token", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        WebUiIdentity ident;
        if (!require_webui_auth(*st, *cbp, req, res, true, "manage_tenants", &ident)) return;
        if (!cbp->create_node_join_token) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "Node join-token enrollment unavailable"}});
            return;
        }
        nlohmann::json body = nlohmann::json::object();
        if (!req.body.empty()) {
            const auto parsed = nlohmann::json::parse(req.body, nullptr, false);
            if (!parsed.is_object()) {
                send_webui_json(res, 400, {{"ok", false}, {"error", "Invalid JSON"}});
                return;
            }
            body = parsed;
        }
        const auto [status, payload] = cbp->create_node_join_token(body, ident);
        send_webui_json(res, status, payload);
    });

    svr.Get("/api/nodes/join-tokens", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        WebUiIdentity ident;
        if (!require_webui_auth(*st, *cbp, req, res, false, "manage_tenants", &ident)) return;
        if (!cbp->list_node_join_tokens) {
            send_webui_json(res, 200, {{"ok", true}, {"tokens", nlohmann::json::array()}});
            return;
        }
        send_webui_json(res, 200, cbp->list_node_join_tokens(ident));
    });

    svr.Delete(R"(/api/nodes/join-tokens/([A-Za-z0-9_-]{3,64}))", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        WebUiIdentity ident;
        if (!require_webui_auth(*st, *cbp, req, res, true, "manage_tenants", &ident)) return;
        if (!cbp->revoke_node_join_token) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "Token revocation unavailable"}});
            return;
        }
        const auto [status, payload] = cbp->revoke_node_join_token(req.matches[1].str(), ident);
        send_webui_json(res, status, payload);
    });

    svr.Get("/api/mesh/models", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!require_webui_auth(*st, *cbp, req, res, false, "read_fleet")) return;
        send_webui_json(res, 200, cbp->list_mesh_models ? cbp->list_mesh_models() : nlohmann::json{{"models", nlohmann::json::array()}});
    });

    svr.Post("/api/mesh/query", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        WebUiIdentity ident;
        if (!require_webui_auth(*st, *cbp, req, res, true, "read_fleet", &ident, 0)) return;
        auto body = nlohmann::json::parse(req.body, nullptr, false);
        if (!body.is_object()) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "Invalid JSON"}});
            return;
        }
        const auto role = rmm::parse_rbac_role(ident.role).value_or(rmm::RbacRole::ReadOnly);
        if (role == rmm::RbacRole::ReadOnly || role == rmm::RbacRole::ClientPortal) {
            body["policy_mode"] = "strict";
        }
        if (!cbp->run_mesh_query) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "Mesh orchestrator unavailable"}});
            return;
        }
        const auto [status, payload] = cbp->run_mesh_query(body, ident);
        send_webui_json(res, status, payload);
    });

    auto scope_session_id = [](const WebUiIdentity& ident, const std::string& raw_sid) -> std::string {
        const std::string base = raw_sid.empty() ? "default" : raw_sid;
        if (ident.role == "admin" && ident.client_scope_id == 0) return base;
        return "u_" + ident.username + "_c" + std::to_string(ident.client_scope_id) + "_" + base;
    };

    svr.Get("/api/mesh/memory", [st, cbp, scope_session_id](const httplib::Request& req, httplib::Response& res) {
        WebUiIdentity ident;
        if (!require_webui_auth(*st, *cbp, req, res, false, "read_fleet", &ident)) return;
        const auto role = rmm::parse_rbac_role(ident.role).value_or(rmm::RbacRole::ReadOnly);
        if (role == rmm::RbacRole::ClientPortal) {
            send_webui_json(res, 403, {{"ok", false}, {"error", "Client Portal accounts cannot access SI session memory"}});
            return;
        }
        const std::string sid = req.has_param("session_id") ? req.get_param_value("session_id") : "";
        if (!cbp->get_session_memory) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "Session memory unavailable"}});
            return;
        }
        send_webui_json(res, 200, cbp->get_session_memory(scope_session_id(ident, sid)));
    });

    svr.Post("/api/mesh/memory", [st, cbp, scope_session_id](const httplib::Request& req, httplib::Response& res) {
        WebUiIdentity ident;
        if (!require_webui_auth(*st, *cbp, req, res, true, "execute_actions", &ident, 0)) return;
        const auto body = nlohmann::json::parse(req.body, nullptr, false);
        if (!body.is_object() || !body.contains("session_id") || !body["session_id"].is_string() ||
            !body.contains("content") || !body["content"].is_string()) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "session_id and content are required"}});
            return;
        }
        if (!cbp->save_session_memory) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "Session memory unavailable"}});
            return;
        }
        const auto [status, payload] = cbp->save_session_memory(
            scope_session_id(ident, body["session_id"].get<std::string>()), body["content"].get<std::string>());
        send_webui_json(res, status, payload);
    });

    svr.Post("/api/mesh/memory/clear", [st, cbp, scope_session_id](const httplib::Request& req, httplib::Response& res) {
        WebUiIdentity ident;
        if (!require_webui_auth(*st, *cbp, req, res, true, "execute_actions", &ident)) return;
        const auto body = nlohmann::json::parse(req.body, nullptr, false);
        const std::string sid = (body.is_object() && body.contains("session_id") && body["session_id"].is_string())
            ? body["session_id"].get<std::string>() : "";
        if (!cbp->delete_session_memory) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "Session memory unavailable"}});
            return;
        }
        const auto [status, payload] = cbp->delete_session_memory(scope_session_id(ident, sid));
        send_webui_json(res, status, payload);
    });

    svr.Get("/api/approvals", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        WebUiIdentity ident;
        if (!require_webui_auth(*st, *cbp, req, res, false, "read_alerts", &ident)) return;
        send_webui_json(res, 200, cbp->list_approvals ? cbp->list_approvals(ident) : nlohmann::json{{"pending_actions", nlohmann::json::array()}});
    });

    svr.Post("/api/approvals/decide", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        WebUiIdentity ident;
        if (!require_webui_auth(*st, *cbp, req, res, true, "approve_actions", &ident)) return;
        const auto body = nlohmann::json::parse(req.body, nullptr, false);
        if (!body.is_object() || !body.contains("action_id") || !body["action_id"].is_string()) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "action_id is required"}});
            return;
        }
        const std::string action_id = body["action_id"].get<std::string>();
        const bool approve = body.value("approve", false);
        const auto [status, payload] = cbp->decide_approval(action_id, approve, ident);
        send_webui_json(res, status, payload);
    });

    svr.Post("/api/node/action", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        WebUiIdentity ident;
        if (!require_webui_auth(*st, *cbp, req, res, true, "read_fleet", &ident)) return;
        const auto body = nlohmann::json::parse(req.body, nullptr, false);
        if (!body.is_object()) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "Invalid JSON"}});
            return;
        }
        const std::string node_id = body.value("node_id", "");
        const std::string action = body.value("action", "");
        const std::string req_mode = body.value("policy_mode", "");
        const nlohmann::json params =
            (body.contains("params") && body["params"].is_object()) ? body["params"] : nlohmann::json::object();
        if (node_id.empty() || action.empty()) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "node_id and action are required"}});
            return;
        }
        const auto [status, payload] = cbp->direct_node_action(node_id, action, params, ident, "direct_api", req_mode);
        send_webui_json(res, status, payload);
    });

    svr.Post("/api/console/exec", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        WebUiIdentity ident;
        if (!require_webui_auth(*st, *cbp, req, res, true, "execute_actions", &ident)) return;
        const auto body = nlohmann::json::parse(req.body, nullptr, false);
        if (!body.is_object()) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "Invalid JSON"}});
            return;
        }
        if (!cbp->console_exec) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "Console exec unavailable"}});
            return;
        }
        const auto [status, payload] = cbp->console_exec(body, ident);
        send_webui_json(res, status, payload);
    });

    svr.Get("/api/desktop/monitors", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        WebUiIdentity ident;
        if (!require_webui_auth(*st, *cbp, req, res, false, "read_fleet", &ident)) return;
        const std::string node_id = req.get_param_value("node_id");
        if (node_id.empty()) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "node_id query param is required"}});
            return;
        }
        if (!cbp->get_node_monitors) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "Monitors endpoint unavailable"}});
            return;
        }
        const auto [status, payload] = cbp->get_node_monitors(node_id, ident);
        send_webui_json(res, status, payload);
    });

    svr.Get("/api/node/screenshot", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        WebUiIdentity ident;
        if (!require_webui_auth(*st, *cbp, req, res, false, "execute_actions", &ident)) return;
        const std::string node_id = req.get_param_value("node_id");
        if (node_id.empty()) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "node_id query param is required"}});
            return;
        }
        int quality = 75;
        int monitor = 0;
        if (req.has_param("quality")) {
            try { quality = std::clamp(std::stoi(req.get_param_value("quality")), 20, 98); } catch (...) {}
        }
        if (req.has_param("monitor")) {
            try { monitor = std::max(0, std::stoi(req.get_param_value("monitor"))); } catch (...) {}
        }
        const auto [status, payload] = cbp->get_node_screenshot(node_id, quality, monitor, ident);
        send_webui_json(res, status, payload);
    });

    svr.Get("/api/desktop/stream", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        WebUiIdentity ident;
        if (!require_webui_auth(*st, *cbp, req, res, false, "execute_actions", &ident)) return;
        if (!cbp->stream_node_desktop) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "Desktop stream unavailable"}});
            return;
        }
        apply_security_headers(res, false);
        cbp->stream_node_desktop(req, res, ident);
    });

    svr.Get("/api/desktop/tiles", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        WebUiIdentity ident;
        if (!require_webui_auth(*st, *cbp, req, res, false, "execute_actions", &ident)) return;
        if (!cbp->stream_node_desktop_tiles) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "Adaptive tile stream unavailable"}});
            return;
        }
        apply_security_headers(res, false);
        cbp->stream_node_desktop_tiles(req, res, ident);
    });

    svr.Post("/api/desktop/clipboard", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        WebUiIdentity ident;
        if (!require_webui_auth(*st, *cbp, req, res, true, "execute_actions", &ident, 128 * 1024)) return;
        const auto body = nlohmann::json::parse(req.body, nullptr, false);
        if (!body.is_object()) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "Invalid JSON"}});
            return;
        }
        if (!cbp->desktop_clipboard) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "Desktop clipboard unavailable"}});
            return;
        }
        const auto [status, payload] = cbp->desktop_clipboard(body, ident);
        send_webui_json(res, status, payload);
    });

    svr.Post("/api/desktop/input", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        WebUiIdentity ident;
        if (!require_webui_auth(*st, *cbp, req, res, true, "execute_actions", &ident)) return;
        const auto body = nlohmann::json::parse(req.body, nullptr, false);
        if (!body.is_object()) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "Invalid JSON"}});
            return;
        }
        if (!cbp->send_desktop_input) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "Desktop input unavailable"}});
            return;
        }
        const auto [status, payload] = cbp->send_desktop_input(body, ident);
        send_webui_json(res, status, payload);
    });

    svr.Post("/api/files/list", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        WebUiIdentity ident;
        if (!require_webui_auth(*st, *cbp, req, res, true, "read_fleet", &ident)) return;
        const auto body = nlohmann::json::parse(req.body, nullptr, false);
        if (!body.is_object()) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "Invalid JSON"}});
            return;
        }
        if (!cbp->list_files) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "File listing unavailable"}});
            return;
        }
        const auto [status, payload] = cbp->list_files(body, ident);
        send_webui_json(res, status, payload);
    });

    svr.Get("/api/files/download", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        WebUiIdentity ident;
        if (!require_webui_auth(*st, *cbp, req, res, false, "execute_actions", &ident)) return;
        if (!cbp->download_file) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "File download unavailable"}});
            return;
        }
        apply_security_headers(res, false);
        cbp->download_file(req, res, ident);
    });

    svr.Post("/api/files/upload_chunk", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        WebUiIdentity ident;
        if (!require_webui_auth(*st, *cbp, req, res, true, "execute_actions", &ident, 16 * 1024 * 1024)) return;
        if (!cbp->upload_file_chunk) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "File upload unavailable"}});
            return;
        }
        apply_security_headers(res, false);
        cbp->upload_file_chunk(req, res, ident);
    });

    svr.Get("/api/files/transfers", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        WebUiIdentity ident;
        if (!require_webui_auth(*st, *cbp, req, res, false, "read_fleet", &ident)) return;
        send_webui_json(
            res,
            200,
            cbp->list_file_transfers ? cbp->list_file_transfers(ident) : nlohmann::json{{"transfers", nlohmann::json::array()}});
    });

    svr.Post("/api/files/transfer", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        WebUiIdentity ident;
        if (!require_webui_auth(*st, *cbp, req, res, true, "execute_actions", &ident)) return;
        const auto body = nlohmann::json::parse(req.body, nullptr, false);
        if (!body.is_object()) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "Invalid JSON"}});
            return;
        }
        if (!cbp->start_file_transfer) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "Node file transfer unavailable"}});
            return;
        }
        const auto [status, payload] = cbp->start_file_transfer(body, ident);
        send_webui_json(res, status, payload);
    });

    svr.Get("/api/audit", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!require_webui_auth(*st, *cbp, req, res, false, "read_audit")) return;
        int limit = 80;
        if (req.has_param("limit")) {
            try { limit = std::clamp(std::stoi(req.get_param_value("limit")), 1, 200); } catch (...) {}
        }
        send_webui_json(res, 200, cbp->get_audit_log ? cbp->get_audit_log(limit) : nlohmann::json{{"entries", nlohmann::json::array()}});
    });

    svr.Get("/api/settings", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!require_webui_auth(*st, *cbp, req, res, false, "read_fleet")) return;
        send_webui_json(res, 200, cbp->get_settings ? cbp->get_settings() : nlohmann::json{{"ok", true}});
    });

    svr.Post("/api/settings", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!require_webui_auth(*st, *cbp, req, res, true, "manage_policies")) return;
        const auto body = nlohmann::json::parse(req.body, nullptr, false);
        if (!body.is_object()) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "Invalid JSON"}});
            return;
        }
        if (!cbp->update_settings) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "Settings update unavailable"}});
            return;
        }
        const auto [status, payload] = cbp->update_settings(body);
        send_webui_json(res, status, payload);
    });

    svr.Patch("/api/settings", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!require_webui_auth(*st, *cbp, req, res, true, "manage_policies")) return;
        const auto body = nlohmann::json::parse(req.body, nullptr, false);
        if (!body.is_object()) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "Invalid JSON object"}});
            return;
        }
        if (!cbp->patch_settings) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "Unified settings patch unavailable"}});
            return;
        }
        const auto [status, payload] = cbp->patch_settings(body);
        send_webui_json(res, status, payload);
    });

    svr.Post("/api/settings/reset", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!require_webui_auth(*st, *cbp, req, res, true, "manage_policies")) return;
        const auto body = req.body.empty() ? nlohmann::json::object() : nlohmann::json::parse(req.body, nullptr, false);
        if (!body.is_object()) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "Invalid JSON object"}});
            return;
        }
        if (!cbp->reset_settings) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "Settings reset unavailable"}});
            return;
        }
        const auto [status, payload] = cbp->reset_settings(body);
        send_webui_json(res, status, payload);
    });

    svr.Get("/api/settings/export", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!require_webui_auth(*st, *cbp, req, res, false, "manage_policies")) return;
        send_webui_json(res, 200, cbp->export_settings ? cbp->export_settings() : nlohmann::json{{"ok", false}});
    });

    svr.Post("/api/settings/import", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!require_webui_auth(*st, *cbp, req, res, true, "manage_policies")) return;
        const auto body = nlohmann::json::parse(req.body, nullptr, false);
        if (!body.is_object()) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "Invalid JSON object"}});
            return;
        }
        if (!cbp->import_settings) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "Settings import unavailable"}});
            return;
        }
        const auto [status, payload] = cbp->import_settings(body);
        send_webui_json(res, status, payload);
    });

    svr.Post("/api/settings/restart", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        WebUiIdentity ident;
        if (!require_webui_auth(*st, *cbp, req, res, true, "manage_policies", &ident)) return;
        if (ident.role != "admin") {
            send_webui_json(res, 403, {{"ok", false}, {"error", "Admin role required to restart Master"}});
            return;
        }
        if (!cbp->request_restart) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "Graceful restart unavailable"}});
            return;
        }
        const auto [status, payload] = cbp->request_restart();
        send_webui_json(res, status, payload);
    });

    svr.Get("/api/settings/ai-endpoints", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!require_webui_auth(*st, *cbp, req, res, false, "read_fleet")) return;
        send_webui_json(res, 200, cbp->get_ai_endpoints ? cbp->get_ai_endpoints() : nlohmann::json{{"endpoints", nlohmann::json::array()}});
    });

    svr.Post("/api/settings/ai-endpoints", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!require_webui_auth(*st, *cbp, req, res, true, "manage_policies")) return;
        const auto body = nlohmann::json::parse(req.body, nullptr, false);
        if (!body.is_object() || !body.contains("endpoints") || !body["endpoints"].is_array()) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "endpoints array is required"}});
            return;
        }
        std::vector<std::string> eps;
        for (const nlohmann::json& item : body["endpoints"]) {
            if (item.is_string()) {
                const std::string& ep = item.get_ref<const std::string&>();
                if (!ep.empty()) {
                    eps.push_back(ep);
                }
            }
        }
        const auto [status, payload] = cbp->set_ai_endpoints(eps);
        send_webui_json(res, status, payload);
    });

    auto dispatch_rmm = [st, cbp](const std::string& method, const httplib::Request& req, httplib::Response& res) {
        WebUiIdentity ident;
        const bool is_post = (method != "GET");
        if (!require_webui_auth_ident(*st, *cbp, req, res, is_post, ident)) return;
        if (!cbp->handle_rmm_api) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "Fleet Operations engine unavailable"}});
            return;
        }
        const std::string subpath = req.matches.size() > 1 ? req.matches[1].str() : "";
        std::map<std::string, std::string> query;
        for (const auto& kv : req.params) query[kv.first] = kv.second;
        nlohmann::json body = nlohmann::json::object();
        if (is_post && !req.body.empty()) {
            body = nlohmann::json::parse(req.body, nullptr, false);
            if (!body.is_object()) {
                send_webui_json(res, 400, {{"ok", false}, {"error", "Invalid JSON body"}});
                return;
            }
        }
        const auto [status, payload] = cbp->handle_rmm_api(method, subpath, query, body, ident);
        send_webui_json(res, status, payload);
    };
    svr.Get(R"(/api/rmm/(.+))", [dispatch_rmm](const httplib::Request& req, httplib::Response& res) {
        dispatch_rmm("GET", req, res);
    });
    svr.Post(R"(/api/rmm/(.+))", [dispatch_rmm](const httplib::Request& req, httplib::Response& res) {
        dispatch_rmm("POST", req, res);
    });
    svr.Put(R"(/api/rmm/(.+))", [dispatch_rmm](const httplib::Request& req, httplib::Response& res) {
        dispatch_rmm("PUT", req, res);
    });
    svr.Delete(R"(/api/rmm/(.+))", [dispatch_rmm](const httplib::Request& req, httplib::Response& res) {
        dispatch_rmm("DELETE", req, res);
    });
    svr.Get(R"(/api/fleet/(.+))", [dispatch_rmm](const httplib::Request& req, httplib::Response& res) {
        dispatch_rmm("GET", req, res);
    });
    svr.Post(R"(/api/fleet/(.+))", [dispatch_rmm](const httplib::Request& req, httplib::Response& res) {
        dispatch_rmm("POST", req, res);
    });
    svr.Put(R"(/api/fleet/(.+))", [dispatch_rmm](const httplib::Request& req, httplib::Response& res) {
        dispatch_rmm("PUT", req, res);
    });
    svr.Delete(R"(/api/fleet/(.+))", [dispatch_rmm](const httplib::Request& req, httplib::Response& res) {
        dispatch_rmm("DELETE", req, res);
    });
    svr.Get("/api/health", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        WebUiIdentity ident;
        if (!require_webui_auth(*st, *cbp, req, res, false, "read_fleet", &ident)) return;
        if (!cbp->handle_rmm_api) { send_webui_json(res, 503, {{"ok", false}}); return; }
        const auto [sc, body] = cbp->handle_rmm_api("GET", "health", {}, nlohmann::json::object(), ident);
        send_webui_json(res, sc, body);
    });
    svr.Get("/api/metrics", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        WebUiIdentity ident;
        if (!require_webui_auth(*st, *cbp, req, res, false, "read_audit", &ident)) return;
        if (!cbp->handle_rmm_api) { send_webui_json(res, 503, {{"ok", false}}); return; }
        std::map<std::string, std::string> q;
        for (const auto& kv : req.params) q[kv.first] = kv.second;
        const auto [sc, body] = cbp->handle_rmm_api("GET", "metrics", q, nlohmann::json::object(), ident);
        if (sc == 200 && q["format"] == "prometheus" && body.contains("prometheus") && body["prometheus"].is_string()) {
            apply_security_headers(res, false);
            res.status = 200;
            res.set_content(body.value("prometheus", std::string{}), "text/plain; version=0.0.4; charset=utf-8");
            return;
        }
        send_webui_json(res, sc, body);
    });
}

} // namespace

std::string hash_password_pbkdf2(const std::string& password) {
    return hash_webui_password(password);
}

bool verify_password_pbkdf2(const std::string& password, const std::string& encoded) {
    return verify_webui_password(password, encoded);
}

bool validate_strong_password(const std::string& password, std::string& error_out) {
    return rmm::validate_strong_password(password, error_out);
}

void run_master_webui_server(
    const WebUiConfig& cfg,
    const WebUiCallbacks& callbacks,
    std::atomic<bool>& stop_flag) {

    WebUiRuntimeState state;
    state.access_token = cfg.access_token.empty() ? random_hex(32) : cfg.access_token;
    state.setup_code = random_setup_code(6);
    state.recovery_expires_at = std::chrono::steady_clock::now() + std::chrono::hours(24);
    state.recovery_uses_remaining = 3;
    if (state.access_token.empty()) {
        std::cerr << "[Mast Operation Mesh WebUI] Failed to generate CSPRNG recovery token; WebUI disabled.\n";
        return;
    }
    if (cfg.access_token.empty()) {
        write_token_file_safe(state.access_token);
    }

    const bool loopback = is_loopback_host(cfg.bind_host);
    state.use_tls = !loopback;
    g_webui_tls_active.store(state.use_tls);
    if (callbacks.bind_session_revoker) {
        callbacks.bind_session_revoker([&state](const std::string& username) {
            state.revoke_user_sessions(username);
        });
    }
    const bool pwd_configured = callbacks.get_password_hash && !callbacks.get_password_hash().empty();

    auto print_banner = [&](const std::string& scheme) {
        std::cout << "\n==================================================================\n"
                  << "  Mast Operation Mesh Control Panel\n"
                  << "  URL         : " << scheme << "://" << cfg.bind_host << ":" << cfg.port << "\n";
        if (pwd_configured) {
            std::cout << "  Auth Mode   : Master Password (set) | Recovery: webui_token.txt (24h, 3 uses)\n"
                      << "  Reset Hint  : Start master with --reset-webui-password\n";
        } else {
            std::cout << "  Auth Mode   : First-Time Strong Password Setup (min 12 chars)\n"
                      << "  Setup Code  : " << state.setup_code << " (required only for remote setup)\n"
                      << "  Recovery    : Temporary token saved to webui_token.txt (24h, 3 uses)\n";
        }
        std::cout << "==================================================================\n";
    };

    if (state.use_tls) {
        httplib::SSLServer ssl_svr(cfg.tls_cert_path.c_str(), cfg.tls_key_path.c_str());
        if (!ssl_svr.is_valid()) {
            std::cerr << "[MASS WebUI] Refusing non-localhost plaintext bind; TLS init failed.\n";
            return;
        }
        if (SSL_CTX* ctx = ssl_svr.ssl_context()) {
            SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
            SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
        }
        ssl_svr.new_task_queue = [] { return new httplib::ThreadPool(24); };
        ssl_svr.set_payload_max_length(16 * 1024 * 1024);
        ssl_svr.set_read_timeout(900, 0);
        ssl_svr.set_write_timeout(900, 0);
        mount_webui_routes(ssl_svr, cfg, callbacks, state);

        std::thread stopper([&]() {
            while (!stop_flag.load()) {
                std::this_thread::sleep_for(std::chrono::milliseconds(200));
            }
            ssl_svr.stop();
        });
        print_banner("https");
        ssl_svr.listen(cfg.bind_host, cfg.port);
        if (stopper.joinable()) stopper.join();
    } else {
        httplib::Server svr;
        svr.new_task_queue = [] { return new httplib::ThreadPool(24); };
        svr.set_payload_max_length(16 * 1024 * 1024);
        svr.set_read_timeout(900, 0);
        svr.set_write_timeout(900, 0);
        mount_webui_routes(svr, cfg, callbacks, state);

        std::thread stopper([&]() {
            while (!stop_flag.load()) {
                std::this_thread::sleep_for(std::chrono::milliseconds(200));
            }
            svr.stop();
        });
        print_banner("http");
        svr.listen(cfg.bind_host, cfg.port);
        if (stopper.joinable()) stopper.join();
    }
}

} // namespace mass::master
