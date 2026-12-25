#include "mass/oidc.hpp"

#include "mass/crypto.hpp"
#include "mass/rmm.hpp"

#include <httplib.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cstring>
#include <memory>
#include <span>
#include <vector>

namespace mass::oidc {
namespace {

inline constexpr std::size_t kMaxOidcBodyBytes = 256 * 1024;
inline constexpr std::size_t kMaxJwksKeys = 32;
inline constexpr std::int64_t kDiscoveryTtlSec = 600;
inline constexpr std::int64_t kJwksTtlSec = 600;
inline constexpr std::int64_t kJwksRefreshCooldownSec = 30;
inline constexpr std::int64_t kClockSkewSec = 60;

using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using EvpPkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
using EvpMdCtxPtr = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
using OsslParamBldPtr = std::unique_ptr<OSSL_PARAM_BLD, decltype(&OSSL_PARAM_BLD_free)>;
using OsslParamPtr = std::unique_ptr<OSSL_PARAM, decltype(&OSSL_PARAM_free)>;
using BnPtr = std::unique_ptr<BIGNUM, decltype(&BN_free)>;
using EcdsaSigPtr = std::unique_ptr<ECDSA_SIG, decltype(&ECDSA_SIG_free)>;

std::int64_t now_unix_sec() {
    return std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

std::string sanitize_username(const std::string& raw) {
    std::string out;
    out.reserve(std::min<std::size_t>(raw.size(), 96));
    for (unsigned char c : raw) {
        if (std::isalnum(c) || c == '.' || c == '_' || c == '-' || c == '@' || c == ':') {
            out.push_back(static_cast<char>(c));
        }
        if (out.size() >= 96) break;
    }
    return out;
}

std::string lower_ascii(const std::string& in) {
    std::string s = in;
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

EvpPkeyPtr jwk_to_rsa_pkey(const nlohmann::json& jwk, std::string& err_out) {
    if (!jwk.contains("n") || !jwk["n"].is_string() ||
        !jwk.contains("e") || !jwk["e"].is_string()) {
        err_out = "RSA JWK missing n or e";
        return EvpPkeyPtr(nullptr, &EVP_PKEY_free);
    }
    const auto n_bytes = crypto::base64_decode(jwk["n"].get_ref<const std::string&>());
    const auto e_bytes = crypto::base64_decode(jwk["e"].get_ref<const std::string&>());
    if (!n_bytes || n_bytes->empty() || !e_bytes || e_bytes->empty()) {
        err_out = "RSA JWK invalid base64url n/e";
        return EvpPkeyPtr(nullptr, &EVP_PKEY_free);
    }
    BnPtr bn_n(BN_bin2bn(n_bytes->data(), static_cast<int>(n_bytes->size()), nullptr), &BN_free);
    BnPtr bn_e(BN_bin2bn(e_bytes->data(), static_cast<int>(e_bytes->size()), nullptr), &BN_free);
    if (!bn_n || !bn_e) {
        err_out = "RSA JWK BN conversion failed";
        return EvpPkeyPtr(nullptr, &EVP_PKEY_free);
    }
    if (BN_num_bits(bn_n.get()) < 2048) {
        err_out = "RSA key size below minimum 2048 bits";
        return EvpPkeyPtr(nullptr, &EVP_PKEY_free);
    }
    if (!BN_is_odd(bn_e.get()) || BN_is_one(bn_e.get()) || BN_is_zero(bn_e.get())) {
        err_out = "RSA exponent invalid";
        return EvpPkeyPtr(nullptr, &EVP_PKEY_free);
    }

    OsslParamBldPtr bld(OSSL_PARAM_BLD_new(), &OSSL_PARAM_BLD_free);
    if (!bld ||
        OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_N, bn_n.get()) != 1 ||
        OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_E, bn_e.get()) != 1) {
        err_out = "RSA OSSL_PARAM_BLD failed";
        return EvpPkeyPtr(nullptr, &EVP_PKEY_free);
    }
    OsslParamPtr params(OSSL_PARAM_BLD_to_param(bld.get()), &OSSL_PARAM_free);
    EvpPkeyCtxPtr pctx(EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr), &EVP_PKEY_CTX_free);
    if (!params || !pctx || EVP_PKEY_fromdata_init(pctx.get()) != 1) {
        err_out = "RSA EVP_PKEY_fromdata_init failed";
        return EvpPkeyPtr(nullptr, &EVP_PKEY_free);
    }
    EVP_PKEY* raw = nullptr;
    if (EVP_PKEY_fromdata(pctx.get(), &raw, EVP_PKEY_PUBLIC_KEY, params.get()) != 1 || !raw) {
        err_out = "RSA EVP_PKEY_fromdata failed";
        return EvpPkeyPtr(nullptr, &EVP_PKEY_free);
    }
    return EvpPkeyPtr(raw, &EVP_PKEY_free);
}

EvpPkeyPtr jwk_to_ec_p256_pkey(const nlohmann::json& jwk, std::string& err_out) {
    if (jwk.value("crv", "") != "P-256" ||
        !jwk.contains("x") || !jwk["x"].is_string() ||
        !jwk.contains("y") || !jwk["y"].is_string()) {
        err_out = "EC JWK must use crv=P-256 with x and y";
        return EvpPkeyPtr(nullptr, &EVP_PKEY_free);
    }
    const auto x_bytes = crypto::base64_decode(jwk["x"].get_ref<const std::string&>());
    const auto y_bytes = crypto::base64_decode(jwk["y"].get_ref<const std::string&>());
    if (!x_bytes || !y_bytes || x_bytes->empty() || y_bytes->empty() ||
        x_bytes->size() > 32 || y_bytes->size() > 32) {
        err_out = "EC JWK invalid x/y coordinates";
        return EvpPkeyPtr(nullptr, &EVP_PKEY_free);
    }
    std::array<unsigned char, 65> pt{};
    pt[0] = 0x04;
    std::memcpy(pt.data() + 1 + (32 - x_bytes->size()), x_bytes->data(), x_bytes->size());
    std::memcpy(pt.data() + 33 + (32 - y_bytes->size()), y_bytes->data(), y_bytes->size());

    OsslParamBldPtr bld(OSSL_PARAM_BLD_new(), &OSSL_PARAM_BLD_free);
    if (!bld ||
        OSSL_PARAM_BLD_push_utf8_string(bld.get(), OSSL_PKEY_PARAM_GROUP_NAME, "prime256v1", 0) != 1 ||
        OSSL_PARAM_BLD_push_octet_string(bld.get(), OSSL_PKEY_PARAM_PUB_KEY, pt.data(), pt.size()) != 1) {
        err_out = "EC OSSL_PARAM_BLD failed";
        return EvpPkeyPtr(nullptr, &EVP_PKEY_free);
    }
    OsslParamPtr params(OSSL_PARAM_BLD_to_param(bld.get()), &OSSL_PARAM_free);
    EvpPkeyCtxPtr pctx(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr), &EVP_PKEY_CTX_free);
    if (!params || !pctx || EVP_PKEY_fromdata_init(pctx.get()) != 1) {
        err_out = "EC EVP_PKEY_fromdata_init failed";
        return EvpPkeyPtr(nullptr, &EVP_PKEY_free);
    }
    EVP_PKEY* raw = nullptr;
    if (EVP_PKEY_fromdata(pctx.get(), &raw, EVP_PKEY_PUBLIC_KEY, params.get()) != 1 || !raw) {
        err_out = "EC EVP_PKEY_fromdata failed";
        return EvpPkeyPtr(nullptr, &EVP_PKEY_free);
    }
    return EvpPkeyPtr(raw, &EVP_PKEY_free);
}

bool p1363_p256_to_der(const std::vector<std::uint8_t>& raw, std::vector<std::uint8_t>& der_out) {
    if (raw.size() != 64) return false;
    BIGNUM* r = BN_bin2bn(raw.data(), 32, nullptr);
    BIGNUM* s = BN_bin2bn(raw.data() + 32, 32, nullptr);
    if (!r || !s) {
        if (r) BN_free(r);
        if (s) BN_free(s);
        return false;
    }
    EcdsaSigPtr sig(ECDSA_SIG_new(), &ECDSA_SIG_free);
    if (!sig || ECDSA_SIG_set0(sig.get(), r, s) != 1) {
        BN_free(r);
        BN_free(s);
        return false;
    }
    const int dlen = i2d_ECDSA_SIG(sig.get(), nullptr);
    if (dlen <= 0) return false;
    der_out.resize(static_cast<std::size_t>(dlen));
    unsigned char* p = der_out.data();
    return i2d_ECDSA_SIG(sig.get(), &p) == dlen;
}

std::optional<std::string> http_get_json_guarded(
    const std::string& url,
    bool allow_local_http,
    std::string* err_out) {
    const auto uv = rmm::validate_outbound_url(url, allow_local_http, true);
    if (!uv.allowed) {
        if (err_out) *err_out = "Blocked by SSRF guard: " + uv.error;
        return std::nullopt;
    }
    std::string body;
    bool overflow = false;
    auto recv_cb = [&](const char* data, std::size_t len) -> bool {
        if (body.size() + len > kMaxOidcBodyBytes) {
            overflow = true;
            return false;
        }
        body.append(data, len);
        return true;
    };

    httplib::Result r;
    if (uv.scheme == "https") {
        httplib::SSLClient cli(uv.host, uv.port);
        if (SSL_CTX* sctx = cli.ssl_context()) {
            rmm::load_windows_root_cas(sctx);
        }
        cli.enable_server_certificate_verification(true);
        cli.set_follow_location(false);
        cli.set_connection_timeout(5, 0);
        cli.set_read_timeout(10, 0);
        r = cli.Get(uv.path, recv_cb);
    } else if (allow_local_http) {
        httplib::Client cli(uv.host, uv.port);
        cli.set_follow_location(false);
        cli.set_connection_timeout(5, 0);
        cli.set_read_timeout(10, 0);
        r = cli.Get(uv.path, recv_cb);
    } else {
        if (err_out) *err_out = "OIDC endpoint must use https://";
        return std::nullopt;
    }
    if (overflow) {
        if (err_out) *err_out = "OIDC response exceeded 256 KB cap";
        return std::nullopt;
    }
    if (!r) {
        if (err_out) *err_out = "OIDC HTTP request failed";
        return std::nullopt;
    }
    if (r->status != 200) {
        if (err_out) *err_out = "OIDC HTTP status " + std::to_string(r->status);
        return std::nullopt;
    }
    return body;
}

}

PkcePair generate_pkce_s256() {
    std::array<std::uint8_t, 32> rnd{};
    if (RAND_bytes(rnd.data(), static_cast<int>(rnd.size())) != 1) {
        return {};
    }
    PkcePair out;
    out.code_verifier = crypto::base64url_encode(std::span<const std::uint8_t>(rnd.data(), rnd.size()));
    const auto digest = crypto::sha256_bytes(std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(out.code_verifier.data()), out.code_verifier.size()));
    out.code_challenge = crypto::base64url_encode(std::span<const std::uint8_t>(digest.data(), digest.size()));
    out.method = "S256";
    crypto::secure_zero(rnd.data(), rnd.size());
    return out;
}

std::string url_encode_component(const std::string& s) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(s.size() * 2);
    for (unsigned char c : s) {
        if (std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(kHex[(c >> 4) & 0x0FU]);
            out.push_back(kHex[c & 0x0FU]);
        }
    }
    return out;
}

std::string normalize_issuer(const std::string& issuer) {
    std::string out = issuer;
    while (!out.empty() && (out.back() == ' ' || out.back() == '\t' || out.back() == '\r' || out.back() == '\n' || out.back() == '/')) {
        out.pop_back();
    }
    return out;
}

OidcVerifyResult verify_oidc_id_token(
    const std::string& jwt,
    const nlohmann::json& jwks_json,
    const std::string& expected_issuer,
    const std::string& expected_audience,
    const std::string& expected_nonce,
    std::int64_t now_epoch) {
    OidcVerifyResult res;
    if (now_epoch <= 0) now_epoch = now_unix_sec();

    const auto dot1 = jwt.find('.');
    if (dot1 == std::string::npos) {
        res.error = "Malformed JWT (missing first dot)";
        return res;
    }
    const auto dot2 = jwt.find('.', dot1 + 1);
    if (dot2 == std::string::npos || jwt.find('.', dot2 + 1) != std::string::npos) {
        res.error = "Malformed JWT (must have exactly 3 segments)";
        return res;
    }
    const std::string hdr_b64 = jwt.substr(0, dot1);
    const std::string pay_b64 = jwt.substr(dot1 + 1, dot2 - dot1 - 1);
    const std::string sig_b64 = jwt.substr(dot2 + 1);
    if (hdr_b64.empty() || pay_b64.empty() || sig_b64.empty()) {
        res.error = "Malformed JWT (empty segment)";
        return res;
    }

    const auto hdr_raw = crypto::base64_decode(hdr_b64);
    const auto pay_raw = crypto::base64_decode(pay_b64);
    const auto sig_raw = crypto::base64_decode(sig_b64);
    if (!hdr_raw || !pay_raw || !sig_raw) {
        res.error = "JWT base64url decode failed";
        return res;
    }

    const nlohmann::json hdr = nlohmann::json::parse(
        std::string(hdr_raw->begin(), hdr_raw->end()), nullptr, false);
    if (!hdr.is_object()) {
        res.error = "JWT header is not a JSON object";
        return res;
    }
    const std::string alg = hdr.value("alg", "");
    const std::string kid = hdr.value("kid", "");
    res.alg = alg;
    res.kid = kid;
    if (alg != "RS256" && alg != "ES256") {
        res.error = "Unsupported or disallowed JWT alg: " + alg;
        return res;
    }

    if (!jwks_json.is_object() || !jwks_json.contains("keys") || !jwks_json["keys"].is_array()) {
        res.error = "Invalid JWKS document";
        return res;
    }

    const std::string signing_input = hdr_b64 + "." + pay_b64;
    std::vector<std::uint8_t> der_sig;
    const std::uint8_t* sig_ptr = sig_raw->data();
    std::size_t sig_len = sig_raw->size();
    if (alg == "ES256") {
        if (!p1363_p256_to_der(*sig_raw, der_sig)) {
            res.error = "ES256 signature must be 64-byte IEEE P1363 r||s";
            return res;
        }
        sig_ptr = der_sig.data();
        sig_len = der_sig.size();
    }

    bool sig_verified = false;
    std::size_t scanned = 0;
    std::string last_key_err = "No matching JWK found for kid=" + kid;
    for (const nlohmann::json& jwk : jwks_json["keys"]) {
        if (scanned >= kMaxJwksKeys) break;
        ++scanned;
        if (!jwk.is_object()) continue;
        const std::string use = jwk.value("use", "");
        if (!use.empty() && use != "sig") continue;
        if (!kid.empty() && jwk.value("kid", "") != kid) continue;
        const std::string kty = jwk.value("kty", "");
        if (alg == "RS256" && kty != "RSA") continue;
        if (alg == "ES256" && kty != "EC") continue;

        std::string kerr;
        EvpPkeyPtr pkey = (alg == "RS256") ? jwk_to_rsa_pkey(jwk, kerr) : jwk_to_ec_p256_pkey(jwk, kerr);
        if (!pkey) {
            last_key_err = kerr;
            continue;
        }
        EvpMdCtxPtr mctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
        if (!mctx) {
            last_key_err = "EVP_MD_CTX_new failed";
            continue;
        }
        if (EVP_DigestVerifyInit(mctx.get(), nullptr, EVP_sha256(), nullptr, pkey.get()) == 1 &&
            EVP_DigestVerify(
                mctx.get(), sig_ptr, sig_len,
                reinterpret_cast<const unsigned char*>(signing_input.data()), signing_input.size()) == 1) {
            sig_verified = true;
            break;
        }
        last_key_err = "JWT signature verification failed";
    }
    if (!sig_verified) {
        res.error = last_key_err;
        return res;
    }

    const nlohmann::json claims = nlohmann::json::parse(
        std::string(pay_raw->begin(), pay_raw->end()), nullptr, false);
    if (!claims.is_object()) {
        res.error = "JWT payload is not a JSON object";
        return res;
    }

    const std::string got_iss = normalize_issuer(claims.value("iss", ""));
    const std::string want_iss = normalize_issuer(expected_issuer);
    if (want_iss.empty() || got_iss != want_iss) {
        res.error = "JWT iss mismatch";
        return res;
    }

    bool aud_ok = false;
    bool multi_aud = false;
    if (claims.contains("aud") && claims["aud"].is_string()) {
        aud_ok = (claims["aud"].get_ref<const std::string&>() == expected_audience);
    } else if (claims.contains("aud") && claims["aud"].is_array()) {
        multi_aud = (claims["aud"].size() > 1);
        for (const nlohmann::json& a : claims["aud"]) {
            if (a.is_string() && a.get_ref<const std::string&>() == expected_audience) {
                aud_ok = true;
                break;
            }
        }
    }
    if (!aud_ok || expected_audience.empty()) {
        res.error = "JWT aud mismatch";
        return res;
    }
    if (multi_aud && claims.value("azp", "") != expected_audience) {
        res.error = "JWT azp must match client_id for multi-audience token";
        return res;
    }

    if (!claims.contains("exp") || !claims["exp"].is_number_integer()) {
        res.error = "JWT missing exp claim";
        return res;
    }
    const std::int64_t exp = claims["exp"].get<std::int64_t>();
    if (now_epoch > exp + kClockSkewSec) {
        res.error = "JWT expired";
        return res;
    }
    if (claims.contains("nbf") && claims["nbf"].is_number_integer()) {
        const std::int64_t nbf = claims["nbf"].get<std::int64_t>();
        if (now_epoch + kClockSkewSec < nbf) {
            res.error = "JWT not yet valid (nbf)";
            return res;
        }
    }
    if (claims.contains("iat") && claims["iat"].is_number_integer()) {
        const std::int64_t iat = claims["iat"].get<std::int64_t>();
        if (iat > now_epoch + 300) {
            res.error = "JWT issued too far in the future (iat)";
            return res;
        }
    }

    if (!expected_nonce.empty()) {
        const std::string got_nonce = claims.value("nonce", "");
        if (!crypto::constant_time_equals(got_nonce, expected_nonce)) {
            res.error = "JWT nonce mismatch";
            return res;
        }
    }

    if (claims.value("sub", "").empty()) {
        res.error = "JWT missing sub claim";
        return res;
    }

    res.ok = true;
    res.claims = claims;
    return res;
}

MappedRbacIdentity map_oidc_claims_to_rbac(
    const nlohmann::json& claims,
    const std::string& group_claim,
    const nlohmann::json& role_map_json) {
    MappedRbacIdentity out;
    if (!claims.is_object()) {
        out.error = "Invalid claims object";
        return out;
    }
    std::string raw_user = claims.value("email", "");
    if (raw_user.empty()) raw_user = claims.value("preferred_username", "");
    if (raw_user.empty()) {
        const std::string sub = claims.value("sub", "");
        raw_user = sub.empty() ? "" : ("oidc:" + sub);
    }
    out.username = sanitize_username(raw_user);
    if (out.username.empty() || out.username == "admin") {
        out.error = "Invalid or reserved OIDC username";
        return out;
    }

    if (!role_map_json.is_object() || role_map_json.empty()) {
        out.error = "OIDC role_map is empty; access denied (fail-closed)";
        return out;
    }

    std::vector<std::string> groups;
    const std::string gkey = group_claim.empty() ? "groups" : group_claim;
    if (claims.contains(gkey)) {
        const auto& gv = claims[gkey];
        if (gv.is_array()) {
            for (const nlohmann::json& item : gv) {
                if (item.is_string()) groups.push_back(item.get_ref<const std::string&>());
            }
        } else if (gv.is_string()) {
            groups.push_back(gv.get_ref<const std::string&>());
        }
    }

    auto apply_mapping = [&](const nlohmann::json& val, bool is_default) -> bool {
        std::string rname;
        std::int64_t scope_id = 0;
        if (val.is_string()) {
            rname = lower_ascii(val.get_ref<const std::string&>());
        } else if (val.is_object()) {
            rname = lower_ascii(val.value("role", ""));
            scope_id = val.value("client_scope_id", static_cast<std::int64_t>(0));
        } else {
            return false;
        }
        const auto parsed = rmm::parse_rbac_role(rname);
        if (!parsed) return false;
        if (is_default && *parsed == rmm::RbacRole::Admin) return false;
        if (*parsed == rmm::RbacRole::ClientPortal && scope_id <= 0) return false;
        out.role = rmm::rbac_role_to_string(*parsed);
        out.client_scope_id = scope_id;
        return true;
    };

    auto rank_role = [](const std::string& r) -> int {
        if (r == "admin") return 4;
        if (r == "technician") return 3;
        if (r == "readonly") return 2;
        if (r == "client_portal") return 1;
        return 0;
    };

    bool matched = false;
    int best_rank = 0;
    for (const std::string& g : groups) {
        auto it = role_map_json.find(g);
        if (it == role_map_json.end()) continue;
        std::string rname;
        std::int64_t scope_id = 0;
        if (it.value().is_string()) {
            rname = lower_ascii(it.value().get_ref<const std::string&>());
        } else if (it.value().is_object()) {
            rname = lower_ascii(it.value().value("role", ""));
            scope_id = it.value().value("client_scope_id", static_cast<std::int64_t>(0));
        } else {
            continue;
        }
        const auto parsed = rmm::parse_rbac_role(rname);
        if (!parsed) continue;
        if (*parsed == rmm::RbacRole::ClientPortal && scope_id <= 0) continue;
        const std::string norm = rmm::rbac_role_to_string(*parsed);
        const int rk = rank_role(norm);
        if (rk > best_rank) {
            best_rank = rk;
            out.role = norm;
            out.client_scope_id = scope_id;
            matched = true;
        }
    }

    if (!matched) {
        auto dit = role_map_json.find("default");
        if (dit != role_map_json.end() && apply_mapping(dit.value(), true)) {
            matched = true;
        }
    }
    if (!matched) {
        out.error = "No matching OIDC group mapping (fail-closed)";
        return out;
    }

    out.ok = true;
    return out;
}

OidcDiscoveryDocs OidcDiscoveryCache::fetch_discovery(const std::string& issuer_url, bool allow_local_http) {
    OidcDiscoveryDocs out;
    const std::string norm_iss = normalize_issuer(issuer_url);
    if (norm_iss.empty()) {
        out.error = "issuer_url is empty";
        return out;
    }
    const std::int64_t now = now_unix_sec();
    {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = discovery_cache_.find(norm_iss);
        if (it != discovery_cache_.end() && (now - it->second.fetched_at) < kDiscoveryTtlSec) {
            const auto& d = it->second.doc;
            out.ok = true;
            out.issuer = d.value("issuer", "");
            out.authorization_endpoint = d.value("authorization_endpoint", "");
            out.token_endpoint = d.value("token_endpoint", "");
            out.jwks_uri = d.value("jwks_uri", "");
            return out;
        }
    }

    const std::string disc_url = norm_iss + "/.well-known/openid-configuration";
    std::string err;
    const auto body = http_get_json_guarded(disc_url, allow_local_http, &err);
    if (!body) {
        out.error = err;
        return out;
    }
    const nlohmann::json d = nlohmann::json::parse(*body, nullptr, false);
    if (!d.is_object()) {
        out.error = "Invalid OIDC discovery JSON";
        return out;
    }
    out.issuer = d.value("issuer", "");
    out.authorization_endpoint = d.value("authorization_endpoint", "");
    out.token_endpoint = d.value("token_endpoint", "");
    out.jwks_uri = d.value("jwks_uri", "");
    if (out.authorization_endpoint.empty() || out.token_endpoint.empty() || out.jwks_uri.empty()) {
        out.error = "OIDC discovery document missing required endpoints";
        return out;
    }
    if (!rmm::validate_outbound_url(out.authorization_endpoint, allow_local_http, false).allowed ||
        !rmm::validate_outbound_url(out.token_endpoint, allow_local_http, false).allowed ||
        !rmm::validate_outbound_url(out.jwks_uri, allow_local_http, false).allowed) {
        out.error = "OIDC discovery returned blocked endpoint URL";
        return out;
    }
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (discovery_cache_.size() >= 64) discovery_cache_.clear();
        discovery_cache_[norm_iss] = CachedJson{d, now};
    }
    out.ok = true;
    return out;
}

std::optional<nlohmann::json> OidcDiscoveryCache::fetch_jwks(
    const std::string& jwks_uri,
    bool force_refresh,
    bool allow_local_http,
    std::string* err_out) {
    const std::int64_t now = now_unix_sec();
    {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = jwks_cache_.find(jwks_uri);
        if (it != jwks_cache_.end()) {
            const std::int64_t age = now - it->second.fetched_at;
            if ((!force_refresh && age < kJwksTtlSec) || (force_refresh && age < kJwksRefreshCooldownSec)) {
                return std::optional<nlohmann::json>(it->second.doc);
            }
        }
    }
    const auto body = http_get_json_guarded(jwks_uri, allow_local_http, err_out);
    if (!body) return std::nullopt;
    const nlohmann::json doc = nlohmann::json::parse(*body, nullptr, false);
    if (!doc.is_object() || !doc.contains("keys") || !doc["keys"].is_array()) {
        if (err_out) *err_out = "Invalid JWKS JSON structure";
        return std::nullopt;
    }
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (jwks_cache_.size() >= 64) jwks_cache_.clear();
        jwks_cache_[jwks_uri] = CachedJson{doc, now};
    }
    return std::optional<nlohmann::json>(doc);
}

std::optional<nlohmann::json> OidcDiscoveryCache::exchange_code(
    const std::string& token_endpoint,
    const std::string& code,
    const std::string& code_verifier,
    const std::string& redirect_uri,
    const std::string& client_id,
    const std::string& client_secret,
    bool allow_local_http,
    std::string* err_out) {
    const auto uv = rmm::validate_outbound_url(token_endpoint, allow_local_http, true);
    if (!uv.allowed) {
        if (err_out) *err_out = "Token endpoint blocked by SSRF guard: " + uv.error;
        return std::nullopt;
    }
    std::string form =
        "grant_type=authorization_code"
        "&code=" + url_encode_component(code) +
        "&redirect_uri=" + url_encode_component(redirect_uri) +
        "&client_id=" + url_encode_component(client_id) +
        "&code_verifier=" + url_encode_component(code_verifier);
    if (!client_secret.empty()) {
        form += "&client_secret=" + url_encode_component(client_secret);
    }

    httplib::Result r;
    if (uv.scheme == "https") {
        httplib::SSLClient cli(uv.host, uv.port);
        if (SSL_CTX* sctx = cli.ssl_context()) {
            rmm::load_windows_root_cas(sctx);
        }
        cli.enable_server_certificate_verification(true);
        cli.set_follow_location(false);
        cli.set_connection_timeout(5, 0);
        cli.set_read_timeout(10, 0);
        r = cli.Post(uv.path, form, "application/x-www-form-urlencoded");
    } else if (allow_local_http) {
        httplib::Client cli(uv.host, uv.port);
        cli.set_follow_location(false);
        cli.set_connection_timeout(5, 0);
        cli.set_read_timeout(10, 0);
        r = cli.Post(uv.path, form, "application/x-www-form-urlencoded");
    } else {
        if (err_out) *err_out = "Token endpoint must use https://";
        return std::nullopt;
    }
    if (!r || r->status != 200 || r->body.size() > kMaxOidcBodyBytes) {
        if (err_out) *err_out = r ? ("Token exchange failed HTTP " + std::to_string(r->status)) : "Token exchange failed";
        return std::nullopt;
    }
    const nlohmann::json doc = nlohmann::json::parse(r->body, nullptr, false);
    if (!doc.is_object()) {
        if (err_out) *err_out = "Invalid token response JSON";
        return std::nullopt;
    }
    return std::optional<nlohmann::json>(doc);
}

}
