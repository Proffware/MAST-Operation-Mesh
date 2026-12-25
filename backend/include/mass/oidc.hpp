#pragma once

#include <cstdint>
#include <mutex>
#include <nlohmann/json.hpp>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace mass::oidc {

struct PkcePair {
    std::string code_verifier;
    std::string code_challenge;
    std::string method = "S256";
};

struct OidcVerifyResult {
    bool ok = false;
    nlohmann::json claims = nlohmann::json::object();
    std::string alg;
    std::string kid;
    std::string error;
};

struct MappedRbacIdentity {
    bool ok = false;
    std::string username;
    std::string role;
    std::int64_t client_scope_id = 0;
    std::string error;
};

struct OidcDiscoveryDocs {
    bool ok = false;
    std::string issuer;
    std::string authorization_endpoint;
    std::string token_endpoint;
    std::string jwks_uri;
    std::string error;
};

PkcePair generate_pkce_s256();
std::string url_encode_component(const std::string& s);
std::string normalize_issuer(const std::string& issuer);

OidcVerifyResult verify_oidc_id_token(
    const std::string& jwt,
    const nlohmann::json& jwks_json,
    const std::string& expected_issuer,
    const std::string& expected_audience,
    const std::string& expected_nonce,
    std::int64_t now_epoch = 0);

MappedRbacIdentity map_oidc_claims_to_rbac(
    const nlohmann::json& claims,
    const std::string& group_claim,
    const nlohmann::json& role_map_json);

class OidcDiscoveryCache {
public:
    OidcDiscoveryCache() = default;
    OidcDiscoveryCache(const OidcDiscoveryCache&) = delete;
    OidcDiscoveryCache& operator=(const OidcDiscoveryCache&) = delete;
    OidcDiscoveryCache(OidcDiscoveryCache&&) = delete;
    OidcDiscoveryCache& operator=(OidcDiscoveryCache&&) = delete;

    OidcDiscoveryDocs fetch_discovery(const std::string& issuer_url, bool allow_local_http = false);
    std::optional<nlohmann::json> fetch_jwks(
        const std::string& jwks_uri,
        bool force_refresh = false,
        bool allow_local_http = false,
        std::string* err_out = nullptr);
    std::optional<nlohmann::json> exchange_code(
        const std::string& token_endpoint,
        const std::string& code,
        const std::string& code_verifier,
        const std::string& redirect_uri,
        const std::string& client_id,
        const std::string& client_secret,
        bool allow_local_http = false,
        std::string* err_out = nullptr);

private:
    struct CachedJson {
        nlohmann::json doc;
        std::int64_t fetched_at = 0;
    };

    std::mutex mu_;
    std::unordered_map<std::string, CachedJson> discovery_cache_;
    std::unordered_map<std::string, CachedJson> jwks_cache_;
};

}
