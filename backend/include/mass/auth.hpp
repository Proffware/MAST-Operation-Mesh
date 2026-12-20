#pragma once

#include <chrono>
#include <cstddef>
#include <deque>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>

namespace mass::auth {

// Single-use nonce store; consume() deletes immediately to prevent replay.
class NonceStore {
public:
    explicit NonceStore(
        std::chrono::seconds ttl = std::chrono::seconds{30},
        std::size_t max_entries = 4096);

    std::string issue();
    bool consume(const std::string& nonce);
    void cleanup();

    std::size_t active_count() const;

private:
    struct Entry {
        std::chrono::steady_clock::time_point expires_at;
    };

    std::chrono::seconds ttl_;
    std::size_t max_entries_;
    mutable std::mutex mutex_;
    std::unordered_map<std::string, Entry> nonces_;
};

class IpRateLimiter {
public:
    IpRateLimiter(std::size_t max_requests, std::chrono::seconds window);

    bool allow(const std::string& client_ip);

private:
    std::size_t max_requests_;
    std::chrono::seconds window_;
    mutable std::mutex mutex_;
    std::unordered_map<std::string, std::deque<std::chrono::steady_clock::time_point>> buckets_;
};

class PairCodeStore {
public:
    explicit PairCodeStore(std::chrono::seconds ttl = std::chrono::seconds{60});

    std::string issue();
    bool consume(const std::string& code);
    void cleanup();

private:
    struct Entry {
        std::chrono::steady_clock::time_point expires_at;
    };

    std::chrono::seconds ttl_;
    mutable std::mutex mutex_;
    std::unordered_map<std::string, Entry> codes_;
};

struct AuthVerifyResult {
    bool ok = false;
    int http_status = 401;
    std::string error;
};

class UsedNonceCache {
public:
    explicit UsedNonceCache(
        std::chrono::seconds ttl = std::chrono::seconds{120},
        std::size_t max_entries = 4096);

    bool mark_if_unused(const std::string& nonce);

private:
    struct Entry {
        std::chrono::steady_clock::time_point expires_at;
    };

    std::chrono::seconds ttl_;
    std::size_t max_entries_;
    mutable std::mutex mutex_;
    std::unordered_map<std::string, Entry> seen_;
};

std::string mask_sensitive_command_for_audit(const std::string& cmd);

// Verifies X-MASS-Nonce and Base64 ECDSA P-256 X-MASS-Signature over:
// METHOD + "\n" + PATH + "\n" + NONCE + "\n" + SHA256(BODY)
AuthVerifyResult verify_request_signature(
    NonceStore& nonce_store,
    const std::optional<std::string>& paired_public_key_pem,
    const std::string& method,
    const std::string& path,
    const std::string& body,
    const std::string& header_nonce,
    const std::string& header_signature_b64);

} // namespace mass::auth
