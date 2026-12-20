#include "mass/auth.hpp"
#include "mass/crypto.hpp"

#include <algorithm>
#include <regex>

namespace mass::auth {

NonceStore::NonceStore(std::chrono::seconds ttl, std::size_t max_entries)
    : ttl_(ttl), max_entries_(std::max<std::size_t>(max_entries, 1)) {}

std::string NonceStore::issue() {
    const std::string nonce = crypto::generate_nonce_hex(32);
    if (nonce.empty()) return {};

    std::lock_guard<std::mutex> lock(mutex_);
    const auto now = std::chrono::steady_clock::now();
    // Prune expired entries opportunistically
    for (auto it = nonces_.begin(); it != nonces_.end();) {
        if (it->second.expires_at <= now) {
            it = nonces_.erase(it);
        } else {
            ++it;
        }
    }
    while (nonces_.size() >= max_entries_) {
        auto oldest = std::min_element(
            nonces_.begin(),
            nonces_.end(),
            [](const auto& a, const auto& b) { return a.second.expires_at < b.second.expires_at; });
        if (oldest == nonces_.end()) break;
        nonces_.erase(oldest);
    }
    nonces_.emplace(nonce, Entry{now + ttl_});
    return nonce;
}

bool NonceStore::consume(const std::string& nonce) {
    if (nonce.empty()) return false;

    std::lock_guard<std::mutex> lock(mutex_);
    auto it = nonces_.find(nonce);
    if (it == nonces_.end()) {
        return false;
    }

    const auto now = std::chrono::steady_clock::now();
    const bool not_expired = (it->second.expires_at > now);
    // Strict replay protection: erase immediately on lookup regardless of outcome
    nonces_.erase(it);
    return not_expired;
}

void NonceStore::cleanup() {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto now = std::chrono::steady_clock::now();
    for (auto it = nonces_.begin(); it != nonces_.end();) {
        if (it->second.expires_at <= now) {
            it = nonces_.erase(it);
        } else {
            ++it;
        }
    }
}

std::size_t NonceStore::active_count() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return nonces_.size();
}

IpRateLimiter::IpRateLimiter(std::size_t max_requests, std::chrono::seconds window)
    : max_requests_(max_requests), window_(window) {}

bool IpRateLimiter::allow(const std::string& client_ip) {
    if (max_requests_ == 0) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    const auto now = std::chrono::steady_clock::now();
    const auto cutoff = now - window_;

    if (buckets_.size() > 256) {
        for (auto it = buckets_.begin(); it != buckets_.end();) {
            auto& q = it->second;
            while (!q.empty() && q.front() <= cutoff) q.pop_front();
            if (q.empty()) {
                it = buckets_.erase(it);
            } else {
                ++it;
            }
        }
    }

    auto& bucket = buckets_[client_ip];
    while (!bucket.empty() && bucket.front() <= cutoff) {
        bucket.pop_front();
    }
    if (bucket.size() >= max_requests_) {
        return false;
    }
    bucket.push_back(now);
    return true;
}

PairCodeStore::PairCodeStore(std::chrono::seconds ttl) : ttl_(ttl) {}

std::string PairCodeStore::issue() {
    const std::string code = crypto::generate_pair_code_6digit();
    if (code.empty()) return {};

    std::lock_guard<std::mutex> lock(mutex_);
    const auto now = std::chrono::steady_clock::now();
    for (auto it = codes_.begin(); it != codes_.end();) {
        if (it->second.expires_at <= now) {
            it = codes_.erase(it);
        } else {
            ++it;
        }
    }
    codes_.emplace(code, Entry{now + ttl_});
    return code;
}

bool PairCodeStore::consume(const std::string& code) {
    if (code.empty()) return false;

    std::lock_guard<std::mutex> lock(mutex_);
    auto it = codes_.find(code);
    if (it == codes_.end()) return false;

    const auto now = std::chrono::steady_clock::now();
    const bool valid = (it->second.expires_at > now);
    codes_.erase(it);
    return valid;
}

void PairCodeStore::cleanup() {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto now = std::chrono::steady_clock::now();
    for (auto it = codes_.begin(); it != codes_.end();) {
        if (it->second.expires_at <= now) {
            it = codes_.erase(it);
        } else {
            ++it;
        }
    }
}

AuthVerifyResult verify_request_signature(
    NonceStore& nonce_store,
    const std::optional<std::string>& paired_public_key_pem,
    const std::string& method,
    const std::string& path,
    const std::string& body,
    const std::string& header_nonce,
    const std::string& header_signature_b64) {
    if (!paired_public_key_pem.has_value() || paired_public_key_pem->empty()) {
        return {false, 401, "No paired device registered"};
    }
    if (header_nonce.empty() || header_signature_b64.empty()) {
        return {false, 401, "Missing X-MASS-Nonce or X-MASS-Signature header"};
    }

    // Consume nonce immediately (single-use replay protection)
    if (!nonce_store.consume(header_nonce)) {
        return {false, 401, "Invalid, expired, or already used X-MASS-Nonce"};
    }

    auto sig_bytes = crypto::base64_decode(header_signature_b64);
    if (!sig_bytes || sig_bytes->empty()) {
        return {false, 401, "Malformed Base64 X-MASS-Signature"};
    }

    const std::string body_hash = crypto::sha256_hex(body);
    const std::string canonical_msg = method + "\n" + path + "\n" + header_nonce + "\n" + body_hash;
    const std::span<const uint8_t> msg_span(
        reinterpret_cast<const uint8_t*>(canonical_msg.data()), canonical_msg.size());

    if (!crypto::verify_ecdsa_p256(*paired_public_key_pem, msg_span, *sig_bytes)) {
        return {false, 401, "ECDSA P-256 signature verification failed"};
    }

    return {true, 200, ""};
}

UsedNonceCache::UsedNonceCache(std::chrono::seconds ttl, std::size_t max_entries)
    : ttl_(ttl), max_entries_(std::max<std::size_t>(max_entries, 1)) {}

bool UsedNonceCache::mark_if_unused(const std::string& nonce) {
    if (nonce.empty()) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    const auto now = std::chrono::steady_clock::now();

    for (auto it = seen_.begin(); it != seen_.end();) {
        if (it->second.expires_at <= now) {
            it = seen_.erase(it);
        } else {
            ++it;
        }
    }
    if (seen_.find(nonce) != seen_.end()) {
        return false;
    }
    while (seen_.size() >= max_entries_) {
        auto oldest = std::min_element(
            seen_.begin(),
            seen_.end(),
            [](const auto& a, const auto& b) { return a.second.expires_at < b.second.expires_at; });
        if (oldest == seen_.end()) break;
        seen_.erase(oldest);
    }
    seen_.emplace(nonce, Entry{now + ttl_});
    return true;
}

std::string mask_sensitive_command_for_audit(const std::string& cmd) {
    std::string masked = cmd;
    static const std::regex kv_re(
        R"(((?:password|passwd|pass|pwd|secret|token|api[_-]?key|access[_-]?secret|client[_-]?secret)\s*=\s*)(?:"[^"]*"|'[^']*'|\S+))",
        std::regex::icase);
    static const std::regex flag_re(
        R"((--(?:password|passwd|token|secret|api-key|cf-access-client-secret)(?:\s+|=))(?:"[^"]*"|'[^']*'|\S+))",
        std::regex::icase);
    static const std::regex hdr_re(
        R"(((?:Authorization|CF-Access-Client-Secret|X-MASS-Signature)\s*:\s*(?:Bearer\s+)?)([^\r\n]+))",
        std::regex::icase);
    static const std::regex bearer_re(
        R"((\bBearer\s+)(\S+))",
        std::regex::icase);
    static const std::regex sudo_pipe_re(
        R"((\becho\s+)(?:"[^"]*"|'[^']*'|\S+)(\s*\|\s*sudo\b))",
        std::regex::icase);

    masked = std::regex_replace(masked, kv_re, "$1[REDACTED]");
    masked = std::regex_replace(masked, flag_re, "$1[REDACTED]");
    masked = std::regex_replace(masked, hdr_re, "$1[REDACTED]");
    masked = std::regex_replace(masked, bearer_re, "$1[REDACTED]");
    masked = std::regex_replace(masked, sudo_pipe_re, "$1[REDACTED]$2");

    if (masked.size() > 512) {
        masked.resize(509);
        masked += "...";
    }
    return masked;
}

} // namespace mass::auth
