#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace mass::crypto {

struct KeyPairPem {
    std::string private_pem;
    std::string public_pem;
};

void secure_zero(void* data, std::size_t len) noexcept;
void secure_zero_string(std::string& s) noexcept;
bool constant_time_equals(std::string_view a, std::string_view b) noexcept;

struct SecureStringGuard {
    std::string& ref;
    explicit SecureStringGuard(std::string& s) noexcept : ref(s) {}
    ~SecureStringGuard() { secure_zero_string(ref); }
    SecureStringGuard(const SecureStringGuard&) = delete;
    SecureStringGuard& operator=(const SecureStringGuard&) = delete;
};

std::string sha256_hex(std::span<const uint8_t> data);
std::string sha256_hex(const std::string& text);
std::optional<std::string> sha256_file_hex(const std::filesystem::path& path);

std::string generate_nonce_hex(std::size_t num_bytes = 32);
std::string generate_pair_code_6digit();

std::string base64_encode(std::span<const uint8_t> data);
std::optional<std::vector<uint8_t>> base64_decode(const std::string& encoded);

std::string bytes_to_hex(std::span<const uint8_t> data);
std::optional<std::vector<uint8_t>> hex_to_bytes(const std::string& hex);

std::optional<KeyPairPem> generate_ed25519_keypair();
std::optional<std::vector<uint8_t>> sign_ed25519(
    const std::string& private_key_pem,
    std::span<const uint8_t> message);
bool verify_ed25519(
    const std::string& public_key_pem,
    std::span<const uint8_t> message,
    std::span<const uint8_t> signature);

std::optional<KeyPairPem> generate_ecdsa_p256_keypair();
std::optional<std::vector<uint8_t>> sign_ecdsa_p256(
    const std::string& private_key_pem,
    std::span<const uint8_t> message);
bool verify_ecdsa_p256(
    const std::string& public_key_pem,
    std::span<const uint8_t> message,
    std::span<const uint8_t> signature_der);
bool is_valid_ecdsa_p256_public_key_pem(const std::string& public_key_pem);

// E2E payload encryption: ECDH P-256 + HKDF-SHA256 + AES-256-GCM
struct E2eEnvelopeResult {
    std::string envelope_json;
    std::string ephemeral_priv_pem;
    std::string ephemeral_pub_pem;
};

struct E2eDecryptResult {
    bool ok = false;
    std::vector<uint8_t> plaintext;
    std::string peer_ephemeral_pub_pem;
    std::string error;
};

std::optional<std::vector<uint8_t>> public_key_pem_to_spki_der(const std::string& public_key_pem);
std::optional<std::string> spki_der_to_public_key_pem(std::span<const uint8_t> spki_der);

std::optional<E2eEnvelopeResult> encrypt_e2e_envelope_p256_aes_gcm(
    const std::string& peer_public_key_pem,
    std::span<const uint8_t> plaintext,
    const std::string& aad,
    const std::string& salt = "");

std::optional<std::string> encrypt_e2e_response_p256_aes_gcm(
    const std::string& client_ephemeral_pub_pem,
    std::span<const uint8_t> plaintext,
    const std::string& aad,
    const std::string& salt = "");

E2eDecryptResult decrypt_e2e_envelope_p256_aes_gcm(
    const std::string& own_private_key_pem,
    const std::string& envelope_json,
    const std::string& aad,
    const std::string& salt = "");

// Expects const SSL* as void*
std::string extract_peer_cert_cn(const void* ssl_ptr);

std::optional<std::string> cert_sha256_fingerprint_colon(const std::string& cert_pem);
std::string extract_cert_cn_from_pem(const std::string& cert_pem);
std::optional<std::vector<uint8_t>> sign_x509_private_key_sha256(
    const std::string& private_key_pem,
    std::span<const uint8_t> message);

struct BoundE2eKeyVerifyResult {
    bool ok = false;
    std::string master_cn;
    std::string error;
};

BoundE2eKeyVerifyResult verify_bound_e2e_public_key(
    const std::string& e2e_public_key_pem,
    const std::string& e2e_key_signature_b64,
    const std::string& master_cert_pem,
    const std::string& pinned_ca_cert_pem);

struct IssuedNodeCert {
    bool ok = false;
    std::string cert_pem;
    std::string key_pem;
    std::string fingerprint_sha256;
    std::string error;
};

struct GeneratedNodeCsr {
    bool ok = false;
    std::string key_pem; // ECDSA P-256 private key (stays strictly on node)
    std::string csr_pem; // PKCS#10 X509_REQ PEM signed by key_pem
    std::string error;
};

struct SignedNodeCert {
    bool ok = false;
    std::string cert_pem;
    std::string fingerprint_sha256;
    std::string error;
};

struct TlsCaPinContext {
    std::string expected_ca_sha256_hex; // normalized 64 lowercase hex chars
    bool verified = false;
    std::string verified_ca_pem;
    std::string error;
};

// Normalize 64-hex SHA-256 fingerprint (strips colons/spaces, lowercases; returns empty if not 64 hex chars).
std::string normalize_sha256_hex(std::string_view input);

// OpenSSL SSL_CTX_set_cert_verify_callback enforcing pinned CA SHA-256 INSIDE the TLS handshake.
// Expects X509_STORE_CTX* and TlsCaPinContext*. Returns 1 ONLY if peer chain contains the pinned CA
// AND the server leaf certificate verifies cryptographically against ONLY that pinned CA.
int verify_tls_chain_against_pinned_ca(void* x509_store_ctx_ptr, void* tls_ca_pin_ctx_ptr);

// Node-side ECDSA P-256 key generation + PKCS#10 CSR (CN == node_id). Private key never leaves node.
GeneratedNodeCsr generate_node_key_and_csr(const std::string& node_id);

// Master-side CSR signing (max CSR size 16 KiB, verifies PoP & EC P-256 key, ignores untrusted CSR extensions,
// enforces authoritative CN == node_id, CA:FALSE, and short validity 1..180 days, default 90).
SignedNodeCert sign_node_csr_mtls_certificate(
    const std::string& ca_cert_pem,
    const std::string& ca_key_pem,
    const std::string& csr_pem,
    const std::string& authoritative_node_id,
    const std::vector<std::string>& extra_ips = {},
    const std::vector<std::string>& extra_dns = {},
    int valid_days = 90);

bool cert_matches_private_key(const std::string& cert_pem, const std::string& private_key_pem);
std::optional<int> cert_validity_days(const std::string& cert_pem);

// Restricts private key file ACL: Windows = PROTECTED_DACL granting ONLY SYSTEM + current/service account;
// POSIX = chmod 0600. Fails closed on error.
bool restrict_private_key_file_permissions(const std::filesystem::path& path, std::string* error_out = nullptr);
bool write_private_key_file_restricted(const std::filesystem::path& path, const std::string& content, std::string* error_out = nullptr);
bool verify_private_key_file_restricted(const std::filesystem::path& path, std::string* detail_out = nullptr);

bool is_reserved_controller_cn(std::string_view cn);

// Legacy server-side keygen fallback (gated behind --unsafe-server-keygen in mass-cli; shortened to 90 days default).
IssuedNodeCert issue_node_mtls_certificate(
    const std::string& ca_cert_pem,
    const std::string& ca_key_pem,
    const std::string& node_id,
    const std::vector<std::string>& extra_ips = {},
    const std::vector<std::string>& extra_dns = {},
    int valid_days = 90);

// Android Key Attestation OID 1.3.6.1.4.1.11129.2.1.17
struct AttestationVerifyResult {
    bool ok = false;
    int security_level = -1; // 0 = Software, 1 = TEE, 2 = StrongBox
    std::string error;
};

AttestationVerifyResult verify_android_key_attestation(
    const std::vector<std::string>& cert_chain_pem,
    const std::string& expected_challenge,
    const std::string& expected_public_key_pem,
    const std::string& trusted_roots_pem = "",
    bool allow_software_level = false);

} // namespace mass::crypto
