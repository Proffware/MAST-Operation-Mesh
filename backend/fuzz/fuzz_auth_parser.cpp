#include "mass/auth.hpp"
#include "mass/crypto.hpp"

#include <cstdint>
#include <cstring>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, std::size_t size) {
    if (!data || size == 0 || size > 65536) return 0;

    const std::string input(reinterpret_cast<const char*>(data), size);
    const std::size_t split = size / 2;
    const std::string part1 = input.substr(0, split);
    const std::string part2 = input.substr(split);

    (void)mass::crypto::base64_decode(part1);
    (void)mass::crypto::hex_to_bytes(part2);

    static const auto kp = mass::crypto::generate_ecdsa_p256_keypair();
    if (kp) {
        (void)mass::crypto::decrypt_e2e_envelope_p256_aes_gcm(
            kp->private_pem, input, "POST\n/v1/fuzz\nnonce", "nonce");
    }

    mass::auth::NonceStore store;
    const std::string issued = store.issue();
    (void)mass::auth::verify_request_signature(
        store,
        kp ? std::optional<std::string>(kp->public_pem) : std::nullopt,
        "POST",
        "/v1/console/exec",
        part1,
        issued,
        part2);

    (void)mass::auth::mask_sensitive_command_for_audit(input);
    return 0;
}
