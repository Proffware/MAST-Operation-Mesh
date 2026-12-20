#include "mass/crypto.hpp"
#include "mass/license.hpp"

#include <cstdint>
#include <string>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, std::size_t size) {
    if (!data || size == 0 || size > 65536) return 0;

    const std::string input(reinterpret_cast<const char*>(data), size);
    static const auto ed_kp = mass::crypto::generate_ed25519_keypair();
    if (ed_kp) {
        (void)mass::licensing::verify_license_json(input, "fuzz-machine-id", ed_kp->public_pem);
    }

    static const auto ec_kp = mass::crypto::generate_ecdsa_p256_keypair();
    if (ec_kp) {
        (void)mass::crypto::verify_android_key_attestation(
            std::vector<std::string>{input},
            "challenge",
            ec_kp->public_pem,
            "",
            false);
    }
    return 0;
}
