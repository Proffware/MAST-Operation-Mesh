#include "mass/crypto.hpp"
#include "mass/rmm.hpp"

#include <cstdint>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, std::size_t size) {
    if (!data || size == 0 || size > 65536) return 0;

    const std::string input(reinterpret_cast<const char*>(data), size);
    static const auto ed_kp = mass::crypto::generate_ed25519_keypair();
    if (ed_kp) {
        mass::rmm::AgentUpdateManifestV71 m;
        m.product_id = "mast-operation-mesh";
        m.version = "7.0.1";
        m.platform = "linux";
        m.arch = "x86_64";
        m.sha256 = input.substr(0, 64);
        m.expires_at = "2027-01-01T00:00:00Z";
        m.ed25519_sig_b64 = input;
        (void)mass::rmm::verify_agent_update_manifest_v71(
            m, ed_kp->public_pem, "7.0.0", "linux", "x86_64", 1700000000, false);
    }
    (void)mass::crypto::sign_node_csr_mtls_certificate(
        "", "", input, "fuzz-node", {}, {}, 90);
    return 0;
}
