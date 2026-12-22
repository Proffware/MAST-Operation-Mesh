#include "mass/tunnel_protocol.hpp"

#include <cstdint>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, std::size_t size) {
    if (!data || size == 0 || size > 300000) return 0;

    const auto frame = mass::tunnel::decode_frame(data, size);
    if (frame.ok) {
        (void)mass::tunnel::encode_frame(frame.frame);
    }
    (void)mass::tunnel::parse_proxy_v2_header(data, size);
    (void)mass::tunnel::extract_tls_sni_from_client_hello(data, size);
    return 0;
}
