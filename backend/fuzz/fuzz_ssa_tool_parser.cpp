#include "mass/ssa.hpp"

#include <cstdint>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, std::size_t size) {
    if (!data || size == 0 || size > 65536) return 0;

    const std::string reply(reinterpret_cast<const char*>(data), size);
    (void)mass::ssa::resolve_proposed_actions("fuzz prompt", reply, "node-01", {});
    return 0;
}
