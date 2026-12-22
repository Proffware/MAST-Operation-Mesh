#include "mass/rmm.hpp"

#include <cstdint>
#include <string>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, std::size_t size) {
    if (!data || size == 0 || size > 65536) return 0;

    const std::string input(reinterpret_cast<const char*>(data), size);
    const std::vector<std::uint8_t> bytes(data, data + size);

    (void)mass::rmm::enforce_policy(
        "fuzz-node", "shell.exec", {{"command", input}},
        "fuzz", "chat_react", "technician", "hybrid", "hybrid", "", (data[0] & 1) != 0);
    (void)mass::rmm::parse_competitor_rmm_export(input, "auto");
    (void)mass::rmm::decode_snmp_v2c_response(bytes);
    (void)mass::rmm::validate_outbound_url(input, false, false);
    (void)mass::rmm::sanitize_csv_cell(input);
    (void)mass::rmm::escape_html(input);
    (void)mass::rmm::is_safe_package_id(input);
    (void)mass::rmm::is_safe_kb_id(input);
    return 0;
}
