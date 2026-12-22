#pragma once

#include "mass/pc_control.hpp"
#include <filesystem>
#include <nlohmann/json.hpp>
#include <optional>
#include <string>

namespace mass::node {

void set_pinned_update_public_key_pem(const std::string& pem);
std::string get_pinned_update_public_key_pem();

void set_test_update_binary_path_override(const std::filesystem::path& path);

std::optional<ActionResult> dispatch_rmm_action(
    const std::string& action,
    const nlohmann::json& params);

} // namespace mass::node
