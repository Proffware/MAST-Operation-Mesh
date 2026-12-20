#pragma once

#include "mass/pc_control.hpp"
#include <filesystem>
#include <nlohmann/json.hpp>
#include <optional>
#include <string>

namespace mass::node {

// Node-pinned Ed25519 release-signing public key trust anchor (set at startup via --update-pubkey;
// NEVER accepted from incoming RPC params).
void set_pinned_update_public_key_pem(const std::string& pem);
std::string get_pinned_update_public_key_pem();

// Test-only override for atomic binary swap target path (production always pins to own running executable).
void set_test_update_binary_path_override(const std::filesystem::path& path);

// Dispatches V7 RMM native actions (inventory.*, monitoring.*, patch.*, software.*,
// security.*, backup.*, network.discover, network.snmp_get, compliance.audit, agent.self_update).
// Returns std::nullopt if the action is not an RMM extension action.
std::optional<ActionResult> dispatch_rmm_action(
    const std::string& action,
    const nlohmann::json& params);

} // namespace mass::node
