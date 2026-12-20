#pragma once

#include <cstdint>
#include <functional>
#include <nlohmann/json.hpp>
#include <optional>
#include <string>
#include <vector>

namespace mass::ssa {

struct LocalModelInfo {
    std::string id;
    std::string name;
    std::string runtime; // "Ollama" | "llama.cpp" | "OpenAI"
    std::string quant;
    int context_window = 0;
    bool running = false;
    double vram_gb = 0.0;
    std::string status = "available"; // "running" | "available"
    std::string endpoint_url;
    std::string compute_node_id = "master";
    std::string compute_hostname;
};

struct SsaQueryResponse {
    bool ok = false;
    std::string model_id;
    std::string runtime;
    std::string answer; // Preserves <think>...</think> reasoning blocks
    std::string error;
    std::string compute_node_id = "master";
};

struct ProposedAction {
    std::string target_node_id;
    std::string action;
    nlohmann::json params = nlohmann::json::object();
    std::string description;
};

struct ExecutedActionRecord {
    std::string action_id;
    std::string compute_node_id = "master";
    std::string target_node_id;
    std::string action;
    nlohmann::json params = nlohmann::json::object();
    bool ok = false;
    int exit_code = 0;
    std::string summary;
    std::string output;
    std::string error;

    nlohmann::json to_json() const;
};

struct PendingActionRecord {
    std::string action_id;
    std::string session_id;
    std::string compute_node_id = "master";
    std::string target_node_id;
    std::string action;
    nlohmann::json params = nlohmann::json::object();
    std::string description;
    std::string status = "pending"; // "pending" | "approved" | "rejected"
    std::int64_t created_at = 0;
    std::int64_t expires_at = 0;
    std::string params_hash;
    std::string source = "chat";
    std::string actor = "unknown";
    std::string model_id;
    std::string original_query;

    nlohmann::json to_json() const;
};

struct LlmGenerationConfig {
    int num_ctx = 0;         // 0 = unlimited (model native context window)
    int max_tokens = 0;      // 0 = unlimited output tokens
    double temperature = 0.2;
};

struct LlamaCppConfig {
    bool autostart = true;
    std::string bin_path;
    std::string model_path;
    int port = 18080;
    std::string extra_args = "-ngl 99 -c 0 --jinja";
};

struct ContextCheckResult {
    int requested_ctx = 0;
    int effective_ctx = 0;
    bool clamped = false;
    double avail_ram_gb = 0.0;
    double total_ram_gb = 0.0;
    std::string warning;
};

void set_llm_generation_config(const LlmGenerationConfig& cfg);
LlmGenerationConfig get_llm_generation_config();
void set_llama_cpp_config(const LlamaCppConfig& cfg);
LlamaCppConfig get_llama_cpp_config();
bool ensure_llama_cpp_running(bool force_retry = false);
ContextCheckResult check_and_clamp_context_window(int requested_ctx);

void set_custom_ai_endpoints(const std::vector<std::string>& endpoints);
std::vector<std::string> get_custom_ai_endpoints();

// Discovers local Ollama (:11434), llama.cpp (:18080 / :8080), and configured OpenAI-compatible endpoints.
std::vector<LocalModelInfo> discover_local_models();

// Returns true for non-mutating observation tools (safe for automatic execution in Hybrid mode).
bool is_read_only_action(const std::string& action);

using SsaStreamCallback =
    std::function<bool(const std::string& thinking_delta, const std::string& response_delta)>;

// Local Ollama / llama.cpp / OpenAI-compatible query (read timeout >= 600s).
SsaQueryResponse query_local_model(
    const std::string& model_id,
    const std::string& telemetry_context_json,
    const std::string& user_query,
    int timeout_seconds = 900);

SsaQueryResponse query_local_model_at(
    const std::string& model_id,
    const std::string& runtime_hint,
    const std::string& endpoint_url,
    const std::string& telemetry_context_json,
    const std::string& user_query,
    const std::vector<std::string>& images_b64 = {},
    int timeout_seconds = 900);

SsaQueryResponse stream_local_model(
    const std::string& model_id,
    const std::string& telemetry_context_json,
    const std::string& user_query,
    const std::vector<std::string>& images_b64,
    const SsaStreamCallback& on_delta,
    int timeout_seconds = 900);

SsaQueryResponse stream_local_model_at(
    const std::string& model_id,
    const std::string& runtime_hint,
    const std::string& endpoint_url,
    const std::string& telemetry_context_json,
    const std::string& user_query,
    const std::vector<std::string>& images_b64,
    const SsaStreamCallback& on_delta,
    int timeout_seconds = 900);

bool has_llm_action_tag(const std::string& llm_answer);
bool is_visual_screen_query(const std::string& user_query);

std::string format_overthinker_response(
    const std::string& thinking_field,
    const std::string& response_field);

std::vector<ProposedAction> resolve_proposed_actions(
    const std::string& user_query,
    const std::string& llm_answer,
    const std::string& default_node_id,
    const std::vector<ExecutedActionRecord>& turn_executed_actions);

std::string strip_action_tags_preserve_think(const std::string& raw_answer);

} // namespace mass::ssa
