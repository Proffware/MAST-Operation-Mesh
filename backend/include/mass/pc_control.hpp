#pragma once

#include <cstdint>
#include <filesystem>
#include <nlohmann/json.hpp>
#include <string>
#include <vector>

namespace mass::node {

enum class TileLayoutMode {
    Grid,
    Cascade,
    Horizontal,
    Vertical,
    TitleAz
};

enum class LinuxWmBackend {
    X11,
    Hyprland,
    Sway,
    Unknown
};

struct WorkArea {
    int x = 0;
    int y = 0;
    int width = 1920;
    int height = 1080;
};

struct WindowInfo {
    std::string window_id;
    std::string title;
    std::string process_name;
    std::uint64_t pid = 0;
    int x = 0;
    int y = 0;
    int width = 0;
    int height = 0;
    std::string state = "normal"; // "normal" | "minimized" | "maximized"
    bool is_focused = false;
};

struct WindowRect {
    std::string window_id;
    int x = 0;
    int y = 0;
    int width = 0;
    int height = 0;
};

struct FileEntry {
    std::string name;
    std::string path;
    bool is_dir = false;
    std::uint64_t size = 0;
    std::int64_t modified_epoch = 0;
};

struct ProcessInfo {
    std::uint64_t pid = 0;
    std::string name;
    std::string cmdline;
    std::uint64_t ppid = 0;
    std::uint32_t threads = 0;
    double ram_mb = 0.0;
};

struct TimedShellResult {
    bool ok = false;
    int exit_code = -1;
    bool timed_out = false;
    std::string stdout_text;
    std::string stderr_text;
    std::string cwd;
    std::string error;
};

struct ActionResult {
    bool invalid_request = false; // true -> HTTP 400; false -> HTTP 200
    bool ok = false;
    int exit_code = 0;
    std::string action;
    std::string platform; // "windows" | "linux"
    std::string summary;
    std::string output;
    std::string error;
    nlohmann::json data = nlohmann::json::object();

    nlohmann::json to_json() const;
};

ActionResult dispatch_action(const nlohmann::json& request);
nlohmann::json action_result_to_json(const ActionResult& res);
std::string current_platform_name();

std::filesystem::path utf8_to_path(const std::string& utf8);
std::string path_to_utf8(const std::filesystem::path& path);
bool is_valid_utf8_text(const std::string& raw);
std::string sanitize_utf8(const std::string& raw);
std::string shell_single_quote(const std::string& s);
bool is_same_or_descendant_path(
    const std::filesystem::path& parent,
    const std::filesystem::path& candidate);
void set_allowed_roots(const std::vector<std::string>& roots);
std::vector<std::string> get_allowed_roots();
bool is_path_allowed(const std::filesystem::path& candidate, bool write_or_delete);

void set_shell_allowlist(const std::vector<std::string>& allowlist, bool allow_interpreters = false);
std::vector<std::string> get_shell_allowlist();

bool parse_tile_layout_mode(const std::string& mode_str, TileLayoutMode& out_mode);
std::vector<WindowRect> compute_tile_layout(
    const std::vector<WindowInfo>& windows,
    const WorkArea& work_area,
    TileLayoutMode mode);
std::vector<WindowInfo> filter_windows(
    const std::vector<WindowInfo>& windows,
    const std::string& filter);
bool compute_snap_window_rect(
    const WorkArea& work_area,
    const std::string& snap_preset,
    int current_width,
    int current_height,
    WindowRect& out_rect);

std::vector<WindowInfo> parse_wmctrl_list(
    const std::string& wmctrl_lpGx_output,
    const std::string& active_window_hex = "");
std::vector<WindowInfo> parse_hyprctl_clients(
    const std::string& clients_json,
    const std::string& active_window_json = "");
std::vector<WindowInfo> parse_sway_tree(const std::string& tree_json);
WorkArea parse_xrandr_work_area(const std::string& xrandr_output);

bool is_safe_linux_window_id(const std::string& window_id);
std::vector<std::string> build_linux_window_action_cmds(
    LinuxWmBackend backend,
    const std::string& action,
    const std::string& window_id,
    const WindowRect* target_rect = nullptr);

TimedShellResult execute_timed_shell(
    const std::string& command,
    const std::string& cwd = "",
    int timeout_sec = 30);

void request_screen_watch_stop();
bool is_screen_watch_running();

} // namespace mass::node
