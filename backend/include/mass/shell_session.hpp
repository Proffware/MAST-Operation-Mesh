#pragma once

#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace mass::node {

struct ShellExecResult {
    bool ok = false;
    bool requires_password = false;
    std::string prompt;
    int exit_code = 0;
    std::string cwd;
    std::string output;
    std::string error;
};

// Preserves working directory across commands; passes sudo password via stdin without logging.
class ShellSession {
public:
    explicit ShellSession(std::string initial_cwd = "");

    ShellExecResult execute(
        const std::string& command,
        const std::optional<std::string>& sudo_password = std::nullopt);

    std::string current_working_directory() const;

    static bool command_uses_sudo(const std::string& command);
    static bool is_dangerous_shell_interpreter(std::string_view executable_name);

    void set_shell_allowlist(std::vector<std::string> allowlist, bool allow_interpreters = false);
    static bool parse_allowlisted_argv(
        const std::string& command,
        const std::vector<std::string>& allowlist,
        std::vector<std::string>& out_argv,
        std::string& out_error,
        bool allow_interpreters = false);

private:
    mutable std::mutex mutex_;
    std::string cwd_;
    std::vector<std::string> allowlist_;
    bool allow_interpreters_ = false;
};

} // namespace mass::node
