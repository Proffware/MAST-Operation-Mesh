#include "mass/shell_session.hpp"
#include "mass/crypto.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <regex>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#else
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace mass::node {

namespace {

constexpr const char* kCwdMarker = "__MASS_CWD_MARKER_9F2A__";

#ifdef _WIN32
std::string base64_encode_bytes(const std::vector<uint8_t>& data) {
    static constexpr char kTable[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((data.size() + 2) / 3) * 4);

    std::size_t i = 0;
    while (i + 3 <= data.size()) {
        const uint32_t n = (static_cast<uint32_t>(data[i]) << 16) |
                           (static_cast<uint32_t>(data[i + 1]) << 8) |
                           static_cast<uint32_t>(data[i + 2]);
        out.push_back(kTable[(n >> 18) & 0x3F]);
        out.push_back(kTable[(n >> 12) & 0x3F]);
        out.push_back(kTable[(n >> 6) & 0x3F]);
        out.push_back(kTable[n & 0x3F]);
        i += 3;
    }

    const std::size_t rem = data.size() - i;
    if (rem == 1) {
        const uint32_t n = static_cast<uint32_t>(data[i]) << 16;
        out.push_back(kTable[(n >> 18) & 0x3F]);
        out.push_back(kTable[(n >> 12) & 0x3F]);
        out.push_back('=');
        out.push_back('=');
    } else if (rem == 2) {
        const uint32_t n = (static_cast<uint32_t>(data[i]) << 16) |
                           (static_cast<uint32_t>(data[i + 1]) << 8);
        out.push_back(kTable[(n >> 18) & 0x3F]);
        out.push_back(kTable[(n >> 12) & 0x3F]);
        out.push_back(kTable[(n >> 6) & 0x3F]);
        out.push_back('=');
    }
    return out;
}

std::string encode_powershell_utf16le_b64(const std::string& utf8_script) {
    const int wlen = MultiByteToWideChar(
        CP_UTF8, 0, utf8_script.data(), static_cast<int>(utf8_script.size()), nullptr, 0);
    if (wlen <= 0) return {};
    std::wstring wide(static_cast<std::size_t>(wlen), L'\0');
    MultiByteToWideChar(
        CP_UTF8, 0, utf8_script.data(), static_cast<int>(utf8_script.size()), wide.data(), wlen);

    std::vector<uint8_t> bytes;
    bytes.reserve(wide.size() * 2);
    for (wchar_t wc : wide) {
        const uint16_t u = static_cast<uint16_t>(wc);
        bytes.push_back(static_cast<uint8_t>(u & 0xFF));
        bytes.push_back(static_cast<uint8_t>((u >> 8) & 0xFF));
    }
    return base64_encode_bytes(bytes);
}
#else
std::string rewrite_sudo_for_stdin(const std::string& cmd) {
    // Replaces standalone `sudo` tokens with `sudo -S -p ''` so password is read from stdin cleanly
    static const std::regex sudo_re(R"((^|[;&|]\s*)sudo(\s+|$))");
    return std::regex_replace(cmd, sudo_re, "$1sudo -S -p ''$2");
}
#endif

} // namespace

ShellSession::ShellSession(std::string initial_cwd) {
    if (!initial_cwd.empty() && std::filesystem::exists(initial_cwd)) {
        cwd_ = std::move(initial_cwd);
    } else {
        std::error_code ec;
        cwd_ = std::filesystem::current_path(ec).string();
        if (cwd_.empty()) {
#ifdef _WIN32
            cwd_ = "C:\\";
#else
            cwd_ = "/";
#endif
        }
    }
}

std::string ShellSession::current_working_directory() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return cwd_;
}

bool ShellSession::command_uses_sudo(const std::string& command) {
    static const std::regex sudo_re(R"((^|[;&|]\s*)sudo(\s+|$))");
    return std::regex_search(command, sudo_re);
}

bool ShellSession::is_dangerous_shell_interpreter(std::string_view executable_name) {
    std::string base = std::filesystem::path(executable_name).filename().string();
    for (char& ch : base) {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
    for (const std::string_view ext : {".exe", ".bat", ".cmd", ".com", ".ps1"}) {
        if (base.size() > ext.size() &&
            base.compare(base.size() - ext.size(), ext.size(), ext) == 0) {
            base.resize(base.size() - ext.size());
            break;
        }
    }
    if (base.empty()) return false;

    static const std::array<std::string_view, 35> kExactBlocked = {
        "sh", "bash", "dash", "zsh", "ash", "ksh", "csh", "tcsh", "fish", "busybox",
        "cmd", "powershell", "pwsh", "wsl", "mshta", "wscript", "cscript", "rundll32", "regsvr32",
        "node", "nodejs", "deno", "bun", "awk", "gawk", "mawk", "nawk",
        "tclsh", "wish", "expect", "rscript",
        "env", "xargs", "sudo", "su"
    };
    for (const auto blocked : kExactBlocked) {
        if (base == blocked) return true;
    }
    if (base == "doas" || base == "eval" || base == "exec") return true;

    auto is_versioned_prefix = [&](std::string_view prefix) {
        if (base.size() < prefix.size() || base.compare(0, prefix.size(), prefix) != 0) {
            return false;
        }
        if (base.size() == prefix.size()) return true;
        std::size_t idx = prefix.size();
        if (prefix == "python" && base[idx] == 'w') ++idx;
        if (idx == base.size()) return true;
        if (!std::isdigit(static_cast<unsigned char>(base[idx]))) return false;
        for (; idx < base.size(); ++idx) {
            const unsigned char c = static_cast<unsigned char>(base[idx]);
            if (!std::isdigit(c) && c != '.') return false;
        }
        return true;
    };
    return is_versioned_prefix("python") || is_versioned_prefix("perl") ||
           is_versioned_prefix("ruby") || is_versioned_prefix("php") ||
           is_versioned_prefix("lua");
}

void ShellSession::set_shell_allowlist(std::vector<std::string> allowlist, bool allow_interpreters) {
    std::lock_guard<std::mutex> lock(mutex_);
    allowlist_.clear();
    allow_interpreters_ = allow_interpreters;
    for (auto item : allowlist) {
        for (char& ch : item) {
            ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
        }
        if (!item.empty()) {
            allowlist_.push_back(std::move(item));
        }
    }
}

bool ShellSession::parse_allowlisted_argv(
    const std::string& command,
    const std::vector<std::string>& allowlist,
    std::vector<std::string>& out_argv,
    std::string& out_error,
    bool allow_interpreters) {
    out_argv.clear();
    if (allowlist.empty()) return true;

    // Reject shell metacharacters, redirections, and subshell constructs
    for (unsigned char ch : command) {
        if (ch == ';' || ch == '|' || ch == '&' || ch == '$' || ch == '`' ||
            ch == '>' || ch == '<' || ch == '\n' || ch == '\r' || ch == '\0') {
            out_error = "Rejected shell metacharacter under --shell-allowlist mode";
            return false;
        }
    }

    std::string cur;
    bool in_quote = false;
    char quote_char = '\0';
    for (char ch : command) {
        if (in_quote) {
            if (ch == quote_char) {
                in_quote = false;
            } else {
                cur.push_back(ch);
            }
        } else if (ch == '"' || ch == '\'') {
            in_quote = true;
            quote_char = ch;
        } else if (std::isspace(static_cast<unsigned char>(ch))) {
            if (!cur.empty()) {
                out_argv.push_back(std::move(cur));
                cur.clear();
            }
        } else {
            cur.push_back(ch);
        }
    }
    if (in_quote) {
        out_error = "Unterminated quote in command";
        return false;
    }
    if (!cur.empty()) out_argv.push_back(std::move(cur));
    if (out_argv.empty()) {
        out_error = "Empty command";
        return false;
    }

    // Reject path-qualified executables so attackers cannot run /tmp/<allowlisted_name>
    if (out_argv[0].find('/') != std::string::npos ||
        out_argv[0].find('\\') != std::string::npos ||
        out_argv[0].find(':') != std::string::npos) {
        out_error = "Path-qualified executable '" + out_argv[0] + "' is forbidden under --shell-allowlist";
        return false;
    }
    const std::string exe_name = out_argv[0];
    std::string exe_low = exe_name;
    for (char& ch : exe_low) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));

    if (!allow_interpreters && is_dangerous_shell_interpreter(exe_low)) {
        out_error = "Interpreter or shell wrapper '" + exe_name +
                    "' is blocked under --shell-allowlist to prevent allowlist bypass";
        return false;
    }

    const bool allowed = std::any_of(allowlist.begin(), allowlist.end(), [&](const std::string& a) {
        return a == exe_low || (a + ".exe") == exe_low;
    });
    if (!allowed) {
        out_error = "Executable '" + exe_name + "' is not in --shell-allowlist";
        return false;
    }
    return true;
}

ShellExecResult ShellSession::execute(
    const std::string& command,
    const std::optional<std::string>& sudo_password) {
    ShellExecResult res;

    if (command.empty()) {
        res.error = "Empty command";
        return res;
    }

    std::vector<std::string> allow_copy;
    bool allow_interp_copy = false;
    {
        std::lock_guard<std::mutex> lk(mutex_);
        allow_copy = allowlist_;
        allow_interp_copy = allow_interpreters_;
    }
    std::vector<std::string> direct_argv;
    if (!allow_copy.empty()) {
        std::string parse_err;
        if (!parse_allowlisted_argv(command, allow_copy, direct_argv, parse_err, allow_interp_copy)) {
            res.error = parse_err;
            res.cwd = current_working_directory();
            return res;
        }
    }

#ifndef _WIN32
    const bool needs_sudo = command_uses_sudo(command);
    if (needs_sudo && (!sudo_password.has_value() || sudo_password->empty())) {
        res.ok = true;
        res.requires_password = true;
        res.prompt = "[sudo] password:";
        res.cwd = current_working_directory();
        return res;
    }
#else
    (void)sudo_password;
#endif

    std::lock_guard<std::mutex> lock(mutex_);

#ifdef _WIN32
    const std::string ps_script =
        "$ErrorActionPreference = 'Continue'\n"
        "$ProgressPreference = 'SilentlyContinue'\n"
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n"
        "$OutputEncoding = [System.Text.Encoding]::UTF8\n"
        "$global:LASTEXITCODE = 0\n" +
        command + "\n"
        "$__mass_ok = $?\n"
        "$__mass_rc = if ($null -ne $global:LASTEXITCODE -and [int]$global:LASTEXITCODE -ne 0) { [int]$global:LASTEXITCODE } elseif (-not $__mass_ok) { 1 } else { 0 }\n"
        "Write-Output ''\n"
        "Write-Output ('" + std::string(kCwdMarker) + "' + (Get-Location).Path)\n"
        "exit $__mass_rc\n";

    const std::string encoded = encode_powershell_utf16le_b64(ps_script);
    if (encoded.empty()) {
        res.error = "Failed to encode PowerShell command";
        res.cwd = cwd_;
        return res;
    }

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE hRead = nullptr;
    HANDLE hWrite = nullptr;
    if (!CreatePipe(&hRead, &hWrite, &sa, 0)) {
        res.error = "CreatePipe failed";
        res.cwd = cwd_;
        return res;
    }
    SetHandleInformation(hRead, HANDLE_FLAG_INHERIT, 0);

    HANDLE hNulIn = CreateFileA(
        "NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);

    STARTUPINFOA si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = hWrite;
    si.hStdError  = hWrite;
    si.hStdInput  = (hNulIn != INVALID_HANDLE_VALUE) ? hNulIn : GetStdHandle(STD_INPUT_HANDLE);

    PROCESS_INFORMATION pi{};
    std::string cmd_line;
    if (!direct_argv.empty()) {
        for (std::size_t i = 0; i < direct_argv.size(); ++i) {
            if (i > 0) cmd_line.push_back(' ');
            const auto& arg = direct_argv[i];
            if (arg.empty() || arg.find_first_of(" \t\"") != std::string::npos) {
                cmd_line.push_back('"');
                std::size_t bs = 0;
                for (char ch : arg) {
                    if (ch == '\\') {
                        ++bs;
                    } else if (ch == '"') {
                        cmd_line.append(bs * 2 + 1, '\\');
                        cmd_line.push_back('"');
                        bs = 0;
                    } else {
                        if (bs > 0) { cmd_line.append(bs, '\\'); bs = 0; }
                        cmd_line.push_back(ch);
                    }
                }
                if (bs > 0) cmd_line.append(bs * 2, '\\');
                cmd_line.push_back('"');
            } else {
                cmd_line += arg;
            }
        }
    } else {
        cmd_line =
            "powershell.exe -NoProfile -NonInteractive -OutputFormat Text -ExecutionPolicy Bypass -EncodedCommand " + encoded;
    }

    const char* start_dir = (!cwd_.empty() && std::filesystem::exists(cwd_)) ? cwd_.c_str() : nullptr;
    const BOOL created = CreateProcessA(
        nullptr,
        cmd_line.data(),
        nullptr,
        nullptr,
        TRUE,
        CREATE_NO_WINDOW,
        nullptr,
        start_dir,
        &si,
        &pi);

    CloseHandle(hWrite);
    if (hNulIn != INVALID_HANDLE_VALUE) CloseHandle(hNulIn);

    if (!created) {
        CloseHandle(hRead);
        res.error = "CreateProcessA(powershell.exe) failed";
        res.cwd = cwd_;
        return res;
    }

    std::string raw_output;
    constexpr std::size_t kMaxShellOutput = 4 * 1024 * 1024;
    std::array<char, 4096> buf{};
    DWORD bytes_read = 0;
    while (ReadFile(hRead, buf.data(), static_cast<DWORD>(buf.size()), &bytes_read, nullptr) && bytes_read > 0) {
        if (raw_output.size() < kMaxShellOutput) {
            raw_output.append(buf.data(), std::min<std::size_t>(bytes_read, kMaxShellOutput - raw_output.size()));
        }
    }
    CloseHandle(hRead);

    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD exit_code = 0;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);

    res.exit_code = static_cast<int>(exit_code);

    const std::string marker(kCwdMarker);
    const auto pos = raw_output.rfind(marker);
    if (pos != std::string::npos) {
        const std::size_t path_start = pos + marker.size();
        const std::size_t line_end = raw_output.find_first_of("\r\n", path_start);
        std::string new_cwd = (line_end == std::string::npos)
            ? raw_output.substr(path_start)
            : raw_output.substr(path_start, line_end - path_start);
        if (!new_cwd.empty() && std::filesystem::exists(new_cwd)) {
            cwd_ = new_cwd;
        }
        std::size_t cut = pos;
        while (cut > 0 && (raw_output[cut - 1] == '\n' || raw_output[cut - 1] == '\r')) {
            --cut;
        }
        raw_output.erase(cut);
    }

    res.ok = true;
    res.cwd = cwd_;
    res.output = std::move(raw_output);
    return res;
#else
    const std::string effective_cmd = needs_sudo ? rewrite_sudo_for_stdin(command) : command;
    // Execute inside persisted cwd, capture exit status, then emit new pwd after sentinel marker
    const std::string wrapped =
        "cd -- \"$MASS_CWD\" 2>/dev/null || true\n" +
        effective_cmd + "\n"
        "__mass_rc=$?\n"
        "printf '\\n" + std::string(kCwdMarker) + "%s\\n' \"$PWD\"\n"
        "exit $__mass_rc\n";

    int stdin_pipe[2] = {-1, -1};
    int stdout_pipe[2] = {-1, -1};
    if (pipe(stdin_pipe) != 0 || pipe(stdout_pipe) != 0) {
        res.error = "Failed to create pipes";
        res.cwd = cwd_;
        return res;
    }

    const pid_t pid = fork();
    if (pid < 0) {
        close(stdin_pipe[0]); close(stdin_pipe[1]);
        close(stdout_pipe[0]); close(stdout_pipe[1]);
        res.error = "fork() failed";
        res.cwd = cwd_;
        return res;
    }

    if (pid == 0) {
        dup2(stdin_pipe[0], STDIN_FILENO);
        dup2(stdout_pipe[1], STDOUT_FILENO);
        dup2(stdout_pipe[1], STDERR_FILENO);

        close(stdin_pipe[0]); close(stdin_pipe[1]);
        close(stdout_pipe[0]); close(stdout_pipe[1]);

        setenv("MASS_CWD", cwd_.c_str(), 1);
        if (!direct_argv.empty()) {
            std::vector<char*> argv_ptrs;
            argv_ptrs.reserve(direct_argv.size() + 1);
            for (auto& a : direct_argv) argv_ptrs.push_back(a.data());
            argv_ptrs.push_back(nullptr);
            execvp(argv_ptrs[0], argv_ptrs.data());
            _exit(127);
        }
        execl("/bin/bash", "bash", "-c", wrapped.c_str(), static_cast<char*>(nullptr));
        _exit(127);
    }

    close(stdin_pipe[0]);
    close(stdout_pipe[1]);

    if (needs_sudo && sudo_password.has_value()) {
        std::string pw_line = *sudo_password + "\n";
        [[maybe_unused]] const auto written = write(stdin_pipe[1], pw_line.data(), pw_line.size());
        crypto::secure_zero_string(pw_line);
    }
    close(stdin_pipe[1]);

    std::string raw_output;
    constexpr std::size_t kMaxShellOutput = 4 * 1024 * 1024;
    std::array<char, 4096> buf{};
    ssize_t n = 0;
    while ((n = read(stdout_pipe[0], buf.data(), buf.size())) > 0) {
        if (raw_output.size() < kMaxShellOutput) {
            raw_output.append(buf.data(), std::min<std::size_t>(static_cast<std::size_t>(n), kMaxShellOutput - raw_output.size()));
        }
    }
    close(stdout_pipe[0]);

    int status = 0;
    waitpid(pid, &status, 0);
    res.exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;

    const std::string marker(kCwdMarker);
    const auto pos = raw_output.rfind(marker);
    if (pos != std::string::npos) {
        std::string new_cwd = raw_output.substr(pos + marker.size());
        while (!new_cwd.empty() && (new_cwd.back() == '\n' || new_cwd.back() == '\r')) {
            new_cwd.pop_back();
        }
        if (!new_cwd.empty() && std::filesystem::exists(new_cwd)) {
            cwd_ = new_cwd;
        }
        std::size_t cut = pos;
        if (cut > 0 && raw_output[cut - 1] == '\n') --cut;
        raw_output.erase(cut);
    }

    res.ok = true;
    res.cwd = cwd_;
    res.output = std::move(raw_output);
    return res;
#endif
}

} // namespace mass::node
