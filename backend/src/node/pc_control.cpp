#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <dwmapi.h>
#include <psapi.h>
#include <shellapi.h>
#include <shlobj.h>
#include <tlhelp32.h>
#include <winsvc.h>
#else
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/sysinfo.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>
extern "C" char** environ;
#endif

#include "mass/pc_control.hpp"
#include "mass/rmm.hpp"
#include "mass/rmm_tools.hpp"
#include "mass/crypto.hpp"
#include "mass/raii.hpp"
#include "mass/remote_desktop.hpp"
#include "mass/shell_session.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#ifndef CPPHTTPLIB_OPENSSL_SUPPORT
#define CPPHTTPLIB_OPENSSL_SUPPORT
#endif
#include <httplib.h>
#include <iomanip>
#include <limits>
#include <memory>
#include <mutex>
#include <openssl/evp.h>
#include <regex>
#include <span>
#include <sstream>
#include <system_error>
#include <thread>
#include <unordered_map>
#include <unordered_set>

namespace mass::node {

namespace fs = std::filesystem;

namespace {

std::string to_lower_ascii(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

std::string trim_ascii(const std::string& s) {
    std::size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) {
        ++start;
    }
    std::size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) {
        --end;
    }
    return s.substr(start, end - start);
}

bool contains_ci(const std::string& haystack, const std::string& needle) {
    if (needle.empty()) return true;
    const std::string h = to_lower_ascii(haystack);
    const std::string n = to_lower_ascii(needle);
    return h.find(n) != std::string::npos;
}

std::string strip_exe_suffix_ci(std::string s) {
    const std::string low = to_lower_ascii(s);
    if (low.size() > 4 && low.compare(low.size() - 4, 4, ".exe") == 0) {
        s.resize(s.size() - 4);
    }
    return s;
}

std::string normalize_hex_id(const std::string& raw) {
    std::string s = to_lower_ascii(trim_ascii(raw));
    if (s.rfind("0x", 0) == 0) {
        s.erase(0, 2);
    }
    std::size_t nz = 0;
    while (nz < s.size() && s[nz] == '0') {
        ++nz;
    }
    if (nz == s.size()) {
        return s.empty() ? std::string{} : std::string("0");
    }
    return s.substr(nz);
}

std::int64_t to_unix_epoch(fs::file_time_type ft) {
    const auto sys_now = std::chrono::system_clock::now();
    const auto file_now = fs::file_time_type::clock::now();
    const auto sys_tp = std::chrono::time_point_cast<std::chrono::system_clock::duration>(
        ft - file_now + sys_now);
    return std::chrono::duration_cast<std::chrono::seconds>(sys_tp.time_since_epoch()).count();
}

std::string format_bytes_human(std::uint64_t bytes) {
    static constexpr std::array<const char*, 5> kUnits = {"B", "KB", "MB", "GB", "TB"};
    double val = static_cast<double>(bytes);
    std::size_t idx = 0;
    while (val >= 1024.0 && idx + 1 < kUnits.size()) {
        val /= 1024.0;
        ++idx;
    }
    std::ostringstream oss;
    if (idx == 0) {
        oss << bytes << " B";
    } else {
        oss << std::fixed << std::setprecision(val >= 100.0 ? 0 : (val >= 10.0 ? 1 : 2))
            << val << " " << kUnits[idx];
    }
    return oss.str();
}

std::string format_epoch_iso(std::int64_t epoch_sec) {
    if (epoch_sec <= 0) return "";
    const std::time_t tt = static_cast<std::time_t>(epoch_sec);
    std::tm tm_utc{};
#ifdef _WIN32
    if (gmtime_s(&tm_utc, &tt) != 0) return "";
#else
    if (!gmtime_r(&tt, &tm_utc)) return "";
#endif
    char buf[32] = {};
    if (std::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%SZ", &tm_utc) == 0) {
        return "";
    }
    return buf;
}

std::string compute_bytes_sha256(std::span<const std::uint8_t> data) {
    mass::raii::EvpMdCtxPtr ctx(EVP_MD_CTX_new());
    if (!ctx || EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1) {
        return {};
    }
    if (!data.empty() && EVP_DigestUpdate(ctx.get(), data.data(), data.size()) != 1) {
        return {};
    }
    std::array<std::uint8_t, EVP_MAX_MD_SIZE> digest{};
    unsigned int dlen = 0;
    if (EVP_DigestFinal_ex(ctx.get(), digest.data(), &dlen) != 1) {
        return {};
    }
    return mass::crypto::bytes_to_hex(std::span<const std::uint8_t>(digest.data(), dlen));
}

bool compute_file_sha256(const fs::path& p, std::string& out_hex, std::uint64_t& out_size, std::string& out_err) {
    std::ifstream ifs(p, std::ios::binary);
    if (!ifs.is_open()) {
        out_err = "Failed to open file for SHA-256 hashing";
        return false;
    }
    mass::raii::EvpMdCtxPtr ctx(EVP_MD_CTX_new());
    if (!ctx || EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1) {
        out_err = "EVP_DigestInit_ex(SHA-256) failed";
        return false;
    }
    std::array<char, 65536> buf{};
    std::uint64_t total = 0;
    while (ifs.good()) {
        ifs.read(buf.data(), static_cast<std::streamsize>(buf.size()));
        const auto got = ifs.gcount();
        if (got > 0) {
            if (EVP_DigestUpdate(ctx.get(), buf.data(), static_cast<std::size_t>(got)) != 1) {
                out_err = "EVP_DigestUpdate failed";
                return false;
            }
            total += static_cast<std::uint64_t>(got);
        }
    }
    if (ifs.bad()) {
        out_err = "I/O error while hashing file";
        return false;
    }
    std::array<std::uint8_t, EVP_MAX_MD_SIZE> digest{};
    unsigned int dlen = 0;
    if (EVP_DigestFinal_ex(ctx.get(), digest.data(), &dlen) != 1) {
        out_err = "EVP_DigestFinal_ex failed";
        return false;
    }
    out_hex = mass::crypto::bytes_to_hex(std::span<const std::uint8_t>(digest.data(), dlen));
    out_size = total;
    return true;
}

bool wildcard_match_ci(const std::string& text, const std::string& pattern) {
    if (pattern.empty() || pattern == "*") return true;
    const std::string s = to_lower_ascii(text);
    const std::string p = to_lower_ascii(pattern);
    if (p.find('*') == std::string::npos && p.find('?') == std::string::npos) {
        return s.find(p) != std::string::npos;
    }
    std::size_t si = 0, pi = 0, star_idx = std::string::npos, match_idx = 0;
    while (si < s.size()) {
        if (pi < p.size() && (p[pi] == '?' || p[pi] == s[si])) {
            ++si;
            ++pi;
        } else if (pi < p.size() && p[pi] == '*') {
            star_idx = pi++;
            match_idx = si;
        } else if (star_idx != std::string::npos) {
            pi = star_idx + 1;
            si = ++match_idx;
        } else {
            return false;
        }
    }
    while (pi < p.size() && p[pi] == '*') ++pi;
    return pi == p.size();
}

bool is_sensitive_env_name(const std::string& name) {
    const std::string low = to_lower_ascii(name);
    static constexpr std::array<const char*, 29> kSensitiveTokens = {
        "secret", "password", "passwd", "token", "apikey", "api_key",
        "private_key", "priv_key", "credential", "auth_key", "access_key",
        "aws_", "azure_", "gcp_", "openai", "anthropic", "github_", "gitlab_",
        "cookie", "session", "bearer", "jwt", "database_url", "connection_string",
        "dsn", "signing_key", "master_key", "encryption_key", "webhook"
    };
    for (const char* tok : kSensitiveTokens) {
        if (low.find(tok) != std::string::npos) return true;
    }
    return false;
}

ActionResult make_invalid_request(const std::string& action, const std::string& msg) {
    ActionResult res;
    res.invalid_request = true;
    res.ok = false;
    res.exit_code = -1;
    res.action = action;
    res.platform = current_platform_name();
    res.summary = msg;
    res.error = msg;
    return res;
}

ActionResult make_result(
    const std::string& action,
    bool ok,
    int exit_code,
    const std::string& summary,
    const std::string& output = "",
    const std::string& error = "",
    nlohmann::json data = nlohmann::json::object()) {
    ActionResult res;
    res.invalid_request = false;
    res.ok = ok;
    res.exit_code = exit_code;
    res.action = action;
    res.platform = current_platform_name();
    res.summary = sanitize_utf8(summary);
    res.output = sanitize_utf8(output);
    res.error = sanitize_utf8(error);
    res.data = std::move(data);
    return res;
}

bool get_optional_string(
    const nlohmann::json& params,
    const char* key,
    std::string& out,
    std::string& err_msg) {
    if (!params.contains(key) || params[key].is_null()) {
        return true;
    }
    if (!params[key].is_string()) {
        err_msg = std::string("Parameter '") + key + "' must be a string";
        return false;
    }
    out = params[key].get<std::string>();
    return true;
}

bool get_optional_bool(
    const nlohmann::json& params,
    const char* key,
    bool& out,
    std::string& err_msg) {
    if (!params.contains(key) || params[key].is_null()) {
        return true;
    }
    if (!params[key].is_boolean()) {
        err_msg = std::string("Parameter '") + key + "' must be a boolean";
        return false;
    }
    out = params[key].get<bool>();
    return true;
}

std::string json_string_or(const nlohmann::json& obj, const char* key, const std::string& def = "") {
    if (!obj.is_object() || !obj.contains(key)) {
        return def;
    }
    const auto& v = obj[key];
    return v.is_string() ? v.get<std::string>() : def;
}

int json_int_or(const nlohmann::json& obj, const char* key, int def = 0) {
    if (!obj.is_object() || !obj.contains(key)) {
        return def;
    }
    const auto& v = obj[key];
    if (v.is_number_integer()) {
        const std::int64_t val = v.get<std::int64_t>();
        if (val >= std::numeric_limits<int>::min() && val <= std::numeric_limits<int>::max()) {
            return static_cast<int>(val);
        }
    }
    return def;
}

std::uint64_t json_uint64_or(const nlohmann::json& obj, const char* key, std::uint64_t def = 0) {
    if (!obj.is_object() || !obj.contains(key)) {
        return def;
    }
    const auto& v = obj[key];
    if (v.is_number_unsigned()) {
        return v.get<std::uint64_t>();
    }
    if (v.is_number_integer()) {
        const std::int64_t val = v.get<std::int64_t>();
        if (val >= 0) {
            return static_cast<std::uint64_t>(val);
        }
    }
    return def;
}

bool json_bool_or(const nlohmann::json& obj, const char* key, bool def = false) {
    if (!obj.is_object() || !obj.contains(key)) {
        return def;
    }
    const auto& v = obj[key];
    return v.is_boolean() ? v.get<bool>() : def;
}

void sanitize_json_strings(nlohmann::json& val) {
    if (val.is_string()) {
        std::string& s = val.get_ref<std::string&>();
        if (!is_valid_utf8_text(s)) {
            s = sanitize_utf8(s);
        }
        return;
    }
    if (val.is_array()) {
        for (auto& item : val) {
            sanitize_json_strings(item);
        }
        return;
    }
    if (val.is_object()) {
        bool needs_key_rebuild = false;
        for (auto& [k, v] : val.items()) {
            if (!is_valid_utf8_text(k)) {
                needs_key_rebuild = true;
            }
            sanitize_json_strings(v);
        }
        if (needs_key_rebuild) {
            nlohmann::json rebuilt = nlohmann::json::object();
            for (auto& [k, v] : val.items()) {
                rebuilt[sanitize_utf8(k)] = std::move(v);
            }
            val = std::move(rebuilt);
        }
    }
}

nlohmann::json window_to_json(const WindowInfo& w) {
    return {
        {"window_id", w.window_id},
        {"title", sanitize_utf8(w.title)},
        {"process_name", sanitize_utf8(w.process_name)},
        {"pid", w.pid},
        {"x", w.x},
        {"y", w.y},
        {"width", w.width},
        {"height", w.height},
        {"state", w.state},
        {"is_focused", w.is_focused}
    };
}

bool window_matches_target(
    const WindowInfo& w,
    const std::string& window_id,
    const std::string& title,
    const std::string& process_name) {
    if (!window_id.empty()) {
        const std::string nh = normalize_hex_id(w.window_id);
        const std::string nt = normalize_hex_id(window_id);
        if (!nh.empty() && !nt.empty()) {
            if (nh != nt) return false;
        } else if (to_lower_ascii(w.window_id) != to_lower_ascii(window_id)) {
            return false;
        }
    }
    if (!title.empty() && !contains_ci(w.title, title)) {
        return false;
    }
    if (!process_name.empty()) {
        const std::string wp = strip_exe_suffix_ci(to_lower_ascii(w.process_name));
        const std::string tp = strip_exe_suffix_ci(to_lower_ascii(process_name));
        if (wp != tp && wp.find(tp) == std::string::npos) {
            return false;
        }
    }
    return true;
}

#ifdef _WIN32

std::wstring utf8_to_wide(const std::string& utf8) {
    if (utf8.empty()) return {};
    int wlen = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    DWORD flags = MB_ERR_INVALID_CHARS;
    UINT cp = CP_UTF8;
    if (wlen <= 0) {
        flags = 0;
        wlen = MultiByteToWideChar(
            CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    }
    if (wlen <= 0) {
        cp = CP_ACP;
        wlen = MultiByteToWideChar(
            CP_ACP, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    }
    if (wlen <= 0) return {};
    std::wstring wide(static_cast<std::size_t>(wlen), L'\0');
    MultiByteToWideChar(
        cp, flags, utf8.data(), static_cast<int>(utf8.size()), wide.data(), wlen);
    return wide;
}

std::string wide_to_utf8(const wchar_t* wstr, int wlen = -1) {
    if (!wstr) return {};
    if (wlen == 0) return {};
    if (wlen < 0 && wstr[0] == L'\0') return {};
    const int needed = WideCharToMultiByte(
        CP_UTF8, 0, wstr, wlen, nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string out(static_cast<std::size_t>(needed), '\0');
    WideCharToMultiByte(
        CP_UTF8, 0, wstr, wlen, out.data(), needed, nullptr, nullptr);
    if (wlen < 0 && !out.empty() && out.back() == '\0') {
        out.pop_back();
    }
    return out;
}

std::string hwnd_to_hex(HWND hwnd) {
    std::ostringstream oss;
    oss << "0x" << std::hex << std::setw(8) << std::setfill('0')
        << static_cast<std::uintptr_t>(reinterpret_cast<std::uintptr_t>(hwnd));
    return oss.str();
}

HWND hex_to_hwnd(const std::string& hex_str) {
    try {
        std::size_t idx = 0;
        const unsigned long long val = std::stoull(hex_str, &idx, 16);
        if (idx == 0) return nullptr;
        return reinterpret_cast<HWND>(static_cast<std::uintptr_t>(val));
    } catch (...) {
        return nullptr;
    }
}

std::string query_process_basename(DWORD pid) {
    if (pid == 0) return {};
    HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hProc) {
        return {};
    }
    std::wstring buf(1024, L'\0');
    DWORD len = static_cast<DWORD>(buf.size());
    std::string result;
    if (QueryFullProcessImageNameW(hProc, 0, buf.data(), &len) && len > 0) {
        buf.resize(len);
        result = path_to_utf8(fs::path(buf).filename());
    }
    CloseHandle(hProc);
    return result;
}

std::string query_process_fullpath(DWORD pid) {
    if (pid == 0) return {};
    HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hProc) return {};
    std::wstring buf(1024, L'\0');
    DWORD len = static_cast<DWORD>(buf.size());
    std::string result;
    if (QueryFullProcessImageNameW(hProc, 0, buf.data(), &len) && len > 0) {
        buf.resize(len);
        result = wide_to_utf8(buf.data(), static_cast<int>(buf.size()));
    }
    CloseHandle(hProc);
    return result;
}

bool is_shell_or_ime_noise(const std::wstring& cls, const std::wstring& title) {
    static constexpr std::array<const wchar_t*, 7> kNoiseClasses = {
        L"Progman",
        L"WorkerW",
        L"Shell_TrayWnd",
        L"Shell_SecondaryTrayWnd",
        L"IME",
        L"MSCTFIME UI",
        L"Windows.UI.Core.CoreWindow"
    };
    for (const wchar_t* nc : kNoiseClasses) {
        if (cls == nc) return true;
    }
    static constexpr std::array<const wchar_t*, 5> kNoiseTitles = {
        L"Program Manager",
        L"Windows Input Experience",
        L"Microsoft Text Input Application",
        L"Default IME",
        L"MSCTFIME UI"
    };
    for (const wchar_t* nt : kNoiseTitles) {
        if (title == nt) return true;
    }
    return false;
}

struct EnumWindowsContext {
    std::vector<WindowInfo> windows;
    HWND foreground = nullptr;
};

BOOL CALLBACK enum_windows_proc(HWND hwnd, LPARAM lparam) {
    auto* ctx = reinterpret_cast<EnumWindowsContext*>(lparam);
    if (!IsWindowVisible(hwnd)) return TRUE;
    if (GetWindow(hwnd, GW_OWNER) != nullptr) return TRUE;
    if ((GetWindowLongW(hwnd, GWL_EXSTYLE) & WS_EX_TOOLWINDOW) != 0) return TRUE;

    BOOL cloaked = FALSE;
    if (SUCCEEDED(DwmGetWindowAttribute(hwnd, DWMWA_CLOAKED, &cloaked, sizeof(cloaked))) && cloaked) {
        return TRUE;
    }

    const int title_len = GetWindowTextLengthW(hwnd);
    if (title_len <= 0) return TRUE;

    std::wstring wtitle(static_cast<std::size_t>(title_len) + 1, L'\0');
    const int copied = GetWindowTextW(hwnd, wtitle.data(), title_len + 1);
    if (copied <= 0) return TRUE;
    wtitle.resize(static_cast<std::size_t>(copied));

    std::array<wchar_t, 256> cls_buf{};
    const int cls_len = GetClassNameW(hwnd, cls_buf.data(), static_cast<int>(cls_buf.size()));
    std::wstring wcls(cls_buf.data(), cls_len > 0 ? static_cast<std::size_t>(cls_len) : 0);

    if (is_shell_or_ime_noise(wcls, wtitle)) return TRUE;

    RECT rc{};
    if (!GetWindowRect(hwnd, &rc)) return TRUE;
    const int width = static_cast<int>(rc.right - rc.left);
    const int height = static_cast<int>(rc.bottom - rc.top);
    if (width <= 1 || height <= 1) return TRUE;

    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);

    WindowInfo info;
    info.window_id = hwnd_to_hex(hwnd);
    info.title = wide_to_utf8(wtitle.data(), static_cast<int>(wtitle.size()));
    info.process_name = query_process_basename(pid);
    info.pid = static_cast<std::uint64_t>(pid);
    info.x = static_cast<int>(rc.left);
    info.y = static_cast<int>(rc.top);
    info.width = width;
    info.height = height;
    if (IsIconic(hwnd)) {
        info.state = "minimized";
    } else if (IsZoomed(hwnd)) {
        info.state = "maximized";
    } else {
        info.state = "normal";
    }
    info.is_focused = (hwnd == ctx->foreground);

    ctx->windows.push_back(std::move(info));
    return TRUE;
}

std::vector<WindowInfo> os_list_windows() {
    EnumWindowsContext ctx;
    ctx.foreground = GetForegroundWindow();
    EnumWindows(enum_windows_proc, reinterpret_cast<LPARAM>(&ctx));
    return ctx.windows;
}

WorkArea os_get_work_area() {
    RECT wa{};
    if (SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0)) {
        return WorkArea{
            static_cast<int>(wa.left),
            static_cast<int>(wa.top),
            static_cast<int>(wa.right - wa.left),
            static_cast<int>(wa.bottom - wa.top)
        };
    }
    return WorkArea{0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)};
}

bool os_apply_window_rect(const WindowRect& r) {
    HWND hwnd = hex_to_hwnd(r.window_id);
    if (!hwnd || !IsWindow(hwnd)) return false;
    if (IsHungAppWindow(hwnd)) return false;
    if (IsIconic(hwnd)) {
        ShowWindow(hwnd, SW_RESTORE);
    }
    if (IsZoomed(hwnd)) {
        ShowWindow(hwnd, SW_RESTORE);
    }
    return SetWindowPos(
        hwnd,
        HWND_TOP,
        r.x,
        r.y,
        r.width,
        r.height,
        SWP_NOACTIVATE | SWP_NOZORDER) != FALSE;
}

bool os_single_window_action(
    const WindowInfo& win,
    const std::string& action,
    std::string& err_msg) {
    HWND hwnd = hex_to_hwnd(win.window_id);
    if (!hwnd || !IsWindow(hwnd)) {
        err_msg = "Window handle is no longer valid";
        return false;
    }

    if (action == "windows.close") {
        if (!PostMessageW(hwnd, WM_CLOSE, 0, 0)) {
            err_msg = "PostMessageW(WM_CLOSE) failed (error " + std::to_string(GetLastError()) + ")";
            return false;
        }
        return true;
    }

    if (action != "windows.focus" && action != "windows.minimize" &&
        action != "windows.maximize" && action != "windows.restore") {
        err_msg = "Unsupported window action";
        return false;
    }

    if (IsHungAppWindow(hwnd)) {
        err_msg = "Target window is not responding";
        return false;
    }

    if (action == "windows.focus") {
        if (IsIconic(hwnd)) {
            ShowWindow(hwnd, SW_RESTORE);
        }
        HWND fg = GetForegroundWindow();
        const DWORD cur_tid = GetCurrentThreadId();
        const DWORD fg_tid = fg ? GetWindowThreadProcessId(fg, nullptr) : 0;
        bool attached = false;
        if (fg_tid != 0 && fg_tid != cur_tid) {
            attached = (AttachThreadInput(cur_tid, fg_tid, TRUE) != FALSE);
        }
        BringWindowToTop(hwnd);
        const BOOL focused = SetForegroundWindow(hwnd);
        if (attached) {
            AttachThreadInput(cur_tid, fg_tid, FALSE);
        }
        if (!focused && GetForegroundWindow() != hwnd) {
            // Best effort fallback via SetWindowPos topmost toggle
            SetWindowPos(hwnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
            SetWindowPos(hwnd, HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
            SetForegroundWindow(hwnd);
        }
        return true;
    }
    if (action == "windows.minimize") {
        ShowWindow(hwnd, SW_MINIMIZE);
        return true;
    }
    if (action == "windows.maximize") {
        ShowWindow(hwnd, SW_MAXIMIZE);
        return true;
    }
    if (action == "windows.restore") {
        ShowWindow(hwnd, SW_RESTORE);
        return true;
    }
    err_msg = "Unsupported window action";
    return false;
}

std::vector<ProcessInfo> os_list_processes() {
    std::vector<ProcessInfo> procs;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        return procs;
    }
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            ProcessInfo pi;
            pi.pid = static_cast<std::uint64_t>(pe.th32ProcessID);
            pi.ppid = static_cast<std::uint64_t>(pe.th32ParentProcessID);
            pi.threads = static_cast<std::uint32_t>(pe.cntThreads);
            pi.name = wide_to_utf8(pe.szExeFile);
            pi.cmdline = query_process_fullpath(pe.th32ProcessID);
            if (pe.th32ProcessID > 4) {
                HANDLE hMem = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, pe.th32ProcessID);
                if (!hMem) {
                    hMem = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
                }
                if (hMem) {
                    PROCESS_MEMORY_COUNTERS pmc{};
                    pmc.cb = sizeof(pmc);
                    if (GetProcessMemoryInfo(hMem, &pmc, sizeof(pmc))) {
                        pi.ram_mb = std::round((static_cast<double>(pmc.WorkingSetSize) / (1024.0 * 1024.0)) * 10.0) / 10.0;
                    }
                    CloseHandle(hMem);
                }
            }
            procs.push_back(std::move(pi));
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return procs;
}

std::wstring quote_win_arg(const std::wstring& arg) {
    if (!arg.empty() && arg.find_first_of(L" \t\n\v\"") == std::wstring::npos) {
        return arg;
    }
    std::wstring out = L"\"";
    for (auto it = arg.begin();; ++it) {
        std::size_t backslashes = 0;
        while (it != arg.end() && *it == L'\\') {
            ++it;
            ++backslashes;
        }
        if (it == arg.end()) {
            out.append(backslashes * 2, L'\\');
            break;
        } else if (*it == L'"') {
            out.append(backslashes * 2 + 1, L'\\');
            out.push_back(L'"');
        } else {
            out.append(backslashes, L'\\');
            out.push_back(*it);
        }
    }
    out.push_back(L'"');
    return out;
}

bool os_launch_process(
    const std::string& command,
    const std::vector<std::string>& args,
    const std::string& cwd,
    std::uint64_t& out_pid,
    std::string& err_msg) {
    std::string exe_part = command;
    std::vector<std::string> eff_args = args;

    if (eff_args.empty()) {
        const std::string trimmed_cmd = trim_ascii(command);
        std::error_code ex_ec;
        if (!trimmed_cmd.empty() && !fs::exists(utf8_to_path(trimmed_cmd), ex_ec)) {
            if (trimmed_cmd.front() == '"') {
                const auto close_q = trimmed_cmd.find('"', 1);
                if (close_q != std::string::npos) {
                    exe_part = trimmed_cmd.substr(1, close_q - 1);
                    const std::string rest = trim_ascii(trimmed_cmd.substr(close_q + 1));
                    if (!rest.empty()) eff_args.push_back(rest);
                }
            } else if (trimmed_cmd.find(' ') != std::string::npos) {
                const auto sp = trimmed_cmd.find(' ');
                exe_part = trimmed_cmd.substr(0, sp);
                const std::string rest = trim_ascii(trimmed_cmd.substr(sp + 1));
                if (!rest.empty()) eff_args.push_back(rest);
            }
        }
    }

    std::wstring cmdline = quote_win_arg(utf8_to_wide(exe_part));
    std::wstring params_only;
    for (std::size_t i = 0; i < eff_args.size(); ++i) {
        const std::wstring wpart = args.empty()
            ? utf8_to_wide(eff_args[i])
            : quote_win_arg(utf8_to_wide(eff_args[i]));
        cmdline.push_back(L' ');
        cmdline += wpart;
        if (!params_only.empty()) params_only.push_back(L' ');
        params_only += wpart;
    }

    std::wstring wcwd;
    const wchar_t* cwd_ptr = nullptr;
    if (!cwd.empty()) {
        std::error_code ec;
        const fs::path p = utf8_to_path(cwd);
        if (!fs::is_directory(p, ec)) {
            err_msg = "Working directory does not exist: " + cwd;
            return false;
        }
        wcwd = p.native();
        cwd_ptr = wcwd.c_str();
    }

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_SHOWNORMAL;
    PROCESS_INFORMATION pi{};

    if (!CreateProcessW(
            nullptr,
            cmdline.data(),
            nullptr,
            nullptr,
            FALSE,
            CREATE_NEW_CONSOLE | CREATE_NEW_PROCESS_GROUP,
            nullptr,
            cwd_ptr,
            &si,
            &pi)) {
        const DWORD last_err = GetLastError();
        // Do NOT fall back to ShellExecuteExW("open") to prevent executing .bat/.cmd/.hta/URL handlers
        err_msg = "CreateProcessW failed (error " + std::to_string(last_err) + ")";
        return false;
    }

    out_pid = static_cast<std::uint64_t>(pi.dwProcessId);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}

struct FindPidWindowsCtx {
    DWORD pid = 0;
    std::vector<HWND> hwnds;
};

BOOL CALLBACK collect_pid_windows_proc(HWND hwnd, LPARAM lparam) {
    auto* ctx = reinterpret_cast<FindPidWindowsCtx*>(lparam);
    DWORD wpid = 0;
    GetWindowThreadProcessId(hwnd, &wpid);
    if (wpid == ctx->pid && IsWindowVisible(hwnd)) {
        ctx->hwnds.push_back(hwnd);
    }
    return TRUE;
}

bool os_kill_processes(
    std::uint64_t target_pid,
    const std::string& target_name,
    bool force,
    std::vector<std::uint64_t>& killed_pids,
    std::string& err_msg) {
    constexpr std::uint64_t kMaxWinPid = static_cast<std::uint64_t>(std::numeric_limits<DWORD>::max());
    const std::uint64_t self_pid = static_cast<std::uint64_t>(GetCurrentProcessId());
    std::vector<std::uint64_t> candidates;

    if (target_pid > 0) {
        if (target_pid <= 1 || target_pid > kMaxWinPid || target_pid == self_pid) {
            err_msg = "Refusing to terminate invalid/protected/self PID " + std::to_string(target_pid);
            return false;
        }
        candidates.push_back(target_pid);
    } else {
        const std::string needle = strip_exe_suffix_ci(to_lower_ascii(target_name));
        for (const auto& p : os_list_processes()) {
            if (p.pid <= 1 || p.pid > kMaxWinPid || p.pid == self_pid) continue;
            const std::string pname = strip_exe_suffix_ci(to_lower_ascii(p.name));
            if (pname == needle) {
                candidates.push_back(p.pid);
            }
        }
    }

    if (candidates.empty()) {
        err_msg = "No matching target process found";
        return false;
    }

    int failures = 0;
    for (std::uint64_t pid : candidates) {
        if (pid <= 1 || pid > kMaxWinPid || pid == self_pid) {
            ++failures;
            continue;
        }
        HANDLE hProc = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, static_cast<DWORD>(pid));
        if (!hProc) {
            ++failures;
            continue;
        }
        bool killed = false;
        if (!force) {
            FindPidWindowsCtx wctx;
            wctx.pid = static_cast<DWORD>(pid);
            EnumWindows(collect_pid_windows_proc, reinterpret_cast<LPARAM>(&wctx));
            if (!wctx.hwnds.empty()) {
                for (HWND hw : wctx.hwnds) {
                    PostMessageW(hw, WM_CLOSE, 0, 0);
                }
                if (WaitForSingleObject(hProc, 500) == WAIT_OBJECT_0) {
                    killed = true;
                }
            } else {
                // Headless/console process with no visible top-level window
                if (TerminateProcess(hProc, 1)) {
                    WaitForSingleObject(hProc, 500);
                    killed = true;
                }
            }
        } else {
            if (TerminateProcess(hProc, 1)) {
                WaitForSingleObject(hProc, 500);
                killed = true;
            }
        }
        CloseHandle(hProc);
        if (killed) {
            killed_pids.push_back(pid);
        } else {
            ++failures;
        }
    }

    if (killed_pids.empty()) {
        err_msg = force
            ? "Failed to terminate target process(es) (access denied or already exited)"
            : "Process(es) did not exit gracefully on WM_CLOSE (retry with force: true)";
        return false;
    }
    return failures == 0 || !killed_pids.empty();
}

void drain_win_pipe(HANDLE hPipe, std::string& out, std::size_t max_bytes) {
    std::array<char, 4096> buf{};
    DWORD read_bytes = 0;
    while (ReadFile(hPipe, buf.data(), static_cast<DWORD>(buf.size()), &read_bytes, nullptr) && read_bytes > 0) {
        if (out.size() < max_bytes) {
            const std::size_t avail = max_bytes - out.size();
            const std::size_t to_copy = std::min<std::size_t>(avail, static_cast<std::size_t>(read_bytes));
            out.append(buf.data(), to_copy);
        }
    }
}

#else // POSIX / Linux Implementation

LinuxWmBackend detect_linux_wm_backend() {
    const char* hypr = std::getenv("HYPRLAND_INSTANCE_SIGNATURE");
    if (hypr && hypr[0] != '\0') return LinuxWmBackend::Hyprland;

    const char* sway = std::getenv("SWAYSOCK");
    if (sway && sway[0] != '\0') return LinuxWmBackend::Sway;

    const char* disp = std::getenv("DISPLAY");
    if (disp && disp[0] != '\0') return LinuxWmBackend::X11;

    return LinuxWmBackend::Unknown;
}

std::vector<WindowInfo> os_list_windows() {
    const LinuxWmBackend backend = detect_linux_wm_backend();
    if (backend == LinuxWmBackend::Hyprland) {
        const auto clients = execute_timed_shell("hyprctl clients -j", "", 5);
        const auto active = execute_timed_shell("hyprctl activewindow -j", "", 5);
        if (clients.ok) {
            return parse_hyprctl_clients(clients.stdout_text, active.ok ? active.stdout_text : "");
        }
    } else if (backend == LinuxWmBackend::Sway) {
        const auto tree = execute_timed_shell("swaymsg -t get_tree", "", 5);
        if (tree.ok) {
            return parse_sway_tree(tree.stdout_text);
        }
    } else if (backend == LinuxWmBackend::X11) {
        const auto list_res = execute_timed_shell("wmctrl -lpGx", "", 5);
        const auto active_res = execute_timed_shell("xprop -root _NET_ACTIVE_WINDOW", "", 5);
        std::string active_hex;
        if (active_res.ok) {
            std::smatch m;
            static const std::regex re("0x[0-9a-fA-F]+");
            if (std::regex_search(active_res.stdout_text, m, re)) {
                active_hex = m.str(0);
            }
        }
        if (list_res.ok) {
            return parse_wmctrl_list(list_res.stdout_text, active_hex);
        }
    }
    return {};
}

WorkArea os_get_work_area() {
    const LinuxWmBackend backend = detect_linux_wm_backend();
    if (backend == LinuxWmBackend::X11) {
        const auto xr = execute_timed_shell("xrandr --current", "", 5);
        if (xr.ok) {
            return parse_xrandr_work_area(xr.stdout_text);
        }
    } else if (backend == LinuxWmBackend::Hyprland) {
        const auto mon = execute_timed_shell("hyprctl monitors -j", "", 5);
        if (mon.ok) {
            auto j = nlohmann::json::parse(mon.stdout_text, nullptr, false);
            if (j.is_array() && !j.empty() && j[0].is_object()) {
                WorkArea wa;
                wa.x = json_int_or(j[0], "x", 0);
                wa.y = json_int_or(j[0], "y", 0);
                wa.width = json_int_or(j[0], "width", 1920);
                wa.height = json_int_or(j[0], "height", 1080);
                if (wa.width > 0 && wa.height > 0) {
                    return wa;
                }
            }
        }
    } else if (backend == LinuxWmBackend::Sway) {
        const auto out = execute_timed_shell("swaymsg -t get_outputs", "", 5);
        if (out.ok) {
            auto j = nlohmann::json::parse(out.stdout_text, nullptr, false);
            if (j.is_array()) {
                for (const auto& item : j) {
                    if (item.is_object() && json_bool_or(item, "active", false) &&
                        item.contains("rect") && item["rect"].is_object()) {
                        WorkArea wa;
                        wa.x = json_int_or(item["rect"], "x", 0);
                        wa.y = json_int_or(item["rect"], "y", 0);
                        wa.width = json_int_or(item["rect"], "width", 1920);
                        wa.height = json_int_or(item["rect"], "height", 1080);
                        if (wa.width > 0 && wa.height > 0) {
                            return wa;
                        }
                    }
                }
            }
        }
    }
    return WorkArea{0, 0, 1920, 1080};
}

bool run_linux_cmds(const std::vector<std::string>& cmds, std::string& err_msg) {
    if (cmds.empty()) {
        err_msg = "No window action command generated (unsupported backend or unsafe window_id)";
        return false;
    }
    for (const auto& cmd : cmds) {
        const auto r = execute_timed_shell(cmd, "", 5);
        if (!r.ok) {
            err_msg = !r.stderr_text.empty() ? r.stderr_text : (!r.error.empty() ? r.error : "Command failed: " + cmd);
            return false;
        }
    }
    return true;
}

bool os_apply_window_rect(const WindowRect& r) {
    const LinuxWmBackend backend = detect_linux_wm_backend();
    const auto cmds = build_linux_window_action_cmds(backend, "move_resize", r.window_id, &r);
    std::string ignored;
    return run_linux_cmds(cmds, ignored);
}

bool os_single_window_action(
    const WindowInfo& win,
    const std::string& action,
    std::string& err_msg) {
    const LinuxWmBackend backend = detect_linux_wm_backend();
    if (backend == LinuxWmBackend::Unknown) {
        const char* wayland = std::getenv("WAYLAND_DISPLAY");
        if (wayland && wayland[0] != '\0') {
            err_msg = "Unsupported Wayland compositor for direct window control (Hyprland, Sway, or X11/wmctrl required)";
        } else {
            err_msg = "No active X11/Hyprland/Sway display session found";
        }
        return false;
    }
    std::string sub_action;
    if (action == "windows.focus") sub_action = "focus";
    else if (action == "windows.minimize") sub_action = "minimize";
    else if (action == "windows.maximize") sub_action = "maximize";
    else if (action == "windows.restore") sub_action = "restore";
    else if (action == "windows.close") sub_action = "close";
    else {
        err_msg = "Unsupported window action";
        return false;
    }
    const auto cmds = build_linux_window_action_cmds(backend, sub_action, win.window_id, nullptr);
    return run_linux_cmds(cmds, err_msg);
}

std::vector<ProcessInfo> os_list_processes() {
    std::vector<ProcessInfo> procs;
    DIR* dir = opendir("/proc");
    if (!dir) return procs;

    while (struct dirent* ent = readdir(dir)) {
        if (ent->d_name[0] == '\0' || !std::isdigit(static_cast<unsigned char>(ent->d_name[0]))) {
            continue;
        }
        bool all_digits = true;
        for (const char* p = ent->d_name; *p != '\0'; ++p) {
            if (!std::isdigit(static_cast<unsigned char>(*p))) {
                all_digits = false;
                break;
            }
        }
        if (!all_digits) continue;

        ProcessInfo pi;
        try {
            pi.pid = std::stoull(ent->d_name);
        } catch (...) {
            continue;
        }

        const std::string base = std::string("/proc/") + ent->d_name;
        {
            std::ifstream comm(base + "/comm");
            if (comm.is_open()) {
                std::getline(comm, pi.name);
            }
        }
        {
            std::ifstream st(base + "/status");
            std::string sline;
            while (std::getline(st, sline)) {
                if (sline.rfind("PPid:", 0) == 0) {
                    try { pi.ppid = std::stoull(trim_ascii(sline.substr(5))); } catch (...) {}
                } else if (sline.rfind("Threads:", 0) == 0) {
                    try { pi.threads = static_cast<std::uint32_t>(std::stoul(trim_ascii(sline.substr(8)))); } catch (...) {}
                } else if (sline.rfind("VmRSS:", 0) == 0) {
                    try {
                        const double kb = std::stod(trim_ascii(sline.substr(6)));
                        pi.ram_mb = std::round((kb / 1024.0) * 10.0) / 10.0;
                    } catch (...) {}
                }
            }
        }
        {
            std::ifstream cmd(base + "/cmdline", std::ios::binary);
            if (cmd.is_open()) {
                std::string raw((std::istreambuf_iterator<char>(cmd)), std::istreambuf_iterator<char>());
                for (char& ch : raw) {
                    if (ch == '\0') ch = ' ';
                }
                pi.cmdline = trim_ascii(raw);
            }
        }
        if (!pi.name.empty() || !pi.cmdline.empty()) {
            procs.push_back(std::move(pi));
        }
    }
    closedir(dir);
    return procs;
}

bool os_launch_process(
    const std::string& command,
    const std::vector<std::string>& args,
    const std::string& cwd,
    std::uint64_t& out_pid,
    std::string& err_msg) {
    if (!cwd.empty()) {
        std::error_code ec;
        if (!fs::is_directory(utf8_to_path(cwd), ec)) {
            err_msg = "Working directory does not exist: " + cwd;
            return false;
        }
    }

    int pid_pipe[2]{-1, -1};
    int exec_pipe[2]{-1, -1};
    if (pipe(pid_pipe) != 0 || pipe(exec_pipe) != 0) {
        const int saved_err = errno;
        if (pid_pipe[0] >= 0) close(pid_pipe[0]);
        if (pid_pipe[1] >= 0) close(pid_pipe[1]);
        if (exec_pipe[0] >= 0) close(exec_pipe[0]);
        if (exec_pipe[1] >= 0) close(exec_pipe[1]);
        err_msg = std::string("pipe() failed: ") + std::strerror(saved_err);
        return false;
    }
    fcntl(exec_pipe[0], F_SETFD, FD_CLOEXEC);
    fcntl(exec_pipe[1], F_SETFD, FD_CLOEXEC);

    const pid_t mid = fork();
    if (mid < 0) {
        const int saved_err = errno;
        close(pid_pipe[0]);
        close(pid_pipe[1]);
        close(exec_pipe[0]);
        close(exec_pipe[1]);
        err_msg = std::string("fork() failed: ") + std::strerror(saved_err);
        return false;
    }

    if (mid == 0) {
        close(pid_pipe[0]);
        close(exec_pipe[0]);
        setsid();
        if (!cwd.empty()) {
            if (chdir(cwd.c_str()) != 0) {
                const pid_t zero = 0;
                [[maybe_unused]] const ssize_t written = write(pid_pipe[1], &zero, sizeof(zero));
                close(pid_pipe[1]);
                close(exec_pipe[1]);
                _exit(1);
            }
        }
        const int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO) close(devnull);
        }

        const pid_t grand = fork();
        if (grand < 0) {
            const pid_t zero = 0;
            [[maybe_unused]] const ssize_t written = write(pid_pipe[1], &zero, sizeof(zero));
            close(pid_pipe[1]);
            close(exec_pipe[1]);
            _exit(1);
        }
        if (grand > 0) {
            [[maybe_unused]] const ssize_t written = write(pid_pipe[1], &grand, sizeof(grand));
            close(pid_pipe[1]);
            close(exec_pipe[1]);
            _exit(0);
        }

        close(pid_pipe[1]);
        std::vector<std::string> storage;
        storage.reserve(1 + args.size());
        storage.push_back(command);
        for (const auto& a : args) {
            storage.push_back(a);
        }
        std::vector<char*> argv;
        argv.reserve(storage.size() + 1);
        for (auto& s : storage) {
            argv.push_back(s.data());
        }
        argv.push_back(nullptr);
        execvp(command.c_str(), argv.data());
        const int exec_err = errno;
        [[maybe_unused]] const ssize_t err_written = write(exec_pipe[1], &exec_err, sizeof(exec_err));
        close(exec_pipe[1]);
        _exit(127);
    }

    close(pid_pipe[1]);
    close(exec_pipe[1]);
    pid_t grand_pid = 0;
    ssize_t nread = 0;
    do {
        nread = read(pid_pipe[0], &grand_pid, sizeof(grand_pid));
    } while (nread < 0 && errno == EINTR);
    close(pid_pipe[0]);

    int status = 0;
    while (waitpid(mid, &status, 0) < 0 && errno == EINTR) {
    }

    if (nread != static_cast<ssize_t>(sizeof(grand_pid)) || grand_pid <= 0) {
        close(exec_pipe[0]);
        err_msg = "Failed to spawn detached process";
        return false;
    }

    int exec_errno = 0;
    ssize_t er = 0;
    do {
        er = read(exec_pipe[0], &exec_errno, sizeof(exec_errno));
    } while (er < 0 && errno == EINTR);
    close(exec_pipe[0]);

    if (er == static_cast<ssize_t>(sizeof(exec_errno)) && exec_errno != 0) {
        err_msg = std::string("execvp() failed: ") + std::strerror(exec_errno);
        return false;
    }

    out_pid = static_cast<std::uint64_t>(grand_pid);
    return true;
}

bool os_kill_processes(
    std::uint64_t target_pid,
    const std::string& target_name,
    bool force,
    std::vector<std::uint64_t>& killed_pids,
    std::string& err_msg) {
    constexpr std::uint64_t kMaxPosixPid = static_cast<std::uint64_t>(std::numeric_limits<pid_t>::max());
    const std::uint64_t self_pid = static_cast<std::uint64_t>(getpid());
    std::vector<std::uint64_t> candidates;

    if (target_pid > 0) {
        if (target_pid <= 1 || target_pid > kMaxPosixPid || target_pid == self_pid) {
            err_msg = "Refusing to terminate invalid/protected/self PID " + std::to_string(target_pid);
            return false;
        }
        candidates.push_back(target_pid);
    } else {
        const std::string needle = to_lower_ascii(target_name);
        for (const auto& p : os_list_processes()) {
            if (p.pid <= 1 || p.pid > kMaxPosixPid || p.pid == self_pid) continue;
            bool matched = (to_lower_ascii(p.name) == needle);
            if (!matched && !p.cmdline.empty()) {
                const std::size_t sp = p.cmdline.find(' ');
                const std::string arg0 = (sp == std::string::npos) ? p.cmdline : p.cmdline.substr(0, sp);
                const std::string base = to_lower_ascii(fs::path(arg0).filename().string());
                if (!base.empty() && base == needle) {
                    matched = true;
                }
            }
            if (matched) {
                candidates.push_back(p.pid);
            }
        }
    }

    if (candidates.empty()) {
        err_msg = "No matching target process found";
        return false;
    }

    const int sig = force ? SIGKILL : SIGTERM;
    for (std::uint64_t pid : candidates) {
        if (pid <= 1 || pid > kMaxPosixPid || pid == self_pid) {
            continue;
        }
        if (kill(static_cast<pid_t>(pid), sig) == 0) {
            killed_pids.push_back(pid);
        }
    }

    if (killed_pids.empty()) {
        err_msg = std::string("kill() failed: ") + std::strerror(errno);
        return false;
    }
    return true;
}

#endif

std::string error_code_to_utf8(const std::error_code& ec) {
    if (!ec) return {};
    std::string msg = ec.message();
#ifdef _WIN32
    if (!msg.empty() && !is_valid_utf8_text(msg)) {
        const int wlen = MultiByteToWideChar(
            CP_ACP, 0, msg.data(), static_cast<int>(msg.size()), nullptr, 0);
        if (wlen > 0) {
            std::wstring wide(static_cast<std::size_t>(wlen), L'\0');
            MultiByteToWideChar(
                CP_ACP, 0, msg.data(), static_cast<int>(msg.size()), wide.data(), wlen);
            std::string utf8 = wide_to_utf8(wide.data(), wlen);
            if (!utf8.empty()) {
                msg = std::move(utf8);
            }
        }
    }
#endif
    return sanitize_utf8(msg);
}

fs::path normalize_for_containment(const fs::path& p) {
    std::error_code ec;
    fs::path norm = fs::weakly_canonical(p, ec);
    if (ec || norm.empty()) {
        std::error_code abs_ec;
        norm = fs::absolute(p, abs_ec);
        if (abs_ec || norm.empty()) {
            norm = p;
        }
    }
    norm = norm.lexically_normal();
#ifdef _WIN32
    std::wstring ws = norm.native();
    if (ws.rfind(L"\\\\?\\UNC\\", 0) == 0) {
        ws = L"\\\\" + ws.substr(8);
        norm = fs::path(ws).lexically_normal();
    } else if (ws.rfind(L"\\\\?\\", 0) == 0) {
        ws = ws.substr(4);
        norm = fs::path(ws).lexically_normal();
    }
#endif
    return norm;
}

std::vector<fs::path::string_type> extract_path_components(const fs::path& norm) {
    std::vector<fs::path::string_type> comps;
    const fs::path::string_type dot = fs::path(".").native();
    for (const auto& part : norm) {
        const auto& s = part.native();
        if (s.empty() || s == dot) {
            continue;
        }
        comps.push_back(s);
    }
    return comps;
}

bool path_components_equal(const fs::path::string_type& a, const fs::path::string_type& b) {
#ifdef _WIN32
    return CompareStringOrdinal(
        a.c_str(), static_cast<int>(a.size()),
        b.c_str(), static_cast<int>(b.size()),
        TRUE) == CSTR_EQUAL;
#else
    return a == b;
#endif
}

ActionResult handle_windows_list(const nlohmann::json& params) {
    std::string filter;
    bool include_minimized = true;
    bool only_focused = false;
    std::string err;
    if (!get_optional_string(params, "filter", filter, err) ||
        !get_optional_bool(params, "include_minimized", include_minimized, err) ||
        !get_optional_bool(params, "only_focused", only_focused, err)) {
        return make_invalid_request("windows.list", err);
    }
    auto filtered = filter_windows(os_list_windows(), filter);
    std::vector<WindowInfo> windows;
    windows.reserve(filtered.size());
    std::string focused_id;
    for (const auto& w : filtered) {
        if (!include_minimized && w.state == "minimized") continue;
        if (only_focused && !w.is_focused) continue;
        if (w.is_focused && focused_id.empty()) focused_id = w.window_id;
        windows.push_back(w);
    }
    nlohmann::json arr = nlohmann::json::array();
    for (const auto& w : windows) {
        arr.push_back(window_to_json(w));
    }
    const WorkArea wa = os_get_work_area();
    std::ostringstream out;
    out << "Found " << windows.size() << " visible window(s) [work_area="
        << wa.width << "x" << wa.height << "+" << wa.x << "+" << wa.y << "]";
    for (const auto& w : windows) {
        out << "\n[" << w.window_id << "] PID=" << w.pid << " "
            << w.process_name << " - \"" << w.title << "\" ("
            << w.width << "x" << w.height << " @ " << w.x << "," << w.y
            << ", " << w.state << (w.is_focused ? ", FOCUSED" : "") << ")";
    }
    return make_result(
        "windows.list",
        true,
        0,
        "Listed " + std::to_string(windows.size()) + " visible window(s)",
        out.str(),
        "",
        {
            {"windows", std::move(arr)},
            {"count", windows.size()},
            {"focused_window_id", focused_id},
            {"work_area", {{"x", wa.x}, {"y", wa.y}, {"width", wa.width}, {"height", wa.height}}}
        });
}

ActionResult handle_windows_sort(const nlohmann::json& params) {
    std::string mode_str = "grid";
    std::string filter;
    bool include_minimized = false;
    std::string err;
    if (!get_optional_string(params, "mode", mode_str, err) ||
        !get_optional_string(params, "filter", filter, err) ||
        !get_optional_bool(params, "include_minimized", include_minimized, err)) {
        return make_invalid_request("windows.sort", err);
    }
    if (mode_str.empty()) mode_str = "grid";

    TileLayoutMode mode = TileLayoutMode::Grid;
    if (!parse_tile_layout_mode(mode_str, mode)) {
        return make_invalid_request(
            "windows.sort",
            "Invalid mode '" + mode_str + "'. Expected: grid, cascade, horizontal, vertical, title_az");
    }

    auto all_windows = filter_windows(os_list_windows(), filter);
    std::vector<WindowInfo> targets;
    targets.reserve(all_windows.size());
    for (const auto& w : all_windows) {
        if (!include_minimized && w.state == "minimized") {
            continue;
        }
        targets.push_back(w);
    }

    if (targets.empty()) {
        return make_result(
            "windows.sort",
            true,
            0,
            "No matching non-minimized windows to arrange",
            "No matching windows to arrange.",
            "",
            {{"mode", to_lower_ascii(mode_str)}, {"arranged_count", 0}, {"placements", nlohmann::json::array()}});
    }

    const WorkArea wa = os_get_work_area();
    const auto rects = compute_tile_layout(targets, wa, mode);
    std::size_t moved = 0;
    nlohmann::json placements = nlohmann::json::array();
    for (const auto& r : rects) {
        const bool ok_move = os_apply_window_rect(r);
        if (ok_move) ++moved;
        placements.push_back({
            {"window_id", r.window_id},
            {"x", r.x},
            {"y", r.y},
            {"width", r.width},
            {"height", r.height},
            {"applied", ok_move}
        });
    }

    const std::string summary =
        "Arranged " + std::to_string(moved) + " of " + std::to_string(rects.size()) +
        " window(s) in " + to_lower_ascii(mode_str) + " layout";
    return make_result(
        "windows.sort",
        moved > 0,
        moved > 0 ? 0 : 1,
        summary,
        summary,
        moved > 0 ? "" : "Failed to reposition target windows",
        {
            {"mode", to_lower_ascii(mode_str)},
            {"work_area", {{"x", wa.x}, {"y", wa.y}, {"width", wa.width}, {"height", wa.height}}},
            {"arranged_count", moved},
            {"placements", std::move(placements)}
        });
}

ActionResult handle_single_window_action(const std::string& action, const nlohmann::json& params) {
    std::string window_id;
    std::string title;
    std::string process_name;
    bool all_matching = false;
    std::string err;
    if (!get_optional_string(params, "window_id", window_id, err) ||
        !get_optional_string(params, "title", title, err) ||
        !get_optional_string(params, "process_name", process_name, err) ||
        !get_optional_bool(params, "all_matching", all_matching, err)) {
        return make_invalid_request(action, err);
    }
    std::uint64_t target_pid = 0;
    if (params.contains("pid") && !params["pid"].is_null()) {
        if (!params["pid"].is_number_integer() || params["pid"].get<std::int64_t>() <= 0) {
            return make_invalid_request(action, "Parameter 'pid' must be a positive integer");
        }
        target_pid = static_cast<std::uint64_t>(params["pid"].get<std::int64_t>());
    }
    if (window_id.empty() && title.empty() && process_name.empty() && target_pid == 0) {
        return make_invalid_request(
            action,
            "At least one of 'window_id', 'title', 'process_name', or 'pid' is required");
    }

    const auto windows = os_list_windows();
    std::vector<const WindowInfo*> matches;
    for (const auto& w : windows) {
        if (target_pid > 0 && w.pid != target_pid) continue;
        if (!window_id.empty() || !title.empty() || !process_name.empty()) {
            if (!window_matches_target(w, window_id, title, process_name)) continue;
        }
        matches.push_back(&w);
        if (!all_matching || action == "windows.focus") break;
    }
    if (matches.empty()) {
        return make_result(
            action,
            false,
            1,
            "No matching window found",
            "",
            "No matching window found",
            nlohmann::json::object());
    }

    std::size_t ok_count = 0;
    std::string last_err;
    nlohmann::json affected = nlohmann::json::array();
    for (const WindowInfo* m : matches) {
        std::string action_err;
        if (os_single_window_action(*m, action, action_err)) {
            ++ok_count;
            affected.push_back(window_to_json(*m));
        } else {
            last_err = action_err;
        }
    }
    if (ok_count == 0) {
        return make_result(
            action,
            false,
            1,
            "Failed to execute " + action + " on '" + matches.front()->title + "'",
            "",
            last_err,
            {{"window", window_to_json(*matches.front())}});
    }

    const std::string summary = (matches.size() == 1)
        ? ("Executed " + action + " on '" + matches.front()->title + "' (" + matches.front()->window_id + ")")
        : ("Executed " + action + " on " + std::to_string(ok_count) + " matching window(s)");
    return make_result(
        action,
        true,
        0,
        summary,
        summary,
        "",
        {{"window", window_to_json(*matches.front())}, {"windows", std::move(affected)}, {"count", ok_count}});
}

ActionResult handle_windows_move_resize(const nlohmann::json& params) {
    std::string window_id;
    std::string title;
    std::string process_name;
    std::string snap;
    std::string err;
    if (!get_optional_string(params, "window_id", window_id, err) ||
        !get_optional_string(params, "title", title, err) ||
        !get_optional_string(params, "process_name", process_name, err) ||
        !get_optional_string(params, "snap", snap, err)) {
        return make_invalid_request("windows.move_resize", err);
    }
    std::uint64_t target_pid = 0;
    if (params.contains("pid") && !params["pid"].is_null()) {
        if (!params["pid"].is_number_integer() || params["pid"].get<std::int64_t>() <= 0) {
            return make_invalid_request("windows.move_resize", "Parameter 'pid' must be a positive integer");
        }
        target_pid = static_cast<std::uint64_t>(params["pid"].get<std::int64_t>());
    }
    if (window_id.empty() && title.empty() && process_name.empty() && target_pid == 0) {
        return make_invalid_request(
            "windows.move_resize",
            "At least one of 'window_id', 'title', 'process_name', or 'pid' is required");
    }

    const bool has_x = params.contains("x") && !params["x"].is_null();
    const bool has_y = params.contains("y") && !params["y"].is_null();
    const bool has_w = params.contains("width") && !params["width"].is_null();
    const bool has_h = params.contains("height") && !params["height"].is_null();
    if (snap.empty() && !has_x && !has_y && !has_w && !has_h) {
        return make_invalid_request(
            "windows.move_resize",
            "Provide either 'snap' preset (left_half, right_half, top_half, bottom_half, top_left, top_right, bottom_left, bottom_right, center, fullscreen_workarea) or explicit x/y/width/height");
    }
    if ((has_x && !params["x"].is_number_integer()) ||
        (has_y && !params["y"].is_number_integer()) ||
        (has_w && (!params["width"].is_number_integer() || params["width"].get<int>() <= 50)) ||
        (has_h && (!params["height"].is_number_integer() || params["height"].get<int>() <= 50))) {
        return make_invalid_request("windows.move_resize", "x/y must be integers and width/height must be integers > 50");
    }

    if (!snap.empty()) {
        WindowRect probe{};
        if (!compute_snap_window_rect(WorkArea{0, 0, 1920, 1080}, snap, 800, 600, probe)) {
            return make_invalid_request(
                "windows.move_resize",
                "Invalid snap preset '" + snap + "'. Expected: left_half, right_half, top_half, bottom_half, top_left, top_right, bottom_left, bottom_right, center, fullscreen_workarea");
        }
    }

    const auto windows = os_list_windows();
    const WindowInfo* matched = nullptr;
    for (const auto& w : windows) {
        if (target_pid > 0 && w.pid != target_pid) continue;
        if (!window_id.empty() || !title.empty() || !process_name.empty()) {
            if (!window_matches_target(w, window_id, title, process_name)) continue;
        }
        matched = &w;
        break;
    }
    if (!matched) {
        return make_result("windows.move_resize", false, 1, "No matching window found", "", "No matching window found");
    }

    const WorkArea wa = os_get_work_area();
    WindowRect rect{matched->window_id, matched->x, matched->y, matched->width, matched->height};
    if (!snap.empty()) {
        compute_snap_window_rect(wa, snap, matched->width, matched->height, rect);
        rect.window_id = matched->window_id;
    }
    if (has_x) rect.x = params["x"].get<int>();
    if (has_y) rect.y = params["y"].get<int>();
    if (has_w) rect.width = params["width"].get<int>();
    if (has_h) rect.height = params["height"].get<int>();

    if (!os_apply_window_rect(rect)) {
        return make_result(
            "windows.move_resize",
            false,
            1,
            "Failed to reposition window '" + matched->title + "'",
            "",
            "OS refused window move/resize",
            {{"window", window_to_json(*matched)}});
    }

    const std::string summary =
        "Positioned '" + matched->title + "' to " + std::to_string(rect.width) + "x" +
        std::to_string(rect.height) + " @ (" + std::to_string(rect.x) + "," + std::to_string(rect.y) + ")" +
        (snap.empty() ? "" : (" [snap=" + snap + "]"));
    return make_result(
        "windows.move_resize",
        true,
        0,
        summary,
        summary,
        "",
        {
            {"window_id", rect.window_id},
            {"title", matched->title},
            {"x", rect.x},
            {"y", rect.y},
            {"width", rect.width},
            {"height", rect.height},
            {"snap", snap}
        });
}

ActionResult handle_files_list(const nlohmann::json& params) {
    std::string path_str;
    std::string pattern;
    std::string sort_by = "name";
    bool recursive = false;
    bool include_hidden = true;
    bool descending = false;
    std::string err;
    if (!get_optional_string(params, "path", path_str, err) ||
        !get_optional_string(params, "pattern", pattern, err) ||
        !get_optional_string(params, "sort_by", sort_by, err) ||
        !get_optional_bool(params, "recursive", recursive, err) ||
        !get_optional_bool(params, "include_hidden", include_hidden, err) ||
        !get_optional_bool(params, "descending", descending, err)) {
        return make_invalid_request("files.list", err);
    }
    if (path_str.empty()) {
        return make_invalid_request("files.list", "Parameter 'path' is required");
    }
    sort_by = to_lower_ascii(trim_ascii(sort_by));
    if (sort_by.empty()) sort_by = "name";
    if (sort_by != "name" && sort_by != "size" && sort_by != "modified") {
        return make_invalid_request("files.list", "Parameter 'sort_by' must be 'name', 'size', or 'modified'");
    }
    std::size_t max_entries = 5000;
    if (params.contains("limit") && !params["limit"].is_null()) {
        if (!params["limit"].is_number_integer() || params["limit"].get<std::int64_t>() <= 0) {
            return make_invalid_request("files.list", "Parameter 'limit' must be a positive integer");
        }
        max_entries = static_cast<std::size_t>(std::clamp<std::int64_t>(params["limit"].get<std::int64_t>(), 1, 5000));
    }
    int max_depth = 32;
    if (params.contains("max_depth") && !params["max_depth"].is_null()) {
        if (!params["max_depth"].is_number_integer() || params["max_depth"].get<std::int64_t>() <= 0) {
            return make_invalid_request("files.list", "Parameter 'max_depth' must be a positive integer");
        }
        max_depth = static_cast<int>(std::clamp<std::int64_t>(params["max_depth"].get<std::int64_t>(), 1, 64));
    }

    const fs::path target = utf8_to_path(path_str);
    if (!is_path_allowed(target, false)) {
        return make_result("files.list", false, 1, "Path blocked: " + path_str, "", "Path is protected or outside allowed roots");
    }
    std::error_code ec;
    if (!fs::exists(target, ec) || ec) {
        return make_result("files.list", false, 1, "Path not found: " + path_str, "", ec ? error_code_to_utf8(ec) : "Path does not exist");
    }
    if (!fs::is_directory(target, ec) || ec) {
        return make_result("files.list", false, 1, "Not a directory: " + path_str, "", "Target path is not a directory");
    }

    struct RawItem {
        std::string name;
        std::string full_path;
        std::string ext;
        bool is_dir = false;
        std::uint64_t size = 0;
        std::int64_t mod_epoch = 0;
    };
    std::vector<RawItem> items;
    bool truncated = false;
    std::size_t total_files = 0;
    std::size_t total_dirs = 0;
    std::uint64_t total_bytes = 0;

    auto consider_entry = [&](const fs::directory_entry& de) -> bool {
        const std::string name = path_to_utf8(de.path().filename());
        if (!include_hidden && !name.empty() && name[0] == '.') {
            return true;
        }
        if (!pattern.empty() && !wildcard_match_ci(name, pattern)) {
            return true;
        }
        if (items.size() >= max_entries) {
            truncated = true;
            return false;
        }
        std::error_code e1;
        const bool is_dir = de.is_directory(e1);
        std::uint64_t sz = 0;
        if (!is_dir) {
            std::error_code e2;
            const auto fsz = de.file_size(e2);
            if (!e2) sz = static_cast<std::uint64_t>(fsz);
            ++total_files;
            total_bytes += sz;
        } else {
            ++total_dirs;
        }
        std::int64_t mod_epoch = 0;
        {
            std::error_code e3;
            const auto lwt = de.last_write_time(e3);
            if (!e3) mod_epoch = to_unix_epoch(lwt);
        }
        items.push_back(RawItem{
            name,
            path_to_utf8(de.path()),
            is_dir ? "" : to_lower_ascii(path_to_utf8(de.path().extension())),
            is_dir,
            sz,
            mod_epoch
        });
        return true;
    };

    if (recursive) {
        fs::recursive_directory_iterator it(target, fs::directory_options::skip_permission_denied, ec);
        if (ec) {
            return make_result("files.list", false, 1, "Failed to list directory: " + path_str, "", error_code_to_utf8(ec));
        }
        fs::recursive_directory_iterator end;
        for (; it != end; it.increment(ec)) {
            if (ec) {
                ec.clear();
                continue;
            }
            if (it.depth() >= max_depth) {
                it.disable_recursion_pending();
            }
            if (!consider_entry(*it)) break;
        }
    } else {
        fs::directory_iterator it(target, fs::directory_options::skip_permission_denied, ec);
        if (ec) {
            return make_result("files.list", false, 1, "Failed to list directory: " + path_str, "", error_code_to_utf8(ec));
        }
        fs::directory_iterator end;
        for (; it != end; it.increment(ec)) {
            if (ec) {
                ec.clear();
                continue;
            }
            if (!consider_entry(*it)) break;
        }
    }

    std::stable_sort(items.begin(), items.end(), [&](const RawItem& a, const RawItem& b) {
        if (a.is_dir != b.is_dir && sort_by == "name") {
            return a.is_dir > b.is_dir;
        }
        int cmp = 0;
        if (sort_by == "size") {
            cmp = (a.size < b.size) ? -1 : (a.size > b.size ? 1 : 0);
        } else if (sort_by == "modified") {
            cmp = (a.mod_epoch < b.mod_epoch) ? -1 : (a.mod_epoch > b.mod_epoch ? 1 : 0);
        } else {
            const std::string la = to_lower_ascii(a.name);
            const std::string lb = to_lower_ascii(b.name);
            cmp = (la < lb) ? -1 : (la > lb ? 1 : 0);
        }
        return descending ? (cmp > 0) : (cmp < 0);
    });

    nlohmann::json entries = nlohmann::json::array();
    std::ostringstream out;
    out << "Directory: " << path_to_utf8(target) << " (" << total_dirs << " dirs, "
        << total_files << " files, " << format_bytes_human(total_bytes) << ")\n";
    for (const auto& it : items) {
        const std::string sz_h = it.is_dir ? "-" : format_bytes_human(it.size);
        const std::string mod_iso = format_epoch_iso(it.mod_epoch);
        entries.push_back({
            {"name", it.name},
            {"path", it.full_path},
            {"is_dir", it.is_dir},
            {"size", it.size},
            {"size_human", sz_h},
            {"modified_epoch", it.mod_epoch},
            {"modified_iso", mod_iso},
            {"extension", it.ext}
        });
        out << (it.is_dir ? "[DIR]  " : "[FILE] ") << std::setw(10) << sz_h << "  "
            << (mod_iso.empty() ? "                   " : mod_iso) << "  " << it.name << "\n";
    }
    if (truncated) {
        out << "... (truncated at " << max_entries << " items)\n";
    }

    const std::size_t count = entries.size();
    return make_result(
        "files.list",
        true,
        0,
        "Listed " + std::to_string(count) + " item(s) (" + std::to_string(total_dirs) +
            " dirs, " + std::to_string(total_files) + " files, " + format_bytes_human(total_bytes) + ") in " + path_str,
        out.str(),
        "",
        {
            {"path", path_to_utf8(target)},
            {"recursive", recursive},
            {"count", count},
            {"total_dirs", total_dirs},
            {"total_files", total_files},
            {"total_bytes", total_bytes},
            {"total_size_human", format_bytes_human(total_bytes)},
            {"truncated", truncated},
            {"entries", std::move(entries)}
        });
}

ActionResult handle_files_read(const nlohmann::json& params) {
    std::string path_str;
    bool with_line_numbers = false;
    std::string err;
    if (!get_optional_string(params, "path", path_str, err) ||
        !get_optional_bool(params, "with_line_numbers", with_line_numbers, err)) {
        return make_invalid_request("files.read", err);
    }
    if (path_str.empty()) {
        return make_invalid_request("files.read", "Parameter 'path' is required");
    }

    std::int64_t max_bytes = 1048576;
    if (params.contains("max_bytes") && !params["max_bytes"].is_null()) {
        if (!params["max_bytes"].is_number_integer()) {
            return make_invalid_request("files.read", "Parameter 'max_bytes' must be an integer");
        }
        max_bytes = params["max_bytes"].get<std::int64_t>();
        if (max_bytes <= 0) {
            return make_invalid_request("files.read", "Parameter 'max_bytes' must be > 0");
        }
        max_bytes = std::clamp<std::int64_t>(max_bytes, 1, 16777216);
    }
    std::uint64_t offset = 0;
    if (params.contains("offset") && !params["offset"].is_null()) {
        if (!params["offset"].is_number_integer() || params["offset"].get<std::int64_t>() < 0) {
            return make_invalid_request("files.read", "Parameter 'offset' must be an integer >= 0");
        }
        offset = static_cast<std::uint64_t>(params["offset"].get<std::int64_t>());
    }
    int start_line = 0;
    int end_line = 0;
    if (params.contains("start_line") && !params["start_line"].is_null()) {
        if (!params["start_line"].is_number_integer() || params["start_line"].get<int>() < 1) {
            return make_invalid_request("files.read", "Parameter 'start_line' must be an integer >= 1");
        }
        start_line = params["start_line"].get<int>();
    }
    if (params.contains("end_line") && !params["end_line"].is_null()) {
        if (!params["end_line"].is_number_integer() || params["end_line"].get<int>() < 1) {
            return make_invalid_request("files.read", "Parameter 'end_line' must be an integer >= 1");
        }
        end_line = params["end_line"].get<int>();
    }
    if (start_line > 0 && end_line > 0 && end_line < start_line) {
        return make_invalid_request("files.read", "Parameter 'end_line' must be >= 'start_line'");
    }

    const fs::path p = utf8_to_path(path_str);
    if (!is_path_allowed(p, false)) {
        return make_result("files.read", false, 1, "Path blocked: " + path_str, "", "Path is protected or outside allowed roots");
    }
    std::error_code ec;
    if (!fs::exists(p, ec) || ec) {
        return make_result("files.read", false, 1, "File not found: " + path_str, "", ec ? error_code_to_utf8(ec) : "File does not exist");
    }
    if (fs::is_directory(p, ec)) {
        return make_result("files.read", false, 1, "Path is a directory: " + path_str, "", "Cannot read a directory");
    }

    std::ifstream ifs(p, std::ios::binary | std::ios::ate);
    if (!ifs.is_open()) {
        return make_result("files.read", false, 1, "Failed to open file: " + path_str, "", "Permission denied or I/O error");
    }

    const auto end_pos = ifs.tellg();
    const std::uint64_t total_size = (end_pos > 0) ? static_cast<std::uint64_t>(end_pos) : 0ULL;
    const std::uint64_t eff_offset = std::min<std::uint64_t>(offset, total_size);
    ifs.seekg(static_cast<std::streamoff>(eff_offset), std::ios::beg);

    const std::size_t to_read = static_cast<std::size_t>(
        std::min<std::uint64_t>(total_size - eff_offset, static_cast<std::uint64_t>(max_bytes)));
    std::string raw(to_read, '\0');
    if (to_read > 0) {
        ifs.read(raw.data(), static_cast<std::streamsize>(to_read));
        raw.resize(static_cast<std::size_t>(ifs.gcount()));
    }
    const bool truncated = (eff_offset + raw.size()) < total_size;
    std::int64_t mod_epoch = 0;
    {
        std::error_code tec;
        const auto lwt = fs::last_write_time(p, tec);
        if (!tec) mod_epoch = to_unix_epoch(lwt);
    }

    if (is_valid_utf8_text(raw)) {
        std::size_t total_lines = 0;
        if (!raw.empty()) {
            total_lines = static_cast<std::size_t>(std::count(raw.begin(), raw.end(), '\n')) +
                          (raw.back() == '\n' ? 0u : 1u);
        }
        const std::string sha = compute_bytes_sha256(std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(raw.data()), raw.size()));

        std::string out_text = raw;
        if (start_line > 0 || end_line > 0 || with_line_numbers) {
            std::istringstream lss(raw);
            std::ostringstream formatted;
            std::string line;
            int ln = 0;
            const int s_ln = (start_line > 0) ? start_line : 1;
            const int e_ln = (end_line > 0) ? end_line : std::numeric_limits<int>::max();
            bool first = true;
            while (std::getline(lss, line)) {
                ++ln;
                if (ln < s_ln) continue;
                if (ln > e_ln) break;
                if (!first) formatted << "\n";
                first = false;
                if (with_line_numbers) formatted << ln << ": ";
                formatted << line;
            }
            out_text = formatted.str();
        }

        return make_result(
            "files.read",
            true,
            0,
            "Read " + std::to_string(raw.size()) + " UTF-8 byte(s) (" + std::to_string(total_lines) + " lines) from " + path_str,
            out_text,
            "",
            {
                {"path", path_to_utf8(p)},
                {"encoding", "utf-8"},
                {"offset", eff_offset},
                {"bytes_read", raw.size()},
                {"total_size", total_size},
                {"line_count", total_lines},
                {"sha256", sha},
                {"modified_iso", format_epoch_iso(mod_epoch)},
                {"truncated", truncated}
            });
    }

    const std::span<const std::uint8_t> span_bytes(
        reinterpret_cast<const std::uint8_t*>(raw.data()),
        raw.size());
    const std::string b64 = mass::crypto::base64_encode(span_bytes);
    const std::string sha = compute_bytes_sha256(span_bytes);
    const std::string note = "Binary file (" + std::to_string(raw.size()) + " bytes, base64 encoded in data.content_b64)";
    return make_result(
        "files.read",
        true,
        0,
        note,
        note,
        "",
        {
            {"path", path_to_utf8(p)},
            {"encoding", "base64"},
            {"content_b64", b64},
            {"offset", eff_offset},
            {"bytes_read", raw.size()},
            {"total_size", total_size},
            {"sha256", sha},
            {"modified_iso", format_epoch_iso(mod_epoch)},
            {"truncated", truncated}
        });
}

ActionResult handle_files_write(const nlohmann::json& params) {
    std::string path_str;
    std::string encoding = "utf-8";
    bool append = false;
    bool create_dirs = true;
    std::string err;
    if (!get_optional_string(params, "path", path_str, err) ||
        !get_optional_string(params, "encoding", encoding, err) ||
        !get_optional_bool(params, "append", append, err) ||
        !get_optional_bool(params, "create_dirs", create_dirs, err)) {
        return make_invalid_request("files.write", err);
    }
    if (path_str.empty()) {
        return make_invalid_request("files.write", "Parameter 'path' is required");
    }
    if (!params.contains("content") || !params["content"].is_string()) {
        return make_invalid_request("files.write", "Parameter 'content' (string) is required");
    }
    encoding = to_lower_ascii(trim_ascii(encoding));
    if (encoding.empty()) encoding = "utf-8";
    if (encoding != "utf-8" && encoding != "base64") {
        return make_invalid_request("files.write", "Parameter 'encoding' must be 'utf-8' or 'base64'");
    }
    const std::string raw_param = params["content"].get<std::string>();
    std::string content;
    if (encoding == "base64") {
        auto dec = mass::crypto::base64_decode(raw_param);
        if (!dec) {
            return make_invalid_request("files.write", "Invalid base64 payload in 'content'");
        }
        content.assign(reinterpret_cast<const char*>(dec->data()), dec->size());
    } else {
        content = raw_param;
    }

    const fs::path p = utf8_to_path(path_str);
    if (!is_path_allowed(p, true)) {
        return make_result("files.write", false, 1, "Path blocked: " + path_str, "", "Path is protected or outside allowed roots");
    }
    std::error_code ec;
    const bool existed_before = fs::exists(p, ec);
    ec.clear();
    if (create_dirs && !p.parent_path().empty()) {
        fs::create_directories(p.parent_path(), ec);
        if (ec) {
            return make_result("files.write", false, 1, "Failed to create parent directories", "", error_code_to_utf8(ec));
        }
    }

    const std::ios::openmode mode = std::ios::binary | (append ? std::ios::app : std::ios::trunc);
    std::ofstream ofs(p, mode);
    if (!ofs.is_open()) {
        return make_result("files.write", false, 1, "Failed to open file for writing: " + path_str, "", "Cannot open destination file");
    }
    if (!content.empty()) {
        ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
    }
    ofs.flush();
    if (!ofs.good()) {
        return make_result("files.write", false, 1, "Write failed for: " + path_str, "", "I/O error while writing");
    }
    ofs.close();

    std::error_code sz_ec;
    const auto final_sz = fs::file_size(p, sz_ec);
    const std::uint64_t total_file_size = sz_ec ? content.size() : static_cast<std::uint64_t>(final_sz);
    const std::string sha = compute_bytes_sha256(std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(content.data()), content.size()));

    const std::string summary = "Wrote " + std::to_string(content.size()) + " byte(s) to " + path_str +
                                " (total=" + format_bytes_human(total_file_size) + ")";
    return make_result(
        "files.write",
        true,
        0,
        summary,
        summary,
        "",
        {
            {"path", path_to_utf8(p)},
            {"bytes_written", content.size()},
            {"total_file_size", total_file_size},
            {"created_new", !existed_before},
            {"append", append},
            {"encoding", encoding},
            {"sha256", sha}
        });
}

ActionResult handle_files_move(const nlohmann::json& params) {
    std::string source_str;
    std::string dest_str;
    bool overwrite = false;
    std::string err;
    if (!get_optional_string(params, "source", source_str, err) ||
        !get_optional_string(params, "destination", dest_str, err) ||
        !get_optional_bool(params, "overwrite", overwrite, err)) {
        return make_invalid_request("files.move", err);
    }
    if (source_str.empty() || dest_str.empty()) {
        return make_invalid_request("files.move", "Parameters 'source' and 'destination' are required");
    }

    const fs::path src = utf8_to_path(source_str);
    const fs::path dst = utf8_to_path(dest_str);
    if (!is_path_allowed(src, true) || !is_path_allowed(dst, true)) {
        return make_result("files.move", false, 1, "Path blocked", "", "Path is protected or outside allowed roots");
    }

    std::error_code src_sym_ec;
    std::error_code src_ex_ec;
    const fs::file_status src_sym = fs::symlink_status(src, src_sym_ec);
    const bool src_is_symlink = (!src_sym_ec && fs::is_symlink(src_sym));
    const bool src_exists = fs::exists(src_sym) || fs::exists(src, src_ex_ec);
    if (!src_exists) {
        const std::error_code& err_ec = src_sym_ec ? src_sym_ec : src_ex_ec;
        return make_result(
            "files.move",
            false,
            1,
            "Source does not exist: " + source_str,
            "",
            err_ec ? error_code_to_utf8(err_ec) : "Source not found");
    }

    std::error_code dst_sym_ec;
    std::error_code dst_ex_ec;
    const fs::file_status dst_sym = fs::symlink_status(dst, dst_sym_ec);
    const bool dst_is_symlink = (!dst_sym_ec && fs::is_symlink(dst_sym));
    const bool dst_exists = fs::exists(dst_sym) || fs::exists(dst, dst_ex_ec);
    if (dst_exists && !overwrite) {
        return make_result(
            "files.move",
            false,
            1,
            "Destination already exists: " + dest_str,
            "",
            "Destination exists and overwrite=false");
    }

    std::error_code eq_ec;
    const bool same_target =
        (dst_exists && fs::equivalent(src, dst, eq_ec) && !eq_ec) ||
        (is_same_or_descendant_path(src, dst) && is_same_or_descendant_path(dst, src));
    if (same_target) {
        return make_result(
            "files.move",
            true,
            0,
            "Source and destination are identical",
            "",
            "",
            {{"source", path_to_utf8(src)}, {"destination", path_to_utf8(dst)}});
    }

    std::error_code type_ec1;
    const bool src_is_dir = fs::is_directory(src, type_ec1);
    if (src_is_dir && is_same_or_descendant_path(src, dst)) {
        return make_result(
            "files.move",
            false,
            1,
            "Cannot move directory into itself or a subdirectory: " + dest_str,
            "",
            "Destination cannot be inside the source directory");
    }

    bool dst_is_dir = false;
    if (dst_exists) {
        std::error_code type_ec2;
        dst_is_dir = fs::is_directory(dst, type_ec2);
        if (src_is_dir != dst_is_dir) {
            return make_result(
                "files.move",
                false,
                1,
                "Cannot overwrite " + std::string(dst_is_dir ? "directory" : "file") + " with " +
                    std::string(src_is_dir ? "directory" : "file") + ": " + dest_str,
                "",
                "Incompatible source and destination types");
        }
        if (dst_is_dir) {
            std::error_code empty_ec;
            if (!fs::is_empty(dst, empty_ec) || empty_ec) {
                return make_result(
                    "files.move",
                    false,
                    1,
                    "Refusing to overwrite non-empty directory: " + dest_str,
                    "",
                    "Destination directory is not empty");
            }
        }
    }

    std::error_code ec;
    fs::rename(src, dst, ec);
    if (ec && ec != std::errc::cross_device_link && overwrite && dst_exists && dst_is_dir) {
        std::error_code rm_ec;
        if (fs::remove(dst, rm_ec) && !rm_ec) {
            ec.clear();
            fs::rename(src, dst, ec);
        }
    }
    if (ec) {
        if (ec != std::errc::cross_device_link) {
            return make_result("files.move", false, 1, "Move failed", "", error_code_to_utf8(ec));
        }
        // Fallback only for cross-device move (EXDEV)
        if (overwrite && dst_exists && (src_is_symlink || dst_is_symlink)) {
            std::error_code rm_ec;
            if (!fs::remove(dst, rm_ec) || rm_ec) {
                return make_result(
                    "files.move",
                    false,
                    1,
                    "Move failed: unable to replace existing destination",
                    "",
                    rm_ec ? error_code_to_utf8(rm_ec) : "Failed to remove existing destination");
            }
        }
        std::error_code cp_ec;
        fs::copy_options opts = fs::copy_options::recursive | fs::copy_options::copy_symlinks;
        if (overwrite) opts |= fs::copy_options::overwrite_existing;
        fs::copy(src, dst, opts, cp_ec);
        if (cp_ec) {
            return make_result("files.move", false, 1, "Move failed", "", error_code_to_utf8(cp_ec));
        }
        std::error_code rm_src_ec;
        fs::remove_all(src, rm_src_ec);
        if (rm_src_ec) {
            return make_result("files.move", false, 1, "Copied to destination but failed to remove source", "", error_code_to_utf8(rm_src_ec));
        }
    }

    const std::string summary = "Moved " + source_str + " -> " + dest_str;
    return make_result(
        "files.move",
        true,
        0,
        summary,
        summary,
        "",
        {{"source", path_to_utf8(src)}, {"destination", path_to_utf8(dst)}});
}

ActionResult handle_files_copy(const nlohmann::json& params) {
    std::string source_str;
    std::string dest_str;
    bool overwrite = false;
    std::string err;
    if (!get_optional_string(params, "source", source_str, err) ||
        !get_optional_string(params, "destination", dest_str, err) ||
        !get_optional_bool(params, "overwrite", overwrite, err)) {
        return make_invalid_request("files.copy", err);
    }
    if (source_str.empty() || dest_str.empty()) {
        return make_invalid_request("files.copy", "Parameters 'source' and 'destination' are required");
    }

    const fs::path src = utf8_to_path(source_str);
    const fs::path dst = utf8_to_path(dest_str);
    if (!is_path_allowed(src, false) || !is_path_allowed(dst, true)) {
        return make_result("files.copy", false, 1, "Path blocked", "", "Path is protected or outside allowed roots");
    }

    std::error_code src_sym_ec;
    std::error_code src_ex_ec;
    const fs::file_status src_sym = fs::symlink_status(src, src_sym_ec);
    const bool src_exists = fs::exists(src_sym) || fs::exists(src, src_ex_ec);
    if (!src_exists) {
        const std::error_code& err_ec = src_sym_ec ? src_sym_ec : src_ex_ec;
        return make_result(
            "files.copy",
            false,
            1,
            "Source does not exist: " + source_str,
            "",
            err_ec ? error_code_to_utf8(err_ec) : "Source not found");
    }

    std::error_code dst_sym_ec;
    std::error_code dst_ex_ec;
    const fs::file_status dst_sym = fs::symlink_status(dst, dst_sym_ec);
    const bool dst_exists = fs::exists(dst_sym) || fs::exists(dst, dst_ex_ec);
    if (dst_exists && !overwrite) {
        return make_result(
            "files.copy",
            false,
            1,
            "Destination already exists: " + dest_str,
            "",
            "Destination exists and overwrite=false");
    }

    if (is_same_or_descendant_path(src, dst)) {
        return make_result(
            "files.copy",
            false,
            1,
            "Cannot copy path onto itself or into a subdirectory of itself: " + dest_str,
            "",
            "Destination cannot be the same as or inside the source path");
    }

    if (dst_exists) {
        std::error_code type_ec1;
        std::error_code type_ec2;
        const bool src_is_dir = fs::is_directory(src, type_ec1);
        const bool dst_is_dir = fs::is_directory(dst, type_ec2);
        if (src_is_dir != dst_is_dir) {
            return make_result(
                "files.copy",
                false,
                1,
                "Cannot overwrite " + std::string(dst_is_dir ? "directory" : "file") + " with " +
                    std::string(src_is_dir ? "directory" : "file") + ": " + dest_str,
                "",
                "Incompatible source and destination types");
        }
    }

    std::error_code ec;
    fs::copy_options opts = fs::copy_options::recursive | fs::copy_options::copy_symlinks;
    if (overwrite) opts |= fs::copy_options::overwrite_existing;
    fs::copy(src, dst, opts, ec);
    if (ec) {
        return make_result("files.copy", false, 1, "Copy failed", "", error_code_to_utf8(ec));
    }

    const std::string summary = "Copied " + source_str + " -> " + dest_str;
    return make_result(
        "files.copy",
        true,
        0,
        summary,
        summary,
        "",
        {{"source", path_to_utf8(src)}, {"destination", path_to_utf8(dst)}});
}

ActionResult handle_files_delete(const nlohmann::json& params) {
    std::string path_str;
    bool recursive = false;
    std::string err;
    if (!get_optional_string(params, "path", path_str, err) ||
        !get_optional_bool(params, "recursive", recursive, err)) {
        return make_invalid_request("files.delete", err);
    }
    if (path_str.empty()) {
        return make_invalid_request("files.delete", "Parameter 'path' is required");
    }

    const fs::path p = utf8_to_path(path_str);
    if (!is_path_allowed(p, true)) {
        return make_result("files.delete", false, 1, "Path blocked: " + path_str, "", "Path is protected or outside allowed roots");
    }
    const fs::path norm = p.lexically_normal();
    if (norm.empty() || norm == norm.root_path() || norm == norm.root_name()) {
        return make_result(
            "files.delete",
            false,
            1,
            "Refused to delete filesystem root",
            "",
            "Deleting filesystem root path is prohibited");
    }

    std::error_code ec;
    const fs::path canon = fs::weakly_canonical(p, ec);
    if (!ec && !canon.empty() && canon == canon.root_path()) {
        return make_result(
            "files.delete",
            false,
            1,
            "Refused to delete filesystem root",
            "",
            "Deleting filesystem root path is prohibited");
    }
    ec.clear();

    if (!fs::exists(p, ec) && !fs::is_symlink(p, ec)) {
        return make_result("files.delete", false, 1, "Path does not exist: " + path_str, "", "Path not found");
    }

    std::uintmax_t removed_count = 0;
    if (recursive) {
        removed_count = fs::remove_all(p, ec);
    } else {
        const bool ok_rm = fs::remove(p, ec);
        removed_count = ok_rm ? 1 : 0;
    }

    if (ec || removed_count == 0) {
        return make_result(
            "files.delete",
            false,
            1,
            "Delete failed for: " + path_str,
            "",
            ec ? error_code_to_utf8(ec) : "Could not remove path");
    }

    const std::string summary = "Deleted " + std::to_string(removed_count) + " item(s) at " + path_str;
    return make_result(
        "files.delete",
        true,
        0,
        summary,
        summary,
        "",
        {{"path", path_to_utf8(p)}, {"removed_count", static_cast<std::uint64_t>(removed_count)}});
}

ActionResult handle_files_mkdir(const nlohmann::json& params) {
    std::string path_str;
    std::string err;
    if (!get_optional_string(params, "path", path_str, err)) {
        return make_invalid_request("files.mkdir", err);
    }
    if (path_str.empty()) {
        return make_invalid_request("files.mkdir", "Parameter 'path' is required");
    }
    const fs::path p = utf8_to_path(path_str);
    if (!is_path_allowed(p, true)) {
        return make_result("files.mkdir", false, 1, "Path blocked: " + path_str, "", "Path is protected or outside allowed roots");
    }
    std::error_code ec;
    const bool created = fs::create_directories(p, ec);
    if (ec) {
        return make_result("files.mkdir", false, 1, "Failed to create directory: " + path_str, "", error_code_to_utf8(ec));
    }
    const std::string summary = created ? ("Created directory " + path_str) : ("Directory already exists: " + path_str);
    return make_result(
        "files.mkdir",
        true,
        0,
        summary,
        summary,
        "",
        {{"path", path_to_utf8(p)}, {"created", created}});
}

ActionResult handle_files_stat(const nlohmann::json& params) {
    std::string path_str;
    bool compute_sha = true;
    std::string err;
    if (!get_optional_string(params, "path", path_str, err) ||
        !get_optional_bool(params, "compute_sha256", compute_sha, err)) {
        return make_invalid_request("files.stat", err);
    }
    if (path_str.empty()) {
        return make_invalid_request("files.stat", "Parameter 'path' is required");
    }

    const fs::path p = utf8_to_path(path_str);
    if (!is_path_allowed(p, false)) {
        return make_result("files.stat", false, 1, "Path blocked: " + path_str, "", "Path is protected or outside allowed roots");
    }
    std::error_code ec;
    const fs::file_status sym_st = fs::symlink_status(p, ec);
    const bool is_symlink = (!ec && fs::is_symlink(sym_st));
    const bool exists = fs::exists(p, ec) || is_symlink;
    if (!exists) {
        return make_result(
            "files.stat",
            false,
            1,
            "Path does not exist: " + path_str,
            "",
            "Path not found",
            {
                {"path", path_to_utf8(p)},
                {"exists", false},
                {"is_dir", false},
                {"is_file", false},
                {"is_symlink", false},
                {"size", 0},
                {"modified_epoch", 0}
            });
    }

    const bool is_dir = fs::is_directory(p, ec);
    const bool is_file = fs::is_regular_file(p, ec);
    std::uint64_t size = 0;
    if (is_file) {
        const auto sz = fs::file_size(p, ec);
        if (!ec) size = static_cast<std::uint64_t>(sz);
    }
    std::int64_t modified_epoch = 0;
    {
        std::error_code t_ec;
        const auto lwt = fs::last_write_time(p, t_ec);
        if (!t_ec) modified_epoch = to_unix_epoch(lwt);
    }

    std::string sha256_hex;
    if (is_file && compute_sha && size <= 64ULL * 1024ULL * 1024ULL) {
        std::uint64_t ignored_sz = 0;
        std::string ignored_err;
        compute_file_sha256(p, sha256_hex, ignored_sz, ignored_err);
    }
    std::size_t dir_item_count = 0;
    if (is_dir) {
        std::error_code dec;
        fs::directory_iterator dit(p, fs::directory_options::skip_permission_denied, dec);
        if (!dec) {
            for (fs::directory_iterator end; dit != end && dir_item_count < 10000; dit.increment(dec)) {
                if (!dec) ++dir_item_count;
                else dec.clear();
            }
        }
    }

    const std::string mod_iso = format_epoch_iso(modified_epoch);
    const std::string sz_h = format_bytes_human(size);
    std::ostringstream detail;
    detail << (is_dir ? "Directory: " : "File: ") << path_to_utf8(p)
           << "\nSize: " << size << " bytes (" << sz_h << ")"
           << "\nModified: " << (mod_iso.empty() ? std::to_string(modified_epoch) : mod_iso);
    if (is_dir) detail << "\nImmediate items: " << dir_item_count;
    if (!sha256_hex.empty()) detail << "\nSHA-256: " << sha256_hex;

    const std::string summary = std::string(is_dir ? "Directory " : "File ") + path_str +
                                (is_file ? (" (" + sz_h + ")") : (" (" + std::to_string(dir_item_count) + " items)"));
    return make_result(
        "files.stat",
        true,
        0,
        summary,
        detail.str(),
        "",
        {
            {"path", path_to_utf8(p)},
            {"parent_dir", path_to_utf8(p.parent_path())},
            {"extension", is_dir ? "" : to_lower_ascii(path_to_utf8(p.extension()))},
            {"exists", true},
            {"is_dir", is_dir},
            {"is_file", is_file},
            {"is_symlink", is_symlink},
            {"size", size},
            {"size_human", sz_h},
            {"modified_epoch", modified_epoch},
            {"modified_iso", mod_iso},
            {"sha256", sha256_hex},
            {"dir_item_count", dir_item_count}
        });
}

ActionResult handle_process_list(const nlohmann::json& params) {
    std::string filter;
    std::string sort_by = "pid";
    bool detailed = false;
    std::string err;
    if (!get_optional_string(params, "filter", filter, err) ||
        !get_optional_string(params, "sort_by", sort_by, err) ||
        !get_optional_bool(params, "detailed", detailed, err)) {
        return make_invalid_request("process.list", err);
    }
    sort_by = to_lower_ascii(trim_ascii(sort_by));
    if (sort_by.empty()) sort_by = "pid";
    if (sort_by != "pid" && sort_by != "ram" && sort_by != "name" && sort_by != "threads") {
        return make_invalid_request("process.list", "Parameter 'sort_by' must be 'pid', 'ram', 'name', or 'threads'");
    }
    std::size_t limit = 0;
    if (params.contains("limit") && !params["limit"].is_null()) {
        if (!params["limit"].is_number_integer() || params["limit"].get<std::int64_t>() <= 0) {
            return make_invalid_request("process.list", "Parameter 'limit' must be a positive integer");
        }
        limit = static_cast<std::size_t>(std::clamp<std::int64_t>(params["limit"].get<std::int64_t>(), 1, 2000));
    }
    double min_ram_mb = 0.0;
    if (params.contains("min_ram_mb") && !params["min_ram_mb"].is_null()) {
        if (!params["min_ram_mb"].is_number()) {
            return make_invalid_request("process.list", "Parameter 'min_ram_mb' must be a number");
        }
        min_ram_mb = std::max(0.0, params["min_ram_mb"].get<double>());
    }

    auto all = os_list_processes();
    std::vector<ProcessInfo> matched;
    matched.reserve(all.size());
    double total_ram_mb = 0.0;
    for (auto& p : all) {
        if (!filter.empty() && !contains_ci(p.name, filter) && !contains_ci(p.cmdline, filter)) {
            continue;
        }
        if (p.ram_mb < min_ram_mb) continue;
        total_ram_mb += p.ram_mb;
        matched.push_back(std::move(p));
    }

    if (sort_by == "ram") {
        std::stable_sort(matched.begin(), matched.end(), [](const ProcessInfo& a, const ProcessInfo& b) {
            return a.ram_mb > b.ram_mb;
        });
    } else if (sort_by == "threads") {
        std::stable_sort(matched.begin(), matched.end(), [](const ProcessInfo& a, const ProcessInfo& b) {
            return a.threads > b.threads;
        });
    } else if (sort_by == "name") {
        std::stable_sort(matched.begin(), matched.end(), [](const ProcessInfo& a, const ProcessInfo& b) {
            return to_lower_ascii(a.name) < to_lower_ascii(b.name);
        });
    }

    if (limit > 0 && matched.size() > limit) {
        matched.resize(limit);
    }

    nlohmann::json arr = nlohmann::json::array();
    nlohmann::json details_arr = nlohmann::json::array();
    std::ostringstream out;
    out << "PID      PPID     RAM(MB)  THR  NAME\n";
    std::size_t printed = 0;
    for (const auto& p : matched) {
        const std::string sname = sanitize_utf8(p.name);
        const std::string scmd = sanitize_utf8(p.cmdline);
        if (detailed) {
            arr.push_back({
                {"pid", p.pid},
                {"ppid", p.ppid},
                {"threads", p.threads},
                {"ram_mb", p.ram_mb},
                {"name", sname},
                {"cmdline", scmd}
            });
        } else {
            arr.push_back({
                {"pid", p.pid},
                {"name", sname},
                {"cmdline", scmd}
            });
        }
        details_arr.push_back({
            {"pid", p.pid},
            {"ppid", p.ppid},
            {"threads", p.threads},
            {"ram_mb", p.ram_mb},
            {"name", sname},
            {"cmdline", scmd}
        });
        if (printed < 250) {
            out << std::left << std::setw(8) << p.pid
                << std::setw(8) << p.ppid
                << std::setw(9) << std::fixed << std::setprecision(1) << p.ram_mb
                << std::setw(5) << p.threads
                << sname;
            if (!scmd.empty() && scmd != sname) out << "  (" << scmd << ")";
            out << "\n";
            ++printed;
        }
    }
    if (matched.size() > printed) {
        out << "... (" << (matched.size() - printed) << " more processes omitted from text preview)\n";
    }
    const std::size_t count = arr.size();
    total_ram_mb = std::round(total_ram_mb * 10.0) / 10.0;
    return make_result(
        "process.list",
        true,
        0,
        "Listed " + std::to_string(count) + " process(es) (sum RAM ~ " +
            std::to_string(static_cast<long long>(total_ram_mb)) + " MB)",
        out.str(),
        "",
        {
            {"processes", std::move(arr)},
            {"process_details", std::move(details_arr)},
            {"count", count},
            {"total_ram_mb", total_ram_mb}
        });
}

ActionResult handle_process_launch(const nlohmann::json& params) {
    std::string command;
    std::string cwd;
    std::string err;
    if (!get_optional_string(params, "command", command, err) ||
        !get_optional_string(params, "cwd", cwd, err)) {
        return make_invalid_request("process.launch", err);
    }
    if (command.empty()) {
        return make_invalid_request("process.launch", "Parameter 'command' is required");
    }
    if (!get_shell_allowlist().empty()) {
        return make_result(
            "process.launch",
            false,
            1,
            "Blocked process.launch under --shell-allowlist",
            "",
            "process.launch is disabled when --shell-allowlist is active");
    }

    std::vector<std::string> args;
    if (params.contains("args") && !params["args"].is_null()) {
        if (!params["args"].is_array()) {
            return make_invalid_request("process.launch", "Parameter 'args' must be an array of strings");
        }
        for (const auto& item : params["args"]) {
            if (!item.is_string()) {
                return make_invalid_request("process.launch", "All elements in 'args' must be strings");
            }
            args.push_back(item.get<std::string>());
        }
    }

    std::uint64_t pid = 0;
    std::string launch_err;
    if (!os_launch_process(command, args, cwd, pid, launch_err)) {
        return make_result(
            "process.launch",
            false,
            1,
            "Failed to launch '" + command + "'",
            "",
            launch_err);
    }

    const std::string summary = "Launched '" + command + "' (PID " + std::to_string(pid) + ")";
    return make_result(
        "process.launch",
        true,
        0,
        summary,
        summary,
        "",
        {{"pid", pid}, {"command", command}});
}

ActionResult handle_process_kill(const nlohmann::json& params) {
    std::uint64_t pid = 0;
    if (params.contains("pid") && !params["pid"].is_null()) {
        if (!params["pid"].is_number_integer()) {
            return make_invalid_request("process.kill", "Parameter 'pid' must be a positive integer");
        }
#ifdef _WIN32
        constexpr std::int64_t kMaxPlatformPid = static_cast<std::int64_t>(std::numeric_limits<DWORD>::max());
#else
        constexpr std::int64_t kMaxPlatformPid = static_cast<std::int64_t>(std::numeric_limits<pid_t>::max());
#endif
        if (params["pid"].is_number_unsigned()) {
            const std::uint64_t u_pid = params["pid"].get<std::uint64_t>();
            if (u_pid == 0 || u_pid > static_cast<std::uint64_t>(kMaxPlatformPid)) {
                return make_invalid_request("process.kill", "Parameter 'pid' is out of platform PID range");
            }
            pid = u_pid;
        } else {
            const std::int64_t raw_pid = params["pid"].get<std::int64_t>();
            if (raw_pid <= 0) {
                return make_invalid_request("process.kill", "Parameter 'pid' must be > 0");
            }
            if (raw_pid > kMaxPlatformPid) {
                return make_invalid_request("process.kill", "Parameter 'pid' exceeds platform PID limit");
            }
            pid = static_cast<std::uint64_t>(raw_pid);
        }
    }

    std::string name;
    bool force = false;
    std::string err;
    if (!get_optional_string(params, "name", name, err) ||
        !get_optional_bool(params, "force", force, err)) {
        return make_invalid_request("process.kill", err);
    }

    if (pid == 0 && name.empty()) {
        return make_invalid_request("process.kill", "At least one of 'pid' or 'name' is required");
    }

    std::vector<std::uint64_t> killed_pids;
    std::string kill_err;
    if (!os_kill_processes(pid, name, force, killed_pids, kill_err)) {
        return make_result(
            "process.kill",
            false,
            1,
            "Failed to terminate target process",
            "",
            kill_err,
            {{"killed_pids", nlohmann::json::array()}});
    }

    const std::string summary = "Terminated " + std::to_string(killed_pids.size()) + " process(es)";
    return make_result(
        "process.kill",
        true,
        0,
        summary,
        summary,
        "",
        {{"killed_pids", killed_pids}, {"force", force}});
}

} // namespace

TimedShellResult execute_timed_shell_impl(
    const std::string& command,
    const std::string& cwd,
    int timeout_sec,
    const std::string& shell_pref,
    const std::vector<std::string>& explicit_direct_argv = {},
    std::size_t max_output_bytes = 2 * 1024 * 1024);

namespace {

ActionResult handle_shell_exec(const nlohmann::json& params) {
    std::string command;
    std::string cwd;
    std::string shell_pref;
    std::string err;
    if (!get_optional_string(params, "command", command, err) ||
        !get_optional_string(params, "cwd", cwd, err) ||
        !get_optional_string(params, "shell", shell_pref, err)) {
        return make_invalid_request("shell.exec", err);
    }
    if (command.empty() && !params.contains("direct_argv")) {
        return make_invalid_request("shell.exec", "Parameter 'command' is required");
    }

    int timeout_sec = 30;
    if (params.contains("timeout_sec") && !params["timeout_sec"].is_null()) {
        if (!params["timeout_sec"].is_number_integer()) {
            return make_invalid_request("shell.exec", "Parameter 'timeout_sec' must be an integer");
        }
        const std::int64_t raw_to = params["timeout_sec"].get<std::int64_t>();
        if (raw_to <= 0) {
            return make_invalid_request("shell.exec", "Parameter 'timeout_sec' must be > 0");
        }
        timeout_sec = static_cast<int>(std::clamp<std::int64_t>(raw_to, 1, 300));
    }

    std::size_t max_output_bytes = 2 * 1024 * 1024;
    if (params.contains("max_output_bytes") && params["max_output_bytes"].is_number_unsigned()) {
        const std::uint64_t raw_cap = params["max_output_bytes"].get<std::uint64_t>();
        max_output_bytes = static_cast<std::size_t>(std::clamp<std::uint64_t>(raw_cap, 256, 2 * 1024 * 1024));
    }

    std::vector<std::string> direct_argv;
    const bool ro_flag = params.value("read_only_shell_free", false);
    if (ro_flag || params.contains("direct_argv")) {
        if (!command.empty()) {
            const auto ro = mass::rmm::parse_read_only_allowlisted_command(command);
            if (!ro.allowed) {
                return make_result(
                    "shell.exec", false, 1,
                    "Read-only shell-free validation failed", "",
                    ro.reject_reason.empty() ? "Command rejected by strict read-only allowlist" : ro.reject_reason);
            }
            direct_argv = ro.argv;
            timeout_sec = std::min(timeout_sec, ro.max_timeout_sec);
            max_output_bytes = std::min(max_output_bytes, ro.max_output_bytes);
        } else if (params["direct_argv"].is_array() && !params["direct_argv"].empty()) {
            std::string joined;
            for (const auto& item : params["direct_argv"]) {
                if (!item.is_string() || item.get<std::string>().empty()) {
                    return make_invalid_request("shell.exec", "direct_argv must contain non-empty strings");
                }
                if (!joined.empty()) joined.push_back(' ');
                joined += item.get<std::string>();
            }
            const auto ro = mass::rmm::parse_read_only_allowlisted_command(joined);
            if (!ro.allowed) {
                return make_result(
                    "shell.exec", false, 1,
                    "Read-only shell-free validation failed", "",
                    ro.reject_reason.empty() ? "direct_argv rejected by strict read-only allowlist" : ro.reject_reason);
            }
            direct_argv = ro.argv;
            timeout_sec = std::min(timeout_sec, ro.max_timeout_sec);
            max_output_bytes = std::min(max_output_bytes, ro.max_output_bytes);
        }
    } else if (!command.empty()) {
        // Defense-in-depth: even if caller omitted direct_argv, auto-execute allowlisted read-only commands shell-free
        const auto ro = mass::rmm::parse_read_only_allowlisted_command(command);
        if (ro.allowed) {
            direct_argv = ro.argv;
            timeout_sec = std::min(timeout_sec, ro.max_timeout_sec);
            max_output_bytes = std::min(max_output_bytes, ro.max_output_bytes);
        }
    }

    const auto t0 = std::chrono::steady_clock::now();
    const TimedShellResult sh = execute_timed_shell_impl(
        command, cwd, timeout_sec, shell_pref, direct_argv, max_output_bytes);
    const auto duration_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0).count();
    const std::string out_capped = mass::rmm::truncate_command_output(sh.stdout_text, max_output_bytes);
    const std::string err_capped = mass::rmm::truncate_command_output(sh.stderr_text, max_output_bytes);
    std::string primary_out;
    if (!out_capped.empty() && !err_capped.empty()) {
        primary_out = mass::rmm::truncate_command_output(out_capped + "\n[stderr]\n" + err_capped, max_output_bytes);
    } else {
        primary_out = !out_capped.empty() ? out_capped : err_capped;
    }
    std::string summary;
    if (sh.timed_out) {
        summary = "Command timed out after " + std::to_string(timeout_sec) + "s";
    } else if (sh.ok) {
        summary = "Command exited with code 0 (" + std::to_string(duration_ms) + " ms)";
    } else if (!sh.error.empty()) {
        summary = sh.error;
    } else {
        summary = "Command exited with code " + std::to_string(sh.exit_code) +
                  " (" + std::to_string(duration_ms) + " ms)";
    }

    return make_result(
        "shell.exec",
        sh.ok,
        sh.exit_code,
        summary,
        primary_out,
        sh.error.empty() ? (!sh.ok && !err_capped.empty() ? err_capped : "") : sh.error,
        {
            {"stdout", out_capped},
            {"stderr", err_capped},
            {"timed_out", sh.timed_out},
            {"exit_code", sh.exit_code},
            {"duration_ms", duration_ms},
            {"cwd", sh.cwd},
            {"shell_free_argv", !direct_argv.empty()}
        });
}

ActionResult handle_files_roots(const nlohmann::json& /*params*/) {
    nlohmann::json roots = nlohmann::json::array();
    std::vector<std::string> seen_norm;
    std::ostringstream out;
    auto push_root = [&](const std::string& label, const fs::path& p) {
        std::error_code ec;
        if (p.empty() || !fs::exists(p, ec) || !fs::is_directory(p, ec)) return;
        if (!is_path_allowed(p, false)) return;
        const std::string utf8 = path_to_utf8(p);
        if (utf8.empty()) return;
        const std::string norm_key = to_lower_ascii(path_to_utf8(p.lexically_normal()));
        if (std::find(seen_norm.begin(), seen_norm.end(), norm_key) != seen_norm.end()) return;
        seen_norm.push_back(norm_key);

        std::error_code sp_ec;
        const auto sp = fs::space(p, sp_ec);
        double free_gb = 0.0;
        double total_gb = 0.0;
        int used_pct = 0;
        if (!sp_ec && sp.capacity > 0 && sp.capacity != static_cast<std::uintmax_t>(-1)) {
            total_gb = std::round((static_cast<double>(sp.capacity) / (1024.0 * 1024.0 * 1024.0)) * 10.0) / 10.0;
            free_gb = std::round((static_cast<double>(sp.available) / (1024.0 * 1024.0 * 1024.0)) * 10.0) / 10.0;
            const double used = std::max(0.0, static_cast<double>(sp.capacity - sp.available));
            used_pct = static_cast<int>(std::round((used * 100.0) / static_cast<double>(sp.capacity)));
        }
        roots.push_back({
            {"label", sanitize_utf8(label)},
            {"path", utf8},
            {"free_gb", free_gb},
            {"total_gb", total_gb},
            {"used_percent", used_pct}
        });
        out << "[" << sanitize_utf8(label) << "] " << utf8;
        if (total_gb > 0.0) {
            out << " (" << std::fixed << std::setprecision(1) << free_gb << " GB free / "
                << total_gb << " GB total, " << used_pct << "% used)";
        }
        out << "\n";
    };

    for (const auto& allowed_r : get_allowed_roots()) {
        const fs::path ap = utf8_to_path(allowed_r);
        std::string lbl = path_to_utf8(ap.filename());
        if (lbl.empty()) lbl = allowed_r;
        push_root(lbl, ap);
    }

#ifdef _WIN32
    auto push_known = [&](REFKNOWNFOLDERID fid, const std::string& label) {
        PWSTR kpath = nullptr;
        if (SUCCEEDED(SHGetKnownFolderPath(fid, 0, nullptr, &kpath)) && kpath != nullptr) {
            push_root(label, fs::path(kpath));
            CoTaskMemFree(kpath);
        }
    };
    push_known(FOLDERID_Desktop, "Desktop");
    push_known(FOLDERID_Downloads, "Downloads");
    push_known(FOLDERID_Documents, "Documents");

    wchar_t* up_raw = nullptr;
    std::size_t up_len = 0;
    if (_wdupenv_s(&up_raw, &up_len, L"USERPROFILE") == 0 && up_raw != nullptr) {
        const std::unique_ptr<wchar_t, decltype(&std::free)> up_guard(up_raw, &std::free);
        if (up_raw[0] != L'\0') {
            const fs::path home(up_raw);
            push_root("Desktop (OneDrive)", home / L"OneDrive" / L"Masaüstü");
            push_root("Desktop (OneDrive EN)", home / L"OneDrive" / L"Desktop");
            push_root("Desktop", home / L"Desktop");
            push_root("Downloads", home / L"Downloads");
            push_root("Documents", home / L"Documents");
            push_root("Home", home);
        }
    }
    wchar_t drives_buf[512] = {};
    const DWORD len = GetLogicalDriveStringsW(static_cast<DWORD>(std::size(drives_buf) - 1), drives_buf);
    if (len > 0) {
        for (const wchar_t* p = drives_buf; *p != L'\0'; p += std::wcslen(p) + 1) {
            const UINT dtype = GetDriveTypeW(p);
            if (dtype == DRIVE_FIXED || dtype == DRIVE_REMOVABLE) {
                std::string label = wide_to_utf8(p);
                while (!label.empty() && label.back() == '\\') label.pop_back();
                push_root(label, fs::path(p));
            }
        }
    }
#else
    if (const char* home_c = std::getenv("HOME"); home_c && home_c[0] != '\0') {
        const fs::path home(home_c);
        push_root("Desktop", home / "Desktop");
        push_root("Masaüstü", home / "Masaüstü");
        push_root("Downloads", home / "Downloads");
        push_root("Documents", home / "Documents");
        push_root("Home", home);
    }
    push_root("/", fs::path("/"));
#endif

    const std::size_t count = roots.size();
    return make_result(
        "files.roots",
        true,
        0,
        "Found " + std::to_string(count) + " filesystem root(s)",
        out.str(),
        "",
        {{"roots", std::move(roots)}, {"count", count}});
}

ActionResult handle_clipboard_get(const nlohmann::json& /*params*/) {
#ifdef _WIN32
    if (!OpenClipboard(nullptr)) {
        return make_result(
            "clipboard.get",
            false,
            1,
            "Failed to open Windows clipboard",
            "",
            "OpenClipboard failed (error " + std::to_string(GetLastError()) + ")");
    }
    std::string text;
    if (IsClipboardFormatAvailable(CF_UNICODETEXT)) {
        if (HANDLE hData = GetClipboardData(CF_UNICODETEXT)) {
            if (const auto* wptr = static_cast<const wchar_t*>(GlobalLock(hData))) {
                text = wide_to_utf8(wptr);
                GlobalUnlock(hData);
            }
        }
    }
    CloseClipboard();
    return make_result(
        "clipboard.get",
        true,
        0,
        text.empty() ? "Clipboard is empty" : ("Read " + std::to_string(text.size()) + " byte(s) from clipboard"),
        text,
        "",
        {{"text", text}});
#else
    const auto sh = execute_timed_shell(
        "if command -v wl-paste >/dev/null 2>&1 && [ -n \"$WAYLAND_DISPLAY\" ]; then wl-paste -n; "
        "elif command -v xclip >/dev/null 2>&1; then xclip -selection clipboard -o; "
        "elif command -v xsel >/dev/null 2>&1; then xsel -ob; "
        "else echo 'No clipboard utility installed (wl-paste/xclip/xsel)' >&2; exit 127; fi",
        "", 5);
    if (!sh.ok) {
        return make_result("clipboard.get", false, sh.exit_code, "Failed to read clipboard", "", sh.stderr_text.empty() ? sh.error : sh.stderr_text);
    }
    return make_result(
        "clipboard.get",
        true,
        0,
        "Read " + std::to_string(sh.stdout_text.size()) + " byte(s) from clipboard",
        sh.stdout_text,
        "",
        {{"text", sh.stdout_text}});
#endif
}

ActionResult handle_clipboard_set(const nlohmann::json& params) {
    if (!params.contains("text") || !params["text"].is_string()) {
        return make_invalid_request("clipboard.set", "Parameter 'text' (string) is required");
    }
    const std::string text = params["text"].get<std::string>();
#ifdef _WIN32
    const std::wstring wtext = utf8_to_wide(text);
    const std::size_t bytes = (wtext.size() + 1) * sizeof(wchar_t);
    HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (!hMem) {
        return make_result("clipboard.set", false, 1, "Failed to allocate clipboard buffer", "", "GlobalAlloc failed");
    }
    if (void* dst = GlobalLock(hMem)) {
        std::memcpy(dst, wtext.c_str(), bytes);
        GlobalUnlock(hMem);
    } else {
        GlobalFree(hMem);
        return make_result("clipboard.set", false, 1, "Failed to lock clipboard buffer", "", "GlobalLock failed");
    }
    if (!OpenClipboard(nullptr)) {
        GlobalFree(hMem);
        return make_result(
            "clipboard.set",
            false,
            1,
            "Failed to open Windows clipboard",
            "",
            "OpenClipboard failed (error " + std::to_string(GetLastError()) + ")");
    }
    EmptyClipboard();
    if (!SetClipboardData(CF_UNICODETEXT, hMem)) {
        const DWORD err = GetLastError();
        CloseClipboard();
        GlobalFree(hMem);
        return make_result("clipboard.set", false, 1, "SetClipboardData failed", "", "Error " + std::to_string(err));
    }
    CloseClipboard();
    const std::string summary = "Copied " + std::to_string(text.size()) + " byte(s) to PC clipboard";
    return make_result("clipboard.set", true, 0, summary, summary, "", {{"bytes", text.size()}});
#else
    std::error_code ec;
    const fs::path tmp = fs::temp_directory_path(ec) / ("mass_clip_" + std::to_string(getpid()) + ".txt");
    {
        std::ofstream ofs(tmp, std::ios::binary | std::ios::trunc);
        if (!ofs.is_open()) {
            return make_result("clipboard.set", false, 1, "Failed to create clipboard temp file", "", "I/O error");
        }
        ofs.write(text.data(), static_cast<std::streamsize>(text.size()));
    }
    const std::string qtmp = shell_single_quote(tmp.string());
    const auto sh = execute_timed_shell(
        "if command -v wl-copy >/dev/null 2>&1 && [ -n \"$WAYLAND_DISPLAY\" ]; then wl-copy < " + qtmp + "; "
        "elif command -v xclip >/dev/null 2>&1; then xclip -selection clipboard < " + qtmp + "; "
        "elif command -v xsel >/dev/null 2>&1; then xsel -ib < " + qtmp + "; "
        "else echo 'No clipboard utility installed (wl-copy/xclip/xsel)' >&2; exit 127; fi",
        "", 5);
    fs::remove(tmp, ec);
    if (!sh.ok) {
        return make_result("clipboard.set", false, sh.exit_code, "Failed to set clipboard", "", sh.stderr_text.empty() ? sh.error : sh.stderr_text);
    }
    const std::string summary = "Copied " + std::to_string(text.size()) + " byte(s) to PC clipboard";
    return make_result("clipboard.set", true, 0, summary, summary, "", {{"bytes", text.size()}});
#endif
}

ActionResult handle_power_control(const nlohmann::json& params) {
    std::string mode;
    std::string err;
    if (!get_optional_string(params, "mode", mode, err)) {
        return make_invalid_request("power.control", err);
    }
    mode = to_lower_ascii(trim_ascii(mode));
    if (mode != "lock" && mode != "sleep" && mode != "restart" && mode != "shutdown" && mode != "cancel") {
        return make_invalid_request(
            "power.control",
            "Invalid 'mode'. Expected: lock, sleep, restart, shutdown, cancel");
    }
    int delay_sec = 5;
    if (params.contains("delay_sec") && !params["delay_sec"].is_null()) {
        if (!params["delay_sec"].is_number_integer() || params["delay_sec"].get<int>() < 0) {
            return make_invalid_request("power.control", "Parameter 'delay_sec' must be an integer >= 0");
        }
        delay_sec = std::clamp(params["delay_sec"].get<int>(), 0, 3600);
    }

#ifdef _WIN32
    if (mode == "lock") {
        if (!LockWorkStation()) {
            return make_result(
                "power.control",
                false,
                1,
                "Failed to lock workstation",
                "",
                "LockWorkStation failed (error " + std::to_string(GetLastError()) + ")");
        }
        return make_result("power.control", true, 0, "Workstation locked", "Workstation locked", "", {{"mode", "lock"}});
    }
    std::string cmd;
    if (mode == "sleep") {
        cmd = "rundll32.exe powrprof.dll,SetSuspendState 0,1,0";
    } else if (mode == "cancel") {
        cmd = "shutdown /a";
    } else if (mode == "restart") {
        cmd = "shutdown /r /t " + std::to_string(delay_sec) + " /c \"MASS Portal Restart\"";
    } else {
        cmd = "shutdown /s /t " + std::to_string(delay_sec) + " /c \"MASS Portal Shutdown\"";
    }
    const auto sh = execute_timed_shell(cmd, "", 10);
    return make_result(
        "power.control",
        sh.ok,
        sh.exit_code,
        sh.ok ? ("Scheduled power action: " + mode) : ("Power action failed: " + mode),
        sh.stdout_text,
        sh.ok ? "" : (!sh.stderr_text.empty() ? sh.stderr_text : sh.error),
        {{"mode", mode}, {"delay_sec", delay_sec}});
#else
    std::string cmd;
    if (mode == "lock") {
        cmd = "loginctl lock-session || xdg-screensaver lock";
    } else if (mode == "sleep") {
        cmd = "systemctl suspend";
    } else if (mode == "cancel") {
        cmd = "shutdown -c";
    } else if (mode == "restart") {
        cmd = "systemctl reboot";
    } else {
        cmd = "systemctl poweroff";
    }
    const auto sh = execute_timed_shell(cmd, "", 10);
    return make_result(
        "power.control",
        sh.ok,
        sh.exit_code,
        sh.ok ? ("Executed power action: " + mode) : ("Power action failed: " + mode),
        sh.stdout_text,
        sh.ok ? "" : (!sh.stderr_text.empty() ? sh.stderr_text : sh.error),
        {{"mode", mode}, {"delay_sec", delay_sec}});
#endif
}

ActionResult handle_files_search(const nlohmann::json& params) {
    std::string path_str;
    std::string name_pattern;
    std::string content_query;
    std::string err;
    if (!get_optional_string(params, "path", path_str, err) ||
        !get_optional_string(params, "name_pattern", name_pattern, err) ||
        !get_optional_string(params, "content_query", content_query, err)) {
        return make_invalid_request("files.search", err);
    }
    if (path_str.empty()) {
        return make_invalid_request("files.search", "Parameter 'path' is required");
    }

    std::vector<std::string> exts;
    if (params.contains("extensions") && !params["extensions"].is_null()) {
        if (!params["extensions"].is_array()) {
            return make_invalid_request("files.search", "Parameter 'extensions' must be an array of strings");
        }
        for (const auto& item : params["extensions"]) {
            if (!item.is_string()) {
                return make_invalid_request("files.search", "All items in 'extensions' must be strings");
            }
            std::string e = to_lower_ascii(trim_ascii(item.get<std::string>()));
            if (!e.empty()) {
                if (e[0] != '.') e = "." + e;
                exts.push_back(std::move(e));
            }
        }
    }

    std::uint64_t min_size = 0;
    std::uint64_t max_size = std::numeric_limits<std::uint64_t>::max();
    if (params.contains("min_size_bytes") && !params["min_size_bytes"].is_null()) {
        if (!params["min_size_bytes"].is_number_integer() || params["min_size_bytes"].get<std::int64_t>() < 0) {
            return make_invalid_request("files.search", "Parameter 'min_size_bytes' must be an integer >= 0");
        }
        min_size = static_cast<std::uint64_t>(params["min_size_bytes"].get<std::int64_t>());
    }
    if (params.contains("max_size_bytes") && !params["max_size_bytes"].is_null()) {
        if (!params["max_size_bytes"].is_number_integer() || params["max_size_bytes"].get<std::int64_t>() < 0) {
            return make_invalid_request("files.search", "Parameter 'max_size_bytes' must be an integer >= 0");
        }
        max_size = static_cast<std::uint64_t>(params["max_size_bytes"].get<std::int64_t>());
    }
    std::size_t max_results = 100;
    if (params.contains("max_results") && !params["max_results"].is_null()) {
        if (!params["max_results"].is_number_integer() || params["max_results"].get<int>() <= 0) {
            return make_invalid_request("files.search", "Parameter 'max_results' must be a positive integer");
        }
        max_results = static_cast<std::size_t>(std::clamp(params["max_results"].get<int>(), 1, 500));
    }
    int max_depth = 10;
    if (params.contains("max_depth") && !params["max_depth"].is_null()) {
        if (!params["max_depth"].is_number_integer() || params["max_depth"].get<int>() <= 0) {
            return make_invalid_request("files.search", "Parameter 'max_depth' must be a positive integer");
        }
        max_depth = std::clamp(params["max_depth"].get<int>(), 1, 32);
    }

    const fs::path target = utf8_to_path(path_str);
    if (!is_path_allowed(target, false)) {
        return make_result("files.search", false, 1, "Path blocked: " + path_str, "", "Path is protected or outside allowed roots");
    }
    std::error_code ec;
    if (!fs::exists(target, ec) || !fs::is_directory(target, ec)) {
        return make_result("files.search", false, 1, "Directory not found: " + path_str, "", "Target directory does not exist");
    }

    nlohmann::json matches = nlohmann::json::array();
    std::ostringstream out;
    std::size_t scanned_files = 0;
    bool truncated = false;
    const std::string needle_low = to_lower_ascii(content_query);

    fs::recursive_directory_iterator it(target, fs::directory_options::skip_permission_denied, ec);
    if (ec) {
        return make_result("files.search", false, 1, "Failed to traverse directory: " + path_str, "", error_code_to_utf8(ec));
    }
    for (fs::recursive_directory_iterator end; it != end; it.increment(ec)) {
        if (ec) {
            ec.clear();
            continue;
        }
        if (it.depth() >= max_depth) {
            it.disable_recursion_pending();
        }
        std::error_code e1;
        const bool is_dir = it->is_directory(e1);
        const bool is_file = it->is_regular_file(e1);
        if (!is_file && (is_dir && !content_query.empty())) continue;

        const std::string fname = path_to_utf8(it->path().filename());
        if (!name_pattern.empty() && !wildcard_match_ci(fname, name_pattern)) continue;

        if (!exts.empty()) {
            if (is_dir) continue;
            const std::string fext = to_lower_ascii(path_to_utf8(it->path().extension()));
            if (std::find(exts.begin(), exts.end(), fext) == exts.end()) continue;
        }

        std::uint64_t fsz = 0;
        if (is_file) {
            std::error_code sz_ec;
            const auto s = it->file_size(sz_ec);
            if (!sz_ec) fsz = static_cast<std::uint64_t>(s);
            if (fsz < min_size || fsz > max_size) continue;
            ++scanned_files;
        } else if (min_size > 0) {
            continue;
        }

        nlohmann::json line_hits = nlohmann::json::array();
        if (!needle_low.empty()) {
            std::error_code sl_ec;
            if (!is_file || fsz > 8ULL * 1024ULL * 1024ULL ||
                fs::is_symlink(fs::symlink_status(it->path(), sl_ec)) ||
                !is_path_allowed(it->path(), false)) {
                continue;
            }
            std::ifstream ifs(it->path(), std::ios::binary);
            if (!ifs.is_open()) continue;
            // Quick binary check on first 2048 bytes
            std::array<char, 2048> head_probe{};
            ifs.read(head_probe.data(), static_cast<std::streamsize>(head_probe.size()));
            const auto probe_n = ifs.gcount();
            bool has_nul = false;
            for (std::streamsize bi = 0; bi < probe_n; ++bi) {
                if (head_probe[static_cast<std::size_t>(bi)] == '\0') {
                    has_nul = true;
                    break;
                }
            }
            if (has_nul) continue;
            ifs.clear();
            ifs.seekg(0, std::ios::beg);
            std::string line;
            int line_no = 0;
            while (std::getline(ifs, line)) {
                ++line_no;
                if (to_lower_ascii(line).find(needle_low) != std::string::npos) {
                    std::string snip = trim_ascii(sanitize_utf8(line));
                    if (snip.size() > 200) snip = snip.substr(0, 200) + "...";
                    line_hits.push_back({{"line", line_no}, {"snippet", snip}});
                    if (line_hits.size() >= 5) break;
                }
            }
            if (line_hits.empty()) continue;
        }

        if (matches.size() >= max_results) {
            truncated = true;
            break;
        }

        const std::string full_utf8 = path_to_utf8(it->path());
        std::int64_t mod_epoch = 0;
        {
            std::error_code tec;
            const auto lwt = it->last_write_time(tec);
            if (!tec) mod_epoch = to_unix_epoch(lwt);
        }
        nlohmann::json item = {
            {"name", fname},
            {"path", full_utf8},
            {"is_dir", is_dir},
            {"size", fsz},
            {"size_human", is_dir ? "-" : format_bytes_human(fsz)},
            {"modified_iso", format_epoch_iso(mod_epoch)}
        };
        if (!line_hits.empty()) {
            item["line_matches"] = line_hits;
        }
        out << (is_dir ? "[DIR]  " : "[FILE] ") << full_utf8;
        if (is_file) out << " (" << format_bytes_human(fsz) << ")";
        out << "\n";
        for (const auto& lh : line_hits) {
            out << "    L" << lh["line"].get<int>() << ": " << lh["snippet"].get<std::string>() << "\n";
        }
        matches.push_back(std::move(item));
    }

    const std::size_t count = matches.size();
    const std::string summary = "Found " + std::to_string(count) + " match(es) in " + path_str +
                                (truncated ? " (truncated)" : "");
    return make_result(
        "files.search",
        true,
        0,
        summary,
        out.str().empty() ? "No matching files found." : out.str(),
        "",
        {
            {"path", path_to_utf8(target)},
            {"count", count},
            {"scanned_files", scanned_files},
            {"truncated", truncated},
            {"matches", std::move(matches)}
        });
}

ActionResult handle_files_hash(const nlohmann::json& params) {
    std::string path_str;
    std::string expected_sha;
    std::string err;
    if (!get_optional_string(params, "path", path_str, err) ||
        !get_optional_string(params, "expected_sha256", expected_sha, err)) {
        return make_invalid_request("files.hash", err);
    }
    if (path_str.empty()) {
        return make_invalid_request("files.hash", "Parameter 'path' is required");
    }
    const fs::path p = utf8_to_path(path_str);
    if (!is_path_allowed(p, false)) {
        return make_result("files.hash", false, 1, "Path blocked: " + path_str, "", "Path is protected or outside allowed roots");
    }
    std::error_code ec;
    if (!fs::exists(p, ec) || !fs::is_regular_file(p, ec)) {
        return make_result("files.hash", false, 1, "Regular file not found: " + path_str, "", "Path does not exist or is not a regular file");
    }
    std::string sha_hex;
    std::uint64_t fsz = 0;
    std::string hash_err;
    if (!compute_file_sha256(p, sha_hex, fsz, hash_err)) {
        return make_result("files.hash", false, 1, "Hashing failed for: " + path_str, "", hash_err);
    }
    const std::string exp_clean = to_lower_ascii(trim_ascii(expected_sha));
    const bool has_expected = !exp_clean.empty();
    const bool verified = !has_expected || (to_lower_ascii(sha_hex) == exp_clean);
    const std::string out_line = sha_hex + "  " + path_to_utf8(p) + " (" + format_bytes_human(fsz) + ")";
    return make_result(
        "files.hash",
        verified,
        verified ? 0 : 1,
        has_expected
            ? (verified ? ("SHA-256 verified for " + path_str) : ("SHA-256 mismatch for " + path_str))
            : ("SHA-256: " + sha_hex),
        out_line,
        verified ? "" : ("Expected " + exp_clean + " but computed " + sha_hex),
        {
            {"path", path_to_utf8(p)},
            {"sha256", sha_hex},
            {"size", fsz},
            {"size_human", format_bytes_human(fsz)},
            {"verified", verified}
        });
}

ActionResult handle_files_edit(const nlohmann::json& params) {
    std::string path_str;
    std::string find_str;
    std::string replace_str;
    bool replace_all = false;
    std::string err;
    if (!get_optional_string(params, "path", path_str, err) ||
        !get_optional_string(params, "find", find_str, err) ||
        !get_optional_string(params, "replace", replace_str, err) ||
        !get_optional_bool(params, "replace_all", replace_all, err)) {
        return make_invalid_request("files.edit", err);
    }
    if (path_str.empty() || find_str.empty()) {
        return make_invalid_request("files.edit", "Parameters 'path' and non-empty 'find' are required");
    }
    if (!params.contains("replace") || !params["replace"].is_string()) {
        return make_invalid_request("files.edit", "Parameter 'replace' (string) is required");
    }
    int expected_occ = 0;
    if (params.contains("expected_occurrences") && !params["expected_occurrences"].is_null()) {
        if (!params["expected_occurrences"].is_number_integer() || params["expected_occurrences"].get<int>() <= 0) {
            return make_invalid_request("files.edit", "Parameter 'expected_occurrences' must be a positive integer");
        }
        expected_occ = params["expected_occurrences"].get<int>();
    }

    const fs::path p = utf8_to_path(path_str);
    if (!is_path_allowed(p, true)) {
        return make_result("files.edit", false, 1, "Path blocked: " + path_str, "", "Path is protected or outside allowed roots");
    }
    std::error_code ec;
    if (!fs::exists(p, ec) || !fs::is_regular_file(p, ec)) {
        return make_result("files.edit", false, 1, "File not found: " + path_str, "", "Target regular file does not exist");
    }
    const auto sz = fs::file_size(p, ec);
    if (!ec && sz > 16ULL * 1024ULL * 1024ULL) {
        return make_result("files.edit", false, 1, "File too large for in-place text edit (>16 MB)", "", "File exceeds 16 MB limit");
    }

    std::string content;
    {
        std::ifstream ifs(p, std::ios::binary);
        if (!ifs.is_open()) {
            return make_result("files.edit", false, 1, "Failed to open file: " + path_str, "", "I/O error");
        }
        content.assign((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    }
    const std::size_t bytes_before = content.size();

    std::size_t occurrences = 0;
    for (std::size_t pos = 0; (pos = content.find(find_str, pos)) != std::string::npos; pos += find_str.size()) {
        ++occurrences;
    }
    if (occurrences == 0) {
        return make_result("files.edit", false, 1, "Target snippet not found in " + path_str, "", "Exact 'find' text was not found in file");
    }
    if (expected_occ > 0 && occurrences != static_cast<std::size_t>(expected_occ)) {
        return make_result(
            "files.edit",
            false,
            1,
            "Occurrence count mismatch in " + path_str,
            "",
            "Expected " + std::to_string(expected_occ) + " occurrence(s), found " + std::to_string(occurrences));
    }

    std::string updated;
    updated.reserve(content.size() + 64);
    constexpr std::size_t kMaxEditedBytes = 32ULL * 1024ULL * 1024ULL;
    std::size_t replaced = 0;
    std::size_t cursor = 0;
    while (cursor < content.size()) {
        const std::size_t hit = content.find(find_str, cursor);
        if (hit == std::string::npos || (!replace_all && replaced >= 1)) {
            if (updated.size() + (content.size() - cursor) > kMaxEditedBytes) {
                return make_result("files.edit", false, 1, "Edited file exceeds 32 MB safety limit", "", "Output size limit exceeded");
            }
            updated.append(content, cursor, std::string::npos);
            break;
        }
        if (updated.size() + (hit - cursor) + replace_str.size() > kMaxEditedBytes) {
            return make_result("files.edit", false, 1, "Edited file exceeds 32 MB safety limit", "", "Output size limit exceeded");
        }
        updated.append(content, cursor, hit - cursor);
        updated.append(replace_str);
        cursor = hit + find_str.size();
        ++replaced;
    }

    {
        std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
        if (!ofs.is_open()) {
            return make_result("files.edit", false, 1, "Failed to write edited file: " + path_str, "", "Cannot open file for writing");
        }
        if (!updated.empty()) {
            ofs.write(updated.data(), static_cast<std::streamsize>(updated.size()));
        }
        ofs.flush();
        if (!ofs.good()) {
            return make_result("files.edit", false, 1, "I/O write failure on: " + path_str, "", "Failed flushing edited bytes");
        }
    }

    const std::string sha = compute_bytes_sha256(std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(updated.data()), updated.size()));
    const std::string summary = "Edited " + path_str + " (" + std::to_string(replaced) + " replacement(s), " +
                                std::to_string(bytes_before) + " -> " + std::to_string(updated.size()) + " bytes)";
    return make_result(
        "files.edit",
        true,
        0,
        summary,
        summary,
        "",
        {
            {"path", path_to_utf8(p)},
            {"occurrences_found", occurrences},
            {"replacements_made", replaced},
            {"bytes_before", bytes_before},
            {"bytes_after", updated.size()},
            {"sha256", sha}
        });
}

ActionResult handle_files_tail(const nlohmann::json& params) {
    std::string path_str;
    std::string filter;
    bool head = false;
    std::string err;
    if (!get_optional_string(params, "path", path_str, err) ||
        !get_optional_string(params, "filter", filter, err) ||
        !get_optional_bool(params, "head", head, err)) {
        return make_invalid_request("files.tail", err);
    }
    if (path_str.empty()) {
        return make_invalid_request("files.tail", "Parameter 'path' is required");
    }
    int num_lines = 80;
    if (params.contains("lines") && !params["lines"].is_null()) {
        if (!params["lines"].is_number_integer() || params["lines"].get<int>() <= 0) {
            return make_invalid_request("files.tail", "Parameter 'lines' must be a positive integer");
        }
        num_lines = std::clamp(params["lines"].get<int>(), 1, 1000);
    }

    const fs::path p = utf8_to_path(path_str);
    if (!is_path_allowed(p, false)) {
        return make_result("files.tail", false, 1, "Path blocked: " + path_str, "", "Path is protected or outside allowed roots");
    }
    std::error_code ec;
    if (!fs::exists(p, ec) || !fs::is_regular_file(p, ec)) {
        return make_result("files.tail", false, 1, "File not found: " + path_str, "", "Regular file does not exist");
    }

    std::ifstream ifs(p, std::ios::binary | std::ios::ate);
    if (!ifs.is_open()) {
        return make_result("files.tail", false, 1, "Failed to open file: " + path_str, "", "Permission denied or I/O error");
    }
    const auto end_off = ifs.tellg();
    const std::uint64_t total_size = (end_off > 0) ? static_cast<std::uint64_t>(end_off) : 0ULL;
    if (!head && filter.empty()) {
        const std::uint64_t window = std::max<std::uint64_t>(65536ULL, static_cast<std::uint64_t>(num_lines) * 512ULL);
        const std::uint64_t seek_pos = (total_size > window) ? (total_size - window) : 0ULL;
        ifs.seekg(static_cast<std::streamoff>(seek_pos), std::ios::beg);
        if (seek_pos > 0) {
            std::string discard_partial;
            std::getline(ifs, discard_partial);
        }
    } else {
        ifs.seekg(0, std::ios::beg);
    }

    std::vector<std::string> collected;
    std::string line;
    const std::string filt_low = to_lower_ascii(filter);
    while (std::getline(ifs, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (!filt_low.empty() && to_lower_ascii(line).find(filt_low) == std::string::npos) {
            continue;
        }
        collected.push_back(sanitize_utf8(line));
        if (head && static_cast<int>(collected.size()) >= num_lines) {
            break;
        }
        if (!head && collected.size() > static_cast<std::size_t>(num_lines) * 2) {
            collected.erase(collected.begin(), collected.end() - num_lines);
        }
    }
    if (!head && static_cast<int>(collected.size()) > num_lines) {
        collected.erase(collected.begin(), collected.end() - num_lines);
    }

    std::ostringstream out;
    for (std::size_t i = 0; i < collected.size(); ++i) {
        if (i > 0) out << "\n";
        out << collected[i];
    }
    const std::string summary = std::string(head ? "Read first " : "Read last ") +
                                std::to_string(collected.size()) + " line(s) from " + path_str;
    return make_result(
        "files.tail",
        true,
        0,
        summary,
        out.str(),
        "",
        {
            {"path", path_to_utf8(p)},
            {"lines_returned", collected.size()},
            {"total_size", total_size},
            {"head", head}
        });
}

ActionResult handle_system_info(const nlohmann::json& /*params*/) {
    std::string hostname;
    std::string username;
    std::string os_desc;
    std::string arch = "x86_64";
    std::uint64_t uptime_sec = 0;
    double ram_total_gb = 0.0;
    double ram_avail_gb = 0.0;
    bool battery_present = false;
    bool ac_online = true;
    int battery_pct = 100;
    nlohmann::json dirs = nlohmann::json::object();

#ifdef _WIN32
    {
        wchar_t buf[256] = {};
        DWORD sz = static_cast<DWORD>(std::size(buf));
        if (GetComputerNameW(buf, &sz) && sz > 0) hostname = wide_to_utf8(buf, static_cast<int>(sz));
    }
    {
        wchar_t ubuf[256] = {};
        DWORD usz = static_cast<DWORD>(std::size(ubuf));
        if (GetUserNameW(ubuf, &usz) && usz > 0) username = wide_to_utf8(ubuf);
    }
    uptime_sec = GetTickCount64() / 1000ULL;

    MEMORYSTATUSEX ms{};
    ms.dwLength = sizeof(ms);
    if (GlobalMemoryStatusEx(&ms)) {
        ram_total_gb = std::round((static_cast<double>(ms.ullTotalPhys) / (1024.0 * 1024.0 * 1024.0)) * 100.0) / 100.0;
        ram_avail_gb = std::round((static_cast<double>(ms.ullAvailPhys) / (1024.0 * 1024.0 * 1024.0)) * 100.0) / 100.0;
    }

    SYSTEM_INFO sys_inf{};
    GetNativeSystemInfo(&sys_inf);
    if (sys_inf.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_ARM64) arch = "arm64";
    else if (sys_inf.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_INTEL) arch = "x86";
    else arch = "x86_64";

    SYSTEM_POWER_STATUS sps{};
    if (GetSystemPowerStatus(&sps)) {
        battery_present = (sps.BatteryFlag != 128 && sps.BatteryFlag != 255);
        ac_online = (sps.ACLineStatus == 1);
        if (sps.BatteryLifePercent <= 100) battery_pct = static_cast<int>(sps.BatteryLifePercent);
    }

    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        wchar_t prod[256] = {}, build[64] = {};
        DWORD psz = sizeof(prod), bsz = sizeof(build);
        RegQueryValueExW(hKey, L"ProductName", nullptr, nullptr, reinterpret_cast<LPBYTE>(prod), &psz);
        RegQueryValueExW(hKey, L"CurrentBuildNumber", nullptr, nullptr, reinterpret_cast<LPBYTE>(build), &bsz);
        RegCloseKey(hKey);
        os_desc = wide_to_utf8(prod);
        const std::string bstr = wide_to_utf8(build);
        if (!bstr.empty()) {
            try {
                if (std::stoi(bstr) >= 22000 && os_desc.find("Windows 10") != std::string::npos) {
                    os_desc.replace(os_desc.find("Windows 10"), 10, "Windows 11");
                }
            } catch (...) {}
            os_desc += " (Build " + bstr + ")";
        }
    }
    if (os_desc.empty()) os_desc = "Windows";

    auto get_kf = [](REFKNOWNFOLDERID fid) -> std::string {
        PWSTR p = nullptr;
        std::string out;
        if (SUCCEEDED(SHGetKnownFolderPath(fid, 0, nullptr, &p)) && p) {
            out = wide_to_utf8(p);
            CoTaskMemFree(p);
        }
        return out;
    };
    dirs["desktop"] = get_kf(FOLDERID_Desktop);
    dirs["downloads"] = get_kf(FOLDERID_Downloads);
    dirs["documents"] = get_kf(FOLDERID_Documents);
    dirs["home"] = get_kf(FOLDERID_Profile);
#else
    {
        char hbuf[256] = {};
        if (gethostname(hbuf, sizeof(hbuf) - 1) == 0) hostname = hbuf;
    }
    if (const char* u = std::getenv("USER"); u && u[0]) username = u;
    struct utsname uts{};
    if (uname(&uts) == 0) {
        os_desc = std::string(uts.sysname) + " " + uts.release;
        arch = uts.machine;
    }
    struct sysinfo si{};
    if (sysinfo(&si) == 0) {
        uptime_sec = static_cast<std::uint64_t>(si.uptime);
        const double unit = static_cast<double>(si.mem_unit);
        ram_total_gb = std::round((static_cast<double>(si.totalram) * unit / (1024.0 * 1024.0 * 1024.0)) * 100.0) / 100.0;
        ram_avail_gb = std::round((static_cast<double>(si.freeram + si.bufferram) * unit / (1024.0 * 1024.0 * 1024.0)) * 100.0) / 100.0;
    }
    if (const char* home = std::getenv("HOME"); home && home[0]) {
        dirs["home"] = home;
        dirs["desktop"] = std::string(home) + "/Desktop";
        dirs["downloads"] = std::string(home) + "/Downloads";
        dirs["documents"] = std::string(home) + "/Documents";
    }
#endif
    std::error_code tmp_ec;
    dirs["temp"] = path_to_utf8(fs::temp_directory_path(tmp_ec));

    const unsigned int cores = std::max(1u, std::thread::hardware_concurrency());
    const double ram_used_gb = std::max(0.0, std::round((ram_total_gb - ram_avail_gb) * 100.0) / 100.0);
    const int ram_pct = (ram_total_gb > 0.0) ? static_cast<int>(std::round((ram_used_gb * 100.0) / ram_total_gb)) : 0;

    const auto roots_res = handle_files_roots(nlohmann::json::object());
    const auto mons = list_monitors();
    nlohmann::json mon_arr = nlohmann::json::array();
    for (const auto& m : mons) {
        mon_arr.push_back({
            {"index", m.index}, {"name", m.name}, {"x", m.x}, {"y", m.y},
            {"width", m.width}, {"height", m.height}, {"primary", m.primary}
        });
    }
    const auto now_ep = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    const std::string utc_iso = format_epoch_iso(now_ep);

    std::ostringstream out;
    out << "Host: " << hostname << " (" << username << ")\n"
        << "OS: " << os_desc << " [" << arch << ", " << cores << " logical cores]\n"
        << "Uptime: " << (uptime_sec / 3600) << "h " << ((uptime_sec % 3600) / 60) << "m\n"
        << "Memory: " << std::fixed << std::setprecision(2) << ram_used_gb << " / " << ram_total_gb
        << " GB (" << ram_pct << "%)\n"
        << "Displays: " << mon_arr.size() << " monitor(s)\n"
        << "UTC Clock: " << utc_iso;

    return make_result(
        "system.info",
        true,
        0,
        hostname + " | " + os_desc + " | RAM " + std::to_string(ram_pct) + "%",
        out.str(),
        "",
        {
            {"hostname", hostname},
            {"username", username},
            {"os_info", os_desc},
            {"cpu_arch", arch},
            {"cpu_logical_cores", cores},
            {"uptime_sec", uptime_sec},
            {"ram_total_gb", ram_total_gb},
            {"ram_used_gb", ram_used_gb},
            {"ram_avail_gb", ram_avail_gb},
            {"ram_percent", ram_pct},
            {"battery", {{"present", battery_present}, {"ac_online", ac_online}, {"percent", battery_pct}}},
            {"directories", std::move(dirs)},
            {"roots", roots_res.data.value("roots", nlohmann::json::array())},
            {"monitors", std::move(mon_arr)},
            {"utc_iso", utc_iso}
        });
}

ActionResult handle_system_top(const nlohmann::json& params) {
    std::size_t limit = 15;
    if (params.contains("limit") && !params["limit"].is_null()) {
        if (!params["limit"].is_number_integer() || params["limit"].get<int>() <= 0) {
            return make_invalid_request("system.top", "Parameter 'limit' must be a positive integer");
        }
        limit = static_cast<std::size_t>(std::clamp(params["limit"].get<int>(), 1, 50));
    }

    auto procs = os_list_processes();
    const std::size_t total_procs = procs.size();
    std::stable_sort(procs.begin(), procs.end(), [](const ProcessInfo& a, const ProcessInfo& b) {
        return a.ram_mb > b.ram_mb;
    });
    if (procs.size() > limit) procs.resize(limit);

    const auto sys = handle_system_info(nlohmann::json::object());
    nlohmann::json top_arr = nlohmann::json::array();
    std::ostringstream out;
    out << sys.output << "\n\nTop " << procs.size() << " Processes by Memory (of " << total_procs << " total):\n"
        << "PID      PPID     RAM(MB)  THR  NAME\n";
    for (const auto& p : procs) {
        top_arr.push_back({
            {"pid", p.pid},
            {"ppid", p.ppid},
            {"threads", p.threads},
            {"ram_mb", p.ram_mb},
            {"name", sanitize_utf8(p.name)},
            {"cmdline", sanitize_utf8(p.cmdline)}
        });
        out << std::left << std::setw(8) << p.pid
            << std::setw(8) << p.ppid
            << std::setw(9) << std::fixed << std::setprecision(1) << p.ram_mb
            << std::setw(5) << p.threads
            << sanitize_utf8(p.name) << "\n";
    }

    return make_result(
        "system.top",
        true,
        0,
        "Top " + std::to_string(procs.size()) + " resource processes (" + std::to_string(total_procs) + " total)",
        out.str(),
        "",
        {
            {"total_processes", total_procs},
            {"ram_used_gb", sys.data.value("ram_used_gb", 0.0)},
            {"ram_total_gb", sys.data.value("ram_total_gb", 0.0)},
            {"ram_percent", sys.data.value("ram_percent", 0)},
            {"top_processes", std::move(top_arr)}
        });
}

ActionResult handle_system_env(const nlohmann::json& params) {
    std::string exact_name;
    std::string filter;
    std::string err;
    if (!get_optional_string(params, "name", exact_name, err) ||
        !get_optional_string(params, "filter", filter, err)) {
        return make_invalid_request("system.env", err);
    }

    std::vector<std::pair<std::string, std::string>> pairs;
#ifdef _WIN32
    LPWCH env_block = GetEnvironmentStringsW();
    if (env_block) {
        for (const wchar_t* cur = env_block; *cur != L'\0'; cur += std::wcslen(cur) + 1) {
            if (cur[0] == L'=') continue; // hidden drive cwd entries like =C:=...
            const std::string entry = wide_to_utf8(cur);
            const auto eq = entry.find('=');
            if (eq != std::string::npos && eq > 0) {
                pairs.emplace_back(entry.substr(0, eq), entry.substr(eq + 1));
            }
        }
        FreeEnvironmentStringsW(env_block);
    }
#else
    if (::environ) {
        for (char** cur = ::environ; *cur != nullptr; ++cur) {
            const std::string entry(*cur);
            const auto eq = entry.find('=');
            if (eq != std::string::npos && eq > 0) {
                pairs.emplace_back(entry.substr(0, eq), entry.substr(eq + 1));
            }
        }
    }
#endif
    std::sort(pairs.begin(), pairs.end(), [](const auto& a, const auto& b) {
        return to_lower_ascii(a.first) < to_lower_ascii(b.first);
    });

    nlohmann::json vars = nlohmann::json::object();
    std::ostringstream out;
    std::size_t redacted = 0;
    for (const auto& [k, v] : pairs) {
        if (!exact_name.empty() && to_lower_ascii(k) != to_lower_ascii(exact_name)) continue;
        if (!filter.empty() && !contains_ci(k, filter)) continue;
        const bool secret = is_sensitive_env_name(k);
        const std::string safe_v = secret ? "[REDACTED]" : sanitize_utf8(v);
        if (secret) ++redacted;
        vars[sanitize_utf8(k)] = safe_v;
        out << sanitize_utf8(k) << "=" << safe_v << "\n";
    }

    const std::size_t count = vars.size();
    return make_result(
        "system.env",
        true,
        0,
        "Returned " + std::to_string(count) + " environment variable(s)",
        out.str(),
        "",
        {{"variables", std::move(vars)}, {"count", count}, {"redacted_count", redacted}});
}

ActionResult handle_system_services(const nlohmann::json& params) {
    std::string filter;
    std::string state_filter = "all";
    std::string err;
    if (!get_optional_string(params, "filter", filter, err) ||
        !get_optional_string(params, "state", state_filter, err)) {
        return make_invalid_request("system.services", err);
    }
    state_filter = to_lower_ascii(trim_ascii(state_filter));
    if (state_filter.empty()) state_filter = "all";
    if (state_filter != "all" && state_filter != "running" && state_filter != "stopped") {
        return make_invalid_request("system.services", "Parameter 'state' must be 'all', 'running', or 'stopped'");
    }
    std::size_t limit = 80;
    if (params.contains("limit") && !params["limit"].is_null()) {
        if (!params["limit"].is_number_integer() || params["limit"].get<int>() <= 0) {
            return make_invalid_request("system.services", "Parameter 'limit' must be a positive integer");
        }
        limit = static_cast<std::size_t>(std::clamp(params["limit"].get<int>(), 1, 300));
    }

    nlohmann::json services = nlohmann::json::array();
    std::ostringstream out;
#ifdef _WIN32
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE);
    if (!scm) {
        return make_result("system.services", false, 1, "Failed to open Service Control Manager", "", "OpenSCManagerW failed");
    }
    DWORD bytes_needed = 0, services_returned = 0, resume_handle = 0;
    EnumServicesStatusExW(
        scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
        nullptr, 0, &bytes_needed, &services_returned, &resume_handle, nullptr);
    std::vector<uint8_t> buf(bytes_needed + 1024);
    resume_handle = 0;
    if (EnumServicesStatusExW(
            scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
            buf.data(), static_cast<DWORD>(buf.size()), &bytes_needed, &services_returned, &resume_handle, nullptr)) {
        const auto* arr = reinterpret_cast<const ENUM_SERVICE_STATUS_PROCESSW*>(buf.data());
        for (DWORD i = 0; i < services_returned; ++i) {
            const std::string sname = wide_to_utf8(arr[i].lpServiceName);
            const std::string dname = wide_to_utf8(arr[i].lpDisplayName);
            const DWORD st = arr[i].ServiceStatusProcess.dwCurrentState;
            const std::string st_str =
                (st == SERVICE_RUNNING) ? "running" :
                (st == SERVICE_STOPPED) ? "stopped" :
                (st == SERVICE_PAUSED)  ? "paused"  : "pending";
            if (state_filter == "running" && st_str != "running") continue;
            if (state_filter == "stopped" && st_str != "stopped") continue;
            if (!filter.empty() && !contains_ci(sname, filter) && !contains_ci(dname, filter)) continue;
            const std::uint64_t pid = static_cast<std::uint64_t>(arr[i].ServiceStatusProcess.dwProcessId);
            services.push_back({
                {"name", sname},
                {"display_name", dname},
                {"state", st_str},
                {"pid", pid}
            });
            out << std::left << std::setw(10) << st_str << std::setw(8) << pid
                << std::setw(28) << sname << " " << dname << "\n";
            if (services.size() >= limit) break;
        }
    }
    CloseServiceHandle(scm);
#else
    const auto sh = execute_timed_shell(
        "systemctl list-units --type=service --all --no-pager --no-legend 2>/dev/null", "", 10);
    std::istringstream iss(sh.stdout_text);
    std::string line;
    while (std::getline(iss, line) && services.size() < limit) {
        std::istringstream lss(line);
        std::string unit, load, active, sub;
        if (!(lss >> unit >> load >> active >> sub)) continue;
        std::string desc;
        std::getline(lss, desc);
        desc = trim_ascii(desc);
        const std::string st_str = (sub == "running" || active == "active") ? "running" : "stopped";
        if (state_filter == "running" && st_str != "running") continue;
        if (state_filter == "stopped" && st_str != "stopped") continue;
        if (!filter.empty() && !contains_ci(unit, filter) && !contains_ci(desc, filter)) continue;
        services.push_back({{"name", unit}, {"display_name", desc}, {"state", st_str}, {"pid", 0}});
        out << std::left << std::setw(10) << st_str << std::setw(32) << unit << " " << desc << "\n";
    }
#endif
    const std::size_t count = services.size();
    return make_result(
        "system.services",
        true,
        0,
        "Listed " + std::to_string(count) + " service(s)",
        out.str(),
        "",
        {{"services", std::move(services)}, {"count", count}});
}

ActionResult handle_system_open_url(const nlohmann::json& params) {
    std::string url;
    std::string err;
    if (!get_optional_string(params, "url", url, err)) {
        return make_invalid_request("system.open_url", err);
    }
    url = trim_ascii(url);
    if (url.empty() || url.size() > 2048) {
        return make_invalid_request("system.open_url", "Parameter 'url' must be a non-empty http:// or https:// URL");
    }
    const std::string low = to_lower_ascii(url);
    if (low.rfind("https://", 0) != 0 && low.rfind("http://", 0) != 0) {
        return make_invalid_request("system.open_url", "Only http:// and https:// URLs are permitted");
    }
    for (unsigned char c : url) {
        if (c <= 0x20 || c == '"' || c == '\'' || c == '`') {
            return make_invalid_request("system.open_url", "URL contains invalid whitespace or quote characters");
        }
    }
#ifdef _WIN32
    const std::wstring wurl = utf8_to_wide(url);
    const auto rc = reinterpret_cast<std::intptr_t>(
        ShellExecuteW(nullptr, L"open", wurl.c_str(), nullptr, nullptr, SW_SHOWNORMAL));
    if (rc <= 32) {
        return make_result("system.open_url", false, 1, "Failed to open URL: " + url, "", "ShellExecuteW returned " + std::to_string(rc));
    }
#else
    std::uint64_t pid = 0;
    std::string lerr;
    if (!os_launch_process("xdg-open", {url}, "", pid, lerr)) {
        return make_result("system.open_url", false, 1, "Failed to open URL: " + url, "", lerr);
    }
#endif
    return make_result(
        "system.open_url",
        true,
        0,
        "Opened URL in default browser: " + url,
        "Opened " + url,
        "",
        {{"url", url}});
}

ActionResult handle_network_status(const nlohmann::json& /*params*/) {
    nlohmann::json ifaces = nlohmann::json::array();
    std::ostringstream out;
#ifdef _WIN32
    ULONG buf_len = 32768;
    std::vector<uint8_t> buf(buf_len);
    auto* addrs = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data());
    ULONG ret = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_PREFIX, nullptr, addrs, &buf_len);
    if (ret == ERROR_BUFFER_OVERFLOW) {
        buf.resize(buf_len);
        addrs = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data());
        ret = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_PREFIX, nullptr, addrs, &buf_len);
    }
    if (ret == NO_ERROR) {
        for (auto* cur = addrs; cur != nullptr; cur = cur->Next) {
            if (cur->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
            const bool up = (cur->OperStatus == IfOperStatusUp);
            const std::string fname = cur->FriendlyName ? wide_to_utf8(cur->FriendlyName) : cur->AdapterName;
            const std::string desc = cur->Description ? wide_to_utf8(cur->Description) : "";
            std::string mac;
            if (cur->PhysicalAddressLength == 6) {
                char mbuf[24] = {};
                std::snprintf(
                    mbuf, sizeof(mbuf), "%02X:%02X:%02X:%02X:%02X:%02X",
                    cur->PhysicalAddress[0], cur->PhysicalAddress[1], cur->PhysicalAddress[2],
                    cur->PhysicalAddress[3], cur->PhysicalAddress[4], cur->PhysicalAddress[5]);
                mac = mbuf;
            }
            nlohmann::json ipv4 = nlohmann::json::array();
            nlohmann::json ipv6 = nlohmann::json::array();
            for (auto* ua = cur->FirstUnicastAddress; ua != nullptr; ua = ua->Next) {
                if (!ua->Address.lpSockaddr) continue;
                char ipb[INET6_ADDRSTRLEN] = {};
                if (ua->Address.lpSockaddr->sa_family == AF_INET) {
                    const auto* s4 = reinterpret_cast<const sockaddr_in*>(ua->Address.lpSockaddr);
                    if (inet_ntop(AF_INET, &s4->sin_addr, ipb, sizeof(ipb))) {
                        ipv4.push_back(std::string(ipb) + "/" + std::to_string(ua->OnLinkPrefixLength));
                    }
                } else if (ua->Address.lpSockaddr->sa_family == AF_INET6) {
                    const auto* s6 = reinterpret_cast<const sockaddr_in6*>(ua->Address.lpSockaddr);
                    if (inet_ntop(AF_INET6, &s6->sin6_addr, ipb, sizeof(ipb))) {
                        ipv6.push_back(std::string(ipb));
                    }
                }
            }
            if (!up && ipv4.empty()) continue;
            const std::string kind =
                (cur->IfType == IF_TYPE_ETHERNET_CSMACD) ? "ethernet" :
                (cur->IfType == IF_TYPE_IEEE80211)       ? "wifi"     : "other";
            const std::uint64_t mbps = (cur->TransmitLinkSpeed != static_cast<ULONG64>(-1))
                ? (cur->TransmitLinkSpeed / 1000000ULL)
                : 0ULL;
            ifaces.push_back({
                {"name", fname},
                {"description", desc},
                {"type", kind},
                {"up", up},
                {"mac_address", mac},
                {"speed_mbps", mbps},
                {"ipv4", ipv4},
                {"ipv6", ipv6}
            });
            out << (up ? "[UP]   " : "[DOWN] ") << fname << " (" << kind;
            if (mbps > 0) out << ", " << mbps << " Mbps";
            if (!mac.empty()) out << ", MAC " << mac;
            out << ")\n";
            for (const auto& ip : ipv4) out << "    IPv4: " << ip.get<std::string>() << "\n";
        }
    }
#else
    struct ifaddrs* ifap = nullptr;
    if (getifaddrs(&ifap) == 0 && ifap) {
        std::unordered_map<std::string, nlohmann::json> by_name;
        for (auto* cur = ifap; cur != nullptr; cur = cur->ifa_next) {
            if (!cur->ifa_name || (cur->ifa_flags & IFF_LOOPBACK) != 0) continue;
            const std::string iname(cur->ifa_name);
            auto& entry = by_name[iname];
            if (entry.is_null()) {
                std::string mac;
                std::ifstream mfs("/sys/class/net/" + iname + "/address");
                if (mfs.is_open()) std::getline(mfs, mac);
                entry = {
                    {"name", iname},
                    {"up", (cur->ifa_flags & IFF_UP) != 0},
                    {"mac_address", trim_ascii(mac)},
                    {"ipv4", nlohmann::json::array()},
                    {"ipv6", nlohmann::json::array()}
                };
            }
            if (cur->ifa_addr && cur->ifa_addr->sa_family == AF_INET) {
                char ipb[INET_ADDRSTRLEN] = {};
                const auto* s4 = reinterpret_cast<const sockaddr_in*>(cur->ifa_addr);
                if (inet_ntop(AF_INET, &s4->sin_addr, ipb, sizeof(ipb))) entry["ipv4"].push_back(std::string(ipb));
            }
        }
        freeifaddrs(ifap);
        for (auto& [k, v] : by_name) {
            out << (v["up"].get<bool>() ? "[UP]   " : "[DOWN] ") << k << " MAC " << v["mac_address"].get<std::string>() << "\n";
            for (const auto& ip : v["ipv4"]) out << "    IPv4: " << ip.get<std::string>() << "\n";
            ifaces.push_back(std::move(v));
        }
    }
#endif
    const std::size_t count = ifaces.size();
    return make_result(
        "network.status",
        true,
        0,
        "Inspected " + std::to_string(count) + " network interface(s)",
        out.str(),
        "",
        {{"interfaces", std::move(ifaces)}, {"count", count}});
}

ActionResult handle_network_connections(const nlohmann::json& params) {
    std::string protocol = "all";
    std::string state_filter = "all";
    std::string err;
    if (!get_optional_string(params, "protocol", protocol, err) ||
        !get_optional_string(params, "state", state_filter, err)) {
        return make_invalid_request("network.connections", err);
    }
    protocol = to_lower_ascii(trim_ascii(protocol));
    if (protocol.empty()) protocol = "all";
    if (protocol != "all" && protocol != "tcp" && protocol != "udp") {
        return make_invalid_request("network.connections", "Parameter 'protocol' must be 'all', 'tcp', or 'udp'");
    }
    state_filter = to_lower_ascii(trim_ascii(state_filter));
    if (state_filter.empty()) state_filter = "all";
    if (state_filter != "all" && state_filter != "listen" && state_filter != "established") {
        return make_invalid_request("network.connections", "Parameter 'state' must be 'all', 'listen', or 'established'");
    }
    int port_filter = 0;
    if (params.contains("port") && !params["port"].is_null()) {
        if (!params["port"].is_number_integer() || params["port"].get<int>() <= 0 || params["port"].get<int>() > 65535) {
            return make_invalid_request("network.connections", "Parameter 'port' must be an integer 1..65535");
        }
        port_filter = params["port"].get<int>();
    }
    std::size_t limit = 100;
    if (params.contains("limit") && !params["limit"].is_null()) {
        if (!params["limit"].is_number_integer() || params["limit"].get<int>() <= 0) {
            return make_invalid_request("network.connections", "Parameter 'limit' must be a positive integer");
        }
        limit = static_cast<std::size_t>(std::clamp(params["limit"].get<int>(), 1, 500));
    }

    nlohmann::json conns = nlohmann::json::array();
    std::ostringstream out;
#ifdef _WIN32
    std::unordered_map<std::uint64_t, std::string> pid_names;
    for (const auto& p : os_list_processes()) {
        pid_names[p.pid] = p.name;
    }
    auto ipv4_str = [](DWORD net_addr) -> std::string {
        in_addr a{};
        a.s_addr = net_addr;
        char b[INET_ADDRSTRLEN] = {};
        return inet_ntop(AF_INET, &a, b, sizeof(b)) ? std::string(b) : "0.0.0.0";
    };

    if (protocol == "all" || protocol == "tcp") {
        DWORD tsz = 0;
        GetExtendedTcpTable(nullptr, &tsz, TRUE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
        if (tsz > 0) {
            std::vector<uint8_t> tbuf(tsz + 512);
            tsz = static_cast<DWORD>(tbuf.size());
            if (GetExtendedTcpTable(tbuf.data(), &tsz, TRUE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR) {
                const auto* tbl = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(tbuf.data());
                for (DWORD i = 0; i < tbl->dwNumEntries && conns.size() < limit; ++i) {
                    const auto& row = tbl->table[i];
                    const int lport = static_cast<int>(ntohs(static_cast<u_short>(row.dwLocalPort)));
                    const int rport = static_cast<int>(ntohs(static_cast<u_short>(row.dwRemotePort)));
                    if (port_filter > 0 && lport != port_filter && rport != port_filter) continue;
                    const std::string st =
                        (row.dwState == MIB_TCP_STATE_LISTEN) ? "listen" :
                        (row.dwState == MIB_TCP_STATE_ESTAB)  ? "established" :
                        (row.dwState == MIB_TCP_STATE_TIME_WAIT) ? "time_wait" :
                        (row.dwState == MIB_TCP_STATE_CLOSE_WAIT) ? "close_wait" : "other";
                    if (state_filter != "all" && st != state_filter) continue;
                    const std::uint64_t pid = static_cast<std::uint64_t>(row.dwOwningPid);
                    const std::string pname = pid_names.count(pid) ? pid_names[pid] : "";
                    const std::string lip = ipv4_str(row.dwLocalAddr);
                    const std::string rip = ipv4_str(row.dwRemoteAddr);
                    conns.push_back({
                        {"proto", "tcp"},
                        {"local_ip", lip},
                        {"local_port", lport},
                        {"remote_ip", rip},
                        {"remote_port", rport},
                        {"state", st},
                        {"pid", pid},
                        {"process", pname}
                    });
                    out << "TCP  " << std::left << std::setw(22) << (lip + ":" + std::to_string(lport))
                        << std::setw(22) << (rip + ":" + std::to_string(rport))
                        << std::setw(13) << st << "PID=" << pid << " " << pname << "\n";
                }
            }
        }
    }
    if ((protocol == "all" || protocol == "udp") && state_filter != "established" && conns.size() < limit) {
        DWORD usz = 0;
        GetExtendedUdpTable(nullptr, &usz, TRUE, AF_INET, UDP_TABLE_OWNER_PID, 0);
        if (usz > 0) {
            std::vector<uint8_t> ubuf(usz + 512);
            usz = static_cast<DWORD>(ubuf.size());
            if (GetExtendedUdpTable(ubuf.data(), &usz, TRUE, AF_INET, UDP_TABLE_OWNER_PID, 0) == NO_ERROR) {
                const auto* tbl = reinterpret_cast<const MIB_UDPTABLE_OWNER_PID*>(ubuf.data());
                for (DWORD i = 0; i < tbl->dwNumEntries && conns.size() < limit; ++i) {
                    const auto& row = tbl->table[i];
                    const int lport = static_cast<int>(ntohs(static_cast<u_short>(row.dwLocalPort)));
                    if (port_filter > 0 && lport != port_filter) continue;
                    const std::uint64_t pid = static_cast<std::uint64_t>(row.dwOwningPid);
                    const std::string pname = pid_names.count(pid) ? pid_names[pid] : "";
                    const std::string lip = ipv4_str(row.dwLocalAddr);
                    conns.push_back({
                        {"proto", "udp"},
                        {"local_ip", lip},
                        {"local_port", lport},
                        {"remote_ip", "*"},
                        {"remote_port", 0},
                        {"state", "listen"},
                        {"pid", pid},
                        {"process", pname}
                    });
                    out << "UDP  " << std::left << std::setw(22) << (lip + ":" + std::to_string(lport))
                        << std::setw(22) << "*:*"
                        << std::setw(13) << "listen" << "PID=" << pid << " " << pname << "\n";
                }
            }
        }
    }
#else
    const auto sh = execute_timed_shell("ss -tulnp 2>/dev/null || netstat -tulnp 2>/dev/null", "", 8);
    std::istringstream iss(sh.stdout_text);
    std::string line;
    while (std::getline(iss, line) && conns.size() < limit) {
        if (line.rfind("Netid", 0) == 0 || line.rfind("Proto", 0) == 0 || trim_ascii(line).empty()) continue;
        if (port_filter > 0 && line.find(":" + std::to_string(port_filter)) == std::string::npos) continue;
        conns.push_back({{"raw", trim_ascii(line)}});
        out << line << "\n";
    }
#endif
    const std::size_t count = conns.size();
    return make_result(
        "network.connections",
        true,
        0,
        "Listed " + std::to_string(count) + " socket connection(s)",
        out.str().empty() ? "No matching network connections." : out.str(),
        "",
        {{"connections", std::move(conns)}, {"count", count}});
}

ActionResult handle_network_ping(const nlohmann::json& params) {
    std::string host;
    std::string err;
    if (!get_optional_string(params, "host", host, err)) {
        return make_invalid_request("network.ping", err);
    }
    host = trim_ascii(host);
    if (host.empty() || host.size() > 253 || host[0] == '-') {
        return make_invalid_request("network.ping", "Parameter 'host' must be a valid hostname or IP address");
    }
    for (unsigned char c : host) {
        if (!(std::isalnum(c) || c == '.' || c == '-' || c == ':' || c == '_')) {
            return make_invalid_request("network.ping", "Parameter 'host' contains disallowed characters");
        }
    }
    int port = 0;
    if (params.contains("port") && !params["port"].is_null()) {
        if (!params["port"].is_number_integer() || params["port"].get<int>() <= 0 || params["port"].get<int>() > 65535) {
            return make_invalid_request("network.ping", "Parameter 'port' must be an integer 1..65535");
        }
        port = params["port"].get<int>();
    }
    int count = 2;
    if (params.contains("count") && !params["count"].is_null()) {
        if (!params["count"].is_number_integer() || params["count"].get<int>() <= 0) {
            return make_invalid_request("network.ping", "Parameter 'count' must be a positive integer");
        }
        count = std::clamp(params["count"].get<int>(), 1, 4);
    }
    int timeout_ms = 2500;
    if (params.contains("timeout_ms") && !params["timeout_ms"].is_null()) {
        if (!params["timeout_ms"].is_number_integer() || params["timeout_ms"].get<int>() < 200) {
            return make_invalid_request("network.ping", "Parameter 'timeout_ms' must be an integer >= 200");
        }
        timeout_ms = std::clamp(params["timeout_ms"].get<int>(), 200, 10000);
    }

    std::string resolved_ip;
    bool tcp_ok = false;
    long long tcp_latency_ms = -1;

    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res_ai = nullptr;
    const std::string svc = (port > 0) ? std::to_string(port) : "80";
    if (getaddrinfo(host.c_str(), svc.c_str(), &hints, &res_ai) == 0 && res_ai) {
        char ipb[INET6_ADDRSTRLEN] = {};
        if (res_ai->ai_family == AF_INET) {
            inet_ntop(AF_INET, &reinterpret_cast<sockaddr_in*>(res_ai->ai_addr)->sin_addr, ipb, sizeof(ipb));
        } else if (res_ai->ai_family == AF_INET6) {
            inet_ntop(AF_INET6, &reinterpret_cast<sockaddr_in6*>(res_ai->ai_addr)->sin6_addr, ipb, sizeof(ipb));
        }
        resolved_ip = ipb;

        if (port > 0) {
            const auto t0 = std::chrono::steady_clock::now();
#ifdef _WIN32
            SOCKET s = socket(res_ai->ai_family, SOCK_STREAM, IPPROTO_TCP);
            if (s != INVALID_SOCKET) {
                u_long nb = 1;
                ioctlsocket(s, FIONBIO, &nb);
                const int cr = connect(s, res_ai->ai_addr, static_cast<int>(res_ai->ai_addrlen));
                if (cr == 0) {
                    tcp_ok = true;
                } else if (WSAGetLastError() == WSAEWOULDBLOCK) {
                    fd_set wfds{};
                    FD_ZERO(&wfds);
                    FD_SET(s, &wfds);
                    timeval tv{timeout_ms / 1000, (timeout_ms % 1000) * 1000};
                    if (select(0, nullptr, &wfds, nullptr, &tv) > 0) {
                        int so_err = 0;
                        int slen = sizeof(so_err);
                        getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&so_err), &slen);
                        tcp_ok = (so_err == 0);
                    }
                }
                closesocket(s);
            }
#else
            int s = socket(res_ai->ai_family, SOCK_STREAM, 0);
            if (s >= 0) {
                fcntl(s, F_SETFL, O_NONBLOCK);
                const int cr = connect(s, res_ai->ai_addr, res_ai->ai_addrlen);
                if (cr == 0) {
                    tcp_ok = true;
                } else if (errno == EINPROGRESS) {
                    pollfd pfd{s, POLLOUT, 0};
                    if (poll(&pfd, 1, timeout_ms) > 0) {
                        int so_err = 0;
                        socklen_t slen = sizeof(so_err);
                        getsockopt(s, SOL_SOCKET, SO_ERROR, &so_err, &slen);
                        tcp_ok = (so_err == 0);
                    }
                }
                close(s);
            }
#endif
            if (tcp_ok) {
                tcp_latency_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - t0).count();
            }
        }
        freeaddrinfo(res_ai);
    }

#ifdef _WIN32
    const std::string ping_cmd = "ping -n " + std::to_string(count) + " -w " + std::to_string(timeout_ms) + " " + host;
#else
    const int wait_s = std::max(1, (timeout_ms + 999) / 1000);
    const std::string ping_cmd = "ping -c " + std::to_string(count) + " -W " + std::to_string(wait_s) + " " + shell_single_quote(host);
#endif
    const auto sh = execute_timed_shell(ping_cmd, "", std::max(5, count * (timeout_ms / 1000 + 2)));
    const bool overall_ok = sh.ok || tcp_ok;

    std::ostringstream out;
    out << "Target: " << host;
    if (!resolved_ip.empty()) out << " (" << resolved_ip << ")";
    if (port > 0) {
        out << "\nTCP Port " << port << ": " << (tcp_ok ? ("OPEN (" + std::to_string(tcp_latency_ms) + " ms)") : "UNREACHABLE");
    }
    if (!sh.stdout_text.empty()) out << "\n\n" << sh.stdout_text;

    return make_result(
        "network.ping",
        overall_ok,
        overall_ok ? 0 : 1,
        overall_ok ? ("Host " + host + " reachable") : ("Host " + host + " unreachable"),
        out.str(),
        overall_ok ? "" : (!sh.stderr_text.empty() ? sh.stderr_text : "Ping/TCP probe failed"),
        {
            {"host", host},
            {"resolved_ip", resolved_ip},
            {"icmp_ok", sh.ok},
            {"port", port},
            {"tcp_reachable", tcp_ok},
            {"tcp_latency_ms", tcp_latency_ms}
        });
}

ActionResult handle_network_http_check(const nlohmann::json& params) {
    std::string url;
    std::string method = "GET";
    std::string err;
    if (!get_optional_string(params, "url", url, err) ||
        !get_optional_string(params, "method", method, err)) {
        return make_invalid_request("network.http_check", err);
    }
    url = trim_ascii(url);
    method = to_lower_ascii(trim_ascii(method));
    if (method.empty()) method = "get";
    if (method != "get" && method != "head") {
        return make_invalid_request("network.http_check", "Parameter 'method' must be 'GET' or 'HEAD'");
    }
    int timeout_sec = 8;
    if (params.contains("timeout_sec") && !params["timeout_sec"].is_null()) {
        if (!params["timeout_sec"].is_number_integer() || params["timeout_sec"].get<int>() <= 0) {
            return make_invalid_request("network.http_check", "Parameter 'timeout_sec' must be a positive integer");
        }
        timeout_sec = std::clamp(params["timeout_sec"].get<int>(), 1, 30);
    }
    std::size_t max_body = 2048;
    if (params.contains("max_body_bytes") && !params["max_body_bytes"].is_null()) {
        if (!params["max_body_bytes"].is_number_integer() || params["max_body_bytes"].get<int>() < 0) {
            return make_invalid_request("network.http_check", "Parameter 'max_body_bytes' must be an integer >= 0");
        }
        max_body = static_cast<std::size_t>(std::clamp(params["max_body_bytes"].get<int>(), 0, 16384));
    }

    const std::string low = to_lower_ascii(url);
    if (low.rfind("http://", 0) != 0 && low.rfind("https://", 0) != 0) {
        return make_invalid_request("network.http_check", "Parameter 'url' must start with http:// or https://");
    }
    // SSRF guard: ignore caller-supplied allow_private on ReadOnly network.http_check;
    // unconditionally block cloud metadata (169.254.169.254), loopback, RFC1918, and plaintext http://
    const auto uv = mass::rmm::validate_outbound_url(url, false, true);
    if (!uv.allowed) {
        return make_result(
            "network.http_check",
            false,
            1,
            "Blocked unsafe URL (SSRF guard): " + uv.error,
            "",
            uv.error,
            {{"url", url}, {"ssrf_blocked", true}});
    }
    const auto scheme_end = url.find("://") + 3;
    const auto path_pos = url.find('/', scheme_end);
    const std::string origin = (path_pos == std::string::npos) ? url : url.substr(0, path_pos);
    const std::string path_q = (path_pos == std::string::npos) ? "/" : url.substr(path_pos);
    if (origin.size() <= scheme_end) {
        return make_invalid_request("network.http_check", "Invalid URL host in 'url'");
    }

    httplib::Client cli(origin);
    cli.set_connection_timeout(timeout_sec, 0);
    cli.set_read_timeout(timeout_sec, 0);
    cli.set_follow_location(false); // Prevent 302 redirect-to-metadata SSRF bypass
    cli.enable_server_certificate_verification(true);

    const auto t0 = std::chrono::steady_clock::now();
    auto res = (method == "head") ? cli.Head(path_q) : cli.Get(path_q);
    const auto latency_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0).count();

    if (!res) {
        const std::string herr = httplib::to_string(res.error());
        return make_result(
            "network.http_check",
            false,
            1,
            "HTTP request failed for " + url + ": " + herr,
            "",
            herr,
            {{"url", url}, {"latency_ms", latency_ms}});
    }

    const std::string ctype = res->get_header_value("Content-Type");
    std::string preview = res->body.substr(0, std::min(res->body.size(), max_body));
    preview = sanitize_utf8(preview);
    const bool http_ok = (res->status >= 200 && res->status < 400);

    std::ostringstream out;
    out << "HTTP " << res->status << " (" << latency_ms << " ms) " << url << "\n";
    if (!ctype.empty()) out << "Content-Type: " << ctype << "\n";
    out << "Body Size: " << res->body.size() << " bytes";
    if (!preview.empty() && method != "head") {
        out << "\n\n" << preview;
    }

    return make_result(
        "network.http_check",
        http_ok,
        http_ok ? 0 : 1,
        "HTTP " + std::to_string(res->status) + " from " + url + " (" + std::to_string(latency_ms) + " ms)",
        out.str(),
        http_ok ? "" : ("HTTP status " + std::to_string(res->status)),
        {
            {"url", url},
            {"status_code", res->status},
            {"latency_ms", latency_ms},
            {"content_type", ctype},
            {"body_bytes", res->body.size()},
            {"body_preview", preview}
        });
}

ActionResult handle_desktop_monitors(const nlohmann::json& /*params*/) {
    const auto mons = list_monitors();
    nlohmann::json arr = nlohmann::json::array();
    std::ostringstream out;
    for (const auto& m : mons) {
        arr.push_back({
            {"index", m.index},
            {"name", m.name},
            {"x", m.x},
            {"y", m.y},
            {"width", m.width},
            {"height", m.height},
            {"primary", m.primary}
        });
        out << "[" << m.index << "] " << m.name << ": " << m.width << "x" << m.height
            << " @ (" << m.x << "," << m.y << ")" << (m.primary ? " [PRIMARY]" : "") << "\n";
    }
    return make_result(
        "desktop.monitors",
        true,
        0,
        "Detected " + std::to_string(mons.size()) + " display monitor(s)",
        out.str(),
        "",
        {{"monitors", std::move(arr)}, {"count", mons.size()}});
}

ActionResult handle_desktop_input(const nlohmann::json& params) {
    std::string type;
    std::string key;
    std::string text;
    std::string err;
    if (!get_optional_string(params, "type", type, err) ||
        !get_optional_string(params, "key", key, err) ||
        !get_optional_string(params, "text", text, err)) {
        return make_invalid_request("desktop.input", err);
    }
    type = to_lower_ascii(trim_ascii(type));
    static const std::unordered_set<std::string> kAllowedTypes = {
        "click", "double_click", "right_click", "move", "scroll", "key", "text"
    };
    if (kAllowedTypes.find(type) == kAllowedTypes.end()) {
        return make_invalid_request(
            "desktop.input",
            "Parameter 'type' must be one of: click, double_click, right_click, move, scroll, key, text");
    }
    if (type == "key" && key.empty()) {
        return make_invalid_request("desktop.input", "Parameter 'key' is required when type='key'");
    }
    if (type == "text" && text.empty()) {
        return make_invalid_request("desktop.input", "Parameter 'text' is required when type='text'");
    }

    DesktopInputEvent ev;
    ev.type = type;
    ev.key = key;
    ev.text = text;
    if (params.contains("x_norm") && params["x_norm"].is_number()) {
        ev.x_norm = std::clamp(params["x_norm"].get<double>(), 0.0, 1.0);
    }
    if (params.contains("y_norm") && params["y_norm"].is_number()) {
        ev.y_norm = std::clamp(params["y_norm"].get<double>(), 0.0, 1.0);
    }
    if (params.contains("delta_y") && params["delta_y"].is_number_integer()) {
        ev.delta_y = std::clamp(params["delta_y"].get<int>(), -20, 20);
    }
    if (params.contains("monitor") && params["monitor"].is_number_integer()) {
        ev.monitor_index = std::max(0, params["monitor"].get<int>());
    }

    const auto res = inject_desktop_input(ev);
    if (!res.ok) {
        return make_result("desktop.input", false, 1, "Desktop input injection failed", "", res.error);
    }
    const std::string summary = "Injected desktop input '" + type + "' (" + res.backend + ")";
    return make_result(
        "desktop.input",
        true,
        0,
        summary,
        summary,
        "",
        {
            {"type", type},
            {"mapped_x", res.mapped_x},
            {"mapped_y", res.mapped_y},
            {"backend", res.backend}
        });
}

std::atomic<bool> g_screen_watch_stop{false};
std::atomic<bool> g_screen_watch_active{false};

bool parse_http_url_parts(
    const std::string& raw_url,
    std::string& out_origin,
    std::string& out_path_q,
    std::string& out_err) {
    const std::string url = trim_ascii(raw_url);
    const std::string low = to_lower_ascii(url);
    if (low.rfind("http://", 0) != 0 && low.rfind("https://", 0) != 0) {
        out_err = "URL must start with http:// or https://";
        return false;
    }
    const auto scheme_end = url.find("://") + 3;
    const auto path_pos = url.find('/', scheme_end);
    out_origin = (path_pos == std::string::npos) ? url : url.substr(0, path_pos);
    out_path_q = (path_pos == std::string::npos) ? "/" : url.substr(path_pos);
    if (out_origin.size() <= scheme_end) {
        out_err = "Invalid URL host";
        return false;
    }
    return true;
}

bool fetch_http_body(
    const std::string& url,
    int timeout_sec,
    std::size_t max_bytes,
    int& out_status,
    std::string& out_content_type,
    std::string& out_body,
    bool& out_truncated,
    std::string& out_err) {
    // Strict SSRF guard for web.fetch / web.read_html: HTTPS public hosts only, zero redirects
    const auto uv = mass::rmm::validate_outbound_url(url, false, true);
    if (!uv.allowed) {
        out_err = "SSRF guard blocked URL: " + uv.error;
        return false;
    }
    std::string origin;
    std::string path_q;
    if (!parse_http_url_parts(url, origin, path_q, out_err)) {
        return false;
    }
    httplib::Client cli(origin);
    cli.set_connection_timeout(timeout_sec, 0);
    cli.set_read_timeout(timeout_sec, 0);
    cli.set_follow_location(false); // Prevent redirect-to-internal SSRF bypass
    cli.enable_server_certificate_verification(true);
    httplib::Headers hdrs = {
        {"User-Agent", "MASS-SI/5.0 (compatible)"},
        {"Accept", "text/html,application/json,text/plain,*/*;q=0.8"}
    };
    auto res = cli.Get(path_q, hdrs);
    if (!res) {
        out_err = httplib::to_string(res.error());
        return false;
    }
    out_status = res->status;
    if (res->has_header("Content-Type")) {
        out_content_type = res->get_header_value("Content-Type");
    }
    out_truncated = res->body.size() > max_bytes;
    if (out_truncated) {
        out_body = res->body.substr(0, max_bytes);
    } else {
        out_body = res->body;
    }
    out_body = sanitize_utf8(out_body);
    return true;
}

bool read_local_text_source(
    const std::string& path_str,
    std::size_t max_bytes,
    std::string& out_text,
    bool& out_truncated,
    std::string& out_err) {
    const fs::path p = utf8_to_path(path_str);
    if (!is_path_allowed(p, false)) {
        out_err = "Path is protected or outside allowed roots";
        return false;
    }
    std::error_code ec;
    if (!fs::exists(p, ec) || ec) {
        out_err = ec ? error_code_to_utf8(ec) : "File does not exist";
        return false;
    }
    if (fs::is_directory(p, ec)) {
        out_err = "Path is a directory";
        return false;
    }
    std::ifstream ifs(p, std::ios::binary | std::ios::ate);
    if (!ifs.is_open()) {
        out_err = "Failed to open file";
        return false;
    }
    const auto end_pos = ifs.tellg();
    const std::size_t total = (end_pos > 0) ? static_cast<std::size_t>(end_pos) : 0;
    ifs.seekg(0, std::ios::beg);
    const std::size_t to_read = std::min(total, max_bytes);
    out_truncated = total > to_read;
    out_text.assign(to_read, '\0');
    if (to_read > 0) {
        ifs.read(out_text.data(), static_cast<std::streamsize>(to_read));
        out_text.resize(static_cast<std::size_t>(ifs.gcount()));
    }
    out_text = sanitize_utf8(out_text);
    return true;
}

void append_utf8_codepoint(std::string& out, unsigned int cp) {
    if (cp == 0 || cp > 0x10FFFFu) return;
    if (cp < 0x80u) {
        out.push_back(static_cast<char>(cp));
    } else if (cp < 0x800u) {
        out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp < 0x10000u) {
        out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else {
        out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    }
}

std::string decode_html_entities(const std::string& in) {
    std::string out;
    out.reserve(in.size());
    for (std::size_t i = 0; i < in.size(); ++i) {
        if (in[i] == '&') {
            const auto semi = in.find(';', i + 1);
            if (semi != std::string::npos && semi - i <= 10) {
                const std::string ent = in.substr(i + 1, semi - i - 1);
                if (ent == "amp") { out.push_back('&'); i = semi; continue; }
                if (ent == "lt") { out.push_back('<'); i = semi; continue; }
                if (ent == "gt") { out.push_back('>'); i = semi; continue; }
                if (ent == "quot") { out.push_back('"'); i = semi; continue; }
                if (ent == "apos" || ent == "#39") { out.push_back('\''); i = semi; continue; }
                if (ent == "nbsp") { out.push_back(' '); i = semi; continue; }
                if (ent.size() >= 2 && ent[0] == '#') {
                    unsigned long cp = 0;
                    char* endp = nullptr;
                    if (ent[1] == 'x' || ent[1] == 'X') {
                        cp = std::strtoul(ent.c_str() + 2, &endp, 16);
                    } else {
                        cp = std::strtoul(ent.c_str() + 1, &endp, 10);
                    }
                    if (endp && *endp == '\0' && cp > 0 && cp <= 0x10FFFFul) {
                        append_utf8_codepoint(out, static_cast<unsigned int>(cp));
                        i = semi;
                        continue;
                    }
                }
            }
        }
        out.push_back(in[i]);
    }
    return out;
}

bool starts_with_ci(const std::string& s, std::size_t pos, const char* prefix) {
    const std::size_t len = std::strlen(prefix);
    if (pos + len > s.size()) return false;
    for (std::size_t i = 0; i < len; ++i) {
        if (std::tolower(static_cast<unsigned char>(s[pos + i])) !=
            std::tolower(static_cast<unsigned char>(prefix[i]))) {
            return false;
        }
    }
    return true;
}

std::size_t find_ci(const std::string& s, const char* needle, std::size_t from) {
    const std::size_t nlen = std::strlen(needle);
    if (nlen == 0 || from + nlen > s.size()) return std::string::npos;
    for (std::size_t i = from; i + nlen <= s.size(); ++i) {
        if (starts_with_ci(s, i, needle)) return i;
    }
    return std::string::npos;
}

std::string strip_html_to_text(const std::string& html) {
    std::string raw;
    raw.reserve(html.size() / 2 + 64);
    bool in_tag = false;
    bool pending_nl = false;
    for (std::size_t i = 0; i < html.size();) {
        if (!in_tag) {
            if (starts_with_ci(html, i, "<!--")) {
                const auto endc = html.find("-->", i + 4);
                i = (endc == std::string::npos) ? html.size() : (endc + 3);
                continue;
            }
            if (starts_with_ci(html, i, "<script")) {
                const auto endt = find_ci(html, "</script>", i + 7);
                i = (endt == std::string::npos) ? html.size() : (endt + 9);
                continue;
            }
            if (starts_with_ci(html, i, "<style")) {
                const auto endt = find_ci(html, "</style>", i + 6);
                i = (endt == std::string::npos) ? html.size() : (endt + 8);
                continue;
            }
            if (starts_with_ci(html, i, "<noscript")) {
                const auto endt = find_ci(html, "</noscript>", i + 9);
                i = (endt == std::string::npos) ? html.size() : (endt + 11);
                continue;
            }
            if (html[i] == '<') {
                if (starts_with_ci(html, i, "<br") || starts_with_ci(html, i, "<p") ||
                    starts_with_ci(html, i, "</p") || starts_with_ci(html, i, "<div") ||
                    starts_with_ci(html, i, "</div") || starts_with_ci(html, i, "<li") ||
                    starts_with_ci(html, i, "<tr") || starts_with_ci(html, i, "<h1") ||
                    starts_with_ci(html, i, "<h2") || starts_with_ci(html, i, "<h3") ||
                    starts_with_ci(html, i, "</h") || starts_with_ci(html, i, "<section") ||
                    starts_with_ci(html, i, "<article")) {
                    pending_nl = true;
                }
                in_tag = true;
                ++i;
                continue;
            }
            if (pending_nl && !raw.empty() && raw.back() != '\n') {
                raw.push_back('\n');
            }
            pending_nl = false;
            raw.push_back(html[i]);
            ++i;
        } else {
            if (html[i] == '>') {
                in_tag = false;
            }
            ++i;
        }
    }
    const std::string decoded = decode_html_entities(raw);
    std::string cleaned;
    cleaned.reserve(decoded.size());
    bool last_space = true;
    int nl_run = 0;
    for (char ch : decoded) {
        if (ch == '\r') continue;
        if (ch == '\n') {
            if (!cleaned.empty() && nl_run < 2) {
                cleaned.push_back('\n');
                ++nl_run;
            }
            last_space = true;
            continue;
        }
        if (ch == ' ' || ch == '\t') {
            if (!last_space) {
                cleaned.push_back(' ');
                last_space = true;
            }
            continue;
        }
        nl_run = 0;
        last_space = false;
        cleaned.push_back(ch);
    }
    return trim_ascii(cleaned);
}

std::string extract_html_title(const std::string& html) {
    const auto t0 = find_ci(html, "<title", 0);
    if (t0 == std::string::npos) return "";
    const auto gt = html.find('>', t0 + 6);
    if (gt == std::string::npos) return "";
    const auto t1 = find_ci(html, "</title>", gt + 1);
    if (t1 == std::string::npos || t1 <= gt + 1) return "";
    return strip_html_to_text(html.substr(gt + 1, t1 - gt - 1));
}

nlohmann::json extract_html_headings(const std::string& html, std::size_t max_items = 20) {
    nlohmann::json arr = nlohmann::json::array();
    std::size_t pos = 0;
    while (arr.size() < max_items && pos < html.size()) {
        const auto h1 = find_ci(html, "<h1", pos);
        const auto h2 = find_ci(html, "<h2", pos);
        const auto h3 = find_ci(html, "<h3", pos);
        const std::size_t next = std::min({h1, h2, h3});
        if (next == std::string::npos) break;
        const char lvl = html[next + 2];
        const auto gt = html.find('>', next + 3);
        if (gt == std::string::npos) break;
        const std::string close_tag = std::string("</h") + lvl + ">";
        const auto end_tag = find_ci(html, close_tag.c_str(), gt + 1);
        if (end_tag == std::string::npos) {
            pos = gt + 1;
            continue;
        }
        const std::string txt = strip_html_to_text(html.substr(gt + 1, end_tag - gt - 1));
        if (!txt.empty()) {
            arr.push_back({{"level", std::string("h") + lvl}, {"text", txt}});
        }
        pos = end_tag + close_tag.size();
    }
    return arr;
}

nlohmann::json extract_html_links(const std::string& html, std::size_t max_items = 20) {
    nlohmann::json arr = nlohmann::json::array();
    std::size_t pos = 0;
    while (arr.size() < max_items && pos < html.size()) {
        const auto a_pos = find_ci(html, "<a ", pos);
        if (a_pos == std::string::npos) break;
        const auto gt = html.find('>', a_pos + 3);
        if (gt == std::string::npos) break;
        const auto href_pos = find_ci(html, "href=", a_pos + 3);
        std::string href;
        if (href_pos != std::string::npos && href_pos < gt) {
            std::size_t val_start = href_pos + 5;
            while (val_start < gt && std::isspace(static_cast<unsigned char>(html[val_start]))) ++val_start;
            if (val_start < gt && (html[val_start] == '"' || html[val_start] == '\'')) {
                const char q = html[val_start++];
                const auto q_end = html.find(q, val_start);
                if (q_end != std::string::npos && q_end < gt) {
                    href = html.substr(val_start, q_end - val_start);
                }
            } else {
                std::size_t val_end = val_start;
                while (val_end < gt && !std::isspace(static_cast<unsigned char>(html[val_end]))) ++val_end;
                href = html.substr(val_start, val_end - val_start);
            }
        }
        const auto close_a = find_ci(html, "</a>", gt + 1);
        std::string label;
        if (close_a != std::string::npos && close_a > gt + 1) {
            label = strip_html_to_text(html.substr(gt + 1, close_a - gt - 1));
            pos = close_a + 4;
        } else {
            pos = gt + 1;
        }
        if (!href.empty() && to_lower_ascii(href).rfind("javascript:", 0) != 0) {
            arr.push_back({{"href", decode_html_entities(href)}, {"text", label}});
        }
    }
    return arr;
}

std::string cap_text_for_tokens(const std::string& text, std::size_t max_chars, bool& out_capped) {
    if (text.size() <= max_chars) {
        out_capped = false;
        return text;
    }
    out_capped = true;
    std::size_t cut = max_chars;
    // Avoid splitting mid UTF-8 multi-byte sequence
    while (cut > 0 && (static_cast<unsigned char>(text[cut]) & 0xC0u) == 0x80u) {
        --cut;
    }
    return text.substr(0, cut) + "\n\n...[devami icin max_chars artirin; toplam " +
           std::to_string(text.size()) + " karakter]";
}

nlohmann::json summarize_json_node(const nlohmann::json& j, int max_items, int depth = 0) {
    if (depth >= 4) {
        if (j.is_object()) return "<object:" + std::to_string(j.size()) + " keys>";
        if (j.is_array()) return "<array:" + std::to_string(j.size()) + " items>";
    }
    if (j.is_array()) {
        nlohmann::json out = nlohmann::json::array();
        const int take = std::min<int>(max_items, static_cast<int>(j.size()));
        for (int i = 0; i < take; ++i) {
            out.push_back(summarize_json_node(j[static_cast<std::size_t>(i)], max_items, depth + 1));
        }
        if (static_cast<int>(j.size()) > take) {
            out.push_back("...[+" + std::to_string(static_cast<int>(j.size()) - take) + " more]");
        }
        return out;
    }
    if (j.is_object()) {
        nlohmann::json out = nlohmann::json::object();
        int count = 0;
        for (auto it = j.begin(); it != j.end(); ++it) {
            if (count >= max_items) {
                out["_truncated_keys"] = static_cast<int>(j.size()) - count;
                break;
            }
            out[it.key()] = summarize_json_node(it.value(), max_items, depth + 1);
            ++count;
        }
        return out;
    }
    if (j.is_string()) {
        const std::string& s = j.get_ref<const std::string&>();
        if (s.size() > 280) {
            return sanitize_utf8(s.substr(0, 280)) + "...";
        }
    }
    return j;
}

ActionResult handle_web_fetch(const nlohmann::json& params) {
    std::string url;
    bool raw_html = false;
    std::string err;
    if (!get_optional_string(params, "url", url, err) ||
        !get_optional_bool(params, "raw_html", raw_html, err)) {
        return make_invalid_request("web.fetch", err);
    }
    url = trim_ascii(url);
    if (url.empty()) {
        return make_invalid_request("web.fetch", "Parameter 'url' is required");
    }
    int timeout_sec = std::clamp(json_int_or(params, "timeout_sec", 10), 1, 30);
    std::size_t max_chars = static_cast<std::size_t>(
        std::clamp(json_int_or(params, "max_chars", 4000), 200, 16000));

    int status = 0;
    std::string ctype;
    std::string body;
    bool http_trunc = false;
    std::string ferr;
    if (!fetch_http_body(url, timeout_sec, 524288, status, ctype, body, http_trunc, ferr)) {
        return make_result("web.fetch", false, 1, "HTTP fetch failed for " + url + ": " + ferr, "", ferr, {{"url", url}});
    }

    const std::string ctype_low = to_lower_ascii(ctype);
    std::string text = raw_html ? body : ((ctype_low.find("html") != std::string::npos || body.find('<') != std::string::npos) ? strip_html_to_text(body) : trim_ascii(body));
    const std::string title = extract_html_title(body);
    bool text_capped = false;
    text = cap_text_for_tokens(text, max_chars, text_capped);
    const std::string summary = "HTTP " + std::to_string(status) + " (" + url + (title.empty() ? ")" : " - " + title + ")");
    return make_result(
        "web.fetch",
        status >= 200 && status < 400,
        status >= 200 && status < 400 ? 0 : 1,
        summary,
        text,
        status >= 400 ? ("HTTP status " + std::to_string(status)) : "",
        {
            {"url", url},
            {"status", status},
            {"content_type", ctype},
            {"title", title},
            {"truncated", http_trunc || text_capped}
        });
}

ActionResult handle_web_read_html(const nlohmann::json& params) {
    std::string source;
    std::string url_alias;
    std::string path_alias;
    std::string mode = "summary";
    std::string err;
    if (!get_optional_string(params, "source", source, err) ||
        !get_optional_string(params, "url", url_alias, err) ||
        !get_optional_string(params, "path", path_alias, err) ||
        !get_optional_string(params, "mode", mode, err)) {
        return make_invalid_request("web.read_html", err);
    }
    if (source.empty()) source = !url_alias.empty() ? url_alias : path_alias;
    source = trim_ascii(source);
    if (source.empty()) {
        return make_invalid_request("web.read_html", "Parameter 'source' (url or file path) is required");
    }
    mode = to_lower_ascii(trim_ascii(mode));
    if (mode.empty()) mode = "summary";
    const int timeout_sec = std::clamp(json_int_or(params, "timeout_sec", 10), 1, 30);
    const std::size_t max_chars = static_cast<std::size_t>(
        std::clamp(json_int_or(params, "max_chars", 3500), 200, 16000));

    std::string html;
    bool src_trunc = false;
    int status = 200;
    const std::string low = to_lower_ascii(source);
    const bool is_url = (low.rfind("http://", 0) == 0 || low.rfind("https://", 0) == 0);
    if (is_url) {
        std::string ctype;
        std::string ferr;
        if (!fetch_http_body(source, timeout_sec, 786432, status, ctype, html, src_trunc, ferr)) {
            return make_result("web.read_html", false, 1, "Failed to fetch HTML from " + source, "", ferr);
        }
    } else {
        std::string ferr;
        if (!read_local_text_source(source, 786432, html, src_trunc, ferr)) {
            return make_result("web.read_html", false, 1, "Failed to read HTML file: " + source, "", ferr);
        }
    }

    const std::string title = extract_html_title(html);
    const nlohmann::json headings = extract_html_headings(html, 16);
    const nlohmann::json links = extract_html_links(html, 20);
    const std::string clean_text = strip_html_to_text(html);

    std::ostringstream oss;
    if (!title.empty()) oss << "Title: " << title << "\n";
    if (mode == "summary" || mode == "headings") {
        if (!headings.empty()) {
            oss << "Headings (" << headings.size() << "):\n";
            for (const auto& h : headings) {
                oss << "  - [" << h.value("level", "h") << "] " << h.value("text", "") << "\n";
            }
        }
    }
    if (mode == "summary" || mode == "links") {
        if (!links.empty()) {
            oss << "Links (" << links.size() << "):\n";
            for (const auto& l : links) {
                oss << "  - " << l.value("text", "(link)") << " -> " << l.value("href", "") << "\n";
            }
        }
    }
    if (mode == "summary" || mode == "text") {
        if (!clean_text.empty()) {
            oss << "Text:\n" << clean_text;
        }
    }
    bool capped = false;
    const std::string output = cap_text_for_tokens(oss.str(), max_chars, capped);
    return make_result(
        "web.read_html",
        status >= 200 && status < 400,
        status >= 200 && status < 400 ? 0 : 1,
        "Parsed HTML (" + source + (title.empty() ? ")" : " - " + title + ")"),
        output,
        status >= 400 ? ("HTTP status " + std::to_string(status)) : "",
        {
            {"source", source},
            {"title", title},
            {"heading_count", headings.size()},
            {"link_count", links.size()},
            {"truncated", src_trunc || capped}
        });
}

ActionResult handle_data_read_json(const nlohmann::json& params) {
    std::string source;
    std::string url_alias;
    std::string path_alias;
    std::string pointer;
    std::string err;
    if (!get_optional_string(params, "source", source, err) ||
        !get_optional_string(params, "url", url_alias, err) ||
        !get_optional_string(params, "path", path_alias, err) ||
        !get_optional_string(params, "pointer", pointer, err)) {
        return make_invalid_request("data.read_json", err);
    }
    if (source.empty()) source = !path_alias.empty() ? path_alias : url_alias;
    source = trim_ascii(source);
    if (source.empty()) {
        return make_invalid_request("data.read_json", "Parameter 'source' (file path or url) is required");
    }
    const int timeout_sec = std::clamp(json_int_or(params, "timeout_sec", 10), 1, 30);
    const std::size_t max_chars = static_cast<std::size_t>(
        std::clamp(json_int_or(params, "max_chars", 3200), 200, 16000));
    const int max_items = std::clamp(json_int_or(params, "max_items", 20), 1, 100);

    std::string raw;
    bool src_trunc = false;
    const std::string low = to_lower_ascii(source);
    if (low.rfind("http://", 0) == 0 || low.rfind("https://", 0) == 0) {
        int status = 0;
        std::string ctype;
        std::string ferr;
        if (!fetch_http_body(source, timeout_sec, 1048576, status, ctype, raw, src_trunc, ferr)) {
            return make_result("data.read_json", false, 1, "Failed to fetch JSON from " + source, "", ferr);
        }
    } else {
        std::string ferr;
        if (!read_local_text_source(source, 1048576, raw, src_trunc, ferr)) {
            return make_result("data.read_json", false, 1, "Failed to read JSON file: " + source, "", ferr);
        }
    }
    if (src_trunc) {
        return make_result("data.read_json", false, 1, "JSON source exceeds 1 MB limit: " + source, "", "File too large to parse safely");
    }

    auto parsed = nlohmann::json::parse(raw, nullptr, false);
    if (parsed.is_discarded()) {
        return make_result("data.read_json", false, 1, "Invalid JSON in " + source, "", "JSON parse failed");
    }

    const nlohmann::json* node = &parsed;
    if (!pointer.empty()) {
        std::string seg;
        const std::string p = (pointer[0] == '/') ? pointer.substr(1) : pointer;
        std::istringstream iss(p);
        const char delim = (pointer[0] == '/') ? '/' : '.';
        while (std::getline(iss, seg, delim)) {
            if (seg.empty()) continue;
            if (node->is_object() && node->contains(seg)) {
                node = &((*node)[seg]);
            } else if (node->is_array()) {
                char* endp = nullptr;
                const long idx = std::strtol(seg.c_str(), &endp, 10);
                if (!endp || *endp != '\0' || idx < 0 || static_cast<std::size_t>(idx) >= node->size()) {
                    return make_result("data.read_json", false, 1, "JSON pointer index out of range: " + pointer, "", "Missing path segment: " + seg);
                }
                node = &((*node)[static_cast<std::size_t>(idx)]);
            } else {
                return make_result("data.read_json", false, 1, "JSON pointer not found: " + pointer, "", "Missing key: " + seg);
            }
        }
    }

    const nlohmann::json summarized = summarize_json_node(*node, max_items, 0);
    bool capped = false;
    const std::string pretty = cap_text_for_tokens(summarized.dump(2), max_chars, capped);
    return make_result(
        "data.read_json",
        true,
        0,
        "Parsed JSON (" + source + ")",
        pretty,
        "",
        {
            {"source", source},
            {"pointer", pointer},
            {"root_type", parsed.type_name()},
            {"top_count", node->size()},
            {"truncated", capped}
        });
}

bool resolve_mouse_norm_coords(
    const nlohmann::json& params,
    int monitor_index,
    bool allow_current_fallback,
    double& out_x_norm,
    double& out_y_norm,
    std::string& out_err) {
    if (params.contains("x_norm") && params.contains("y_norm") &&
        params["x_norm"].is_number() && params["y_norm"].is_number()) {
        out_x_norm = std::clamp(params["x_norm"].get<double>(), 0.0, 1.0);
        out_y_norm = std::clamp(params["y_norm"].get<double>(), 0.0, 1.0);
        return true;
    }
    const auto mons = list_monitors();
    MonitorInfo target_mon;
    if (!mons.empty()) {
        const std::size_t idx = std::min<std::size_t>(
            static_cast<std::size_t>(std::max(0, monitor_index)), mons.size() - 1);
        target_mon = mons[idx];
    }
    const int mon_w = std::max(1, target_mon.width);
    const int mon_h = std::max(1, target_mon.height);
    if (params.contains("x") && params.contains("y") &&
        params["x"].is_number() && params["y"].is_number()) {
        const double px = params["x"].get<double>();
        const double py = params["y"].get<double>();
        out_x_norm = std::clamp((px - static_cast<double>(target_mon.x)) / static_cast<double>(mon_w), 0.0, 1.0);
        out_y_norm = std::clamp((py - static_cast<double>(target_mon.y)) / static_cast<double>(mon_h), 0.0, 1.0);
        return true;
    }
    if (allow_current_fallback) {
#ifdef _WIN32
        POINT pt{};
        if (GetCursorPos(&pt)) {
            out_x_norm = std::clamp(static_cast<double>(pt.x - target_mon.x) / static_cast<double>(mon_w), 0.0, 1.0);
            out_y_norm = std::clamp(static_cast<double>(pt.y - target_mon.y) / static_cast<double>(mon_h), 0.0, 1.0);
            return true;
        }
#endif
        out_x_norm = 0.5;
        out_y_norm = 0.5;
        return true;
    }
    out_err = "Provide normalized 'x_norm'/'y_norm' (0..1) or pixel 'x'/'y'";
    return false;
}

ActionResult handle_input_mouse_move(const nlohmann::json& params) {
    const int monitor_index = std::max(0, json_int_or(params, "monitor", 0));
    double x_norm = 0.5;
    double y_norm = 0.5;
    std::string err;
    if (!resolve_mouse_norm_coords(params, monitor_index, false, x_norm, y_norm, err)) {
        return make_invalid_request("input.mouse_move", err);
    }
    DesktopInputEvent ev;
    ev.type = "move";
    ev.x_norm = x_norm;
    ev.y_norm = y_norm;
    ev.monitor_index = monitor_index;
    const auto res = inject_desktop_input(ev);
    if (!res.ok) {
        return make_result("input.mouse_move", false, 1, "Mouse move failed", "", res.error);
    }
    const std::string summary = "Moved mouse to (" + std::to_string(res.mapped_x) + ", " + std::to_string(res.mapped_y) + ")";
    return make_result("input.mouse_move", true, 0, summary, summary, "",
        {{"mapped_x", res.mapped_x}, {"mapped_y", res.mapped_y}, {"backend", res.backend}});
}

ActionResult handle_input_click(const nlohmann::json& params) {
    std::string button = "left";
    std::string type_alias;
    std::string err;
    if (!get_optional_string(params, "button", button, err) ||
        !get_optional_string(params, "type", type_alias, err)) {
        return make_invalid_request("input.click", err);
    }
    std::string b = to_lower_ascii(trim_ascii(!type_alias.empty() ? type_alias : button));
    std::string ev_type = "click";
    if (b == "right" || b == "right_click") ev_type = "right_click";
    else if (b == "double" || b == "double_click") ev_type = "double_click";
    else if (b != "left" && b != "click" && !b.empty()) {
        return make_invalid_request("input.click", "Parameter 'button' must be 'left', 'right', or 'double'");
    }
    const int monitor_index = std::max(0, json_int_or(params, "monitor", 0));
    double x_norm = 0.5;
    double y_norm = 0.5;
    if (!resolve_mouse_norm_coords(params, monitor_index, true, x_norm, y_norm, err)) {
        return make_invalid_request("input.click", err);
    }
    DesktopInputEvent ev;
    ev.type = ev_type;
    ev.x_norm = x_norm;
    ev.y_norm = y_norm;
    ev.monitor_index = monitor_index;
    const auto res = inject_desktop_input(ev);
    if (!res.ok) {
        return make_result("input.click", false, 1, "Mouse click failed", "", res.error);
    }
    const std::string summary = "Mouse '" + ev_type + "' at (" + std::to_string(res.mapped_x) + ", " + std::to_string(res.mapped_y) + ")";
    return make_result("input.click", true, 0, summary, summary, "",
        {{"event", ev_type}, {"mapped_x", res.mapped_x}, {"mapped_y", res.mapped_y}, {"backend", res.backend}});
}

ActionResult handle_screen_watch(const nlohmann::json& params) {
    if (g_screen_watch_active.exchange(true)) {
        return make_result("screen.watch", false, 1, "A screen watch session is already active", "", "Concurrent screen.watch rejected");
    }
    struct WatchGuard {
        ~WatchGuard() { g_screen_watch_active.store(false); }
    } guard;
    g_screen_watch_stop.store(false);

    const int duration_sec = std::clamp(json_int_or(params, "duration_sec", 8), 1, 60);
    const int interval_ms = std::clamp(json_int_or(params, "interval_ms", 1000), 400, 5000);
    const int monitor_index = std::max(0, json_int_or(params, "monitor", 0));
    const int quality = std::clamp(json_int_or(params, "quality", 50), 25, 80);
    bool include_last_b64 = false;
    std::string err;
    if (!get_optional_bool(params, "include_last_frame_b64", include_last_b64, err)) {
        return make_invalid_request("screen.watch", err);
    }

    const auto start = std::chrono::steady_clock::now();
    const auto deadline = start + std::chrono::seconds(duration_sec);
    int frames_captured = 0;
    int changes_detected = 0;
    std::uint64_t prev_hash = 0;
    std::vector<std::uint8_t> last_jpeg;
    int last_w = 0;
    int last_h = 0;
    std::string last_err;
    bool stopped_by_user = false;

    while (std::chrono::steady_clock::now() < deadline) {
        if (g_screen_watch_stop.load()) {
            stopped_by_user = true;
            break;
        }
        DesktopFrame frame = capture_desktop_jpeg(quality, monitor_index);
        if (!frame.ok || frame.jpeg_bytes.empty()) {
            last_err = frame.error.empty() ? "Desktop capture failed" : frame.error;
            break;
        }
        ++frames_captured;
        last_w = frame.width;
        last_h = frame.height;
        std::uint64_t h = 14695981039346656037ULL;
        const std::size_t step = std::max<std::size_t>(1, frame.jpeg_bytes.size() / 512);
        for (std::size_t i = 0; i < frame.jpeg_bytes.size(); i += step) {
            h ^= frame.jpeg_bytes[i];
            h *= 1099511628211ULL;
        }
        h ^= static_cast<std::uint64_t>(frame.jpeg_bytes.size());
        if (frames_captured > 1 && h != prev_hash) {
            ++changes_detected;
        }
        prev_hash = h;
        last_jpeg = std::move(frame.jpeg_bytes);

        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) break;
        const auto sleep_until = std::min(deadline, now + std::chrono::milliseconds(interval_ms));
        while (std::chrono::steady_clock::now() < sleep_until) {
            if (g_screen_watch_stop.load()) {
                stopped_by_user = true;
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
        if (stopped_by_user) break;
    }

    const int elapsed_ms = static_cast<int>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - start).count());
    if (frames_captured == 0 && !stopped_by_user) {
        return make_result("screen.watch", false, 1, "RAM-only screen watch failed", "", last_err);
    }

    nlohmann::json data = {
        {"ram_only", true},
        {"disk_writes", 0},
        {"frames_captured", frames_captured},
        {"changes_detected", changes_detected},
        {"duration_sec_limit", duration_sec},
        {"elapsed_ms", elapsed_ms},
        {"stopped_by_user", stopped_by_user},
        {"width", last_w},
        {"height", last_h},
        {"last_frame_bytes", last_jpeg.size()}
    };
    if (include_last_b64 && !last_jpeg.empty() && last_jpeg.size() <= 96 * 1024) {
        data["last_frame_b64"] = mass::crypto::base64_encode(last_jpeg);
    }
    last_jpeg.clear();
    last_jpeg.shrink_to_fit();

    std::ostringstream out;
    out << "RAM-only screen watch completed (" << elapsed_ms << " ms): "
        << frames_captured << " frames (" << last_w << "x" << last_h << "), "
        << changes_detected << " visual changes, 0 disk writes"
        << (stopped_by_user ? " [stopped by user]." : ".");
    return make_result("screen.watch", true, 0, out.str(), out.str(), "", std::move(data));
}

} // namespace

nlohmann::json ActionResult::to_json() const {
    return action_result_to_json(*this);
}

nlohmann::json action_result_to_json(const ActionResult& res) {
    nlohmann::json data = res.data.is_null() ? nlohmann::json::object() : res.data;
    sanitize_json_strings(data);
    return {
        {"ok", res.ok},
        {"exit_code", res.exit_code},
        {"action", sanitize_utf8(res.action)},
        {"platform", sanitize_utf8(res.platform.empty() ? current_platform_name() : res.platform)},
        {"summary", sanitize_utf8(res.summary)},
        {"output", sanitize_utf8(res.output)},
        {"error", sanitize_utf8(res.error)},
        {"data", std::move(data)}
    };
}

std::string current_platform_name() {
#ifdef _WIN32
    return "windows";
#else
    return "linux";
#endif
}

ActionResult dispatch_action(const nlohmann::json& request) {
    if (!request.is_object()) {
        return make_invalid_request("", "Request body must be a JSON object");
    }
    if (!request.contains("action") || !request["action"].is_string()) {
        return make_invalid_request("", "Field 'action' (non-empty string) is required");
    }
    const std::string action = request["action"].get<std::string>();
    if (action.empty()) {
        return make_invalid_request("", "Field 'action' must not be empty");
    }

    nlohmann::json params = nlohmann::json::object();
    if (request.contains("params") && !request["params"].is_null()) {
        if (!request["params"].is_object()) {
            return make_invalid_request(action, "Field 'params' must be a JSON object");
        }
        params = request["params"];
    }

    if (action == "windows.list") return handle_windows_list(params);
    if (action == "windows.sort") return handle_windows_sort(params);
    if (action == "windows.move_resize") return handle_windows_move_resize(params);
    if (action == "windows.focus" ||
        action == "windows.minimize" ||
        action == "windows.maximize" ||
        action == "windows.restore" ||
        action == "windows.close") {
        return handle_single_window_action(action, params);
    }

    if (action == "files.list") return handle_files_list(params);
    if (action == "files.read") return handle_files_read(params);
    if (action == "files.write") return handle_files_write(params);
    if (action == "files.edit") return handle_files_edit(params);
    if (action == "files.search") return handle_files_search(params);
    if (action == "files.hash") return handle_files_hash(params);
    if (action == "files.tail") return handle_files_tail(params);
    if (action == "files.move" || action == "files.rename") return handle_files_move(params);
    if (action == "files.copy") return handle_files_copy(params);
    if (action == "files.delete") return handle_files_delete(params);
    if (action == "files.mkdir") return handle_files_mkdir(params);
    if (action == "files.stat") return handle_files_stat(params);
    if (action == "files.roots") return handle_files_roots(params);

    if (action == "system.info") return handle_system_info(params);
    if (action == "system.top") return handle_system_top(params);
    if (action == "system.env") return handle_system_env(params);
    if (action == "system.services") return handle_system_services(params);
    if (action == "system.open_url") return handle_system_open_url(params);

    if (action == "network.status") return handle_network_status(params);
    if (action == "network.connections") return handle_network_connections(params);
    if (action == "network.ping") return handle_network_ping(params);
    if (action == "network.http_check") return handle_network_http_check(params);
    if (action == "web.fetch") return handle_web_fetch(params);
    if (action == "web.read_html") return handle_web_read_html(params);
    if (action == "data.read_json") return handle_data_read_json(params);

    if (action == "desktop.monitors") return handle_desktop_monitors(params);
    if (action == "desktop.input") return handle_desktop_input(params);
    if (action == "input.mouse_move") return handle_input_mouse_move(params);
    if (action == "input.click") return handle_input_click(params);
    if (action == "screen.watch") return handle_screen_watch(params);

    if (action == "clipboard.get") return handle_clipboard_get(params);
    if (action == "clipboard.set") return handle_clipboard_set(params);
    if (action == "power.control") return handle_power_control(params);

    if (action == "process.list") return handle_process_list(params);
    if (action == "process.launch") return handle_process_launch(params);
    if (action == "process.kill") return handle_process_kill(params);

    if (action == "shell.exec") return handle_shell_exec(params);

    if (auto rmm_res = dispatch_rmm_action(action, params)) {
        return *rmm_res;
    }

    return make_invalid_request(action, "Unknown action: '" + action + "'");
}

fs::path utf8_to_path(const std::string& utf8) {
    std::string expanded = utf8;
    if (!expanded.empty() && expanded[0] == '~' &&
        (expanded.size() == 1 || expanded[1] == '/' || expanded[1] == '\\')) {
#ifdef _WIN32
        wchar_t* up_raw = nullptr;
        std::size_t up_len = 0;
        if (_wdupenv_s(&up_raw, &up_len, L"USERPROFILE") == 0 && up_raw != nullptr) {
            const std::unique_ptr<wchar_t, decltype(&std::free)> up_guard(up_raw, &std::free);
            const std::string home = wide_to_utf8(up_raw);
            if (!home.empty()) {
                expanded = home + expanded.substr(1);
            }
        }
#else
        if (const char* home = std::getenv("HOME"); home && home[0] != '\0') {
            expanded = std::string(home) + expanded.substr(1);
        }
#endif
    }
#ifdef _WIN32
    // Do NOT call ExpandEnvironmentStringsW on untrusted path inputs (prevents %SECRET% exfiltration via files.stat)
    return fs::path(utf8_to_wide(expanded));
#else
    return fs::path(expanded);
#endif
}

std::string path_to_utf8(const fs::path& path) {
#ifdef _WIN32
    const std::wstring& w = path.native();
    return wide_to_utf8(w.data(), static_cast<int>(w.size()));
#else
    return sanitize_utf8(path.string());
#endif
}

bool is_valid_utf8_text(const std::string& raw) {
    const std::size_t n = raw.size();
    std::size_t i = 0;
    while (i < n) {
        const std::uint8_t b0 = static_cast<std::uint8_t>(raw[i]);
        if (b0 == 0x00) {
            return false; // NUL byte -> binary payload
        }
        if (b0 <= 0x7F) {
            ++i;
            continue;
        }
        if (b0 >= 0xC2 && b0 <= 0xDF) {
            if (i + 1 >= n) return false;
            const std::uint8_t b1 = static_cast<std::uint8_t>(raw[i + 1]);
            if (b1 < 0x80 || b1 > 0xBF) return false;
            i += 2;
        } else if (b0 == 0xE0) {
            if (i + 2 >= n) return false;
            const std::uint8_t b1 = static_cast<std::uint8_t>(raw[i + 1]);
            const std::uint8_t b2 = static_cast<std::uint8_t>(raw[i + 2]);
            if (b1 < 0xA0 || b1 > 0xBF || b2 < 0x80 || b2 > 0xBF) return false;
            i += 3;
        } else if ((b0 >= 0xE1 && b0 <= 0xEC) || (b0 >= 0xEE && b0 <= 0xEF)) {
            if (i + 2 >= n) return false;
            const std::uint8_t b1 = static_cast<std::uint8_t>(raw[i + 1]);
            const std::uint8_t b2 = static_cast<std::uint8_t>(raw[i + 2]);
            if (b1 < 0x80 || b1 > 0xBF || b2 < 0x80 || b2 > 0xBF) return false;
            i += 3;
        } else if (b0 == 0xED) {
            if (i + 2 >= n) return false;
            const std::uint8_t b1 = static_cast<std::uint8_t>(raw[i + 1]);
            const std::uint8_t b2 = static_cast<std::uint8_t>(raw[i + 2]);
            if (b1 < 0x80 || b1 > 0x9F || b2 < 0x80 || b2 > 0xBF) return false;
            i += 3;
        } else if (b0 == 0xF0) {
            if (i + 3 >= n) return false;
            const std::uint8_t b1 = static_cast<std::uint8_t>(raw[i + 1]);
            const std::uint8_t b2 = static_cast<std::uint8_t>(raw[i + 2]);
            const std::uint8_t b3 = static_cast<std::uint8_t>(raw[i + 3]);
            if (b1 < 0x90 || b1 > 0xBF || b2 < 0x80 || b2 > 0xBF || b3 < 0x80 || b3 > 0xBF) return false;
            i += 4;
        } else if (b0 >= 0xF1 && b0 <= 0xF3) {
            if (i + 3 >= n) return false;
            const std::uint8_t b1 = static_cast<std::uint8_t>(raw[i + 1]);
            const std::uint8_t b2 = static_cast<std::uint8_t>(raw[i + 2]);
            const std::uint8_t b3 = static_cast<std::uint8_t>(raw[i + 3]);
            if (b1 < 0x80 || b1 > 0xBF || b2 < 0x80 || b2 > 0xBF || b3 < 0x80 || b3 > 0xBF) return false;
            i += 4;
        } else if (b0 == 0xF4) {
            if (i + 3 >= n) return false;
            const std::uint8_t b1 = static_cast<std::uint8_t>(raw[i + 1]);
            const std::uint8_t b2 = static_cast<std::uint8_t>(raw[i + 2]);
            const std::uint8_t b3 = static_cast<std::uint8_t>(raw[i + 3]);
            if (b1 < 0x80 || b1 > 0x8F || b2 < 0x80 || b2 > 0xBF || b3 < 0x80 || b3 > 0xBF) return false;
            i += 4;
        } else {
            return false;
        }
    }
    return true;
}

std::string sanitize_utf8(const std::string& raw) {
    std::string out;
    out.reserve(raw.size());
    const std::size_t n = raw.size();
    std::size_t i = 0;
    auto push_replacement = [&out]() {
        out.append("\xEF\xBF\xBD"); // U+FFFD
    };

    while (i < n) {
        const std::uint8_t b0 = static_cast<std::uint8_t>(raw[i]);
        if (b0 == 0x00) {
            push_replacement();
            ++i;
        } else if (b0 <= 0x7F) {
            out.push_back(static_cast<char>(b0));
            ++i;
        } else if (b0 >= 0xC2 && b0 <= 0xDF && i + 1 < n) {
            const std::uint8_t b1 = static_cast<std::uint8_t>(raw[i + 1]);
            if (b1 >= 0x80 && b1 <= 0xBF) {
                out.push_back(raw[i]);
                out.push_back(raw[i + 1]);
                i += 2;
            } else {
                push_replacement();
                ++i;
            }
        } else if (b0 >= 0xE0 && b0 <= 0xEF && i + 2 < n) {
            const std::uint8_t b1 = static_cast<std::uint8_t>(raw[i + 1]);
            const std::uint8_t b2 = static_cast<std::uint8_t>(raw[i + 2]);
            const bool b1_ok =
                (b0 == 0xE0) ? (b1 >= 0xA0 && b1 <= 0xBF) :
                (b0 == 0xED) ? (b1 >= 0x80 && b1 <= 0x9F) :
                               (b1 >= 0x80 && b1 <= 0xBF);
            if (b1_ok && b2 >= 0x80 && b2 <= 0xBF) {
                out.append(raw.data() + i, 3);
                i += 3;
            } else {
                push_replacement();
                ++i;
            }
        } else if (b0 >= 0xF0 && b0 <= 0xF4 && i + 3 < n) {
            const std::uint8_t b1 = static_cast<std::uint8_t>(raw[i + 1]);
            const std::uint8_t b2 = static_cast<std::uint8_t>(raw[i + 2]);
            const std::uint8_t b3 = static_cast<std::uint8_t>(raw[i + 3]);
            const bool b1_ok =
                (b0 == 0xF0) ? (b1 >= 0x90 && b1 <= 0xBF) :
                (b0 == 0xF4) ? (b1 >= 0x80 && b1 <= 0x8F) :
                               (b1 >= 0x80 && b1 <= 0xBF);
            if (b1_ok && b2 >= 0x80 && b2 <= 0xBF && b3 >= 0x80 && b3 <= 0xBF) {
                out.append(raw.data() + i, 4);
                i += 4;
            } else {
                push_replacement();
                ++i;
            }
        } else {
            push_replacement();
            ++i;
        }
    }
    return out;
}

std::string shell_single_quote(const std::string& s) {
    std::string out = "'";
    for (char c : s) {
        if (c == '\'') {
            out += "'\\''";
        } else {
            out.push_back(c);
        }
    }
    out.push_back('\'');
    return out;
}

namespace {
std::mutex g_allowed_roots_mu;
std::vector<std::string> g_allowed_roots;
} // namespace

void set_allowed_roots(const std::vector<std::string>& roots) {
    std::lock_guard<std::mutex> lock(g_allowed_roots_mu);
    g_allowed_roots.clear();
    for (const auto& r : roots) {
        if (!r.empty()) g_allowed_roots.push_back(r);
    }
}

std::vector<std::string> get_allowed_roots() {
    std::lock_guard<std::mutex> lock(g_allowed_roots_mu);
    return g_allowed_roots;
}

namespace {
std::mutex g_shell_allowlist_mu;
std::vector<std::string> g_shell_allowlist;
bool g_shell_allow_interpreters = false;
} // namespace

void set_shell_allowlist(const std::vector<std::string>& allowlist, bool allow_interpreters) {
    std::lock_guard<std::mutex> lock(g_shell_allowlist_mu);
    g_shell_allowlist.clear();
    g_shell_allow_interpreters = allow_interpreters;
    for (auto item : allowlist) {
        item = to_lower_ascii(trim_ascii(item));
        if (!item.empty()) {
            g_shell_allowlist.push_back(std::move(item));
        }
    }
}

std::vector<std::string> get_shell_allowlist() {
    std::lock_guard<std::mutex> lock(g_shell_allowlist_mu);
    return g_shell_allowlist;
}

bool is_path_allowed(const fs::path& candidate, bool write_or_delete) {
    (void)write_or_delete;
    if (candidate.empty()) return false;
    const std::string raw_utf8 = path_to_utf8(candidate);
#ifdef _WIN32
    // Reject Windows Alternate Data Streams (e.g. node.key::$DATA) where ':' appears after drive letter
    const std::size_t colon_pos = raw_utf8.find(':', (raw_utf8.size() >= 2 && raw_utf8[1] == ':') ? 2 : 0);
    if (colon_pos != std::string::npos) return false;
#endif
    std::error_code ec;
    fs::path abs_cand = fs::weakly_canonical(candidate, ec);
    if (ec || abs_cand.empty()) {
        ec.clear();
        abs_cand = candidate.is_absolute() ? candidate : fs::absolute(candidate, ec);
        if (ec) return false;
    }
    abs_cand = abs_cand.lexically_normal();

    // Protect sensitive private keys, secrets, tokens, and state databases on BOTH read AND write/delete
    std::string fname = to_lower_ascii(path_to_utf8(abs_cand.filename()));
    while (!fname.empty() && (fname.back() == '.' || fname.back() == ' ')) fname.pop_back();
    if (fname == "ca.key" || fname == "master.key" || fname == "node.key" || fname == "ide.key" ||
        fname == "vendor_priv.pem" || fname == "license.mass" ||
        fname == "mass_secrets.key" || fname == "webui_token.txt" ||
        fname == "mass_state.db" || fname == "mass_state.db-wal" || fname == "mass_state.db-shm") {
        return false;
    }

    std::vector<std::string> roots;
    {
        std::lock_guard<std::mutex> lock(g_allowed_roots_mu);
        roots = g_allowed_roots;
    }
    if (roots.empty()) {
        return true;
    }
    for (const auto& r : roots) {
        if (r.empty()) continue;
        fs::path rp = utf8_to_path(r);
        if (!rp.is_absolute()) {
            ec.clear();
            const fs::path abs_rp = fs::absolute(rp, ec);
            if (!ec) rp = abs_rp;
        }
        if (is_same_or_descendant_path(rp, abs_cand)) {
            return true;
        }
    }
    return false;
}

bool is_same_or_descendant_path(
    const fs::path& parent,
    const fs::path& candidate) {
    if (parent.empty() || candidate.empty()) {
        return false;
    }

    const fs::path norm_parent = normalize_for_containment(parent);
    const fs::path norm_cand = normalize_for_containment(candidate);

    const auto p_comps = extract_path_components(norm_parent);
    const auto c_comps = extract_path_components(norm_cand);
    if (!p_comps.empty() && p_comps.size() <= c_comps.size()) {
        bool all_match = true;
        for (std::size_t i = 0; i < p_comps.size(); ++i) {
            if (!path_components_equal(p_comps[i], c_comps[i])) {
                all_match = false;
                break;
            }
        }
        if (all_match) {
            return true;
        }
    }

    fs::path cur = norm_cand;
    for (int hop = 0; hop < 256 && !cur.empty(); ++hop) {
        std::error_code eq_ec;
        if (fs::equivalent(norm_parent, cur, eq_ec) && !eq_ec) {
            return true;
        }
        const fs::path next = cur.parent_path();
        if (next == cur) {
            break;
        }
        cur = next;
    }

    return false;
}

bool parse_tile_layout_mode(const std::string& mode_str, TileLayoutMode& out_mode) {
    const std::string low = to_lower_ascii(trim_ascii(mode_str));
    if (low == "grid") {
        out_mode = TileLayoutMode::Grid;
        return true;
    }
    if (low == "cascade") {
        out_mode = TileLayoutMode::Cascade;
        return true;
    }
    if (low == "horizontal") {
        out_mode = TileLayoutMode::Horizontal;
        return true;
    }
    if (low == "vertical") {
        out_mode = TileLayoutMode::Vertical;
        return true;
    }
    if (low == "title_az") {
        out_mode = TileLayoutMode::TitleAz;
        return true;
    }
    return false;
}

std::vector<WindowInfo> filter_windows(
    const std::vector<WindowInfo>& windows,
    const std::string& filter) {
    if (filter.empty()) {
        return windows;
    }
    std::vector<WindowInfo> out;
    for (const auto& w : windows) {
        if (contains_ci(w.title, filter) || contains_ci(w.process_name, filter)) {
            out.push_back(w);
        }
    }
    return out;
}

bool compute_snap_window_rect(
    const WorkArea& work_area,
    const std::string& snap_preset,
    int current_width,
    int current_height,
    WindowRect& out_rect) {
    const int wx = work_area.x;
    const int wy = work_area.y;
    const int ww = std::max(work_area.width, 200);
    const int wh = std::max(work_area.height, 200);
    const int half_w = ww / 2;
    const int half_h = wh / 2;
    const std::string s = to_lower_ascii(trim_ascii(snap_preset));

    if (s == "left" || s == "left_half") {
        out_rect.x = wx; out_rect.y = wy; out_rect.width = half_w; out_rect.height = wh;
        return true;
    }
    if (s == "right" || s == "right_half") {
        out_rect.x = wx + half_w; out_rect.y = wy; out_rect.width = ww - half_w; out_rect.height = wh;
        return true;
    }
    if (s == "top" || s == "top_half") {
        out_rect.x = wx; out_rect.y = wy; out_rect.width = ww; out_rect.height = half_h;
        return true;
    }
    if (s == "bottom" || s == "bottom_half") {
        out_rect.x = wx; out_rect.y = wy + half_h; out_rect.width = ww; out_rect.height = wh - half_h;
        return true;
    }
    if (s == "top_left") {
        out_rect.x = wx; out_rect.y = wy; out_rect.width = half_w; out_rect.height = half_h;
        return true;
    }
    if (s == "top_right") {
        out_rect.x = wx + half_w; out_rect.y = wy; out_rect.width = ww - half_w; out_rect.height = half_h;
        return true;
    }
    if (s == "bottom_left") {
        out_rect.x = wx; out_rect.y = wy + half_h; out_rect.width = half_w; out_rect.height = wh - half_h;
        return true;
    }
    if (s == "bottom_right") {
        out_rect.x = wx + half_w; out_rect.y = wy + half_h; out_rect.width = ww - half_w; out_rect.height = wh - half_h;
        return true;
    }
    if (s == "center" || s == "centered") {
        const int cw = (current_width > 120 && current_width <= ww) ? current_width : static_cast<int>(ww * 0.7);
        const int ch = (current_height > 120 && current_height <= wh) ? current_height : static_cast<int>(wh * 0.75);
        out_rect.x = wx + (ww - cw) / 2;
        out_rect.y = wy + (wh - ch) / 2;
        out_rect.width = cw;
        out_rect.height = ch;
        return true;
    }
    if (s == "fullscreen_workarea" || s == "fill") {
        out_rect.x = wx; out_rect.y = wy; out_rect.width = ww; out_rect.height = wh;
        return true;
    }
    return false;
}

std::vector<WindowRect> compute_tile_layout(
    const std::vector<WindowInfo>& windows,
    const WorkArea& work_area,
    TileLayoutMode mode) {
    std::vector<WindowRect> result;
    if (windows.empty()) {
        return result;
    }

    WorkArea wa = work_area;
    wa.width = std::max(wa.width, 100);
    wa.height = std::max(wa.height, 100);

    std::vector<WindowInfo> ordered = windows;
    if (mode == TileLayoutMode::TitleAz) {
        std::stable_sort(ordered.begin(), ordered.end(), [](const WindowInfo& a, const WindowInfo& b) {
            const std::string ta = to_lower_ascii(a.title);
            const std::string tb = to_lower_ascii(b.title);
            if (ta != tb) return ta < tb;
            const std::string pa = to_lower_ascii(a.process_name);
            const std::string pb = to_lower_ascii(b.process_name);
            if (pa != pb) return pa < pb;
            return a.window_id < b.window_id;
        });
        mode = TileLayoutMode::Grid;
    }

    const int n = static_cast<int>(ordered.size());
    result.reserve(ordered.size());

    if (mode == TileLayoutMode::Grid) {
        const int cols = std::max(1, static_cast<int>(std::ceil(std::sqrt(static_cast<double>(n)))));
        const int rows = (n + cols - 1) / cols;

        for (int i = 0; i < n; ++i) {
            const int r = i / cols;
            const int c = i % cols;
            const int items_in_row = (r == rows - 1) ? (n - r * cols) : cols;

            int x = 0;
            int w = 0;
            if (items_in_row <= wa.width) {
                const int base_w = wa.width / items_in_row;
                x = wa.x + c * base_w;
                w = (c == items_in_row - 1) ? (wa.width - base_w * (items_in_row - 1)) : base_w;
            } else {
                const int raw_x = wa.x + static_cast<int>((static_cast<long long>(c) * wa.width) / items_in_row);
                x = std::min(wa.x + wa.width - 1, raw_x);
                const int next_x = wa.x + static_cast<int>((static_cast<long long>(c + 1) * wa.width) / items_in_row);
                w = std::max(1, std::min(wa.x + wa.width - x, next_x - x));
            }

            int y = 0;
            int h = 0;
            if (rows <= wa.height) {
                const int base_h = wa.height / rows;
                y = wa.y + r * base_h;
                h = (r == rows - 1) ? (wa.height - base_h * (rows - 1)) : base_h;
            } else {
                const int raw_y = wa.y + static_cast<int>((static_cast<long long>(r) * wa.height) / rows);
                y = std::min(wa.y + wa.height - 1, raw_y);
                const int next_y = wa.y + static_cast<int>((static_cast<long long>(r + 1) * wa.height) / rows);
                h = std::max(1, std::min(wa.y + wa.height - y, next_y - y));
            }

            result.push_back(WindowRect{ordered[static_cast<std::size_t>(i)].window_id, x, y, w, h});
        }
    } else if (mode == TileLayoutMode::Horizontal) {
        for (int i = 0; i < n; ++i) {
            const int raw_cur = wa.x + static_cast<int>((static_cast<long long>(i) * wa.width) / n);
            const int cur_x = std::min(wa.x + wa.width - 1, raw_cur);
            const int next_x = wa.x + static_cast<int>((static_cast<long long>(i + 1) * wa.width) / n);
            const int w = std::max(1, std::min(wa.x + wa.width - cur_x, next_x - cur_x));
            result.push_back(WindowRect{ordered[static_cast<std::size_t>(i)].window_id, cur_x, wa.y, w, wa.height});
        }
    } else if (mode == TileLayoutMode::Vertical) {
        for (int i = 0; i < n; ++i) {
            const int raw_cur = wa.y + static_cast<int>((static_cast<long long>(i) * wa.height) / n);
            const int cur_y = std::min(wa.y + wa.height - 1, raw_cur);
            const int next_y = wa.y + static_cast<int>((static_cast<long long>(i + 1) * wa.height) / n);
            const int h = std::max(1, std::min(wa.y + wa.height - cur_y, next_y - cur_y));
            result.push_back(WindowRect{ordered[static_cast<std::size_t>(i)].window_id, wa.x, cur_y, wa.width, h});
        }
    } else if (mode == TileLayoutMode::Cascade) {
        const int dx = std::clamp(wa.width / 30, 16, 36);
        const int dy = std::clamp(wa.height / 30, 16, 36);
        const int win_w = std::clamp(static_cast<int>(wa.width * 0.65), 100, wa.width);
        const int win_h = std::clamp(static_cast<int>(wa.height * 0.65), 100, wa.height);
        const int max_steps = std::max(1, std::min((wa.width - win_w) / dx + 1, (wa.height - win_h) / dy + 1));

        for (int i = 0; i < n; ++i) {
            const int step = i % max_steps;
            const int x = wa.x + step * dx;
            const int y = wa.y + step * dy;
            result.push_back(WindowRect{ordered[static_cast<std::size_t>(i)].window_id, x, y, win_w, win_h});
        }
    }

    return result;
}

std::vector<WindowInfo> parse_wmctrl_list(
    const std::string& wmctrl_lpGx_output,
    const std::string& active_window_hex) {
    std::vector<WindowInfo> out;
    const std::string active_norm = normalize_hex_id(active_window_hex);

    std::istringstream iss(wmctrl_lpGx_output);
    std::string line;
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (trim_ascii(line).empty()) continue;

        // Format: <hex_id> <desktop> <pid> <x> <y> <w> <h> <wm_class> <host> <title...>
        std::istringstream lss(line);
        std::string wid;
        int desktop = 0;
        std::uint64_t pid = 0;
        int x = 0, y = 0, w = 0, h = 0;
        std::string wm_class;
        std::string host;

        if (!(lss >> wid >> desktop >> pid >> x >> y >> w >> h >> wm_class >> host)) {
            continue;
        }
        if (desktop < 0) continue; // sticky docks/panels
        if (w <= 0 || h <= 0) continue;

        std::string title;
        std::getline(lss, title);
        title = trim_ascii(title);
        if (title.empty() || title == "Desktop" || title == "xfdesktop") continue;

        std::string proc_name = wm_class;
        const std::size_t dot = wm_class.find('.');
        if (dot != std::string::npos && dot + 1 < wm_class.size()) {
            proc_name = wm_class.substr(dot + 1);
        }

        WindowInfo info;
        info.window_id = wid;
        info.title = title;
        info.process_name = proc_name;
        info.pid = pid;
        info.x = x;
        info.y = y;
        info.width = w;
        info.height = h;
        info.state = "normal";
        info.is_focused = (!active_norm.empty() && normalize_hex_id(wid) == active_norm);
        out.push_back(std::move(info));
    }
    return out;
}

std::vector<WindowInfo> parse_hyprctl_clients(
    const std::string& clients_json,
    const std::string& active_window_json) {
    std::vector<WindowInfo> out;
    const auto arr = nlohmann::json::parse(clients_json, nullptr, false);
    if (arr.is_discarded() || !arr.is_array()) {
        return out;
    }

    std::string active_addr;
    if (!active_window_json.empty()) {
        const auto act = nlohmann::json::parse(active_window_json, nullptr, false);
        if (act.is_object() && act.contains("address") && act["address"].is_string()) {
            active_addr = normalize_hex_id(act["address"].get<std::string>());
        }
    }

    for (const auto& c : arr) {
        if (!c.is_object()) continue;
        if (!json_bool_or(c, "mapped", true) || json_bool_or(c, "hidden", false)) continue;

        if (!c.contains("at") || !c["at"].is_array() || c["at"].size() < 2) continue;
        if (!c.contains("size") || !c["size"].is_array() || c["size"].size() < 2) continue;

        const int x = c["at"][0].is_number_integer() ? c["at"][0].get<int>() : 0;
        const int y = c["at"][1].is_number_integer() ? c["at"][1].get<int>() : 0;
        const int w = c["size"][0].is_number_integer() ? c["size"][0].get<int>() : 0;
        const int h = c["size"][1].is_number_integer() ? c["size"][1].get<int>() : 0;
        if (w <= 0 || h <= 0) continue;

        WindowInfo info;
        info.window_id = json_string_or(c, "address");
        info.title = json_string_or(c, "title");
        info.process_name = json_string_or(c, "class");
        info.pid = json_uint64_or(c, "pid", 0);
        info.x = x;
        info.y = y;
        info.width = w;
        info.height = h;
        bool is_fullscreen = false;
        if (c.contains("fullscreen")) {
            if (c["fullscreen"].is_number_integer()) {
                is_fullscreen = (c["fullscreen"].get<std::int64_t>() != 0);
            } else if (c["fullscreen"].is_boolean()) {
                is_fullscreen = c["fullscreen"].get<bool>();
            }
        }
        info.state = is_fullscreen ? "maximized" : "normal";
        if (!active_addr.empty()) {
            info.is_focused = (normalize_hex_id(info.window_id) == active_addr);
        } else {
            info.is_focused = (json_int_or(c, "focusHistoryID", -1) == 0);
        }
        if (!info.window_id.empty() && !info.title.empty()) {
            out.push_back(std::move(info));
        }
    }
    return out;
}

namespace {

void walk_sway_node(const nlohmann::json& node, std::vector<WindowInfo>& out) {
    if (!node.is_object()) return;
    if (json_string_or(node, "name") == "__i3_scratch") return;

    const bool has_children =
        (node.contains("nodes") && node["nodes"].is_array() && !node["nodes"].empty()) ||
        (node.contains("floating_nodes") && node["floating_nodes"].is_array() && !node["floating_nodes"].empty());

    const std::string type = json_string_or(node, "type");
    const bool is_leaf_con = !has_children && (type == "con" || type == "floating_con" || type.empty());
    if (is_leaf_con) {
        const std::string name = json_string_or(node, "name");
        const std::uint64_t pid = json_uint64_or(node, "pid", 0);
        if ((pid > 0 || !name.empty()) && !name.empty() && node.contains("rect") && node["rect"].is_object()) {
            const auto& rect = node["rect"];
            const int w = json_int_or(rect, "width", 0);
            const int h = json_int_or(rect, "height", 0);
            if (w > 0 && h > 0) {
                WindowInfo info;
                if (node.contains("id") && node["id"].is_number_integer()) {
                    info.window_id = std::to_string(node["id"].get<std::int64_t>());
                } else if (node.contains("id") && node["id"].is_string()) {
                    info.window_id = node["id"].get<std::string>();
                }
                info.title = name;
                info.process_name = json_string_or(node, "app_id");
                if (info.process_name.empty() && node.contains("window_properties") && node["window_properties"].is_object()) {
                    info.process_name = json_string_or(node["window_properties"], "class");
                }
                info.pid = pid;
                info.x = json_int_or(rect, "x", 0);
                info.y = json_int_or(rect, "y", 0);
                info.width = w;
                info.height = h;
                info.state = (json_int_or(node, "fullscreen_mode", 0) != 0) ? "maximized" : "normal";
                info.is_focused = json_bool_or(node, "focused", false);
                if (!info.window_id.empty()) {
                    out.push_back(std::move(info));
                }
            }
        }
    }

    if (node.contains("nodes") && node["nodes"].is_array()) {
        for (const auto& child : node["nodes"]) {
            walk_sway_node(child, out);
        }
    }
    if (node.contains("floating_nodes") && node["floating_nodes"].is_array()) {
        for (const auto& child : node["floating_nodes"]) {
            walk_sway_node(child, out);
        }
    }
}

} // namespace
std::vector<WindowInfo> parse_sway_tree(const std::string& tree_json) {
    std::vector<WindowInfo> out;
    const auto root = nlohmann::json::parse(tree_json, nullptr, false);
    if (root.is_discarded() || !root.is_object()) {
        return out;
    }
    walk_sway_node(root, out);
    return out;
}

WorkArea parse_xrandr_work_area(const std::string& xrandr_output) {
    static const std::regex geom_re(R"((\d+)x(\d+)\+(\d+)\+(\d+))");
    std::istringstream iss(xrandr_output);
    std::string line;
    bool found_fallback = false;
    WorkArea fallback{0, 0, 1920, 1080};

    while (std::getline(iss, line)) {
        if (line.find(" connected") == std::string::npos) continue;
        std::smatch m;
        if (std::regex_search(line, m, geom_re)) {
            WorkArea wa;
            wa.width = std::stoi(m[1].str());
            wa.height = std::stoi(m[2].str());
            wa.x = std::stoi(m[3].str());
            wa.y = std::stoi(m[4].str());
            if (line.find("primary") != std::string::npos) {
                return wa;
            }
            if (!found_fallback) {
                fallback = wa;
                found_fallback = true;
            }
        }
    }
    return fallback;
}

bool is_safe_linux_window_id(const std::string& window_id) {
    if (window_id.empty() || window_id.size() > 32) {
        return false;
    }
    if (window_id.size() >= 2 && window_id[0] == '0' &&
        (window_id[1] == 'x' || window_id[1] == 'X')) {
        if (window_id.size() == 2) {
            return false;
        }
        for (std::size_t i = 2; i < window_id.size(); ++i) {
            const char c = window_id[i];
            const bool is_hex = (c >= '0' && c <= '9') ||
                                (c >= 'a' && c <= 'f') ||
                                (c >= 'A' && c <= 'F');
            if (!is_hex) {
                return false;
            }
        }
        return true;
    }
    for (char c : window_id) {
        if (c < '0' || c > '9') {
            return false;
        }
    }
    return true;
}

std::vector<std::string> build_linux_window_action_cmds(
    LinuxWmBackend backend,
    const std::string& action,
    const std::string& window_id,
    const WindowRect* target_rect) {
    if (!is_safe_linux_window_id(window_id)) {
        return {};
    }
    if (backend == LinuxWmBackend::Unknown) {
        return {};
    }
    if (action == "move_resize" && target_rect == nullptr) {
        return {};
    }

    if (backend == LinuxWmBackend::X11) {
        if (action == "focus") {
            return {"wmctrl -ia " + window_id};
        }
        if (action == "minimize") {
            return {"xdotool windowminimize " + window_id};
        }
        if (action == "maximize") {
            return {"wmctrl -ir " + window_id + " -b add,maximized_vert,maximized_horz"};
        }
        if (action == "restore") {
            return {
                "wmctrl -ir " + window_id + " -b remove,maximized_vert,maximized_horz",
                "wmctrl -ia " + window_id
            };
        }
        if (action == "close") {
            return {"wmctrl -ic " + window_id};
        }
        if (action == "move_resize") {
            std::ostringstream mv;
            mv << "wmctrl -ir " << window_id << " -e 0,"
               << target_rect->x << "," << target_rect->y << ","
               << target_rect->width << "," << target_rect->height;
            return {
                "wmctrl -ir " + window_id + " -b remove,maximized_vert,maximized_horz",
                mv.str()
            };
        }
        return {};
    }

    if (backend == LinuxWmBackend::Hyprland) {
        if (action == "focus") {
            return {"hyprctl dispatch focuswindow address:" + window_id};
        }
        if (action == "minimize") {
            return {"hyprctl dispatch movetoworkspacesilent special:minimized,address:" + window_id};
        }
        if (action == "maximize") {
            return {"hyprctl --batch \"dispatch focuswindow address:" + window_id + "; dispatch fullscreen 1\""};
        }
        if (action == "restore") {
            return {"hyprctl --batch \"dispatch focuswindow address:" + window_id + "; dispatch fullscreen 0\""};
        }
        if (action == "close") {
            return {"hyprctl dispatch closewindow address:" + window_id};
        }
        if (action == "move_resize") {
            std::ostringstream oss;
            oss << "hyprctl --batch \"dispatch focuswindow address:" << window_id
                << "; dispatch setfloating address:" << window_id
                << "; dispatch movewindowpixel exact " << target_rect->x << " " << target_rect->y << ",address:" << window_id
                << "; dispatch resizewindowpixel exact " << target_rect->width << " " << target_rect->height << ",address:" << window_id
                << "\"";
            return {oss.str()};
        }
        return {};
    }

    if (backend == LinuxWmBackend::Sway) {
        if (action == "focus") {
            return {"swaymsg \"[con_id=" + window_id + "] focus\""};
        }
        if (action == "minimize") {
            return {"swaymsg \"[con_id=" + window_id + "] move scratchpad\""};
        }
        if (action == "maximize") {
            return {"swaymsg \"[con_id=" + window_id + "] fullscreen enable\""};
        }
        if (action == "restore") {
            return {"swaymsg \"[con_id=" + window_id + "] fullscreen disable\""};
        }
        if (action == "close") {
            return {"swaymsg \"[con_id=" + window_id + "] kill\""};
        }
        if (action == "move_resize") {
            std::ostringstream oss;
            oss << "swaymsg \"[con_id=" + window_id + "] floating enable, move position "
                << target_rect->x << " px " << target_rect->y << " px, resize set "
                << target_rect->width << " px " << target_rect->height << " px\"";
            return {oss.str()};
        }
        return {};
    }

    return {};
}

TimedShellResult execute_timed_shell_impl(
    const std::string& command,
    const std::string& cwd,
    int timeout_sec,
    const std::string& shell_pref,
    const std::vector<std::string>& explicit_direct_argv,
    std::size_t max_output_bytes) {
    (void)shell_pref;
    TimedShellResult res;
    timeout_sec = std::clamp(timeout_sec, 1, 600);
    const std::size_t capture_cap = std::clamp<std::size_t>(max_output_bytes, 256, 2 * 1024 * 1024);

    std::error_code ec;
    fs::path effective_cwd;
    if (!cwd.empty()) {
        effective_cwd = utf8_to_path(cwd);
        if (!fs::is_directory(effective_cwd, ec)) {
            res.cwd = cwd;
            res.error = "Working directory does not exist: " + cwd;
            return res;
        }
    } else {
        effective_cwd = fs::current_path(ec);
        if (ec || effective_cwd.empty()) {
#ifdef _WIN32
            effective_cwd = L"C:\\";
#else
            effective_cwd = "/";
#endif
        }
    }
    res.cwd = path_to_utf8(effective_cwd);

#ifdef _WIN32
    const std::size_t kMaxCaptureBytes = capture_cap;

    struct TempScriptGuard {
        fs::path path;
        ~TempScriptGuard() {
            if (!path.empty()) {
                std::error_code rm_ec;
                fs::remove(path, rm_ec);
            }
        }
    } script_guard;

    const std::string spref_low = to_lower_ascii(trim_ascii(shell_pref));
    const std::string cmd_trim = trim_ascii(command);
    const std::string cmd_low = to_lower_ascii(cmd_trim);

    std::vector<std::string> allowlist;
    bool allow_interp = false;
    {
        std::lock_guard<std::mutex> lock(g_shell_allowlist_mu);
        allowlist = g_shell_allowlist;
        allow_interp = g_shell_allow_interpreters;
    }
    std::vector<std::string> direct_argv = explicit_direct_argv;
    if (!allowlist.empty()) {
        std::string parse_err;
        std::vector<std::string> checked_argv;
        if (!ShellSession::parse_allowlisted_argv(command, allowlist, checked_argv, parse_err, allow_interp)) {
            res.error = parse_err;
            return res;
        }
        direct_argv = std::move(checked_argv);
    }

    const bool looks_like_ps =
        cmd_low.rfind("get-", 0) == 0 || cmd_low.rfind("set-", 0) == 0 ||
        cmd_low.rfind("new-", 0) == 0 || cmd_low.rfind("remove-", 0) == 0 ||
        cmd_low.rfind("start-process", 0) == 0 || cmd_low.rfind("stop-process", 0) == 0 ||
        cmd_low.rfind("test-path", 0) == 0 || cmd_low.rfind("write-output", 0) == 0 ||
        cmd_low.rfind("invoke-", 0) == 0 || cmd_low.rfind("select-object", 0) == 0;
    const bool use_powershell =
        direct_argv.empty() &&
        ((spref_low == "powershell" || spref_low == "pwsh") ||
         (spref_low.empty() && looks_like_ps));

    std::wstring cmdline;
    if (!direct_argv.empty()) {
        std::string flat;
        for (std::size_t i = 0; i < direct_argv.size(); ++i) {
            if (i > 0) flat.push_back(' ');
            const auto& arg = direct_argv[i];
            if (arg.find_first_of(" \t\"") != std::string::npos) {
                flat.push_back('"');
                for (char ch : arg) {
                    if (ch == '"') flat += "\\\"";
                    else flat.push_back(ch);
                }
                flat.push_back('"');
            } else {
                flat += arg;
            }
        }
        cmdline = utf8_to_wide(flat);
    } else if (use_powershell) {
        const std::string ps_script =
            "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; "
            "$OutputEncoding=[System.Text.Encoding]::UTF8; " + command;
        const std::wstring wscript = utf8_to_wide(ps_script);
        std::vector<uint8_t> utf16le;
        utf16le.reserve(wscript.size() * 2);
        for (wchar_t ch : wscript) {
            utf16le.push_back(static_cast<uint8_t>(ch & 0xFF));
            utf16le.push_back(static_cast<uint8_t>((ch >> 8) & 0xFF));
        }
        const std::string b64 = mass::crypto::base64_encode(utf16le);
        cmdline = L"powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand " +
                  utf8_to_wide(b64);
    } else {
        static std::atomic<std::uint64_t> g_cmd_seq{0};
        const std::uint64_t seq = g_cmd_seq.fetch_add(1, std::memory_order_relaxed);
        const auto ticks = static_cast<std::uint64_t>(
            std::chrono::steady_clock::now().time_since_epoch().count());
        std::error_code tmp_ec;
        fs::path temp_dir = fs::temp_directory_path(tmp_ec);
        if (tmp_ec || temp_dir.empty()) {
            temp_dir = effective_cwd;
        }
        const std::wstring script_name =
            L"mass_shell_" + std::to_wstring(GetCurrentProcessId()) +
            L"_" + std::to_wstring(ticks) +
            L"_" + std::to_wstring(seq) + L".cmd";
        const fs::path script_path = temp_dir / script_name;
        script_guard.path = script_path;

        std::string body;
        body.reserve(command.size() + 48);
        body += "@echo off\r\nchcp 65001>nul\r\n";
        for (std::size_t i = 0; i < command.size(); ++i) {
            if (command[i] == '\r') {
                if (i + 1 < command.size() && command[i + 1] == '\n') {
                    ++i;
                }
                body += "\r\n";
            } else if (command[i] == '\n') {
                body += "\r\n";
            } else {
                body.push_back(command[i]);
            }
        }
        if (body.size() < 2 || body.compare(body.size() - 2, 2, "\r\n") != 0) {
            body += "\r\n";
        }

        {
            std::ofstream ofs(script_path, std::ios::binary | std::ios::trunc);
            if (!ofs.is_open()) {
                res.error = "Failed to create temporary command script";
                return res;
            }
            ofs.write(body.data(), static_cast<std::streamsize>(body.size()));
            ofs.flush();
            if (!ofs.good()) {
                res.error = "Failed to write temporary command script";
                return res;
            }
        }
        cmdline = L"cmd.exe /d /s /c \"\"" + script_path.native() + L"\"\"";
    }

    // Track entire process tree in a Job Object ONLY for timeout cleanup so
    // background/GUI processes spawned intentionally survive a normal exit=0.
    HANDLE hJob = CreateJobObjectW(nullptr, nullptr);

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE hStdoutR = nullptr, hStdoutW = nullptr;
    HANDLE hStderrR = nullptr, hStderrW = nullptr;
    if (!CreatePipe(&hStdoutR, &hStdoutW, &sa, 0) || !CreatePipe(&hStderrR, &hStderrW, &sa, 0)) {
        if (hStdoutR) CloseHandle(hStdoutR);
        if (hStdoutW) CloseHandle(hStdoutW);
        if (hStderrR) CloseHandle(hStderrR);
        if (hStderrW) CloseHandle(hStderrW);
        if (hJob) CloseHandle(hJob);
        res.error = "CreatePipe failed";
        return res;
    }

    SetHandleInformation(hStdoutR, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(hStderrR, HANDLE_FLAG_INHERIT, 0);

    HANDLE hNulIn = CreateFileW(
        L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdInput = (hNulIn != INVALID_HANDLE_VALUE) ? hNulIn : nullptr;
    si.hStdOutput = hStdoutW;
    si.hStdError = hStderrW;

    PROCESS_INFORMATION pi{};

    const BOOL created = CreateProcessW(
        nullptr,
        cmdline.data(),
        nullptr,
        nullptr,
        TRUE,
        CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
        nullptr,
        effective_cwd.c_str(),
        &si,
        &pi);

    CloseHandle(hStdoutW);
    CloseHandle(hStderrW);
    if (hNulIn != INVALID_HANDLE_VALUE) CloseHandle(hNulIn);

    if (!created) {
        const DWORD err_code = GetLastError();
        CloseHandle(hStdoutR);
        CloseHandle(hStderrR);
        if (hJob) CloseHandle(hJob);
        res.error = "CreateProcessW failed (error " + std::to_string(err_code) + ")";
        return res;
    }

    if (hJob) {
        AssignProcessToJobObject(hJob, pi.hProcess);
    }
    ResumeThread(pi.hThread);

    std::string raw_stdout;
    std::string raw_stderr;
    std::atomic<bool> out_done{false};
    std::atomic<bool> err_done{false};
    std::thread t_out([&]() {
        drain_win_pipe(hStdoutR, raw_stdout, kMaxCaptureBytes);
        out_done.store(true, std::memory_order_release);
    });
    std::thread t_err([&]() {
        drain_win_pipe(hStderrR, raw_stderr, kMaxCaptureBytes);
        err_done.store(true, std::memory_order_release);
    });

    const DWORD wait_rc = WaitForSingleObject(pi.hProcess, static_cast<DWORD>(timeout_sec) * 1000UL);
    if (wait_rc == WAIT_TIMEOUT) {
        res.timed_out = true;
        res.exit_code = 124;
        if (hJob) {
            TerminateJobObject(hJob, 124);
        } else {
            TerminateProcess(pi.hProcess, 124);
        }
        WaitForSingleObject(pi.hProcess, 2000);
    } else {
        DWORD proc_ec = 0;
        if (GetExitCodeProcess(pi.hProcess, &proc_ec)) {
            res.exit_code = static_cast<int>(proc_ec);
        } else {
            res.exit_code = -1;
        }
    }

    if (hJob) {
        CloseHandle(hJob);
    }

    for (int wait_i = 0; wait_i < 50; ++wait_i) {
        if (out_done.load(std::memory_order_acquire) && err_done.load(std::memory_order_acquire)) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    if (!out_done.load(std::memory_order_acquire) && t_out.joinable()) {
        CancelSynchronousIo(reinterpret_cast<HANDLE>(t_out.native_handle()));
    }
    if (!err_done.load(std::memory_order_acquire) && t_err.joinable()) {
        CancelSynchronousIo(reinterpret_cast<HANDLE>(t_err.native_handle()));
    }

    if (t_out.joinable()) t_out.join();
    if (t_err.joinable()) t_err.join();

    CloseHandle(hStdoutR);
    CloseHandle(hStderrR);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    auto normalize_win_output = [](const std::string& raw) -> std::string {
        if (raw.empty() || is_valid_utf8_text(raw)) return sanitize_utf8(raw);
        const UINT oem_cp = GetOEMCP();
        const int wlen = MultiByteToWideChar(oem_cp, 0, raw.data(), static_cast<int>(raw.size()), nullptr, 0);
        if (wlen > 0) {
            std::wstring wide(static_cast<std::size_t>(wlen), L'\0');
            MultiByteToWideChar(oem_cp, 0, raw.data(), static_cast<int>(raw.size()), wide.data(), wlen);
            return sanitize_utf8(wide_to_utf8(wide.data(), wlen));
        }
        return sanitize_utf8(raw);
    };

    res.stdout_text = normalize_win_output(raw_stdout);
    res.stderr_text = normalize_win_output(raw_stderr);
    res.ok = (!res.timed_out && res.exit_code == 0);
    if (res.timed_out) {
        res.error = "Command timed out after " + std::to_string(timeout_sec) + "s";
    }
    return res;
#else
    const std::size_t kMaxCaptureBytes = capture_cap;

    std::vector<std::string> allowlist;
    bool allow_interp = false;
    {
        std::lock_guard<std::mutex> lock(g_shell_allowlist_mu);
        allowlist = g_shell_allowlist;
        allow_interp = g_shell_allow_interpreters;
    }
    std::vector<std::string> direct_argv = explicit_direct_argv;
    if (!allowlist.empty()) {
        std::string parse_err;
        std::vector<std::string> checked_argv;
        if (!ShellSession::parse_allowlisted_argv(command, allowlist, checked_argv, parse_err, allow_interp) ||
            checked_argv.empty()) {
            res.error = parse_err.empty() ? "Command rejected by --shell-allowlist" : parse_err;
            return res;
        }
        direct_argv = std::move(checked_argv);
    }

    int out_pipe[2]{-1, -1};
    int err_pipe[2]{-1, -1};
    if (pipe(out_pipe) != 0 || pipe(err_pipe) != 0) {
        if (out_pipe[0] >= 0) close(out_pipe[0]);
        if (out_pipe[1] >= 0) close(out_pipe[1]);
        if (err_pipe[0] >= 0) close(err_pipe[0]);
        if (err_pipe[1] >= 0) close(err_pipe[1]);
        res.error = std::string("pipe() failed: ") + std::strerror(errno);
        return res;
    }

    const pid_t pid = fork();
    if (pid < 0) {
        close(out_pipe[0]);
        close(out_pipe[1]);
        close(err_pipe[0]);
        close(err_pipe[1]);
        res.error = std::string("fork() failed: ") + std::strerror(errno);
        return res;
    }

    if (pid == 0) {
        setpgid(0, 0);
        const int devnull = open("/dev/null", O_RDONLY);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            if (devnull > STDERR_FILENO) close(devnull);
        }
        dup2(out_pipe[1], STDOUT_FILENO);
        dup2(err_pipe[1], STDERR_FILENO);
        close(out_pipe[0]);
        close(out_pipe[1]);
        close(err_pipe[0]);
        close(err_pipe[1]);

        if (chdir(effective_cwd.c_str()) != 0) {
            _exit(126);
        }
        if (!direct_argv.empty()) {
            std::vector<char*> argv_ptrs;
            argv_ptrs.reserve(direct_argv.size() + 1);
            for (auto& a : direct_argv) argv_ptrs.push_back(a.data());
            argv_ptrs.push_back(nullptr);
            execvp(argv_ptrs[0], argv_ptrs.data());
            _exit(127);
        }
        execl("/bin/bash", "bash", "-c", command.c_str(), static_cast<char*>(nullptr));
        _exit(127);
    }

    setpgid(pid, pid);
    close(out_pipe[1]);
    close(err_pipe[1]);
    fcntl(out_pipe[0], F_SETFL, O_NONBLOCK);
    fcntl(err_pipe[0], F_SETFL, O_NONBLOCK);

    bool out_open = true;
    bool err_open = true;
    std::string raw_stdout;
    std::string raw_stderr;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(timeout_sec);

    auto drain_fd = [&](int fd, std::string& dst, bool& is_open) {
        std::array<char, 4096> buf{};
        for (;;) {
            const ssize_t n = read(fd, buf.data(), buf.size());
            if (n > 0) {
                if (dst.size() < kMaxCaptureBytes) {
                    const std::size_t avail = kMaxCaptureBytes - dst.size();
                    const std::size_t to_copy = std::min<std::size_t>(avail, static_cast<std::size_t>(n));
                    dst.append(buf.data(), to_copy);
                }
            } else if (n == 0) {
                is_open = false;
                break;
            } else {
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    break;
                }
                if (errno == EINTR) {
                    continue;
                }
                is_open = false;
                break;
            }
        }
    };

    while (out_open || err_open) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            res.timed_out = true;
            break;
        }
        const int remain_ms = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());

        std::array<pollfd, 2> fds{};
        nfds_t nfds = 0;
        if (out_open) {
            fds[nfds].fd = out_pipe[0];
            fds[nfds].events = POLLIN;
            ++nfds;
        }
        if (err_open) {
            fds[nfds].fd = err_pipe[0];
            fds[nfds].events = POLLIN;
            ++nfds;
        }
        const int prc = poll(fds.data(), nfds, std::max(1, remain_ms));
        if (prc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (prc == 0) {
            res.timed_out = true;
            break;
        }
        for (nfds_t i = 0; i < nfds; ++i) {
            if (fds[i].revents & (POLLIN | POLLHUP | POLLERR)) {
                if (fds[i].fd == out_pipe[0]) {
                    drain_fd(out_pipe[0], raw_stdout, out_open);
                } else if (fds[i].fd == err_pipe[0]) {
                    drain_fd(err_pipe[0], raw_stderr, err_open);
                }
            }
        }
    }

    if (res.timed_out) {
        kill(-pid, SIGKILL);
        kill(pid, SIGKILL);
    }

    close(out_pipe[0]);
    close(err_pipe[0]);

    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }

    if (res.timed_out) {
        res.exit_code = 124;
        res.error = "Command timed out after " + std::to_string(timeout_sec) + "s";
    } else if (WIFEXITED(status)) {
        res.exit_code = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        res.exit_code = 128 + WTERMSIG(status);
    } else {
        res.exit_code = -1;
    }

    res.stdout_text = sanitize_utf8(raw_stdout);
    res.stderr_text = sanitize_utf8(raw_stderr);
    res.ok = (!res.timed_out && res.exit_code == 0);
    return res;
#endif
}

TimedShellResult execute_timed_shell(
    const std::string& command,
    const std::string& cwd,
    int timeout_sec) {
    return execute_timed_shell_impl(command, cwd, timeout_sec, "");
}

void request_screen_watch_stop() {
    g_screen_watch_stop.store(true);
}

bool is_screen_watch_running() {
    return g_screen_watch_active.load();
}

} // namespace mass::node
