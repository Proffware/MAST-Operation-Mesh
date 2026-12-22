#ifdef _WIN32
#include <windows.h>
#include <objidl.h>
#include <gdiplus.h>
#endif

#include "mass/remote_desktop.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <mutex>
#include <regex>
#include <sstream>
#include <thread>

#ifndef _WIN32
#include <fcntl.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace mass::node {

namespace {

bool command_exists(const std::string& bin) {
    if (bin.empty()) return false;
#ifdef _WIN32
    char buf[MAX_PATH];
    return SearchPathA(nullptr, bin.c_str(), ".exe", MAX_PATH, buf, nullptr) != 0;
#else
    if (bin.find('/') != std::string::npos) {
        return access(bin.c_str(), X_OK) == 0;
    }
    const char* path_env = std::getenv("PATH");
    if (!path_env || !path_env[0]) path_env = "/usr/local/bin:/usr/bin:/bin";
    std::stringstream ss(path_env);
    std::string dir;
    while (std::getline(ss, dir, ':')) {
        if (dir.empty()) dir = ".";
        const std::string full = dir + "/" + bin;
        if (access(full.c_str(), X_OK) == 0) return true;
    }
    return false;
#endif
}

#ifdef _WIN32
bool run_win_quiet(const std::string& cmd_line_str) {
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE hNul = CreateFileA(
        "NUL", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
        &sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);

    STARTUPINFOA si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    if (hNul != INVALID_HANDLE_VALUE) {
        si.hStdInput = hNul;
        si.hStdOutput = hNul;
        si.hStdError = hNul;
    }

    PROCESS_INFORMATION pi{};
    std::string mutable_cmd = cmd_line_str;
    const BOOL ok = CreateProcessA(
        nullptr,
        mutable_cmd.data(),
        nullptr,
        nullptr,
        hNul != INVALID_HANDLE_VALUE ? TRUE : FALSE,
        CREATE_NO_WINDOW,
        nullptr,
        nullptr,
        &si,
        &pi);
    if (hNul != INVALID_HANDLE_VALUE) CloseHandle(hNul);
    if (!ok) return false;

    WaitForSingleObject(pi.hProcess, 10000);
    DWORD exit_code = 1;
    const BOOL got_code = GetExitCodeProcess(pi.hProcess, &exit_code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return got_code && exit_code == 0;
}
#else
bool run_exec_quiet(const std::vector<std::string>& args) {
    if (args.empty()) return false;
    std::vector<char*> argv;
    argv.reserve(args.size() + 1);
    for (const auto& s : args) argv.push_back(const_cast<char*>(s.c_str()));
    argv.push_back(nullptr);

    const pid_t pid = fork();
    if (pid == 0) {
        const int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO) close(devnull);
        }
        execvp(argv[0], argv.data());
        _exit(127);
    }
    if (pid < 0) return false;

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) return false;
    }
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

std::string sanitize_x11_display(const char* raw) {
    if (!raw || !raw[0]) return ":0.0";
    std::string s(raw);
    if (s.size() > 64 || s[0] == '-') return ":0.0";
    const bool valid = std::all_of(s.begin(), s.end(), [](unsigned char ch) {
        return std::isalnum(ch) || ch == ':' || ch == '.' || ch == '_' || ch == '-' || ch == '/';
    });
    if (!valid || s.find(':') == std::string::npos) return ":0.0";
    return s;
}
#endif

std::string detect_hw_h264_encoder() {
    static const std::string cached = []() -> std::string {
        if (!command_exists("ffmpeg")) return {};
        auto probe_enc = [](const char* enc_name) -> bool {
#ifdef _WIN32
            const std::string cmd =
                std::string("ffmpeg -hide_banner -loglevel error -f lavfi -i color=c=black:s=320x240:d=0.04 "
                            "-frames:v 1 -pix_fmt yuv420p -c:v ") + enc_name + " -f null -";
            return run_win_quiet(cmd);
#else
            return run_exec_quiet({
                "ffmpeg", "-hide_banner", "-loglevel", "error",
                "-f", "lavfi", "-i", "color=c=black:s=320x240:d=0.04",
                "-frames:v", "1", "-pix_fmt", "yuv420p",
                "-c:v", enc_name, "-f", "null", "-"
            });
#endif
        };
        for (const char* cand : {"h264_nvenc", "h264_amf", "h264_qsv"}) {
            if (probe_enc(cand)) return cand;
        }
        return {};
    }();
    return cached;
}

#ifdef _WIN32
struct GdiplusRuntime {
    ULONG_PTR token = 0;
    bool initialized = false;

    GdiplusRuntime() {
        Gdiplus::GdiplusStartupInput input;
        if (Gdiplus::GdiplusStartup(&token, &input, nullptr) == Gdiplus::Ok) {
            initialized = true;
        }
    }

    ~GdiplusRuntime() {
        if (initialized) {
            Gdiplus::GdiplusShutdown(token);
        }
    }
};

bool ensure_gdiplus() {
    static GdiplusRuntime runtime;
    return runtime.initialized;
}

bool get_encoder_clsid(const wchar_t* mime_type, CLSID* out_clsid) {
    UINT num = 0;
    UINT size = 0;
    if (Gdiplus::GetImageEncodersSize(&num, &size) != Gdiplus::Ok || size == 0) {
        return false;
    }
    std::vector<uint8_t> buf(size);
    auto* codecs = reinterpret_cast<Gdiplus::ImageCodecInfo*>(buf.data());
    if (Gdiplus::GetImageEncoders(num, size, codecs) != Gdiplus::Ok) {
        return false;
    }
    for (UINT i = 0; i < num; ++i) {
        if (codecs[i].MimeType && std::wcscmp(codecs[i].MimeType, mime_type) == 0) {
            *out_clsid = codecs[i].Clsid;
            return true;
        }
    }
    return false;
}

bool spawn_pipe_process(
    const std::string& cmd_line_str,
    PROCESS_INFORMATION& out_pi,
    HANDLE& out_read_pipe) {
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE hRead = nullptr;
    HANDLE hWrite = nullptr;
    if (!CreatePipe(&hRead, &hWrite, &sa, 0)) return false;
    SetHandleInformation(hRead, HANDLE_FLAG_INHERIT, 0);

    HANDLE hNul = CreateFileA(
        "NUL", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
        &sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);

    STARTUPINFOA si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = hWrite;
    si.hStdError  = (hNul != INVALID_HANDLE_VALUE) ? hNul : hWrite;
    si.hStdInput  = (hNul != INVALID_HANDLE_VALUE) ? hNul : GetStdHandle(STD_INPUT_HANDLE);

    std::string mutable_cmd = cmd_line_str;
    const BOOL ok = CreateProcessA(
        nullptr,
        mutable_cmd.data(),
        nullptr,
        nullptr,
        TRUE,
        CREATE_NO_WINDOW,
        nullptr,
        nullptr,
        &si,
        &out_pi);

    CloseHandle(hWrite);
    if (hNul != INVALID_HANDLE_VALUE) CloseHandle(hNul);

    if (!ok) {
        CloseHandle(hRead);
        return false;
    }
    out_read_pipe = hRead;
    return true;
}

void send_mouse_abs(int abs_x, int abs_y, DWORD flags, DWORD mouse_data = 0) {
    INPUT in{};
    in.type = INPUT_MOUSE;
    in.mi.dx = abs_x;
    in.mi.dy = abs_y;
    in.mi.mouseData = mouse_data;
    in.mi.dwFlags = flags;
    SendInput(1, &in, sizeof(INPUT));
}

void send_vk(WORD vk, bool key_up = false) {
    INPUT in{};
    in.type = INPUT_KEYBOARD;
    in.ki.wVk = vk;
    in.ki.dwFlags = key_up ? KEYEVENTF_KEYUP : 0;
    SendInput(1, &in, sizeof(INPUT));
}

void send_vk_tap(WORD vk) {
    send_vk(vk, false);
    send_vk(vk, true);
}

void send_unicode_text(const std::string& utf8) {
    if (utf8.empty()) return;
    const int wlen = MultiByteToWideChar(
        CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    if (wlen <= 0) return;
    std::wstring wide(static_cast<std::size_t>(wlen), L'\0');
    MultiByteToWideChar(
        CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), wide.data(), wlen);

    std::vector<INPUT> inputs;
    inputs.reserve(wide.size() * 2);
    for (wchar_t ch : wide) {
        INPUT down{};
        down.type = INPUT_KEYBOARD;
        down.ki.wScan = static_cast<WORD>(ch);
        down.ki.dwFlags = KEYEVENTF_UNICODE;
        inputs.push_back(down);

        INPUT up = down;
        up.ki.dwFlags = KEYEVENTF_UNICODE | KEYEVENTF_KEYUP;
        inputs.push_back(up);
    }
    if (!inputs.empty()) {
        SendInput(static_cast<UINT>(inputs.size()), inputs.data(), sizeof(INPUT));
    }
}
#else
bool is_wayland_session() {
    static const bool wl = []() {
        const char* v = std::getenv("WAYLAND_DISPLAY");
        return v != nullptr && v[0] != '\0';
    }();
    return wl;
}

std::string run_capture_stdout(const std::vector<std::string>& args) {
    if (args.empty()) return {};
    int pipefd[2] = {-1, -1};
    if (pipe(pipefd) != 0) return {};

    std::vector<char*> argv;
    argv.reserve(args.size() + 1);
    for (const auto& s : args) argv.push_back(const_cast<char*>(s.c_str()));
    argv.push_back(nullptr);

    const pid_t pid = fork();
    if (pid == 0) {
        dup2(pipefd[1], STDOUT_FILENO);
        close(pipefd[0]);
        close(pipefd[1]);
        const int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO) close(devnull);
        }
        execvp(argv[0], argv.data());
        _exit(127);
    }

    close(pipefd[1]);
    if (pid < 0) {
        close(pipefd[0]);
        return {};
    }

    std::string out;
    std::array<char, 512> buf{};
    while (true) {
        const ssize_t n = read(pipefd[0], buf.data(), buf.size());
        if (n <= 0) break;
        out.append(buf.data(), static_cast<std::size_t>(n));
    }
    close(pipefd[0]);

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) break;
    }
    return out;
}

class PersistentXdotool {
public:
    bool send_line(const std::string& line) {
        std::lock_guard<std::mutex> lock(mu_);
        if (!pipe_ && !start_locked()) return false;
        const std::string payload = line + "\n";
        if (fwrite(payload.data(), 1, payload.size(), pipe_) != payload.size() ||
            fflush(pipe_) != 0) {
            stop_locked();
            if (!start_locked()) return false;
            return fwrite(payload.data(), 1, payload.size(), pipe_) == payload.size() &&
                   fflush(pipe_) == 0;
        }
        return true;
    }

    ~PersistentXdotool() {
        stop_locked();
    }

private:
    bool start_locked() {
        int pipefd[2] = {-1, -1};
        if (pipe(pipefd) != 0) return false;
        const pid_t pid = fork();
        if (pid == 0) {
            dup2(pipefd[0], STDIN_FILENO);
            close(pipefd[0]);
            close(pipefd[1]);
            const int devnull = open("/dev/null", O_WRONLY);
            if (devnull >= 0) {
                dup2(devnull, STDOUT_FILENO);
                dup2(devnull, STDERR_FILENO);
                if (devnull > STDERR_FILENO) close(devnull);
            }
            char arg0[] = "xdotool";
            char arg1[] = "-";
            char* argv[] = {arg0, arg1, nullptr};
            execvp("xdotool", argv);
            _exit(127);
        }
        close(pipefd[0]);
        if (pid < 0) {
            close(pipefd[1]);
            return false;
        }
        FILE* f = fdopen(pipefd[1], "w");
        if (!f) {
            close(pipefd[1]);
            kill(pid, SIGTERM);
            int status = 0;
            waitpid(pid, &status, 0);
            return false;
        }
        setvbuf(f, nullptr, _IONBF, 0);
        pipe_ = f;
        pid_ = pid;
        return true;
    }

    void stop_locked() {
        if (pipe_) {
            fclose(pipe_);
            pipe_ = nullptr;
        }
        if (pid_ > 0) {
            int status = 0;
            waitpid(pid_, &status, 0);
            pid_ = -1;
        }
    }

    std::mutex mu_;
    FILE* pipe_ = nullptr;
    pid_t pid_ = -1;
};

PersistentXdotool& xdotool_pipe() {
    static PersistentXdotool instance;
    return instance;
}
#endif

} // namespace

std::pair<int, int> map_normalized_coords(double x_norm, double y_norm, int screen_w, int screen_h) {
    const double cx = std::clamp(x_norm, 0.0, 1.0);
    const double cy = std::clamp(y_norm, 0.0, 1.0);
    const int x = static_cast<int>(std::lround(cx * static_cast<double>(std::max(1, screen_w - 1))));
    const int y = static_cast<int>(std::lround(cy * static_cast<double>(std::max(1, screen_h - 1))));
    return {x, y};
}

#ifdef _WIN32
BOOL CALLBACK enum_monitors_proc(HMONITOR hMon, HDC, LPRECT, LPARAM lparam) {
    auto* list = reinterpret_cast<std::vector<MonitorInfo>*>(lparam);
    MONITORINFOEXW mi{};
    mi.cbSize = sizeof(mi);
    if (GetMonitorInfoW(hMon, &mi)) {
        const int w = static_cast<int>(mi.rcMonitor.right - mi.rcMonitor.left);
        const int h = static_cast<int>(mi.rcMonitor.bottom - mi.rcMonitor.top);
        if (w > 0 && h > 0) {
            MonitorInfo m;
            m.x = static_cast<int>(mi.rcMonitor.left);
            m.y = static_cast<int>(mi.rcMonitor.top);
            m.width = w;
            m.height = h;
            m.primary = (mi.dwFlags & MONITORINFOF_PRIMARY) != 0;
            list->push_back(std::move(m));
        }
    }
    return TRUE;
}
#endif

std::vector<MonitorInfo> list_monitors() {
    static std::mutex mon_mu;
    static std::vector<MonitorInfo> cached;
    static auto last_check = std::chrono::steady_clock::time_point{};

    std::lock_guard<std::mutex> lock(mon_mu);
    const auto now = std::chrono::steady_clock::now();
    if (!cached.empty() && (now - last_check) < std::chrono::seconds(10)) {
        return cached;
    }

    std::vector<MonitorInfo> out;
#ifdef _WIN32
    EnumDisplayMonitors(nullptr, nullptr, enum_monitors_proc, reinterpret_cast<LPARAM>(&out));
    std::stable_sort(out.begin(), out.end(), [](const MonitorInfo& a, const MonitorInfo& b) {
        if (a.primary != b.primary) return a.primary;
        if (a.x != b.x) return a.x < b.x;
        return a.y < b.y;
    });
    for (std::size_t i = 0; i < out.size(); ++i) {
        out[i].index = static_cast<int>(i);
        out[i].name = "Display " + std::to_string(i + 1) + (out[i].primary ? " (Primary)" : "");
    }
    if (out.empty()) {
        const int w = GetSystemMetrics(SM_CXSCREEN);
        const int h = GetSystemMetrics(SM_CYSCREEN);
        out.push_back(MonitorInfo{0, "Display 1 (Primary)", 0, 0, w > 0 ? w : 1920, h > 0 ? h : 1080, true});
    }
#else
    const std::string xr = run_capture_stdout({"xrandr", "--current"});
    std::istringstream iss(xr);
    std::string line;
    static const std::regex geom_re(R"((\S+)\s+connected\s+.*?(\d{3,5})x(\d{3,5})\+(-?\d+)\+(-?\d+))");
    while (std::getline(iss, line)) {
        if (line.find(" connected") == std::string::npos) continue;
        std::smatch m;
        if (std::regex_search(line, m, geom_re)) {
            MonitorInfo mi;
            mi.name = m[1].str();
            mi.width = std::stoi(m[2].str());
            mi.height = std::stoi(m[3].str());
            mi.x = std::stoi(m[4].str());
            mi.y = std::stoi(m[5].str());
            mi.primary = (line.find(" primary ") != std::string::npos);
            if (mi.primary) mi.name += " (Primary)";
            if (mi.width > 0 && mi.height > 0) out.push_back(std::move(mi));
        }
    }
    std::stable_sort(out.begin(), out.end(), [](const MonitorInfo& a, const MonitorInfo& b) {
        if (a.primary != b.primary) return a.primary;
        return a.x < b.x;
    });
    for (std::size_t i = 0; i < out.size(); ++i) {
        out[i].index = static_cast<int>(i);
    }
    if (out.empty()) {
        const auto [w, h] = detect_screen_resolution();
        out.push_back(MonitorInfo{0, "Display 1 (Primary)", 0, 0, w, h, true});
    }
#endif
    cached = out;
    last_check = now;
    return cached;
}

namespace {
MonitorInfo resolve_monitor(int monitor_index) {
    const auto mons = list_monitors();
    if (mons.empty()) return MonitorInfo{};
    const int idx = std::clamp(monitor_index, 0, static_cast<int>(mons.size()) - 1);
    return mons[static_cast<std::size_t>(idx)];
}
} // namespace

std::pair<int, int> detect_screen_resolution() {
    static std::mutex res_mu;
    static std::pair<int, int> cached{0, 0};
    static auto last_check = std::chrono::steady_clock::time_point{};

    std::lock_guard<std::mutex> lock(res_mu);
    const auto now = std::chrono::steady_clock::now();
    if (cached.first > 0 && (now - last_check) < std::chrono::seconds(30)) {
        return cached;
    }

#ifdef _WIN32
    const int w = GetSystemMetrics(SM_CXSCREEN);
    const int h = GetSystemMetrics(SM_CYSCREEN);
    cached = (w > 0 && h > 0) ? std::pair<int, int>{w, h} : std::pair<int, int>{1920, 1080};
    last_check = now;
    return cached;
#else
    const std::string xrandr_out = run_capture_stdout({"xrandr", "--current"});
    static const std::regex res_re(R"((\d{3,5})x(\d{3,5}))");
    {
        std::istringstream iss(xrandr_out);
        std::string line;
        std::smatch m;
        while (std::getline(iss, line)) {
            if (line.find('*') != std::string::npos && std::regex_search(line, m, res_re)) {
                cached = {std::stoi(m[1].str()), std::stoi(m[2].str())};
                last_check = now;
                return cached;
            }
        }
    }

    const std::string wlr_out = run_capture_stdout({"wlr-randr"});
    {
        std::istringstream iss(wlr_out);
        std::string line;
        std::smatch m;
        while (std::getline(iss, line)) {
            if (line.find("current") != std::string::npos && std::regex_search(line, m, res_re)) {
                cached = {std::stoi(m[1].str()), std::stoi(m[2].str())};
                last_check = now;
                return cached;
            }
        }
    }

    cached = {1920, 1080};
    last_check = now;
    return cached;
#endif
}

std::vector<std::vector<uint8_t>> extract_jpeg_frames_from_buffer(std::vector<uint8_t>& buffer) {
    std::vector<std::vector<uint8_t>> frames;
    std::size_t pos = 0;

    while (pos + 3 < buffer.size()) {
        std::size_t soi = std::string::npos;
        for (std::size_t i = pos; i + 1 < buffer.size(); ++i) {
            if (buffer[i] == 0xFF && buffer[i + 1] == 0xD8) {
                soi = i;
                break;
            }
        }
        if (soi == std::string::npos) {
            if (!buffer.empty() && buffer.back() == 0xFF) {
                buffer.assign({0xFF});
            } else {
                buffer.clear();
            }
            return frames;
        }

        std::size_t eoi = std::string::npos;
        for (std::size_t i = soi + 2; i + 1 < buffer.size(); ++i) {
            if (buffer[i] == 0xFF && buffer[i + 1] == 0xD9) {
                eoi = i + 2;
                break;
            }
        }
        if (eoi == std::string::npos) {
            if (soi > 0) {
                buffer.erase(buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>(soi));
            }
            return frames;
        }

        frames.emplace_back(
            buffer.begin() + static_cast<std::ptrdiff_t>(soi),
            buffer.begin() + static_cast<std::ptrdiff_t>(eoi));
        pos = eoi;
    }

    if (pos > 0) {
        buffer.erase(buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>(pos));
    }
    return frames;
}

DesktopFrame capture_desktop_jpeg(int quality, int monitor_index) {
    DesktopFrame frame;
    const int q = std::clamp(quality, 10, 100);
    const MonitorInfo mon = resolve_monitor(monitor_index);
    const int w = mon.width;
    const int h = mon.height;
    frame.width = w;
    frame.height = h;

#ifdef _WIN32
    if (!ensure_gdiplus()) {
        frame.error = "GdiplusStartup failed";
        return frame;
    }

    CLSID jpeg_clsid{};
    if (!get_encoder_clsid(L"image/jpeg", &jpeg_clsid)) {
        frame.error = "JPEG encoder not available";
        return frame;
    }

    HDC hScreen = GetDC(nullptr);
    if (!hScreen) {
        frame.error = "GetDC failed";
        return frame;
    }
    HDC hMem = CreateCompatibleDC(hScreen);
    HBITMAP hBmp = CreateCompatibleBitmap(hScreen, w, h);
    if (!hMem || !hBmp) {
        if (hBmp) DeleteObject(hBmp);
        if (hMem) DeleteDC(hMem);
        ReleaseDC(nullptr, hScreen);
        frame.error = "Failed to allocate GDI bitmap";
        return frame;
    }

    HGDIOBJ old_obj = SelectObject(hMem, hBmp);
    BOOL blt_ok = BitBlt(hMem, 0, 0, w, h, hScreen, mon.x, mon.y, SRCCOPY | CAPTUREBLT);
    DWORD blt_err = blt_ok ? 0 : GetLastError();
    if (!blt_ok) {
        blt_ok = BitBlt(hMem, 0, 0, w, h, hScreen, mon.x, mon.y, SRCCOPY);
        if (!blt_ok) blt_err = GetLastError();
    }
    if (blt_ok) {
        CURSORINFO ci{};
        ci.cbSize = sizeof(ci);
        if (GetCursorInfo(&ci) && (ci.flags & CURSOR_SHOWING) && ci.hCursor) {
            ICONINFO ii{};
            int hot_x = 0, hot_y = 0;
            if (GetIconInfo(ci.hCursor, &ii)) {
                hot_x = static_cast<int>(ii.xHotspot);
                hot_y = static_cast<int>(ii.yHotspot);
                if (ii.hbmMask) DeleteObject(ii.hbmMask);
                if (ii.hbmColor) DeleteObject(ii.hbmColor);
            }
            const int cx = static_cast<int>(ci.ptScreenPos.x) - mon.x - hot_x;
            const int cy = static_cast<int>(ci.ptScreenPos.y) - mon.y - hot_y;
            if (cx >= -64 && cy >= -64 && cx < w + 64 && cy < h + 64) {
                DrawIconEx(hMem, cx, cy, ci.hCursor, 0, 0, 0, nullptr, DI_NORMAL);
            }
        }
    }
    SelectObject(hMem, old_obj);
    DeleteDC(hMem);
    ReleaseDC(nullptr, hScreen);

    if (!blt_ok) {
        DeleteObject(hBmp);
        frame.error = "BitBlt desktop capture failed (Win32 error " + std::to_string(blt_err) + ")";
        return frame;
    }

    IStream* stream = nullptr;
    if (CreateStreamOnHGlobal(nullptr, TRUE, &stream) != S_OK || !stream) {
        DeleteObject(hBmp);
        frame.error = "CreateStreamOnHGlobal failed";
        return frame;
    }

    {
        std::unique_ptr<Gdiplus::Bitmap> bmp(Gdiplus::Bitmap::FromHBITMAP(hBmp, nullptr));
        if (!bmp || bmp->GetLastStatus() != Gdiplus::Ok) {
            stream->Release();
            DeleteObject(hBmp);
            frame.error = "Gdiplus::Bitmap::FromHBITMAP failed";
            return frame;
        }

        ULONG qual = static_cast<ULONG>(q);
        Gdiplus::EncoderParameters params{};
        params.Count = 1;
        params.Parameter[0].Guid = Gdiplus::EncoderQuality;
        params.Parameter[0].Type = Gdiplus::EncoderParameterValueTypeLong;
        params.Parameter[0].NumberOfValues = 1;
        params.Parameter[0].Value = &qual;

        if (bmp->Save(stream, &jpeg_clsid, &params) != Gdiplus::Ok) {
            stream->Release();
            DeleteObject(hBmp);
            frame.error = "JPEG encode failed";
            return frame;
        }
    }
    DeleteObject(hBmp);

    STATSTG st{};
    SIZE_T exact_sz = 0;
    if (stream->Stat(&st, STATFLAG_NONAME) == S_OK && st.cbSize.QuadPart > 0) {
        exact_sz = static_cast<SIZE_T>(st.cbSize.QuadPart);
    }
    HGLOBAL hMemGlobal = nullptr;
    if (GetHGlobalFromStream(stream, &hMemGlobal) == S_OK && hMemGlobal) {
        const SIZE_T alloc_sz = GlobalSize(hMemGlobal);
        const SIZE_T sz = (exact_sz > 0 && exact_sz <= alloc_sz) ? exact_sz : alloc_sz;
        if (sz > 0) {
            if (void* ptr = GlobalLock(hMemGlobal)) {
                const auto* bytes = static_cast<const uint8_t*>(ptr);
                frame.jpeg_bytes.assign(bytes, bytes + sz);
                GlobalUnlock(hMemGlobal);
            }
        }
    }
    stream->Release();

    frame.ok = !frame.jpeg_bytes.empty();
    if (!frame.ok) frame.error = "Captured JPEG frame was empty";
    return frame;
#else
    static std::atomic<std::uint64_t> linux_frame_seq{0};
    const auto tmp_path = std::filesystem::temp_directory_path() /
                          ("mass_frame_" + std::to_string(getpid()) + "_" +
                           std::to_string(linux_frame_seq.fetch_add(1, std::memory_order_relaxed)) + ".jpg");
    std::error_code ec;
    std::filesystem::remove(tmp_path, ec);

    std::vector<std::string> capture_args;
    if (is_wayland_session() && command_exists("grim")) {
        capture_args = {"grim", "-t", "jpeg", "-q", std::to_string(q), tmp_path.string()};
    } else if (command_exists("ffmpeg")) {
        const std::string display = sanitize_x11_display(std::getenv("DISPLAY"));
        const int qv = std::clamp(31 - (q * 29 / 100), 2, 31);
        capture_args = {
            "ffmpeg", "-y", "-loglevel", "quiet",
            "-f", "x11grab",
            "-video_size", std::to_string(w) + "x" + std::to_string(h),
            "-i", display + "+" + std::to_string(mon.x) + "," + std::to_string(mon.y),
            "-frames:v", "1",
            "-q:v", std::to_string(qv),
            tmp_path.string()
        };
    } else if (command_exists("scrot")) {
        capture_args = {"scrot", "-q", std::to_string(q), "-o", tmp_path.string()};
    } else {
        frame.error = "No supported screen capture tool found (install ffmpeg, grim, or scrot)";
        return frame;
    }

    if (!run_exec_quiet(capture_args) || !std::filesystem::exists(tmp_path, ec)) {
        frame.error = "Screen capture command failed (check DISPLAY / WAYLAND_DISPLAY)";
        return frame;
    }

    std::ifstream ifs(tmp_path, std::ios::binary);
    if (!ifs.is_open()) {
        frame.error = "Failed to read captured JPEG frame";
        return frame;
    }
    frame.jpeg_bytes.assign(std::istreambuf_iterator<char>(ifs), std::istreambuf_iterator<char>());
    std::filesystem::remove(tmp_path, ec);

    frame.ok = !frame.jpeg_bytes.empty();
    if (!frame.ok) frame.error = "Captured JPEG frame was empty";
    return frame;
#endif
}

bool is_h264_stream_available() {
#ifdef _WIN32
    return command_exists("ffmpeg");
#else
    return !is_wayland_session() && command_exists("ffmpeg");
#endif
}

void stream_desktop_h264(
    int fps,
    int bitrate_kbps,
    int max_width,
    const std::function<bool(const uint8_t*, std::size_t)>& on_chunk,
    int monitor_index) {
    const int target_fps = std::clamp(fps, 15, 60);
    const int kbps = std::clamp(bitrate_kbps, 1000, 60000);
    const MonitorInfo mon = resolve_monitor(monitor_index);
    const int w = mon.width;
    const int h = mon.height;

#ifdef _WIN32
    if (!command_exists("ffmpeg")) return;
    const std::string scale_filter = (max_width > 0 && w > max_width)
        ? ("scale=" + std::to_string(max_width) + ":-2:flags=lanczos,scale=trunc(iw/2)*2:trunc(ih/2)*2,format=yuv420p")
        : "scale=trunc(iw/2)*2:trunc(ih/2)*2,format=yuv420p";
    const int maxrate_kbps = kbps + kbps / 3;

    auto run_win_encoder = [&](const std::string& codec_args) -> std::pair<bool, bool> {
        const std::string cmd =
            "ffmpeg -loglevel error -fflags nobuffer -flags low_delay -probesize 32 "
            "-f gdigrab -framerate " + std::to_string(target_fps) +
            " -offset_x " + std::to_string(mon.x) + " -offset_y " + std::to_string(mon.y) +
            " -video_size " + std::to_string(w) + "x" + std::to_string(h) + " -i desktop "
            "-vf " + scale_filter + " " + codec_args +
            " -color_range tv -colorspace bt709 -color_primaries bt709 -color_trc bt709"
            " -g " + std::to_string(target_fps) +
            " -keyint_min " + std::to_string(target_fps) +
            " -b:v " + std::to_string(kbps) + "k -maxrate " + std::to_string(maxrate_kbps) +
            "k -bufsize " + std::to_string(kbps) + "k -f h264 pipe:1";

        PROCESS_INFORMATION pi{};
        HANDLE hRead = nullptr;
        if (!spawn_pipe_process(cmd, pi, hRead)) return {false, false};

        std::array<uint8_t, 65536> chunk{};
        DWORD n = 0;
        bool produced = false;
        bool aborted = false;
        while (ReadFile(hRead, chunk.data(), static_cast<DWORD>(chunk.size()), &n, nullptr) && n > 0) {
            produced = true;
            if (!on_chunk(chunk.data(), static_cast<std::size_t>(n))) {
                aborted = true;
                break;
            }
        }

        CloseHandle(hRead);
        TerminateProcess(pi.hProcess, 0);
        WaitForSingleObject(pi.hProcess, 2000);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        if (!produced && !aborted) {
            std::cerr << "[MASS Node] ffmpeg H.264 stream produced 0 bytes (" << w << "x" << h
                      << ", offset=" << mon.x << "," << mon.y << ")\n";
        }
        return {produced, aborted};
    };

    const std::string hw_enc = detect_hw_h264_encoder();
    if (!hw_enc.empty()) {
        std::string hw_args;
        if (hw_enc == "h264_nvenc") {
            hw_args = "-c:v h264_nvenc -preset p1 -tune ull -zerolatency 1 -bf 0 -profile:v high -rc cbr -forced-idr 1 -aud 1 -pix_fmt yuv420p";
        } else if (hw_enc == "h264_amf") {
            hw_args = "-c:v h264_amf -usage ultralowlatency -quality speed -bf 0 -profile:v main -pix_fmt yuv420p -bsf:v h264_metadata=aud=insert";
        } else {
            hw_args = "-c:v h264_qsv -preset veryfast -bf 0 -profile:v main -pix_fmt yuv420p -bsf:v h264_metadata=aud=insert";
        }
        const auto [produced, aborted] = run_win_encoder(hw_args);
        if (produced || aborted) return;
    }

    run_win_encoder("-c:v libx264 -preset ultrafast -tune zerolatency -bf 0 -profile:v high -x264-params sliced-threads=0:slices=1:repeat-headers=1:aud=1 -pix_fmt yuv420p");
#else
    if (is_wayland_session() || !command_exists("ffmpeg")) return;

    const std::string display_base = sanitize_x11_display(std::getenv("DISPLAY"));
    const std::string display = display_base + "+" + std::to_string(mon.x) + "," + std::to_string(mon.y);
    const std::string size_arg = std::to_string(w) + "x" + std::to_string(h);
    const std::string fps_arg = std::to_string(target_fps);
    const std::string gop_arg = std::to_string(target_fps);
    const std::string bv_arg = std::to_string(kbps) + "k";
    const std::string maxrate_arg = std::to_string(kbps + kbps / 3) + "k";
    const std::string bufsize_arg = std::to_string(kbps) + "k";
    const std::string scale_filter = (max_width > 0 && w > max_width)
        ? ("scale=" + std::to_string(max_width) + ":-2:flags=lanczos,scale=trunc(iw/2)*2:trunc(ih/2)*2,format=yuv420p")
        : "scale=trunc(iw/2)*2:trunc(ih/2)*2,format=yuv420p";

    auto run_linux_encoder = [&](const std::vector<const char*>& codec_args) -> std::pair<bool, bool> {
        int pipefd[2] = {-1, -1};
        if (pipe(pipefd) != 0) return {false, false};

        const pid_t pid = fork();
        if (pid == 0) {
            dup2(pipefd[1], STDOUT_FILENO);
            close(pipefd[0]);
            close(pipefd[1]);
            std::vector<const char*> args = {
                "ffmpeg", "-loglevel", "error", "-fflags", "nobuffer", "-flags", "low_delay",
                "-probesize", "32", "-f", "x11grab", "-framerate", fps_arg.c_str(),
                "-video_size", size_arg.c_str(), "-i", display.c_str(),
                "-vf", scale_filter.c_str()
            };
            args.insert(args.end(), codec_args.begin(), codec_args.end());
            args.insert(args.end(), {
                "-color_range", "tv", "-colorspace", "bt709",
                "-color_primaries", "bt709", "-color_trc", "bt709",
                "-g", gop_arg.c_str(), "-keyint_min", gop_arg.c_str(),
                "-b:v", bv_arg.c_str(), "-maxrate", maxrate_arg.c_str(),
                "-bufsize", bufsize_arg.c_str(), "-f", "h264", "pipe:1", nullptr
            });
            execvp("ffmpeg", const_cast<char* const*>(args.data()));
            _exit(127);
        }

        close(pipefd[1]);
        if (pid < 0) {
            close(pipefd[0]);
            return {false, false};
        }

        std::array<uint8_t, 65536> chunk{};
        bool produced = false;
        bool aborted = false;
        while (true) {
            const ssize_t n = read(pipefd[0], chunk.data(), chunk.size());
            if (n <= 0) break;
            produced = true;
            if (!on_chunk(chunk.data(), static_cast<std::size_t>(n))) {
                aborted = true;
                break;
            }
        }

        close(pipefd[0]);
        kill(pid, SIGTERM);
        int status = 0;
        waitpid(pid, &status, 0);
        return {produced, aborted};
    };

    const std::string hw_enc = detect_hw_h264_encoder();
    if (!hw_enc.empty()) {
        std::vector<const char*> hw_args;
        if (hw_enc == "h264_nvenc") {
            hw_args = {"-c:v", "h264_nvenc", "-preset", "p1", "-tune", "ull", "-zerolatency", "1", "-bf", "0", "-profile:v", "high", "-rc", "cbr", "-forced-idr", "1", "-aud", "1", "-pix_fmt", "yuv420p"};
        } else if (hw_enc == "h264_amf") {
            hw_args = {"-c:v", "h264_amf", "-usage", "ultralowlatency", "-quality", "speed", "-bf", "0", "-profile:v", "main", "-pix_fmt", "yuv420p", "-bsf:v", "h264_metadata=aud=insert"};
        } else {
            hw_args = {"-c:v", "h264_qsv", "-preset", "veryfast", "-bf", "0", "-profile:v", "main", "-pix_fmt", "yuv420p", "-bsf:v", "h264_metadata=aud=insert"};
        }
        const auto [produced, aborted] = run_linux_encoder(hw_args);
        if (produced || aborted) return;
    }

    run_linux_encoder({"-c:v", "libx264", "-preset", "ultrafast", "-tune", "zerolatency", "-bf", "0", "-profile:v", "high", "-x264-params", "sliced-threads=0:slices=1:repeat-headers=1:aud=1", "-pix_fmt", "yuv420p"});
#endif
}

void stream_desktop_mjpeg(
    int fps,
    int quality,
    int max_width,
    const std::function<bool(const std::vector<uint8_t>&)>& on_frame,
    int monitor_index) {
    const int target_fps = std::clamp(fps, 1, 60);
    const int q = std::clamp(quality, 10, 100);
    const int qv = std::clamp(31 - (q * 29 / 100), 2, 31);
    const MonitorInfo mon = resolve_monitor(monitor_index);
    const int w = mon.width;
    const int h = mon.height;

#ifdef _WIN32
    if (command_exists("ffmpeg")) {
        const std::string scale_filter = (max_width > 0 && w > max_width)
            ? ("scale=" + std::to_string(max_width) + ":-2:flags=lanczos,scale=trunc(iw/2)*2:trunc(ih/2)*2")
            : "scale=trunc(iw/2)*2:trunc(ih/2)*2";
        const std::string cmd =
            "ffmpeg -loglevel error -fflags nobuffer -flags low_delay -probesize 32 "
            "-f gdigrab -framerate " + std::to_string(target_fps) +
            " -offset_x " + std::to_string(mon.x) + " -offset_y " + std::to_string(mon.y) +
            " -video_size " + std::to_string(w) + "x" + std::to_string(h) + " -i desktop "
            "-vf " + scale_filter + " -f mjpeg -q:v " + std::to_string(qv) + " pipe:1";

        PROCESS_INFORMATION pi{};
        HANDLE hRead = nullptr;
        if (spawn_pipe_process(cmd, pi, hRead)) {
            std::vector<uint8_t> accum;
            accum.reserve(512 * 1024);
            std::array<uint8_t, 65536> chunk{};
            DWORD n = 0;
            bool emitted_any = false;
            bool aborted = false;
            while (ReadFile(hRead, chunk.data(), static_cast<DWORD>(chunk.size()), &n, nullptr) && n > 0) {
                accum.insert(accum.end(), chunk.begin(), chunk.begin() + n);
                auto frames = extract_jpeg_frames_from_buffer(accum);
                if (!frames.empty()) {
                    emitted_any = true;
                    if (!on_frame(frames.back())) {
                        aborted = true;
                        break;
                    }
                }
                if (accum.size() > 8 * 1024 * 1024) {
                    accum.clear();
                }
            }
            CloseHandle(hRead);
            TerminateProcess(pi.hProcess, 0);
            WaitForSingleObject(pi.hProcess, 2000);
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
            if (emitted_any || aborted) return;
            std::cerr << "[MASS Node] ffmpeg MJPEG stream produced 0 frames; falling back to GDI+\n";
        }
    }

    const auto frame_period = std::chrono::milliseconds(1000 / target_fps);
    while (true) {
        const auto t0 = std::chrono::steady_clock::now();
        const auto f = capture_desktop_jpeg(q, monitor_index);
        if (!f.ok || !on_frame(f.jpeg_bytes)) {
            break;
        }
        const auto elapsed = std::chrono::steady_clock::now() - t0;
        if (elapsed < frame_period) {
            std::this_thread::sleep_for(frame_period - elapsed);
        }
    }
#else
    if (!is_wayland_session() && command_exists("ffmpeg")) {
        const std::string display_base = sanitize_x11_display(std::getenv("DISPLAY"));
        const std::string display = display_base + "+" + std::to_string(mon.x) + "," + std::to_string(mon.y);
        const std::string size_arg = std::to_string(w) + "x" + std::to_string(h);
        const std::string fps_arg = std::to_string(target_fps);
        const std::string qv_arg = std::to_string(qv);
        const std::string scale_filter = (max_width > 0 && w > max_width)
            ? ("scale=" + std::to_string(max_width) + ":-2:flags=lanczos")
            : "null";

        int pipefd[2] = {-1, -1};
        if (pipe(pipefd) != 0) return;

        const pid_t pid = fork();
        if (pid == 0) {
            dup2(pipefd[1], STDOUT_FILENO);
            close(pipefd[0]);
            close(pipefd[1]);
            execlp("ffmpeg", "ffmpeg",
                   "-loglevel", "quiet",
                   "-fflags", "nobuffer",
                   "-flags", "low_delay",
                   "-probesize", "32",
                   "-f", "x11grab",
                   "-framerate", fps_arg.c_str(),
                   "-video_size", size_arg.c_str(),
                   "-i", display.c_str(),
                   "-vf", scale_filter.c_str(),
                   "-f", "mjpeg",
                   "-q:v", qv_arg.c_str(),
                   "pipe:1",
                   static_cast<char*>(nullptr));
            _exit(127);
        }

        close(pipefd[1]);
        if (pid < 0) {
            close(pipefd[0]);
            return;
        }

        std::vector<uint8_t> accum;
        accum.reserve(512 * 1024);
        std::array<uint8_t, 65536> chunk{};
        bool emitted_any = false;
        bool aborted = false;

        while (true) {
            const ssize_t n = read(pipefd[0], chunk.data(), chunk.size());
            if (n <= 0) break;
            accum.insert(accum.end(), chunk.begin(), chunk.begin() + n);

            auto frames = extract_jpeg_frames_from_buffer(accum);
            if (!frames.empty()) {
                emitted_any = true;
                if (!on_frame(frames.back())) {
                    aborted = true;
                    break;
                }
            }
            if (accum.size() > 8 * 1024 * 1024) {
                accum.clear();
            }
        }

        close(pipefd[0]);
        kill(pid, SIGTERM);
        int status = 0;
        waitpid(pid, &status, 0);
        if (emitted_any || aborted) return;
    }

    const auto frame_period = std::chrono::milliseconds(1000 / target_fps);
    while (true) {
        const auto t0 = std::chrono::steady_clock::now();
        const auto f = capture_desktop_jpeg(q, monitor_index);
        if (!f.ok || !on_frame(f.jpeg_bytes)) {
            break;
        }
        const auto elapsed = std::chrono::steady_clock::now() - t0;
        if (elapsed < frame_period) {
            std::this_thread::sleep_for(frame_period - elapsed);
        }
    }
#endif
}

DesktopInputResult inject_desktop_input(const DesktopInputEvent& ev) {
    DesktopInputResult res;
    const MonitorInfo mon = resolve_monitor(ev.monitor_index);
    const auto [rel_x, rel_y] = map_normalized_coords(ev.x_norm, ev.y_norm, mon.width, mon.height);
    const int x = mon.x + rel_x;
    const int y = mon.y + rel_y;
    res.mapped_x = x;
    res.mapped_y = y;

#ifdef _WIN32
    res.backend = "win32-sendinput";
    const int vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
    const int vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
    const int vw = std::max(2, GetSystemMetrics(SM_CXVIRTUALSCREEN));
    const int vh = std::max(2, GetSystemMetrics(SM_CYVIRTUALSCREEN));
    const int abs_x = static_cast<int>(std::lround((static_cast<double>(x - vx) * 65535.0) / static_cast<double>(vw - 1)));
    const int abs_y = static_cast<int>(std::lround((static_cast<double>(y - vy) * 65535.0) / static_cast<double>(vh - 1)));
    constexpr DWORD kAbsFlags = MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK;

    if (ev.type == "move" || ev.type == "drag_move") {
        send_mouse_abs(abs_x, abs_y, MOUSEEVENTF_MOVE | kAbsFlags);
        res.ok = true;
        return res;
    }
    if (ev.type == "click") {
        const DWORD down_flag = (ev.button == 3) ? MOUSEEVENTF_RIGHTDOWN : (ev.button == 2 ? MOUSEEVENTF_MIDDLEDOWN : MOUSEEVENTF_LEFTDOWN);
        const DWORD up_flag   = (ev.button == 3) ? MOUSEEVENTF_RIGHTUP   : (ev.button == 2 ? MOUSEEVENTF_MIDDLEUP   : MOUSEEVENTF_LEFTUP);
        send_mouse_abs(abs_x, abs_y, MOUSEEVENTF_MOVE | kAbsFlags | down_flag | up_flag);
        res.ok = true;
        return res;
    }
    if (ev.type == "double_click") {
        send_mouse_abs(abs_x, abs_y, MOUSEEVENTF_MOVE | kAbsFlags | MOUSEEVENTF_LEFTDOWN | MOUSEEVENTF_LEFTUP);
        send_mouse_abs(abs_x, abs_y, MOUSEEVENTF_MOVE | kAbsFlags | MOUSEEVENTF_LEFTDOWN | MOUSEEVENTF_LEFTUP);
        res.ok = true;
        return res;
    }
    if (ev.type == "right_click") {
        send_mouse_abs(abs_x, abs_y, MOUSEEVENTF_MOVE | kAbsFlags | MOUSEEVENTF_RIGHTDOWN | MOUSEEVENTF_RIGHTUP);
        res.ok = true;
        return res;
    }
    if (ev.type == "drag_start") {
        send_mouse_abs(abs_x, abs_y, MOUSEEVENTF_MOVE | kAbsFlags | MOUSEEVENTF_LEFTDOWN);
        res.ok = true;
        return res;
    }
    if (ev.type == "drag_end") {
        send_mouse_abs(abs_x, abs_y, MOUSEEVENTF_MOVE | kAbsFlags | MOUSEEVENTF_LEFTUP);
        res.ok = true;
        return res;
    }
    if (ev.type == "scroll") {
        const DWORD wheel = static_cast<DWORD>(static_cast<int>(WHEEL_DELTA) * ev.delta_y);
        send_mouse_abs(abs_x, abs_y, MOUSEEVENTF_MOVE | kAbsFlags | MOUSEEVENTF_WHEEL, wheel);
        res.ok = true;
        return res;
    }
    if (ev.type == "key" && !ev.key.empty()) {
        std::string k = ev.key;
        if (k == "Ctrl+C" || k == "ctrl+c") {
            send_vk(VK_CONTROL, false);
            send_vk_tap('C');
            send_vk(VK_CONTROL, true);
        } else if (k == "Ctrl+V" || k == "ctrl+v") {
            send_vk(VK_CONTROL, false);
            send_vk_tap('V');
            send_vk(VK_CONTROL, true);
        } else if (k == "Ctrl+A" || k == "ctrl+a") {
            send_vk(VK_CONTROL, false);
            send_vk_tap('A');
            send_vk(VK_CONTROL, true);
        } else if (k == "alt+Tab" || k == "Alt+Tab" || k == "alt+tab") {
            send_vk(VK_MENU, false);
            send_vk_tap(VK_TAB);
            send_vk(VK_MENU, true);
        } else if (k == "Return" || k == "Enter") {
            send_vk_tap(VK_RETURN);
        } else if (k == "BackSpace" || k == "Backspace") {
            send_vk_tap(VK_BACK);
        } else if (k == "Tab") {
            send_vk_tap(VK_TAB);
        } else if (k == "Escape" || k == "Esc") {
            send_vk_tap(VK_ESCAPE);
        } else if (k == "Up") {
            send_vk_tap(VK_UP);
        } else if (k == "Down") {
            send_vk_tap(VK_DOWN);
        } else if (k == "Left") {
            send_vk_tap(VK_LEFT);
        } else if (k == "Right") {
            send_vk_tap(VK_RIGHT);
        } else if (k == "Delete") {
            send_vk_tap(VK_DELETE);
        } else if (k == "Home") {
            send_vk_tap(VK_HOME);
        } else if (k == "End") {
            send_vk_tap(VK_END);
        } else if (k == "Space") {
            send_vk_tap(VK_SPACE);
        } else if (k == "Super" || k == "Super_L") {
            send_vk_tap(VK_LWIN);
        } else if (k.size() == 1) {
            const SHORT vk_res = VkKeyScanA(k[0]);
            if (vk_res == -1) {
                send_unicode_text(k);
            } else {
                const WORD vk = static_cast<WORD>(vk_res & 0xFF);
                const bool shift = (vk_res & 0x0100) != 0;
                if (shift) send_vk(VK_SHIFT, false);
                send_vk_tap(vk);
                if (shift) send_vk(VK_SHIFT, true);
            }
        } else {
            send_unicode_text(k);
        }
        res.ok = true;
        return res;
    }
    if (ev.type == "text" && !ev.text.empty()) {
        send_unicode_text(ev.text);
        res.ok = true;
        return res;
    }

    res.error = "Unsupported input event type: " + ev.type;
    return res;
#else
    static const bool has_xdotool = command_exists("xdotool");
    static const bool has_ydotool = command_exists("ydotool");
    static const bool has_wtype   = command_exists("wtype");

    if (!is_wayland_session() && has_xdotool) {
        res.backend = "xdotool-pipe";
        std::string line;
        if (ev.type == "move" || ev.type == "drag_move") {
            line = "mousemove " + std::to_string(x) + " " + std::to_string(y);
        } else if (ev.type == "click") {
            line = "mousemove " + std::to_string(x) + " " + std::to_string(y) +
                   " click " + std::to_string(ev.button > 0 ? ev.button : 1);
        } else if (ev.type == "double_click") {
            line = "mousemove " + std::to_string(x) + " " + std::to_string(y) +
                   " click --repeat 2 --delay 60 1";
        } else if (ev.type == "right_click") {
            line = "mousemove " + std::to_string(x) + " " + std::to_string(y) + " click 3";
        } else if (ev.type == "drag_start") {
            line = "mousemove " + std::to_string(x) + " " + std::to_string(y) + " mousedown 1";
        } else if (ev.type == "drag_end") {
            line = "mousemove " + std::to_string(x) + " " + std::to_string(y) + " mouseup 1";
        } else if (ev.type == "scroll") {
            const int btn = (ev.delta_y >= 0) ? 4 : 5;
            const int steps = std::clamp(std::abs(ev.delta_y), 1, 10);
            line = "mousemove " + std::to_string(x) + " " + std::to_string(y) +
                   " click --repeat " + std::to_string(steps) + " --delay 10 " + std::to_string(btn);
        } else if (ev.type == "key" && !ev.key.empty()) {
            std::string k = ev.key;
            if (k == "Ctrl+C") k = "ctrl+c";
            else if (k == "Super") k = "Super_L";
            const bool valid_key = !k.empty() && k.size() <= 32 &&
                std::all_of(k.begin(), k.end(), [](unsigned char ch) {
                    return std::isalnum(ch) || ch == '+' || ch == '_' || ch == '-';
                });
            if (!valid_key) {
                res.error = "Invalid key name characters";
                return res;
            }
            line = "key " + k;
        } else if (ev.type == "text" && !ev.text.empty()) {
            res.ok = run_exec_quiet({"xdotool", "type", "--clearmodifiers", "--delay", "5", "--", ev.text});
            if (!res.ok) res.error = "xdotool type failed";
            return res;
        } else {
            res.error = "Unsupported input event type: " + ev.type;
            return res;
        }

        res.ok = xdotool_pipe().send_line(line);
        if (!res.ok) res.error = "Persistent xdotool pipe write failed";
        return res;
    }

    if (has_ydotool || has_wtype) {
        if (ev.type == "text" && !ev.text.empty() && has_wtype) {
            res.backend = "wtype";
            res.ok = run_exec_quiet({"wtype", "--", ev.text});
        } else if (has_ydotool) {
            res.backend = "ydotool";
            const std::string sx = std::to_string(x);
            const std::string sy = std::to_string(y);
            auto ydotool_move = [&]() {
                return run_exec_quiet({"ydotool", "mousemove", "--absolute", "-x", sx, "-y", sy});
            };
            if (ev.type == "move" || ev.type == "drag_move") {
                res.ok = ydotool_move();
            } else if (ev.type == "click") {
                res.ok = ydotool_move() && run_exec_quiet({"ydotool", "click", "0xC0"});
            } else if (ev.type == "double_click") {
                res.ok = ydotool_move() && run_exec_quiet({"ydotool", "click", "--repeat", "2", "0xC0"});
            } else if (ev.type == "right_click") {
                res.ok = ydotool_move() && run_exec_quiet({"ydotool", "click", "0xC1"});
            } else if (ev.type == "drag_start") {
                res.ok = ydotool_move() && run_exec_quiet({"ydotool", "click", "0x40"});
            } else if (ev.type == "drag_end") {
                res.ok = ydotool_move() && run_exec_quiet({"ydotool", "click", "0x80"});
            } else if (ev.type == "scroll") {
                res.ok = run_exec_quiet({"ydotool", "mousemove", "-w", "--", "0", std::to_string(ev.delta_y)});
            } else if (ev.type == "text" && !ev.text.empty()) {
                res.ok = run_exec_quiet({"ydotool", "type", "--", ev.text});
            } else {
                res.error = "Unsupported ydotool input event type: " + ev.type;
                return res;
            }
        } else {
            res.error = "Wayland input requires ydotool or wtype";
            return res;
        }
        if (!res.ok) res.error = "Input injection command exited with non-zero status";
        return res;
    }

    res.error = "No input injection backend found (install xdotool, ydotool, or wtype)";
    return res;
#endif
}


DesktopTileDiffEngine::DesktopTileDiffEngine(int tile_size)
    : tile_size_(std::clamp(tile_size, 16, 256)) {}

void DesktopTileDiffEngine::reset() {
    last_w_ = 0;
    last_h_ = 0;
    cols_ = 0;
    rows_ = 0;
    prev_hashes_.clear();
}

std::vector<DirtyTileRect> DesktopTileDiffEngine::compute_dirty_tiles(
    const uint8_t* pixels,
    int width,
    int height,
    int bytes_per_pixel,
    bool force_keyframe) {
    std::vector<DirtyTileRect> dirty;
    if (!pixels || width <= 0 || height <= 0 || (bytes_per_pixel != 3 && bytes_per_pixel != 4)) {
        return dirty;
    }
    const int cols = (width + tile_size_ - 1) / tile_size_;
    const int rows = (height + tile_size_ - 1) / tile_size_;
    const bool need_full = force_keyframe || width != last_w_ || height != last_h_ ||
                           cols != cols_ || rows != rows_ ||
                           prev_hashes_.size() != static_cast<std::size_t>(cols * rows);
    if (need_full) {
        last_w_ = width;
        last_h_ = height;
        cols_ = cols;
        rows_ = rows;
        prev_hashes_.assign(static_cast<std::size_t>(cols * rows), 0);
    }

    const std::size_t stride = static_cast<std::size_t>(width) * static_cast<std::size_t>(bytes_per_pixel);
    for (int ry = 0; ry < rows; ++ry) {
        const int ty = ry * tile_size_;
        const int th = std::min(tile_size_, height - ty);
        for (int rx = 0; rx < cols; ++rx) {
            const int tx = rx * tile_size_;
            const int tw = std::min(tile_size_, width - tx);
            const std::size_t row_bytes = static_cast<std::size_t>(tw) * static_cast<std::size_t>(bytes_per_pixel);

            std::uint64_t h = 14695981039346656037ULL;
            for (int y = 0; y < th; ++y) {
                const uint8_t* row_ptr = pixels + static_cast<std::size_t>(ty + y) * stride +
                                         static_cast<std::size_t>(tx) * static_cast<std::size_t>(bytes_per_pixel);
                for (std::size_t i = 0; i < row_bytes; ++i) {
                    h ^= static_cast<std::uint64_t>(row_ptr[i]);
                    h *= 1099511628211ULL;
                }
            }
            const std::size_t idx = static_cast<std::size_t>(ry * cols + rx);
            if (need_full || prev_hashes_[idx] != h) {
                prev_hashes_[idx] = h;
                dirty.push_back(DirtyTileRect{tx, ty, tw, th, h});
            }
        }
    }
    return dirty;
}

CursorState get_cursor_state(int monitor_index) {
    CursorState st;
    const MonitorInfo mon = resolve_monitor(monitor_index);
#ifdef _WIN32
    CURSORINFO ci{};
    ci.cbSize = sizeof(ci);
    if (GetCursorInfo(&ci) && (ci.flags & CURSOR_SHOWING)) {
        st.x = static_cast<int>(ci.ptScreenPos.x) - mon.x;
        st.y = static_cast<int>(ci.ptScreenPos.y) - mon.y;
        st.visible = (st.x >= 0 && st.y >= 0 && st.x < mon.width && st.y < mon.height);
    }
#else
    (void)mon;
#endif
    return st;
}

void stream_desktop_tiles(
    int fps,
    int quality,
    const std::function<bool(const DesktopTilePacket&)>& on_packet,
    int monitor_index) {
    const int max_fps = std::clamp(fps, 1, 30);
    const int base_q = std::clamp(quality, 25, 95);
    int cur_fps = max_fps;
    int cur_q = base_q;
    bool first = true;
    std::vector<uint8_t> last_jpeg_hash_bytes;

    while (true) {
        const auto t0 = std::chrono::steady_clock::now();
        DesktopFrame f = capture_desktop_jpeg(cur_q, monitor_index);
        if (!f.ok || f.jpeg_bytes.size() > kMaxDesktopFrameBytes) {
            DesktopTilePacket err_pkt;
            err_pkt.ok = false;
            err_pkt.error = f.ok ? "Captured frame exceeds 2 MB cap" : f.error;
            if (!on_packet(err_pkt)) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(250));
            continue;
        }

        const bool unchanged = !first && f.jpeg_bytes == last_jpeg_hash_bytes;
        DesktopTilePacket pkt;
        pkt.ok = true;
        pkt.keyframe = first;
        pkt.width = f.width;
        pkt.height = f.height;
        pkt.quality_used = cur_q;
        pkt.cursor = get_cursor_state(monitor_index);
        if (!unchanged) {
            last_jpeg_hash_bytes = f.jpeg_bytes;
            pkt.tiles.push_back(DesktopTileUpdate{0, 0, f.width, f.height, std::move(f.jpeg_bytes)});
            first = false;
        }

        if (!on_packet(pkt)) break;

        const auto send_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        const int target_ms = 1000 / std::max(1, cur_fps);
        if (send_ms > target_ms + 80) {
            cur_q = std::max(35, cur_q - 8);
            cur_fps = std::max(2, cur_fps - 2);
        } else if (send_ms < target_ms / 2 && cur_q < base_q) {
            cur_q = std::min(base_q, cur_q + 4);
            cur_fps = std::min(max_fps, cur_fps + 1);
        }
        const auto elapsed = std::chrono::steady_clock::now() - t0;
        const auto period = std::chrono::milliseconds(1000 / std::max(1, cur_fps));
        if (elapsed < period) {
            std::this_thread::sleep_for(period - elapsed);
        }
    }
}

} // namespace mass::node
