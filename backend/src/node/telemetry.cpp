#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <shlobj.h>
#endif

#include "mass/master_server.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <httplib.h>
#include <iomanip>
#include <nlohmann/json.hpp>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#ifndef _WIN32
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/statvfs.h>
#include <unistd.h>
#endif

namespace mass::node {

namespace {

std::string current_utc_iso() {
    const auto now = std::chrono::system_clock::now();
    const std::time_t tt = std::chrono::system_clock::to_time_t(now);
    std::tm tm{};
#ifdef _WIN32
    gmtime_s(&tm, &tt);
#else
    gmtime_r(&tt, &tm);
#endif
    std::ostringstream oss;
    oss << std::put_time(&tm, "%Y-%m-%dT%H:%M:%SZ");
    return oss.str();
}

std::string trim(std::string s) {
    while (!s.empty() && (s.back() == '\r' || s.back() == '\n' || s.back() == ' ' || s.back() == '\t')) {
        s.pop_back();
    }
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) {
        s.erase(s.begin());
    }
    return s;
}

#ifdef _WIN32
uint64_t filetime_to_u64(const FILETIME& ft) {
    return (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | static_cast<uint64_t>(ft.dwLowDateTime);
}

std::string read_reg_string(HKEY root, const char* subkey, const char* value_name) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExA(root, subkey, 0, KEY_READ | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS) {
        return {};
    }
    char buf[256] = {};
    DWORD buf_size = sizeof(buf);
    DWORD type = 0;
    std::string out;
    if (RegQueryValueExA(hKey, value_name, nullptr, &type, reinterpret_cast<LPBYTE>(buf), &buf_size) == ERROR_SUCCESS &&
        (type == REG_SZ || type == REG_EXPAND_SZ)) {
        out = trim(std::string(buf));
    }
    RegCloseKey(hKey);
    return out;
}

std::string wide_to_utf8(const wchar_t* wstr) {
    if (!wstr || wstr[0] == L'\0') return {};
    const int needed = WideCharToMultiByte(CP_UTF8, 0, wstr, -1, nullptr, 0, nullptr, nullptr);
    if (needed <= 1) return {};
    std::string out(static_cast<std::size_t>(needed - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wstr, -1, out.data(), needed, nullptr, nullptr);
    return out;
}
#endif

double read_cpu_usage_delta_percent() {
    static uint64_t prev_total = 0;
    static uint64_t prev_idle = 0;

#ifdef _WIN32
    FILETIME ft_idle{}, ft_kernel{}, ft_user{};
    if (!GetSystemTimes(&ft_idle, &ft_kernel, &ft_user)) return 0.0;

    const uint64_t idle_all = filetime_to_u64(ft_idle);
    const uint64_t total    = filetime_to_u64(ft_kernel) + filetime_to_u64(ft_user);

    double pct = 0.0;
    if (prev_total > 0 && total > prev_total) {
        const uint64_t d_total = total - prev_total;
        const uint64_t d_idle  = (idle_all >= prev_idle) ? (idle_all - prev_idle) : 0;
        const uint64_t d_busy  = (d_total >= d_idle) ? (d_total - d_idle) : 0;
        pct = (static_cast<double>(d_busy) / static_cast<double>(d_total)) * 100.0;
    }
    prev_total = total;
    prev_idle = idle_all;
    return std::clamp(pct, 0.0, 100.0);
#else
    std::ifstream ifs("/proc/stat");
    if (!ifs.is_open()) return 0.0;

    std::string cpu_label;
    uint64_t user = 0, nice = 0, system = 0, idle = 0, iowait = 0, irq = 0, softirq = 0, steal = 0;
    ifs >> cpu_label >> user >> nice >> system >> idle >> iowait >> irq >> softirq >> steal;
    if (cpu_label != "cpu") return 0.0;

    const uint64_t idle_all = idle + iowait;
    const uint64_t total = user + nice + system + idle + iowait + irq + softirq + steal;

    double pct = 0.0;
    if (prev_total > 0 && total > prev_total) {
        const uint64_t d_total = total - prev_total;
        const uint64_t d_idle  = (idle_all >= prev_idle) ? (idle_all - prev_idle) : 0;
        pct = (static_cast<double>(d_total - d_idle) / static_cast<double>(d_total)) * 100.0;
    }
    prev_total = total;
    prev_idle = idle_all;
    return std::clamp(pct, 0.0, 100.0);
#endif
}

double read_cpu_temp_celsius() {
#ifdef _WIN32
    return 0.0;
#else
    namespace fs = std::filesystem;
    std::error_code ec;
    if (fs::exists("/sys/class/hwmon", ec)) {
        for (const auto& entry : fs::directory_iterator("/sys/class/hwmon", ec)) {
            std::ifstream name_ifs(entry.path() / "name");
            std::string name;
            std::getline(name_ifs, name);
            name = trim(name);
            if (name == "k10temp" || name == "coretemp" || name == "zenpower" || name == "cpu_thermal") {
                std::ifstream t_ifs(entry.path() / "temp1_input");
                long milli = 0;
                if (t_ifs >> milli && milli > 0) {
                    return static_cast<double>(milli) / 1000.0;
                }
            }
        }
    }
    if (fs::exists("/sys/class/thermal", ec)) {
        for (const auto& entry : fs::directory_iterator("/sys/class/thermal", ec)) {
            const std::string fname = entry.path().filename().string();
            if (fname.rfind("thermal_zone", 0) == 0) {
                std::ifstream t_ifs(entry.path() / "temp");
                long milli = 0;
                if (t_ifs >> milli && milli > 0) {
                    return static_cast<double>(milli) / 1000.0;
                }
            }
        }
    }
    return 0.0;
#endif
}

std::pair<double, double> read_ram_used_total_gb() {
#ifdef _WIN32
    MEMORYSTATUSEX mem{};
    mem.dwLength = sizeof(mem);
    if (!GlobalMemoryStatusEx(&mem)) return {0.0, 0.0};
    constexpr double kGb = 1024.0 * 1024.0 * 1024.0;
    const double total_gb = static_cast<double>(mem.ullTotalPhys) / kGb;
    const double avail_gb = static_cast<double>(mem.ullAvailPhys) / kGb;
    return {std::max(0.0, total_gb - avail_gb), total_gb};
#else
    std::ifstream ifs("/proc/meminfo");
    if (!ifs.is_open()) return {0.0, 0.0};

    uint64_t mem_total_kb = 0;
    uint64_t mem_avail_kb = 0;
    std::string line;
    while (std::getline(ifs, line)) {
        if (line.rfind("MemTotal:", 0) == 0) {
            std::istringstream iss(line.substr(9));
            iss >> mem_total_kb;
        } else if (line.rfind("MemAvailable:", 0) == 0) {
            std::istringstream iss(line.substr(13));
            iss >> mem_avail_kb;
        }
    }
    const double total_gb = static_cast<double>(mem_total_kb) / (1024.0 * 1024.0);
    const double used_gb  = (mem_total_kb >= mem_avail_kb)
        ? static_cast<double>(mem_total_kb - mem_avail_kb) / (1024.0 * 1024.0)
        : 0.0;
    return {used_gb, total_gb};
#endif
}

uint64_t read_uptime_seconds() {
#ifdef _WIN32
    return static_cast<uint64_t>(GetTickCount64() / 1000ULL);
#else
    std::ifstream ifs("/proc/uptime");
    double up = 0.0;
    if (ifs >> up) return static_cast<uint64_t>(up);
    return 0;
#endif
}

std::string read_os_info() {
#ifdef _WIN32
    const char* key = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
    std::string product = read_reg_string(HKEY_LOCAL_MACHINE, key, "ProductName");
    const std::string display_ver = read_reg_string(HKEY_LOCAL_MACHINE, key, "DisplayVersion");
    const std::string build_str   = read_reg_string(HKEY_LOCAL_MACHINE, key, "CurrentBuildNumber");
    if (!build_str.empty()) {
        try {
            if (std::stoi(build_str) >= 22000 && product.find("Windows 10") != std::string::npos) {
                const auto pos = product.find("Windows 10");
                product.replace(pos, 10, "Windows 11");
            }
        } catch (...) {}
    }
    if (product.empty()) product = "Windows";
    if (!display_ver.empty()) product += " " + display_ver;
    if (!build_str.empty()) product += " (Build " + build_str + ")";
    return product;
#else
    std::ifstream ifs("/etc/os-release");
    std::string line;
    while (std::getline(ifs, line)) {
        if (line.rfind("PRETTY_NAME=", 0) == 0) {
            std::string val = trim(line.substr(12));
            if (val.size() >= 2 && val.front() == '"' && val.back() == '"') {
                val = val.substr(1, val.size() - 2);
            }
            return val;
        }
    }
    return "Linux";
#endif
}

void parse_nvidia_smi_text(const std::string& text, master::NodeTelemetrySnapshot& snap) {
    std::istringstream stream(text);
    std::string raw_line;
    while (std::getline(stream, raw_line)) {
        const std::string line = trim(raw_line);
        if (line.empty()) continue;
        std::istringstream iss(line);
        std::string name, util, temp, used_mb, total_mb;
        if (std::getline(iss, name, ',') &&
            std::getline(iss, util, ',') &&
            std::getline(iss, temp, ',') &&
            std::getline(iss, used_mb, ',') &&
            std::getline(iss, total_mb, ',')) {
            try {
                master::GpuInfo g;
                g.name          = trim(name);
                g.kind          = "dedicated";
                g.util_percent  = std::stod(trim(util));
                g.temp_c        = std::stod(trim(temp));
                g.vram_used_gb  = std::stod(trim(used_mb)) / 1024.0;
                g.vram_total_gb = std::stod(trim(total_mb)) / 1024.0;
                snap.gpus.push_back(std::move(g));
            } catch (...) {}
        }
    }
}

void collect_all_gpus(master::NodeTelemetrySnapshot& snap) {
#ifdef _WIN32
    char sys_dir[MAX_PATH] = {};
    const UINT slen = GetSystemDirectoryA(sys_dir, MAX_PATH);
    if (slen > 0 && slen < MAX_PATH) {
        const std::filesystem::path nvsmi = std::filesystem::path(sys_dir) / "nvidia-smi.exe";
        std::error_code ec;
        if (std::filesystem::is_regular_file(nvsmi, ec)) {
            std::string cmdline = "\"" + nvsmi.string() +
                "\" --query-gpu=name,utilization.gpu,temperature.gpu,memory.used,memory.total "
                "--format=csv,noheader,nounits";

            SECURITY_ATTRIBUTES sa{};
            sa.nLength = sizeof(sa);
            sa.bInheritHandle = TRUE;

            HANDLE read_pipe = nullptr;
            HANDLE write_pipe = nullptr;
            if (CreatePipe(&read_pipe, &write_pipe, &sa, 0)) {
                SetHandleInformation(read_pipe, HANDLE_FLAG_INHERIT, 0);
                HANDLE nul_handle = CreateFileA(
                    "NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                    &sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);

                STARTUPINFOA si{};
                si.cb = sizeof(si);
                si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
                si.wShowWindow = SW_HIDE;
                si.hStdInput = nullptr;
                si.hStdOutput = write_pipe;
                si.hStdError = (nul_handle != INVALID_HANDLE_VALUE) ? nul_handle : write_pipe;

                PROCESS_INFORMATION pi{};
                const BOOL created = CreateProcessA(
                    nvsmi.string().c_str(),
                    cmdline.data(),
                    nullptr,
                    nullptr,
                    TRUE,
                    CREATE_NO_WINDOW,
                    nullptr,
                    nullptr,
                    &si,
                    &pi);

                CloseHandle(write_pipe);
                if (nul_handle != INVALID_HANDLE_VALUE) {
                    CloseHandle(nul_handle);
                }

                if (created) {
                    std::string output;
                    std::array<char, 512> buf{};
                    DWORD bytes_read = 0;
                    constexpr std::size_t kMaxBytes = 64 * 1024;
                    while (output.size() < kMaxBytes &&
                           ReadFile(read_pipe, buf.data(), static_cast<DWORD>(buf.size()), &bytes_read, nullptr) &&
                           bytes_read > 0) {
                        output.append(buf.data(), bytes_read);
                    }
                    if (WaitForSingleObject(pi.hProcess, 3000) == WAIT_TIMEOUT) {
                        TerminateProcess(pi.hProcess, 1);
                    }
                    CloseHandle(pi.hThread);
                    CloseHandle(pi.hProcess);
                    CloseHandle(read_pipe);
                    if (!output.empty()) {
                        parse_nvidia_smi_text(output, snap);
                    }
                } else {
                    CloseHandle(read_pipe);
                }
            }
        }
    }
#else
    if (std::filesystem::is_regular_file("/usr/bin/nvidia-smi")) {
        FILE* pipe = popen(
            "/usr/bin/nvidia-smi --query-gpu=name,utilization.gpu,temperature.gpu,memory.used,memory.total "
            "--format=csv,noheader,nounits 2>/dev/null",
            "r");
        if (pipe) {
            std::string output;
            std::array<char, 512> buf{};
            constexpr std::size_t kMaxBytes = 64 * 1024;
            while (output.size() < kMaxBytes && fgets(buf.data(), static_cast<int>(buf.size()), pipe) != nullptr) {
                output.append(buf.data());
            }
            pclose(pipe);
            if (!output.empty()) {
                parse_nvidia_smi_text(output, snap);
            }
        }
    }

    namespace fs = std::filesystem;
    std::error_code ec;
    if (fs::exists("/sys/class/drm", ec)) {
        for (const auto& entry : fs::directory_iterator("/sys/class/drm", ec)) {
            const std::string cname = entry.path().filename().string();
            if (cname.rfind("card", 0) != 0 || cname.find('-') != std::string::npos) continue;
            const auto dev = entry.path() / "device";
            if (!fs::exists(dev / "vendor", ec)) continue;

            std::ifstream v_ifs(dev / "vendor");
            std::string vendor;
            std::getline(v_ifs, vendor);
            vendor = trim(vendor);
            // Skip NVIDIA here (already read with full stats via nvidia-smi)
            if (vendor == "0x10de" && !snap.gpus.empty()) continue;

            master::GpuInfo g;
            if (fs::exists(dev / "gpu_busy_percent", ec)) {
                std::ifstream b_ifs(dev / "gpu_busy_percent");
                b_ifs >> g.util_percent;
            }
            if (fs::exists(dev / "mem_info_vram_used", ec)) {
                uint64_t vu = 0;
                std::ifstream(dev / "mem_info_vram_used") >> vu;
                g.vram_used_gb = static_cast<double>(vu) / (1024.0 * 1024.0 * 1024.0);
            }
            if (fs::exists(dev / "mem_info_vram_total", ec)) {
                uint64_t vt = 0;
                std::ifstream(dev / "mem_info_vram_total") >> vt;
                g.vram_total_gb = static_cast<double>(vt) / (1024.0 * 1024.0 * 1024.0);
            }
            if (fs::exists(dev / "hwmon", ec)) {
                for (const auto& hw : fs::directory_iterator(dev / "hwmon", ec)) {
                    long milli = 0;
                    if (std::ifstream(hw.path() / "temp1_input") >> milli && milli > 0) {
                        g.temp_c = static_cast<double>(milli) / 1000.0;
                        break;
                    }
                }
            }

            const bool is_dedicated = (vendor == "0x1002" && g.vram_total_gb >= 1.5);
            g.kind = is_dedicated ? "dedicated" : "integrated";
            if (vendor == "0x1002") g.name = is_dedicated ? ("AMD Radeon dGPU (" + cname + ")") : ("AMD Radeon iGPU (" + cname + ")");
            else if (vendor == "0x8086") g.name = "Intel Graphics (" + cname + ")";
            else g.name = "GPU (" + cname + ")";

            snap.gpus.push_back(std::move(g));
        }
    }
#endif

    std::stable_sort(snap.gpus.begin(), snap.gpus.end(), [](const master::GpuInfo& a, const master::GpuInfo& b) {
        if (a.kind != b.kind) return a.kind == "dedicated";
        return a.vram_total_gb > b.vram_total_gb;
    });

    if (!snap.gpus.empty()) {
        const auto& primary = snap.gpus.front();
        snap.gpu_name          = primary.name;
        snap.gpu_percent       = primary.util_percent;
        snap.gpu_temp_c        = primary.temp_c;
        snap.gpu_vram_used_gb  = primary.vram_used_gb;
        snap.gpu_vram_total_gb = primary.vram_total_gb;
    }
}

void collect_all_disks(master::NodeTelemetrySnapshot& snap) {
#ifdef _WIN32
    char drives_buf[512] = {};
    const DWORD len = GetLogicalDriveStringsA(sizeof(drives_buf) - 1, drives_buf);
    if (len == 0) return;

    double agg_used = 0.0;
    double agg_total = 0.0;
    constexpr double kGb = 1024.0 * 1024.0 * 1024.0;

    for (const char* p = drives_buf; *p != '\0'; p += std::strlen(p) + 1) {
        if (GetDriveTypeA(p) != DRIVE_FIXED) continue;
        ULARGE_INTEGER avail{}, total{}, free_bytes{};
        if (!GetDiskFreeSpaceExA(p, &avail, &total, &free_bytes)) continue;

        const double total_gb = static_cast<double>(total.QuadPart) / kGb;
        if (total_gb < 1.0) continue;
        const double avail_gb = static_cast<double>(avail.QuadPart) / kGb;
        const double used_gb  = std::max(0.0, total_gb - avail_gb);
        const double pct      = (total_gb > 0.0) ? (used_gb / total_gb) * 100.0 : 0.0;

        master::DiskInfo d;
        std::string label(p);
        while (!label.empty() && label.back() == '\\') label.pop_back();
        d.device   = label;
        d.mount    = p;
        d.used_gb  = used_gb;
        d.total_gb = total_gb;
        d.percent  = pct;
        snap.disks.push_back(std::move(d));

        agg_used  += used_gb;
        agg_total += total_gb;
    }

    snap.disk_used_gb  = agg_used;
    snap.disk_total_gb = agg_total;
#else
    std::ifstream ifs("/proc/mounts");
    std::set<std::string> seen_devices;
    std::string line;
    double agg_used = 0.0;
    double agg_total = 0.0;

    while (std::getline(ifs, line)) {
        std::istringstream iss(line);
        std::string dev, mount, fstype;
        iss >> dev >> mount >> fstype;
        if (dev.rfind("/dev/", 0) != 0) continue;
        if (dev.find("/dev/loop") == 0) continue;
        if (fstype == "squashfs" || fstype == "tmpfs" || fstype == "devtmpfs" || fstype == "overlay") continue;
        if (!seen_devices.insert(dev).second) continue;

        struct statvfs vfs{};
        if (statvfs(mount.c_str(), &vfs) == 0 && vfs.f_blocks > 0) {
            const double total_gb = (static_cast<double>(vfs.f_blocks) * vfs.f_frsize) / (1024.0 * 1024.0 * 1024.0);
            if (total_gb < 1.0) continue; // skip tiny EFI/boot partitions < 1GB
            const double avail_gb = (static_cast<double>(vfs.f_bavail) * vfs.f_frsize) / (1024.0 * 1024.0 * 1024.0);
            const double used_gb  = std::max(0.0, total_gb - avail_gb);
            const double pct      = (total_gb > 0.0) ? (used_gb / total_gb) * 100.0 : 0.0;

            master::DiskInfo d;
            d.device   = dev.substr(5); // strip "/dev/" -> e.g. "nvme0n1p2", "sda1"
            d.mount    = mount;
            d.used_gb  = used_gb;
            d.total_gb = total_gb;
            d.percent  = pct;
            snap.disks.push_back(std::move(d));

            agg_used  += used_gb;
            agg_total += total_gb;
        }
    }

    snap.disk_used_gb  = agg_used;
    snap.disk_total_gb = agg_total;
#endif
}

bool is_local_tcp_port_open(int port) {
#ifdef _WIN32
    SOCKET fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (fd == INVALID_SOCKET) return false;

    u_long non_blocking = 1;
    ioctlsocket(fd, FIONBIO, &non_blocking);

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<uint16_t>(port));
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);

    bool ok = false;
    if (connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0) {
        ok = true;
    } else if (WSAGetLastError() == WSAEWOULDBLOCK) {
        fd_set wfds;
        FD_ZERO(&wfds);
        FD_SET(fd, &wfds);
        timeval tv{0, 120000};
        if (select(0, nullptr, &wfds, nullptr, &tv) > 0) {
            int err = 0;
            int err_len = sizeof(err);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&err), &err_len) == 0 && err == 0) {
                ok = true;
            }
        }
    }
    closesocket(fd);
    return ok;
#else
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return false;
    struct timeval tv{0, 120000};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<uint16_t>(port));
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);

    const bool ok = (connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    close(fd);
    return ok;
#endif
}

void collect_network_and_ports(master::NodeTelemetrySnapshot& snap) {
#ifdef _WIN32
    ULONG buf_len = 16384;
    std::vector<uint8_t> buf(buf_len);
    auto* addrs = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data());
    ULONG ret = GetAdaptersAddresses(
        AF_UNSPEC,
        GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
        nullptr,
        addrs,
        &buf_len);
    if (ret == ERROR_BUFFER_OVERFLOW) {
        buf.resize(buf_len);
        addrs = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data());
        ret = GetAdaptersAddresses(
            AF_UNSPEC,
            GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
            nullptr,
            addrs,
            &buf_len);
    }

    std::string eth_up_mac;
    std::string wifi_up_mac;
    std::string eth_phys_mac;
    std::string fallback_mac;
    auto format_mac_6 = [](const BYTE* addr) -> std::string {
        bool all_zero = true;
        for (int i = 0; i < 6; ++i) {
            if (addr[i] != 0) { all_zero = false; break; }
        }
        if (all_zero) return {};
        std::ostringstream oss;
        oss << std::uppercase << std::hex << std::setfill('0');
        for (int i = 0; i < 6; ++i) {
            if (i > 0) oss << ':';
            oss << std::setw(2) << static_cast<unsigned int>(addr[i]);
        }
        return oss.str();
    };
    auto is_virtual_name = [](const std::string& n) -> bool {
        return n.find("VirtualBox") != std::string::npos ||
               n.find("VMware") != std::string::npos ||
               n.find("Hyper-V") != std::string::npos ||
               n.find("vEthernet") != std::string::npos ||
               n.find("ZeroTier") != std::string::npos ||
               n.find("Tailscale") != std::string::npos ||
               n.find("WSL") != std::string::npos ||
               n.find("Docker") != std::string::npos ||
               n.find("WireGuard") != std::string::npos ||
               n.find("Loopback") != std::string::npos ||
               n.find("TAP-") != std::string::npos ||
               n.find("VPN") != std::string::npos ||
               n.find("Hamachi") != std::string::npos ||
               n.find("Bluetooth") != std::string::npos ||
               n.find("Npcap") != std::string::npos;
    };

    if (ret == NO_ERROR) {
        for (auto* cur = addrs; cur != nullptr; cur = cur->Next) {
            if (cur->IfType == IF_TYPE_SOFTWARE_LOOPBACK || cur->IfType == IF_TYPE_TUNNEL) continue;
            if (cur->IfType != IF_TYPE_ETHERNET_CSMACD && cur->IfType != IF_TYPE_IEEE80211) continue;

            std::string name = wide_to_utf8(cur->FriendlyName);
            if (name.empty()) name = cur->AdapterName ? cur->AdapterName : "net";

            const bool up = (cur->OperStatus == IfOperStatusUp);
            std::string detail = up ? "BAĞLI" : "KOPUK";
            if (up && cur->TransmitLinkSpeed > 0 && cur->TransmitLinkSpeed < 1000000000000ULL) {
                const uint64_t mbps = cur->TransmitLinkSpeed / 1000000ULL;
                if (mbps > 0) detail = std::to_string(mbps) + "M";
            }
            snap.network_ports.push_back(master::PortStatusInfo{name, detail, up});

            if (cur->PhysicalAddressLength == 6) {
                const std::string mac = format_mac_6(cur->PhysicalAddress);
                if (!mac.empty()) {
                    const std::string desc = wide_to_utf8(cur->Description);
                    const bool phys = !is_virtual_name(name) && !is_virtual_name(desc);
                    const bool is_eth = (cur->IfType == IF_TYPE_ETHERNET_CSMACD);
                    if (phys && up && is_eth && eth_up_mac.empty()) {
                        eth_up_mac = mac;
                    } else if (phys && up && wifi_up_mac.empty()) {
                        wifi_up_mac = mac;
                    } else if (phys && is_eth && eth_phys_mac.empty()) {
                        eth_phys_mac = mac;
                    } else if (fallback_mac.empty() && (up || phys)) {
                        fallback_mac = mac;
                    }
                }
            }
        }
    }
    if (!eth_up_mac.empty()) snap.mac_address = eth_up_mac;
    else if (!wifi_up_mac.empty()) snap.mac_address = wifi_up_mac;
    else if (!eth_phys_mac.empty()) snap.mac_address = eth_phys_mac;
    else snap.mac_address = fallback_mac;

    const std::array<std::pair<int, const char*>, 6> svc_ports = {{
        {6277, "Portal :6277"},
        {8444, "mTLS :8444"},
        {8445, "Node :8445"},
        {11434, "Ollama :11434"},
        {3389, "RDP :3389"},
        {22, "SSH :22"}
    }};
    for (const auto& [port, label] : svc_ports) {
        const bool open = is_local_tcp_port_open(port);
        snap.network_ports.push_back(master::PortStatusInfo{label, open ? "AÇIK" : "KAPALI", open});
    }
#else
    namespace fs = std::filesystem;
    std::error_code ec;
    std::string fallback_mac;
    if (fs::exists("/sys/class/net", ec)) {
        for (const auto& entry : fs::directory_iterator("/sys/class/net", ec)) {
            const std::string iface = entry.path().filename().string();
            if (iface == "lo" || iface.rfind("veth", 0) == 0 || iface.rfind("docker", 0) == 0 || iface.rfind("br-", 0) == 0) {
                continue;
            }
            int carrier = 0;
            std::ifstream(entry.path() / "carrier") >> carrier;
            long speed = -1;
            std::ifstream(entry.path() / "speed") >> speed;

            std::string detail = (carrier == 1) ? "BAĞLI" : "KOPUK";
            if (carrier == 1 && speed > 0) {
                detail = std::to_string(speed) + "M";
            }
            snap.network_ports.push_back(master::PortStatusInfo{iface, detail, carrier == 1});

            std::string raw_mac;
            std::ifstream(entry.path() / "address") >> raw_mac;
            raw_mac = trim(raw_mac);
            for (char& ch : raw_mac) {
                ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
            }
            if (raw_mac.size() == 17 && raw_mac != "00:00:00:00:00:00") {
                if (carrier == 1 && snap.mac_address.empty()) {
                    snap.mac_address = raw_mac;
                } else if (fallback_mac.empty()) {
                    fallback_mac = raw_mac;
                }
            }
        }
    }
    if (snap.mac_address.empty() && !fallback_mac.empty()) {
        snap.mac_address = fallback_mac;
    }

    const std::array<std::pair<int, const char*>, 5> svc_ports = {{
        {6277, "Portal :6277"},
        {8444, "mTLS :8444"},
        {8445, "Node :8445"},
        {11434, "Ollama :11434"},
        {22, "SSH :22"}
    }};
    for (const auto& [port, label] : svc_ports) {
        const bool open = is_local_tcp_port_open(port);
        snap.network_ports.push_back(master::PortStatusInfo{label, open ? "AÇIK" : "KAPALI", open});
    }
#endif
}

void collect_si_ollama_status(master::NodeTelemetrySnapshot& snap) {
    httplib::Client cli("127.0.0.1", 11434);
    cli.set_connection_timeout(0, 500000);
    cli.set_read_timeout(1, 0);

    bool ollama_ok = false;
    if (auto tags_res = cli.Get("/api/tags")) {
        if (tags_res->status == 200) {
            ollama_ok = true;
            snap.si_info.ollama_online = true;
            snap.si_info.state = "idle";
            try {
                auto j = nlohmann::json::parse(tags_res->body);
                if (j.contains("models") && j["models"].is_array()) {
                    snap.si_info.available_models_count = static_cast<int>(j["models"].size());
                }
            } catch (...) {}
        }
    }

    if (ollama_ok) {
        if (auto ps_res = cli.Get("/api/ps")) {
            if (ps_res->status == 200) {
                try {
                    auto j = nlohmann::json::parse(ps_res->body);
                    if (j.contains("models") && j["models"].is_array() && !j["models"].empty()) {
                        const auto& m = j["models"].at(0);
                        snap.si_info.state = "active";
                        snap.si_info.loaded_model = m.value("name", "");
                        snap.si_info.vram_used_gb = m.value("size_vram", 0.0) / (1024.0 * 1024.0 * 1024.0);
                        snap.si_info.inference_gpu_percent = snap.gpu_percent;
                        snap.si_info.inference_gpu_temp_c = snap.gpu_temp_c;
                    }
                } catch (...) {}
            }
        }
        return;
    }

    // Fallback: probe llama.cpp (:18080, :8080, :8081) and LM Studio (:1234)
    for (int port : {18080, 8080, 8081, 1234}) {
        httplib::Client lcli("127.0.0.1", port);
        lcli.set_connection_timeout(0, 350000);
        lcli.set_read_timeout(0, 800000);
        std::string fallback_model;
        bool props_ok = false;
        if (auto pr = lcli.Get("/props"); pr && pr->status == 200) {
            props_ok = true;
            const auto pj = nlohmann::json::parse(pr->body, nullptr, false);
            if (pj.is_object()) {
                fallback_model = pj.value("model_alias", "");
                if (fallback_model.empty() && pj.contains("default_generation_settings") && pj["default_generation_settings"].is_object()) {
                    fallback_model = pj["default_generation_settings"].value("model", "");
                }
            }
        }
        int count = 0;
        if (auto mr = lcli.Get("/v1/models"); mr && mr->status == 200) {
            const auto mj = nlohmann::json::parse(mr->body, nullptr, false);
            if (mj.is_object() && mj.contains("data") && mj["data"].is_array() && !mj["data"].empty()) {
                count = static_cast<int>(mj["data"].size());
                if (fallback_model.empty() && mj["data"][0].is_object()) {
                    fallback_model = mj["data"][0].value("id", "");
                }
            }
        }
        if (props_ok || count > 0) {
            snap.si_info.ollama_online = true;
            snap.si_info.state = "active";
            snap.si_info.available_models_count = count > 0 ? count : 1;
            snap.si_info.loaded_model = fallback_model.empty() ? (port == 1234 ? "lm-studio" : "llama.cpp") : fallback_model;
            snap.si_info.inference_gpu_percent = snap.gpu_percent;
            snap.si_info.inference_gpu_temp_c = snap.gpu_temp_c;
            return;
        }
    }

    snap.si_info.ollama_online = false;
    snap.si_info.state = "offline";
}

} // namespace

master::NodeTelemetrySnapshot collect_local_telemetry(
    const std::string& node_id,
    const std::string& role,
    const std::string& advertised_ip) {
    master::NodeTelemetrySnapshot snap;
    snap.node_id = node_id;
    snap.role = role;
    snap.ip = advertised_ip;
    snap.last_sync = current_utc_iso();

#ifdef _WIN32
    char host[256] = {};
    DWORD host_len = sizeof(host);
    if (GetComputerNameA(host, &host_len)) {
        snap.hostname = host;
    }
#else
    char host[256] = {};
    if (gethostname(host, sizeof(host) - 1) == 0) snap.hostname = host;
#endif

    snap.cpu_percent = read_cpu_usage_delta_percent();
    snap.cpu_temp_c  = read_cpu_temp_celsius();

    const auto [ram_used, ram_total] = read_ram_used_total_gb();
    snap.ram_used_gb  = ram_used;
    snap.ram_total_gb = ram_total;

    snap.uptime  = read_uptime_seconds();
    snap.os_info = read_os_info();
#ifdef _WIN32
    snap.platform = "windows";
    {
        wchar_t user_buf[256] = {};
        DWORD ulen = static_cast<DWORD>(std::size(user_buf));
        if (GetUserNameW(user_buf, &ulen) && ulen > 1) {
            snap.username = wide_to_utf8(user_buf);
        }
        wchar_t* up_raw = nullptr;
        std::size_t up_len = 0;
        if (_wdupenv_s(&up_raw, &up_len, L"USERPROFILE") == 0 && up_raw != nullptr) {
            const std::unique_ptr<wchar_t, decltype(&std::free)> up_guard(up_raw, &std::free);
            snap.home_dir = wide_to_utf8(up_raw);
        }
        PWSTR desk_w = nullptr;
        if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_Desktop, 0, nullptr, &desk_w)) && desk_w != nullptr) {
            snap.desktop_dir = wide_to_utf8(desk_w);
            CoTaskMemFree(desk_w);
        } else if (!snap.home_dir.empty()) {
            snap.desktop_dir = snap.home_dir + "\\Desktop";
        }
    }
#else
    snap.platform = "linux";
    if (const char* u = std::getenv("USER")) snap.username = u;
    if (const char* h = std::getenv("HOME")) {
        snap.home_dir = h;
        const std::filesystem::path dp1 = std::filesystem::path(h) / "Desktop";
        const std::filesystem::path dp2 = std::filesystem::path(h) / "Masaüstü";
        std::error_code dec;
        if (std::filesystem::is_directory(dp1, dec)) snap.desktop_dir = dp1.string();
        else if (std::filesystem::is_directory(dp2, dec)) snap.desktop_dir = dp2.string();
        else snap.desktop_dir = dp1.string();
    }
#endif

    collect_all_gpus(snap);
    collect_all_disks(snap);
    collect_network_and_ports(snap);
    collect_si_ollama_status(snap);
    return snap;
}

} // namespace mass::node
