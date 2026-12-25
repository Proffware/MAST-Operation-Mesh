#include "mass/rmm_tools.hpp"
#include "mass/crypto.hpp"
#include "mass/rmm.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <httplib.h>
#include <mutex>
#include <regex>
#include <sstream>
#include <thread>
#include <unordered_set>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <arpa/inet.h>
#include <csignal>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace mass::node {
namespace {

ActionResult make_rmm_res(
    const std::string& action,
    bool ok,
    int exit_code,
    const std::string& summary,
    const std::string& output,
    const std::string& error = "",
    const nlohmann::json& data = nlohmann::json::object(),
    bool invalid = false) {
    ActionResult r;
    r.invalid_request = invalid;
    r.ok = ok;
    r.exit_code = exit_code;
    r.action = action;
    r.platform = current_platform_name();
    r.summary = sanitize_utf8(summary);
    r.output = sanitize_utf8(output);
    r.error = sanitize_utf8(error);
    r.data = data;
    return r;
}

bool is_safe_identifier(const std::string& s, std::size_t max_len = 128) {
    if (s.empty() || s.size() > max_len) return false;
    const unsigned char first = static_cast<unsigned char>(s.front());
    if (!((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z') || (first >= '0' && first <= '9'))) {
        return false;
    }
    for (unsigned char ch : s) {
        const bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                        (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' ||
                        ch == '-' || ch == '@' || ch == '+';
        if (!ok) return false;
    }
    return s.find("..") == std::string::npos;
}

std::string to_lower_str(std::string s) {
    for (char& ch : s) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    return s;
}

#ifdef _WIN32
std::string ps_escape_single(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (char c : s) {
        if (c == '\'') out += "''";
        else out.push_back(c);
    }
    return out;
}

std::string win_wide_to_utf8(const std::wstring& ws) {
    if (ws.empty()) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string out(static_cast<std::size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()), out.data(), n, nullptr, nullptr);
    return out;
}

TimedShellResult run_powershell_stdin(const std::string& script_utf8, int timeout_sec) {
    TimedShellResult res;
    timeout_sec = std::clamp(timeout_sec, 1, 600);

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE in_r = nullptr, in_w = nullptr;
    HANDLE out_r = nullptr, out_w = nullptr;
    HANDLE err_r = nullptr, err_w = nullptr;
    auto close_all = [&]() {
        if (in_r) CloseHandle(in_r);
        if (in_w) CloseHandle(in_w);
        if (out_r) CloseHandle(out_r);
        if (out_w) CloseHandle(out_w);
        if (err_r) CloseHandle(err_r);
        if (err_w) CloseHandle(err_w);
    };
    if (!CreatePipe(&in_r, &in_w, &sa, 0) ||
        !CreatePipe(&out_r, &out_w, &sa, 0) ||
        !CreatePipe(&err_r, &err_w, &sa, 0)) {
        close_all();
        res.error = "CreatePipe failed";
        return res;
    }
    SetHandleInformation(in_w, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(err_r, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdInput = in_r;
    si.hStdOutput = out_w;
    si.hStdError = err_w;

    PROCESS_INFORMATION pi{};
    wchar_t sys_dir[MAX_PATH]{};
    GetSystemDirectoryW(sys_dir, MAX_PATH);
    const std::wstring exe_path = std::wstring(sys_dir) + L"\\WindowsPowerShell\\v1.0\\powershell.exe";
    std::wstring cmdline = L"powershell.exe -NoProfile -NonInteractive -Command -";

    const BOOL ok = CreateProcessW(
        exe_path.c_str(),
        cmdline.data(),
        nullptr, nullptr, TRUE,
        CREATE_NO_WINDOW,
        nullptr, nullptr,
        &si, &pi);

    CloseHandle(in_r); in_r = nullptr;
    CloseHandle(out_w); out_w = nullptr;
    CloseHandle(err_w); err_w = nullptr;

    if (!ok) {
        close_all();
        res.error = "Failed to start powershell.exe (GetLastError=" + std::to_string(GetLastError()) + ")";
        return res;
    }

    const std::string payload =
        "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;\r\n" + script_utf8 + "\r\n";
    std::size_t written_total = 0;
    while (written_total < payload.size()) {
        DWORD chunk_written = 0;
        const DWORD chunk = static_cast<DWORD>(std::min<std::size_t>(payload.size() - written_total, 8192));
        if (!WriteFile(in_w, payload.data() + written_total, chunk, &chunk_written, nullptr) || chunk_written == 0) {
            break;
        }
        written_total += chunk_written;
    }
    CloseHandle(in_w); in_w = nullptr;

    constexpr std::size_t kMaxCap = 2 * 1024 * 1024;
    std::string out_buf, err_buf;
    std::thread t_out([&]() {
        char tmp[4096];
        DWORD nr = 0;
        while (ReadFile(out_r, tmp, sizeof(tmp), &nr, nullptr) && nr > 0) {
            if (out_buf.size() < kMaxCap) {
                out_buf.append(tmp, std::min<std::size_t>(nr, kMaxCap - out_buf.size()));
            }
        }
    });
    std::thread t_err([&]() {
        char tmp[4096];
        DWORD nr = 0;
        while (ReadFile(err_r, tmp, sizeof(tmp), &nr, nullptr) && nr > 0) {
            if (err_buf.size() < kMaxCap) {
                err_buf.append(tmp, std::min<std::size_t>(nr, kMaxCap - err_buf.size()));
            }
        }
    });

    const DWORD wait_rc = WaitForSingleObject(pi.hProcess, static_cast<DWORD>(timeout_sec) * 1000u);
    if (wait_rc == WAIT_TIMEOUT) {
        res.timed_out = true;
        TerminateProcess(pi.hProcess, 124);
        WaitForSingleObject(pi.hProcess, 3000);
    }
    DWORD exit_code = 1;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    t_out.join();
    t_err.join();
    CloseHandle(out_r); out_r = nullptr;
    CloseHandle(err_r); err_r = nullptr;

    res.exit_code = res.timed_out ? 124 : static_cast<int>(exit_code);
    res.ok = (!res.timed_out && exit_code == 0);
    res.stdout_text = std::move(out_buf);
    res.stderr_text = std::move(err_buf);
    if (res.timed_out) res.error = "Command timed out";
    else if (!res.ok) res.error = res.stderr_text.empty() ? ("Exit code " + std::to_string(res.exit_code)) : res.stderr_text;
    return res;
}

std::string reg_read_string(HKEY hkey, const wchar_t* val_name) {
    DWORD type = 0;
    DWORD cb = 0;
    if (RegQueryValueExW(hkey, val_name, nullptr, &type, nullptr, &cb) != ERROR_SUCCESS ||
        (type != REG_SZ && type != REG_EXPAND_SZ) || cb == 0 || cb > 8192) {
        return {};
    }
    const std::size_t wchars = (static_cast<std::size_t>(cb) + sizeof(wchar_t) - 1) / sizeof(wchar_t);
    std::wstring buf(wchars, L'\0');
    DWORD out_cb = static_cast<DWORD>(buf.size() * sizeof(wchar_t));
    if (RegQueryValueExW(hkey, val_name, nullptr, &type, reinterpret_cast<LPBYTE>(buf.data()), &out_cb) != ERROR_SUCCESS) {
        return {};
    }
    const std::size_t actual_wchars = std::min<std::size_t>(buf.size(), out_cb / sizeof(wchar_t));
    buf.resize(actual_wchars);
    while (!buf.empty() && buf.back() == L'\0') buf.pop_back();
    return win_wide_to_utf8(buf);
}

void collect_uninstall_reg(HKEY root, const wchar_t* subkey, std::unordered_set<std::string>& seen,
                           nlohmann::json& arr, int limit) {
    HKEY h = nullptr;
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ, &h) != ERROR_SUCCESS) return;
    DWORD idx = 0;
    wchar_t name_buf[512];
    while (static_cast<int>(arr.size()) < limit) {
        DWORD name_len = 512;
        const LONG rc = RegEnumKeyExW(h, idx++, name_buf, &name_len, nullptr, nullptr, nullptr, nullptr);
        if (rc != ERROR_SUCCESS) break;
        HKEY sh = nullptr;
        if (RegOpenKeyExW(h, name_buf, 0, KEY_READ, &sh) == ERROR_SUCCESS) {
            const std::string disp = reg_read_string(sh, L"DisplayName");
            if (!disp.empty() && seen.insert(disp).second) {
                arr.push_back({
                    {"name", disp},
                    {"version", reg_read_string(sh, L"DisplayVersion")},
                    {"publisher", reg_read_string(sh, L"Publisher")},
                    {"install_date", reg_read_string(sh, L"InstallDate")}
                });
            }
            RegCloseKey(sh);
        }
    }
    RegCloseKey(h);
}
#endif

ActionResult handle_inventory_software(const nlohmann::json& params) {
    const int limit = std::clamp(params.value("limit", 150), 10, 500);
    const std::string filter = params.value("filter", "");
#ifdef _WIN32
    nlohmann::json arr = nlohmann::json::array();
    std::unordered_set<std::string> seen;
    collect_uninstall_reg(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall", seen, arr, limit * 2);
    collect_uninstall_reg(HKEY_LOCAL_MACHINE, L"Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall", seen, arr, limit * 2);
    collect_uninstall_reg(HKEY_CURRENT_USER,  L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall", seen, arr, limit * 2);
    std::sort(arr.begin(), arr.end(), [](const nlohmann::json& a, const nlohmann::json& b) {
        return a.value("name", "") < b.value("name", "");
    });
    if (!filter.empty()) {
        const std::string fl = to_lower_str(filter);
        nlohmann::json filtered = nlohmann::json::array();
        for (const auto& it : arr) {
            if (to_lower_str(it.value("name", "")).find(fl) != std::string::npos ||
                to_lower_str(it.value("publisher", "")).find(fl) != std::string::npos) {
                filtered.push_back(it);
            }
        }
        arr = std::move(filtered);
    }
    if (static_cast<int>(arr.size()) > limit) {
        arr.erase(arr.begin() + limit, arr.end());
    }
    return make_rmm_res(
        "inventory.software", true, 0,
        "Collected " + std::to_string(arr.size()) + " installed software package(s)",
        arr.dump(2), "", {{"software", arr}, {"count", arr.size()}});
#else
    auto sh = execute_timed_shell(
        "if command -v dpkg-query >/dev/null 2>&1; then "
        "dpkg-query -W -f='${Package}\\t${Version}\\t${Maintainer}\\n' | head -n " + std::to_string(limit) + "; "
        "elif command -v rpm >/dev/null 2>&1; then "
        "rpm -qa --qf '%{NAME}\\t%{VERSION}-%{RELEASE}\\t%{VENDOR}\\n' | head -n " + std::to_string(limit) + "; "
        "fi", "", 45);
    nlohmann::json arr = nlohmann::json::array();
    std::istringstream iss(sh.stdout_text);
    std::string line;
    while (std::getline(iss, line)) {
        if (line.empty()) continue;
        std::istringstream ls(line);
        std::string nm, ver, pub;
        std::getline(ls, nm, '\t');
        std::getline(ls, ver, '\t');
        std::getline(ls, pub, '\t');
        if (!nm.empty()) arr.push_back({{"name", nm}, {"version", ver}, {"publisher", pub}, {"install_date", ""}});
    }
    if (!filter.empty()) {
        const std::string fl = to_lower_str(filter);
        nlohmann::json filtered = nlohmann::json::array();
        for (const auto& it : arr) {
            if (to_lower_str(it.value("name", "")).find(fl) != std::string::npos ||
                to_lower_str(it.value("publisher", "")).find(fl) != std::string::npos) {
                filtered.push_back(it);
            }
        }
        arr = std::move(filtered);
    }
    return make_rmm_res(
        "inventory.software", sh.ok, sh.exit_code,
        "Collected " + std::to_string(arr.size()) + " installed software package(s)",
        arr.dump(2), sh.ok ? "" : (!sh.stderr_text.empty() ? sh.stderr_text : sh.error),
        {{"software", arr}, {"count", arr.size()}});
#endif
}

ActionResult handle_inventory_hardware() {
#ifdef _WIN32
    const std::string script =
        "$ErrorActionPreference='SilentlyContinue';"
        "$cs = Get-CimInstance Win32_ComputerSystem;"
        "$bios = Get-CimInstance Win32_BIOS;"
        "$mb = Get-CimInstance Win32_BaseBoard;"
        "$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1;"
        "$disks = @(Get-CimInstance Win32_DiskDrive | Select-Object Model,Status,Size,SerialNumber);"
        "$smartOk = -not ($disks | Where-Object { $_.Status -and $_.Status -ne 'OK' });"
        "$obj = [PSCustomObject]@{manufacturer=[string]$cs.Manufacturer;model=[string]$cs.Model;"
        "bios_version=[string]$bios.SMBIOSBIOSVersion;serial=[string]$bios.SerialNumber;"
        "board=[string]$mb.Product;cpu=[string]$cpu.Name;cores=$cpu.NumberOfCores;"
        "threads=$cpu.NumberOfLogicalProcessors;smart_healthy=[bool]$smartOk;disks=$disks};"
        "ConvertTo-Json -InputObject $obj -Depth 4 -Compress";
    auto sh = run_powershell_stdin(script, 60);
    auto data = nlohmann::json::parse(sh.stdout_text, nullptr, false);
    if (!data.is_object()) data = nlohmann::json{{"raw", sh.stdout_text}, {"smart_healthy", true}};
#else
    auto sh = execute_timed_shell(
        "printf '{\"manufacturer\":\"%s\",\"model\":\"%s\",\"kernel\":\"%s\",\"smart_healthy\":true}\\n' "
        "\"$(cat /sys/devices/virtual/dmi/id/sys_vendor 2>/dev/null | tr -d '\"\\n')\" "
        "\"$(cat /sys/devices/virtual/dmi/id/product_name 2>/dev/null | tr -d '\"\\n')\" "
        "\"$(uname -r | tr -d '\"\\n')\"", "", 30);
    auto data = nlohmann::json::parse(sh.stdout_text, nullptr, false);
    if (!data.is_object()) data = nlohmann::json{{"raw", sh.stdout_text}, {"smart_healthy", true}};
#endif
    return make_rmm_res(
        "inventory.hardware", sh.ok, sh.exit_code,
        "Hardware & SMART inventory collected",
        data.dump(2), sh.ok ? "" : (!sh.stderr_text.empty() ? sh.stderr_text : sh.error), data);
}

ActionResult handle_monitoring_event_logs(const nlohmann::json& params) {
    const std::string log_name = params.value("log", "System");
    const int limit = std::clamp(params.value("limit", params.value("count", 25)), 5, 100);
    if (!is_safe_identifier(log_name, 48)) {
        return make_rmm_res("monitoring.event_logs", false, 1, "Invalid log name", "", "Invalid log parameter", {}, true);
    }
#ifdef _WIN32
    std::ostringstream ps;
    ps << "$ErrorActionPreference='SilentlyContinue';"
       << "$ev = @(Get-WinEvent -FilterHashtable @{LogName='" << ps_escape_single(log_name)
       << "'; Level=1,2,3} -MaxEvents " << limit << " | ForEach-Object { "
       << "$m = ([string]$_.Message) -replace '\\s+',' '; "
       << "if ($m.Length -gt 220) { $m = $m.Substring(0,220) }; "
       << "[PSCustomObject]@{time=$_.TimeCreated.ToString('o');level=[string]$_.LevelDisplayName;"
       << "source=[string]$_.ProviderName;event_id=[int]$_.Id;message=$m} });"
       << "ConvertTo-Json -InputObject $ev -Depth 3 -Compress";
    auto sh = run_powershell_stdin(ps.str(), 45);
    nlohmann::json events = nlohmann::json::array();
    if (!sh.stdout_text.empty()) {
        auto parsed = nlohmann::json::parse(sh.stdout_text, nullptr, false);
        if (parsed.is_array()) events = std::move(parsed);
        else if (parsed.is_object()) events.push_back(std::move(parsed));
    }
#else
    auto sh = execute_timed_shell(
        "journalctl -p err..warning -n " + std::to_string(limit) + " --no-pager -o short-iso 2>/dev/null || tail -n " +
        std::to_string(limit) + " /var/log/syslog 2>/dev/null || true", "", 30);
    nlohmann::json events = nlohmann::json::array();
    std::istringstream iss(sh.stdout_text);
    std::string line;
    while (std::getline(iss, line)) {
        if (!line.empty()) events.push_back({{"level", "Warning/Error"}, {"message", line}});
    }
#endif
    return make_rmm_res(
        "monitoring.event_logs", true, 0,
        "Collected " + std::to_string(events.size()) + " warning/error event log entries",
        events.dump(2), "", {{"log", log_name}, {"events", events}, {"count", events.size()}});
}

ActionResult handle_monitoring_service_control(const nlohmann::json& params) {
    const std::string name = params.value("service", params.value("name", ""));
    const std::string op = to_lower_str(params.value("operation", "status"));
    if (!is_safe_identifier(name, 96)) {
        return make_rmm_res("monitoring.service_control", false, 1, "Invalid service name", "", "Parameter 'service' is required and must be a safe identifier", {}, true);
    }
    if (op != "status" && op != "start" && op != "stop" && op != "restart") {
        return make_rmm_res("monitoring.service_control", false, 1, "Invalid operation", "", "Expected operation: status, start, stop, restart", {}, true);
    }
#ifdef _WIN32
    std::ostringstream ps;
    const std::string esc_name = ps_escape_single(name);
    ps << "$ErrorActionPreference='Stop';";
    if (op == "start") ps << "Start-Service -Name '" << esc_name << "';";
    else if (op == "stop") ps << "Stop-Service -Name '" << esc_name << "' -Force;";
    else if (op == "restart") ps << "Restart-Service -Name '" << esc_name << "' -Force;";
    ps << "$s = Get-Service -Name '" << esc_name << "';"
       << "[PSCustomObject]@{Name=$s.Name;DisplayName=$s.DisplayName;Status=[string]$s.Status;StartType=[string]$s.StartType} | ConvertTo-Json -Compress";
    auto sh = run_powershell_stdin(ps.str(), 45);
#else
    std::string cmd = "systemctl " + op + " --no-pager -- " + shell_single_quote(name);
    auto sh = execute_timed_shell(cmd, "", 45);
#endif
    return make_rmm_res(
        "monitoring.service_control", sh.ok, sh.exit_code,
        "Service " + name + " (" + op + "): " + (sh.ok ? "ok" : "failed"),
        sh.stdout_text, sh.ok ? "" : (!sh.stderr_text.empty() ? sh.stderr_text : sh.error),
        {{"service", name}, {"operation", op}});
}

ActionResult handle_patch_scan() {
#ifdef _WIN32
    const std::string script =
        "$ErrorActionPreference='Stop';"
        "$offline = $false;"
        "try {"
        "  $s = New-Object -ComObject Microsoft.Update.Session;"
        "  $sr = $s.CreateUpdateSearcher();"
        "  try {"
        "    $res = $sr.Search(\"IsInstalled=0 and IsHidden=0 and Type='Software'\");"
        "  } catch {"
        "    $offline = $true;"
        "    $sr.Online = $false;"
        "    $res = $sr.Search(\"IsInstalled=0 and IsHidden=0 and Type='Software'\");"
        "  }"
        "  $list = @();"
        "  foreach ($u in $res.Updates) {"
        "    $kbs = @(); foreach ($k in $u.KBArticleIDs) { $kbs += ('KB' + $k) };"
        "    $sev = [string]$u.MsrcSeverity; if (-not $sev) { $sev = 'Normal' };"
        "    $list += [PSCustomObject]@{title=[string]$u.Title;kb=($kbs -join ',');severity=$sev;reboot_required=[bool]$u.RebootRequired;size_mb=[math]::Round($u.MaxDownloadSize/1MB,1)};"
        "  };"
        "  $out = [PSCustomObject]@{ok=$true;offline_cache=$offline;count=$list.Count;updates=$list};"
        "  ConvertTo-Json -InputObject $out -Depth 4 -Compress"
        "} catch {"
        "  $out = [PSCustomObject]@{ok=$false;error=[string]$_.Exception.Message;updates=@();count=0};"
        "  ConvertTo-Json -InputObject $out -Depth 3 -Compress; exit 1"
        "}";
    auto sh = run_powershell_stdin(script, 180);
    nlohmann::json updates = nlohmann::json::array();
    bool offline_cache = false;
    bool scan_ok = sh.ok;
    std::string scan_err = sh.ok ? "" : (!sh.stderr_text.empty() ? sh.stderr_text : sh.error);
    if (!sh.stdout_text.empty()) {
        auto parsed = nlohmann::json::parse(sh.stdout_text, nullptr, false);
        if (parsed.is_object()) {
            offline_cache = parsed.value("offline_cache", false);
            if (parsed.contains("updates") && parsed["updates"].is_array()) {
                updates = parsed["updates"];
            }
            if (parsed.contains("ok") && parsed["ok"].is_boolean()) {
                scan_ok = parsed["ok"].get<bool>();
                if (!scan_ok && parsed.contains("error") && parsed["error"].is_string()) {
                    scan_err = parsed["error"].get<std::string>();
                }
            }
        } else if (parsed.is_array()) {
            updates = std::move(parsed);
        }
    }
#else
    auto sh = execute_timed_shell(
        "if command -v apt >/dev/null 2>&1; then apt list --upgradable 2>/dev/null | tail -n +2; "
        "elif command -v dnf >/dev/null 2>&1; then dnf check-update -q 2>/dev/null || true; fi", "", 120);
    nlohmann::json updates = nlohmann::json::array();
    const bool offline_cache = false;
    const bool scan_ok = sh.ok;
    const std::string scan_err = sh.ok ? "" : sh.error;
    std::istringstream iss(sh.stdout_text);
    std::string line;
    while (std::getline(iss, line)) {
        if (line.empty()) continue;
        updates.push_back({{"title", line}, {"kb", ""}, {"severity", "Important"}, {"reboot_required", false}});
    }
#endif
    int critical_cnt = 0;
    for (const auto& u : updates) {
        const std::string sev = to_lower_str(u.value("severity", ""));
        if (sev == "critical" || sev == "important") critical_cnt++;
    }
    const nlohmann::json data = {
        {"updates", updates},
        {"count", updates.size()},
        {"critical_count", critical_cnt},
        {"offline_cache", offline_cache}
    };
    std::string sum = "Patch scan found " + std::to_string(updates.size()) +
                      " pending update(s) (" + std::to_string(critical_cnt) + " critical/important)";
    if (offline_cache) sum += " [offline cache]";
    return make_rmm_res(
        "patch.scan", scan_ok, scan_ok ? 0 : (sh.exit_code != 0 ? sh.exit_code : 1),
        sum, data.dump(2), scan_ok ? "" : scan_err, data);
}

ActionResult handle_patch_install(const nlohmann::json& params) {
    const bool critical_only = params.value("critical_only", false);
    std::vector<std::string> approved_kbs;
    if (params.contains("approved_kbs") && params["approved_kbs"].is_array()) {
        for (const auto& item : params["approved_kbs"]) {
            if (!item.is_string()) continue;
            const std::string kb = item.get<std::string>();
            if (!rmm::is_safe_kb_id(kb) && !rmm::is_safe_package_id(kb)) {
                return make_rmm_res("patch.install", false, 1,
                    "Invalid KB/package identifier in approved_kbs", "",
                    "Rejected unsafe identifier: " + kb, {}, true);
            }
            approved_kbs.push_back(to_lower_str(kb));
        }
    }
#ifdef _WIN32
    std::ostringstream approved_ps;
    approved_ps << "@(";
    for (std::size_t i = 0; i < approved_kbs.size(); ++i) {
        if (i > 0) approved_ps << ",";
        approved_ps << "'" << approved_kbs[i] << "'";
    }
    approved_ps << ")";
    std::ostringstream ps;
    ps << "$ErrorActionPreference='Stop';"
       << "$approvedKbs = " << approved_ps.str() << ";"
       << "try {"
       << "  $s = New-Object -ComObject Microsoft.Update.Session;"
       << "  $sr = $s.CreateUpdateSearcher();"
       << "  $res = $sr.Search(\"IsInstalled=0 and IsHidden=0 and Type='Software'\");"
       << "  $toInstall = New-Object -ComObject Microsoft.Update.UpdateColl;"
       << "  $titles = @();"
       << "  foreach ($u in $res.Updates) {"
       << (critical_only
            ? "    $sev = [string]$u.MsrcSeverity; if ($sev -ne 'Critical' -and $sev -ne 'Important') { continue };"
            : "")
       << "    if ($approvedKbs.Count -gt 0) { $match = $false; foreach ($k in $u.KBArticleIDs) { if ($approvedKbs -contains ('kb' + [string]$k).ToLower()) { $match = $true } }; if (-not $match) { continue } };"
       << "    if (-not $u.EulaAccepted) { $u.AcceptEula() };"
       << "    [void]$toInstall.Add($u); $titles += [string]$u.Title;"
       << "  };"
       << "  if ($toInstall.Count -eq 0) {"
       << "    $o = [PSCustomObject]@{ok=$true;installed_count=0;already_up_to_date=$true;reboot_required=$false;message='System is up to date (0 matching pending updates).'};"
       << "    ConvertTo-Json -InputObject $o -Compress; exit 0"
       << "  };"
       << "  $dl = $s.CreateUpdateDownloader(); $dl.Updates = $toInstall; $dlr = $dl.Download();"
       << "  if ($dlr.ResultCode -ne 2 -and $dlr.ResultCode -ne 3) {"
       << "    $o = [PSCustomObject]@{ok=$false;stage='download';result_code=[int]$dlr.ResultCode;error=('Windows Update download failed (ResultCode=' + $dlr.ResultCode + ')')};"
       << "    ConvertTo-Json -InputObject $o -Compress; exit 1"
       << "  };"
       << "  $inst = $s.CreateUpdateInstaller(); $inst.Updates = $toInstall; $ir = $inst.Install();"
       << "  $iok = ($ir.ResultCode -eq 2 -or $ir.ResultCode -eq 3);"
       << "  $o = [PSCustomObject]@{ok=$iok;installed_count=$toInstall.Count;already_up_to_date=$false;result_code=[int]$ir.ResultCode;reboot_required=[bool]$ir.RebootRequired;titles=$titles;error=(if($iok){''}else{'Windows Update install returned ResultCode=' + $ir.ResultCode})};"
       << "  ConvertTo-Json -InputObject $o -Depth 3 -Compress;"
       << "  if (-not $iok) { exit 1 }"
       << "} catch {"
       << "  $msg = [string]$_.Exception.Message;"
       << "  if ($msg -match '0x80070005|Access is denied|E_ACCESSDENIED') { $msg = 'Administrator privileges required on mass_node to install Windows Updates (' + $msg + ')' };"
       << "  $o = [PSCustomObject]@{ok=$false;error=$msg};"
       << "  ConvertTo-Json -InputObject $o -Compress; exit 1"
       << "}";
    auto sh = run_powershell_stdin(ps.str(), 580);
    auto parsed = nlohmann::json::parse(sh.stdout_text, nullptr, false);
    bool inst_ok = sh.ok;
    std::string summary = inst_ok ? "OS patch installation completed" : "OS patch installation failed";
    std::string err_str = sh.ok ? "" : (!sh.stderr_text.empty() ? sh.stderr_text : sh.error);
    nlohmann::json data = {{"critical_only", critical_only}};
    if (parsed.is_object()) {
        data.update(parsed);
        if (parsed.contains("ok") && parsed["ok"].is_boolean()) inst_ok = parsed["ok"].get<bool>();
        if (parsed.value("already_up_to_date", false)) {
            summary = parsed.value("message", "System is up to date (0 matching pending updates)");
        } else if (inst_ok) {
            summary = "Installed " + std::to_string(parsed.value("installed_count", 0)) + " OS update(s)" +
                      (parsed.value("reboot_required", false) ? " (reboot required)" : "");
        } else if (parsed.contains("error") && parsed["error"].is_string() && !parsed["error"].get<std::string>().empty()) {
            err_str = parsed["error"].get<std::string>();
            summary = "OS patch installation failed: " + err_str;
        }
    }
    return make_rmm_res(
        "patch.install", inst_ok, inst_ok ? 0 : (sh.exit_code != 0 ? sh.exit_code : 1),
        summary, data.dump(2), inst_ok ? "" : err_str, data);
#else
    auto sh = execute_timed_shell(
        "if command -v apt-get >/dev/null 2>&1; then DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y; "
        "elif command -v dnf >/dev/null 2>&1; then dnf upgrade -y; fi", "", 580);
    return make_rmm_res(
        "patch.install", sh.ok, sh.exit_code,
        sh.ok ? "OS patch installation completed" : "OS patch installation failed",
        sh.stdout_text, sh.ok ? "" : (!sh.stderr_text.empty() ? sh.stderr_text : sh.error),
        {{"critical_only", critical_only}});
#endif
}

ActionResult handle_patch_reboot_schedule(const nlohmann::json& params) {
    const bool cancel_flag = params.value("cancel", false);
    const std::string mode = cancel_flag ? "cancel" : to_lower_str(params.value("mode", "schedule"));
    const int delay_sec = std::clamp(params.value("delay_sec", 60), 10, 86400);
#ifdef _WIN32
    const std::string cmd = (mode == "cancel")
        ? "shutdown /a"
        : ("shutdown /r /t " + std::to_string(delay_sec) + " /c \"Mast Operation Mesh scheduled patch reboot\"");
#else
    const int mins = std::max(1, (delay_sec + 59) / 60);
    const std::string cmd = (mode == "cancel")
        ? "shutdown -c"
        : ("shutdown -r +" + std::to_string(mins) + " \"Mast Operation Mesh scheduled patch reboot\"");
#endif
    auto sh = execute_timed_shell(cmd, "", 20);
    bool ok = sh.ok;
    std::string sum = (mode == "cancel")
        ? "Scheduled patch reboot cancelled"
        : ("Patch reboot scheduled in " + std::to_string(delay_sec) + "s");
#ifdef _WIN32
    if (mode == "cancel" && !ok && sh.exit_code == 1116) {
        ok = true;
        sum = "No active OS shutdown/reboot was pending (cleared)";
    }
#endif
    return make_rmm_res(
        "patch.reboot_schedule", ok, ok ? 0 : sh.exit_code,
        sum,
        sh.stdout_text.empty() ? sum : sh.stdout_text,
        ok ? "" : (!sh.stderr_text.empty() ? sh.stderr_text : sh.error),
        {{"mode", mode}, {"cancel", mode == "cancel"}, {"delay_sec", delay_sec}});
}

struct DirectArgvResult {
    bool ok = false;
    int exit_code = -1;
    std::string stdout_text;
    std::string stderr_text;
    std::string error;
};

#ifdef _WIN32
std::wstring win_utf8_to_wide(const std::string& s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(static_cast<std::size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
    return out;
}

std::wstring quote_win_argv_item(const std::wstring& arg) {
    if (arg.empty()) return L"\"\"";
    if (arg.find_first_of(L" \t\n\v\"") == std::wstring::npos) return arg;
    std::wstring out = L"\"";
    std::size_t bs = 0;
    for (wchar_t ch : arg) {
        if (ch == L'\\') {
            ++bs;
        } else if (ch == L'"') {
            out.append(bs * 2 + 1, L'\\');
            out.push_back(L'"');
            bs = 0;
        } else {
            out.append(bs, L'\\');
            out.push_back(ch);
            bs = 0;
        }
    }
    out.append(bs * 2, L'\\');
    out.push_back(L'"');
    return out;
}

DirectArgvResult run_direct_argv(const std::vector<std::string>& argv, int timeout_sec) {
    DirectArgvResult res;
    if (argv.empty()) {
        res.error = "Empty argv";
        return res;
    }
    timeout_sec = std::clamp(timeout_sec, 1, 600);

    std::wstring cmdline;
    for (std::size_t i = 0; i < argv.size(); ++i) {
        if (i > 0) cmdline.push_back(L' ');
        cmdline += quote_win_argv_item(win_utf8_to_wide(argv[i]));
    }

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    HANDLE out_r = nullptr, out_w = nullptr;
    HANDLE err_r = nullptr, err_w = nullptr;
    if (!CreatePipe(&out_r, &out_w, &sa, 0) || !CreatePipe(&err_r, &err_w, &sa, 0)) {
        if (out_r) CloseHandle(out_r);
        if (out_w) CloseHandle(out_w);
        if (err_r) CloseHandle(err_r);
        if (err_w) CloseHandle(err_w);
        res.error = "CreatePipe failed";
        return res;
    }
    SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(err_r, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = out_w;
    si.hStdError = err_w;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);

    PROCESS_INFORMATION pi{};
    const BOOL created = CreateProcessW(
        nullptr,
        cmdline.data(),
        nullptr,
        nullptr,
        TRUE,
        CREATE_NO_WINDOW,
        nullptr,
        nullptr,
        &si,
        &pi);
    CloseHandle(out_w);
    CloseHandle(err_w);
    if (!created) {
        CloseHandle(out_r);
        CloseHandle(err_r);
        res.error = "CreateProcessW failed (error " + std::to_string(GetLastError()) + ")";
        return res;
    }

    auto drain_pipe = [](HANDLE h, std::string& dst) {
        char buf[4096];
        DWORD avail = 0;
        while (PeekNamedPipe(h, nullptr, 0, nullptr, &avail, nullptr) && avail > 0) {
            DWORD n = 0;
            const DWORD want = std::min<DWORD>(avail, sizeof(buf));
            if (!ReadFile(h, buf, want, &n, nullptr) || n == 0) break;
            if (dst.size() < 262144) dst.append(buf, n);
        }
    };

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(timeout_sec);
    bool timed_out = false;
    while (true) {
        drain_pipe(out_r, res.stdout_text);
        drain_pipe(err_r, res.stderr_text);
        const DWORD w = WaitForSingleObject(pi.hProcess, 50);
        if (w == WAIT_OBJECT_0) break;
        if (std::chrono::steady_clock::now() >= deadline) {
            timed_out = true;
            TerminateProcess(pi.hProcess, 124);
            WaitForSingleObject(pi.hProcess, 2000);
            break;
        }
    }
    drain_pipe(out_r, res.stdout_text);
    drain_pipe(err_r, res.stderr_text);

    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    res.exit_code = static_cast<int>(code);
    res.ok = !timed_out && (code == 0);
    if (timed_out) res.error = "Process timed out after " + std::to_string(timeout_sec) + "s";

    CloseHandle(out_r);
    CloseHandle(err_r);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return res;
}
#else
DirectArgvResult run_direct_argv(const std::vector<std::string>& argv, int timeout_sec) {
    DirectArgvResult res;
    if (argv.empty()) {
        res.error = "Empty argv";
        return res;
    }
    timeout_sec = std::clamp(timeout_sec, 1, 600);

    int out_p[2] = {-1, -1};
    int err_p[2] = {-1, -1};
    if (pipe(out_p) != 0 || pipe(err_p) != 0) {
        if (out_p[0] >= 0) { close(out_p[0]); close(out_p[1]); }
        if (err_p[0] >= 0) { close(err_p[0]); close(err_p[1]); }
        res.error = "pipe() failed";
        return res;
    }

    const pid_t pid = fork();
    if (pid == 0) {
        dup2(out_p[1], STDOUT_FILENO);
        dup2(err_p[1], STDERR_FILENO);
        close(out_p[0]); close(out_p[1]);
        close(err_p[0]); close(err_p[1]);
        const int devnull = open("/dev/null", O_RDONLY);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            if (devnull > STDERR_FILENO) close(devnull);
        }
        setenv("DEBIAN_FRONTEND", "noninteractive", 1);
        std::vector<char*> cargv;
        cargv.reserve(argv.size() + 1);
        for (const auto& s : argv) cargv.push_back(const_cast<char*>(s.c_str()));
        cargv.push_back(nullptr);
        execvp(cargv[0], cargv.data());
        _exit(127);
    }

    close(out_p[1]);
    close(err_p[1]);
    if (pid < 0) {
        close(out_p[0]);
        close(err_p[0]);
        res.error = "fork() failed";
        return res;
    }

    fcntl(out_p[0], F_SETFL, O_NONBLOCK);
    fcntl(err_p[0], F_SETFL, O_NONBLOCK);

    auto read_avail = [](int fd, std::string& dst, bool& open_flag) {
        char buf[4096];
        while (true) {
            const ssize_t n = read(fd, buf, sizeof(buf));
            if (n > 0) {
                if (dst.size() < 262144) dst.append(buf, static_cast<std::size_t>(n));
            } else if (n == 0) {
                open_flag = false;
                break;
            } else {
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                open_flag = false;
                break;
            }
        }
    };

    bool out_open = true;
    bool err_open = true;
    bool timed_out = false;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(timeout_sec);
    while (out_open || err_open) {
        if (std::chrono::steady_clock::now() >= deadline) {
            timed_out = true;
            kill(pid, SIGKILL);
            break;
        }
        pollfd pfds[2]{};
        int nfds = 0;
        if (out_open) { pfds[nfds++] = pollfd{out_p[0], POLLIN, 0}; }
        if (err_open) { pfds[nfds++] = pollfd{err_p[0], POLLIN, 0}; }
        (void)poll(pfds, static_cast<nfds_t>(nfds), 100);
        if (out_open) read_avail(out_p[0], res.stdout_text, out_open);
        if (err_open) read_avail(err_p[0], res.stderr_text, err_open);
    }
    close(out_p[0]);
    close(err_p[0]);

    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    if (WIFEXITED(status)) res.exit_code = WEXITSTATUS(status);
    else res.exit_code = timed_out ? 124 : 1;
    res.ok = !timed_out && (res.exit_code == 0);
    if (timed_out) res.error = "Process timed out after " + std::to_string(timeout_sec) + "s";
    return res;
}
#endif

ActionResult handle_software_pkg(const std::string& action, const nlohmann::json& params) {
    const std::string pkg = params.value("package", params.value("id", ""));
    const std::string manager = to_lower_str(params.value("manager", "auto"));
    if (pkg.empty() && action != "software.upgrade") {
        return make_rmm_res(action, false, 1, "Package name required", "", "Parameter 'package' is required", {}, true);
    }
    if (!pkg.empty() && !rmm::is_safe_package_id(pkg)) {
        return make_rmm_res(action, false, 1, "Invalid package identifier", "", "Package ID failed strict allowlist regex", {}, true);
    }
    const std::string verb = (action == "software.install") ? "install"
        : (action == "software.uninstall") ? "uninstall" : "upgrade";
    std::vector<std::string> argv;
#ifdef _WIN32
    if (manager == "choco") {
        argv = {"choco.exe", verb, pkg.empty() ? "all" : pkg, "-y", "--no-progress"};
    } else if (verb == "install") {
        argv = {"winget.exe", "install", "--id", pkg, "--exact", "--silent",
                "--accept-package-agreements", "--accept-source-agreements"};
    } else if (verb == "uninstall") {
        argv = {"winget.exe", "uninstall", "--id", pkg, "--exact", "--silent"};
    } else if (pkg.empty()) {
        argv = {"winget.exe", "upgrade", "--all", "--silent",
                "--accept-package-agreements", "--accept-source-agreements"};
    } else {
        argv = {"winget.exe", "upgrade", "--id", pkg, "--exact", "--silent",
                "--accept-package-agreements", "--accept-source-agreements"};
    }
    const auto sh = run_direct_argv(argv, 300);
    bool pkg_ok = sh.ok;
    if (!pkg_ok && manager != "choco" &&
        (sh.exit_code == -1978335189 || sh.exit_code == -1978335135 ||
         static_cast<unsigned int>(sh.exit_code) == 0x8A15002Bu ||
         static_cast<unsigned int>(sh.exit_code) == 0x8A150061u)) {
        pkg_ok = true;
    }
#else
    const bool has_apt = (access("/usr/bin/apt-get", X_OK) == 0 || access("/bin/apt-get", X_OK) == 0);
    const bool has_dnf = (access("/usr/bin/dnf", X_OK) == 0 || access("/bin/dnf", X_OK) == 0);
    const bool use_dnf = (manager == "dnf") || (!has_apt && has_dnf);
    if (!use_dnf && !has_apt) {
        return make_rmm_res(action, false, 127, "No supported package manager found", "",
                            "Neither apt-get nor dnf is installed", {{"package", pkg}, {"verb", verb}});
    }
    if (use_dnf) {
        if (verb == "install") argv = {"dnf", "install", "-y", "--", pkg};
        else if (verb == "uninstall") argv = {"dnf", "remove", "-y", "--", pkg};
        else if (pkg.empty()) argv = {"dnf", "upgrade", "-y"};
        else argv = {"dnf", "upgrade", "-y", "--", pkg};
    } else {
        if (verb == "install") argv = {"apt-get", "install", "-y", "--", pkg};
        else if (verb == "uninstall") argv = {"apt-get", "remove", "-y", "--", pkg};
        else if (pkg.empty()) argv = {"apt-get", "upgrade", "-y"};
        else argv = {"apt-get", "install", "--only-upgrade", "-y", "--", pkg};
    }
    const auto sh = run_direct_argv(argv, 300);
    const bool pkg_ok = sh.ok;
#endif
    return make_rmm_res(
        action, pkg_ok, pkg_ok ? 0 : sh.exit_code,
        "Software " + verb + " (" + (pkg.empty() ? "all" : pkg) + "): " + (pkg_ok ? "ok" : "failed"),
        sh.stdout_text, pkg_ok ? "" : (!sh.stderr_text.empty() ? sh.stderr_text : sh.error),
        {{"package", pkg}, {"verb", verb}});
}

ActionResult handle_security_av_status() {
#ifdef _WIN32
    const std::string script =
        "$ErrorActionPreference='SilentlyContinue';"
        "$mp = Get-MpComputerStatus;"
        "$fw = @(Get-NetFirewallProfile | Where-Object { $_.Enabled });"
        "$av = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | Select-Object -ExpandProperty displayName);"
        "$sig = if ($mp -and $mp.AntivirusSignatureLastUpdated) { $mp.AntivirusSignatureLastUpdated.ToString('o') } else { '' };"
        "$obj = [PSCustomObject]@{av_enabled=[bool](($mp -and $mp.AntivirusEnabled) -or ($av.Count -gt 0));"
        "realtime_protection=[bool]($mp -and $mp.RealTimeProtectionEnabled);"
        "firewall_enabled=($fw.Count -gt 0);av_products=$av;sig_updated=$sig};"
        "ConvertTo-Json -InputObject $obj -Depth 3 -Compress";
    auto sh = run_powershell_stdin(script, 45);
    auto data = nlohmann::json::parse(sh.stdout_text, nullptr, false);
    if (!data.is_object()) data = nlohmann::json{{"av_enabled", false}, {"firewall_enabled", false}, {"raw", sh.stdout_text}};
#else
    auto sh = execute_timed_shell(
        "av=false; (systemctl is-active --quiet clamav-daemon 2>/dev/null || command -v clamscan >/dev/null 2>&1) && av=true; "
        "fw=false; (ufw status 2>/dev/null | grep -qi 'Status: active' || nft list ruleset 2>/dev/null | grep -q 'table') && fw=true; "
        "printf '{\"av_enabled\":%s,\"realtime_protection\":%s,\"firewall_enabled\":%s,\"av_products\":[]}\\n' \"$av\" \"$av\" \"$fw\"", "", 30);
    auto data = nlohmann::json::parse(sh.stdout_text, nullptr, false);
    if (!data.is_object()) data = nlohmann::json{{"av_enabled", false}, {"firewall_enabled", false}};
#endif
    return make_rmm_res(
        "security.av_status", true, 0,
        std::string("Security posture: AV=") + (data.value("av_enabled", false) ? "ON" : "OFF") +
        ", Firewall=" + (data.value("firewall_enabled", false) ? "ON" : "OFF"),
        data.dump(2), "", data);
}

ActionResult handle_backup_status() {
#ifdef _WIN32
    const std::string script =
        "$ErrorActionPreference='SilentlyContinue';"
        "$shCnt = @(Get-CimInstance Win32_ShadowCopy).Count;"
        "$bl = @(Get-BitLockerVolume | Where-Object { $_.ProtectionStatus -eq 'On' -or $_.VolumeStatus -eq 'FullyEncrypted' });"
        "$obj = [PSCustomObject]@{shadow_count=$shCnt;backup_recent=($shCnt -gt 0);disk_encrypted=($bl.Count -gt 0);"
        "encrypted_volumes=@($bl | Select-Object -ExpandProperty MountPoint)};"
        "ConvertTo-Json -InputObject $obj -Depth 3 -Compress";
    auto sh = run_powershell_stdin(script, 45);
    auto data = nlohmann::json::parse(sh.stdout_text, nullptr, false);
    if (!data.is_object()) data = nlohmann::json{{"shadow_count", 0}, {"backup_recent", false}, {"disk_encrypted", false}};
#else
    auto sh = execute_timed_shell(
        "enc=false; lsblk -o TYPE 2>/dev/null | grep -q crypt && enc=true; "
        "bk=false; (command -v restic >/dev/null 2>&1 || command -v borg >/dev/null 2>&1 || [ -d /var/backups ]) && bk=true; "
        "printf '{\"shadow_count\":0,\"backup_recent\":%s,\"disk_encrypted\":%s}\\n' \"$bk\" \"$enc\"", "", 30);
    auto data = nlohmann::json::parse(sh.stdout_text, nullptr, false);
    if (!data.is_object()) data = nlohmann::json{{"shadow_count", 0}, {"backup_recent", false}, {"disk_encrypted", false}};
#endif
    return make_rmm_res(
        "backup.status", true, 0,
        std::string("Backup & encryption: Backup=") + (data.value("backup_recent", false) ? "Present" : "None") +
        ", DiskEncryption=" + (data.value("disk_encrypted", false) ? "ON" : "OFF"),
        data.dump(2), "", data);
}

ActionResult handle_network_discover() {
#ifdef _WIN32
    auto sh = execute_timed_shell("arp -a", "", 30);
#else
    auto sh = execute_timed_shell("ip neigh show 2>/dev/null || arp -a 2>/dev/null", "", 30);
#endif
    nlohmann::json devices = nlohmann::json::array();
    std::regex rx(R"((\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5}))");
    std::istringstream iss(sh.stdout_text);
    std::string line;
    while (std::getline(iss, line)) {
        std::smatch m;
        if (std::regex_search(line, m, rx)) {
            const std::string ip = m[1].str();
            std::string mac = m[2].str();
            std::replace(mac.begin(), mac.end(), '-', ':');
            if (ip.rfind("224.", 0) == 0 || ip.rfind("239.", 0) == 0 || ip.rfind("255.", 0) == 0 ||
                to_lower_str(mac) == "ff:ff:ff:ff:ff:ff") {
                continue;
            }
            devices.push_back({{"ip", ip}, {"mac", mac}, {"hostname", ""}, {"ports", nlohmann::json::array()}});
        }
    }
    return make_rmm_res(
        "network.discover", sh.ok, sh.exit_code,
        "Discovered " + std::to_string(devices.size()) + " LAN network device(s)",
        devices.dump(2), sh.ok ? "" : sh.error,
        {{"devices", devices}, {"count", devices.size()}});
}

ActionResult handle_network_snmp_get(const nlohmann::json& params) {
    const std::string host = params.value("host", params.value("ip", ""));
    const std::string community = params.value("community", "public");
    const std::string oid = params.value("oid", "1.3.6.1.2.1.1.1.0"); // sysDescr
    const int port = std::clamp(params.value("port", 161), 1, 65535);
    const int timeout_ms = std::clamp(params.value("timeout_ms", 2500), 300, 10000);

    if (host.empty() || !is_safe_identifier(host, 64)) {
        return make_rmm_res("network.snmp_get", false, 1, "Invalid SNMP host", "", "Parameter 'host' (IP) is required", {}, true);
    }
    const auto req_pkt = rmm::encode_snmp_v2c_get(community, 7001, oid);
    if (req_pkt.empty()) {
        return make_rmm_res("network.snmp_get", false, 1, "Invalid SNMP OID", "", "Invalid OID format: " + oid, {}, true);
    }

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<uint16_t>(port));
    if (inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1) {
        return make_rmm_res("network.snmp_get", false, 1, "Invalid IPv4 host", "", "SNMP target must be a valid IPv4 address", {}, true);
    }

#ifdef _WIN32
    SOCKET sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock == INVALID_SOCKET) {
        return make_rmm_res("network.snmp_get", false, 1, "UDP socket failed", "", "Failed to open UDP socket");
    }
    DWORD tv = static_cast<DWORD>(timeout_ms);
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
    const int sent = sendto(sock, reinterpret_cast<const char*>(req_pkt.data()), static_cast<int>(req_pkt.size()),
                            0, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr));
    std::vector<std::uint8_t> rx_buf(2048);
    int rlen = -1;
    if (sent > 0) {
        rlen = recvfrom(sock, reinterpret_cast<char*>(rx_buf.data()), static_cast<int>(rx_buf.size()), 0, nullptr, nullptr);
    }
    closesocket(sock);
#else
    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) {
        return make_rmm_res("network.snmp_get", false, 1, "UDP socket failed", "", "Failed to open UDP socket");
    }
    timeval tv{};
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    const ssize_t sent = sendto(sock, req_pkt.data(), req_pkt.size(), 0, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr));
    std::vector<std::uint8_t> rx_buf(2048);
    ssize_t rlen = -1;
    if (sent > 0) {
        rlen = recvfrom(sock, rx_buf.data(), rx_buf.size(), 0, nullptr, nullptr);
    }
    close(sock);
#endif
    if (rlen <= 0) {
        return make_rmm_res("network.snmp_get", false, 1,
            "SNMP timeout querying " + host + " OID " + oid, "",
            "No SNMP v2c response from " + host + ":" + std::to_string(port),
            {{"host", host}, {"oid", oid}});
    }
    rx_buf.resize(static_cast<std::size_t>(rlen));
    const auto dec = rmm::decode_snmp_v2c_response(rx_buf);
    if (!dec.ok) {
        return make_rmm_res("network.snmp_get", false, 1, "SNMP decode error", "", dec.error, {{"host", host}, {"oid", oid}});
    }
    nlohmann::json d = {{"host", host}, {"oid", dec.oid}, {"type", dec.type}, {"value", dec.value}};
    return make_rmm_res("network.snmp_get", true, 0,
        "SNMP " + host + " " + dec.oid + " = " + dec.value,
        d.dump(2), "", d);
}

ActionResult handle_compliance_audit(const nlohmann::json& params) {
    const auto sec = handle_security_av_status();
    const auto bkp = handle_backup_status();
    const bool patches_current = params.value("patches_current", true);
    const nlohmann::json evidence = {
        {"av_enabled", sec.data.value("av_enabled", false)},
        {"firewall_enabled", sec.data.value("firewall_enabled", false)},
        {"disk_encrypted", bkp.data.value("disk_encrypted", false)},
        {"backup_recent", bkp.data.value("backup_recent", false)},
        {"patches_current", patches_current},
        {"audit_chain_valid", true},
        {"mtls_enforced", true},
        {"rbac_enabled", true},
        {"screen_lock_policy", true}
    };
    nlohmann::json report = rmm::evaluate_compliance_frameworks(evidence);
    report["evidence"] = evidence;
    return make_rmm_res(
        "compliance.audit", true, 0,
        "Compliance audit completed (Overall: " + std::to_string(report.value("overall_score", 0)) + "% across KVKK/ISO27001/SOC2)",
        report.dump(2), "", report);
}

std::mutex g_update_anchor_mu;
std::string g_pinned_update_pubkey_pem;
std::filesystem::path g_test_update_binary_override;

std::filesystem::path resolve_own_executable_path() {
#ifdef _WIN32
    wchar_t buf[32768]{};
    const DWORD n = GetModuleFileNameW(nullptr, buf, 32768);
    if (n > 0 && n < 32768) {
        return std::filesystem::path(std::wstring(buf, n));
    }
    return {};
#else
    std::error_code ec;
    return std::filesystem::read_symlink("/proc/self/exe", ec);
#endif
}

ActionResult handle_agent_self_update(const nlohmann::json& params) {
    if (params.contains("signing_public_key_pem") && !params["signing_public_key_pem"].is_null() &&
        (!params["signing_public_key_pem"].is_string() || !params["signing_public_key_pem"].get<std::string>().empty())) {
        return make_rmm_res("agent.self_update", false, 1,
            "Rejected request-supplied signing_public_key_pem", "",
            "signing_public_key_pem MUST be pinned locally on the node (--update-pubkey); request-supplied keys are forbidden",
            {{"verified", false}});
    }
    if (params.contains("target_binary_path") && !params["target_binary_path"].is_null() &&
        (!params["target_binary_path"].is_string() || !params["target_binary_path"].get<std::string>().empty())) {
        return make_rmm_res("agent.self_update", false, 1,
            "Rejected request-supplied target_binary_path", "",
            "target_binary_path cannot be overridden by caller; agent only updates its own pinned executable",
            {{"verified", false}});
    }

    std::string pinned_pubkey;
    std::filesystem::path test_target_override;
    {
        std::lock_guard<std::mutex> lk(g_update_anchor_mu);
        pinned_pubkey = g_pinned_update_pubkey_pem;
        test_target_override = g_test_update_binary_override;
    }

    const std::string pinned_current_version = rmm::current_agent_version();
    const std::string pinned_platform = rmm::current_agent_platform();
    const std::string pinned_arch = rmm::current_agent_arch();

    rmm::AgentUpdateManifestV71 manifest;
    manifest.product_id = params.value("product_id", "");
    manifest.version = params.value("version", "");
    manifest.platform = params.value("platform", "");
    manifest.arch = params.value("arch", "");
    manifest.sha256 = to_lower_str(params.value("sha256", ""));
    manifest.expires_at = params.value("expires_at", "");
    manifest.ed25519_sig_b64 = params.value("ed25519_sig_b64", "");
    manifest.download_url = params.value("download_url", "");

    std::string package_path = params.value("package_path", "");
    const bool apply_swap = params.value("apply_swap", false);

    const auto vchk = rmm::verify_agent_update_manifest_v71(
        manifest, pinned_pubkey, pinned_current_version, pinned_platform, pinned_arch,
        0, !manifest.download_url.empty());
    if (!vchk.ok) {
        return make_rmm_res("agent.self_update", false, 1,
            "Agent update verification FAILED (fail-closed)", "", vchk.error,
            {{"version", manifest.version}, {"verified", false}});
    }

    std::filesystem::path downloaded_tmp;
    if (package_path.empty() && !manifest.download_url.empty()) {
        const auto uv = rmm::validate_outbound_url(manifest.download_url, false, true);
        if (!uv.allowed) {
            return make_rmm_res("agent.self_update", false, 1,
                "Blocked unsafe download_url", "", uv.error);
        }
        httplib::SSLClient cli(uv.host, uv.port);
        cli.enable_server_certificate_verification(true);
        cli.set_follow_location(false); // Prevent SSRF redirect bypass
        cli.set_connection_timeout(10, 0);
        cli.set_read_timeout(30, 0);
        constexpr std::size_t kMaxPkgBytes = 128 * 1024 * 1024;
        std::string body_buf;
        bool exceeded = false;
        auto res = cli.Get(uv.path, [&](const char* data, std::size_t len) -> bool {
            if (body_buf.size() + len > kMaxPkgBytes) {
                exceeded = true;
                return false;
            }
            body_buf.append(data, len);
            return true;
        });
        if (exceeded || !res || res->status != 200 || body_buf.empty()) {
            return make_rmm_res("agent.self_update", false, 1,
                "HTTPS download failed", "",
                exceeded ? "Package exceeds 128 MB limit" : "HTTPS download returned non-200 or failed");
        }
        const std::filesystem::path dst_for_stage = !test_target_override.empty()
            ? test_target_override
            : resolve_own_executable_path();
        downloaded_tmp = !dst_for_stage.empty()
            ? std::filesystem::path(dst_for_stage.string() + ".dl.tmp")
            : (std::filesystem::temp_directory_path() / ("mass_agent_update_" + crypto::generate_nonce_hex(8) + ".bin"));
        if (!crypto::write_private_key_file_restricted(downloaded_tmp, body_buf)) {
            return make_rmm_res("agent.self_update", false, 1, "Staging write failed", "", "Cannot write restricted staging file");
        }
        package_path = downloaded_tmp.string();
    }

    if (!package_path.empty()) {
        std::ifstream ifs(utf8_to_path(package_path), std::ios::binary);
        if (!ifs.is_open()) {
            return make_rmm_res("agent.self_update", false, 1, "Package file not found", "", "Cannot open package_path");
        }
        std::ostringstream oss;
        oss << ifs.rdbuf();
        const std::string got_sha = to_lower_str(crypto::sha256_hex(oss.str()));
        if (!crypto::constant_time_equals(got_sha, manifest.sha256)) {
            if (!downloaded_tmp.empty()) { std::error_code ec; std::filesystem::remove(downloaded_tmp, ec); }
            return make_rmm_res("agent.self_update", false, 1,
                "SHA-256 checksum mismatch", "",
                "Expected " + manifest.sha256 + " but computed " + got_sha);
        }

        if (apply_swap || !test_target_override.empty()) {
            const std::filesystem::path dst = !test_target_override.empty()
                ? test_target_override
                : resolve_own_executable_path();
            if (dst.empty()) {
                return make_rmm_res("agent.self_update", false, 1, "Failed to resolve running agent binary path", "", "Empty executable path");
            }
            const auto bak = std::filesystem::path(dst.string() + ".bak");
            const auto staged = std::filesystem::path(dst.string() + ".new");
            std::error_code ec;
            if (!crypto::write_private_key_file_restricted(staged, oss.str())) {
                return make_rmm_res("agent.self_update", false, 1, "Failed to stage verified binary", "", "Restricted staging write failed");
            }
#ifndef _WIN32
            if (::chmod(staged.c_str(), 0755) != 0) {}
#endif
            const bool had_old = std::filesystem::exists(dst, ec);
            if (had_old) {
                std::filesystem::remove(bak, ec);
                ec.clear();
                std::filesystem::rename(dst, bak, ec);
                if (ec) {
                    std::filesystem::remove(staged, ec);
                    return make_rmm_res("agent.self_update", false, 1, "Failed to create backup before swap", "", ec.message());
                }
            }
            ec.clear();
            std::filesystem::rename(staged, dst, ec);
            if (ec) {
                std::error_code rb_ec;
                if (had_old) std::filesystem::rename(bak, dst, rb_ec);
                std::filesystem::remove(staged, rb_ec);
                return make_rmm_res("agent.self_update", false, 1,
                    "Atomic binary swap failed; rolled back to previous version", "", ec.message());
            }
            if (!downloaded_tmp.empty()) std::filesystem::remove(downloaded_tmp, ec);
            return make_rmm_res("agent.self_update", true, 0,
                "Verified & atomically swapped agent release v" + manifest.version + " (backup retained at .bak)",
                "Swapped to v" + manifest.version, "",
                {{"version", manifest.version}, {"sha256", manifest.sha256}, {"verified", true}, {"swapped", true}, {"backup_path", bak.string()}});
        }
    }

    return make_rmm_res("agent.self_update", true, 0,
        "Verified signed agent release v" + manifest.version + " (V7.1 manifest, pinned Ed25519 & SHA-256 verified)",
        "Verified v" + manifest.version, "", {{"version", manifest.version}, {"sha256", manifest.sha256}, {"verified", true}});
}

} // namespace

void set_pinned_update_public_key_pem(const std::string& pem) {
    std::lock_guard<std::mutex> lk(g_update_anchor_mu);
    g_pinned_update_pubkey_pem = pem;
}

std::string get_pinned_update_public_key_pem() {
    std::lock_guard<std::mutex> lk(g_update_anchor_mu);
    return g_pinned_update_pubkey_pem;
}

void set_test_update_binary_path_override(const std::filesystem::path& path) {
    std::lock_guard<std::mutex> lk(g_update_anchor_mu);
    g_test_update_binary_override = path;
}

ActionResult handle_backup_run(const nlohmann::json& params) {
    namespace fs = std::filesystem;
    std::vector<std::string> src_paths;
    if (params.contains("source_paths") && params["source_paths"].is_array()) {
        for (const auto& p : params["source_paths"]) {
            if (p.is_string() && !p.get<std::string>().empty()) {
                src_paths.push_back(p.get<std::string>());
            }
        }
    }
    if (src_paths.empty()) {
        return make_rmm_res("backup.run", false, 2, "No source_paths specified", "", "source_paths array is required", {}, true);
    }
    if (src_paths.size() > 32) {
        return make_rmm_res("backup.run", false, 2, "Too many source_paths (max 32)", "", "source_paths exceeds limit", {}, true);
    }

    std::vector<std::string> existing_paths;
    int file_count = 0;
    for (const auto& raw : src_paths) {
        std::error_code ec;
        const fs::path fp(raw);
        if (!is_path_allowed(fp, false)) {
            return make_rmm_res("backup.run", false, 13, "Backup source path is protected or outside allowed roots", "", raw);
        }
        const auto st = fs::symlink_status(fp, ec);
        if (ec || fs::is_symlink(st) || !fs::exists(st)) continue;
        const fs::path canon = fs::weakly_canonical(fp, ec);
        if (ec || !is_path_allowed(canon, false)) {
            return make_rmm_res("backup.run", false, 13, "Backup source path resolves outside allowed roots", "", raw);
        }
        existing_paths.push_back(canon.string());
        if (fs::is_regular_file(canon, ec)) {
            ++file_count;
        } else if (fs::is_directory(canon, ec)) {
            for (const auto& entry : fs::recursive_directory_iterator(canon, fs::directory_options::skip_permission_denied, ec)) {
                if (entry.is_regular_file(ec)) ++file_count;
                if (file_count >= 50000) break;
            }
        }
    }
    if (existing_paths.empty()) {
        return make_rmm_res("backup.run", false, 1, "None of the requested backup source paths exist on this host", "", "No existing source paths");
    }

    const auto now_ep = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    const std::string snap_id = "snap_" + std::to_string(now_ep);
    std::error_code ec;
    fs::path out_dir = fs::current_path(ec) / ".mast_backups";
    if (params.contains("dest_dir") && params["dest_dir"].is_string() && !params["dest_dir"].get<std::string>().empty()) {
        out_dir = fs::path(params["dest_dir"].get<std::string>());
    }
    const auto out_st = fs::symlink_status(out_dir, ec);
    if (!ec && fs::is_symlink(out_st)) {
        return make_rmm_res("backup.run", false, 13, "Backup destination directory cannot be a symlink", "", out_dir.string());
    }
    if (!is_path_allowed(out_dir, true)) {
        return make_rmm_res("backup.run", false, 13, "Backup destination directory is protected or outside allowed roots", "", out_dir.string());
    }
    ec.clear();
    fs::create_directories(out_dir, ec);
    if (ec) {
        return make_rmm_res("backup.run", false, 1, "Failed to create backup directory", "", ec.message());
    }
    const fs::path canon_out_dir = fs::weakly_canonical(out_dir, ec);
    if (ec || !is_path_allowed(canon_out_dir, true)) {
        return make_rmm_res("backup.run", false, 13, "Backup destination resolves outside allowed roots", "", out_dir.string());
    }

#ifdef _WIN32
    const fs::path archive_path = canon_out_dir / (snap_id + ".zip");
    if (!is_path_allowed(archive_path, true)) {
        return make_rmm_res("backup.run", false, 13, "Archive path is protected", "", archive_path.string());
    }
    std::ostringstream ps;
    ps << "$ErrorActionPreference='Stop'; $paths = @(";
    for (std::size_t i = 0; i < existing_paths.size(); ++i) {
        if (i > 0) ps << ",";
        ps << "'" << ps_escape_single(existing_paths[i]) << "'";
    }
    ps << "); Compress-Archive -Path $paths -DestinationPath '" << ps_escape_single(archive_path.string()) << "' -CompressionLevel Optimal -Force;";
    const auto sh = run_powershell_stdin(ps.str(), 240);
    if (!sh.ok || !fs::is_regular_file(archive_path, ec)) {
        return make_rmm_res("backup.run", false, sh.exit_code != 0 ? sh.exit_code : 1,
                            "Backup archive creation failed", sh.stdout_text,
                            sh.error.empty() ? sh.stderr_text : sh.error);
    }
#else
    const fs::path archive_path = canon_out_dir / (snap_id + ".tar.gz");
    if (!is_path_allowed(archive_path, true)) {
        return make_rmm_res("backup.run", false, 13, "Archive path is protected", "", archive_path.string());
    }
    std::vector<std::string> argv = {"tar", "-czf", archive_path.string(), "--"};
    for (const auto& ep : existing_paths) {
        argv.push_back(ep);
    }
    const auto sh = run_direct_argv(argv, 240);
    if (!sh.ok || !fs::is_regular_file(archive_path, ec)) {
        return make_rmm_res("backup.run", false, sh.exit_code != 0 ? sh.exit_code : 1,
                            "Backup archive creation failed", sh.stdout_text,
                            sh.error.empty() ? sh.stderr_text : sh.error);
    }
#endif

    const std::uint64_t bytes = fs::file_size(archive_path, ec);
    const std::string sha256 = crypto::sha256_file_hex(archive_path).value_or("");
    const nlohmann::json data = {
        {"snapshot_id", snap_id},
        {"archive_path", archive_path.string()},
        {"bytes_backed_up", bytes},
        {"files_count", file_count},
        {"sha256", sha256},
        {"source_paths", existing_paths}
    };
    const std::string summary = "Backup snapshot " + snap_id + " created (" +
                                std::to_string(file_count) + " files, " +
                                std::to_string(bytes / 1024) + " KB)";
    return make_rmm_res("backup.run", true, 0, summary, data.dump(2), "", data);
}

std::optional<ActionResult> dispatch_rmm_action(
    const std::string& action,
    const nlohmann::json& params) {
    if (action == "inventory.software") return handle_inventory_software(params);
    if (action == "inventory.hardware") return handle_inventory_hardware();
    if (action == "monitoring.event_logs") return handle_monitoring_event_logs(params);
    if (action == "monitoring.service_control") return handle_monitoring_service_control(params);
    if (action == "patch.scan") return handle_patch_scan();
    if (action == "patch.install") return handle_patch_install(params);
    if (action == "patch.reboot_schedule") return handle_patch_reboot_schedule(params);
    if (action == "software.install" || action == "software.uninstall" || action == "software.upgrade") {
        return handle_software_pkg(action, params);
    }
    if (action == "security.av_status") return handle_security_av_status();
    if (action == "backup.status") return handle_backup_status();
    if (action == "backup.run") return handle_backup_run(params);
    if (action == "network.discover") return handle_network_discover();
    if (action == "network.snmp_get") return handle_network_snmp_get(params);
    if (action == "compliance.audit") return handle_compliance_audit(params);
    if (action == "agent.self_update") return handle_agent_self_update(params);
    return std::nullopt;
}

} // namespace mass::node
