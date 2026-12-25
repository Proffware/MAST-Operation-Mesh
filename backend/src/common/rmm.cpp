#include "mass/rmm.hpp"
#include "mass/crypto.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <dpapi.h>
#include <wincrypt.h>
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace mass::rmm {
namespace {

std::string to_lower_ascii(std::string s) {
    for (char& ch : s) {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
    return s;
}

std::string trim_ascii(std::string s) {
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.erase(s.begin());
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.pop_back();
    return s;
}

std::vector<std::string> parse_csv_row(const std::string& line) {
    std::vector<std::string> cols;
    std::string cur;
    bool in_quotes = false;
    for (std::size_t i = 0; i < line.size(); ++i) {
        char c = line[i];
        if (in_quotes) {
            if (c == '"') {
                if (i + 1 < line.size() && line[i + 1] == '"') {
                    cur.push_back('"');
                    ++i;
                } else {
                    in_quotes = false;
                }
            } else {
                cur.push_back(c);
            }
        } else {
            if (c == '"') {
                in_quotes = true;
            } else if (c == ',' || c == ';') {
                cols.push_back(trim_ascii(cur));
                cur.clear();
            } else if (c != '\r') {
                cur.push_back(c);
            }
        }
    }
    cols.push_back(trim_ascii(cur));
    return cols;
}

void ber_append_length(std::vector<std::uint8_t>& out, std::size_t len) {
    if (len < 128) {
        out.push_back(static_cast<std::uint8_t>(len));
        return;
    }
    std::vector<std::uint8_t> tmp;
    while (len > 0) {
        tmp.push_back(static_cast<std::uint8_t>(len & 0xFF));
        len >>= 8;
    }
    out.push_back(static_cast<std::uint8_t>(0x80 | tmp.size()));
    for (auto it = tmp.rbegin(); it != tmp.rend(); ++it) out.push_back(*it);
}

std::vector<std::uint8_t> ber_tlv(std::uint8_t tag, const std::vector<std::uint8_t>& val) {
    std::vector<std::uint8_t> out;
    out.push_back(tag);
    ber_append_length(out, val.size());
    out.insert(out.end(), val.begin(), val.end());
    return out;
}

std::vector<std::uint8_t> ber_int(std::int32_t v) {
    std::vector<std::uint8_t> bytes;
    std::int32_t tmp = v;
    do {
        bytes.push_back(static_cast<std::uint8_t>(tmp & 0xFF));
        tmp >>= 8;
    } while ((tmp != 0 && tmp != -1) ||
             (v >= 0 && (bytes.back() & 0x80) != 0) ||
             (v < 0 && (bytes.back() & 0x80) == 0));
    std::reverse(bytes.begin(), bytes.end());
    return ber_tlv(0x02, bytes);
}

bool ber_read_len(const std::vector<std::uint8_t>& buf, std::size_t& pos, std::size_t& out_len) {
    if (pos >= buf.size()) return false;
    std::uint8_t b = buf[pos++];
    if ((b & 0x80) == 0) {
        out_len = b;
        return out_len <= buf.size() - pos;
    }
    const std::size_t num_octets = b & 0x7F;
    if (num_octets == 0 || num_octets > 4 || num_octets > buf.size() - pos) return false;
    std::size_t len = 0;
    for (std::size_t i = 0; i < num_octets; ++i) {
        len = (len << 8) | buf[pos++];
    }
    out_len = len;
    return out_len <= buf.size() - pos;
}

bool ber_read_int(const std::vector<std::uint8_t>& buf, std::size_t& pos, std::int64_t& out_val) {
    if (pos >= buf.size()) return false;
    const std::uint8_t tag = buf[pos++];
    if (tag != 0x02 && tag != 0x41 && tag != 0x42 && tag != 0x43 && tag != 0x46) return false;
    std::size_t len = 0;
    if (!ber_read_len(buf, pos, len) || len == 0 || len > 8) return false;
    const bool is_unsigned = (tag != 0x02);
    std::int64_t val = (!is_unsigned && (buf[pos] & 0x80)) ? -1 : 0;
    for (std::size_t i = 0; i < len; ++i) {
        val = (val << 8) | buf[pos++];
    }
    out_val = val;
    return true;
}

} // namespace

nlohmann::json PredictiveHealthReport::to_json() const {
    return {
        {"status", status},
        {"sufficient_data", sufficient_data},
        {"health_score", sufficient_data ? nlohmann::json(health_score) : nlohmann::json(nullptr)},
        {"disk_daily_growth_pct", disk_daily_growth_pct},
        {"days_until_disk_full", days_until_disk_full},
        {"ram_slope_pct_per_hour", ram_slope_pct_per_hour},
        {"cpu_anomaly", cpu_anomaly},
        {"thermal_risk", thermal_risk},
        {"findings", findings}
    };
}

nlohmann::json ComplianceResult::to_json() const {
    return {
        {"framework", framework},
        {"score", score},
        {"passed", passed},
        {"total", total},
        {"controls", controls}
    };
}

const std::vector<ToolSpec>& all_tool_specs() {
    static const std::vector<ToolSpec> kSpecs = {
        {"files.list",          ToolRisk::ReadOnly,    true,  30,  RbacRole::ReadOnly,   "files",      "List files in directory"},
        {"files.read",          ToolRisk::ReadOnly,    true,  30,  RbacRole::Technician, "files",      "Read text file content"},
        {"files.search",        ToolRisk::ReadOnly,    true,  60,  RbacRole::Technician, "files",      "Search filenames or content"},
        {"files.tail",          ToolRisk::ReadOnly,    true,  30,  RbacRole::Technician, "files",      "Read trailing log lines"},
        {"files.stat",          ToolRisk::ReadOnly,    true,  15,  RbacRole::ReadOnly,   "files",      "Inspect file metadata"},
        {"files.hash",          ToolRisk::ReadOnly,    true,  45,  RbacRole::ReadOnly,   "files",      "Compute SHA-256 hash"},
        {"files.roots",         ToolRisk::ReadOnly,    true,  15,  RbacRole::ReadOnly,   "files",      "List storage drives"},
        {"system.info",         ToolRisk::ReadOnly,    true,  20,  RbacRole::ReadOnly,   "system",     "Read OS and hardware info"},
        {"system.top",          ToolRisk::ReadOnly,    true,  20,  RbacRole::ReadOnly,   "system",     "Inspect top resource consumers"},
        {"system.services",     ToolRisk::ReadOnly,    true,  30,  RbacRole::ReadOnly,   "system",     "List OS services"},
        {"system.env",          ToolRisk::ReadOnly,    true,  15,  RbacRole::Technician, "system",     "Read environment variables"},
        {"network.status",      ToolRisk::ReadOnly,    true,  20,  RbacRole::ReadOnly,   "network",    "Inspect network interfaces"},
        {"network.connections", ToolRisk::ReadOnly,    true,  25,  RbacRole::ReadOnly,   "network",    "List listening ports and sockets"},
        {"network.ping",        ToolRisk::ReadOnly,    true,  25,  RbacRole::ReadOnly,   "network",    "Ping host reachability"},
        {"network.http_check",  ToolRisk::ReadOnly,    true,  30,  RbacRole::ReadOnly,   "network",    "Check HTTP endpoint health"},
        {"process.list",        ToolRisk::ReadOnly,    true,  20,  RbacRole::ReadOnly,   "process",    "List active processes"},
        {"windows.list",        ToolRisk::ReadOnly,    true,  20,  RbacRole::ReadOnly,   "windows",    "List desktop windows"},
        {"desktop.monitors",    ToolRisk::ReadOnly,    true,  15,  RbacRole::ReadOnly,   "desktop",    "List display monitors"},
        {"clipboard.get",       ToolRisk::ReadOnly,    true,  15,  RbacRole::Technician, "desktop",    "Read clipboard text"},
        {"data.read_json",      ToolRisk::ReadOnly,    true,  20,  RbacRole::Technician, "files",      "Read structured JSON file"},
        {"screen.watch",        ToolRisk::ReadOnly,    true,  30,  RbacRole::Technician, "desktop",    "Capture display watch frame"},
        {"web.fetch",           ToolRisk::ReadOnly,    true,  30,  RbacRole::Technician, "network",    "Fetch HTTP response body"},
        {"web.read_html",       ToolRisk::ReadOnly,    true,  30,  RbacRole::Technician, "network",    "Read text from HTML page"},

        {"inventory.software",        ToolRisk::ReadOnly, true,  60,  RbacRole::ReadOnly,   "inventory",  "Collect installed software inventory"},
        {"inventory.hardware",        ToolRisk::ReadOnly, true,  60,  RbacRole::ReadOnly,   "inventory",  "Collect hardware, BIOS, RAM, and SMART health"},
        {"monitoring.event_logs",     ToolRisk::ReadOnly, true,  45,  RbacRole::ReadOnly,   "monitoring", "Read OS system and application error logs"},
        {"patch.scan",                ToolRisk::ReadOnly, true,  180, RbacRole::ReadOnly,   "patching",   "Scan for missing OS and security updates"},
        {"security.av_status",        ToolRisk::ReadOnly, true,  45,  RbacRole::ReadOnly,   "security",   "Check antivirus, EDR, and firewall posture"},
        {"backup.status",             ToolRisk::ReadOnly, true,  45,  RbacRole::ReadOnly,   "backup",     "Check shadow copies, BitLocker, and backup status"},
        {"backup.run",                ToolRisk::Mutating, false, 300, RbacRole::Technician, "backup",     "Create compressed SHA-256 verified backup snapshot of target paths"},
        {"network.discover",          ToolRisk::ReadOnly, true,  90,  RbacRole::Technician, "network",    "Discover LAN hosts, MACs, and open ports"},
        {"network.snmp_get",          ToolRisk::ReadOnly, true,  30,  RbacRole::Technician, "network",    "Query network device OID via SNMP v2c"},
        {"compliance.audit",          ToolRisk::ReadOnly, true,  90,  RbacRole::ReadOnly,   "compliance", "Run KVKK, ISO 27001, and SOC 2 posture audit"},

        {"files.write",               ToolRisk::Mutating, false, 45,  RbacRole::Technician, "files",      "Create or overwrite file"},
        {"files.edit",                ToolRisk::Mutating, true,  45,  RbacRole::Technician, "files",      "Edit file in place"},
        {"files.mkdir",               ToolRisk::Mutating, true,  20,  RbacRole::Technician, "files",      "Create directory"},
        {"files.rename",              ToolRisk::Mutating, true,  20,  RbacRole::Technician, "files",      "Rename file or folder"},
        {"files.copy",                ToolRisk::Mutating, true,  60,  RbacRole::Technician, "files",      "Copy file or folder"},
        {"files.move",                ToolRisk::Mutating, true,  60,  RbacRole::Technician, "files",      "Move file or folder"},
        {"process.launch",            ToolRisk::Mutating, true,  30,  RbacRole::Technician, "process",    "Launch process"},
        {"windows.sort",              ToolRisk::Mutating, true,  20,  RbacRole::Technician, "windows",    "Tile or arrange windows"},
        {"windows.move_resize",       ToolRisk::Mutating, true,  20,  RbacRole::Technician, "windows",    "Move or resize window"},
        {"windows.focus",             ToolRisk::Mutating, true,  15,  RbacRole::Technician, "windows",    "Focus window"},
        {"windows.minimize",          ToolRisk::Mutating, true,  15,  RbacRole::Technician, "windows",    "Minimize window"},
        {"windows.maximize",          ToolRisk::Mutating, true,  15,  RbacRole::Technician, "windows",    "Maximize window"},
        {"windows.restore",           ToolRisk::Mutating, true,  15,  RbacRole::Technician, "windows",    "Restore window"},
        {"windows.close",             ToolRisk::Mutating, false, 15,  RbacRole::Technician, "windows",    "Close window"},
        {"clipboard.set",             ToolRisk::Mutating, true,  15,  RbacRole::Technician, "desktop",    "Set clipboard text"},
        {"desktop.input",             ToolRisk::Mutating, false, 20,  RbacRole::Technician, "desktop",    "Inject mouse or keyboard input"},
        {"system.open_url",           ToolRisk::Mutating, true,  20,  RbacRole::Technician, "system",     "Open URL in browser"},
        {"shell.exec",                ToolRisk::Mutating, false, 120, RbacRole::Technician, "shell",      "Execute shell command"},
        {"monitoring.service_control",ToolRisk::Mutating, true,  45,  RbacRole::Technician, "monitoring", "Inspect or control OS service state"},
        {"patch.install",             ToolRisk::Mutating, false, 600, RbacRole::Technician, "patching",   "Install pending OS updates"},
        {"software.install",          ToolRisk::Mutating, true,  300, RbacRole::Technician, "software",   "Install package via winget/choco/apt"},
        {"software.upgrade",          ToolRisk::Mutating, false, 300, RbacRole::Technician, "software",   "Upgrade package via winget/choco/apt"},
        {"agent.self_update",         ToolRisk::Mutating, true,  180, RbacRole::Admin,      "agent",      "Verify Ed25519 signature and stage agent update"},

        {"files.delete",              ToolRisk::Destructive, false, 30, RbacRole::Technician, "files",    "Delete file or directory"},
        {"process.kill",              ToolRisk::Destructive, false, 20, RbacRole::Technician, "process",  "Terminate running process"},
        {"power.control",             ToolRisk::Destructive, true,  30, RbacRole::Technician, "power",    "Shutdown, restart, sleep, lock, or cancel power state"},
        {"patch.reboot_schedule",     ToolRisk::Destructive, true,  30, RbacRole::Technician, "patching", "Schedule controlled host reboot"},
        {"software.uninstall",        ToolRisk::Destructive, false, 300, RbacRole::Admin,     "software", "Uninstall package via winget/choco/apt"},
        {"wol.wake",                  ToolRisk::Mutating,    true,  15, RbacRole::Technician, "power",    "Send Wake-on-LAN magic packet"},

        {"rmm.tickets_list",          ToolRisk::ReadOnly,    true,  20, RbacRole::ReadOnly,   "tickets",     "List RMM support tickets"},
        {"rmm.ticket_create",         ToolRisk::Mutating,    true,  20, RbacRole::Technician, "tickets",     "Create a new RMM support ticket"},
        {"rmm.ticket_update",         ToolRisk::Mutating,    true,  20, RbacRole::Technician, "tickets",     "Update ticket status, assignee, or add comment"},
        {"rmm.alerts_list",           ToolRisk::ReadOnly,    true,  20, RbacRole::ReadOnly,   "alerts",      "List active or historical RMM alerts"},
        {"rmm.alert_update",          ToolRisk::Mutating,    true,  20, RbacRole::Technician, "alerts",      "Acknowledge or resolve an RMM alert"},
        {"rmm.maintenance_set",       ToolRisk::Mutating,    true,  20, RbacRole::Technician, "maintenance", "Enable or clear maintenance window for a node"},
        {"rmm.node_meta_get",         ToolRisk::ReadOnly,    true,  20, RbacRole::ReadOnly,   "inventory",   "Read device notes, asset tag, serial, and custom fields"},
        {"rmm.node_meta_save",        ToolRisk::Mutating,    true,  20, RbacRole::Technician, "inventory",   "Update device notes, asset metadata, or custom fields"},
        {"rmm.docs_list",             ToolRisk::ReadOnly,    true,  20, RbacRole::ReadOnly,   "docs",        "List documentation articles, templates, and checklists"},
        {"rmm.doc_save",              ToolRisk::Mutating,    true,  20, RbacRole::Technician, "docs",        "Create or update documentation article or checklist"},
        {"rmm.backups_list",          ToolRisk::ReadOnly,    true,  20, RbacRole::ReadOnly,   "backup",      "List cloud backup targets, jobs, and snapshot runs"},
        {"rmm.scripts_list",          ToolRisk::ReadOnly,    true,  20, RbacRole::ReadOnly,   "automation",  "List script library and scheduled jobs"},
        {"rmm.script_save",           ToolRisk::Mutating,    true,  20, RbacRole::Technician, "automation",  "Create a reusable script in the Script Library"},
        {"rmm.job_create",            ToolRisk::Mutating,    true,  20, RbacRole::Technician, "automation",  "Schedule a recurring automation job"},
        {"rmm.tenants_summary",       ToolRisk::ReadOnly,    true,  20, RbacRole::ReadOnly,   "tenants",     "Summarize organizations, clients, sites, groups, and inventory counts"},
        {"rmm.settings_get",          ToolRisk::ReadOnly,    true,  20, RbacRole::ReadOnly,   "settings",    "Read masked Unified Configuration Center settings"},
        {"rmm.settings_set",          ToolRisk::Mutating,    true,  20, RbacRole::Admin,      "settings",    "Update a non-secret Unified Configuration Center setting"},
        {"webui.control",             ToolRisk::ReadOnly,    true,  10, RbacRole::ReadOnly,   "webui",       "Navigate WebUI, open device inspector, switch theme, sync, or open Add Node modal"}
    };
    return kSpecs;
}

namespace {

bool is_safe_identifier_token(const std::string& tok, std::size_t max_len = 64) {
    if (tok.empty() || tok.size() > max_len) return false;
    if (tok[0] == '-' || tok[0] == '/' || tok[0] == '.') return false;
    for (unsigned char ch : tok) {
        const bool ok = std::isalnum(ch) || ch == '_' || ch == '-' || ch == '.' || ch == ':';
        if (!ok) return false;
    }
    return true;
}

bool is_in_list(const std::string& val, std::initializer_list<const char*> items) {
    for (const char* item : items) {
        if (val == item) return true;
    }
    return false;
}

bool token_is_remote_host_flag(const std::string& tok_low) {
    if (tok_low == "/s" || tok_low == "/u" || tok_low == "/p" ||
        tok_low == "-computername" || tok_low == "-cn" ||
        tok_low == "-cimsession" || tok_low == "-pssession" ||
        tok_low == "--host" || tok_low == "-h" ||
        tok_low == "--remote" || tok_low == "-m" || tok_low == "--machine") {
        return true;
    }
    if (tok_low.rfind("/s:", 0) == 0 || tok_low.rfind("/u:", 0) == 0 || tok_low.rfind("/p:", 0) == 0 ||
        tok_low.rfind("--host=", 0) == 0 || tok_low.rfind("-computername=", 0) == 0 ||
        tok_low.rfind("-cn=", 0) == 0 || tok_low.rfind("--machine=", 0) == 0 ||
        tok_low.rfind("--remote=", 0) == 0) {
        return true;
    }
    if (tok_low.rfind("\\\\", 0) == 0 || tok_low.rfind("//", 0) == 0) {
        return true;
    }
    if (tok_low.find('@') != std::string::npos) {
        return true;
    }
    return false;
}

} // namespace

std::string truncate_command_output(const std::string& raw, std::size_t max_bytes) {
    if (max_bytes < 64) max_bytes = 64;
    if (raw.size() <= max_bytes) return raw;
    static const std::string kMarker = "\n...[truncated]";
    const std::size_t keep = (max_bytes > kMarker.size()) ? (max_bytes - kMarker.size()) : 0;
    return raw.substr(0, keep) + kMarker;
}

ReadOnlyCommandSpec parse_read_only_allowlisted_command(const std::string& raw_cmd) {
    ReadOnlyCommandSpec spec;
    std::string cmd = trim_ascii(raw_cmd);
    if (cmd.empty() || cmd.size() > 512) {
        spec.reject_reason = "Command empty or exceeds 512 bytes";
        return spec;
    }

    for (unsigned char ch : cmd) {
        if (ch < 0x20 || ch == 0x7F) {
            spec.reject_reason = "Control characters or multi-line scripts rejected";
            return spec;
        }
        if (ch == ';' || ch == '|' || ch == '&' || ch == '>' || ch == '<' || ch == '`' ||
            ch == '$' || ch == '(' || ch == ')' || ch == '{' || ch == '}' || ch == '@' ||
            ch == '\'' || ch == '"' || ch == '\\' || ch == '*' || ch == '?' ||
            ch == '!' || ch == '%' || ch == '^' || ch == '~') {
            spec.reject_reason = "Shell/PowerShell metacharacter or subexpression syntax rejected";
            return spec;
        }
    }
    if (command_is_destructive(cmd)) {
        spec.reject_reason = "Destructive command keyword rejected";
        return spec;
    }

    std::istringstream iss(cmd);
    std::vector<std::string> raw_toks;
    std::vector<std::string> low_toks;
    std::string tok;
    while (iss >> tok) {
        raw_toks.push_back(tok);
        low_toks.push_back(to_lower_ascii(tok));
        if (raw_toks.size() > 8) {
            spec.reject_reason = "Too many arguments for auto-read-only command";
            return spec;
        }
    }
    if (raw_toks.empty()) {
        spec.reject_reason = "Empty command";
        return spec;
    }

    if (raw_toks[0].find('/') != std::string::npos || raw_toks[0].find(':') != std::string::npos) {
        spec.reject_reason = "Path-qualified executables rejected from auto-read-only allowlist";
        return spec;
    }

    std::string bin = low_toks[0];
    if (bin.size() > 4 && bin.substr(bin.size() - 4) == ".exe") {
        bin.resize(bin.size() - 4);
    }

    if (is_in_list(bin, {
            "powershell", "pwsh", "cmd", "bash", "sh", "zsh", "dash", "ksh", "csh",
            "python", "python3", "perl", "ruby", "node", "wscript", "cscript", "mshta",
            "gps", "gsv", "gci", "gc", "sls", "iex", "irm", "iwr", "ft", "fl",
            "gm", "gwmi", "gcim", "gal", "saps", "spps", "cat", "dir", "ls", "type"
        }) || bin.rfind("get-", 0) == 0 || bin.rfind("invoke-", 0) == 0) {
        spec.reject_reason = "Shell interpreter, PowerShell cmdlet, or alias rejected";
        return spec;
    }

    if (bin == "git") {
        spec.reject_reason = "git removed from read-only allowlist (config/hook code execution risk)";
        return spec;
    }

    for (std::size_t i = 1; i < low_toks.size(); ++i) {
        if (raw_toks[i] == "-H") {
            spec.reject_reason = "Remote host flag (-H) rejected";
            return spec;
        }
        if (low_toks[i] != "-h" && token_is_remote_host_flag(low_toks[i])) {
            spec.reject_reason = "Remote host flag or target rejected: " + raw_toks[i];
            return spec;
        }
    }

    bool flags_ok = false;
    if (bin == "hostname") {
        flags_ok = (low_toks.size() == 1);
    } else if (bin == "whoami") {
        flags_ok = (low_toks.size() == 1) ||
                   (low_toks.size() == 2 && is_in_list(low_toks[1], {"/user", "/groups", "/priv", "/upn", "/fqdn", "/all"}));
    } else if (bin == "uptime") {
        flags_ok = (low_toks.size() == 1) ||
                   (low_toks.size() == 2 && is_in_list(low_toks[1], {"-p", "-s", "--pretty", "--since"}));
    } else if (bin == "uname") {
        flags_ok = (low_toks.size() <= 3);
        for (std::size_t i = 1; flags_ok && i < low_toks.size(); ++i) {
            if (!is_in_list(low_toks[i], {"-a", "-s", "-n", "-r", "-v", "-m", "-p", "-o"})) flags_ok = false;
        }
    } else if (bin == "id") {
        flags_ok = (low_toks.size() == 1) ||
                   (low_toks.size() == 2 && is_in_list(low_toks[1], {"-u", "-g", "-n", "-un", "-gn"}));
    } else if (bin == "df") {
        flags_ok = (low_toks.size() <= 4);
        for (std::size_t i = 1; flags_ok && i < low_toks.size(); ++i) {
            if (!is_in_list(low_toks[i], {"-h", "-t", "-k", "-m", "-p", "-i"}) ||
                (low_toks[i] == "-t" && raw_toks[i] != "-T") ||
                (low_toks[i] == "-p" && raw_toks[i] != "-P")) {
                flags_ok = false;
            }
        }
    } else if (bin == "free") {
        flags_ok = (low_toks.size() <= 3);
        for (std::size_t i = 1; flags_ok && i < low_toks.size(); ++i) {
            if (!is_in_list(low_toks[i], {"-h", "-m", "-g", "-b", "-k"})) flags_ok = false;
        }
    } else if (bin == "ipconfig") {
        flags_ok = (low_toks.size() == 1) ||
                   (low_toks.size() == 2 && is_in_list(low_toks[1], {"/all", "/displaydns"}));
    } else if (bin == "systeminfo") {
        flags_ok = (low_toks.size() == 1) ||
                   (low_toks.size() == 3 && low_toks[1] == "/fo" && is_in_list(low_toks[2], {"table", "list", "csv"}));
    } else if (bin == "tasklist") {
        flags_ok = true;
        for (std::size_t i = 1; flags_ok && i < low_toks.size(); ++i) {
            if (is_in_list(low_toks[i], {"/nh", "/v", "/svc"})) continue;
            if (low_toks[i] == "/fo" && i + 1 < low_toks.size() &&
                is_in_list(low_toks[i + 1], {"table", "list", "csv"})) {
                ++i;
                continue;
            }
            flags_ok = false;
        }
    } else if (bin == "netstat") {
        flags_ok = (low_toks.size() <= 4);
        for (std::size_t i = 1; flags_ok && i < low_toks.size(); ++i) {
            if (!is_in_list(low_toks[i], {"-a", "-n", "-o", "-t", "-u", "-l", "-p", "-r", "-s",
                                          "-an", "-ano", "-tuln", "-tulnp", "-rn"})) {
                flags_ok = false;
            }
        }
    } else if (bin == "route") {
        flags_ok = (low_toks.size() == 1) ||
                   (low_toks.size() == 2 && is_in_list(low_toks[1], {"print", "-n"}));
    } else if (bin == "arp") {
        flags_ok = (low_toks.size() == 2 && is_in_list(low_toks[1], {"-a", "-n", "-an"}));
    } else if (bin == "date") {
        flags_ok = (low_toks.size() == 1) ||
                   (low_toks.size() == 2 && is_in_list(low_toks[1], {"-u", "--utc", "/t"}));
    } else if (bin == "sc") {
        if (low_toks.size() == 2 && is_in_list(low_toks[1], {"query", "queryex"})) {
            flags_ok = true;
        } else if (low_toks.size() == 3 &&
                   is_in_list(low_toks[1], {"query", "queryex", "qc"}) &&
                   is_safe_identifier_token(raw_toks[2], 64)) {
            flags_ok = true;
        }
    } else if (bin == "systemctl") {
        if (low_toks.size() >= 2 && low_toks.size() <= 4 &&
            is_in_list(low_toks[1], {"status", "is-active", "is-enabled", "list-units", "list-unit-files"})) {
            flags_ok = true;
            bool saw_unit = false;
            for (std::size_t i = 2; flags_ok && i < low_toks.size(); ++i) {
                if (low_toks[i] == "--no-pager") continue;
                if (!saw_unit && is_safe_identifier_token(raw_toks[i], 80)) {
                    saw_unit = true;
                    continue;
                }
                flags_ok = false;
            }
        }
    } else if (bin == "lsblk") {
        flags_ok = (low_toks.size() <= 3);
        for (std::size_t i = 1; flags_ok && i < low_toks.size(); ++i) {
            if (!is_in_list(low_toks[i], {"-f", "-b", "-l", "-n"}) && raw_toks[i] != "-J") {
                flags_ok = false;
            }
        }
    } else if (bin == "lscpu") {
        flags_ok = (low_toks.size() == 1) ||
                   (low_toks.size() == 2 && (low_toks[1] == "-e" || low_toks[1] == "-p" || raw_toks[1] == "-J"));
    } else if (bin == "sw_vers") {
        flags_ok = (low_toks.size() == 1) ||
                   (low_toks.size() == 2 && is_in_list(raw_toks[1], {"-productName", "-productVersion", "-buildVersion"}));
    } else {
        spec.reject_reason = "Executable '" + raw_toks[0] + "' is not in strict read-only allowlist";
        return spec;
    }

    if (!flags_ok) {
        spec.reject_reason = "Unallowlisted flags or arguments for '" + bin + "'";
        return spec;
    }

    spec.allowed = true;
    spec.argv = raw_toks;
    spec.max_timeout_sec = 15;
    spec.max_output_bytes = 65536;
    return spec;
}

bool command_is_read_only_allowlisted(const std::string& raw_cmd) {
    return parse_read_only_allowlisted_command(raw_cmd).allowed;
}

ToolSpec get_tool_spec(const std::string& action, const nlohmann::json& params) {
    if (action == "monitoring.service_control" && params.is_object()) {
        const std::string op = to_lower_ascii(params.value("operation", "status"));
        if (op == "status" || op == "list") {
            return {"monitoring.service_control", ToolRisk::ReadOnly, true, 30, RbacRole::ReadOnly, "monitoring", "Check OS service status"};
        }
    }
    if (action == "power.control" && params.is_object()) {
        const std::string mode = to_lower_ascii(params.value("mode", "shutdown"));
        if (mode == "cancel") {
            return {"power.control", ToolRisk::Mutating, true, 15, RbacRole::Technician, "power", "Cancel scheduled shutdown or restart"};
        }
        if (mode == "lock") {
            return {"power.control", ToolRisk::Mutating, true, 15, RbacRole::Technician, "power", "Lock workstation screen"};
        }
    }
    if (action == "shell.exec" && params.is_object()) {
        const std::string cmd = params.value("command", "");
        const std::string sc_risk = to_lower_ascii(params.value("script_risk", ""));
        if (sc_risk == "destructive" || command_is_destructive(cmd)) {
            return {"shell.exec", ToolRisk::Destructive, false, 120, RbacRole::Technician, "shell", "Execute destructive shell command or script"};
        }
        if (sc_risk == "mutating") {
            return {"shell.exec", ToolRisk::Mutating, false, 90, RbacRole::Technician, "shell", "Execute mutating shell command or script"};
        }
        if (command_is_read_only_allowlisted(cmd)) {
            return {"shell.exec", ToolRisk::ReadOnly, true, 15, RbacRole::Technician, "shell", "Execute allowlisted shell-free read-only command"};
        }
    }
    for (const auto& s : all_tool_specs()) {
        if (s.action == action) return s;
    }
    return {action, ToolRisk::Mutating, false, 60, RbacRole::Technician, "custom", "Custom or unregistered tool"};
}

std::string tool_risk_to_string(ToolRisk risk) {
    switch (risk) {
        case ToolRisk::ReadOnly: return "read_only";
        case ToolRisk::Mutating: return "mutating";
        case ToolRisk::Destructive: return "destructive";
    }
    return "mutating";
}

bool is_tool_read_only(const std::string& action, const nlohmann::json& params) {
    return get_tool_spec(action, params).risk == ToolRisk::ReadOnly;
}

bool is_tool_destructive(const std::string& action, const nlohmann::json& params) {
    return get_tool_spec(action, params).risk == ToolRisk::Destructive;
}

bool policy_requires_approval(const std::string& policy_mode, const std::string& action,
                              const nlohmann::json& params) {
    const std::string pm = to_lower_ascii(policy_mode);
    const auto spec = get_tool_spec(action, params);
    if (pm == "strict" || pm == "restricted") return true;
    if (pm == "autonomous" || pm == "automatic" || pm == "full_access") return false;
    return spec.risk != ToolRisk::ReadOnly;
}

std::string policy_decision_to_string(PolicyDecision d) {
    switch (d) {
        case PolicyDecision::Allow: return "allow";
        case PolicyDecision::AllowWithCountdown: return "allow_with_countdown";
        case PolicyDecision::PendingApproval: return "pending_approval";
        case PolicyDecision::Denied: return "denied";
    }
    return "denied";
}

nlohmann::json PolicyVerdict::to_json() const {
    return {
        {"decision", policy_decision_to_string(decision)},
        {"effective_policy", effective_policy},
        {"risk", tool_risk_to_string(risk)},
        {"countdown_sec", countdown_sec},
        {"untrusted_origin", untrusted_origin},
        {"reason", reason}
    };
}

namespace {

int policy_strictness_rank(const std::string& mode, std::string& normalized) {
    const std::string m = to_lower_ascii(trim_ascii(mode));
    if (m == "strict" || m == "restricted") { normalized = "strict"; return 3; }
    if (m == "hybrid") { normalized = "hybrid"; return 2; }
    if (m == "autonomous" || m == "automatic" || m == "full_access") { normalized = "autonomous"; return 1; }
    normalized = "strict";
    return 3;
}

} // namespace

std::string resolve_effective_policy(const std::string& node_group_policy,
                                     const std::string& requested_mode,
                                     const std::string& actor_role) {
    const std::string gp_raw = trim_ascii(node_group_policy).empty() ? "hybrid" : node_group_policy;
    std::string gp_norm;
    const int gp_rank = policy_strictness_rank(gp_raw, gp_norm);

    std::string effective = gp_norm;
    if (!trim_ascii(requested_mode).empty()) {
        std::string req_norm;
        const int req_rank = policy_strictness_rank(requested_mode, req_norm);
        effective = (gp_rank >= req_rank) ? gp_norm : req_norm;
    }

    const auto parsed_role = parse_rbac_role(actor_role);
    if (effective == "autonomous" && (!parsed_role || *parsed_role != RbacRole::Admin)) {
        effective = "hybrid";
    }
    return effective;
}

bool command_is_destructive(const std::string& command_text) {
    if (command_text.empty()) return false;
    const std::string low = to_lower_ascii(command_text);
    static const std::vector<std::string> kNeedles = {
        "shutdown", "reboot", "restart-computer", "stop-computer", "poweroff",
        "halt", "init 0", "init 6", "rm -rf", "rm -fr", "rm -r ", "del /f",
        "del /s", "del /q", "rmdir /s", "rd /s", "remove-item", "format ",
        "diskpart", "mkfs", "dd if=", "vssadmin delete", "bcdedit", "cipher /w"
    };
    for (const auto& nd : kNeedles) {
        if (low.find(nd) != std::string::npos) return true;
    }
    return false;
}

std::string compute_action_params_hash(const std::string& node_id,
                                       const std::string& action,
                                       const nlohmann::json& params) {
    const nlohmann::json norm = params.is_object() ? params : nlohmann::json::object();
    const std::string canonical = node_id + "\n" + action + "\n" + norm.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
    return crypto::sha256_hex(canonical);
}

std::string sanitize_ai_markdown_exfiltration(const std::string& markdown) {
    if (markdown.empty()) return markdown;
    std::string out;
    out.reserve(markdown.size());

    std::size_t i = 0;
    const std::size_t n = markdown.size();
    while (i < n) {
        if (markdown[i] == '!' && i + 1 < n && markdown[i + 1] == '[') {
            const std::size_t close_br = markdown.find(']', i + 2);
            if (close_br != std::string::npos && close_br + 1 < n && markdown[close_br + 1] == '(') {
                const std::size_t close_par = markdown.find(')', close_br + 2);
                if (close_par != std::string::npos) {
                    const std::string alt = markdown.substr(i + 2, close_br - (i + 2));
                    std::string url = trim_ascii(markdown.substr(close_br + 2, close_par - (close_br + 2)));
                    if (url.size() >= 2 && url.front() == '<' && url.back() == '>') {
                        url = trim_ascii(url.substr(1, url.size() - 2));
                    }
                    const std::string ulow = to_lower_ascii(url);
                    if (ulow.rfind("http://", 0) == 0 || ulow.rfind("https://", 0) == 0 ||
                        ulow.rfind("//", 0) == 0 || ulow.rfind("data:", 0) == 0 ||
                        ulow.rfind("javascript:", 0) == 0) {
                        out += "[blocked external image: " + alt + "]";
                        i = close_par + 1;
                        continue;
                    }
                }
            }
        }
        if (markdown[i] == '[') {
            const std::size_t close_br = markdown.find(']', i + 1);
            if (close_br != std::string::npos && close_br + 1 < n && markdown[close_br + 1] == '(') {
                const std::size_t close_par = markdown.find(')', close_br + 2);
                if (close_par != std::string::npos) {
                    const std::string label = markdown.substr(i + 1, close_br - (i + 1));
                    std::string url = trim_ascii(markdown.substr(close_br + 2, close_par - (close_br + 2)));
                    if (url.size() >= 2 && url.front() == '<' && url.back() == '>') {
                        url = trim_ascii(url.substr(1, url.size() - 2));
                    }
                    const std::string ulow = to_lower_ascii(url);
                    if (ulow.rfind("javascript:", 0) == 0 || ulow.rfind("data:", 0) == 0 ||
                        ulow.rfind("vbscript:", 0) == 0) {
                        out += label + " [blocked unsafe link]";
                        i = close_par + 1;
                        continue;
                    }
                }
            }
        }
        if (markdown[i] == '<' && i + 1 < n) {
            std::size_t tstart = i + 1;
            if (markdown[tstart] == '/') ++tstart;
            std::size_t tend = tstart;
            while (tend < n && std::isalpha(static_cast<unsigned char>(markdown[tend]))) ++tend;
            const std::string tag = to_lower_ascii(markdown.substr(tstart, tend - tstart));
            static const std::vector<std::string> kBlockedTags = {
                "img", "script", "iframe", "object", "embed", "svg", "link",
                "meta", "form", "style", "video", "audio", "source", "base", "applet",
                "a", "details", "body", "div", "input", "marquee", "foreignobject",
                "math", "button", "textarea", "select"
            };
            if (std::find(kBlockedTags.begin(), kBlockedTags.end(), tag) != kBlockedTags.end()) {
                const std::size_t gt = markdown.find('>', tend);
                if (gt != std::string::npos) {
                    out += "[blocked html tag: " + tag + "]";
                    i = gt + 1;
                    continue;
                }
            }
        }
        out.push_back(markdown[i]);
        ++i;
    }
    return out;
}

bool validate_strong_password(const std::string& password, std::string& error_out) {
    if (password.size() < 12 || password.size() > 128) {
        error_out = "Password must be 12 to 128 characters.";
        return false;
    }
    bool has_alpha = false;
    bool has_digit = false;
    for (unsigned char c : password) {
        if (std::isalpha(c)) has_alpha = true;
        if (std::isdigit(c)) has_digit = true;
    }
    if (!has_alpha || !has_digit) {
        error_out = "Password must contain at least one letter and one digit.";
        return false;
    }
    error_out.clear();
    return true;
}

ApprovalCheckResult verify_and_consume_approval(
    ApprovalRecord& record,
    const std::string& node_id,
    const std::string& action,
    const nlohmann::json& params,
    const std::string& approver_role,
    std::int64_t now_epoch) {
    if (record.consumed) {
        return {false, "Approval already consumed (replay blocked)"};
    }
    if (record.expires_at_epoch > 0 && now_epoch > record.expires_at_epoch) {
        return {false, "Approval token expired"};
    }
    const auto parsed_role = parse_rbac_role(approver_role);
    if (!parsed_role || !role_has_capability(*parsed_role, "approve_actions")) {
        return {false, "Approver role '" + approver_role + "' is not authorized to approve actions"};
    }
    if (!role_can_execute_action(*parsed_role, action, params)) {
        return {false, "Approver role '" + approver_role + "' lacks permission for action '" + action + "'"};
    }
    const std::string got_hash = compute_action_params_hash(node_id, action, params);
    if (record.params_hash.empty() || !crypto::constant_time_equals(got_hash, record.params_hash)) {
        return {false, "Approval parameter hash mismatch (tampered target/action/params)"};
    }
    record.consumed = true;
    return {true, ""};
}

PolicyVerdict enforce_policy(
    const std::string& node,
    const std::string& action,
    const nlohmann::json& params,
    const std::string& actor,
    const std::string& source,
    const std::string& actor_role,
    const std::string& node_group_policy,
    const std::string& requested_mode,
    const std::string& approver,
    bool untrusted_origin) {
    (void)node;
    (void)actor;
    PolicyVerdict v;
    v.effective_params = params.is_object() ? params : nlohmann::json::object();
    v.untrusted_origin = untrusted_origin;

    const auto spec = get_tool_spec(action, v.effective_params);
    v.risk = spec.risk;
    v.effective_policy = resolve_effective_policy(node_group_policy, requested_mode, actor_role);

    if (action == "shell.exec" && spec.risk == ToolRisk::ReadOnly) {
        const auto ro = parse_read_only_allowlisted_command(v.effective_params.value("command", ""));
        if (ro.allowed) {
            v.effective_params["direct_argv"] = ro.argv;
            v.effective_params["read_only_shell_free"] = true;
            const int req_to = v.effective_params.value("timeout_sec", ro.max_timeout_sec);
            v.effective_params["timeout_sec"] = std::clamp(req_to, 1, ro.max_timeout_sec);
            const std::size_t req_out = v.effective_params.value("max_output_bytes", ro.max_output_bytes);
            v.effective_params["max_output_bytes"] = std::min<std::size_t>(
                std::max<std::size_t>(req_out, 256), ro.max_output_bytes);
        }
    }

    const auto parsed_role = parse_rbac_role(actor_role);
    if (!parsed_role) {
        v.decision = PolicyDecision::Denied;
        v.reason = "Invalid or missing RBAC role '" + actor_role + "'";
        return v;
    }
    if (!role_can_execute_action(*parsed_role, action, v.effective_params)) {
        v.decision = PolicyDecision::Denied;
        v.reason = "RBAC denied: role '" + rbac_role_to_string(*parsed_role) +
                   "' is not permitted to execute '" + action + "' (risk=" + tool_risk_to_string(spec.risk) + ")";
        return v;
    }

    if (to_lower_ascii(source) == "approved" && !trim_ascii(approver).empty()) {
        if (!role_has_capability(*parsed_role, "approve_actions")) {
            v.decision = PolicyDecision::Denied;
            v.reason = "RBAC denied: role '" + rbac_role_to_string(*parsed_role) + "' cannot approve actions";
            return v;
        }
        v.decision = PolicyDecision::Allow;
        v.reason = "Approved by " + approver;
        return v;
    }

    if (!untrusted_origin &&
        ((action == "power.control" && to_lower_ascii(v.effective_params.value("mode", "")) == "cancel") ||
         (action == "patch.reboot_schedule" && v.effective_params.value("cancel", false)))) {
        v.decision = PolicyDecision::Allow;
        v.reason = "Defensive abort permitted for authorized role (" + rbac_role_to_string(*parsed_role) + ")";
        return v;
    }

    if (untrusted_origin || to_lower_ascii(source) == "chat_react") {
        v.untrusted_origin = true;
        v.decision = PolicyDecision::PendingApproval;
        v.reason = "Prompt-injection guard: action '" + action +
                   "' originated from untrusted tool output and requires explicit human approval";
        return v;
    }

    if (v.effective_policy == "strict") {
        v.decision = PolicyDecision::PendingApproval;
        v.reason = "Strict policy requires explicit approval for '" + action + "' (source=" + source + ")";
        return v;
    }

    if (v.effective_policy == "hybrid") {
        if (spec.risk == ToolRisk::ReadOnly) {
            v.decision = PolicyDecision::Allow;
            v.reason = "Hybrid policy allows read-only action '" + action + "'";
            return v;
        }
        v.decision = PolicyDecision::PendingApproval;
        v.reason = "Hybrid policy requires approval for " + tool_risk_to_string(spec.risk) +
                   " action '" + action + "' (source=" + source + ")";
        return v;
    }

    if (spec.risk == ToolRisk::Destructive) {
        constexpr int kDefaultCountdownSec = 15;
        v.decision = PolicyDecision::AllowWithCountdown;
        v.countdown_sec = kDefaultCountdownSec;
        if (action == "power.control") {
            const std::string mode = to_lower_ascii(v.effective_params.value("mode", "shutdown"));
            if (mode == "shutdown" || mode == "restart") {
                const int cur_delay = v.effective_params.value("delay_sec", 0);
                v.effective_params["delay_sec"] = std::max(kDefaultCountdownSec, cur_delay);
                v.countdown_sec = v.effective_params["delay_sec"].get<int>();
            }
        } else if (action == "patch.reboot_schedule" && !v.effective_params.value("cancel", false)) {
            const int cur_delay = v.effective_params.value("delay_sec", 0);
            v.effective_params["delay_sec"] = std::max(kDefaultCountdownSec, cur_delay);
            v.countdown_sec = v.effective_params["delay_sec"].get<int>();
        }
        v.reason = "Autonomous mode allows destructive action '" + action +
                   "' with " + std::to_string(v.countdown_sec) + "s cancelable countdown";
        return v;
    }

    v.decision = PolicyDecision::Allow;
    v.reason = "Autonomous mode allows '" + action + "'";
    return v;
}

std::optional<RbacRole> parse_rbac_role(const std::string& role_str) {
    const std::string r = to_lower_ascii(trim_ascii(role_str));
    if (r == "admin" || r == "administrator") return RbacRole::Admin;
    if (r == "technician" || r == "tech" || r == "operator") return RbacRole::Technician;
    if (r == "readonly" || r == "read_only" || r == "viewer" || r == "auditor") return RbacRole::ReadOnly;
    if (r == "client_portal" || r == "client" || r == "customer") return RbacRole::ClientPortal;
    return std::nullopt;
}

std::string rbac_role_to_string(RbacRole role) {
    switch (role) {
        case RbacRole::Admin: return "admin";
        case RbacRole::Technician: return "technician";
        case RbacRole::ReadOnly: return "readonly";
        case RbacRole::ClientPortal: return "client_portal";
    }
    return "readonly";
}

bool role_can_execute_action(RbacRole role, const std::string& action, const nlohmann::json& params) {
    if (role == RbacRole::Admin) return true;
    const auto spec = get_tool_spec(action, params);
    if (role == RbacRole::ClientPortal) {
        if (action == "system.env") return false;
        return spec.risk == ToolRisk::ReadOnly &&
               static_cast<int>(spec.min_role) <= static_cast<int>(RbacRole::ReadOnly) &&
               (spec.category == "system" || spec.category == "inventory" || spec.category == "compliance");
    }
    return static_cast<int>(role) >= static_cast<int>(spec.min_role);
}

bool role_has_capability(RbacRole role, const std::string& capability) {
    if (role == RbacRole::Admin) return true;
    const std::string cap = to_lower_ascii(capability);
    if (cap == "read_fleet" || cap == "read_reports" || cap == "read_tickets") {
        return true;
    }
    if (cap == "create_ticket") {
        return role == RbacRole::ClientPortal || role == RbacRole::Technician;
    }
    if (cap == "read_audit" || cap == "read_compliance" || cap == "read_alerts") {
        return role == RbacRole::ReadOnly || role == RbacRole::Technician;
    }
    if (cap == "execute_actions" || cap == "approve_actions" || cap == "manage_alerts" ||
        cap == "manage_tickets" || cap == "run_scripts" || cap == "run_patches") {
        return role == RbacRole::Technician;
    }
    return false;
}

std::string compute_audit_chain_hash(
    std::int64_t seq_id,
    const std::string& created_at,
    const std::string& actor,
    const std::string& actor_role,
    const std::string& action,
    const std::string& target_node,
    const std::string& approver,
    const std::string& status,
    const std::string& prev_hash) {
    std::ostringstream oss;
    oss << seq_id << "|" << created_at << "|" << actor << "|" << actor_role << "|"
        << action << "|" << target_node << "|" << approver << "|" << status << "|" << prev_hash;
    return crypto::sha256_hex(oss.str());
}

PredictiveHealthReport evaluate_predictive_health(
    const std::vector<TelemetrySample>& samples,
    double current_disk_pct,
    double current_ram_pct,
    double current_cpu_temp_c,
    double current_gpu_temp_c,
    bool smart_healthy) {
    PredictiveHealthReport r;

    const std::int64_t span_sec = (samples.size() >= 2)
        ? (samples.back().timestamp_epoch - samples.front().timestamp_epoch)
        : 0;
    if (samples.size() < 6 || span_sec < 1800) {
        r.sufficient_data = false;
        r.status = "collecting_data";
        r.health_score = -1;
        r.disk_daily_growth_pct = 0.0;
        r.ram_slope_pct_per_hour = 0.0;
        r.days_until_disk_full = -1;
        r.findings.push_back(
            "Collecting baseline telemetry data (" + std::to_string(samples.size()) +
            "/6 samples, " + std::to_string(std::max<std::int64_t>(0, span_sec / 60)) +
            "/30 min window).");
        if (!smart_healthy) {
            r.findings.push_back("Disk SMART health warning detected — immediate backup and replacement recommended.");
        }
        return r;
    }

    r.sufficient_data = true;
    r.status = "ready";
    int score = 100;

    if (!smart_healthy) {
        score -= 35;
        r.findings.push_back("Disk SMART health warning detected — immediate backup and replacement recommended.");
    }
    if (current_disk_pct >= 92.0) {
        score -= 28;
        r.findings.push_back("Critical storage exhaustion (>= 92% used).");
    } else if (current_disk_pct >= 80.0) {
        score -= 12;
        r.findings.push_back("Elevated storage utilization (>= 80% used).");
    }
    if (current_ram_pct >= 92.0) {
        score -= 18;
        r.findings.push_back("Critical memory pressure (>= 92% used).");
    } else if (current_ram_pct >= 82.0) {
        score -= 8;
    }
    if (current_cpu_temp_c >= 88.0 || current_gpu_temp_c >= 88.0) {
        r.thermal_risk = true;
        score -= 22;
        r.findings.push_back("Critical thermal threshold reached (>= 88 C).");
    } else if (current_cpu_temp_c >= 78.0 || current_gpu_temp_c >= 78.0) {
        r.thermal_risk = true;
        score -= 10;
        r.findings.push_back("Sustained elevated hardware temperature (>= 78 C).");
    }

    {
        const double t0 = static_cast<double>(samples.front().timestamp_epoch);
        double sum_x = 0.0, sum_xx = 0.0;
        double sum_d = 0.0, sum_xd = 0.0;
        double sum_r = 0.0, sum_xr = 0.0;
        double cpu_sum = 0.0;
        const double n = static_cast<double>(samples.size());

        for (const auto& s : samples) {
            const double x_hours = (static_cast<double>(s.timestamp_epoch) - t0) / 3600.0;
            sum_x += x_hours;
            sum_xx += x_hours * x_hours;
            sum_d += s.disk_pct;
            sum_xd += x_hours * s.disk_pct;
            sum_r += s.ram_pct;
            sum_xr += x_hours * s.ram_pct;
            cpu_sum += s.cpu_pct;
        }
        const double denom = n * sum_xx - sum_x * sum_x;
        if (denom > 1e-6) {
            const double disk_per_hour = (n * sum_xd - sum_x * sum_d) / denom;
            r.disk_daily_growth_pct = std::round(disk_per_hour * 24.0 * 100.0) / 100.0;
            r.ram_slope_pct_per_hour = std::round(((n * sum_xr - sum_x * sum_r) / denom) * 100.0) / 100.0;

            if (r.disk_daily_growth_pct > 0.15 && current_disk_pct < 100.0) {
                const double rem = std::max(0.0, 100.0 - current_disk_pct);
                r.days_until_disk_full = static_cast<int>(std::ceil(rem / r.disk_daily_growth_pct));
                if (r.days_until_disk_full <= 14) {
                    score -= 18;
                    r.findings.push_back("Predicted storage exhaustion in ~" + std::to_string(r.days_until_disk_full) + " day(s) at current growth rate.");
                } else if (r.days_until_disk_full <= 30) {
                    score -= 8;
                    r.findings.push_back("Disk usage trending upward (~" + std::to_string(r.days_until_disk_full) + " days until full).");
                }
            }
            if (r.ram_slope_pct_per_hour > 1.5 && current_ram_pct >= 65.0) {
                score -= 12;
                r.findings.push_back("Potential memory leak trend detected (+" + std::to_string(r.ram_slope_pct_per_hour).substr(0, 4) + "% RAM/hr).");
            }
        }

        const double cpu_mean = cpu_sum / n;
        double var_sum = 0.0;
        for (const auto& s : samples) {
            const double diff = s.cpu_pct - cpu_mean;
            var_sum += diff * diff;
        }
        const double cpu_std = std::sqrt(var_sum / n);
        const double latest_cpu = samples.back().cpu_pct;
        if (latest_cpu >= 85.0 && cpu_std > 1.0 && (latest_cpu - cpu_mean) / cpu_std >= 2.2) {
            r.cpu_anomaly = true;
            score -= 12;
            r.findings.push_back("Statistical CPU spike anomaly detected above historical baseline.");
        }
    }

    r.health_score = std::clamp(score, 0, 100);
    if (r.findings.empty()) {
        r.findings.push_back("All telemetry trends within nominal operating bounds.");
    }
    return r;
}

nlohmann::json evaluate_compliance_frameworks(const nlohmann::json& ev) {
    const bool av_enabled = ev.value("av_enabled", false);
    const bool firewall_enabled = ev.value("firewall_enabled", false);
    const bool disk_encrypted = ev.value("disk_encrypted", false);
    const bool patches_current = ev.contains("patches_current")
        ? ev.value("patches_current", false)
        : (ev.contains("pending_critical_patches") ? (ev.value("pending_critical_patches", 1) == 0) : false);
    const bool audit_chain_valid = ev.value("audit_chain_valid", true);
    const bool mtls_enforced = ev.value("mtls_enforced", true);
    const bool rbac_enabled = ev.value("rbac_enabled", true);
    const bool backup_recent = ev.value("backup_recent", false) || ev.value("backup_present", false);
    const bool screen_lock_policy = ev.value("screen_lock_policy", true);

    auto make_ctrl = [](const std::string& id, const std::string& title, bool pass, const std::string& detail) {
        return nlohmann::json{{"id", id}, {"title", title}, {"passed", pass}, {"detail", detail}};
    };

    auto finalize = [](const std::string& fw, const nlohmann::json& ctrls) {
        ComplianceResult cr;
        cr.framework = fw;
        cr.controls = ctrls;
        cr.total = static_cast<int>(ctrls.size());
        for (const auto& c : ctrls) {
            if (c.value("passed", false)) cr.passed++;
        }
        cr.score = cr.total > 0 ? static_cast<int>(std::round((100.0 * cr.passed) / cr.total)) : 0;
        return cr.to_json();
    };

    nlohmann::json kvkk = nlohmann::json::array({
        make_ctrl("KVKK-12.1", "Encrypted Transport & Node Authentication (TLS 1.3 mTLS)", mtls_enforced, mtls_enforced ? "Enforced" : "Disabled"),
        make_ctrl("KVKK-12.2", "Role-Based Access Control & Least Privilege", rbac_enabled, rbac_enabled ? "RBAC Active" : "Unrestricted"),
        make_ctrl("KVKK-12.3", "Tamper-Evident Access & Operations Audit Log", audit_chain_valid, audit_chain_valid ? "SHA-256 Chain Verified" : "Integrity Warning"),
        make_ctrl("KVKK-12.4", "Endpoint Malware Protection & Host Firewall", av_enabled && firewall_enabled, (av_enabled && firewall_enabled) ? "Active" : "Missing AV or Firewall"),
        make_ctrl("KVKK-12.5", "Data-at-Rest Storage Encryption (BitLocker / LUKS)", disk_encrypted, disk_encrypted ? "Protected" : "Not detected")
    });

    nlohmann::json iso = nlohmann::json::array({
        make_ctrl("ISO-A.8.7",  "Protection Against Malware (AV/EDR)", av_enabled, av_enabled ? "Active" : "Inactive"),
        make_ctrl("ISO-A.8.8",  "Management of Technical Vulnerabilities (OS Patching)", patches_current, patches_current ? "No critical patches pending" : "Updates pending"),
        make_ctrl("ISO-A.8.13", "Information Backup & Recovery Points", backup_recent, backup_recent ? "Backup/VSS present" : "No recent restore point"),
        make_ctrl("ISO-A.8.15", "Immutable Logging & Audit Verification", audit_chain_valid, audit_chain_valid ? "Verified" : "Failed"),
        make_ctrl("ISO-A.8.20", "Network Security & Firewall Filtering", firewall_enabled && mtls_enforced, (firewall_enabled && mtls_enforced) ? "Enforced" : "Incomplete"),
        make_ctrl("ISO-A.8.24", "Use of Cryptography (ECDSA P-256 + Disk Encryption)", mtls_enforced && disk_encrypted, (mtls_enforced && disk_encrypted) ? "Compliant" : "Partial")
    });

    nlohmann::json soc2 = nlohmann::json::array({
        make_ctrl("SOC2-CC6.1", "Logical Access Security & RBAC", rbac_enabled && mtls_enforced, (rbac_enabled && mtls_enforced) ? "Active" : "Incomplete"),
        make_ctrl("SOC2-CC6.6", "Boundary Protection (Host Firewall)", firewall_enabled, firewall_enabled ? "Enabled" : "Disabled"),
        make_ctrl("SOC2-CC6.7", "Data Encryption in Transit & At Rest", mtls_enforced && disk_encrypted, (mtls_enforced && disk_encrypted) ? "Protected" : "Partial"),
        make_ctrl("SOC2-CC6.8", "Malicious Software Prevention", av_enabled, av_enabled ? "Active" : "Inactive"),
        make_ctrl("SOC2-CC7.2", "System Monitoring & Immutable Audit Trail", audit_chain_valid, audit_chain_valid ? "Verified" : "Invalid"),
        make_ctrl("SOC2-CC8.1", "Patch & Change Control Posture", patches_current && screen_lock_policy, patches_current ? "Up to date" : "Pending updates")
    });

    const auto kvkk_res = finalize("KVKK", kvkk);
    const auto iso_res = finalize("ISO27001", iso);
    const auto soc2_res = finalize("SOC2", soc2);
    const int overall = static_cast<int>(std::round(
        (kvkk_res.value("score", 0) + iso_res.value("score", 0) + soc2_res.value("score", 0)) / 3.0));

    return {
        {"assessment_type", "internal_control_checklist"},
        {"disclaimer", "Internal control self-assessment checklist only; does not constitute formal KVKK, ISO 27001, or SOC 2 certification."},
        {"overall_score", overall},
        {"frameworks", nlohmann::json::array({kvkk_res, iso_res, soc2_res})}
    };
}

std::vector<ImportedRmmDevice> parse_competitor_rmm_export(
    const std::string& raw_payload,
    const std::string& source_hint) {
    std::vector<ImportedRmmDevice> out;
    constexpr std::size_t kMaxImportBytes = 2 * 1024 * 1024;
    constexpr std::size_t kMaxImportRows = 5000;
    if (raw_payload.size() > kMaxImportBytes) return out;
    const std::string trimmed = trim_ascii(raw_payload);
    if (trimmed.empty()) return out;

    auto sanitize_field = [](const std::string& v, std::size_t max_len = 128) -> std::string {
        std::string cleaned;
        cleaned.reserve(std::min(v.size(), max_len));
        bool in_tag = false;
        for (unsigned char ch : v) {
            if (ch == '<') { in_tag = true; continue; }
            if (ch == '>') { in_tag = false; continue; }
            if (in_tag) continue;
            if (ch < 0x20 || ch == 0x7F) continue;
            cleaned.push_back(static_cast<char>(ch));
            if (cleaned.size() >= max_len) break;
        }
        cleaned = trim_ascii(cleaned);
        while (!cleaned.empty() && (cleaned.front() == '=' || cleaned.front() == '+' || cleaned.front() == '@')) {
            cleaned.erase(cleaned.begin());
        }
        return trim_ascii(cleaned);
    };

    if (trimmed.front() == '[' || trimmed.front() == '{') {
        const auto j = nlohmann::json::parse(trimmed, nullptr, false);
        nlohmann::json arr = nlohmann::json::array();
        if (j.is_array()) arr = j;
        else if (j.is_object()) {
            for (const char* k : {"devices", "agents", "items", "endpoints", "nodes", "data"}) {
                if (j.contains(k) && j[k].is_array()) { arr = j[k]; break; }
            }
        }
        for (const auto& it : arr) {
            if (out.size() >= kMaxImportRows) break;
            if (!it.is_object()) continue;
            auto pick = [&](std::initializer_list<const char*> keys, const std::string& def = "", std::size_t max_len = 128) -> std::string {
                for (const char* k : keys) {
                    const std::string kl = to_lower_ascii(k);
                    for (auto kv = it.begin(); kv != it.end(); ++kv) {
                        if (to_lower_ascii(kv.key()) == kl && kv.value().is_string()) {
                            const std::string val = sanitize_field(kv.value().get<std::string>(), max_len);
                            if (!val.empty()) return val;
                        }
                    }
                }
                return def;
            };
            ImportedRmmDevice d;
            d.source_rmm = sanitize_field(source_hint, 32);
            d.organization = pick({"organization", "org", "organizationName", "msp"}, "Default Organization");
            d.client = pick({"client", "customer", "customerName", "company", "organizationName"}, "Imported Client");
            d.site = pick({"site", "siteName", "location", "locationName", "folder"}, "Primary Site");
            d.group_name = pick({"group", "deviceGroup", "policy", "role", "deviceType"}, "Imported Devices");
            d.hostname = pick({"hostname", "systemName", "deviceName", "name", "computerName", "dnsName"});
            d.ip = pick({"ip", "ipAddress", "localIp", "privateIp", "lastIp"}, "", 64);
            d.mac_address = pick({"mac", "macAddress", "mac_address"}, "", 32);
            d.platform = to_lower_ascii(pick({"platform", "os", "osName", "operatingSystem"}, "windows"));
            d.role = to_lower_ascii(pick({"role", "deviceType", "nodeClass"}, "workstation"));
            if (!d.hostname.empty()) out.push_back(std::move(d));
        }
        return out;
    }

    std::istringstream iss(trimmed);
    std::string header_line;
    if (!std::getline(iss, header_line)) return out;
    if (header_line.size() >= 3 && static_cast<unsigned char>(header_line[0]) == 0xEF &&
        static_cast<unsigned char>(header_line[1]) == 0xBB && static_cast<unsigned char>(header_line[2]) == 0xBF) {
        header_line.erase(0, 3);
    }
    const auto headers_raw = parse_csv_row(header_line);
    std::vector<std::string> headers;
    for (const auto& h : headers_raw) headers.push_back(to_lower_ascii(h));

    auto find_col = [&](std::initializer_list<const char*> names) -> int {
        for (const char* nm : names) {
            for (std::size_t i = 0; i < headers.size(); ++i) {
                if (headers[i] == nm || headers[i].find(nm) != std::string::npos) {
                    return static_cast<int>(i);
                }
            }
        }
        return -1;
    };

    const int col_host = find_col({"hostname", "system name", "device name", "agent name", "computer name", "machine name", "name"});
    const int col_client = find_col({"customer", "client", "organization", "company", "account"});
    const int col_site = find_col({"site", "location", "folder", "branch"});
    const int col_group = find_col({"group", "policy", "device type", "role", "class"});
    const int col_ip = find_col({"ip address", "private ip", "local ip", "last ip", "ip"});
    const int col_mac = find_col({"mac address", "mac"});
    const int col_os = find_col({"operating system", "os name", "platform", "os"});

    std::string line;
    while (std::getline(iss, line)) {
        if (out.size() >= kMaxImportRows) break;
        if (trim_ascii(line).empty()) continue;
        const auto row = parse_csv_row(line);
        auto get = [&](int idx, const std::string& def = "") -> std::string {
            if (idx < 0 || static_cast<std::size_t>(idx) >= row.size()) {
                return def;
            }
            const std::string cleaned = sanitize_field(row[static_cast<std::size_t>(idx)]);
            return cleaned.empty() ? def : cleaned;
        };
        ImportedRmmDevice d;
        d.source_rmm = sanitize_field(source_hint, 32);
        d.organization = "Default Organization";
        d.client = get(col_client, "Imported Client");
        d.site = get(col_site, "Primary Site");
        d.group_name = get(col_group, "Imported Devices");
        d.hostname = get(col_host);
        d.ip = get(col_ip);
        d.mac_address = get(col_mac);
        const std::string os_raw = to_lower_ascii(get(col_os, "windows"));
        d.platform = (os_raw.find("linux") != std::string::npos || os_raw.find("ubuntu") != std::string::npos ||
                      os_raw.find("debian") != std::string::npos || os_raw.find("centos") != std::string::npos)
            ? "linux" : "windows";
        d.role = (os_raw.find("server") != std::string::npos) ? "server" : "workstation";
        if (!d.hostname.empty()) out.push_back(std::move(d));
    }
    return out;
}

bool parse_snmp_oid(const std::string& oid_str, std::vector<std::uint32_t>& out_arcs) {
    out_arcs.clear();
    std::string s = trim_ascii(oid_str);
    if (!s.empty() && s.front() == '.') s.erase(s.begin());
    if (s.empty()) return false;
    std::istringstream iss(s);
    std::string tok;
    while (std::getline(iss, tok, '.')) {
        if (tok.empty()) return false;
        for (char ch : tok) {
            if (!std::isdigit(static_cast<unsigned char>(ch))) return false;
        }
        try {
            const unsigned long v = std::stoul(tok);
            out_arcs.push_back(static_cast<std::uint32_t>(v));
        } catch (...) {
            return false;
        }
    }
    return out_arcs.size() >= 2 && out_arcs[0] <= 2 && out_arcs[1] < 40;
}

std::vector<std::uint8_t> encode_snmp_v2c_get(
    const std::string& community,
    std::int32_t request_id,
    const std::string& oid_str) {
    std::vector<std::uint32_t> arcs;
    if (!parse_snmp_oid(oid_str, arcs)) return {};

    std::vector<std::uint8_t> oid_bytes;
    oid_bytes.push_back(static_cast<std::uint8_t>(arcs[0] * 40 + arcs[1]));
    for (std::size_t i = 2; i < arcs.size(); ++i) {
        std::uint32_t v = arcs[i];
        std::vector<std::uint8_t> enc;
        enc.push_back(static_cast<std::uint8_t>(v & 0x7F));
        v >>= 7;
        while (v > 0) {
            enc.push_back(static_cast<std::uint8_t>((v & 0x7F) | 0x80));
            v >>= 7;
        }
        for (auto it = enc.rbegin(); it != enc.rend(); ++it) oid_bytes.push_back(*it);
    }

    auto varbind_inner = ber_tlv(0x06, oid_bytes);
    auto null_val = ber_tlv(0x05, {});
    varbind_inner.insert(varbind_inner.end(), null_val.begin(), null_val.end());
    auto varbind = ber_tlv(0x30, varbind_inner);
    auto varbind_list = ber_tlv(0x30, varbind);

    std::vector<std::uint8_t> pdu_inner;
    auto rid = ber_int(request_id);
    auto err_st = ber_int(0);
    auto err_idx = ber_int(0);
    pdu_inner.insert(pdu_inner.end(), rid.begin(), rid.end());
    pdu_inner.insert(pdu_inner.end(), err_st.begin(), err_st.end());
    pdu_inner.insert(pdu_inner.end(), err_idx.begin(), err_idx.end());
    pdu_inner.insert(pdu_inner.end(), varbind_list.begin(), varbind_list.end());
    auto pdu = ber_tlv(0xA0, pdu_inner); // GetRequest-PDU

    std::vector<std::uint8_t> msg_inner;
    auto ver = ber_int(1); // SNMPv2c = 1
    std::vector<std::uint8_t> comm_bytes(community.begin(), community.end());
    auto comm = ber_tlv(0x04, comm_bytes);
    msg_inner.insert(msg_inner.end(), ver.begin(), ver.end());
    msg_inner.insert(msg_inner.end(), comm.begin(), comm.end());
    msg_inner.insert(msg_inner.end(), pdu.begin(), pdu.end());
    return ber_tlv(0x30, msg_inner);
}

SnmpDecodedValue decode_snmp_v2c_response(const std::vector<std::uint8_t>& pkt) {
    SnmpDecodedValue out;
    if (pkt.empty() || pkt.size() > 65535) {
        out.error = "Invalid SNMP packet size";
        return out;
    }
    std::size_t pos = 0;
    std::size_t len = 0;
    if (pos >= pkt.size() || pkt[pos++] != 0x30 || !ber_read_len(pkt, pos, len)) {
        out.error = "Invalid SNMP outer SEQUENCE";
        return out;
    }
    std::int64_t ver = 0;
    if (!ber_read_int(pkt, pos, ver)) { out.error = "Invalid SNMP version"; return out; }
    if (pos >= pkt.size() || pkt[pos++] != 0x04 || !ber_read_len(pkt, pos, len)) {
        out.error = "Invalid SNMP community";
        return out;
    }
    pos += len; // safe: ber_read_len verified len <= pkt.size() - pos
    if (pos >= pkt.size() || pkt[pos++] != 0xA2 || !ber_read_len(pkt, pos, len)) {
        out.error = "Expected GetResponse-PDU (0xA2)";
        return out;
    }
    std::int64_t req_id = 0, err_st = 0, err_idx = 0;
    if (!ber_read_int(pkt, pos, req_id) || !ber_read_int(pkt, pos, err_st) || !ber_read_int(pkt, pos, err_idx)) {
        out.error = "Invalid SNMP PDU header";
        return out;
    }
    out.request_id = static_cast<std::int32_t>(req_id);
    out.error_status = static_cast<std::int32_t>(err_st);
    if (err_st != 0) {
        out.error = "SNMP agent returned error_status=" + std::to_string(err_st);
        return out;
    }
    if (pos >= pkt.size() || pkt[pos++] != 0x30 || !ber_read_len(pkt, pos, len)) {
        out.error = "Invalid VarBindList";
        return out;
    }
    if (pos >= pkt.size() || pkt[pos++] != 0x30 || !ber_read_len(pkt, pos, len)) {
        out.error = "Invalid VarBind";
        return out;
    }
    if (pos >= pkt.size() || pkt[pos++] != 0x06 || !ber_read_len(pkt, pos, len) || len == 0 || len > 128) {
        out.error = "Invalid VarBind OID";
        return out;
    }
    const std::size_t oid_end = pos + len;
    std::ostringstream oid_oss;
    const std::uint8_t first = pkt[pos++];
    oid_oss << (first / 40) << "." << (first % 40);
    std::uint32_t acc = 0;
    int arc_count = 2;
    int subid_bytes = 0;
    bool in_subid = false;
    while (pos < oid_end) {
        const std::uint8_t b = pkt[pos++];
        in_subid = true;
        if (++subid_bytes > 5) { out.error = "OID sub-identifier overflow"; return out; }
        acc = (acc << 7) | (b & 0x7F);
        if ((b & 0x80) == 0) {
            if (++arc_count > 64) { out.error = "OID arc count limit exceeded"; return out; }
            oid_oss << "." << acc;
            acc = 0;
            subid_bytes = 0;
            in_subid = false;
        }
    }
    if (in_subid) {
        out.error = "Truncated OID sub-identifier";
        return out;
    }
    out.oid = oid_oss.str();

    if (pos >= pkt.size()) { out.error = "Truncated VarBind value"; return out; }
    const std::uint8_t vtag = pkt[pos];
    if (vtag == 0x04) {
        pos++;
        if (!ber_read_len(pkt, pos, len)) { out.error = "Invalid OctetString"; return out; }
        out.type = "string";
        out.value.assign(reinterpret_cast<const char*>(pkt.data() + pos), len);
        out.ok = true;
    } else if (vtag == 0x02 || vtag == 0x41 || vtag == 0x42 || vtag == 0x43 || vtag == 0x46) {
        std::int64_t iv = 0;
        if (!ber_read_int(pkt, pos, iv)) { out.error = "Invalid integer value"; return out; }
        out.type = (vtag == 0x43) ? "timeticks" : "integer";
        out.value = std::to_string(iv);
        out.ok = true;
    } else if (vtag == 0x40) {
        pos++;
        if (!ber_read_len(pkt, pos, len) || len != 4) { out.error = "Invalid IpAddress"; return out; }
        out.type = "ipaddress";
        out.value = std::to_string(pkt[pos]) + "." + std::to_string(pkt[pos + 1]) + "." +
                    std::to_string(pkt[pos + 2]) + "." + std::to_string(pkt[pos + 3]);
        out.ok = true;
    } else if (vtag == 0x05) {
        out.type = "null";
        out.value = "";
        out.ok = true;
    } else if (vtag == 0x80 || vtag == 0x81 || vtag == 0x82) {
        out.error = "SNMP OID not found on target device";
    } else {
        out.type = "raw";
        out.value = "tag=0x" + std::to_string(vtag);
        out.ok = true;
    }
    return out;
}


bool is_secret_protected(const std::string& stored) {
    return stored.rfind("dpapi_v2:", 0) == 0 || stored.rfind("dpapi_v1:", 0) == 0 || stored.rfind("aesgcm_v1:", 0) == 0;
}

namespace {
std::string get_env_str_safe(const char* name) {
#ifdef _WIN32
    char* buf = nullptr;
    std::size_t len = 0;
    if (_dupenv_s(&buf, &len, name) == 0 && buf != nullptr) {
        std::string out(buf);
        std::free(buf);
        return out;
    }
    return {};
#else
    const char* v = std::getenv(name);
    return (v && *v) ? std::string(v) : std::string();
#endif
}

std::optional<std::vector<std::uint8_t>> load_or_create_secret_key_file() {
    const std::string env_p = get_env_str_safe("MASS_SECRETS_KEY_PATH");
    const std::filesystem::path key_path = !env_p.empty()
        ? std::filesystem::path(env_p)
        : std::filesystem::path("mass_secrets.key");
    std::error_code ec;
    if (std::filesystem::is_regular_file(key_path, ec)) {
#ifndef _WIN32
        struct stat st{};
        if (::stat(key_path.c_str(), &st) != 0 || (st.st_mode & 0077) != 0) {
            return std::nullopt;
        }
#endif
        std::ifstream ifs(key_path, std::ios::binary);
        std::vector<std::uint8_t> k((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
        if (k.size() == 32) return k;
    }
    std::vector<std::uint8_t> k(32);
    if (RAND_bytes(k.data(), 32) != 1) return std::nullopt;
    const std::string raw(reinterpret_cast<const char*>(k.data()), k.size());
    if (!crypto::write_private_key_file_restricted(key_path, raw)) {
        return std::nullopt;
    }
    return k;
}
} // namespace

std::string protect_secret(const std::string& plaintext) {
    if (plaintext.empty()) return {};
    if (is_secret_protected(plaintext)) return plaintext;
#ifdef _WIN32
    auto entropy_key = load_or_create_secret_key_file();
    if (!entropy_key || entropy_key->size() != 32) return {};
    DATA_BLOB in_blob{};
    in_blob.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(plaintext.data()));
    in_blob.cbData = static_cast<DWORD>(plaintext.size());
    DATA_BLOB ent_blob{};
    ent_blob.pbData = entropy_key->data();
    ent_blob.cbData = static_cast<DWORD>(entropy_key->size());
    DATA_BLOB out_blob{};
    if (!CryptProtectData(
            &in_blob, L"MastOperationMeshSecret", &ent_blob, nullptr, nullptr,
            CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN, &out_blob)) {
        return {};
    }
    const std::span<const std::uint8_t> sp(reinterpret_cast<const std::uint8_t*>(out_blob.pbData), out_blob.cbData);
    const std::string b64 = crypto::base64_encode(sp);
    LocalFree(out_blob.pbData);
    return b64.empty() ? std::string{} : ("dpapi_v2:" + b64);
#else
    auto key = load_or_create_secret_key_file();
    if (!key) return {};
    std::vector<std::uint8_t> iv(12);
    if (RAND_bytes(iv.data(), 12) != 1) return {};
    std::vector<std::uint8_t> ct(plaintext.size() + 16);
    int out_len = 0, fin_len = 0;
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return {};
    bool ok = EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1 &&
              EVP_EncryptInit_ex(ctx, nullptr, nullptr, key->data(), iv.data()) == 1 &&
              EVP_EncryptUpdate(ctx, ct.data(), &out_len,
                                reinterpret_cast<const unsigned char*>(plaintext.data()),
                                static_cast<int>(plaintext.size())) == 1 &&
              EVP_EncryptFinal_ex(ctx, ct.data() + out_len, &fin_len) == 1;
    std::uint8_t tag[16]{};
    if (ok) ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag) == 1;
    EVP_CIPHER_CTX_free(ctx);
    if (!ok) return {};
    ct.resize(static_cast<std::size_t>(out_len + fin_len));
    std::vector<std::uint8_t> blob;
    blob.reserve(12 + 16 + ct.size());
    blob.insert(blob.end(), iv.begin(), iv.end());
    blob.insert(blob.end(), tag, tag + 16);
    blob.insert(blob.end(), ct.begin(), ct.end());
    return "aesgcm_v1:" + crypto::base64_encode(blob);
#endif
}

std::optional<std::string> unprotect_secret(const std::string& stored) {
    if (stored.empty()) return std::string{};
    if (!is_secret_protected(stored)) {
        return stored;
    }
#ifdef _WIN32
    const bool is_v2 = (stored.rfind("dpapi_v2:", 0) == 0);
    const bool is_v1 = (stored.rfind("dpapi_v1:", 0) == 0);
    if (!is_v2 && !is_v1) return std::nullopt;
    auto raw = crypto::base64_decode(stored.substr(9));
    if (!raw || raw->empty()) return std::nullopt;
    DATA_BLOB in_blob{};
    in_blob.pbData = const_cast<BYTE*>(reinterpret_cast<const BYTE*>(raw->data()));
    in_blob.cbData = static_cast<DWORD>(raw->size());
    DATA_BLOB ent_blob{};
    DATA_BLOB* ent_ptr = nullptr;
    std::optional<std::vector<std::uint8_t>> entropy_key;
    if (is_v2) {
        entropy_key = load_or_create_secret_key_file();
        if (!entropy_key || entropy_key->size() != 32) return std::nullopt;
        ent_blob.pbData = entropy_key->data();
        ent_blob.cbData = static_cast<DWORD>(entropy_key->size());
        ent_ptr = &ent_blob;
    }
    DATA_BLOB out_blob{};
    if (!CryptUnprotectData(&in_blob, nullptr, ent_ptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out_blob)) {
        return std::nullopt;
    }
    std::string plain(reinterpret_cast<const char*>(out_blob.pbData), out_blob.cbData);
    SecureZeroMemory(out_blob.pbData, out_blob.cbData);
    LocalFree(out_blob.pbData);
    return plain;
#else
    if (stored.rfind("aesgcm_v1:", 0) != 0) return std::nullopt;
    auto blob = crypto::base64_decode(stored.substr(10));
    if (!blob || blob->size() < 28) return std::nullopt;
    auto key = load_or_create_secret_key_file();
    if (!key) return std::nullopt;
    const std::uint8_t* iv = blob->data();
    const std::uint8_t* tag = blob->data() + 12;
    const std::uint8_t* ct = blob->data() + 28;
    const std::size_t ct_len = blob->size() - 28;
    std::string plain(ct_len, '\0');
    int out_len = 0, fin_len = 0;
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return std::nullopt;
    bool ok = EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1 &&
              EVP_DecryptInit_ex(ctx, nullptr, nullptr, key->data(), iv) == 1 &&
              EVP_DecryptUpdate(ctx, reinterpret_cast<unsigned char*>(plain.data()), &out_len, ct, static_cast<int>(ct_len)) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, const_cast<std::uint8_t*>(tag)) == 1 &&
              EVP_DecryptFinal_ex(ctx, reinterpret_cast<unsigned char*>(plain.data()) + out_len, &fin_len) == 1;
    EVP_CIPHER_CTX_free(ctx);
    if (!ok) return std::nullopt;
    plain.resize(static_cast<std::size_t>(out_len + fin_len));
    return plain;
#endif
}

SecretUnprotectResult unprotect_secret_checked(const std::string& stored) {
    SecretUnprotectResult r;
    if (stored.empty()) {
        r.ok = true;
        return r;
    }
    if (!is_secret_protected(stored)) {
        r.ok = true;
        r.plaintext = stored;
        return r;
    }
    auto dec = unprotect_secret(stored);
    if (!dec) {
        r.ok = false;
        r.requires_reentry = true;
        r.error = "Protected secret cannot be decrypted on this host (requires_reentry)";
        return r;
    }
    r.ok = true;
    r.plaintext = std::move(*dec);
    return r;
}

std::string export_portable_secret_bkp_v1(
    const std::string& plaintext,
    const std::string& passphrase,
    const std::string& aad) {
    if (passphrase.size() < 16) return {};
    std::array<std::uint8_t, 16> salt{};
    std::array<std::uint8_t, 12> iv{};
    if (RAND_bytes(salt.data(), static_cast<int>(salt.size())) != 1 ||
        RAND_bytes(iv.data(), static_cast<int>(iv.size())) != 1) {
        return {};
    }
    std::array<std::uint8_t, 32> key{};
    constexpr int kPbkdf2Iter = 600000;
    if (PKCS5_PBKDF2_HMAC(
            passphrase.data(), static_cast<int>(passphrase.size()),
            salt.data(), static_cast<int>(salt.size()),
            kPbkdf2Iter, EVP_sha256(),
            static_cast<int>(key.size()), key.data()) != 1) {
        crypto::secure_zero(key.data(), key.size());
        return {};
    }

    std::vector<std::uint8_t> ct(plaintext.size() + 16);
    std::uint8_t tag[16]{};
    int out_len = 0, fin_len = 0, aad_len = 0;
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    bool ok = (ctx != nullptr);
    if (ok) {
        ok = EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
             EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(iv.size()), nullptr) == 1 &&
             EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), iv.data()) == 1;
        if (ok && !aad.empty()) {
            ok = EVP_EncryptUpdate(ctx, nullptr, &aad_len,
                                   reinterpret_cast<const unsigned char*>(aad.data()),
                                   static_cast<int>(aad.size())) == 1;
        }
        if (ok && !plaintext.empty()) {
            ok = EVP_EncryptUpdate(ctx, ct.data(), &out_len,
                                   reinterpret_cast<const unsigned char*>(plaintext.data()),
                                   static_cast<int>(plaintext.size())) == 1;
        }
        if (ok) ok = EVP_EncryptFinal_ex(ctx, ct.data() + out_len, &fin_len) == 1;
        if (ok) ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag) == 1;
        EVP_CIPHER_CTX_free(ctx);
    }
    crypto::secure_zero(key.data(), key.size());
    if (!ok) return {};

    ct.resize(static_cast<std::size_t>(out_len + fin_len));
    std::vector<std::uint8_t> blob;
    blob.reserve(salt.size() + iv.size() + ct.size() + 16);
    blob.insert(blob.end(), salt.begin(), salt.end());
    blob.insert(blob.end(), iv.begin(), iv.end());
    blob.insert(blob.end(), ct.begin(), ct.end());
    blob.insert(blob.end(), tag, tag + 16);
    return "bkp_v1:" + crypto::base64_encode(blob);
}

std::optional<std::string> restore_portable_secret_bkp_v1(
    const std::string& bkp_blob,
    const std::string& passphrase,
    const std::string& aad) {
    if (bkp_blob.rfind("bkp_v1:", 0) != 0 || passphrase.size() < 16) {
        return std::nullopt;
    }
    const auto raw = crypto::base64_decode(bkp_blob.substr(7));
    if (!raw || raw->size() < 16 + 12 + 16) return std::nullopt;

    const std::uint8_t* salt = raw->data();
    const std::uint8_t* iv = raw->data() + 16;
    const std::size_t ct_len = raw->size() - (16 + 12 + 16);
    const std::uint8_t* ct = raw->data() + 28;
    const std::uint8_t* tag = raw->data() + 28 + ct_len;

    std::array<std::uint8_t, 32> key{};
    constexpr int kPbkdf2Iter = 600000;
    if (PKCS5_PBKDF2_HMAC(
            passphrase.data(), static_cast<int>(passphrase.size()),
            salt, 16,
            kPbkdf2Iter, EVP_sha256(),
            static_cast<int>(key.size()), key.data()) != 1) {
        crypto::secure_zero(key.data(), key.size());
        return std::nullopt;
    }

    std::string plain(ct_len, '\0');
    int out_len = 0, fin_len = 0, aad_len = 0;
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    bool ok = (ctx != nullptr);
    if (ok) {
        ok = EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
             EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1 &&
             EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), iv) == 1;
        if (ok && !aad.empty()) {
            ok = EVP_DecryptUpdate(ctx, nullptr, &aad_len,
                                   reinterpret_cast<const unsigned char*>(aad.data()),
                                   static_cast<int>(aad.size())) == 1;
        }
        if (ok && ct_len > 0) {
            ok = EVP_DecryptUpdate(ctx, reinterpret_cast<unsigned char*>(plain.data()), &out_len,
                                   ct, static_cast<int>(ct_len)) == 1;
        }
        if (ok) {
            ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, const_cast<std::uint8_t*>(tag)) == 1 &&
                 EVP_DecryptFinal_ex(ctx, reinterpret_cast<unsigned char*>(plain.data()) + out_len, &fin_len) == 1;
        }
        EVP_CIPHER_CTX_free(ctx);
    }
    crypto::secure_zero(key.data(), key.size());
    if (!ok) {
        crypto::secure_zero_string(plain);
        return std::nullopt;
    }
    plain.resize(static_cast<std::size_t>(out_len + fin_len));
    return plain;
}

std::string compute_member_set_hash(const std::vector<std::string>& node_ids) {
    std::vector<std::string> sorted = node_ids;
    std::sort(sorted.begin(), sorted.end());
    sorted.erase(std::unique(sorted.begin(), sorted.end()), sorted.end());
    std::string joined;
    for (std::size_t i = 0; i < sorted.size(); ++i) {
        if (i > 0) joined.push_back('\n');
        joined += sorted[i];
    }
    return crypto::sha256_hex(joined);
}

std::string compute_job_preapproval_binding_hash(
    std::int64_t job_id,
    const std::string& target_type,
    const std::string& target_id,
    const std::string& member_set_hash,
    const std::string& membership_policy,
    const std::string& resolved_action,
    const nlohmann::json& resolved_params,
    std::int64_t script_id,
    const std::string& script_content,
    const std::string& risk_str,
    int interval_minutes) {
    const nlohmann::json norm_p = resolved_params.is_object() ? resolved_params : nlohmann::json::object();
    const std::string canonical =
        "MAST-JOB-PREAPPROVAL-V2\n" +
        std::to_string(job_id) + "\n" +
        target_type + ":" + target_id + "\n" +
        member_set_hash + "\n" +
        membership_policy + "\n" +
        resolved_action + "\n" +
        norm_p.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace) + "\n" +
        std::to_string(script_id) + ":" + crypto::sha256_hex(script_content) + "\n" +
        risk_str + "\n" +
        std::to_string(interval_minutes);
    return crypto::sha256_hex(canonical);
}


namespace {

bool is_ipv4_blocked(std::uint32_t ip_host_order, bool allow_local_http) {
    const std::uint8_t a = static_cast<std::uint8_t>((ip_host_order >> 24) & 0xFF);
    const std::uint8_t b = static_cast<std::uint8_t>((ip_host_order >> 16) & 0xFF);
    if (a == 169 && b == 254) return true;
    if (a == 0 || a >= 224) return true;
    if (allow_local_http) return false;
    if (a == 127) return true;
    if (a == 10) return true;
    if (a == 172 && (b >= 16 && b <= 31)) return true;
    if (a == 192 && b == 168) return true;
    if (a == 100 && (b >= 64 && b <= 127)) return true;
    return false;
}

bool is_ipv6_blocked(const unsigned char addr[16], bool allow_local_http) {
    bool all_zero = true;
    for (int i = 0; i < 16; ++i) if (addr[i] != 0) all_zero = false;
    if (all_zero) return true;
    bool is_v4_mapped = true;
    for (int i = 0; i < 10; ++i) if (addr[i] != 0) is_v4_mapped = false;
    if (is_v4_mapped && addr[10] == 0xFF && addr[11] == 0xFF) {
        const std::uint32_t v4 = (static_cast<std::uint32_t>(addr[12]) << 24) |
                                 (static_cast<std::uint32_t>(addr[13]) << 16) |
                                 (static_cast<std::uint32_t>(addr[14]) << 8) |
                                 static_cast<std::uint32_t>(addr[15]);
        return is_ipv4_blocked(v4, allow_local_http);
    }
    if (addr[0] == 0xFF) return true;
    if (addr[0] == 0xFE && (addr[1] & 0xC0) == 0x80) return true;
    if (allow_local_http) return false;
    bool is_loopback = (addr[15] == 1);
    for (int i = 0; i < 15; ++i) if (addr[i] != 0) is_loopback = false;
    if (is_loopback) return true;
    if ((addr[0] & 0xFE) == 0xFC) return true;
    if (addr[0] == 0x00 && addr[1] == 0x64 && addr[2] == 0xFF && addr[3] == 0x9B) return true;
    return false;
}

} // namespace

UrlValidationResult validate_outbound_url(
    const std::string& url,
    bool allow_local_http,
    bool resolve_dns) {
    UrlValidationResult res;
    if (url.empty() || url.size() > 2048) {
        res.error = "URL is empty or exceeds maximum length (2048)";
        return res;
    }
    for (unsigned char ch : url) {
        if (ch <= 0x20 || ch == 0x7F) {
            res.error = "URL contains illegal whitespace or control characters";
            return res;
        }
    }
    std::string rest;
    if (url.rfind("https://", 0) == 0) {
        res.scheme = "https";
        res.port = 443;
        rest = url.substr(8);
    } else if (url.rfind("http://", 0) == 0) {
        if (!allow_local_http) {
            res.error = "Plaintext http:// is blocked; only https:// outbound URLs are permitted";
            return res;
        }
        res.scheme = "http";
        res.port = 80;
        rest = url.substr(7);
    } else {
        res.error = "Unsupported URL scheme; https:// is required";
        return res;
    }

    const auto delim = rest.find_first_of("/?#\\");
    if (delim != std::string::npos && rest[delim] == '\\') {
        res.error = "URL contains illegal backslash";
        return res;
    }
    const std::string authority = (delim == std::string::npos) ? rest : rest.substr(0, delim);
    res.path = (delim == std::string::npos || rest[delim] != '/') ? "/" : rest.substr(delim);
    if (authority.empty() || authority.find('@') != std::string::npos) {
        res.error = "URL authority is missing or contains forbidden embedded credentials";
        return res;
    }

    std::string host;
    std::string port_str;
    if (authority.front() == '[') {
        const auto rb = authority.find(']');
        if (rb == std::string::npos) {
            res.error = "Malformed IPv6 literal in URL";
            return res;
        }
        host = authority.substr(1, rb - 1);
        if (rb + 1 < authority.size()) {
            if (authority[rb + 1] != ':') { res.error = "Invalid port separator after IPv6 host"; return res; }
            port_str = authority.substr(rb + 2);
        }
    } else {
        const auto colon = authority.rfind(':');
        if (colon != std::string::npos && authority.find(':') == colon) {
            host = authority.substr(0, colon);
            port_str = authority.substr(colon + 1);
        } else {
            host = authority;
        }
    }
    if (host.empty()) {
        res.error = "URL host is empty";
        return res;
    }
    if (!port_str.empty()) {
        for (char c : port_str) if (!std::isdigit(static_cast<unsigned char>(c))) { res.error = "Invalid URL port"; return res; }
        try {
            const int p = std::stoi(port_str);
            if (p <= 0 || p > 65535) { res.error = "URL port out of range"; return res; }
            res.port = p;
        } catch (...) {
            res.error = "Invalid URL port";
            return res;
        }
    }
    res.host = host;

    const std::string low_host = to_lower_ascii(host);
    if (low_host == "metadata.google.internal" || low_host == "metadata.goog" || low_host == "169.254.169.254") {
        res.error = "Cloud metadata endpoints are strictly blocked (SSRF)";
        return res;
    }
    if (!allow_local_http) {
        if (low_host == "localhost" ||
            (low_host.size() > 10 && low_host.substr(low_host.size() - 10) == ".localhost") ||
            (low_host.size() > 6 && low_host.substr(low_host.size() - 6) == ".local") ||
            (low_host.size() > 9 && low_host.substr(low_host.size() - 9) == ".internal")) {
            res.error = "Loopback and internal hostnames are blocked (SSRF)";
            return res;
        }
    }

    in_addr v4{};
    if (inet_pton(AF_INET, host.c_str(), &v4) == 1) {
        if (is_ipv4_blocked(ntohl(v4.s_addr), allow_local_http)) {
            res.error = "Target IPv4 address is in a blocked private/loopback/metadata range (SSRF)";
            return res;
        }
        res.allowed = true;
        return res;
    }
    in6_addr v6{};
    if (inet_pton(AF_INET6, host.c_str(), &v6) == 1) {
        if (is_ipv6_blocked(reinterpret_cast<const unsigned char*>(&v6), allow_local_http)) {
            res.error = "Target IPv6 address is in a blocked private/loopback/metadata range (SSRF)";
            return res;
        }
        res.allowed = true;
        return res;
    }

    if (resolve_dns) {
        addrinfo hints{};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        addrinfo* addrs = nullptr;
        if (getaddrinfo(host.c_str(), nullptr, &hints, &addrs) != 0 || !addrs) {
            res.error = "DNS resolution failed for host '" + host + "'";
            return res;
        }
        bool any_addr = false;
        bool blocked = false;
        for (addrinfo* cur = addrs; cur != nullptr; cur = cur->ai_next) {
            if (cur->ai_family == AF_INET) {
                any_addr = true;
                const auto* sin = reinterpret_cast<const sockaddr_in*>(cur->ai_addr);
                if (is_ipv4_blocked(ntohl(sin->sin_addr.s_addr), allow_local_http)) {
                    blocked = true;
                    break;
                }
            } else if (cur->ai_family == AF_INET6) {
                any_addr = true;
                const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(cur->ai_addr);
                if (is_ipv6_blocked(reinterpret_cast<const unsigned char*>(&sin6->sin6_addr), allow_local_http)) {
                    blocked = true;
                    break;
                }
            }
        }
        freeaddrinfo(addrs);
        if (!any_addr || blocked) {
            res.error = "DNS resolved to a blocked private/loopback/metadata IP address (SSRF)";
            return res;
        }
    }

    res.allowed = true;
    return res;
}


int compare_semver(const std::string& a, const std::string& b) {
    auto parse_parts = [](const std::string& in) -> std::tuple<int, int, int> {
        std::string s = trim_ascii(in);
        if (!s.empty() && (s[0] == 'v' || s[0] == 'V')) s.erase(s.begin());
        const auto dash = s.find('-');
        if (dash != std::string::npos) s.resize(dash);
        int nums[3] = {0, 0, 0};
        std::istringstream iss(s);
        std::string tok;
        int idx = 0;
        while (idx < 3 && std::getline(iss, tok, '.')) {
            try { nums[idx] = std::stoi(tok); } catch (...) { nums[idx] = 0; }
            ++idx;
        }
        return {nums[0], nums[1], nums[2]};
    };
    const auto pa = parse_parts(a);
    const auto pb = parse_parts(b);
    if (pa < pb) return -1;
    if (pa > pb) return 1;
    return 0;
}

std::string current_agent_platform() {
#ifdef _WIN32
    return "windows";
#elif defined(__APPLE__)
    return "macos";
#else
    return "linux";
#endif
}

std::string current_agent_arch() {
#if defined(_M_ARM64) || defined(__aarch64__)
    return "arm64";
#else
    return "x86_64";
#endif
}

std::string current_agent_version() {
#ifdef MASS_VERSION_SHORT
    return MASS_VERSION_SHORT;
#else
    return "7.0.0";
#endif
}

std::string build_agent_update_manifest_v71(
    const std::string& product_id,
    const std::string& version,
    const std::string& platform,
    const std::string& arch,
    const std::string& sha256_hex,
    const std::string& expires_at) {
    return "MAST-AGENT-UPDATE-V7.1\n"
           "product_id=" + product_id + "\n"
           "version=" + version + "\n"
           "platform=" + to_lower_ascii(platform) + "\n"
           "arch=" + to_lower_ascii(arch) + "\n"
           "sha256=" + to_lower_ascii(sha256_hex) + "\n"
           "expires_at=" + expires_at;
}

namespace {

bool parse_iso8601_utc_epoch(const std::string& iso, std::int64_t& out_epoch) {
    if (iso.size() != 20 || iso[4] != '-' || iso[7] != '-' || iso[10] != 'T' ||
        iso[13] != ':' || iso[16] != ':' || iso[19] != 'Z') {
        return false;
    }
    auto parse_num = [&](std::size_t pos, std::size_t len, int& val) -> bool {
        val = 0;
        for (std::size_t i = 0; i < len; ++i) {
            const unsigned char c = static_cast<unsigned char>(iso[pos + i]);
            if (!std::isdigit(c)) return false;
            val = val * 10 + (c - '0');
        }
        return true;
    };
    int yr = 0, mo = 0, dy = 0, hr = 0, mi = 0, sc = 0;
    if (!parse_num(0, 4, yr) || !parse_num(5, 2, mo) || !parse_num(8, 2, dy) ||
        !parse_num(11, 2, hr) || !parse_num(14, 2, mi) || !parse_num(17, 2, sc)) {
        return false;
    }
    if (yr < 2020 || yr > 2100 || mo < 1 || mo > 12 || dy < 1 || dy > 31 ||
        hr < 0 || hr > 23 || mi < 0 || mi > 59 || sc < 0 || sc > 59) {
        return false;
    }
    std::tm tm_utc{};
    tm_utc.tm_year = yr - 1900;
    tm_utc.tm_mon = mo - 1;
    tm_utc.tm_mday = dy;
    tm_utc.tm_hour = hr;
    tm_utc.tm_min = mi;
    tm_utc.tm_sec = sc;
#ifdef _WIN32
    const time_t t = _mkgmtime(&tm_utc);
#else
    const time_t t = timegm(&tm_utc);
#endif
    if (t == static_cast<time_t>(-1)) return false;
    out_epoch = static_cast<std::int64_t>(t);
    return true;
}

} // namespace

AgentUpdateVerifyResult verify_agent_update_manifest_v71(
    const AgentUpdateManifestV71& manifest,
    const std::string& pinned_public_key_pem,
    const std::string& pinned_current_version,
    const std::string& pinned_platform,
    const std::string& pinned_arch,
    std::int64_t now_epoch,
    bool resolve_dns) {
    if (trim_ascii(pinned_public_key_pem).empty()) {
        return {false, "Node-pinned Ed25519 release public key is not configured (fail-closed)"};
    }
    if (manifest.product_id != "mast-operation-mesh") {
        return {false, "Manifest product_id mismatch (expected 'mast-operation-mesh')"};
    }
    if (to_lower_ascii(manifest.platform) != to_lower_ascii(pinned_platform)) {
        return {false, "Manifest platform '" + manifest.platform + "' does not match host platform '" + pinned_platform + "'"};
    }
    if (to_lower_ascii(manifest.arch) != to_lower_ascii(pinned_arch)) {
        return {false, "Manifest arch '" + manifest.arch + "' does not match host arch '" + pinned_arch + "'"};
    }
    if (manifest.version.empty() || manifest.sha256.size() != 64) {
        return {false, "Manifest 'version' and 64-hex 'sha256' are required"};
    }
    for (char c : manifest.sha256) {
        if (!std::isxdigit(static_cast<unsigned char>(c))) {
            return {false, "Manifest 'sha256' must be 64 hexadecimal characters"};
        }
    }
    if (trim_ascii(manifest.ed25519_sig_b64).empty()) {
        return {false, "Ed25519 signature is required (fail-closed)"};
    }

    if (pinned_current_version.empty() || compare_semver(manifest.version, pinned_current_version) <= 0) {
        return {false, "Downgrade or same-version update refused (" + manifest.version + " <= " + pinned_current_version + ")"};
    }

    std::int64_t exp_epoch = 0;
    if (!parse_iso8601_utc_epoch(manifest.expires_at, exp_epoch)) {
        return {false, "Manifest 'expires_at' must be a valid ISO-8601 UTC timestamp (YYYY-MM-DDTHH:MM:SSZ)"};
    }
    const std::int64_t effective_now = (now_epoch > 0)
        ? now_epoch
        : static_cast<std::int64_t>(std::time(nullptr));
    if (effective_now > exp_epoch) {
        return {false, "Signed update manifest expired at " + manifest.expires_at};
    }
    constexpr std::int64_t kMaxManifestLifetimeSec = 180LL * 86400LL;
    if (exp_epoch - effective_now > kMaxManifestLifetimeSec) {
        return {false, "Signed update manifest expires_at exceeds 180-day maximum lifetime"};
    }

    if (!manifest.download_url.empty()) {
        const auto uv = validate_outbound_url(manifest.download_url, false, resolve_dns);
        if (!uv.allowed) {
            return {false, "Rejected download_url: " + uv.error};
        }
    }

    const std::string manifest_msg = build_agent_update_manifest_v71(
        manifest.product_id, manifest.version, manifest.platform, manifest.arch,
        manifest.sha256, manifest.expires_at);
    const auto sig_bytes = crypto::base64_decode(manifest.ed25519_sig_b64);
    if (!sig_bytes || sig_bytes->empty()) {
        return {false, "Invalid Base64 in ed25519_sig_b64"};
    }
    const std::span<const std::uint8_t> msg_span(
        reinterpret_cast<const std::uint8_t*>(manifest_msg.data()), manifest_msg.size());
    if (!crypto::verify_ed25519(pinned_public_key_pem, msg_span, *sig_bytes)) {
        return {false, "Ed25519 signature verification failed against node-pinned release public key"};
    }
    return {true, ""};
}

AgentUpdateVerifyResult verify_agent_update_manifest(
    const std::string& current_version,
    const std::string& target_version,
    const std::string& sha256_expected,
    const std::string& ed25519_sig_b64,
    const std::string& signing_public_key_pem,
    const std::string& download_url,
    bool resolve_dns) {
    if (target_version.empty() || sha256_expected.size() != 64) {
        return {false, "Parameters 'version' and 64-hex 'sha256' are required"};
    }
    for (char c : sha256_expected) {
        if (!std::isxdigit(static_cast<unsigned char>(c))) {
            return {false, "Parameter 'sha256' must be 64 hexadecimal characters"};
        }
    }
    if (trim_ascii(signing_public_key_pem).empty()) {
        return {false, "Ed25519 signing_public_key_pem is required (fail-closed)"};
    }
    if (trim_ascii(ed25519_sig_b64).empty()) {
        return {false, "Ed25519 ed25519_sig_b64 signature is required (fail-closed)"};
    }
    if (!current_version.empty() && compare_semver(target_version, current_version) <= 0) {
        return {false, "Downgrade or same-version update refused (" + target_version + " <= " + current_version + ")"};
    }
    if (!download_url.empty()) {
        const auto uv = validate_outbound_url(download_url, false, resolve_dns);
        if (!uv.allowed) {
            return {false, "Rejected download_url: " + uv.error};
        }
    }
    const std::string sha_low = to_lower_ascii(sha256_expected);
    const std::string manifest_msg = "MASS-AGENT-UPDATE-V7\n" + target_version + "\n" + sha_low;
    const auto sig_bytes = crypto::base64_decode(ed25519_sig_b64);
    if (!sig_bytes || sig_bytes->empty()) {
        return {false, "Invalid Base64 in ed25519_sig_b64"};
    }
    const std::span<const std::uint8_t> msg_span(
        reinterpret_cast<const std::uint8_t*>(manifest_msg.data()), manifest_msg.size());
    if (!crypto::verify_ed25519(signing_public_key_pem, msg_span, *sig_bytes)) {
        return {false, "Ed25519 signature verification failed (tampered or untrusted manifest)"};
    }
    return {true, ""};
}


bool severity_meets_minimum(const std::string& event_sev, const std::string& min_sev) {
    auto rank = [](const std::string& s) -> int {
        const std::string low = to_lower_ascii(trim_ascii(s));
        if (low == "critical" || low == "crit" || low == "error") return 2;
        if (low == "warn" || low == "warning") return 1;
        return 0; // info
    };
    return rank(event_sev) >= rank(min_sev);
}

bool is_in_quiet_hours(int utc_hour, int quiet_start, int quiet_end) {
    if (quiet_start < 0 || quiet_end < 0 || quiet_start > 23 || quiet_end > 23 || quiet_start == quiet_end) {
        return false;
    }
    const int h = ((utc_hour % 24) + 24) % 24;
    if (quiet_start < quiet_end) {
        return h >= quiet_start && h < quiet_end;
    }
    return h >= quiet_start || h < quiet_end;
}

bool matches_patch_schedule(const std::string& schedule, int utc_wday, int utc_hour) {
    const std::string s = to_lower_ascii(trim_ascii(schedule));
    if (s.empty() || s == "off" || s == "manual" || s == "disabled") return false;
    const auto sp = s.find(' ');
    if (sp == std::string::npos) return false;
    const std::string days_part = trim_ascii(s.substr(0, sp));
    const std::string time_part = trim_ascii(s.substr(sp + 1));
    int sched_hour = -1;
    const auto colon = time_part.find(':');
    try {
        sched_hour = std::stoi(colon == std::string::npos ? time_part : time_part.substr(0, colon));
    } catch (...) {
        return false;
    }
    if (sched_hour < 0 || sched_hour > 23 || sched_hour != utc_hour) return false;
    if (days_part == "daily" || days_part == "everyday" || days_part == "*") return true;
    static const char* kDays[7] = {"sun", "mon", "tue", "wed", "thu", "fri", "sat"};
    if (utc_wday < 0 || utc_wday > 6) return false;
    return days_part.find(kDays[utc_wday]) != std::string::npos;
}


std::string mask_sensitive_log_text(const std::string& input) {
    if (input.empty()) return input;
    std::string out = input;
    auto mask_after_prefix = [&](const std::string& prefix, bool case_insensitive) {
        std::size_t pos = 0;
        while (pos < out.size()) {
            std::size_t found = std::string::npos;
            if (!case_insensitive) {
                found = out.find(prefix, pos);
            } else {
                const std::string low_out = to_lower_ascii(out);
                const std::string low_pre = to_lower_ascii(prefix);
                found = low_out.find(low_pre, pos);
            }
            if (found == std::string::npos) break;
            std::size_t val_start = found + prefix.size();
            while (val_start < out.size() && (out[val_start] == ' ' || out[val_start] == '"' || out[val_start] == '\'')) {
                ++val_start;
            }
            std::size_t val_end = val_start;
            while (val_end < out.size() &&
                   !std::isspace(static_cast<unsigned char>(out[val_end])) &&
                   out[val_end] != '"' && out[val_end] != '\'' && out[val_end] != ',' &&
                   out[val_end] != '&' && out[val_end] != '}' && out[val_end] != '/') {
                ++val_end;
            }
            if (val_end > val_start) {
                out.replace(val_start, val_end - val_start, "***REDACTED***");
                pos = val_start + 14;
            } else {
                pos = val_start + 1;
            }
        }
    };
    mask_after_prefix("mass_k_", false);
    mask_after_prefix("Bearer ", true);
    mask_after_prefix("password=", true);
    mask_after_prefix("api_token=", true);
    mask_after_prefix("bot_token=", true);
    mask_after_prefix("/bot", false);
    mask_after_prefix("smtp_pass=", true);
    return out;
}


std::string sanitize_smtp_header(const std::string& input) {
    std::string out;
    out.reserve(input.size());
    for (unsigned char ch : input) {
        if (ch == '\r' || ch == '\n' || ch == '\0') {
            out.push_back(' ');
        } else if (ch >= 0x20 || ch == '\t') {
            out.push_back(static_cast<char>(ch));
        }
    }
    return trim_ascii(out);
}

namespace {

bool is_valid_email_addr(const std::string& raw) {
    const std::string s = trim_ascii(raw);
    if (s.size() < 5 || s.size() > 254) return false;
    for (unsigned char ch : s) {
        if (ch <= 0x20 || ch == 0x7F || ch == '<' || ch == '>' || ch == ',' || ch == ';') return false;
    }
    const auto at = s.find('@');
    if (at == std::string::npos || at == 0 || at + 3 >= s.size()) return false;
    if (s.find('@', at + 1) != std::string::npos) return false;
    const auto dot = s.find('.', at + 1);
    return dot != std::string::npos && dot > at + 1 && dot + 1 < s.size();
}

bool is_smtp_host_blocked_ip(const std::string& ip_str, bool allow_private) {
    in_addr v4{};
    if (inet_pton(AF_INET, ip_str.c_str(), &v4) == 1) {
        const std::uint32_t ip = ntohl(v4.s_addr);
        const std::uint8_t a = static_cast<std::uint8_t>((ip >> 24) & 0xFF);
        const std::uint8_t b = static_cast<std::uint8_t>((ip >> 16) & 0xFF);
        if (a == 0 || a == 127) return true;
        if (a == 169 && b == 254) return true;
        if (a >= 224) return true;
        if (!allow_private) {
            if (a == 10) return true;
            if (a == 172 && b >= 16 && b <= 31) return true;
            if (a == 192 && b == 168) return true;
            if (a == 100 && b >= 64 && b <= 127) return true;
        }
        return false;
    }
    in6_addr v6{};
    if (inet_pton(AF_INET6, ip_str.c_str(), &v6) == 1) {
        const auto* b = v6.s6_addr;
        bool is_v4_mapped = true;
        for (int i = 0; i < 10; ++i) if (b[i] != 0) is_v4_mapped = false;
        if (is_v4_mapped && b[10] == 0xFF && b[11] == 0xFF) {
            char v4buf[INET_ADDRSTRLEN]{};
            in_addr mapped{};
            std::memcpy(&mapped.s_addr, b + 12, 4);
            if (inet_ntop(AF_INET, &mapped, v4buf, sizeof(v4buf))) {
                return is_smtp_host_blocked_ip(v4buf, allow_private);
            }
            return true;
        }
        if (b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xFF && b[3] == 0x9B) return true;
        if (b[0] == 0xFF) return true;
        bool is_loopback = true;
        for (int i = 0; i < 15; ++i) if (b[i] != 0) is_loopback = false;
        if (is_loopback && (b[15] == 0 || b[15] == 1)) return true;
        if (b[0] == 0xFE && (b[1] & 0xC0) == 0x80) return true;
        if (!allow_private && (b[0] & 0xFE) == 0xFC) return true;
        return false;
    }
    return false;
}

#ifdef _WIN32
void load_windows_root_cas(SSL_CTX* ctx) {
    if (!ctx) return;
    X509_STORE* store = SSL_CTX_get_cert_store(ctx);
    if (!store) return;
    HCERTSTORE hStore = CertOpenSystemStoreA(0, "ROOT");
    if (!hStore) return;
    PCCERT_CONTEXT pCert = nullptr;
    while ((pCert = CertEnumCertificatesInStore(hStore, pCert)) != nullptr) {
        const unsigned char* p = pCert->pbCertEncoded;
        X509* x = d2i_X509(nullptr, &p, static_cast<long>(pCert->cbCertEncoded));
        if (x) {
            X509_STORE_add_cert(store, x);
            X509_free(x);
        }
    }
    CertCloseStore(hStore, 0);
}
#endif

} // namespace

void load_windows_root_cas(void* ssl_ctx_ptr) {
#ifdef _WIN32
    load_windows_root_cas(static_cast<SSL_CTX*>(ssl_ctx_ptr));
#else
    (void)ssl_ctx_ptr;
#endif
}

SmtpValidationResult validate_smtp_config(const nlohmann::json& cfg, bool resolve_dns) {
    SmtpValidationResult out;
    if (!cfg.is_object()) {
        out.error = "SMTP configuration object is required";
        return out;
    }
    SmtpConfig c;
    c.host = trim_ascii(cfg.value("smtp_host", cfg.value("host", "")));
    c.port = cfg.value("smtp_port", cfg.value("port", 587));
    c.tls_mode = to_lower_ascii(trim_ascii(cfg.value("tls_mode", (c.port == 465 ? "smtps" : "starttls"))));
    c.username = sanitize_smtp_header(cfg.value("smtp_user", cfg.value("username", "")));
    c.password = cfg.value("smtp_pass", cfg.value("password", ""));
    c.from_addr = trim_ascii(cfg.value("from_email", cfg.value("from", c.username)));
    c.allow_private_relay = cfg.value("allow_private_relay", false);

    if (c.host.empty() || c.host.size() > 253) {
        out.error = "SMTP host is required";
        return out;
    }
    for (unsigned char ch : c.host) {
        const bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                        (ch >= '0' && ch <= '9') || ch == '.' || ch == '-' || ch == ':';
        if (!ok) {
            out.error = "SMTP host contains invalid characters";
            return out;
        }
    }
    const std::string low_host = to_lower_ascii(c.host);
    if (low_host == "localhost" || low_host == "localhost.localdomain" || low_host == "169.254.169.254") {
        out.error = "SMTP host is blocked by SSRF policy";
        return out;
    }
    if (is_smtp_host_blocked_ip(c.host, c.allow_private_relay)) {
        out.error = "SMTP host IP is blocked by SSRF policy (enable allow_private_relay for internal LAN relays)";
        return out;
    }
    if (c.port < 1 || c.port > 65535) {
        out.error = "SMTP port must be between 1 and 65535";
        return out;
    }
    if (c.tls_mode != "starttls" && c.tls_mode != "smtps" && c.tls_mode != "none") {
        out.error = "SMTP tls_mode must be starttls, smtps, or none";
        return out;
    }
    if (c.tls_mode == "none" && (!c.username.empty() || !c.password.empty())) {
        out.error = "SMTP authentication requires TLS (starttls or smtps); cleartext auth with tls_mode=none is forbidden";
        return out;
    }
    if (!is_valid_email_addr(c.from_addr)) {
        out.error = "Valid From email address is required";
        return out;
    }
    const std::string to_raw = cfg.value("to_email", cfg.value("to", ""));
    std::istringstream iss(to_raw);
    std::string part;
    while (std::getline(iss, part, ',')) {
        std::istringstream s2(part);
        std::string sub;
        while (std::getline(s2, sub, ';')) {
            const std::string addr = trim_ascii(sub);
            if (addr.empty()) continue;
            if (!is_valid_email_addr(addr)) {
                out.error = "Invalid recipient email address: " + addr;
                return out;
            }
            c.to_addrs.push_back(addr);
        }
    }
    if (c.to_addrs.empty() || c.to_addrs.size() > 16) {
        out.error = "Provide between 1 and 16 valid recipient email addresses";
        return out;
    }
    if (resolve_dns) {
        addrinfo hints{};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        addrinfo* res = nullptr;
        const int rc = getaddrinfo(c.host.c_str(), nullptr, &hints, &res);
        if (rc != 0 || !res) {
            out.error = "Failed to resolve SMTP host: " + c.host;
            return out;
        }
        bool blocked = false;
        for (addrinfo* p = res; p != nullptr; p = p->ai_next) {
            char ipbuf[INET6_ADDRSTRLEN]{};
            if (p->ai_family == AF_INET) {
                inet_ntop(AF_INET, &reinterpret_cast<sockaddr_in*>(p->ai_addr)->sin_addr, ipbuf, sizeof(ipbuf));
            } else if (p->ai_family == AF_INET6) {
                inet_ntop(AF_INET6, &reinterpret_cast<sockaddr_in6*>(p->ai_addr)->sin6_addr, ipbuf, sizeof(ipbuf));
            }
            if (ipbuf[0] != '\0' && is_smtp_host_blocked_ip(ipbuf, c.allow_private_relay)) {
                blocked = true;
                break;
            }
        }
        freeaddrinfo(res);
        if (blocked) {
            out.error = "Resolved SMTP host IP is blocked by SSRF policy";
            return out;
        }
    }
    out.ok = true;
    out.normalized = std::move(c);
    return out;
}

std::pair<bool, std::string> send_smtp_email(
    const SmtpConfig& cfg,
    const std::string& subject,
    const std::string& body_text) {
#ifdef _WIN32
    using SockType = SOCKET;
    constexpr SockType kInvalidSock = INVALID_SOCKET;
    auto close_sock = [](SockType s) { if (s != INVALID_SOCKET) closesocket(s); };
#else
    using SockType = int;
    constexpr SockType kInvalidSock = -1;
    auto close_sock = [](SockType s) { if (s >= 0) close(s); };
#endif

    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* addrs = nullptr;
    const std::string port_str = std::to_string(cfg.port);
    if (getaddrinfo(cfg.host.c_str(), port_str.c_str(), &hints, &addrs) != 0 || !addrs) {
        return {false, "SMTP DNS resolution failed for " + cfg.host};
    }

    SockType sock = kInvalidSock;
    for (addrinfo* p = addrs; p != nullptr; p = p->ai_next) {
        char ipbuf[INET6_ADDRSTRLEN]{};
        if (p->ai_family == AF_INET) {
            inet_ntop(AF_INET, &reinterpret_cast<sockaddr_in*>(p->ai_addr)->sin_addr, ipbuf, sizeof(ipbuf));
        } else if (p->ai_family == AF_INET6) {
            inet_ntop(AF_INET6, &reinterpret_cast<sockaddr_in6*>(p->ai_addr)->sin6_addr, ipbuf, sizeof(ipbuf));
        }
        if (ipbuf[0] != '\0' && is_smtp_host_blocked_ip(ipbuf, cfg.allow_private_relay)) {
            freeaddrinfo(addrs);
            return {false, "SMTP resolved IP blocked by SSRF guard"};
        }
        SockType candidate = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (candidate == kInvalidSock) continue;
#ifdef _WIN32
        DWORD tv = 8000;
        setsockopt(candidate, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
        setsockopt(candidate, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
#else
        timeval tv{};
        tv.tv_sec = 8;
        setsockopt(candidate, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(candidate, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
        if (connect(candidate, p->ai_addr, static_cast<int>(p->ai_addrlen)) == 0) {
            sock = candidate;
            break;
        }
        close_sock(candidate);
    }
    freeaddrinfo(addrs);
    if (sock == kInvalidSock) {
        return {false, "TCP connect failed to " + cfg.host + ":" + port_str};
    }

    SSL_CTX* ssl_ctx = nullptr;
    SSL* ssl = nullptr;
    auto cleanup = [&]() {
        if (ssl) {
            SSL_shutdown(ssl);
            SSL_free(ssl);
            ssl = nullptr;
        }
        if (ssl_ctx) {
            SSL_CTX_free(ssl_ctx);
            ssl_ctx = nullptr;
        }
        close_sock(sock);
        sock = kInvalidSock;
    };

    auto upgrade_tls = [&]() -> std::pair<bool, std::string> {
        ssl_ctx = SSL_CTX_new(TLS_client_method());
        if (!ssl_ctx) return {false, "SSL_CTX_new failed"};
        SSL_CTX_set_min_proto_version(ssl_ctx, TLS1_2_VERSION);
        SSL_CTX_set_default_verify_paths(ssl_ctx);
#ifdef _WIN32
        load_windows_root_cas(ssl_ctx);
#endif
        SSL_CTX_set_verify(ssl_ctx, SSL_VERIFY_PEER, nullptr);
        ssl = SSL_new(ssl_ctx);
        if (!ssl) return {false, "SSL_new failed"};
        SSL_set_tlsext_host_name(ssl, cfg.host.c_str());
        SSL_set1_host(ssl, cfg.host.c_str());
        SSL_set_fd(ssl, static_cast<int>(sock));
        if (SSL_connect(ssl) != 1) {
            const unsigned long err_code = ERR_get_error();
            char ebuf[256]{};
            ERR_error_string_n(err_code, ebuf, sizeof(ebuf));
            return {false, std::string("SMTP TLS handshake/verify failed: ") + ebuf};
        }
        return {true, ""};
    };

    auto write_all = [&](const std::string& data) -> bool {
        std::size_t off = 0;
        while (off < data.size()) {
            const int chunk = static_cast<int>(std::min<std::size_t>(data.size() - off, 16384));
            const int n = ssl
                ? SSL_write(ssl, data.data() + off, chunk)
                : static_cast<int>(send(sock, data.data() + off, chunk, 0));
            if (n <= 0) return false;
            off += static_cast<std::size_t>(n);
        }
        return true;
    };

    std::string rx_buf;
    auto read_reply = [&]() -> std::pair<int, std::string> {
        std::string full;
        int code = 0;
        for (int guard = 0; guard < 64; ++guard) {
            std::size_t nl = rx_buf.find('\n');
            while (nl == std::string::npos) {
                char tmp[1024];
                const int n = ssl
                    ? SSL_read(ssl, tmp, static_cast<int>(sizeof(tmp)))
                    : static_cast<int>(recv(sock, tmp, static_cast<int>(sizeof(tmp)), 0));
                if (n <= 0) return {0, "SMTP connection closed while reading reply"};
                rx_buf.append(tmp, static_cast<std::size_t>(n));
                if (rx_buf.size() > 65536) return {0, "SMTP reply too large"};
                nl = rx_buf.find('\n');
            }
            std::string line = rx_buf.substr(0, nl + 1);
            rx_buf.erase(0, nl + 1);
            full += line;
            if (line.size() >= 4 && std::isdigit(static_cast<unsigned char>(line[0])) &&
                std::isdigit(static_cast<unsigned char>(line[1])) &&
                std::isdigit(static_cast<unsigned char>(line[2]))) {
                code = (line[0] - '0') * 100 + (line[1] - '0') * 10 + (line[2] - '0');
                if (line[3] == ' ' || line[3] == '\r' || line[3] == '\n') {
                    return {code, trim_ascii(full)};
                }
            }
        }
        return {0, "SMTP multi-line reply exceeded limit"};
    };

    auto cmd = [&](const std::string& line, int expect1, int expect2 = -1) -> std::pair<bool, std::string> {
        if (!write_all(line + "\r\n")) return {false, "SMTP write failed"};
        const auto [rc, msg] = read_reply();
        if (rc != expect1 && (expect2 < 0 || rc != expect2)) {
            return {false, "SMTP error (" + std::to_string(rc) + "): " + msg};
        }
        return {true, msg};
    };

    if (cfg.tls_mode == "smtps") {
        auto [ok, err] = upgrade_tls();
        if (!ok) { cleanup(); return {false, err}; }
    }

    auto [g_code, g_msg] = read_reply();
    if (g_code != 220) {
        cleanup();
        return {false, "SMTP greeting failed (" + std::to_string(g_code) + "): " + g_msg};
    }

    {
        auto [ok, err] = cmd("EHLO mast-operation-mesh.local", 250);
        if (!ok) { cleanup(); return {false, err}; }
    }

    if (cfg.tls_mode == "starttls") {
        auto [ok, err] = cmd("STARTTLS", 220);
        if (!ok) { cleanup(); return {false, err}; }
        rx_buf.clear();
        auto [tok, terr] = upgrade_tls();
        if (!tok) { cleanup(); return {false, terr}; }
        auto [eok, eerr] = cmd("EHLO mast-operation-mesh.local", 250);
        if (!eok) { cleanup(); return {false, eerr}; }
    }

    if (!cfg.username.empty()) {
        std::string plain_auth;
        plain_auth.push_back('\0');
        plain_auth += cfg.username;
        plain_auth.push_back('\0');
        plain_auth += cfg.password;
        const std::string b64_plain = crypto::base64_encode(
            std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(plain_auth.data()), plain_auth.size()));
        auto [pok, perr] = cmd("AUTH PLAIN " + b64_plain, 235);
        if (!pok) {
            auto [l1, e1] = cmd("AUTH LOGIN", 334);
            if (!l1) { cleanup(); return {false, perr}; }
            const std::string b64_u = crypto::base64_encode(
                std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(cfg.username.data()), cfg.username.size()));
            const std::string b64_p = crypto::base64_encode(
                std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(cfg.password.data()), cfg.password.size()));
            auto [l2, e2] = cmd(b64_u, 334);
            if (!l2) { cleanup(); return {false, e2}; }
            auto [l3, e3] = cmd(b64_p, 235);
            if (!l3) { cleanup(); return {false, e3}; }
        }
    }

    {
        auto [ok, err] = cmd("MAIL FROM:<" + sanitize_smtp_header(cfg.from_addr) + ">", 250);
        if (!ok) { cleanup(); return {false, err}; }
    }
    std::string to_header;
    for (std::size_t i = 0; i < cfg.to_addrs.size(); ++i) {
        const std::string rcpt = sanitize_smtp_header(cfg.to_addrs[i]);
        auto [ok, err] = cmd("RCPT TO:<" + rcpt + ">", 250, 251);
        if (!ok) { cleanup(); return {false, err}; }
        if (i > 0) to_header += ", ";
        to_header += rcpt;
    }
    {
        auto [ok, err] = cmd("DATA", 354);
        if (!ok) { cleanup(); return {false, err}; }
    }

    std::ostringstream mail;
    mail << "From: Mast Operation Mesh <" << sanitize_smtp_header(cfg.from_addr) << ">\r\n"
         << "To: " << to_header << "\r\n"
         << "Subject: " << sanitize_smtp_header(subject) << "\r\n"
         << "MIME-Version: 1.0\r\n"
         << "Content-Type: text/plain; charset=UTF-8\r\n"
         << "\r\n";
    std::istringstream bss(body_text);
    std::string bline;
    while (std::getline(bss, bline)) {
        if (!bline.empty() && bline.back() == '\r') bline.pop_back();
        if (!bline.empty() && bline.front() == '.') mail << '.';
        mail << bline << "\r\n";
    }
    mail << ".\r\n";

    if (!write_all(mail.str())) {
        cleanup();
        return {false, "SMTP DATA transmission failed"};
    }
    const auto [dcode, dmsg] = read_reply();
    (void)write_all("QUIT\r\n");
    cleanup();
    if (dcode != 250) {
        return {false, "SMTP DATA rejected (" + std::to_string(dcode) + "): " + dmsg};
    }
    return {true, "Email delivered via " + cfg.host + ":" + port_str + " (" + cfg.tls_mode + ")"};
}

std::optional<std::string> generate_totp_sha1(
    const std::string& base32_secret,
    std::int64_t now_epoch,
    int step_sec,
    int digits) {
    if (step_sec <= 0) step_sec = 30;
    if (digits < 6 || digits > 8) digits = 6;

    std::string cleaned;
    cleaned.reserve(base32_secret.size());
    for (unsigned char c : base32_secret) {
        if (c == ' ' || c == '-' || c == '\t' || c == '\r' || c == '\n' || c == '=') continue;
        if (c >= 'a' && c <= 'z') c = static_cast<unsigned char>(c - 'a' + 'A');
        cleaned.push_back(static_cast<char>(c));
    }
    if (cleaned.empty()) return std::nullopt;

    std::vector<std::uint8_t> key;
    key.reserve((cleaned.size() * 5) / 8 + 1);
    std::uint32_t buffer = 0;
    int bits_left = 0;
    for (char ch : cleaned) {
        int val = -1;
        if (ch >= 'A' && ch <= 'Z') val = ch - 'A';
        else if (ch >= '2' && ch <= '7') val = (ch - '2') + 26;
        else return std::nullopt;
        buffer = (buffer << 5) | static_cast<std::uint32_t>(val);
        bits_left += 5;
        if (bits_left >= 8) {
            bits_left -= 8;
            key.push_back(static_cast<std::uint8_t>((buffer >> bits_left) & 0xFFU));
        }
    }
    if (key.empty()) return std::nullopt;

    if (now_epoch <= 0) {
        now_epoch = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
    }
    const std::uint64_t counter = static_cast<std::uint64_t>(now_epoch / step_sec);
    std::uint8_t msg[8];
    for (int i = 7; i >= 0; --i) {
        msg[i] = static_cast<std::uint8_t>(counter >> ((7 - i) * 8));
    }

    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int dlen = 0;
    const unsigned char* hm = HMAC(EVP_sha1(), key.data(), static_cast<int>(key.size()), msg, sizeof(msg), digest, &dlen);
    crypto::secure_zero(key.data(), key.size());
    if (!hm || dlen < 20) {
        crypto::secure_zero(digest, sizeof(digest));
        return std::nullopt;
    }

    const std::size_t offset = static_cast<std::size_t>(digest[dlen - 1] & 0x0FU);
    const std::uint32_t bin_code =
        ((static_cast<std::uint32_t>(digest[offset]) & 0x7FU) << 24) |
        ((static_cast<std::uint32_t>(digest[offset + 1]) & 0xFFU) << 16) |
        ((static_cast<std::uint32_t>(digest[offset + 2]) & 0xFFU) << 8) |
        (static_cast<std::uint32_t>(digest[offset + 3]) & 0xFFU);
    crypto::secure_zero(digest, sizeof(digest));

    std::uint32_t mod = 1;
    for (int i = 0; i < digits; ++i) mod *= 10U;
    std::ostringstream oss;
    oss << std::setw(digits) << std::setfill('0') << (bin_code % mod);
    return oss.str();
}

std::string generate_totp_secret_base32(std::size_t num_bytes) {
    static constexpr char kAlpha[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    const std::size_t n = std::clamp<std::size_t>(num_bytes, 16, 40);
    std::vector<unsigned char> raw(n);
    if (RAND_bytes(raw.data(), static_cast<int>(n)) != 1) return {};
    std::string out;
    std::uint32_t buf = 0;
    int bits = 0;
    for (unsigned char b : raw) {
        buf = (buf << 8) | b;
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            out.push_back(kAlpha[(buf >> bits) & 0x1FU]);
        }
    }
    if (bits > 0) {
        out.push_back(kAlpha[(buf << (5 - bits)) & 0x1FU]);
    }
    return out;
}

bool verify_totp_sha1(
    const std::string& base32_secret,
    const std::string& supplied_code,
    std::int64_t now_epoch,
    int skew_steps,
    std::int64_t last_accepted_step,
    std::int64_t* out_matched_step,
    int step_sec,
    int digits) {
    if (step_sec <= 0) step_sec = 30;
    if (digits < 6 || digits > 8) digits = 6;
    if (supplied_code.size() != static_cast<std::size_t>(digits)) return false;
    for (unsigned char c : supplied_code) {
        if (!std::isdigit(c)) return false;
    }
    if (now_epoch <= 0) {
        now_epoch = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
    }
    const int skew = std::clamp(skew_steps, 0, 2);
    const std::int64_t cur_step = now_epoch / step_sec;
    for (int d = -skew; d <= skew; ++d) {
        const std::int64_t step = cur_step + d;
        if (step <= 0 || step <= last_accepted_step) continue;
        const auto expected = generate_totp_sha1(base32_secret, step * step_sec, step_sec, digits);
        if (expected && crypto::constant_time_equals(*expected, supplied_code)) {
            if (out_matched_step) *out_matched_step = step;
            return true;
        }
    }
    return false;
}

bool is_safe_kb_id(const std::string& kb) {
    if (kb.size() < 6 || kb.size() > 11) return false;
    if (!((kb[0] == 'K' || kb[0] == 'k') && (kb[1] == 'B' || kb[1] == 'b'))) return false;
    for (std::size_t i = 2; i < kb.size(); ++i) {
        if (!std::isdigit(static_cast<unsigned char>(kb[i]))) return false;
    }
    return true;
}

bool is_safe_package_id(const std::string& pkg) {
    if (pkg.empty() || pkg.size() > 128) return false;
    const unsigned char first = static_cast<unsigned char>(pkg.front());
    if (!((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z') || (first >= '0' && first <= '9'))) {
        return false;
    }
    if (pkg.find("..") != std::string::npos) return false;
    for (unsigned char ch : pkg) {
        const bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                        (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' ||
                        ch == '-' || ch == '+';
        if (!ok) return false;
    }
    return true;
}

std::string sanitize_csv_cell(const std::string& cell) {
    std::string s = cell;
    std::size_t first_non_ws = 0;
    while (first_non_ws < s.size() && (s[first_non_ws] == ' ' || s[first_non_ws] == '\t' || s[first_non_ws] == '\r' || s[first_non_ws] == '\n')) {
        ++first_non_ws;
    }
    if (!s.empty()) {
        const char lead = s[0];
        const char eff = (first_non_ws < s.size()) ? s[first_non_ws] : lead;
        if (lead == '\t' || lead == '\r' || lead == '=' || lead == '+' || lead == '-' || lead == '@' ||
            eff == '=' || eff == '+' || eff == '-' || eff == '@') {
            s.insert(s.begin(), '\'');
        }
    }
    bool need_quote = false;
    for (char c : s) {
        if (c == ',' || c == '"' || c == '\r' || c == '\n') {
            need_quote = true;
            break;
        }
    }
    if (!need_quote) return s;
    std::string out;
    out.reserve(s.size() + 4);
    out.push_back('"');
    for (char c : s) {
        if (c == '"') out += "\"\"";
        else out.push_back(c);
    }
    out.push_back('"');
    return out;
}

std::string escape_html(const std::string& input) {
    std::string out;
    out.reserve(input.size() + 16);
    for (char c : input) {
        switch (c) {
            case '&': out += "&amp;"; break;
            case '<': out += "&lt;"; break;
            case '>': out += "&gt;"; break;
            case '"': out += "&quot;"; break;
            case '\'': out += "&#39;"; break;
            default: out.push_back(c); break;
        }
    }
    return out;
}

std::string render_summary_report_html(const nlohmann::json& report) {
    std::ostringstream html;
    html << "<!doctype html><html><head><meta charset=\"utf-8\">"
         << "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">"
         << "<title>MAST Summary Report</title>"
         << "<style>body{font-family:system-ui,sans-serif;margin:24px;color:#111;background:#fff}"
         << "table{border-collapse:collapse;width:100%;margin-top:12px}th,td{border:1px solid #ddd;padding:6px 10px;text-align:left;font-size:13px}"
         << ".kpis{display:flex;gap:16px;margin:12px 0}.kpi{border:1px solid #ddd;padding:10px 14px;border-radius:6px}</style></head><body>";
    html << "<h1>MAST Operation Mesh — Client Summary Report</h1>";
    html << "<div class=\"kpis\">"
         << "<div class=\"kpi\"><b>Health Score</b><br>" << escape_html(std::to_string(report.value("health_score_pct", 0.0))) << "%</div>"
         << "<div class=\"kpi\"><b>Availability</b><br>" << escape_html(std::to_string(report.value("availability_pct", 0.0))) << "%</div>"
         << "<div class=\"kpi\"><b>Patch Compliance</b><br>" << escape_html(std::to_string(report.value("patch_compliance_pct", 0.0))) << "%</div>"
         << "<div class=\"kpi\"><b>Open Alerts</b><br>" << report.value("open_alerts", 0) << "</div>"
         << "</div>";
    if (report.contains("disk_hotspots") && report["disk_hotspots"].is_array() && !report["disk_hotspots"].empty()) {
        html << "<h2>Disk Usage Hot Spots</h2><table><thead><tr><th>Node</th><th>Mount</th><th>Used %</th></tr></thead><tbody>";
        for (const auto& d : report["disk_hotspots"]) {
            html << "<tr><td>" << escape_html(d.value("node_id", "")) << "</td><td>"
                 << escape_html(d.value("mount", "")) << "</td><td>"
                 << escape_html(std::to_string(d.value("percent", 0.0))) << "%</td></tr>";
        }
        html << "</tbody></table>";
    }
    if (report.contains("top_alerts") && report["top_alerts"].is_array() && !report["top_alerts"].empty()) {
        html << "<h2>Top Recurring Alerts</h2><table><thead><tr><th>Rule</th><th>Severity</th><th>Count</th></tr></thead><tbody>";
        for (const auto& a : report["top_alerts"]) {
            html << "<tr><td>" << escape_html(a.value("rule_key", "")) << "</td><td>"
                 << escape_html(a.value("severity", "")) << "</td><td>"
                 << a.value("count", 0) << "</td></tr>";
        }
        html << "</tbody></table>";
    }
    html << "</body></html>";
    return html.str();
}

std::string compute_webhook_hmac_sha256(
    const std::string& secret,
    const std::string& timestamp,
    const std::string& body) {
    if (secret.empty()) return {};
    const std::string msg = timestamp + "." + body;
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int dlen = 0;
    if (!HMAC(EVP_sha256(),
              secret.data(), static_cast<int>(secret.size()),
              reinterpret_cast<const unsigned char*>(msg.data()), msg.size(),
              digest, &dlen) || dlen == 0) {
        return {};
    }
    static constexpr char kHex[] = "0123456789abcdef";
    std::string hex;
    hex.reserve(dlen * 2);
    for (unsigned int i = 0; i < dlen; ++i) {
        hex.push_back(kHex[(digest[i] >> 4) & 0x0F]);
        hex.push_back(kHex[digest[i] & 0x0F]);
    }
    return "sha256=" + hex;
}

std::string render_notification_template(
    const std::string& tmpl,
    const std::map<std::string, std::string>& vars) {
    std::string out;
    out.reserve(tmpl.size() + 64);
    std::size_t pos = 0;
    while (pos < tmpl.size()) {
        const std::size_t open = tmpl.find("{{", pos);
        if (open == std::string::npos) {
            out.append(tmpl, pos, std::string::npos);
            break;
        }
        out.append(tmpl, pos, open - pos);
        const std::size_t close = tmpl.find("}}", open + 2);
        if (close == std::string::npos) {
            out.append(tmpl, open, std::string::npos);
            break;
        }
        const std::string key = trim_ascii(tmpl.substr(open + 2, close - (open + 2)));
        auto it = vars.find(key);
        if (it != vars.end()) {
            out += it->second;
        } else {
            out.append(tmpl, open, (close + 2) - open);
        }
        pos = close + 2;
    }
    return out;
}

namespace {
bool ipv4_matches_cidr(std::uint32_t ip_host_order, const std::string& cidr) {
    const auto slash = cidr.find('/');
    const std::string ip_part = (slash == std::string::npos) ? cidr : cidr.substr(0, slash);
    int prefix = (slash == std::string::npos) ? 32 : -1;
    if (slash != std::string::npos) {
        try { prefix = std::stoi(cidr.substr(slash + 1)); } catch (...) { return false; }
    }
    if (prefix < 0 || prefix > 32) return false;
    in_addr net{};
    if (inet_pton(AF_INET, ip_part.c_str(), &net) != 1) return false;
    const std::uint32_t mask = (prefix == 0) ? 0U : (~0U << (32 - prefix));
    return (ip_host_order & mask) == (ntohl(net.s_addr) & mask);
}
} // namespace

UrlValidationResult validate_outbound_url_with_allowlist(
    const std::string& url,
    bool allow_local_http,
    bool resolve_dns,
    const std::vector<std::string>& allow_private_cidrs) {
    auto res = validate_outbound_url(url, allow_local_http, resolve_dns);
    if (res.allowed || allow_private_cidrs.empty()) return res;

    const std::string low_host = to_lower_ascii(res.host);
    if (res.host.empty() || low_host == "metadata.google.internal" ||
        low_host == "metadata.goog" || low_host == "169.254.169.254") {
        return res;
    }
    in_addr v4{};
    if (inet_pton(AF_INET, res.host.c_str(), &v4) == 1) {
        const std::uint32_t h = ntohl(v4.s_addr);
        if ((h & 0xFFFF0000U) == 0xA9FE0000U) return res;
        for (const auto& cidr : allow_private_cidrs) {
            if (ipv4_matches_cidr(h, cidr)) {
                res.allowed = true;
                res.error.clear();
                return res;
            }
        }
    }
    return res;
}

} // namespace mass::rmm
