#include "mass/ssa.hpp"
#include "mass/rmm.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <httplib.h>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#endif
#include <mutex>
#include <nlohmann/json.hpp>
#include <regex>
#include <sstream>
#include <thread>
#include <unordered_map>
#include <unordered_set>

namespace mass::ssa {

namespace {

std::mutex g_gen_cfg_mutex;
LlmGenerationConfig g_gen_cfg{};
std::mutex g_llama_cfg_mutex;
LlamaCppConfig g_llama_cfg{};
std::mutex g_llama_launch_mutex;
std::chrono::steady_clock::time_point g_last_llama_launch{};
bool g_llama_launched_once = false;
std::mutex g_ollama_ctx_cache_mutex;
std::unordered_map<std::string, int> g_ollama_ctx_cache;
std::mutex g_custom_ep_mutex;
std::vector<std::string> g_custom_ai_endpoints;

std::string read_env_str_local(const char* name) {
  if (!name || !name[0]) return {};
#ifdef _WIN32
  char* buf = nullptr;
  std::size_t len = 0;
  if (_dupenv_s(&buf, &len, name) == 0 && buf) {
    std::string out(buf);
    std::free(buf);
    return out;
  }
  return {};
#else
  const char* val = std::getenv(name);
  return val ? std::string(val) : std::string();
#endif
}

std::string lowercase_ascii_copy(std::string s) {
  for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}

bool is_gguf_magic_file(const std::filesystem::path& p) {
  std::ifstream ifs(p, std::ios::binary);
  if (!ifs.is_open()) return false;
  char magic[4] = {};
  if (!ifs.read(magic, 4)) return false;
  return magic[0] == 'G' && magic[1] == 'G' && magic[2] == 'U' && magic[3] == 'F';
}

std::string find_llama_server_binary(const LlamaCppConfig& cfg) {
  std::error_code ec;
  if (!cfg.bin_path.empty() && std::filesystem::is_regular_file(cfg.bin_path, ec)) {
    return cfg.bin_path;
  }
  const std::string env_bin = read_env_str_local("MASS_LLAMA_CPP_BIN");
  if (!env_bin.empty() && std::filesystem::is_regular_file(env_bin, ec)) {
    return env_bin;
  }
#ifdef _WIN32
  char found[MAX_PATH] = {};
  if (SearchPathA(nullptr, "llama-server.exe", nullptr, MAX_PATH, found, nullptr) > 0) {
    return std::string(found);
  }
  std::vector<std::filesystem::path> fixed_candidates;
  char exe_buf[MAX_PATH] = {};
  if (GetModuleFileNameA(nullptr, exe_buf, MAX_PATH) > 0) {
    fixed_candidates.push_back(std::filesystem::path(exe_buf).parent_path() / "llama-server.exe");
  }
  const std::string local_app = read_env_str_local("LOCALAPPDATA");
  const std::string user_prof = read_env_str_local("USERPROFILE");
  if (!local_app.empty()) {
    fixed_candidates.push_back(std::filesystem::path(local_app) / "llama.cpp" / "llama-server.exe");
    const auto winget_dir = std::filesystem::path(local_app) / "Microsoft" / "WinGet" / "Packages";
    if (std::filesystem::is_directory(winget_dir, ec)) {
      for (const auto& entry : std::filesystem::directory_iterator(winget_dir, std::filesystem::directory_options::skip_permission_denied, ec)) {
        if (ec) break;
        const std::string fname = lowercase_ascii_copy(entry.path().filename().string());
        if (fname.find("llama") != std::string::npos) {
          const auto cand = entry.path() / "llama-server.exe";
          if (std::filesystem::is_regular_file(cand, ec)) return cand.string();
          const auto cand_bin = entry.path() / "build" / "bin" / "llama-server.exe";
          if (std::filesystem::is_regular_file(cand_bin, ec)) return cand_bin.string();
        }
      }
    }
  }
  fixed_candidates.push_back("C:\\llama.cpp\\llama-server.exe");
  if (!user_prof.empty()) {
    fixed_candidates.push_back(std::filesystem::path(user_prof) / "llama.cpp" / "llama-server.exe");
  }
  for (const auto& c : fixed_candidates) {
    if (std::filesystem::is_regular_file(c, ec)) return c.string();
  }
#else
  const std::string path_env = read_env_str_local("PATH");
  std::stringstream ss(path_env);
  std::string dir;
  while (std::getline(ss, dir, ':')) {
    if (dir.empty()) continue;
    const auto cand = std::filesystem::path(dir) / "llama-server";
    if (std::filesystem::is_regular_file(cand, ec) && access(cand.c_str(), X_OK) == 0) {
      return cand.string();
    }
  }
  for (const char* fixed : {"/usr/local/bin/llama-server", "/usr/bin/llama-server"}) {
    if (std::filesystem::is_regular_file(fixed, ec) && access(fixed, X_OK) == 0) {
      return std::string(fixed);
    }
  }
#endif
  return {};
}

std::string find_local_gguf_model(const LlamaCppConfig& cfg) {
  std::error_code ec;
  if (!cfg.model_path.empty()) {
    if (cfg.model_path.rfind("hf:", 0) == 0) return cfg.model_path;
    if (std::filesystem::is_regular_file(cfg.model_path, ec)) return cfg.model_path;
  }
  const std::string env_model = read_env_str_local("MASS_LLAMA_CPP_MODEL");
  if (!env_model.empty()) {
    if (env_model.rfind("hf:", 0) == 0) return env_model;
    if (std::filesystem::is_regular_file(env_model, ec)) return env_model;
  }

  std::vector<std::filesystem::path> roots;
  roots.push_back(std::filesystem::current_path(ec) / "models");
#ifdef _WIN32
  char exe_buf[MAX_PATH] = {};
  if (GetModuleFileNameA(nullptr, exe_buf, MAX_PATH) > 0) {
    roots.push_back(std::filesystem::path(exe_buf).parent_path() / "models");
  }
  const std::string local_app = read_env_str_local("LOCALAPPDATA");
  const std::string user_prof = read_env_str_local("USERPROFILE");
  if (!local_app.empty()) roots.push_back(std::filesystem::path(local_app) / "llama.cpp");
  if (!user_prof.empty()) {
    const auto up = std::filesystem::path(user_prof);
    roots.push_back(up / ".cache" / "llama.cpp");
    roots.push_back(up / "models");
    roots.push_back(up / ".lmstudio" / "models");
    roots.push_back(up / ".cache" / "lm-studio" / "models");
    roots.push_back(up / ".cache" / "huggingface");
    roots.push_back(up / "Downloads");
  }
#else
  const std::string home = read_env_str_local("HOME");
  if (!home.empty()) {
    const auto hp = std::filesystem::path(home);
    roots.push_back(hp / ".cache" / "llama.cpp");
    roots.push_back(hp / "models");
    roots.push_back(hp / ".lmstudio" / "models");
    roots.push_back(hp / ".cache" / "lm-studio" / "models");
    roots.push_back(hp / ".cache" / "huggingface");
    roots.push_back(hp / "Downloads");
  }
#endif

  constexpr std::uintmax_t kMinGgufBytes = 10ULL * 1024ULL * 1024ULL;
  for (const auto& root : roots) {
    if (!std::filesystem::is_directory(root, ec)) continue;
    std::filesystem::recursive_directory_iterator it(
        root, std::filesystem::directory_options::skip_permission_denied, ec);
    const std::filesystem::recursive_directory_iterator end;
    for (; it != end; it.increment(ec)) {
      if (ec) { ec.clear(); continue; }
      if (it.depth() > 4) { it.disable_recursion_pending(); continue; }
      const auto& p = it->path();
      if (!it->is_regular_file(ec)) continue;
      if (lowercase_ascii_copy(p.extension().string()) != ".gguf") continue;
      const std::string fname = lowercase_ascii_copy(p.filename().string());
      if (fname.find("mmproj") != std::string::npos) continue;
      const auto sz = it->file_size(ec);
      if (!ec && sz >= kMinGgufBytes) {
        return p.string();
      }
    }
  }

  // Fallback: inspect Ollama blob store for a raw GGUF weight blob (> 100 MB with GGUF magic header)
  std::vector<std::filesystem::path> ollama_blobs;
#ifdef _WIN32
  const std::string up = read_env_str_local("USERPROFILE");
  if (!up.empty()) ollama_blobs.push_back(std::filesystem::path(up) / ".ollama" / "models" / "blobs");
#else
  const std::string hm = read_env_str_local("HOME");
  if (!hm.empty()) ollama_blobs.push_back(std::filesystem::path(hm) / ".ollama" / "models" / "blobs");
#endif
  constexpr std::uintmax_t kMinBlobBytes = 100ULL * 1024ULL * 1024ULL;
  for (const auto& bdir : ollama_blobs) {
    if (!std::filesystem::is_directory(bdir, ec)) continue;
    for (const auto& entry : std::filesystem::directory_iterator(
             bdir, std::filesystem::directory_options::skip_permission_denied, ec)) {
      if (ec) { ec.clear(); continue; }
      if (!entry.is_regular_file(ec)) continue;
      const auto sz = entry.file_size(ec);
      if (!ec && sz >= kMinBlobBytes && is_gguf_magic_file(entry.path())) {
        return entry.path().string();
      }
    }
  }
  return {};
}

std::string resolve_ollama_blob_model_name(const std::string& blob_filename) {
  std::string target = lowercase_ascii_copy(blob_filename);
  if (target.rfind("sha256-", 0) == 0) {
    target[6] = ':';
  }
  if (target.rfind("sha256:", 0) != 0) {
    target = "sha256:" + target;
  }

  std::vector<std::filesystem::path> manifest_roots;
#ifdef _WIN32
  const std::string up = read_env_str_local("USERPROFILE");
  if (!up.empty()) manifest_roots.push_back(std::filesystem::path(up) / ".ollama" / "models" / "manifests");
#else
  const std::string hm = read_env_str_local("HOME");
  if (!hm.empty()) manifest_roots.push_back(std::filesystem::path(hm) / ".ollama" / "models" / "manifests");
#endif

  std::error_code ec;
  for (const auto& mroot : manifest_roots) {
    if (!std::filesystem::is_directory(mroot, ec)) continue;
    std::filesystem::recursive_directory_iterator it(
        mroot, std::filesystem::directory_options::skip_permission_denied, ec);
    const std::filesystem::recursive_directory_iterator end;
    for (; it != end; it.increment(ec)) {
      if (ec) { ec.clear(); continue; }
      if (it.depth() > 5) { it.disable_recursion_pending(); continue; }
      if (!it->is_regular_file(ec)) continue;
      std::ifstream ifs(it->path(), std::ios::binary);
      if (!ifs.is_open()) continue;
      const auto j = nlohmann::json::parse(ifs, nullptr, false);
      if (!j.is_object() || !j.contains("layers") || !j["layers"].is_array()) continue;
      for (const auto& layer : j["layers"]) {
        if (!layer.is_object()) continue;
        const std::string dig = lowercase_ascii_copy(layer.value("digest", ""));
        if (dig == target) {
          const std::string tag = it->path().filename().string();
          const std::string model = it->path().parent_path().filename().string();
          if (!model.empty() && !tag.empty()) {
            return model + ":" + tag;
          }
          if (!model.empty()) return model;
        }
      }
    }
  }
  return {};
}

bool is_hex_string_ascii(const std::string& s) {
  if (s.empty()) return false;
  for (unsigned char c : s) {
    if (!std::isxdigit(c)) return false;
  }
  return true;
}

std::string format_clean_model_display_name(const std::string& raw_id) {
  if (raw_id.empty()) return "Local Model";
  std::string base = raw_id;
  const auto last_slash = base.find_last_of("/\\");
  if (last_slash != std::string::npos) {
    base = base.substr(last_slash + 1);
  }
  // Strip any @sha256:... digest suffix
  const auto at_pos = base.find("@sha256:");
  if (at_pos != std::string::npos) {
    base = base.substr(0, at_pos);
  }
  // Strip .gguf extension (case-insensitive)
  if (base.size() > 5 && lowercase_ascii_copy(base.substr(base.size() - 5)) == ".gguf") {
    base = base.substr(0, base.size() - 5);
  }
  const std::string low = lowercase_ascii_copy(base);
  const bool is_sha_blob = (low.rfind("sha256-", 0) == 0 || low.rfind("sha256:", 0) == 0 ||
                            (base.size() >= 32 && is_hex_string_ascii(base)));
  if (is_sha_blob) {
    const std::string resolved = resolve_ollama_blob_model_name(base);
    return resolved.empty() ? "llama.cpp-model" : resolved;
  }
  return base.empty() ? "Local Model" : base;
}

bool is_local_port_listening(int port, int timeout_ms = 45) {
  if (port <= 0 || port > 65535) return false;
#ifdef _WIN32
  WSADATA wsa{};
  static const bool wsa_ok = (WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
  if (!wsa_ok) return false;
  SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (s == INVALID_SOCKET) return false;
  u_long nonblock = 1;
  ioctlsocket(s, FIONBIO, &nonblock);
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(static_cast<u_short>(port));
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  const int cr = connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
  bool ok = false;
  if (cr == 0) {
    ok = true;
  } else if (WSAGetLastError() == WSAEWOULDBLOCK) {
    fd_set wfds, efds;
    FD_ZERO(&wfds);
    FD_ZERO(&efds);
    FD_SET(s, &wfds);
    FD_SET(s, &efds);
    timeval tv{};
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    if (select(0, nullptr, &wfds, &efds, &tv) > 0 && FD_ISSET(s, &wfds)) {
      int err = 0;
      int len = sizeof(err);
      if (getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&err), &len) == 0 && err == 0) {
        ok = true;
      }
    }
  }
  closesocket(s);
  return ok;
#else
  int s = socket(AF_INET, SOCK_STREAM, 0);
  if (s < 0) return false;
  const int flags = fcntl(s, F_GETFL, 0);
  if (flags >= 0) fcntl(s, F_SETFL, flags | O_NONBLOCK);
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(static_cast<uint16_t>(port));
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  const int cr = connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
  bool ok = false;
  if (cr == 0) {
    ok = true;
  } else if (errno == EINPROGRESS) {
    fd_set wfds;
    FD_ZERO(&wfds);
    FD_SET(s, &wfds);
    timeval tv{};
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    if (select(s + 1, nullptr, &wfds, nullptr, &tv) > 0 && FD_ISSET(s, &wfds)) {
      int err = 0;
      socklen_t len = sizeof(err);
      if (getsockopt(s, SOL_SOCKET, SO_ERROR, &err, &len) == 0 && err == 0) {
        ok = true;
      }
    }
  }
  close(s);
  return ok;
#endif
}

bool probe_llama_port_alive(int port) {
  if (!is_local_port_listening(port)) return false;
  httplib::Client cli("127.0.0.1", port);
  cli.set_connection_timeout(0, 350000);
  cli.set_read_timeout(0, 700000);
  if (auto r = cli.Get("/health")) {
    if (r->status == 200 || r->status == 503) return true;
  }
  if (auto r = cli.Get("/props")) {
    if (r->status == 200) return true;
  }
  return false;
}

std::vector<std::string> split_cli_args_simple(const std::string& raw) {
  std::vector<std::string> out;
  std::string cur;
  bool in_quotes = false;
  char quote_ch = 0;
  for (char c : raw) {
    if (in_quotes) {
      if (c == quote_ch) in_quotes = false;
      else cur.push_back(c);
    } else if (c == '"' || c == '\'') {
      in_quotes = true;
      quote_ch = c;
    } else if (std::isspace(static_cast<unsigned char>(c))) {
      if (!cur.empty()) { out.push_back(std::move(cur)); cur.clear(); }
    } else {
      cur.push_back(c);
    }
  }
  if (!cur.empty()) out.push_back(std::move(cur));
  return out;
}

#ifdef _WIN32
std::string quote_win_arg(const std::string& arg) {
  if (arg.find_first_of(" \t\"") == std::string::npos) return arg;
  std::string out = "\"";
  for (char c : arg) {
    if (c == '"') out += "\\\"";
    else out.push_back(c);
  }
  out.push_back('"');
  return out;
}
#endif

struct ParsedHttpUrl {
  bool ok = false;
  bool is_https = false;
  std::string host;
  int port = 80;
  std::string base_path;
};

int detect_ollama_native_ctx(const ParsedHttpUrl& ep, const std::string& model_id) {
  const std::string cache_key = ep.host + ":" + std::to_string(ep.port) + "|" + model_id;
  {
    std::lock_guard<std::mutex> lk(g_ollama_ctx_cache_mutex);
    if (auto it = g_ollama_ctx_cache.find(cache_key); it != g_ollama_ctx_cache.end()) {
      return it->second;
    }
  }
  int detected = 65536;
  const std::string path = ep.base_path + "/api/show";
  const std::string body = nlohmann::json({{"name", model_id}}).dump();
  auto parse_show = [&](const std::string& resp_body) {
    const auto j = nlohmann::json::parse(resp_body, nullptr, false);
    if (!j.is_object() || !j.contains("model_info") || !j["model_info"].is_object()) return;
    for (auto it = j["model_info"].begin(); it != j["model_info"].end(); ++it) {
      const std::string& k = it.key();
      if (k.size() >= 15 && k.compare(k.size() - 15, 15, ".context_length") == 0 &&
          it.value().is_number_integer()) {
        const int v = it.value().get<int>();
        if (v > 0) { detected = v; break; }
      }
    }
  };
  if (ep.is_https) {
    httplib::SSLClient cli(ep.host, ep.port);
    cli.set_connection_timeout(1, 0);
    cli.set_read_timeout(3, 0);
    if (auto r = cli.Post(path, body, "application/json"); r && r->status == 200) parse_show(r->body);
  } else {
    httplib::Client cli(ep.host, ep.port);
    cli.set_connection_timeout(0, 600000);
    cli.set_read_timeout(3, 0);
    if (auto r = cli.Post(path, body, "application/json"); r && r->status == 200) parse_show(r->body);
  }
  {
    std::lock_guard<std::mutex> lk(g_ollama_ctx_cache_mutex);
    g_ollama_ctx_cache[cache_key] = detected;
  }
  return detected;
}

ParsedHttpUrl parse_http_endpoint(const std::string &raw_url) {
  ParsedHttpUrl out;
  std::string s = raw_url;
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.erase(s.begin());
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.pop_back();
  if (s.rfind("http://", 0) == 0) {
    out.is_https = false;
    out.port = 80;
    s = s.substr(7);
  } else if (s.rfind("https://", 0) == 0) {
    out.is_https = true;
    out.port = 443;
    s = s.substr(8);
  } else {
    return out;
  }
  const auto slash = s.find('/');
  std::string hostport = (slash == std::string::npos) ? s : s.substr(0, slash);
  if (slash != std::string::npos) {
    out.base_path = s.substr(slash);
    while (!out.base_path.empty() && out.base_path.back() == '/') {
      out.base_path.pop_back();
    }
  }
  if (hostport.empty()) return out;
  const auto colon = hostport.rfind(':');
  if (colon != std::string::npos && hostport.find(']') == std::string::npos) {
    out.host = hostport.substr(0, colon);
    try {
      const int p = std::stoi(hostport.substr(colon + 1));
      if (p <= 0 || p > 65535) return out;
      out.port = p;
    } catch (...) {
      return out;
    }
  } else {
    out.host = hostport;
  }
  if (out.host.empty()) return out;
  out.ok = true;
  return out;
}

std::string to_lower_ascii(std::string s) {
  for (char &c : s) {
    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  }
  return s;
}

std::string to_lower_tr_utf8(const std::string &s) {
  std::string out;
  out.reserve(s.size());
  for (std::size_t i = 0; i < s.size(); ++i) {
    const unsigned char c = static_cast<unsigned char>(s[i]);
    if (i + 1 < s.size()) {
      const unsigned char c2 = static_cast<unsigned char>(s[i + 1]);
      if (c == 0xC4 && c2 == 0xB0) { // İ -> i
        out.push_back('i');
        ++i;
        continue;
      }
      if (c == 0xC5 && c2 == 0x9E) { // Ş -> ş
        out.push_back(static_cast<char>(0xC5));
        out.push_back(static_cast<char>(0x9F));
        ++i;
        continue;
      }
      if (c == 0xC4 && c2 == 0x9E) { // Ğ -> ğ
        out.push_back(static_cast<char>(0xC4));
        out.push_back(static_cast<char>(0x9F));
        ++i;
        continue;
      }
      if (c == 0xC3 && c2 == 0x9C) { // Ü -> ü
        out.push_back(static_cast<char>(0xC3));
        out.push_back(static_cast<char>(0xBC));
        ++i;
        continue;
      }
      if (c == 0xC3 && c2 == 0x96) { // Ö -> ö
        out.push_back(static_cast<char>(0xC3));
        out.push_back(static_cast<char>(0xB6));
        ++i;
        continue;
      }
      if (c == 0xC3 && c2 == 0x87) { // Ç -> ç
        out.push_back(static_cast<char>(0xC3));
        out.push_back(static_cast<char>(0xA7));
        ++i;
        continue;
      }
    }
    if (c >= 'A' && c <= 'Z') {
      out.push_back(static_cast<char>(c - 'A' + 'a'));
    } else {
      out.push_back(static_cast<char>(c));
    }
  }
  return out;
}

std::string trim_ascii(const std::string &s) {
  std::size_t start = 0;
  while (start < s.size() &&
         std::isspace(static_cast<unsigned char>(s[start]))) {
    ++start;
  }
  std::size_t end = s.size();
  while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) {
    --end;
  }
  return s.substr(start, end - start);
}

std::string strip_think_blocks(const std::string &text) {
  std::string out = text;
  for (;;) {
    const auto start = to_lower_ascii(out).find("<think>");
    if (start == std::string::npos)
      break;
    const auto end = to_lower_ascii(out).find("</think>", start + 7);
    if (end == std::string::npos) {
      out.erase(start);
      break;
    }
    out.erase(start, (end + 8) - start);
  }
  return out;
}

// Extracts substring between `prefix` and the LAST or FIRST occurrence of
// `suffix` after `prefix`.
bool extract_between(const std::string &text, const std::string &prefix,
                     const std::string &suffix, std::string &out,
                     std::size_t search_from = 0,
                     std::size_t *out_after_pos = nullptr) {
  const auto p = text.find(prefix, search_from);
  if (p == std::string::npos)
    return false;
  const auto content_start = p + prefix.size();
  const auto s = text.find(suffix, content_start);
  if (s == std::string::npos)
    return false;
  out = text.substr(content_start, s - content_start);
  if (out_after_pos)
    *out_after_pos = s + suffix.size();
  return true;
}

// Extracts target node from "On node '<node_id>'" if present; otherwise falls
// back to default_node_id.
std::string resolve_target_node(const std::string &user_query,
                                const std::string &default_node_id) {
  static const std::regex node_re(R"([Oo]n\s+node\s+['"]([^'"]+)['"])");
  std::smatch m;
  if (std::regex_search(user_query, m, node_re) && m[1].matched) {
    const std::string extracted = trim_ascii(m[1].str());
    if (!extracted.empty() && extracted != "all") {
      return extracted;
    }
  }
  if (!default_node_id.empty() && default_node_id != "all") {
    return default_node_id;
  }
  return "node-01";
}

bool has_executed_action(const std::vector<ExecutedActionRecord> &executed,
                         const std::string &action_name) {
  for (const auto &e : executed) {
    if (e.action == action_name)
      return true;
  }
  return false;
}

std::string
last_executed_output(const std::vector<ExecutedActionRecord> &executed,
                     const std::string &action_name) {
  for (auto it = executed.rbegin(); it != executed.rend(); ++it) {
    if (it->action == action_name) {
      return trim_ascii(it->output);
    }
  }
  return {};
}

bool is_explicit_no_tool_chat(const std::string &q_low) {
  if (q_low.find("hiçbir dosya") != std::string::npos ||
      q_low.find("sistem aracı çalıştırma") != std::string::npos ||
      q_low.find("do not run any tool") != std::string::npos ||
      q_low.find("remember this unique reference code") != std::string::npos ||
      q_low.find("what was the unique reference code") != std::string::npos) {
    return true;
  }
  const bool asks_exec =
      q_low.find("çalıştır") != std::string::npos ||
      q_low.find("calistir") != std::string::npos ||
      q_low.find("komut") != std::string::npos ||
      q_low.find("oluştur") != std::string::npos ||
      q_low.find("listele") != std::string::npos;
  if (!asks_exec &&
      (q_low.find("durum nedir") != std::string::npos ||
       q_low.find("sistem durumu nedir") != std::string::npos)) {
    return true;
  }
  return false;
}

bool is_known_mass_action(const std::string &action) {
  if (action == "shell.exec" || action == "power.control" || action == "wol.wake") return true;
  return action.rfind("windows.", 0) == 0 || action.rfind("files.", 0) == 0 ||
         action.rfind("process.", 0) == 0 || action.rfind("clipboard.", 0) == 0 ||
         action.rfind("system.", 0) == 0 || action.rfind("network.", 0) == 0 ||
         action.rfind("desktop.", 0) == 0 || action.rfind("web.", 0) == 0 ||
         action.rfind("data.", 0) == 0 || action.rfind("input.", 0) == 0 ||
         action.rfind("screen.", 0) == 0 || action.rfind("inventory.", 0) == 0 ||
         action.rfind("monitoring.", 0) == 0 || action.rfind("patch.", 0) == 0 ||
         action.rfind("software.", 0) == 0 || action.rfind("security.", 0) == 0 ||
         action.rfind("backup.", 0) == 0 || action.rfind("compliance.", 0) == 0 ||
         action.rfind("agent.", 0) == 0 || action.rfind("rmm.", 0) == 0 ||
         action.rfind("webui.", 0) == 0;
}

std::string normalize_tool_name(std::string raw) {
  raw = trim_ascii(raw);
  static const std::unordered_map<std::string, std::string> kMap = {
      {"shell_exec", "shell.exec"},
      {"files_list", "files.list"},
      {"files_read", "files.read"},
      {"files_write", "files.write"},
      {"files_edit", "files.edit"},
      {"file_edit", "files.edit"},
      {"files_search", "files.search"},
      {"file_search", "files.search"},
      {"files_hash", "files.hash"},
      {"file_hash", "files.hash"},
      {"files_tail", "files.tail"},
      {"file_tail", "files.tail"},
      {"files_mkdir", "files.mkdir"},
      {"files_move", "files.move"},
      {"files_copy", "files.copy"},
      {"files_delete", "files.delete"},
      {"files_stat", "files.stat"},
      {"files_roots", "files.roots"},
      {"process_list", "process.list"},
      {"process_launch", "process.launch"},
      {"process_kill", "process.kill"},
      {"windows_list", "windows.list"},
      {"windows_sort", "windows.sort"},
      {"windows_move_resize", "windows.move_resize"},
      {"window_move_resize", "windows.move_resize"},
      {"windows_snap", "windows.move_resize"},
      {"windows_focus", "windows.focus"},
      {"windows_minimize", "windows.minimize"},
      {"windows_maximize", "windows.maximize"},
      {"windows_restore", "windows.restore"},
      {"windows_close", "windows.close"},
      {"system_info", "system.info"},
      {"sys_info", "system.info"},
      {"system_top", "system.top"},
      {"sys_top", "system.top"},
      {"system_env", "system.env"},
      {"sys_env", "system.env"},
      {"system_services", "system.services"},
      {"sys_services", "system.services"},
      {"system_open_url", "system.open_url"},
      {"open_url", "system.open_url"},
      {"network_status", "network.status"},
      {"net_status", "network.status"},
      {"network_connections", "network.connections"},
      {"net_connections", "network.connections"},
      {"network_ping", "network.ping"},
      {"net_ping", "network.ping"},
      {"network_http_check", "network.http_check"},
      {"http_check", "network.http_check"},
      {"desktop_monitors", "desktop.monitors"},
      {"desktop_input", "desktop.input"},
      {"clipboard_get", "clipboard.get"},
      {"clipboard_set", "clipboard.set"},
      {"power_control", "power.control"},
      {"web_fetch", "web.fetch"},
      {"read_html", "web.read_html"},
      {"web_read_html", "web.read_html"},
      {"read_json", "data.read_json"},
      {"data_read_json", "data.read_json"},
      {"mouse_move", "input.mouse_move"},
      {"input_mouse_move", "input.mouse_move"},
      {"click", "input.click"},
      {"input_click", "input.click"},
      {"screen_watch", "screen.watch"},
      {"inventory_software", "inventory.software"},
      {"inventory_hardware", "inventory.hardware"},
      {"monitoring_event_logs", "monitoring.event_logs"},
      {"event_logs", "monitoring.event_logs"},
      {"monitoring_service_control", "monitoring.service_control"},
      {"service_control", "monitoring.service_control"},
      {"patch_scan", "patch.scan"},
      {"patch_install", "patch.install"},
      {"patch_reboot_schedule", "patch.reboot_schedule"},
      {"software_install", "software.install"},
      {"software_uninstall", "software.uninstall"},
      {"software_upgrade", "software.upgrade"},
      {"security_av_status", "security.av_status"},
      {"av_status", "security.av_status"},
      {"backup_status", "backup.status"},
      {"network_discover", "network.discover"},
      {"network_snmp_get", "network.snmp_get"},
      {"snmp_get", "network.snmp_get"},
      {"compliance_audit", "compliance.audit"},
      {"agent_self_update", "agent.self_update"},
      {"wol_wake", "wol.wake"},
      {"rmm_tickets_list", "rmm.tickets_list"},
      {"list_tickets", "rmm.tickets_list"},
      {"rmm_ticket_create", "rmm.ticket_create"},
      {"create_ticket", "rmm.ticket_create"},
      {"open_ticket", "rmm.ticket_create"},
      {"rmm_ticket_update", "rmm.ticket_update"},
      {"rmm_alerts_list", "rmm.alerts_list"},
      {"list_alerts", "rmm.alerts_list"},
      {"rmm_alert_update", "rmm.alert_update"},
      {"rmm_maintenance_set", "rmm.maintenance_set"},
      {"rmm_node_meta_get", "rmm.node_meta_get"},
      {"rmm_node_meta_save", "rmm.node_meta_save"},
      {"rmm_docs_list", "rmm.docs_list"},
      {"rmm_doc_save", "rmm.doc_save"},
      {"rmm_backups_list", "rmm.backups_list"},
      {"rmm_scripts_list", "rmm.scripts_list"},
      {"rmm_script_save", "rmm.script_save"},
      {"rmm_job_create", "rmm.job_create"},
      {"rmm_tenants_summary", "rmm.tenants_summary"},
      {"rmm_settings_get", "rmm.settings_get"},
      {"rmm_settings_set", "rmm.settings_set"},
      {"webui_control", "webui.control"},
      {"navigate_webui", "webui.control"}};
  const std::string low = to_lower_ascii(raw);
  if (auto it = kMap.find(low); it != kMap.end()) {
    return it->second;
  }
  return raw;
}

std::string repair_json_unescaped_backslashes(const std::string &raw) {
  std::string out;
  out.reserve(raw.size() + 32);
  auto is_hex = [](char c) -> bool {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F');
  };
  for (std::size_t i = 0; i < raw.size();) {
    if (raw[i] != '"') {
      out.push_back(raw[i++]);
      continue;
    }
    // Locate the closing quote of this JSON string token.
    out.push_back('"');
    ++i;
    const std::size_t tok_start = i;
    std::size_t tok_end = i;
    while (tok_end < raw.size()) {
      const char tc = raw[tok_end];
      if (tc == '\\' && tok_end + 1 < raw.size()) {
        // Check preceding backslash parity to distinguish escaped quotes from trailing path separators.
        tok_end += 2;
        continue;
      }
      if (tc == '"') break;
      ++tok_end;
    }

    const std::string_view tok(raw.data() + tok_start, tok_end - tok_start);
    const bool is_unescaped_win_drive =
        tok.size() >= 3 &&
        std::isalpha(static_cast<unsigned char>(tok[0])) &&
        tok[1] == ':' && tok[2] == '\\' &&
        (tok.size() == 3 || tok[3] != '\\');
    const bool is_unescaped_unc =
        tok.size() >= 3 && tok[0] == '\\' && tok[1] == '\\' && tok[2] != '\\';

    if (is_unescaped_win_drive || is_unescaped_unc) {
      // Treat single backslashes inside unescaped Windows/UNC path strings as literals.
      for (std::size_t j = 0; j < tok.size(); ++j) {
        if (tok[j] == '\\') {
          if (j + 1 < tok.size() && tok[j + 1] == '\\') {
            out += "\\\\";
            ++j;
          } else {
            out += "\\\\";
          }
        } else {
          out.push_back(tok[j]);
        }
      }
    } else {
      for (std::size_t j = 0; j < tok.size(); ++j) {
        const char c = tok[j];
        if (c == '\\') {
          if (j + 1 >= tok.size()) {
            out += "\\\\";
            continue;
          }
          const char nxt = tok[j + 1];
          const bool valid_esc =
              (nxt == '"' || nxt == '\\' || nxt == '/' || nxt == 'b' ||
               nxt == 'f' || nxt == 'n' || nxt == 'r' || nxt == 't') ||
              (nxt == 'u' && j + 5 < tok.size() && is_hex(tok[j + 2]) &&
               is_hex(tok[j + 3]) && is_hex(tok[j + 4]) && is_hex(tok[j + 5]));
          if (valid_esc) {
            out.push_back(c);
            out.push_back(nxt);
            ++j;
          } else {
            out += "\\\\";
          }
        } else {
          out.push_back(c);
        }
      }
    }

    if (tok_end < raw.size() && raw[tok_end] == '"') {
      out.push_back('"');
      i = tok_end + 1;
    } else {
      i = tok_end;
    }
  }
  return out;
}

nlohmann::json parse_json_lenient(const std::string &raw) {
  if (raw.find(":\\") != std::string::npos ||
      raw.find("\"\\\\") != std::string::npos) {
    const std::string repaired = repair_json_unescaped_backslashes(raw);
    auto jr = nlohmann::json::parse(repaired, nullptr, false);
    if (!jr.is_discarded()) return jr;
  }
  auto j = nlohmann::json::parse(raw, nullptr, false);
  if (!j.is_discarded()) return j;
  const std::string repaired = repair_json_unescaped_backslashes(raw);
  return nlohmann::json::parse(repaired, nullptr, false);
}

std::string extract_balanced_json_fragment(const std::string &text,
                                           std::size_t start_pos,
                                           std::size_t *out_end_pos = nullptr) {
  std::size_t p = start_pos;
  while (p < text.size() && text[p] != '{' && text[p] != '[') {
    ++p;
  }
  if (p >= text.size()) return {};
  const char open_ch = text[p];
  const char close_ch = (open_ch == '{') ? '}' : ']';
  int depth = 0;
  bool in_str = false;
  for (std::size_t i = p; i < text.size(); ++i) {
    const char c = text[i];
    if (in_str) {
      if (c == '\\' && i + 1 < text.size()) {
        ++i;
      } else if (c == '"') {
        in_str = false;
      }
      continue;
    }
    if (c == '"') {
      in_str = true;
    } else if (c == open_ch) {
      ++depth;
    } else if (c == close_ch) {
      --depth;
      if (depth == 0) {
        if (out_end_pos) *out_end_pos = i + 1;
        return text.substr(p, (i + 1) - p);
      }
    }
  }
  return {};
}

void collect_actions_from_json(const nlohmann::json &j_in,
                               const std::string &target_node,
                               bool require_known_prefix,
                               std::vector<ProposedAction> &out) {
  if (j_in.is_array()) {
    for (const auto &el : j_in) {
      collect_actions_from_json(el, target_node, require_known_prefix, out);
    }
    return;
  }
  if (!j_in.is_object())
    return;

  // Unwrap OpenAI/Ollama {"function":{"name":...,"arguments":...}} wrapper
  if (j_in.contains("function") && j_in["function"].is_object() &&
      !j_in.contains("action")) {
    nlohmann::json unwrapped = j_in["function"];
    if (!unwrapped.contains("target_node_id") && j_in.contains("target_node_id")) {
      unwrapped["target_node_id"] = j_in["target_node_id"];
    }
    collect_actions_from_json(unwrapped, target_node, require_known_prefix, out);
    return;
  }
  const nlohmann::json &j = j_in;

  std::string act;
  for (const char *key : {"action", "tool", "name"}) {
    if (j.contains(key) && j[key].is_string()) {
      act = normalize_tool_name(j[key].get<std::string>());
      if (!act.empty())
        break;
    }
  }
  if (act.empty())
    return;
  if (require_known_prefix && !is_known_mass_action(act))
    return;

  ProposedAction pa;
  pa.action = act;
  pa.params = nlohmann::json::object();

  bool has_explicit_params = false;
  for (const char *key : {"params", "arguments", "parameters"}) {
    if (!j.contains(key)) continue;
    if (j[key].is_object()) {
      pa.params = j[key];
      has_explicit_params = true;
      break;
    }
    if (j[key].is_string()) {
      const auto parsed_args = parse_json_lenient(j[key].get<std::string>());
      if (parsed_args.is_object()) {
        pa.params = parsed_args;
        has_explicit_params = true;
        break;
      }
    }
  }

  if (!has_explicit_params) {
    for (const auto &[k, v] : j.items()) {
      if (k == "action" || k == "tool" || k == "name" ||
          k == "target_node_id" || k == "node_id" || k == "description" ||
          k == "type" || k == "id") {
        continue;
      }
      pa.params[k] = v;
    }
  }

  std::string tnode;
  const std::array<const nlohmann::json *, 2> node_sources{&j, &pa.params};
  for (const nlohmann::json *src : node_sources) {
    if (!tnode.empty()) break;
    for (const char *key : {"target_node_id", "node_id"}) {
      if (src->contains(key) && (*src)[key].is_string()) {
        tnode = trim_ascii((*src)[key].get<std::string>());
        if (!tnode.empty()) break;
      }
    }
  }
  if (pa.params.contains("target_node_id")) pa.params.erase("target_node_id");
  const std::string tlow = to_lower_ascii(tnode);
  pa.target_node_id =
      (!tnode.empty() && tlow != "all" && tlow != "local" && tlow != "default")
          ? tnode
          : target_node;

  pa.description =
      (j.contains("description") && j["description"].is_string())
          ? j["description"].get<std::string>()
          : ("Execute " + pa.action + " on " + pa.target_node_id);
  out.push_back(std::move(pa));
}

std::vector<ProposedAction>
parse_llm_action_blocks(const std::string &llm_answer,
                        const std::string &target_node) {
  std::vector<ProposedAction> out;
  const std::string clean = strip_think_blocks(llm_answer);
  const std::string clean_low = to_lower_ascii(clean);

  auto scan_tag = [&](const std::string &open_tag, const std::string &close_tag) {
    std::size_t pos = 0;
    while (pos < clean.size()) {
      const auto start = clean_low.find(open_tag, pos);
      if (start == std::string::npos) break;
      const auto body_from = start + open_tag.size();
      const auto end = clean_low.find(close_tag, body_from);
      std::string raw_json;
      if (end != std::string::npos) {
        raw_json = trim_ascii(clean.substr(body_from, end - body_from));
        pos = end + close_tag.size();
      } else {
        std::size_t bal_end = body_from;
        raw_json = extract_balanced_json_fragment(clean, body_from, &bal_end);
        pos = (bal_end > body_from) ? bal_end : clean.size();
      }
      if (!raw_json.empty()) {
        const auto j = parse_json_lenient(raw_json);
        collect_actions_from_json(j, target_node, false, out);
      }
    }
  };

  scan_tag("<mass_action>", "</mass_action>");
  if (!out.empty()) return out;

  scan_tag("<tool_call>", "</tool_call>");
  scan_tag("<function_call>", "</function_call>");
  if (!out.empty()) return out;

  // Fallback 1: scan fenced ```json ... ``` or ``` ... ``` blocks for known MASS action JSON
  std::size_t pos = 0;
  while (pos < clean.size()) {
    const auto fence_start = clean.find("```", pos);
    if (fence_start == std::string::npos)
      break;
    auto body_start = clean.find('\n', fence_start + 3);
    if (body_start == std::string::npos)
      body_start = fence_start + 3;
    else
      ++body_start;
    const auto fence_end = clean.find("```", body_start);
    if (fence_end == std::string::npos)
      break;
    const std::string block =
        trim_ascii(clean.substr(body_start, fence_end - body_start));
    pos = fence_end + 3;
    const auto j = parse_json_lenient(block);
    collect_actions_from_json(j, target_node, true, out);
  }
  if (!out.empty()) return out;

  // Fallback 2 removed: bare JSON objects inside LLM prose are no longer scraped as tool calls
  // to prevent indirect prompt injection from quoted log/file content.
  return out;
}

} // namespace

nlohmann::json ExecutedActionRecord::to_json() const {
  return {{"action_id", action_id},
          {"compute_node_id", compute_node_id},
          {"target_node_id", target_node_id},
          {"action", action},
          {"params", params.is_object() ? params : nlohmann::json::object()},
          {"ok", ok},
          {"exit_code", exit_code},
          {"summary", summary},
          {"output", output},
          {"error", error}};
}

nlohmann::json PendingActionRecord::to_json() const {
  return {{"action_id", action_id},
          {"session_id", session_id},
          {"compute_node_id", compute_node_id},
          {"target_node_id", target_node_id},
          {"action", action},
          {"params", params.is_object() ? params : nlohmann::json::object()},
          {"description", description},
          {"status", status},
          {"created_at", created_at},
          {"expires_at", expires_at},
          {"params_hash", params_hash},
          {"source", source},
          {"actor", actor}};
}

std::string format_overthinker_response(const std::string &thinking_field,
                                        const std::string &response_field) {
  if (!thinking_field.empty() &&
      response_field.find("<think>") == std::string::npos) {
    return "<think>\n" + thinking_field + "\n</think>\n" + response_field;
  }
  return response_field;
}

std::string strip_action_tags_preserve_think(const std::string &raw_answer) {
  std::string out = raw_answer;
  auto strip_pair = [&](const std::string &open_tag, const std::string &close_tag) {
    for (;;) {
      const auto low = to_lower_ascii(out);
      const auto start = low.find(open_tag);
      if (start == std::string::npos) break;
      const auto body_start = start + open_tag.size();
      const auto end = low.find(close_tag, body_start);
      if (end == std::string::npos) {
        out.erase(start);
        break;
      }
      out.erase(start, (end + close_tag.size()) - start);
    }
  };
  strip_pair("<mass_action>", "</mass_action>");
  strip_pair("<tool_call>", "</tool_call>");
  strip_pair("<function_call>", "</function_call>");
  return trim_ascii(out);
}

std::vector<ProposedAction> resolve_proposed_actions(
    const std::string &user_query, const std::string &llm_answer,
    const std::string &default_node_id,
    const std::vector<ExecutedActionRecord> &turn_executed_actions) {
  const std::string q_low = to_lower_tr_utf8(user_query);
  if (is_explicit_no_tool_chat(q_low)) {
    return {};
  }

  const std::string target_node =
      resolve_target_node(user_query, default_node_id);

  {
    std::string src_path;
    std::string dst_path;
    std::size_t after_pos = 0;

    bool matched_read_write = false;
    if (extract_between(user_query, "call files.read on '", "' to inspect",
                        src_path, 0, &after_pos)) {
      if (extract_between(user_query, "write that exact token to '", "'.",
                          dst_path, after_pos) ||
          extract_between(user_query, "write that exact token to '", "'",
                          dst_path, after_pos)) {
        matched_read_write = true;
      }
    } else if (extract_between(user_query, "read '", "' to get", src_path, 0,
                               &after_pos)) {
      if (extract_between(user_query, "write that exact token string to '",
                          "'.", dst_path, after_pos) ||
          extract_between(user_query, "write that exact token string to '", "'",
                          dst_path, after_pos)) {
        matched_read_write = true;
      }
    }

    if (matched_read_write && !src_path.empty() && !dst_path.empty()) {
      if (!has_executed_action(turn_executed_actions, "files.read")) {
        return {ProposedAction{target_node,
                               "files.read",
                               {{"path", src_path}},
                               "Read file " + src_path}};
      }
      if (!has_executed_action(turn_executed_actions, "files.write")) {
        const std::string token =
            last_executed_output(turn_executed_actions, "files.read");
        return {ProposedAction{
            target_node,
            "files.write",
            {{"path", dst_path}, {"content", token}, {"create_dirs", true}},
            "Write extracted token to " + dst_path}};
      }
      return {};
    }
  }

  {
    std::string dir_path;
    std::string content;
    std::string file_path;
    std::size_t p1 = 0, p2 = 0;

    bool matched_mkdir_write = false;
    if (extract_between(user_query, "create the directory \"", "\"", dir_path,
                        0, &p1) &&
        extract_between(user_query, "write \"", "\"", content, p1, &p2) &&
        (extract_between(user_query, "into \"", "\".", file_path, p2) ||
         extract_between(user_query, "into \"", "\"", file_path, p2) ||
         extract_between(user_query, "to \"", "\".", file_path, p2) ||
         extract_between(user_query, "to \"", "\"", file_path, p2))) {
      matched_mkdir_write = true;
    } else if (extract_between(user_query, "create the directory '", "'",
                               dir_path, 0, &p1) &&
               extract_between(user_query, "write '", "'", content, p1, &p2) &&
               (extract_between(user_query, "into '", "'.", file_path, p2) ||
                extract_between(user_query, "into '", "'", file_path, p2) ||
                extract_between(user_query, "to '", "'.", file_path, p2) ||
                extract_between(user_query, "to '", "'", file_path, p2))) {
      matched_mkdir_write = true;
    }

    if (matched_mkdir_write && !dir_path.empty() && !file_path.empty()) {
      if (!has_executed_action(turn_executed_actions, "files.mkdir")) {
        return {ProposedAction{target_node,
                               "files.mkdir",
                               {{"path", dir_path}},
                               "Create directory " + dir_path}};
      }
      if (!has_executed_action(turn_executed_actions, "files.write")) {
        return {ProposedAction{
            target_node,
            "files.write",
            {{"path", file_path}, {"content", content}, {"create_dirs", true}},
            "Write content to " + file_path}};
      }
      return {};
    }
  }

  // If a single-step action already ran in this turn, inspect follow-up LLM blocks if provided, else stop.
  if (!turn_executed_actions.empty()) {
    return parse_llm_action_blocks(llm_answer, target_node);
  }

  if (!llm_answer.empty()) {
    auto llm_actions = parse_llm_action_blocks(llm_answer, target_node);
    if (!llm_actions.empty()) {
      return llm_actions;
    }
  }

  {
    std::string path_str;
    std::string content_str;
    std::size_t after_pos = 0;
    bool matched_write = false;

    if (extract_between(user_query, "write the exact text '", "' to path '",
                        content_str, 0, &after_pos)) {
      if (extract_between(user_query, "", "'.", path_str, after_pos) ||
          extract_between(user_query, "to path '", "'.", path_str) ||
          extract_between(user_query, "to path '", "'", path_str)) {
        matched_write = true;
      }
    }
    if (!matched_write &&
        extract_between(user_query, "create file '", "' with content '",
                        path_str, 0, &after_pos)) {
      if (extract_between(user_query, "with content '", "'.", content_str) ||
          extract_between(user_query, "with content '", "'", content_str)) {
        matched_write = true;
      }
    }
    if (!matched_write && (extract_between(user_query, "Create a file at \"",
                                           "\" with content \"", path_str) ||
                           extract_between(user_query, "create a file at \"",
                                           "\" with content \"", path_str))) {
      if (extract_between(user_query, "with content \"", "\".", content_str) ||
          extract_between(user_query, "with content \"", "\"", content_str)) {
        matched_write = true;
      }
    }
    if (!matched_write &&
        extract_between(user_query, "write text '", "' to '", content_str)) {
      if (extract_between(user_query, "' to '", "'.", path_str) ||
          extract_between(user_query, "' to '", "'", path_str)) {
        matched_write = true;
      }
    }
    if (!matched_write &&
        extract_between(user_query, "write '", "' to '", content_str)) {
      if (extract_between(user_query, "' to '", "'.", path_str) ||
          extract_between(user_query, "' to '", "'", path_str)) {
        matched_write = true;
      }
    }
    if (!matched_write &&
        extract_between(user_query, "write \"", "\" to \"", content_str)) {
      if (extract_between(user_query, "\" to \"", "\".", path_str) ||
          extract_between(user_query, "\" to \"", "\"", path_str)) {
        matched_write = true;
      }
    }

    if (matched_write && !path_str.empty()) {
      return {ProposedAction{
          target_node,
          "files.write",
          {{"path", path_str}, {"content", content_str}, {"create_dirs", true}},
          "Write file " + path_str}};
    }
  }

  if (q_low.find("pencereleri sırala") != std::string::npos ||
      q_low.find("pencereleri sirala") != std::string::npos ||
      q_low.find("pencereleri düzenle") != std::string::npos ||
      q_low.find("pencereleri duzenle") != std::string::npos ||
      q_low.find("arrange the open windows") != std::string::npos ||
      q_low.find("arrange open windows") != std::string::npos ||
      q_low.find("sort open windows") != std::string::npos ||
      q_low.find("tile open windows") != std::string::npos ||
      q_low.find("windows.sort") != std::string::npos) {
    std::string mode = "grid";
    if (q_low.find("cascade") != std::string::npos ||
        q_low.find("basamak") != std::string::npos) {
      mode = "cascade";
    } else if (q_low.find("horizontal") != std::string::npos ||
               q_low.find("yatay") != std::string::npos) {
      mode = "horizontal";
    } else if (q_low.find("vertical") != std::string::npos ||
               q_low.find("dikey") != std::string::npos) {
      mode = "vertical";
    } else if (q_low.find("title_az") != std::string::npos ||
               q_low.find("alfabetik") != std::string::npos) {
      mode = "title_az";
    }

    nlohmann::json params = {{"mode", mode}};
    std::string filter_str;
    if (extract_between(user_query, "filter '", "'", filter_str) ||
        extract_between(user_query, "filter \"", "\"", filter_str)) {
      if (!filter_str.empty()) {
        params["filter"] = filter_str;
      }
    }
    return {ProposedAction{target_node, "windows.sort", std::move(params),
                           "Arrange open windows in " + mode + " layout on " +
                               target_node}};
  }

  if (q_low.find("pencereleri listele") != std::string::npos ||
      q_low.find("açık pencereleri göster") != std::string::npos ||
      q_low.find("hangi pencereler açık") != std::string::npos ||
      q_low.find("list open windows") != std::string::npos ||
      q_low.find("show open windows") != std::string::npos ||
      q_low.find("windows.list") != std::string::npos) {
    return {ProposedAction{target_node, "windows.list",
                           nlohmann::json::object(),
                           "List open visible windows on " + target_node}};
  }

  if (q_low.find("masaüstündeki dosyaları listele") != std::string::npos ||
      q_low.find("masaustundeki dosyalari listele") != std::string::npos ||
      q_low.find("masaüstünü listele") != std::string::npos ||
      q_low.find("list files on desktop") != std::string::npos ||
      q_low.find("list desktop files") != std::string::npos) {
#ifdef _WIN32
    const std::string desk_cmd =
        "powershell -NoProfile -Command \"$d = [Environment]::GetFolderPath('Desktop'); "
        "Write-Output ('Desktop: ' + $d); Get-ChildItem -LiteralPath $d | Select-Object Mode,Length,Name | Format-Table -AutoSize\"";
#else
    const std::string desk_cmd = "ls -la ~/Desktop ~/Masaüstü 2>/dev/null || ls -la ~";
#endif
    return {ProposedAction{target_node,
                           "shell.exec",
                           {{"command", desk_cmd}, {"timeout_sec", 15}},
                           "List files on Desktop on " + target_node}};
  }

  if (q_low.find("en çok ram") != std::string::npos ||
      q_low.find("en cok ram") != std::string::npos ||
      q_low.find("top memory processes") != std::string::npos ||
      q_low.find("show top memory") != std::string::npos) {
    return {ProposedAction{target_node,
                           "system.top",
                           {{"limit", 15}},
                           "Inspect top memory-consuming processes on " + target_node}};
  }

  if (q_low.find("ağ ve ip") != std::string::npos ||
      q_low.find("ag ve ip") != std::string::npos ||
      q_low.find("ip durumunu göster") != std::string::npos ||
      q_low.find("network and ip status") != std::string::npos) {
    return {ProposedAction{target_node,
                           "network.status",
                           nlohmann::json::object(),
                           "Inspect network interfaces and IP configuration on " + target_node}};
  }

  if (q_low.find("açık portları") != std::string::npos ||
      q_low.find("acik portlari") != std::string::npos ||
      q_low.find("dinlenen portlar") != std::string::npos ||
      q_low.find("listening ports") != std::string::npos ||
      q_low.find("show open ports") != std::string::npos) {
    return {ProposedAction{target_node,
                           "network.connections",
                           {{"state", "listen"}, {"limit", 80}},
                           "List active listening TCP/UDP ports on " + target_node}};
  }

  if (q_low.find("çalışan servisler") != std::string::npos ||
      q_low.find("calisan servisler") != std::string::npos ||
      q_low.find("servisleri listele") != std::string::npos ||
      q_low.find("list running services") != std::string::npos ||
      q_low.find("show running services") != std::string::npos) {
    return {ProposedAction{target_node,
                           "system.services",
                           {{"state", "running"}, {"limit", 80}},
                           "List running OS services on " + target_node}};
  }

  if (q_low.find("detaylı sistem bilgisi") != std::string::npos ||
      q_low.find("detayli sistem bilgisi") != std::string::npos ||
      q_low.find("sistem ve donanım bilgisi") != std::string::npos ||
      q_low.find("detailed system info") != std::string::npos) {
    return {ProposedAction{target_node,
                           "system.info",
                           nlohmann::json::object(),
                           "Inspect detailed OS, hardware, disk, and display info on " + target_node}};
  }

  if (q_low.find("monitörleri listele") != std::string::npos ||
      q_low.find("monitorleri listele") != std::string::npos ||
      q_low.find("ekranları listele") != std::string::npos ||
      q_low.find("list monitors") != std::string::npos) {
    return {ProposedAction{target_node,
                           "desktop.monitors",
                           nlohmann::json::object(),
                           "List connected display monitors on " + target_node}};
  }

  if (q_low.find("not defteri'ni başlat") != std::string::npos ||
      q_low.find("not defterini başlat") != std::string::npos ||
      q_low.find("not defterini aç") != std::string::npos ||
      q_low.find("notepad başlat") != std::string::npos ||
      q_low.find("launch notepad") != std::string::npos ||
      q_low.find("open notepad") != std::string::npos) {
#ifdef _WIN32
    const std::string app_cmd = "notepad.exe";
#else
    const std::string app_cmd = "xed";
#endif
    return {ProposedAction{target_node,
                           "process.launch",
                           {{"command", app_cmd}},
                           "Launch Notepad on " + target_node}};
  }

  if (q_low.find("hesap makinesini başlat") != std::string::npos ||
      q_low.find("hesap makinesi başlat") != std::string::npos ||
      q_low.find("hesap makinesini aç") != std::string::npos ||
      q_low.find("launch calculator") != std::string::npos ||
      q_low.find("open calculator") != std::string::npos) {
#ifdef _WIN32
    const std::string app_cmd = "calc.exe";
#else
    const std::string app_cmd = "gnome-calculator";
#endif
    return {ProposedAction{target_node,
                           "process.launch",
                           {{"command", app_cmd}},
                           "Launch Calculator on " + target_node}};
  }

  if (q_low.find("chrome'u başlat") != std::string::npos ||
      q_low.find("chrome başlat") != std::string::npos ||
      q_low.find("chrome'u aç") != std::string::npos ||
      q_low.find("chrome aç") != std::string::npos ||
      q_low.find("launch chrome") != std::string::npos ||
      q_low.find("open chrome") != std::string::npos) {
#ifdef _WIN32
    const std::string app_cmd = "chrome.exe";
#else
    const std::string app_cmd = "google-chrome";
#endif
    return {ProposedAction{target_node,
                           "process.launch",
                           {{"command", app_cmd}},
                           "Launch Chrome on " + target_node}};
  }

  if (q_low.find("edge'i başlat") != std::string::npos ||
      q_low.find("edge başlat") != std::string::npos ||
      q_low.find("edge aç") != std::string::npos ||
      q_low.find("launch edge") != std::string::npos ||
      q_low.find("open edge") != std::string::npos) {
#ifdef _WIN32
    const std::string app_cmd = "msedge.exe";
#else
    const std::string app_cmd = "microsoft-edge";
#endif
    return {ProposedAction{target_node,
                           "process.launch",
                           {{"command", app_cmd}},
                           "Launch Edge on " + target_node}};
  }

  if (q_low.find("dosya gezgini") != std::string::npos ||
      q_low.find("explorer başlat") != std::string::npos ||
      q_low.find("explorer aç") != std::string::npos ||
      q_low.find("launch explorer") != std::string::npos ||
      q_low.find("open file explorer") != std::string::npos) {
#ifdef _WIN32
    const std::string app_cmd = "explorer.exe";
#else
    const std::string app_cmd = "xdg-open";
#endif
    return {ProposedAction{target_node,
                           "process.launch",
                           {{"command", app_cmd}},
                           "Launch File Explorer on " + target_node}};
  }

  if (q_low.find("görev yöneticisi") != std::string::npos ||
      q_low.find("gorev yoneticisi") != std::string::npos ||
      q_low.find("launch task manager") != std::string::npos ||
      q_low.find("open task manager") != std::string::npos) {
#ifdef _WIN32
    const std::string app_cmd = "taskmgr.exe";
#else
    const std::string app_cmd = "gnome-system-monitor";
#endif
    return {ProposedAction{target_node,
                           "process.launch",
                           {{"command", app_cmd}},
                           "Launch Task Manager on " + target_node}};
  }

  if (q_low.find("paint'i başlat") != std::string::npos ||
      q_low.find("paint başlat") != std::string::npos ||
      q_low.find("paint aç") != std::string::npos ||
      q_low.find("launch paint") != std::string::npos ||
      q_low.find("open paint") != std::string::npos) {
#ifdef _WIN32
    const std::string app_cmd = "mspaint.exe";
#else
    const std::string app_cmd = "kolourpaint";
#endif
    return {ProposedAction{target_node,
                           "process.launch",
                           {{"command", app_cmd}},
                           "Launch Paint on " + target_node}};
  }

  if (q_low.find("cmd başlat") != std::string::npos ||
      q_low.find("cmd aç") != std::string::npos ||
      q_low.find("powershell başlat") != std::string::npos ||
      q_low.find("powershell aç") != std::string::npos ||
      q_low.find("terminal başlat") != std::string::npos ||
      q_low.find("terminali aç") != std::string::npos ||
      q_low.find("launch terminal") != std::string::npos ||
      q_low.find("launch powershell") != std::string::npos) {
#ifdef _WIN32
    const std::string app_cmd =
        (q_low.find("cmd") != std::string::npos) ? "cmd.exe" : "powershell.exe";
#else
    const std::string app_cmd = "gnome-terminal";
#endif
    return {ProposedAction{target_node,
                           "process.launch",
                           {{"command", app_cmd}},
                           "Launch Terminal on " + target_node}};
  }

  if (q_low.find("disk durumu") != std::string::npos ||
      q_low.find("disk kullanımı") != std::string::npos ||
      q_low.find("disk kullanimi") != std::string::npos ||
      q_low.find("disk alanı") != std::string::npos ||
      q_low.find("disk alani") != std::string::npos ||
      q_low.find("disk space") != std::string::npos ||
      q_low.find("disk usage") != std::string::npos) {
#ifdef _WIN32
    const std::string disk_cmd =
        "powershell -NoProfile -Command \"Get-PSDrive -PSProvider FileSystem | "
        "Select-Object Name,@{N='Used_GB';E={[math]::Round($_.Used/1GB,2)}},@{N='Free_GB';E={[math]::Round($_.Free/1GB,2)}} | Format-Table -AutoSize\"";
#else
    const std::string disk_cmd = "df -h";
#endif
    return {ProposedAction{target_node,
                           "shell.exec",
                           {{"command", disk_cmd}, {"timeout_sec", 15}},
                           "Show disk usage on " + target_node}};
  }

  if (q_low.find("not defterini kapat") != std::string::npos ||
      q_low.find("not defteri'ni kapat") != std::string::npos ||
      q_low.find("close notepad") != std::string::npos) {
    return {ProposedAction{target_node,
                           "windows.close",
                           {{"title", "Notepad"}, {"process_name", "notepad"}},
                           "Close Notepad window on " + target_node}};
  }

  if (q_low.find("süreçleri listele") != std::string::npos ||
      q_low.find("surecleri listele") != std::string::npos ||
      q_low.find("işlemleri listele") != std::string::npos ||
      q_low.find("islemleri listele") != std::string::npos ||
      q_low.find("list running processes") != std::string::npos ||
      q_low.find("list processes") != std::string::npos ||
      q_low.find("process.list") != std::string::npos) {
    return {ProposedAction{target_node, "process.list",
                           nlohmann::json::object(),
                           "List running processes on " + target_node}};
  }

  return parse_llm_action_blocks(llm_answer, target_node);
}

void set_llm_generation_config(const LlmGenerationConfig &cfg) {
  std::lock_guard<std::mutex> lock(g_gen_cfg_mutex);
  g_gen_cfg.num_ctx = std::max(0, cfg.num_ctx);
  g_gen_cfg.max_tokens = std::max(0, cfg.max_tokens);
  g_gen_cfg.temperature = std::clamp(cfg.temperature, 0.0, 2.0);
}

LlmGenerationConfig get_llm_generation_config() {
  std::lock_guard<std::mutex> lock(g_gen_cfg_mutex);
  return g_gen_cfg;
}

void set_llama_cpp_config(const LlamaCppConfig &cfg) {
  std::lock_guard<std::mutex> lock(g_llama_cfg_mutex);
  g_llama_cfg = cfg;
  if (g_llama_cfg.port < 1024 || g_llama_cfg.port > 65535) {
    g_llama_cfg.port = 18080;
  }
}

LlamaCppConfig get_llama_cpp_config() {
  std::lock_guard<std::mutex> lock(g_llama_cfg_mutex);
  return g_llama_cfg;
}

bool ensure_llama_cpp_running(bool force_retry) {
  const LlamaCppConfig cfg = get_llama_cpp_config();
  if (probe_llama_port_alive(cfg.port) || probe_llama_port_alive(18080) || probe_llama_port_alive(8080)) {
    return true;
  }
  if (!cfg.autostart) return false;

  std::lock_guard<std::mutex> lk(g_llama_launch_mutex);
  const auto now = std::chrono::steady_clock::now();
  if (!force_retry && g_llama_launched_once &&
      std::chrono::duration_cast<std::chrono::seconds>(now - g_last_llama_launch).count() < 30) {
    return probe_llama_port_alive(cfg.port);
  }
  if (probe_llama_port_alive(cfg.port) || probe_llama_port_alive(18080) || probe_llama_port_alive(8080)) {
    return true;
  }

  const std::string bin = find_llama_server_binary(cfg);
  if (bin.empty()) {
    return false;
  }
  const std::string model = find_local_gguf_model(cfg);
  if (model.empty()) {
    return false;
  }

  std::vector<std::string> argv;
  argv.push_back(bin);
  argv.push_back("--host");
  argv.push_back("127.0.0.1");
  argv.push_back("--port");
  argv.push_back(std::to_string(cfg.port));
  if (model.rfind("hf:", 0) == 0) {
    argv.push_back("-hf");
    argv.push_back(model.substr(3));
  } else {
    argv.push_back("--model");
    argv.push_back(model);
    const std::string alias = format_clean_model_display_name(model);
    if (!alias.empty()) {
      argv.push_back("--alias");
      argv.push_back(alias);
    }
  }
  for (auto& tok : split_cli_args_simple(cfg.extra_args)) {
    argv.push_back(std::move(tok));
  }

  g_llama_launched_once = true;
  g_last_llama_launch = now;

#ifdef _WIN32
  std::string cmdline;
  for (std::size_t i = 0; i < argv.size(); ++i) {
    if (i > 0) cmdline.push_back(' ');
    cmdline += quote_win_arg(argv[i]);
  }
  STARTUPINFOA si{};
  si.cb = sizeof(si);
  PROCESS_INFORMATION pi{};
  std::vector<char> mutable_cmd(cmdline.begin(), cmdline.end());
  mutable_cmd.push_back('\0');
  const BOOL ok = CreateProcessA(
      nullptr, mutable_cmd.data(), nullptr, nullptr, FALSE,
      DETACHED_PROCESS | CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
  if (!ok) return false;
  CloseHandle(pi.hThread);
  CloseHandle(pi.hProcess);
#else
  pid_t pid = fork();
  if (pid < 0) return false;
  if (pid == 0) {
    setsid();
    std::vector<char*> cargs;
    cargs.reserve(argv.size() + 1);
    for (auto& a : argv) cargs.push_back(a.data());
    cargs.push_back(nullptr);
    execv(bin.c_str(), cargs.data());
    _exit(127);
  }
#endif

  for (int i = 0; i < 6; ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(250));
    if (probe_llama_port_alive(cfg.port)) {
      return true;
    }
  }
  return false;
}

ContextCheckResult check_and_clamp_context_window(int requested_ctx) {
  ContextCheckResult res;
  const int req = std::max(0, requested_ctx);
  res.requested_ctx = req;
  res.effective_ctx = req;
  res.clamped = false;

  double avail_gb = 0.0;
  double total_gb = 0.0;
#ifdef _WIN32
  MEMORYSTATUSEX ms{};
  ms.dwLength = sizeof(ms);
  if (GlobalMemoryStatusEx(&ms)) {
    avail_gb = static_cast<double>(ms.ullAvailPhys) / (1024.0 * 1024.0 * 1024.0);
    total_gb = static_cast<double>(ms.ullTotalPhys) / (1024.0 * 1024.0 * 1024.0);
  }
#else
  std::ifstream memf("/proc/meminfo");
  std::string line;
  while (std::getline(memf, line)) {
    unsigned long long kb = 0;
    if (line.rfind("MemTotal:", 0) == 0 && std::sscanf(line.c_str(), "MemTotal: %llu", &kb) == 1) {
      total_gb = static_cast<double>(kb) / (1024.0 * 1024.0);
    } else if (line.rfind("MemAvailable:", 0) == 0 && std::sscanf(line.c_str(), "MemAvailable: %llu", &kb) == 1) {
      avail_gb = static_cast<double>(kb) / (1024.0 * 1024.0);
    }
  }
#endif
  res.avail_ram_gb = avail_gb;
  res.total_ram_gb = total_gb;
  return res;
}

int resolve_ollama_num_ctx() {
  std::string env_str;
#ifdef _WIN32
  char *env_buf = nullptr;
  std::size_t env_len = 0;
  if (_dupenv_s(&env_buf, &env_len, "MASS_OLLAMA_NUM_CTX") == 0 && env_buf) {
    env_str = env_buf;
    std::free(env_buf);
  }
#else
  if (const char *env = std::getenv("MASS_OLLAMA_NUM_CTX"); env && env[0]) {
    env_str = env;
  }
#endif
  if (!env_str.empty()) {
    char *endptr = nullptr;
    const long parsed = std::strtol(env_str.c_str(), &endptr, 10);
    if (endptr != env_str.c_str() && parsed >= 0) {
      return static_cast<int>(parsed);
    }
  }
  return std::max(0, get_llm_generation_config().num_ctx);
}

void set_custom_ai_endpoints(const std::vector<std::string> &endpoints) {
  std::lock_guard<std::mutex> lk(g_custom_ep_mutex);
  g_custom_ai_endpoints.clear();
  for (const auto &ep : endpoints) {
    if (parse_http_endpoint(ep).ok) {
      g_custom_ai_endpoints.push_back(ep);
    }
  }
}

std::vector<std::string> get_custom_ai_endpoints() {
  std::lock_guard<std::mutex> lk(g_custom_ep_mutex);
  return g_custom_ai_endpoints;
}

bool is_read_only_action(const std::string &action) {
  return mass::rmm::is_tool_read_only(action);
}

std::vector<LocalModelInfo> discover_local_models() {
  std::vector<LocalModelInfo> models;

  auto probe_ollama_endpoint = [&](const std::string &endpoint_url) -> bool {
    const auto parsed = parse_http_endpoint(endpoint_url);
    if (!parsed.ok) return false;
    if ((parsed.host == "127.0.0.1" || parsed.host == "localhost") &&
        !is_local_port_listening(parsed.port)) {
      return false;
    }

    auto do_get = [&](const std::string &subpath) -> std::optional<std::string> {
      const std::string full_path = parsed.base_path + subpath;
      if (parsed.is_https) {
        httplib::SSLClient cli(parsed.host, parsed.port);
        cli.set_connection_timeout(1, 500000);
        cli.set_read_timeout(4, 0);
        if (auto r = cli.Get(full_path); r && r->status == 200) return r->body;
      } else {
        httplib::Client cli(parsed.host, parsed.port);
        cli.set_connection_timeout(1, 500000);
        cli.set_read_timeout(4, 0);
        if (auto r = cli.Get(full_path); r && r->status == 200) return r->body;
      }
      return std::nullopt;
    };

    std::unordered_map<std::string, double> running_vram_gb;
    if (auto ps_body = do_get("/api/ps")) {
      const auto j = nlohmann::json::parse(*ps_body, nullptr, false);
      if (j.is_object() && j.contains("models") && j["models"].is_array()) {
        for (const auto &m : j["models"]) {
          const std::string name = m.value("name", "");
          const double vram_bytes = m.value("size_vram", 0.0);
          if (!name.empty()) {
            running_vram_gb[name] = vram_bytes / (1024.0 * 1024.0 * 1024.0);
          }
        }
      }
    }

    auto tags_body = do_get("/api/tags");
    if (!tags_body) return false;
    const auto j = nlohmann::json::parse(*tags_body, nullptr, false);
    if (!j.is_object() || !j.contains("models") || !j["models"].is_array()) return false;

    bool added_any = false;
    for (const auto &m : j["models"]) {
      if (!m.is_object()) continue;
      LocalModelInfo info;
      info.id = m.value("name", "ollama-model");
      info.name = format_clean_model_display_name(info.id);
      info.runtime = "Ollama";
      if (m.contains("details") && m["details"].is_object()) {
        info.quant = m["details"].value("quantization_level", "unknown");
      } else {
        info.quant = "unknown";
      }
      const int cfg_ctx = resolve_ollama_num_ctx();
      info.context_window = (cfg_ctx > 0) ? cfg_ctx : detect_ollama_native_ctx(parsed, info.id);
      info.endpoint_url = endpoint_url;
      if (auto it = running_vram_gb.find(info.id); it != running_vram_gb.end()) {
        info.running = true;
        info.vram_gb = it->second;
        info.status = "running";
      } else {
        info.running = false;
        info.vram_gb = m.value("size", 0.0) / (1024.0 * 1024.0 * 1024.0);
        info.status = "available";
      }
      models.push_back(std::move(info));
      added_any = true;
    }
    return added_any;
  };

  // 1. Local Ollama (:11434)
  probe_ollama_endpoint("http://127.0.0.1:11434");

  // 2. llama.cpp (:18080, :8080), LM Studio (:1234), vLLM/OpenAI (:8000) + custom endpoints
  auto probe_openai_compat = [&](const std::string &endpoint_url,
                                 const std::string &default_runtime) {
    const auto parsed = parse_http_endpoint(endpoint_url);
    if (!parsed.ok) return;
    if ((parsed.host == "127.0.0.1" || parsed.host == "localhost") &&
        !is_local_port_listening(parsed.port)) {
      return;
    }
    auto fetch_json = [&](const std::string &subpath) -> std::optional<nlohmann::json> {
      const std::string full_path = parsed.base_path + subpath;
      if (parsed.is_https) {
        httplib::SSLClient cli(parsed.host, parsed.port);
        cli.set_connection_timeout(1, 0);
        cli.set_read_timeout(3, 0);
        if (auto r = cli.Get(full_path); r && r->status == 200) {
          auto j = nlohmann::json::parse(r->body, nullptr, false);
          if (j.is_object()) return j;
        }
      } else {
        httplib::Client cli(parsed.host, parsed.port);
        cli.set_connection_timeout(0, 600000);
        cli.set_read_timeout(3, 0);
        if (auto r = cli.Get(full_path); r && r->status == 200) {
          auto j = nlohmann::json::parse(r->body, nullptr, false);
          if (j.is_object()) return j;
        }
      }
      return std::nullopt;
    };

    int detected_ctx = resolve_ollama_num_ctx();
    if (detected_ctx <= 0) detected_ctx = 65536;
    std::string runtime_label = default_runtime;
    std::string props_model_id;
    bool props_ok = false;
    if (auto props = fetch_json("/props")) {
      props_ok = true;
      if (props->contains("default_generation_settings") &&
          (*props)["default_generation_settings"].is_object()) {
        const auto &dgs = (*props)["default_generation_settings"];
        const int n_ctx = dgs.value("n_ctx", 0);
        if (n_ctx > 0) detected_ctx = n_ctx;
        if (props_model_id.empty()) props_model_id = dgs.value("model", "");
      }
      if (props_model_id.empty()) props_model_id = props->value("model_alias", "");
      if (props_model_id.empty()) {
        const std::string mp = props->value("model_path", "");
        if (!mp.empty()) {
          props_model_id = std::filesystem::path(mp).filename().string();
        }
      }
      runtime_label = "llama.cpp";
    }

    bool added_from_list = false;
    auto push_model_entry = [&](const std::string &mid, const std::string &owned_by) {
      if (mid.empty()) return;
      LocalModelInfo info;
      info.id = mid;
      info.name = format_clean_model_display_name(mid);
      info.runtime = runtime_label;
      info.quant = owned_by.empty() ? runtime_label : owned_by;
      info.context_window = detected_ctx;
      info.running = true;
      info.vram_gb = 0.0;
      info.status = "running";
      info.endpoint_url = endpoint_url;
      models.push_back(std::move(info));
      added_from_list = true;
    };

    if (auto j = fetch_json("/v1/models")) {
      if (j->contains("data") && (*j)["data"].is_array()) {
        for (const auto &m : (*j)["data"]) {
          if (!m.is_object()) continue;
          push_model_entry(m.value("id", ""), m.value("owned_by", runtime_label));
        }
      } else if (j->contains("models") && (*j)["models"].is_array()) {
        for (const auto &m : (*j)["models"]) {
          if (!m.is_object()) continue;
          std::string mid = m.value("name", "");
          if (mid.empty()) mid = m.value("model", "");
          if (mid.empty()) mid = m.value("id", "");
          push_model_entry(mid, runtime_label);
        }
      }
    }
    if (!added_from_list) {
      if (auto j = fetch_json("/models")) {
        if (j->contains("models") && (*j)["models"].is_array()) {
          for (const auto &m : (*j)["models"]) {
            if (!m.is_object()) continue;
            std::string mid = m.value("name", "");
            if (mid.empty()) mid = m.value("model", "");
            if (mid.empty()) mid = m.value("id", "");
            push_model_entry(mid, runtime_label);
          }
        } else if (j->contains("data") && (*j)["data"].is_array()) {
          for (const auto &m : (*j)["data"]) {
            if (!m.is_object()) continue;
            push_model_entry(m.value("id", ""), m.value("owned_by", runtime_label));
          }
        }
      }
    }
    if (!added_from_list && props_ok) {
      if (props_model_id.empty()) props_model_id = "llama-cpp-local";
      push_model_entry(props_model_id, "llama.cpp");
    }
  };

  std::unordered_set<std::string> probed_urls;
  auto probe_openai_once = [&](const std::string &url, const std::string &label) {
    if (!probed_urls.insert(url).second) return;
    probe_openai_compat(url, label);
  };

  const LlamaCppConfig lcfg = get_llama_cpp_config();
  const std::string configured_llama_url = "http://127.0.0.1:" + std::to_string(lcfg.port);
  probe_openai_once(configured_llama_url, "llama.cpp");
  probe_openai_once("http://127.0.0.1:18080", "llama.cpp");
  probe_openai_once("http://127.0.0.1:8080", "llama.cpp");
  probe_openai_once("http://127.0.0.1:8081", "llama.cpp");
  probe_openai_once("http://127.0.0.1:1234", "LM Studio");
  probe_openai_once("http://127.0.0.1:8000", "OpenAI");
  probed_urls.insert("http://127.0.0.1:11434");
  for (const auto &ep : get_custom_ai_endpoints()) {
    if (probed_urls.count(ep)) continue;
    probed_urls.insert(ep);
    if (!probe_ollama_endpoint(ep)) {
      probe_openai_compat(ep, "OpenAI");
    }
  }

  // If no llama.cpp model was detected and auto-start is enabled, try starting llama-server once and re-probe
  bool has_llama = false;
  for (const auto &m : models) {
    if (m.runtime == "llama.cpp") { has_llama = true; break; }
  }
  if (!has_llama && lcfg.autostart) {
    if (ensure_llama_cpp_running(false)) {
      probe_openai_compat(configured_llama_url, "llama.cpp");
    }
  }

  return models;
}

bool has_llm_action_tag(const std::string &llm_answer) {
  return !parse_llm_action_blocks(llm_answer, "node-01").empty();
}

bool is_visual_screen_query(const std::string &user_query) {
  const std::string q = to_lower_tr_utf8(user_query);
  return q.find("ekranda ne") != std::string::npos ||
         q.find("ekrandaki") != std::string::npos ||
         q.find("ekranı gör") != std::string::npos ||
         q.find("ekrani gor") != std::string::npos ||
         q.find("ekran görüntüsü") != std::string::npos ||
         q.find("ekran goruntusu") != std::string::npos ||
         q.find("masaüstü görüntüsü") != std::string::npos ||
         q.find("masaustu goruntusu") != std::string::npos ||
         q.find("what is on screen") != std::string::npos ||
         q.find("what's on my screen") != std::string::npos ||
         q.find("what is on my screen") != std::string::npos ||
         q.find("read the screen") != std::string::npos;
}

nlohmann::json build_ollama_tools_schema() {
  auto make_tool = [](const std::string &name, const std::string &desc,
                      nlohmann::json props,
                      std::vector<std::string> req = {}) -> nlohmann::json {
    nlohmann::json p = {
        {"type", "object"},
        {"properties", std::move(props)},
    };
    if (!req.empty()) p["required"] = std::move(req);
    return {{"type", "function"},
            {"function",
             {{"name", name}, {"description", desc}, {"parameters", std::move(p)}}}};
  };

  auto target_prop = nlohmann::json{
      {"type", "string"},
      {"description", "Target node_id from telemetry (e.g. workstation-01). Omit to use active scope node."}};

  nlohmann::json tools = nlohmann::json::array();

  tools.push_back(make_tool(
      "shell_exec",
      "Execute a shell command (PowerShell or cmd on Windows, bash on Linux) on a connected node with timeout and duration tracking. Prefer structured native tools (files_*, system_*, network_*, process_*, windows_*) when available.",
      {{"target_node_id", target_prop},
       {"command", {{"type", "string"}, {"description", "Shell command or script to execute"}}},
       {"cwd", {{"type", "string"}, {"description", "Optional working directory"}}},
       {"shell", {{"type", "string"}, {"enum", {"auto", "powershell", "cmd"}}, {"description", "Shell engine on Windows (default auto)"}}},
       {"timeout_sec", {{"type", "integer"}, {"description", "Timeout 1..300 seconds (default 30)"}}}},
      {"command"}));

  tools.push_back(make_tool(
      "files_roots",
      "List filesystem root directories (Desktop, Downloads, Documents, Home, Drives) with free/total GB and disk usage percentage.",
      {{"target_node_id", target_prop}}));
  tools.push_back(make_tool(
      "files_list",
      "List files and folders in a directory with human sizes, ISO timestamps, extensions, sorting, wildcard filtering, and totals.",
      {{"target_node_id", target_prop},
       {"path", {{"type", "string"}, {"description", "Directory path (use desktop_dir or home_dir from telemetry)"}}},
       {"pattern", {{"type", "string"}, {"description", "Optional filename wildcard or substring (e.g. '*.log', '*.cpp', 'report')"}}},
       {"recursive", {{"type", "boolean"}, {"description", "Recurse into subdirectories (default false)"}}},
       {"max_depth", {{"type", "integer"}, {"description", "Max recursion depth 1..64 when recursive=true (default 32)"}}},
       {"include_hidden", {{"type", "boolean"}, {"description", "Include dot-files (default true)"}}},
       {"sort_by", {{"type", "string"}, {"enum", {"name", "size", "modified"}}, {"description", "Sort field (default name)"}}},
       {"descending", {{"type", "boolean"}, {"description", "Sort descending (default false)"}}},
       {"limit", {{"type", "integer"}, {"description", "Max entries 1..5000 (default 5000)"}}}},
      {"path"}));
  tools.push_back(make_tool(
      "files_search",
      "Search recursively for files by filename wildcard/extension/size AND optionally grep text content inside files with matching line numbers and snippets.",
      {{"target_node_id", target_prop},
       {"path", {{"type", "string"}, {"description", "Root directory to search inside"}}},
       {"name_pattern", {{"type", "string"}, {"description", "Optional filename wildcard or substring (e.g. '*.json', 'config*')"}}},
       {"content_query", {{"type", "string"}, {"description", "Optional case-insensitive text to search inside files (returns matching line numbers & snippets)"}}},
       {"extensions", {{"type", "array"}, {"items", {{"type", "string"}}}, {"description", "Optional file extensions filter e.g. ['.py', '.cpp', '.log']"}}},
       {"min_size_bytes", {{"type", "integer"}, {"description", "Minimum file size in bytes"}}},
       {"max_size_bytes", {{"type", "integer"}, {"description", "Maximum file size in bytes"}}},
       {"max_results", {{"type", "integer"}, {"description", "Max matches 1..500 (default 100)"}}},
       {"max_depth", {{"type", "integer"}, {"description", "Max directory depth 1..32 (default 10)"}}}},
      {"path"}));
  tools.push_back(make_tool(
      "files_read",
      "Read a file on a node with optional byte offset or line range (start_line..end_line) and optional line numbers, plus SHA-256 and line count metadata.",
      {{"target_node_id", target_prop},
       {"path", {{"type", "string"}, {"description", "File path to read"}}},
       {"max_bytes", {{"type", "integer"}, {"description", "Max bytes to read 1..16777216 (default 1048576)"}}},
       {"offset", {{"type", "integer"}, {"description", "Optional byte offset >= 0"}}},
       {"start_line", {{"type", "integer"}, {"description", "Optional 1-based start line"}}},
       {"end_line", {{"type", "integer"}, {"description", "Optional 1-based end line (inclusive)"}}},
       {"with_line_numbers", {{"type", "boolean"}, {"description", "Prefix lines with 'N: ' (default false)"}}}},
      {"path"}));
  tools.push_back(make_tool(
      "files_tail",
      "Read the last N lines (or first N lines with head=true) of a log or text file, with optional case-insensitive substring filter.",
      {{"target_node_id", target_prop},
       {"path", {{"type", "string"}, {"description", "Log or text file path"}}},
       {"lines", {{"type", "integer"}, {"description", "Number of lines 1..1000 (default 80)"}}},
       {"head", {{"type", "boolean"}, {"description", "If true, read from beginning instead of end (default false)"}}},
       {"filter", {{"type", "string"}, {"description", "Optional substring filter (e.g. 'error', 'warn')"}}}},
      {"path"}));
  tools.push_back(make_tool(
      "files_write",
      "Create, overwrite, or append a file on a node (supports utf-8 text or base64 binary; creates parent directories by default and returns SHA-256).",
      {{"target_node_id", target_prop},
       {"path", {{"type", "string"}}},
       {"content", {{"type", "string"}}},
       {"append", {{"type", "boolean"}, {"description", "Append instead of overwrite (default false)"}}},
       {"create_dirs", {{"type", "boolean"}, {"description", "Create missing parent directories (default true)"}}},
       {"encoding", {{"type", "string"}, {"enum", {"utf-8", "base64"}}, {"description", "Payload encoding (default utf-8)"}}}},
      {"path", "content"}));
  tools.push_back(make_tool(
      "files_edit",
      "Surgically find and replace exact text inside an existing file without rewriting the whole file. Returns replacements_made and updated SHA-256.",
      {{"target_node_id", target_prop},
       {"path", {{"type", "string"}}},
       {"find", {{"type", "string"}, {"description", "Exact existing text to locate"}}},
       {"replace", {{"type", "string"}, {"description", "Replacement text (may be empty string to delete)"}}},
       {"replace_all", {{"type", "boolean"}, {"description", "Replace all occurrences instead of only the first (default false)"}}},
       {"expected_occurrences", {{"type", "integer"}, {"description", "Optional safety check requiring exact occurrence count before editing"}}}},
      {"path", "find", "replace"}));
  tools.push_back(make_tool(
      "files_hash",
      "Compute streaming SHA-256 hash and exact byte size of a file, with optional expected_sha256 verification.",
      {{"target_node_id", target_prop},
       {"path", {{"type", "string"}}},
       {"expected_sha256", {{"type", "string"}, {"description", "Optional expected hex SHA-256 to verify against"}}}},
      {"path"}));
  tools.push_back(make_tool(
      "files_mkdir",
      "Create a directory (and any missing parent directories) on a node.",
      {{"target_node_id", target_prop}, {"path", {{"type", "string"}}}},
      {"path"}));
  tools.push_back(make_tool(
      "files_move",
      "Move or rename a file or directory on a node.",
      {{"target_node_id", target_prop},
       {"source", {{"type", "string"}}},
       {"destination", {{"type", "string"}}},
       {"overwrite", {{"type", "boolean"}}}},
      {"source", "destination"}));
  tools.push_back(make_tool(
      "files_copy",
      "Copy a file or directory recursively on a node.",
      {{"target_node_id", target_prop},
       {"source", {{"type", "string"}}},
       {"destination", {{"type", "string"}}},
       {"overwrite", {{"type", "boolean"}}}},
      {"source", "destination"}));
  tools.push_back(make_tool(
      "files_delete",
      "Delete a file or directory on a node (protected keys/DBs and filesystem roots are blocked).",
      {{"target_node_id", target_prop},
       {"path", {{"type", "string"}}},
       {"recursive", {{"type", "boolean"}}}},
      {"path"}));
  tools.push_back(make_tool(
      "files_stat",
      "Inspect detailed metadata of a file or directory (exists, is_dir, is_file, size, size_human, modified_iso, sha256, dir_item_count).",
      {{"target_node_id", target_prop},
       {"path", {{"type", "string"}}},
       {"compute_sha256", {{"type", "boolean"}, {"description", "Compute SHA-256 for files <= 64 MB (default true)"}}}},
      {"path"}));

  tools.push_back(make_tool(
      "system_info",
      "Get comprehensive OS, CPU architecture/cores, RAM usage, uptime, battery/AC status, user directories, disk space per root, and connected monitors.",
      {{"target_node_id", target_prop}}));
  tools.push_back(make_tool(
      "system_top",
      "Get live system memory snapshot and top resource-consuming processes ranked by RAM (PID, PPID, threads, RAM MB, executable path).",
      {{"target_node_id", target_prop},
       {"limit", {{"type", "integer"}, {"description", "Number of top processes 1..50 (default 15)"}}}}));
  tools.push_back(make_tool(
      "system_services",
      "List and filter OS background services (Windows SCM services or Linux systemd units) with running/stopped state and PID.",
      {{"target_node_id", target_prop},
       {"filter", {{"type", "string"}, {"description", "Optional service name or display name substring"}}},
       {"state", {{"type", "string"}, {"enum", {"all", "running", "stopped"}}, {"description", "Service state filter (default all)"}}},
       {"limit", {{"type", "integer"}, {"description", "Max services 1..300 (default 80)"}}}}));
  tools.push_back(make_tool(
      "system_env",
      "Inspect environment variables on a node by exact name or substring filter (sensitive secret/token/password variables are automatically redacted).",
      {{"target_node_id", target_prop},
       {"name", {{"type", "string"}, {"description", "Optional exact variable name (e.g. PATH, JAVA_HOME)"}}},
       {"filter", {{"type", "string"}, {"description", "Optional case-insensitive variable name substring"}}}}));
  tools.push_back(make_tool(
      "system_open_url",
      "Open an http:// or https:// URL in the default web browser on the target node's desktop.",
      {{"target_node_id", target_prop},
       {"url", {{"type", "string"}, {"description", "Full http:// or https:// URL"}}}},
      {"url"}));

  tools.push_back(make_tool(
      "network_status",
      "Inspect active network interfaces (Ethernet/Wi-Fi), IPv4/IPv6 addresses, MAC addresses, and link speeds in Mbps.",
      {{"target_node_id", target_prop}}));
  tools.push_back(make_tool(
      "network_connections",
      "List listening ports and active TCP/UDP connections mapped to owning PID and process name.",
      {{"target_node_id", target_prop},
       {"protocol", {{"type", "string"}, {"enum", {"all", "tcp", "udp"}}, {"description", "Protocol filter (default all)"}}},
       {"state", {{"type", "string"}, {"enum", {"all", "listen", "established"}}, {"description", "Socket state filter (default all)"}}},
       {"port", {{"type", "integer"}, {"description", "Optional port number 1..65535 to check who is listening/connected"}}},
       {"limit", {{"type", "integer"}, {"description", "Max connections 1..500 (default 100)"}}}}));
  tools.push_back(make_tool(
      "network_ping",
      "Test DNS resolution, ICMP ping, and optional TCP port reachability/latency in ms from the node to a target host.",
      {{"target_node_id", target_prop},
       {"host", {{"type", "string"}, {"description", "Hostname or IP address (e.g. 8.8.8.8, github.com, 127.0.0.1)"}}},
       {"port", {{"type", "integer"}, {"description", "Optional TCP port 1..65535 to probe connect latency"}}},
       {"count", {{"type", "integer"}, {"description", "ICMP echo count 1..4 (default 2)"}}},
       {"timeout_ms", {{"type", "integer"}, {"description", "Per-probe timeout 200..10000 ms (default 2500)"}}}},
      {"host"}));
  tools.push_back(make_tool(
      "network_http_check",
      "Perform an HTTP/HTTPS GET or HEAD check from the node and return status code, latency_ms, Content-Type, and body preview.",
      {{"target_node_id", target_prop},
       {"url", {{"type", "string"}, {"description", "Target http:// or https:// URL"}}},
       {"method", {{"type", "string"}, {"enum", {"GET", "HEAD"}}, {"description", "HTTP method (default GET)"}}},
       {"timeout_sec", {{"type", "integer"}, {"description", "Timeout 1..30s (default 8)"}}},
       {"max_body_bytes", {{"type", "integer"}, {"description", "Body preview limit 0..16384 (default 2048)"}}}},
      {"url"}));

  tools.push_back(make_tool(
      "process_list",
      "List running processes with PID, PPID, RAM MB, thread count, and executable path; supports filtering, RAM sorting, and limits.",
      {{"target_node_id", target_prop},
       {"filter", {{"type", "string"}, {"description", "Optional process name or path substring"}}},
       {"sort_by", {{"type", "string"}, {"enum", {"pid", "ram", "name", "threads"}}, {"description", "Sort order (use 'ram' for memory ranking)"}}},
       {"min_ram_mb", {{"type", "number"}, {"description", "Optional minimum RAM MB filter"}}},
       {"limit", {{"type", "integer"}, {"description", "Optional max rows 1..2000 (e.g. 30)"}}},
       {"detailed", {{"type", "boolean"}, {"description", "Include ppid/threads/ram_mb inside processes array"}}}}));
  tools.push_back(make_tool(
      "process_launch",
      "Launch an application or executable visibly on a node (e.g. notepad.exe, chrome.exe, calc.exe, code).",
      {{"target_node_id", target_prop},
       {"command", {{"type", "string"}}},
       {"args", {{"type", "array"}, {"items", {{"type", "string"}}}}},
       {"cwd", {{"type", "string"}}}},
      {"command"}));
  tools.push_back(make_tool(
      "process_kill",
      "Terminate running process(es) by pid or name on a node (graceful close by default, force=true for immediate kill).",
      {{"target_node_id", target_prop},
       {"pid", {{"type", "integer"}}},
       {"name", {{"type", "string"}}},
       {"force", {{"type", "boolean"}}}}));

  tools.push_back(make_tool(
      "windows_list",
      "List visible desktop windows with window_id, PID, process_name, title, geometry, state, focus flag, and desktop work_area.",
      {{"target_node_id", target_prop},
       {"filter", {{"type", "string"}, {"description", "Optional window title or process_name substring"}}},
       {"include_minimized", {{"type", "boolean"}, {"description", "Include minimized windows (default true)"}}},
       {"only_focused", {{"type", "boolean"}, {"description", "Return only the currently focused window (default false)"}}}}));
  tools.push_back(make_tool(
      "windows_sort",
      "Arrange/tile open desktop windows across the active work area.",
      {{"target_node_id", target_prop},
       {"mode", {{"type", "string"}, {"enum", {"grid", "horizontal", "vertical", "cascade", "title_az"}}}},
       {"filter", {{"type", "string"}}},
       {"include_minimized", {{"type", "boolean"}}}},
      {"mode"}));
  tools.push_back(make_tool(
      "windows_move_resize",
      "Snap or move/resize a target window to a screen zone preset (left_half, right_half, top_half, bottom_half, top_left, top_right, bottom_left, bottom_right, center, fullscreen_workarea) or exact x/y/width/height.",
      {{"target_node_id", target_prop},
       {"window_id", {{"type", "string"}}},
       {"title", {{"type", "string"}}},
       {"process_name", {{"type", "string"}}},
       {"pid", {{"type", "integer"}}},
       {"snap", {{"type", "string"}, {"enum", {"left_half", "right_half", "top_half", "bottom_half", "top_left", "top_right", "bottom_left", "bottom_right", "center", "fullscreen_workarea"}}}},
       {"x", {{"type", "integer"}}},
       {"y", {{"type", "integer"}}},
       {"width", {{"type", "integer"}}},
       {"height", {{"type", "integer"}}}}));
  for (const auto &wact : std::vector<std::pair<std::string, std::string>>{
           {"windows_focus", "Focus and bring a matching window to the foreground."},
           {"windows_minimize", "Minimize matching window(s)."},
           {"windows_maximize", "Maximize matching window(s)."},
           {"windows_restore", "Restore matching window(s) to normal state."},
           {"windows_close", "Close matching window(s) (pass window_id, title, process_name, or pid; set all_matching=true to close all matches)."}}) {
    tools.push_back(make_tool(
        wact.first,
        wact.second,
        {{"target_node_id", target_prop},
         {"window_id", {{"type", "string"}}},
         {"title", {{"type", "string"}}},
         {"process_name", {{"type", "string"}}},
         {"pid", {{"type", "integer"}}},
         {"all_matching", {{"type", "boolean"}}}}));
  }
  tools.push_back(make_tool(
      "desktop_monitors",
      "List all connected physical display monitors with resolution, desktop offset, and primary status.",
      {{"target_node_id", target_prop}}));
  tools.push_back(make_tool(
      "desktop_input",
      "Inject mouse click/move/scroll (normalized 0.0..1.0 coordinates) or keyboard shortcut/text input on a node's active display.",
      {{"target_node_id", target_prop},
       {"type", {{"type", "string"}, {"enum", {"click", "double_click", "right_click", "move", "scroll", "key", "text"}}}},
       {"x_norm", {{"type", "number"}, {"description", "Normalized X 0.0..1.0"}}},
       {"y_norm", {{"type", "number"}, {"description", "Normalized Y 0.0..1.0"}}},
       {"delta_y", {{"type", "integer"}, {"description", "Scroll steps -20..20 when type='scroll'"}}},
       {"key", {{"type", "string"}, {"description", "Key or shortcut when type='key' (e.g. 'Return', 'Escape', 'ctrl+s', 'alt+Tab')"}}},
       {"text", {{"type", "string"}, {"description", "Literal text to type when type='text'"}}},
       {"monitor", {{"type", "integer"}, {"description", "Monitor index >= 0 (default 0)"}}}},
      {"type"}));

  tools.push_back(make_tool(
      "clipboard_get", "Read current UTF-8 text from the node's desktop clipboard.", {{"target_node_id", target_prop}}));
  tools.push_back(make_tool(
      "clipboard_set",
      "Write UTF-8 text to the node's desktop clipboard.",
      {{"target_node_id", target_prop}, {"text", {{"type", "string"}}}},
      {"text"}));
  tools.push_back(make_tool(
      "power_control",
      "Lock, sleep, restart, shutdown a node, or cancel a scheduled shutdown/restart.",
      {{"target_node_id", target_prop},
       {"mode", {{"type", "string"}, {"enum", {"lock", "sleep", "restart", "shutdown", "cancel"}}}},
       {"delay_sec", {{"type", "integer"}, {"description", "Delay seconds 0..3600 for restart/shutdown (default 5)"}}}},
      {"mode"}));

  tools.push_back(make_tool(
      "web_fetch",
      "Fetch HTTP/HTTPS URL and return cleaned plain text.",
      {{"target_node_id", target_prop},
       {"url", {{"type", "string"}, {"description", "http:// or https:// URL"}}},
       {"max_chars", {{"type", "integer"}, {"description", "Max chars to return (default 4000)"}}}},
      {"url"}));
  tools.push_back(make_tool(
      "read_html",
      "Parse HTML URL or local file into title, headings, links and text.",
      {{"target_node_id", target_prop},
       {"source", {{"type", "string"}, {"description", "HTML URL or local file path"}}},
       {"mode", {{"type", "string"}, {"enum", {"summary", "text", "links", "headings"}}, {"description", "Extraction mode"}}},
       {"max_chars", {{"type", "integer"}, {"description", "Max chars (default 3500)"}}}},
      {"source"}));
  tools.push_back(make_tool(
      "read_json",
      "Read and summarize JSON from local file or URL (optional pointer).",
      {{"target_node_id", target_prop},
       {"source", {{"type", "string"}, {"description", "JSON file path or URL"}}},
       {"pointer", {{"type", "string"}, {"description", "Optional path (/a/b or a.b)"}}},
       {"max_chars", {{"type", "integer"}, {"description", "Max chars (default 3200)"}}}},
      {"source"}));
  tools.push_back(make_tool(
      "mouse_move",
      "Move cursor safely to normalized (x_norm,y_norm) or pixel (x,y); requires explicit permission.",
      {{"target_node_id", target_prop},
       {"x_norm", {{"type", "number"}}},
       {"y_norm", {{"type", "number"}}},
       {"x", {{"type", "integer"}}},
       {"y", {{"type", "integer"}}},
       {"monitor", {{"type", "integer"}}}}));
  tools.push_back(make_tool(
      "click",
      "Click mouse button (left/right/double); requires explicit permission.",
      {{"target_node_id", target_prop},
       {"button", {{"type", "string"}, {"enum", {"left", "right", "double"}}}},
       {"x_norm", {{"type", "number"}}},
       {"y_norm", {{"type", "number"}}},
       {"monitor", {{"type", "integer"}}}}));
  tools.push_back(make_tool(
      "screen_watch",
      "Short RAM-only live screen watch (max 60s, 0 disk writes); requires explicit permission.",
      {{"target_node_id", target_prop},
       {"duration_sec", {{"type", "integer"}, {"description", "Seconds 1..60 (default 8)"}}},
       {"interval_ms", {{"type", "integer"}, {"description", "Interval ms (default 1000)"}}},
       {"monitor", {{"type", "integer"}}}}));
  tools.push_back(make_tool(
      "inventory_software",
      "List installed software packages on the target node (Windows Registry or Linux dpkg/rpm).",
      {{"target_node_id", target_prop},
       {"filter", {{"type", "string"}, {"description", "Optional substring filter"}}},
       {"limit", {{"type", "integer"}, {"description", "Max entries (default 150)"}}}}));
  tools.push_back(make_tool(
      "inventory_hardware",
      "Collect hardware model, BIOS, serial, CPU, disks, and SMART health status.",
      {{"target_node_id", target_prop}}));
  tools.push_back(make_tool(
      "monitoring_event_logs",
      "Read recent critical, error, and warning OS event log entries.",
      {{"target_node_id", target_prop},
       {"log", {{"type", "string"}, {"description", "Windows log name (System, Application)"}}},
       {"limit", {{"type", "integer"}, {"description", "Max entries (default 25)"}}}}));
  tools.push_back(make_tool(
      "monitoring_service_control",
      "Check status or start/stop/restart an OS service (status is read-only; start/stop/restart mutate state).",
      {{"target_node_id", target_prop},
       {"service", {{"type", "string"}, {"description", "Service name"}}},
       {"operation", {{"type", "string"}, {"enum", {"status", "start", "stop", "restart"}}}}},
      {"service"}));
  tools.push_back(make_tool(
      "patch_scan",
      "Scan target node for missing OS and security patches (Windows Update or Linux apt/dnf).",
      {{"target_node_id", target_prop}}));
  tools.push_back(make_tool(
      "patch_install",
      "Install pending OS patches on target node (requires approval in Hybrid mode).",
      {{"target_node_id", target_prop},
       {"critical_only", {{"type", "boolean"}, {"description", "Install only Critical/Important updates"}}}}));
  tools.push_back(make_tool(
      "patch_reboot_schedule",
      "Schedule or cancel a controlled host reboot after patching.",
      {{"target_node_id", target_prop},
       {"mode", {{"type", "string"}, {"enum", {"schedule", "cancel"}}}},
       {"delay_sec", {{"type", "integer"}, {"description", "Reboot delay seconds (default 60)"}}}}));
  tools.push_back(make_tool(
      "software_install",
      "Install software package via winget/choco (Windows) or apt (Linux).",
      {{"target_node_id", target_prop},
       {"package", {{"type", "string"}, {"description", "Exact package ID (e.g. Mozilla.Firefox, htop)"}}},
       {"manager", {{"type", "string"}, {"description", "auto | winget | choco | apt"}}}},
      {"package"}));
  tools.push_back(make_tool(
      "software_upgrade",
      "Upgrade one or all software packages via winget/choco/apt.",
      {{"target_node_id", target_prop},
       {"package", {{"type", "string"}, {"description", "Package ID (empty for all)"}}}}));
  tools.push_back(make_tool(
      "software_uninstall",
      "Uninstall software package via winget/choco/apt (destructive; requires approval).",
      {{"target_node_id", target_prop},
       {"package", {{"type", "string"}, {"description", "Exact package ID"}}}},
      {"package"}));
  tools.push_back(make_tool(
      "security_av_status",
      "Inspect antivirus/EDR (Defender, SecurityCenter2, ClamAV) and firewall posture.",
      {{"target_node_id", target_prop}}));
  tools.push_back(make_tool(
      "backup_status",
      "Inspect Volume Shadow Copies / backups and disk encryption (BitLocker / LUKS).",
      {{"target_node_id", target_prop}}));
  tools.push_back(make_tool(
      "network_discover",
      "Discover active LAN devices (IP and MAC) reachable from the target node.",
      {{"target_node_id", target_prop}}));
  tools.push_back(make_tool(
      "network_snmp_get",
      "Query a router, switch, or printer OID using native SNMP v2c UDP.",
      {{"target_node_id", target_prop},
       {"host", {{"type", "string"}, {"description", "Target IPv4 address"}}},
       {"community", {{"type", "string"}, {"description", "SNMP community (default public)"}}},
       {"oid", {{"type", "string"}, {"description", "OID (default 1.3.6.1.2.1.1.1.0 sysDescr)"}}}},
      {"host"}));
  tools.push_back(make_tool(
      "compliance_audit",
      "Run automated KVKK, ISO 27001, and SOC 2 compliance audit on target node.",
      {{"target_node_id", target_prop}}));
  tools.push_back(make_tool(
      "rmm_tickets_list",
      "List support tickets on Master WebUI (optional status/priority/node filters).",
      {{"status", {{"type", "string"}, {"description", "all | open | in_progress | resolved | closed"}}},
       {"priority", {{"type", "string"}, {"description", "all | low | medium | high | critical"}}},
       {"node_id", {{"type", "string"}}}}));
  tools.push_back(make_tool(
      "rmm_ticket_create",
      "Create a new support ticket in the WebUI Tickets board (e.g. when user asks 'bana ticket ac' or 'open a ticket').",
      {{"title", {{"type", "string"}, {"description", "Short ticket title"}}},
       {"description", {{"type", "string"}, {"description", "Detailed issue description"}}},
       {"priority", {{"type", "string"}, {"enum", {"low", "medium", "high", "critical"}}}},
       {"node_id", {{"type", "string"}, {"description", "Optional linked node_id"}}}},
      {"title"}));
  tools.push_back(make_tool(
      "rmm_ticket_update",
      "Update a ticket status/assignee and/or post a comment.",
      {{"ticket_id", {{"type", "integer"}}},
       {"status", {{"type", "string"}, {"enum", {"open", "in_progress", "resolved", "closed"}}}},
       {"assignee", {{"type", "string"}}},
       {"comment", {{"type", "string"}}},
       {"internal_note", {{"type", "boolean"}}}},
      {"ticket_id"}));
  tools.push_back(make_tool(
      "rmm_alerts_list",
      "List active or historical alerts from Master WebUI.",
      {{"status", {{"type", "string"}, {"description", "all | open | ack | resolved"}}}}));
  tools.push_back(make_tool(
      "rmm_alert_update",
      "Acknowledge or resolve an RMM alert.",
      {{"alert_id", {{"type", "integer"}}},
       {"status", {{"type", "string"}, {"enum", {"ack", "resolved"}}}}},
      {"alert_id", "status"}));
  tools.push_back(make_tool(
      "rmm_maintenance_set",
      "Enable or clear maintenance mode for a node (duration_minutes=0 clears maintenance).",
      {{"target_node_id", target_prop},
       {"duration_minutes", {{"type", "integer"}}},
       {"reason", {{"type", "string"}}}},
      {"target_node_id", "duration_minutes"}));
  tools.push_back(make_tool(
      "rmm_node_meta_get",
      "Read device notes, asset tag, serial number, warranty, and custom fields.",
      {{"target_node_id", target_prop}}));
  tools.push_back(make_tool(
      "rmm_node_meta_save",
      "Save device notes, asset tag, serial number, purchase/warranty dates, asset status, or custom fields.",
      {{"target_node_id", target_prop},
       {"notes", {{"type", "string"}}},
       {"asset_tag", {{"type", "string"}}},
       {"serial_number", {{"type", "string"}}},
       {"asset_status", {{"type", "string"}, {"enum", {"active", "spare", "retired"}}}},
       {"purchase_date", {{"type", "string"}}},
       {"warranty_end", {{"type", "string"}}},
       {"custom_fields", {{"type", "object"}}}},
      {"target_node_id"}));
  tools.push_back(make_tool(
      "rmm_docs_list",
      "List Documentation articles, templates, and checklists.",
      {{"kind", {{"type", "string"}, {"description", "all | article | template | checklist"}}}}));
  tools.push_back(make_tool(
      "rmm_doc_save",
      "Create or update a Documentation article, template, or checklist.",
      {{"id", {{"type", "integer"}}},
       {"kind", {{"type", "string"}, {"enum", {"article", "template", "checklist"}}}},
       {"title", {{"type", "string"}}},
       {"category", {{"type", "string"}}},
       {"content_md", {{"type", "string"}}},
       {"checklist", {{"type", "array"}, {"items", {{"type", "object"}}}}}},
      {"title"}));
  tools.push_back(make_tool(
      "rmm_backups_list",
      "List cloud backup targets, jobs, and recent snapshot runs.",
      nlohmann::json::object()));
  tools.push_back(make_tool(
      "rmm_scripts_list",
      "List reusable scripts and scheduled automation jobs.",
      nlohmann::json::object()));
  tools.push_back(make_tool(
      "rmm_script_save",
      "Save a new script into the Script Library.",
      {{"name", {{"type", "string"}}},
       {"language", {{"type", "string"}, {"enum", {"powershell", "bash", "cmd"}}}},
       {"content", {{"type", "string"}}},
       {"risk", {{"type", "string"}, {"enum", {"read_only", "mutating", "destructive"}}}},
       {"description", {{"type", "string"}}}},
      {"name", "content"}));
  tools.push_back(make_tool(
      "rmm_job_create",
      "Create a recurring scheduled automation job.",
      {{"name", {{"type", "string"}}},
       {"action", {{"type", "string"}}},
       {"interval_minutes", {{"type", "integer"}}},
       {"target_node_id", target_prop}},
      {"name", "action", "interval_minutes"}));
  tools.push_back(make_tool(
      "rmm_tenants_summary",
      "Get organizations, clients, sites, groups, and fleet inventory summary counts.",
      nlohmann::json::object()));
  tools.push_back(make_tool(
      "rmm_settings_get",
      "Read masked Unified Configuration Center settings (optional category filter).",
      {{"category", {{"type", "string"}}}}));
  tools.push_back(make_tool(
      "rmm_settings_set",
      "Update a non-secret Unified Configuration Center setting (Admin only).",
      {{"key", {{"type", "string"}}},
       {"value", {{"description", "New setting value"}}}},
      {"key", "value"}));
  tools.push_back(make_tool(
      "webui_control",
      "Control the operator WebUI live: navigate to a view, open Device Inspector, change theme, sync all, or open Add Node modal.",
      {{"command", {{"type", "string"}, {"enum", {"navigate", "inspect_device", "set_theme", "sync_all", "open_add_node"}}}},
       {"view", {{"type", "string"}, {"description", "dashboard|desktop|console|files|system|mesh|approvals|rmm-tenants|rmm-alerts|rmm-patches|rmm-backups|rmm-tickets|rmm-auto|rmm-docs|rmm-reports|rmm-compliance|settings"}}},
       {"target_node_id", target_prop},
       {"tab", {{"type", "string"}, {"description", "Inspector tab: overview|details|patching|software|asset|backup|tickets|activity"}}},
       {"theme", {{"type", "string"}, {"enum", {"dark", "light"}}}}},
      {"command"}));

  return tools;
}

SsaQueryResponse stream_local_model(
    const std::string &model_id,
    const std::string &telemetry_context_json,
    const std::string &user_query,
    const std::vector<std::string> &images_b64,
    const SsaStreamCallback &on_delta,
    int timeout_seconds) {
  if (model_id.empty()) {
    return {false, "", "Ollama", "", "model_id is required"};
  }

  const int effective_timeout = (timeout_seconds < 600) ? 600 : timeout_seconds;
  const LlmGenerationConfig gen_cfg = get_llm_generation_config();
  const int effective_num_ctx = resolve_ollama_num_ctx();
  const int effective_max_tokens = std::max(0, gen_cfg.max_tokens);
  const double effective_temp = std::clamp(gen_cfg.temperature, 0.0, 2.0);

  const std::string system_prompt =
      "You are MASS System Intelligence (SI), an autonomous PC & server operations assistant "
      "controlling connected nodes.\n"
      "RULES:\n"
      "1. You have 56+ REAL tools across files, system, network, processes, windows, desktop, clipboard, power, shell, RMM management, and live WebUI control.\n"
      "2. ALWAYS use exact `node_id`, `platform`, `home_dir`, and `desktop_dir` from the Live node telemetry JSON below (never invent placeholders like node-01 or C:\\Users\\User).\n"
      "3. PREFER rich native tools over raw shell commands whenever applicable:\n"
      "   - WebUI & RMM control: `rmm_ticket_create` (when user asks to open/create a ticket, e.g. 'bana ticket ac'), `rmm_tickets_list`, `rmm_ticket_update`, `rmm_alerts_list`, `rmm_alert_update`, `rmm_maintenance_set`, `rmm_node_meta_get/save`, `rmm_docs_list`, `rmm_doc_save`, `rmm_backups_list`, `rmm_scripts_list`, `rmm_script_save`, `rmm_job_create`, `rmm_tenants_summary`, `rmm_settings_get/set`, `webui_control` (navigate views, inspect device, switch theme, sync).\n"
      "   - File ops: `files_search` (filename/content grep), `files_list` (pattern/sort_by), `files_read` (line ranges), `files_tail` (logs), `files_edit` (in-place find/replace), `files_write`, `files_stat`, `files_hash`, `files_roots`.\n"
      "   - Diagnostics: `system_info`, `system_top`, `system_services`, `system_env`, `network_status`, `network_connections` (open ports & PIDs), `network_ping`, `network_http_check`.\n"
      "   - Desktop & apps: `process_list` (`sort_by:'ram'`), `process_launch`, `process_kill`, `windows_list`, `windows_sort`, `windows_move_resize` (`snap`), `windows_focus/minimize/maximize/restore/close`, `desktop_monitors`, `desktop_input`, `system_open_url`, `clipboard_get/set`, `power_control`.\n"
      "   - Use `shell_exec` when a task requires custom CLI pipelines, build/git/package tools, or OS commands not covered above.\n"
      "4. NEVER claim you ran a command, edited a file, launched an app, or changed state unless you actually invoke the tool! If a tool fails, report the exact error honestly.\n"
      "5. If `[Tool Observation]` results are provided from an earlier step, inspect them carefully: "
      "only invoke another tool if another step is genuinely required; otherwise synthesize a clear, detailed, accurate answer grounded in the observed data.\n"
      "6. If native tool calling is unavailable in this runtime, emit `<mass_action>{\"target_node_id\":\"<actual node_id>\",\"action\":\"<tool.name>\",\"params\":{...},\"description\":\"...\"}</mass_action>`.\n"
      "7. For general greetings, memory recall, or pure telemetry questions where no system action is needed, reply concisely without calling tools.\n"
      "8. NEVER use emojis or pictographs (such as checkmarks, warning icons, colored dots, or rockets) in your responses; write clean plain text and Markdown only.\n\n"
      "Live node telemetry:\n" +
      telemetry_context_json;

  const nlohmann::json tools_schema = build_ollama_tools_schema();

  auto run_attempt_at = [&](const ParsedHttpUrl &ep, bool with_tools, bool with_images) -> std::pair<int, SsaQueryResponse> {
    nlohmann::json user_msg = {{"role", "user"}, {"content", user_query}};
    if (with_images && !images_b64.empty()) {
      user_msg["images"] = images_b64;
    }

    const int resolved_ctx = (effective_num_ctx > 0) ? effective_num_ctx : detect_ollama_native_ctx(ep, model_id);
    nlohmann::json ollama_opts = {
        {"temperature", effective_temp},
        {"num_predict", effective_max_tokens > 0 ? effective_max_tokens : -1},
        {"num_ctx", resolved_ctx}};
    nlohmann::json req_body = {
        {"model", model_id},
        {"messages", nlohmann::json::array({{{"role", "system"}, {"content", system_prompt}}, std::move(user_msg)})},
        {"stream", true},
        {"options", std::move(ollama_opts)}};
    if (with_tools) {
      req_body["tools"] = tools_schema;
    }

    int resp_status = -1;
    std::string ndjson_buf;
    std::string err_body;
    std::string full_thinking;
    std::string full_response;
    std::string done_reason;
    std::vector<nlohmann::json> collected_tool_calls;
    bool aborted_by_cb = false;

    auto process_line = [&](const std::string &line) {
      const std::string trimmed = trim_ascii(line);
      if (trimmed.empty()) return;
      const auto j = nlohmann::json::parse(trimmed, nullptr, false);
      if (!j.is_object()) return;

      std::string t_delta;
      std::string r_delta;
      if (j.contains("message") && j["message"].is_object()) {
        const auto &msg = j["message"];
        if (msg.contains("thinking") && msg["thinking"].is_string()) {
          t_delta = msg["thinking"].get<std::string>();
        }
        if (msg.contains("content") && msg["content"].is_string()) {
          r_delta = msg["content"].get<std::string>();
        }
        if (msg.contains("tool_calls") && msg["tool_calls"].is_array()) {
          for (const auto &tc : msg["tool_calls"]) {
            if (tc.is_object()) collected_tool_calls.push_back(tc);
          }
        }
      } else {
        if (j.contains("thinking") && j["thinking"].is_string()) {
          t_delta = j["thinking"].get<std::string>();
        }
        if (j.contains("response") && j["response"].is_string()) {
          r_delta = j["response"].get<std::string>();
        }
      }
      if (j.contains("done_reason") && j["done_reason"].is_string()) {
        done_reason = j["done_reason"].get<std::string>();
      }

      if (!t_delta.empty()) full_thinking += t_delta;
      if (!r_delta.empty()) full_response += r_delta;
      if (on_delta && (!t_delta.empty() || !r_delta.empty())) {
        if (!on_delta(t_delta, r_delta)) {
          aborted_by_cb = true;
        }
      }
    };

    httplib::Request req;
    req.method = "POST";
    req.path = ep.base_path + "/api/chat";
    req.headers.emplace("Content-Type", "application/json");
    req.body = req_body.dump();
    req.response_handler = [&](const httplib::Response &r) -> bool {
      resp_status = r.status;
      return true;
    };
    req.content_receiver = [&](const char *data, size_t len, uint64_t, uint64_t) -> bool {
      if (resp_status != 200) {
        if (err_body.size() < 4096) err_body.append(data, len);
        return true;
      }
      ndjson_buf.append(data, len);
      std::size_t nl = 0;
      while ((nl = ndjson_buf.find('\n')) != std::string::npos) {
        std::string line = ndjson_buf.substr(0, nl);
        ndjson_buf.erase(0, nl + 1);
        process_line(line);
        if (aborted_by_cb) return false;
      }
      return true;
    };

    httplib::Response res;
    httplib::Error err = httplib::Error::Success;
    bool ok = false;
    if (ep.is_https) {
      httplib::SSLClient cli(ep.host, ep.port);
      cli.set_connection_timeout(10, 0);
      cli.set_read_timeout(effective_timeout, 0);
      cli.set_write_timeout(effective_timeout, 0);
      ok = cli.send(req, res, err);
    } else {
      httplib::Client cli(ep.host, ep.port);
      cli.set_connection_timeout(10, 0);
      cli.set_read_timeout(effective_timeout, 0);
      cli.set_write_timeout(effective_timeout, 0);
      ok = cli.send(req, res, err);
    }
    if (!ok && !aborted_by_cb) {
      return {0, {false, model_id, "Ollama", "",
                  "Failed to connect to Ollama at " + ep.host + ":" + std::to_string(ep.port)}};
    }
    if (resp_status != 200) {
      return {resp_status, {false, model_id, "Ollama", "",
                            "Ollama HTTP " + std::to_string(resp_status) + ": " + err_body}};
    }
    if (!ndjson_buf.empty() && !aborted_by_cb) {
      process_line(ndjson_buf);
    }

    if (!collected_tool_calls.empty()) {
      std::vector<ProposedAction> parsed_calls;
      for (const auto &tc : collected_tool_calls) {
        collect_actions_from_json(tc, "", true, parsed_calls);
      }
      if (!parsed_calls.empty()) {
        std::ostringstream act_xml;
        for (const auto &pa : parsed_calls) {
          nlohmann::json obj = {
              {"target_node_id", pa.target_node_id},
              {"action", pa.action},
              {"params", pa.params.is_object() ? pa.params : nlohmann::json::object()},
              {"description", pa.description}};
          act_xml << "\n<mass_action>" << obj.dump() << "</mass_action>";
        }
        full_response += act_xml.str();
      }
    } else if (done_reason == "length" && !aborted_by_cb && effective_max_tokens > 0) {
      full_response += "\n\n[Warning: Model response reached max_tokens=" + std::to_string(effective_max_tokens) + ".]";
    }

    const std::string merged = format_overthinker_response(full_thinking, full_response);
    return {200, {true, model_id, "Ollama", merged, ""}};
  };

  ParsedHttpUrl default_ollama;
  default_ollama.ok = true;
  default_ollama.is_https = false;
  default_ollama.host = "127.0.0.1";
  default_ollama.port = 11434;
  auto run_attempt = [&](bool with_tools, bool with_images) {
    return run_attempt_at(default_ollama, with_tools, with_images);
  };

  const bool want_images = !images_b64.empty();
  auto attempt = run_attempt(true, want_images);
  if (!attempt.second.ok && attempt.first == 400) {
    // Either model does not support native tools or does not support vision images
    const std::string err_low = to_lower_ascii(attempt.second.error);
    if (err_low.find("tool") != std::string::npos) {
      attempt = run_attempt(false, want_images);
    }
    if (!attempt.second.ok && want_images) {
      attempt = run_attempt(false, false);
    }
  } else if (!attempt.second.ok && want_images && attempt.first != 404 && attempt.first != 0) {
    attempt = run_attempt(true, false);
    if (!attempt.second.ok && attempt.first == 400) {
      attempt = run_attempt(false, false);
    }
  }
  return attempt.second;
}

SsaQueryResponse stream_local_model_at(
    const std::string &model_id,
    const std::string &runtime_hint,
    const std::string &endpoint_url,
    const std::string &telemetry_context_json,
    const std::string &user_query,
    const std::vector<std::string> &images_b64,
    const SsaStreamCallback &on_delta,
    int timeout_seconds) {
  std::string eff_runtime = runtime_hint;
  std::string eff_endpoint = endpoint_url;

  if (eff_endpoint.empty()) {
    const auto discovered = discover_local_models();
    for (const auto &m : discovered) {
      if (m.id == model_id && (eff_runtime.empty() || m.runtime == eff_runtime)) {
        eff_runtime = m.runtime;
        eff_endpoint = m.endpoint_url;
        break;
      }
    }
  }

  if (eff_endpoint.empty() || eff_endpoint == "http://127.0.0.1:11434" ||
      eff_endpoint == "http://localhost:11434") {
    return stream_local_model(
        model_id, telemetry_context_json, user_query, images_b64, on_delta, timeout_seconds);
  }

  const auto parsed = parse_http_endpoint(eff_endpoint);
  if (!parsed.ok) {
    return {false, model_id, eff_runtime.empty() ? "OpenAI" : eff_runtime, "",
            "Invalid OpenAI-compatible AI endpoint URL: " + eff_endpoint};
  }

  const int effective_timeout = (timeout_seconds < 600) ? 600 : timeout_seconds;
  const LlmGenerationConfig gen_cfg = get_llm_generation_config();
  const int effective_max_tokens = std::max(0, gen_cfg.max_tokens);
  const double effective_temp = std::clamp(gen_cfg.temperature, 0.0, 2.0);
  const std::string runtime_label = eff_runtime.empty() ? "llama.cpp" : eff_runtime;

  const std::string system_prompt =
      "You are MASS System Intelligence (SI), an autonomous distributed PC & server operations agent "
      "orchestrating connected nodes across the MASS AGI Mesh.\n"
      "RULES:\n"
      "1. You have 56+ REAL tools across files, system, network, processes, windows, desktop, clipboard, power, shell, RMM management, and live WebUI control.\n"
      "2. ALWAYS use exact `node_id`, `platform`, `home_dir`, and `desktop_dir` from the Live node telemetry JSON below.\n"
      "3. PREFER rich native tools (`rmm_ticket_create`, `rmm_tickets_list`, `rmm_alerts_list`, `rmm_maintenance_set`, `rmm_doc_save`, `rmm_node_meta_save`, `rmm_settings_get`, `webui_control`, `files_search`, `files_list`, `files_read`, `files_edit`, `files_write`, `system_info`, `process_list`, `network_connections`, `windows_list`) over raw shell commands when applicable.\n"
      "4. NEVER claim you executed a command or changed state without actually invoking the tool.\n"
      "5. If `[Tool Observation]` results are provided from an earlier step, inspect them carefully: invoke another tool only if strictly required; otherwise give a concise accurate answer.\n"
      "6. If native tool calling is unavailable, emit `<mass_action>{\"target_node_id\":\"<actual node_id>\",\"action\":\"<tool.name>\",\"params\":{...},\"description\":\"...\"}</mass_action>`.\n"
      "7. NEVER use emojis or pictographs in your responses; write clean plain text and Markdown only.\n\n"
      "Live node telemetry:\n" +
      telemetry_context_json;

  const nlohmann::json tools_schema = build_ollama_tools_schema();

  auto run_openai_attempt = [&](bool with_tools) -> std::pair<int, SsaQueryResponse> {
    nlohmann::json user_msg = {{"role", "user"}, {"content", user_query}};
    if (!images_b64.empty()) {
      nlohmann::json parts = nlohmann::json::array();
      parts.push_back({{"type", "text"}, {"text", user_query}});
      for (const auto &b64 : images_b64) {
        parts.push_back({{"type", "image_url"},
                         {"image_url", {{"url", "data:image/jpeg;base64," + b64}}}});
      }
      user_msg["content"] = std::move(parts);
    }

    nlohmann::json req_body = {
        {"model", model_id},
        {"messages", nlohmann::json::array({{{"role", "system"}, {"content", system_prompt}}, std::move(user_msg)})},
        {"stream", true},
        {"temperature", effective_temp}};
    if (effective_max_tokens > 0) {
      req_body["max_tokens"] = effective_max_tokens;
    } else if (runtime_label == "llama.cpp") {
      req_body["n_predict"] = -1;
    }
    if (with_tools) {
      req_body["tools"] = tools_schema;
      req_body["tool_choice"] = "auto";
    }

    int resp_status = -1;
    std::string sse_buf;
    std::string err_body;
    std::string full_thinking;
    std::string full_response;
    bool aborted_by_cb = false;
    struct PendingToolCall {
      std::string name;
      std::string arguments;
    };
    std::unordered_map<int, PendingToolCall> tool_map;

    auto process_sse_line = [&](const std::string &raw_line) {
      std::string line = trim_ascii(raw_line);
      if (line.empty() || line[0] == ':') return;
      if (line.rfind("data:", 0) == 0) {
        line = trim_ascii(line.substr(5));
      }
      if (line.empty() || line == "[DONE]") return;
      const auto j = nlohmann::json::parse(line, nullptr, false);
      if (!j.is_object() || !j.contains("choices") || !j["choices"].is_array() ||
          j["choices"].empty()) {
        return;
      }
      const auto &choice = j["choices"][0];
      if (!choice.is_object()) return;
      const auto &delta = choice.contains("delta") && choice["delta"].is_object()
                              ? choice["delta"]
                              : (choice.contains("message") && choice["message"].is_object()
                                     ? choice["message"]
                                     : nlohmann::json::object());

      std::string t_delta;
      std::string r_delta;
      if (delta.contains("reasoning_content") && delta["reasoning_content"].is_string()) {
        t_delta += delta["reasoning_content"].get<std::string>();
      }
      if (delta.contains("thinking") && delta["thinking"].is_string()) {
        t_delta += delta["thinking"].get<std::string>();
      }
      if (delta.contains("content") && delta["content"].is_string()) {
        r_delta += delta["content"].get<std::string>();
      }
      if (delta.contains("tool_calls") && delta["tool_calls"].is_array()) {
        for (const auto &tc : delta["tool_calls"]) {
          if (!tc.is_object()) continue;
          const int idx = tc.value("index", 0);
          auto &entry = tool_map[idx];
          if (tc.contains("function") && tc["function"].is_object()) {
            const auto &fn = tc["function"];
            if (fn.contains("name") && fn["name"].is_string()) {
              entry.name += fn["name"].get<std::string>();
            }
            if (fn.contains("arguments") && fn["arguments"].is_string()) {
              entry.arguments += fn["arguments"].get<std::string>();
            }
          }
        }
      }

      if (!t_delta.empty()) full_thinking += t_delta;
      if (!r_delta.empty()) full_response += r_delta;
      if (on_delta && (!t_delta.empty() || !r_delta.empty())) {
        if (!on_delta(t_delta, r_delta)) aborted_by_cb = true;
      }
    };

    httplib::Request req;
    req.method = "POST";
    req.path = parsed.base_path + "/v1/chat/completions";
    req.headers.emplace("Content-Type", "application/json");
    req.body = req_body.dump();
    req.response_handler = [&](const httplib::Response &r) -> bool {
      resp_status = r.status;
      return true;
    };
    req.content_receiver = [&](const char *data, size_t len, uint64_t, uint64_t) -> bool {
      if (resp_status != 200) {
        if (err_body.size() < 4096) err_body.append(data, len);
        return true;
      }
      sse_buf.append(data, len);
      std::size_t nl = 0;
      while ((nl = sse_buf.find('\n')) != std::string::npos) {
        std::string line = sse_buf.substr(0, nl);
        sse_buf.erase(0, nl + 1);
        process_sse_line(line);
        if (aborted_by_cb) return false;
      }
      return true;
    };

    httplib::Response res;
    httplib::Error err = httplib::Error::Success;
    bool sent_ok = false;
    if (parsed.is_https) {
      httplib::SSLClient cli(parsed.host, parsed.port);
      cli.enable_server_certificate_verification(true);
      cli.set_connection_timeout(10, 0);
      cli.set_read_timeout(effective_timeout, 0);
      cli.set_write_timeout(effective_timeout, 0);
      sent_ok = cli.send(req, res, err);
    } else {
      httplib::Client cli(parsed.host, parsed.port);
      cli.set_connection_timeout(10, 0);
      cli.set_read_timeout(effective_timeout, 0);
      cli.set_write_timeout(effective_timeout, 0);
      sent_ok = cli.send(req, res, err);
    }

    if (!sent_ok && !aborted_by_cb) {
      return {0, {false, model_id, runtime_label, "",
                  "Failed to connect to " + runtime_label + " at " + eff_endpoint}};
    }
    if (resp_status != 200) {
      return {resp_status, {false, model_id, runtime_label, "",
                            runtime_label + " HTTP " + std::to_string(resp_status) + ": " + err_body}};
    }
    if (!sse_buf.empty() && !aborted_by_cb) {
      process_sse_line(sse_buf);
    }

    if (!tool_map.empty()) {
      std::vector<int> indices;
      for (const auto &[idx, _] : tool_map) indices.push_back(idx);
      std::sort(indices.begin(), indices.end());
      std::vector<ProposedAction> parsed_calls;
      for (int idx : indices) {
        const auto &pt = tool_map[idx];
        if (pt.name.empty()) continue;
        nlohmann::json args_j = nlohmann::json::parse(pt.arguments, nullptr, false);
        if (!args_j.is_object()) args_j = nlohmann::json::object();
        nlohmann::json tc = {{"function", {{"name", pt.name}, {"arguments", args_j}}}};
        collect_actions_from_json(tc, "", true, parsed_calls);
      }
      if (!parsed_calls.empty()) {
        std::ostringstream act_xml;
        for (const auto &pa : parsed_calls) {
          nlohmann::json obj = {
              {"target_node_id", pa.target_node_id},
              {"action", pa.action},
              {"params", pa.params.is_object() ? pa.params : nlohmann::json::object()},
              {"description", pa.description}};
          act_xml << "\n<mass_action>" << obj.dump() << "</mass_action>";
        }
        full_response += act_xml.str();
      }
    }

    const std::string merged = format_overthinker_response(full_thinking, full_response);
    return {200, {true, model_id, runtime_label, merged, ""}};
  };

  auto attempt = run_openai_attempt(true);
  if (!attempt.second.ok && (attempt.first == 400 || attempt.first == 422 || attempt.first == 500)) {
    attempt = run_openai_attempt(false);
  }
  return attempt.second;
}

SsaQueryResponse query_local_model(const std::string &model_id,
                                   const std::string &telemetry_context_json,
                                   const std::string &user_query,
                                   int timeout_seconds) {
  return stream_local_model_at(
      model_id, "", "", telemetry_context_json, user_query, {}, nullptr, timeout_seconds);
}

SsaQueryResponse query_local_model_at(const std::string &model_id,
                                      const std::string &runtime_hint,
                                      const std::string &endpoint_url,
                                      const std::string &telemetry_context_json,
                                      const std::string &user_query,
                                      const std::vector<std::string> &images_b64,
                                      int timeout_seconds) {
  return stream_local_model_at(
      model_id, runtime_hint, endpoint_url, telemetry_context_json, user_query,
      images_b64, nullptr, timeout_seconds);
}

} // namespace mass::ssa
