#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#else
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include "mass/master_server.hpp"
#include "mass/crypto.hpp"
#include "mass/raii.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <httplib.h>
#include <memory>
#include <nlohmann/json.hpp>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <span>
#include <thread>
#include <vector>

namespace mass::master {

namespace {

std::pair<std::string, int> parse_host_port(const std::string& url, int default_port = 6281) {
    std::string s = url;
    const auto scheme_pos = s.find("://");
    if (scheme_pos != std::string::npos) {
        s = s.substr(scheme_pos + 3);
    }
    const auto slash_pos = s.find('/');
    if (slash_pos != std::string::npos) {
        s = s.substr(0, slash_pos);
    }
    const auto colon_pos = s.rfind(':');
    if (colon_pos != std::string::npos) {
        try {
            return {s.substr(0, colon_pos), std::stoi(s.substr(colon_pos + 1))};
        } catch (...) {}
    }
    return {s, default_port};
}

std::unique_ptr<httplib::SSLClient> make_mtls_client(
    const std::string& url,
    const std::string& ca_cert_path,
    const std::string& client_cert_path,
    const std::string& client_key_path,
    const std::string& expected_node_cn = "") {
    const auto [host, port] = parse_host_port(url, 6281);
    auto cli = std::make_unique<httplib::SSLClient>(host, port, client_cert_path, client_key_path);
    cli->set_ca_cert_path(ca_cert_path);
    cli->enable_server_certificate_verification(true);
    cli->enable_server_hostname_verification(false);
    cli->set_server_certificate_verifier([expected_node_cn](SSL* ssl) -> bool {
        if (!ssl) return false;
        if (SSL_get_verify_result(ssl) != X509_V_OK) return false;
        X509* raw_cert = SSL_get1_peer_certificate(ssl);
        if (!raw_cert) return false;
        std::unique_ptr<X509, decltype(&X509_free)> cert(raw_cert, &X509_free);
        if (X509_cmp_current_time(X509_get0_notBefore(cert.get())) > 0 ||
            X509_cmp_current_time(X509_get0_notAfter(cert.get())) < 0) {
            return false;
        }
        if (!expected_node_cn.empty()) {
            const std::string peer_cn = crypto::extract_peer_cert_cn(ssl);
            if (peer_cn.empty() || peer_cn != expected_node_cn) return false;
        }
        return true;
    });
    return cli;
}

std::string b64_encode_utf8(const std::string& s) {
    const std::span<const uint8_t> sp(reinterpret_cast<const uint8_t*>(s.data()), s.size());
    return crypto::base64_encode(sp);
}

FileTransferResult execute_legacy_file_transfer(
    const FileTransferRequest& req,
    const std::string& src_url,
    const std::string& dst_url,
    const std::string& ca_cert_path,
    const std::string& client_cert_path,
    const std::string& client_key_path,
    const std::string& transfer_id) {
    FileTransferResult result;
    result.transfer_id = transfer_id;

    auto src_cli = make_mtls_client(src_url, ca_cert_path, client_cert_path, client_key_path, req.source_node_id);
    src_cli->set_read_timeout(60, 0);

    nlohmann::json pull_req = {{"path", req.source_path}};
    auto pull_res = src_cli->Post("/node/files/read", pull_req.dump(), "application/json");
    if (!pull_res || pull_res->status != 200) {
        result.error = "Failed to read file from source node over mTLS";
        return result;
    }

    std::string payload_b64;
    std::string computed_sha256;
    try {
        auto j = nlohmann::json::parse(pull_res->body);
        payload_b64 = j.at("content_b64").get<std::string>();
        computed_sha256 = j.at("sha256").get<std::string>();
    } catch (const std::exception& e) {
        result.error = std::string("Malformed response from source node: ") + e.what();
        return result;
    }

    auto raw_bytes = crypto::base64_decode(payload_b64);
    if (!raw_bytes) {
        result.error = "Invalid Base64 payload from source node";
        return result;
    }

    const std::string verified_sha256 = crypto::sha256_hex(*raw_bytes);
    if (verified_sha256 != computed_sha256) {
        result.error = "SHA-256 integrity mismatch in transit from source node";
        return result;
    }
    if (!req.expected_sha256.empty() && verified_sha256 != req.expected_sha256) {
        result.error = "SHA-256 does not match caller expected_sha256";
        return result;
    }

    auto dst_cli = make_mtls_client(dst_url, ca_cert_path, client_cert_path, client_key_path, req.target_node_id);
    dst_cli->set_read_timeout(60, 0);

    nlohmann::json push_req = {
        {"path", req.target_path},
        {"content_b64", payload_b64},
        {"sha256", verified_sha256}
    };
    auto push_res = dst_cli->Post("/node/files/write", push_req.dump(), "application/json");
    if (!push_res || push_res->status != 200) {
        result.error = "Failed to write verified file to target node over mTLS";
        return result;
    }

    result.ok = true;
    result.sha256 = verified_sha256;
    result.bytes_transferred = raw_bytes->size();
    return result;
}

} // namespace

bool parse_mac_address(const std::string& mac_str, std::array<uint8_t, 6>& out_bytes) {
    std::string hex;
    hex.reserve(12);
    for (char ch : mac_str) {
        if (ch == ':' || ch == '-' || ch == '.' || std::isspace(static_cast<unsigned char>(ch))) {
            continue;
        }
        if (!std::isxdigit(static_cast<unsigned char>(ch))) {
            return false;
        }
        hex.push_back(ch);
    }
    if (hex.size() != 12) return false;
    auto decoded = crypto::hex_to_bytes(hex);
    if (!decoded || decoded->size() != 6) return false;
    std::copy_n(decoded->begin(), 6, out_bytes.begin());
    return true;
}

std::array<uint8_t, 102> build_wol_magic_packet(const std::array<uint8_t, 6>& mac_bytes) {
    std::array<uint8_t, 102> packet{};
    for (int i = 0; i < 6; ++i) {
        packet[static_cast<std::size_t>(i)] = 0xFF;
    }
    for (int rep = 0; rep < 16; ++rep) {
        const std::size_t base = 6 + static_cast<std::size_t>(rep) * 6;
        for (std::size_t j = 0; j < 6; ++j) {
            packet[base + j] = mac_bytes[j];
        }
    }
    return packet;
}

bool send_wol_magic_packet(const std::string& mac_str, const std::string& subnet_ip_hint) {
    std::array<uint8_t, 6> mac_bytes{};
    if (!parse_mac_address(mac_str, mac_bytes)) {
        return false;
    }
    const auto packet = build_wol_magic_packet(mac_bytes);
    bool any_sent = false;

    auto send_on_socket_ip = [&](auto sock, uint32_t dst_net_ip) {
        for (int burst = 0; burst < 2; ++burst) {
            if (burst > 0) {
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
            }
            for (uint16_t port : {uint16_t{9}, uint16_t{7}}) {
                sockaddr_in addr{};
                addr.sin_family = AF_INET;
                addr.sin_port = htons(port);
                addr.sin_addr.s_addr = dst_net_ip;
                const auto sent = sendto(
                    sock,
                    reinterpret_cast<const char*>(packet.data()),
                    static_cast<int>(packet.size()),
                    0,
                    reinterpret_cast<const sockaddr*>(&addr),
                    sizeof(addr));
                if (sent == static_cast<decltype(sent)>(packet.size())) {
                    any_sent = true;
                }
            }
        }
    };

    auto open_bcast_sock = [&](uint32_t bind_net_ip) {
#ifdef _WIN32
        SOCKET sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (sock == INVALID_SOCKET) return INVALID_SOCKET;
        BOOL bcast = TRUE;
        setsockopt(sock, SOL_SOCKET, SO_BROADCAST, reinterpret_cast<const char*>(&bcast), sizeof(bcast));
        if (bind_net_ip != INADDR_ANY) {
            sockaddr_in local{};
            local.sin_family = AF_INET;
            local.sin_port = 0;
            local.sin_addr.s_addr = bind_net_ip;
            if (bind(sock, reinterpret_cast<const sockaddr*>(&local), sizeof(local)) != 0) {
                closesocket(sock);
                return INVALID_SOCKET;
            }
        }
        return sock;
#else
        int sock = socket(AF_INET, SOCK_DGRAM, 0);
        if (sock < 0) return -1;
        int bcast = 1;
        setsockopt(sock, SOL_SOCKET, SO_BROADCAST, &bcast, sizeof(bcast));
        if (bind_net_ip != INADDR_ANY) {
            sockaddr_in local{};
            local.sin_family = AF_INET;
            local.sin_port = 0;
            local.sin_addr.s_addr = bind_net_ip;
            if (bind(sock, reinterpret_cast<const sockaddr*>(&local), sizeof(local)) != 0) {
                close(sock);
                return -1;
            }
        }
        return sock;
#endif
    };

    auto close_sock = [](auto sock) {
#ifdef _WIN32
        if (sock != INVALID_SOCKET) closesocket(sock);
#else
        if (sock >= 0) close(sock);
#endif
    };

#ifdef _WIN32
    ULONG buf_len = 16384;
    std::vector<uint8_t> buf(buf_len);
    auto* addrs = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data());
    ULONG ret = GetAdaptersAddresses(
        AF_INET,
        GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
        nullptr,
        addrs,
        &buf_len);
    if (ret == ERROR_BUFFER_OVERFLOW) {
        buf.resize(buf_len);
        addrs = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data());
        ret = GetAdaptersAddresses(
            AF_INET,
            GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
            nullptr,
            addrs,
            &buf_len);
    }
    if (ret == NO_ERROR) {
        for (auto* cur = addrs; cur != nullptr; cur = cur->Next) {
            if (cur->OperStatus != IfOperStatusUp) continue;
            if (cur->IfType == IF_TYPE_SOFTWARE_LOOPBACK || cur->IfType == IF_TYPE_TUNNEL) continue;
            for (auto* ua = cur->FirstUnicastAddress; ua != nullptr; ua = ua->Next) {
                if (!ua->Address.lpSockaddr || ua->Address.lpSockaddr->sa_family != AF_INET) continue;
                const auto* sin = reinterpret_cast<const sockaddr_in*>(ua->Address.lpSockaddr);
                const uint32_t local_net = sin->sin_addr.s_addr;
                const uint32_t local_host = ntohl(local_net);
                if ((local_host & 0xFF000000U) == 0x7F000000U) continue;
                const uint8_t prefix = ua->OnLinkPrefixLength;
                const uint32_t mask = (prefix >= 32) ? 0xFFFFFFFFU : (prefix == 0 ? 0U : (0xFFFFFFFFU << (32 - prefix)));
                const uint32_t directed_bcast = htonl(local_host | (~mask));
                SOCKET asock = open_bcast_sock(local_net);
                if (asock != INVALID_SOCKET) {
                    send_on_socket_ip(asock, directed_bcast);
                    send_on_socket_ip(asock, htonl(INADDR_BROADCAST));
                    close_sock(asock);
                }
            }
        }
    }
    SOCKET def_sock = open_bcast_sock(INADDR_ANY);
    if (def_sock != INVALID_SOCKET) {
        send_on_socket_ip(def_sock, htonl(INADDR_BROADCAST));
        if (!subnet_ip_hint.empty()) {
            in_addr hint_in{};
            if (inet_pton(AF_INET, subnet_ip_hint.c_str(), &hint_in) == 1) {
                const uint32_t bcast_ip = (ntohl(hint_in.s_addr) & 0xFFFFFF00U) | 0x000000FFU;
                send_on_socket_ip(def_sock, htonl(bcast_ip));
            }
        }
        close_sock(def_sock);
    }
#else
    struct ifaddrs* ifap = nullptr;
    if (getifaddrs(&ifap) == 0 && ifap) {
        for (struct ifaddrs* cur = ifap; cur != nullptr; cur = cur->ifa_next) {
            if (!cur->ifa_addr || cur->ifa_addr->sa_family != AF_INET) continue;
            if ((cur->ifa_flags & IFF_UP) == 0 || (cur->ifa_flags & IFF_LOOPBACK) != 0) continue;
            if ((cur->ifa_flags & IFF_BROADCAST) == 0 || !cur->ifa_broadaddr) continue;
            const auto* local_sin = reinterpret_cast<const sockaddr_in*>(cur->ifa_addr);
            const auto* bcast_sin = reinterpret_cast<const sockaddr_in*>(cur->ifa_broadaddr);
            int asock = open_bcast_sock(local_sin->sin_addr.s_addr);
            if (asock >= 0) {
                send_on_socket_ip(asock, bcast_sin->sin_addr.s_addr);
                send_on_socket_ip(asock, htonl(INADDR_BROADCAST));
                close_sock(asock);
            }
        }
        freeifaddrs(ifap);
    }
    int def_sock = open_bcast_sock(INADDR_ANY);
    if (def_sock >= 0) {
        send_on_socket_ip(def_sock, htonl(INADDR_BROADCAST));
        if (!subnet_ip_hint.empty()) {
            in_addr hint_in{};
            if (inet_pton(AF_INET, subnet_ip_hint.c_str(), &hint_in) == 1) {
                const uint32_t bcast_ip = (ntohl(hint_in.s_addr) & 0xFFFFFF00U) | 0x000000FFU;
                send_on_socket_ip(def_sock, htonl(bcast_ip));
            }
        }
        close_sock(def_sock);
    }
#endif
    return any_sent;
}

LocalNetworkIdentity detect_local_network_identity() {
    LocalNetworkIdentity id{};

    auto is_virtual_label = [](const std::string& raw) -> bool {
        std::string s = raw;
        for (char& ch : s) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
        static constexpr const char* kVirtualTokens[] = {
            "virtual", "vmware", "vbox", "hyper-v", "wsl", "docker", "wireguard",
            "tailscale", "zerotier", "loopback", "tap-", "vpn", "hamachi",
            "bluetooth", "npcap", "radmin", "vethernet", "teredo", "isatap"
        };
        for (const char* tok : kVirtualTokens) {
            if (s.find(tok) != std::string::npos) return true;
        }
        return false;
    };

#ifdef _WIN32
    char comp_name[256] = {};
    DWORD comp_len = sizeof(comp_name);
    if (GetComputerNameA(comp_name, &comp_len) && comp_len > 0) {
        id.hostname.assign(comp_name, comp_len);
    }

    ULONG buf_len = 16384;
    std::vector<uint8_t> buf(buf_len);
    auto* addrs = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data());
    ULONG ret = GetAdaptersAddresses(
        AF_INET,
        GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
        nullptr,
        addrs,
        &buf_len);
    if (ret == ERROR_BUFFER_OVERFLOW) {
        buf.resize(buf_len);
        addrs = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data());
        ret = GetAdaptersAddresses(
            AF_INET,
            GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
            nullptr,
            addrs,
            &buf_len);
    }
    if (ret == NO_ERROR) {
        int best_score = -1;
        for (auto* cur = addrs; cur != nullptr; cur = cur->Next) {
            if (cur->OperStatus != IfOperStatusUp) continue;
            if (cur->IfType == IF_TYPE_SOFTWARE_LOOPBACK || cur->IfType == IF_TYPE_TUNNEL) continue;
            if (cur->PhysicalAddressLength != 6) continue;

            bool all_zero = true;
            for (ULONG i = 0; i < 6; ++i) {
                if (cur->PhysicalAddress[i] != 0) {
                    all_zero = false;
                    break;
                }
            }
            if (all_zero) continue;

            std::string desc_ascii;
            if (cur->Description) {
                for (const wchar_t* p = cur->Description; *p; ++p) {
                    desc_ascii.push_back((static_cast<unsigned int>(*p) < 128u) ? static_cast<char>(*p) : ' ');
                }
            }
            if (cur->FriendlyName) {
                desc_ascii.push_back(' ');
                for (const wchar_t* p = cur->FriendlyName; *p; ++p) {
                    desc_ascii.push_back((static_cast<unsigned int>(*p) < 128u) ? static_cast<char>(*p) : ' ');
                }
            }
            if (is_virtual_label(desc_ascii)) continue;

            std::string ip_candidate;
            for (auto* ua = cur->FirstUnicastAddress; ua != nullptr; ua = ua->Next) {
                if (!ua->Address.lpSockaddr || ua->Address.lpSockaddr->sa_family != AF_INET) continue;
                const auto* sin = reinterpret_cast<const sockaddr_in*>(ua->Address.lpSockaddr);
                const uint32_t host_ip = ntohl(sin->sin_addr.s_addr);
                if ((host_ip & 0xFF000000U) == 0x7F000000U) continue; // 127.x
                if ((host_ip & 0xFFFF0000U) == 0xA9FE0000U) continue; // 169.254.x
                char ip_buf[INET_ADDRSTRLEN] = {};
                if (inet_ntop(AF_INET, &sin->sin_addr, ip_buf, sizeof(ip_buf))) {
                    ip_candidate = ip_buf;
                    break;
                }
            }

            int score = 10;
            if (cur->IfType == IF_TYPE_ETHERNET_CSMACD) score += 100;
            else if (cur->IfType == IF_TYPE_IEEE80211) score += 50;
            if (!ip_candidate.empty()) score += 20;

            if (score > best_score) {
                best_score = score;
                char mac_buf[32] = {};
                std::snprintf(
                    mac_buf,
                    sizeof(mac_buf),
                    "%02X:%02X:%02X:%02X:%02X:%02X",
                    cur->PhysicalAddress[0],
                    cur->PhysicalAddress[1],
                    cur->PhysicalAddress[2],
                    cur->PhysicalAddress[3],
                    cur->PhysicalAddress[4],
                    cur->PhysicalAddress[5]);
                id.mac_address = mac_buf;
                if (!ip_candidate.empty()) {
                    id.ip_address = ip_candidate;
                }
            }
        }
    }
#else
    char host_buf[256] = {};
    if (gethostname(host_buf, sizeof(host_buf) - 1) == 0) {
        id.hostname = host_buf;
    }

    struct ifaddrs* ifap = nullptr;
    if (getifaddrs(&ifap) == 0 && ifap) {
        int best_score = -1;
        for (struct ifaddrs* cur = ifap; cur != nullptr; cur = cur->ifa_next) {
            if (!cur->ifa_name || !cur->ifa_addr || cur->ifa_addr->sa_family != AF_INET) continue;
            if ((cur->ifa_flags & IFF_UP) == 0 || (cur->ifa_flags & IFF_LOOPBACK) != 0) continue;

            const std::string if_name(cur->ifa_name);
            if (if_name.rfind("docker", 0) == 0 || if_name.rfind("br-", 0) == 0 ||
                if_name.rfind("veth", 0) == 0 || if_name.rfind("virbr", 0) == 0 ||
                if_name.rfind("wg", 0) == 0 || if_name.rfind("tailscale", 0) == 0 ||
                if_name.rfind("zt", 0) == 0 || if_name.rfind("tun", 0) == 0 ||
                if_name.rfind("tap", 0) == 0 || if_name.rfind("vmnet", 0) == 0 ||
                if_name.rfind("vboxnet", 0) == 0 || is_virtual_label(if_name)) {
                continue;
            }

            std::string mac_str;
            std::ifstream mfs("/sys/class/net/" + if_name + "/address");
            if (mfs.is_open()) {
                std::getline(mfs, mac_str);
                while (!mac_str.empty() && std::isspace(static_cast<unsigned char>(mac_str.back()))) {
                    mac_str.pop_back();
                }
                for (char& ch : mac_str) {
                    ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
                }
            }
            if (mac_str.empty() || mac_str == "00:00:00:00:00:00") continue;

            const auto* sin = reinterpret_cast<const sockaddr_in*>(cur->ifa_addr);
            const uint32_t host_ip = ntohl(sin->sin_addr.s_addr);
            if ((host_ip & 0xFF000000U) == 0x7F000000U) continue;
            char ip_buf[INET_ADDRSTRLEN] = {};
            std::string ip_candidate;
            if (inet_ntop(AF_INET, &sin->sin_addr, ip_buf, sizeof(ip_buf))) {
                ip_candidate = ip_buf;
            }

            std::error_code ec;
            const bool is_wireless = std::filesystem::exists("/sys/class/net/" + if_name + "/wireless", ec);
            int score = is_wireless ? 60 : 110;
            if (!ip_candidate.empty()) score += 20;

            if (score > best_score) {
                best_score = score;
                id.mac_address = mac_str;
                id.ip_address = ip_candidate;
            }
        }
        freeifaddrs(ifap);
    }
#endif
    return id;
}

FileTransferResult execute_node_file_transfer(
    const FileTransferRequest& req,
    const std::unordered_map<std::string, std::string>& node_endpoints,
    const std::string& ca_cert_path,
    const std::string& client_cert_path,
    const std::string& client_key_path,
    const std::function<void(uint64_t, uint64_t)>& on_progress) {
    FileTransferResult result;
    result.transfer_id = "xfer-" + crypto::generate_nonce_hex(8);

    auto find_endpoint_ci = [&](const std::string& target) -> std::string {
        if (auto direct = node_endpoints.find(target); direct != node_endpoints.end()) {
            return direct->second;
        }
        auto to_low = [](std::string s) {
            for (char& ch : s) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
            return s;
        };
        const std::string needle = to_low(target);
        for (const auto& [nid, url] : node_endpoints) {
            if (to_low(nid) == needle) return url;
        }
        return {};
    };

    const std::string src_url = find_endpoint_ci(req.source_node_id);
    const std::string dst_url = find_endpoint_ci(req.target_node_id);
    if (src_url.empty()) {
        result.error = "Source node not connected: " + req.source_node_id;
        return result;
    }
    if (dst_url.empty()) {
        result.error = "Target node not connected: " + req.target_node_id;
        return result;
    }

    constexpr uint64_t kChunkSize = 1048576ULL; // 1 MB chunks
    const std::string src_b64 = b64_encode_utf8(req.source_path);
    const std::string dst_b64 = b64_encode_utf8(req.target_path);

    auto src_cli = make_mtls_client(src_url, ca_cert_path, client_cert_path, client_key_path, req.source_node_id);
    src_cli->set_connection_timeout(5, 0);
    src_cli->set_read_timeout(120, 0);
    src_cli->set_keep_alive(true);

    auto dst_cli = make_mtls_client(dst_url, ca_cert_path, client_cert_path, client_key_path, req.target_node_id);
    dst_cli->set_connection_timeout(5, 0);
    dst_cli->set_read_timeout(120, 0);
    dst_cli->set_write_timeout(120, 0);
    dst_cli->set_keep_alive(true);

    raii::EvpMdCtxPtr mdctx(EVP_MD_CTX_new());
    if (!mdctx || EVP_DigestInit_ex(mdctx.get(), EVP_sha256(), nullptr) != 1) {
        result.error = "Failed to initialize SHA-256 context";
        return result;
    }

    uint64_t offset = 0;
    uint64_t total_bytes = 0;
    const httplib::Headers src_hdrs = {{"X-MASS-Path-B64", src_b64}};

    while (true) {
        const std::string stream_path =
            "/node/files/stream?offset=" + std::to_string(offset) +
            "&length=" + std::to_string(kChunkSize);
        auto pull_res = src_cli->Get(stream_path, src_hdrs);

        if (offset == 0 && pull_res && pull_res->status == 404 &&
            pull_res->body.find("File not found") == std::string::npos) {
            return execute_legacy_file_transfer(
                req, src_url, dst_url,
                ca_cert_path, client_cert_path, client_key_path, result.transfer_id);
        }

        if (!pull_res || pull_res->status != 200) {
            if (pull_res && !pull_res->body.empty()) {
                const auto ej = nlohmann::json::parse(pull_res->body, nullptr, false);
                if (ej.is_object() && ej.contains("error") && ej["error"].is_string()) {
                    result.error = ej["error"].get<std::string>();
                    return result;
                }
            }
            result.error = "Failed to stream source chunk over mTLS";
            return result;
        }

        if (offset == 0 && pull_res->has_header("X-MASS-File-Size")) {
            try {
                total_bytes = std::stoull(pull_res->get_header_value("X-MASS-File-Size"));
            } catch (...) {
                total_bytes = static_cast<uint64_t>(pull_res->body.size());
            }
            constexpr uint64_t kMaxTransferBytes = 512ULL * 1024ULL * 1024ULL; // 512 MB cap
            if (total_bytes > kMaxTransferBytes) {
                result.error = "Source file exceeds maximum allowed transfer size (512 MB)";
                return result;
            }
        }

        if (!pull_res->body.empty()) {
            if (EVP_DigestUpdate(mdctx.get(), pull_res->body.data(), pull_res->body.size()) != 1) {
                result.error = "SHA-256 update failed during streaming transfer";
                return result;
            }
        }

        const std::span<const uint8_t> chunk_span(
            reinterpret_cast<const uint8_t*>(pull_res->body.data()), pull_res->body.size());
        const std::string chunk_sha = crypto::sha256_hex(chunk_span);

        const httplib::Headers dst_hdrs = {
            {"X-MASS-Path-B64", dst_b64},
            {"X-MASS-Offset", std::to_string(offset)},
            {"X-MASS-Truncate", (offset == 0) ? "1" : "0"},
            {"X-MASS-Chunk-SHA256", chunk_sha}
        };

        auto push_res = dst_cli->Post(
            "/node/files/chunk",
            dst_hdrs,
            pull_res->body.data(),
            pull_res->body.size(),
            "application/octet-stream");

        if (!push_res || push_res->status != 200) {
            result.error = "Failed to write verified chunk to target node over mTLS";
            return result;
        }

        offset += static_cast<uint64_t>(pull_res->body.size());
        if (on_progress) {
            on_progress(offset, total_bytes);
        }

        if (total_bytes == 0 || offset >= total_bytes) {
            break;
        }
        if (pull_res->body.empty()) {
            result.error = "Premature end of source stream at " + std::to_string(offset) +
                           " / " + std::to_string(total_bytes) + " bytes";
            return result;
        }
    }

    std::array<uint8_t, EVP_MAX_MD_SIZE> digest{};
    unsigned int digest_len = 0;
    if (EVP_DigestFinal_ex(mdctx.get(), digest.data(), &digest_len) != 1) {
        result.error = "Failed to finalize SHA-256 digest";
        return result;
    }
    const std::string verified_sha256 =
        crypto::bytes_to_hex(std::span<const uint8_t>(digest.data(), digest_len));

    if (!req.expected_sha256.empty() && verified_sha256 != req.expected_sha256) {
        result.error = "SHA-256 does not match caller expected_sha256";
        return result;
    }

    nlohmann::json fin_req = {
        {"path", req.target_path},
        {"expected_sha256", verified_sha256}
    };
    auto fin_res = dst_cli->Post("/node/files/finalize", fin_req.dump(), "application/json");
    if (!fin_res || fin_res->status != 200) {
        result.error = "Target node final SHA-256 integrity check failed";
        return result;
    }

    result.ok = true;
    result.sha256 = verified_sha256;
    result.bytes_transferred = offset;
    return result;
}

} // namespace mass::master