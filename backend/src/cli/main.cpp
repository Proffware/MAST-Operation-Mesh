#include "mass/crypto.hpp"
#include "mass/db.hpp"
#include "mass/machine_id.hpp"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace {

#ifndef MASS_VERSION_TAG
#define MASS_VERSION_TAG "V5.3.0"
#endif

void print_usage() {
    std::cout << "MASS CLI " MASS_VERSION_TAG " - Single-Device Lock, PKI & State Manager\n"
              << "Usage:\n"
              << "  mass-cli [--db mass_state.db] device pair-code [--ca certs/ca.crt]\n"
              << "  mass-cli [--db mass_state.db] device revoke\n"
              << "  mass-cli [--db mass_state.db] ide register <pubkey.pem>\n"
              << "  mass-cli [--db mass_state.db] ide revoke\n"
              << "  mass-cli [--db mass_state.db] node join-token [--ip <MASTER_IP>] [--port 6277] [--ttl 600]\n"
              << "           [--node-id <ID>] [--allow-reenroll] [--ca certs/ca.crt]\n"
              << "  mass-cli node issue-cert --unsafe-server-keygen --node-id <ID> [--ip <IP>]\n"
              << "           [--dns <HOST>] [--ca-cert certs/ca.crt] [--ca-key certs/ca.key]\n"
              << "           [--out-dir certs/nodes/<ID>] [--days 90]\n"
              << "  mass-cli [--db mass_state.db] status\n";
}

std::string read_file_str(const std::filesystem::path& p) {
    std::ifstream ifs(p, std::ios::binary);
    if (!ifs.is_open()) return {};
    std::ostringstream ss;
    ss << ifs.rdbuf();
    return ss.str();
}

bool write_file_str(const std::filesystem::path& p, const std::string& content, bool secret_mode) {
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    if (!ofs.is_open()) return false;
    ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
    ofs.close();
    if (!ofs) return false;
#ifndef _WIN32
    if (secret_mode) {
        ::chmod(p.c_str(), 0600);
    }
#else
    (void)secret_mode;
#endif
    return true;
}

} // namespace

int main(int argc, char* argv[]) {
    std::string db_path = "mass_state.db";
    int arg_idx = 1;

    if (arg_idx + 1 < argc && std::string(argv[arg_idx]) == "--db") {
        db_path = argv[arg_idx + 1];
        arg_idx += 2;
    }

    if (arg_idx >= argc) {
        print_usage();
        return 1;
    }

    const std::string cmd = argv[arg_idx];

    if (cmd == "node" && arg_idx + 1 < argc && std::string(argv[arg_idx + 1]) == "join-token") {
        std::string master_ip = "127.0.0.1";
        int portal_port = 6277;
        int ttl_sec = 600;
        std::string ca_cert_path = "certs/ca.crt";
        std::string bound_node_id;
        bool allow_reenroll = false;
        for (int i = arg_idx + 2; i < argc; ++i) {
            const std::string a = argv[i];
            auto next = [&]() -> std::string {
                return (i + 1 < argc) ? std::string(argv[++i]) : "";
            };
            if (a == "--ip") master_ip = next();
            else if (a == "--port") portal_port = std::clamp(std::stoi(next()), 1, 65535);
            else if (a == "--ttl") ttl_sec = std::clamp(std::stoi(next()), 60, 86400);
            else if (a == "--ca") ca_cert_path = next();
            else if (a == "--node-id") bound_node_id = next();
            else if (a == "--allow-reenroll") allow_reenroll = true;
        }
        if (allow_reenroll && bound_node_id.empty()) {
            std::cerr << "Error: --allow-reenroll requires --node-id <ID> to prevent wildcard node hijacking.\n";
            return 1;
        }
        mass::storage::Database db(db_path);
        if (!db.init_schema()) {
            std::cerr << "Error: Failed to open database: " << db_path << "\n";
            return 1;
        }
        const std::string tok = mass::crypto::generate_nonce_hex(16);
        if (tok.empty() || !db.store_node_join_token(tok, ttl_sec, bound_node_id, allow_reenroll)) {
            std::cerr << "Error: Failed to store node join token.\n";
            return 1;
        }
        std::string ca_fp;
        const std::string ca_pem = read_file_str(ca_cert_path);
        if (!ca_pem.empty()) {
            if (auto fp = mass::crypto::cert_sha256_fingerprint_colon(ca_pem)) {
                ca_fp = mass::crypto::normalize_sha256_hex(*fp);
            }
        }
        if (ca_fp.empty()) {
            std::cerr << "Error: Unable to compute mandatory ca_sha256 from '" << ca_cert_path << "'.\n";
            return 1;
        }
        const std::string join_uri =
            "mass-join://" + master_ip + ":" + std::to_string(portal_port) + "/" + tok + "/" + ca_fp;
        std::cout << "Join Token URI (valid " << ttl_sec << "s, single-use, CA-pinned";
        if (!bound_node_id.empty()) std::cout << ", bound_node_id=" << bound_node_id;
        if (allow_reenroll) std::cout << ", allow_reenroll=true";
        std::cout << "):\n" << join_uri << "\n";
        return 0;
    }

    if (cmd == "node" && arg_idx + 1 < argc && std::string(argv[arg_idx + 1]) == "issue-cert") {
        std::string node_id;
        std::string ca_cert_path = "certs/ca.crt";
        std::string ca_key_path = "certs/ca.key";
        std::string out_dir;
        std::vector<std::string> extra_ips;
        std::vector<std::string> extra_dns;
        int valid_days = 90;
        bool unsafe_server_keygen = false;

        for (int i = arg_idx + 2; i < argc; ++i) {
            const std::string a = argv[i];
            auto next = [&]() -> std::string {
                return (i + 1 < argc) ? std::string(argv[++i]) : "";
            };
            if (a == "--node-id") node_id = next();
            else if (a == "--ip") extra_ips.push_back(next());
            else if (a == "--dns") extra_dns.push_back(next());
            else if (a == "--ca-cert") ca_cert_path = next();
            else if (a == "--ca-key") ca_key_path = next();
            else if (a == "--out-dir") out_dir = next();
            else if (a == "--days") valid_days = std::stoi(next());
            else if (a == "--unsafe-server-keygen") unsafe_server_keygen = true;
        }

        if (!unsafe_server_keygen) {
            std::cerr << "Error: 'mass-cli node issue-cert' is disabled by default because server-side private key generation "
                         "leaves node.key copies on Master.\n"
                      << "Use CSR-based enrollment instead:\n"
                      << "  1. On Master: mass-cli node join-token --node-id <ID> --ip <MASTER_IP>\n"
                      << "  2. On Node  : mass_node --node-id <ID> --join \"<URI>\" --enroll-only\n"
                      << "For air-gapped recovery only, pass --unsafe-server-keygen explicitly.\n";
            return 1;
        }

        if (node_id.empty() || node_id == "." || node_id == ".." ||
            node_id.find('/') != std::string::npos || node_id.find('\\') != std::string::npos ||
            node_id.find("..") != std::string::npos) {
            std::cerr << "Error: --node-id is required and must not contain path traversal segments.\n";
            print_usage();
            return 1;
        }
        if (out_dir.empty()) {
            out_dir = (std::filesystem::path("certs") / "nodes" / node_id).string();
        }

        const std::string ca_cert_pem = read_file_str(ca_cert_path);
        std::string ca_key_pem = read_file_str(ca_key_path);
        mass::crypto::SecureStringGuard ca_key_guard(ca_key_pem);
        if (ca_cert_pem.empty() || ca_key_pem.empty()) {
            std::cerr << "Error: Unable to read CA cert/key (" << ca_cert_path << ", " << ca_key_path << ").\n";
            return 1;
        }

        auto issued = mass::crypto::issue_node_mtls_certificate(
            ca_cert_pem, ca_key_pem, node_id, extra_ips, extra_dns, valid_days);
        mass::crypto::SecureStringGuard node_key_guard(issued.key_pem);
        if (!issued.ok) {
            std::cerr << "Error: " << issued.error << "\n";
            return 1;
        }

        std::error_code ec;
        std::filesystem::create_directories(out_dir, ec);
        if (ec) {
            std::cerr << "Error: Failed to create output directory '" << out_dir << "': " << ec.message() << "\n";
            return 1;
        }

        const std::filesystem::path out_base(out_dir);
        std::string acl_err;
        if (!write_file_str(out_base / "ca.crt", ca_cert_pem, false) ||
            !write_file_str(out_base / "node.crt", issued.cert_pem, false) ||
            !mass::crypto::write_private_key_file_restricted(out_base / "node.key", issued.key_pem, &acl_err)) {
            std::cerr << "Error: Failed to write certificate bundle into '" << out_dir << "'"
                      << (acl_err.empty() ? "" : (": " + acl_err)) << "\n";
            return 1;
        }

        std::cout << "[WARNING] Issued certificate using --unsafe-server-keygen. Delete "
                  << (out_base / "node.key").string() << " from Master immediately after copying to target node!\n"
                  << "  Node CN     : " << node_id << "\n"
                  << "  Validity    : " << std::clamp(valid_days, 1, 180) << " days\n"
                  << "  SHA-256     : " << issued.fingerprint_sha256 << "\n"
                  << "  Output Dir  : " << out_base.string() << "\n";
        return 0;
    }

    mass::storage::Database db(db_path);
    if (!db.init_schema()) {
        std::cerr << "Error: Unable to open SQLite database at " << db_path << "\n";
        return 1;
    }

    if (cmd == "device" && arg_idx + 1 < argc) {
        const std::string sub = argv[arg_idx + 1];
        if (sub == "pair-code") {
            std::string ca_path = "certs/ca.crt";
            for (int i = arg_idx + 2; i < argc; ++i) {
                if (std::string(argv[i]) == "--ca" && i + 1 < argc) {
                    ca_path = argv[++i];
                }
            }
            if (db.get_paired_device().has_value()) {
                std::cerr << "Error: A device is already paired. Run 'mass-cli device revoke' first.\n";
                return 1;
            }
            const std::string code = mass::crypto::generate_pair_code_6digit();
            if (code.empty() || !db.store_pair_code(code, 60)) {
                std::cerr << "Error: Failed to persist pair code.\n";
                return 1;
            }
            std::cout << "MASS Pairing Code (valid 60s, single-use, max 5 attempts): " << code << "\n";
            const std::string ca_pem = read_file_str(ca_path);
            if (!ca_pem.empty()) {
                if (auto fp = mass::crypto::cert_sha256_fingerprint_colon(ca_pem)) {
                    std::cout << "Master CA SHA-256 Fingerprint: " << *fp << "\n";
                }
            }
            return 0;
        }
        if (sub == "revoke") {
            if (!db.revoke_paired_device()) {
                std::cerr << "Error: Failed to revoke paired device.\n";
                return 1;
            }
            db.append_audit_log("mass-cli", "device_revoke", "master", "ok");
            std::cout << "Paired Android device revoked. Portal lock is now open for re-pairing.\n";
            return 0;
        }
    } else if (cmd == "ide" && arg_idx + 1 < argc) {
        const std::string sub = argv[arg_idx + 1];
        if (sub == "register" && arg_idx + 2 < argc) {
            std::ifstream ifs(argv[arg_idx + 2]);
            if (!ifs.is_open()) {
                std::cerr << "Error: Cannot open public key file.\n";
                return 1;
            }
            std::ostringstream ss;
            ss << ifs.rdbuf();
            const auto r = db.register_ide_public_key(ss.str());
            if (r == mass::storage::PairResult::InvalidKey) {
                std::cerr << "Error: Invalid ECDSA P-256 public key PEM.\n";
                return 1;
            }
            if (r == mass::storage::PairResult::AlreadyPaired) {
                std::cerr << "Error: Another IDE key is already registered. Run 'mass-cli ide revoke' first.\n";
                return 1;
            }
            if (r != mass::storage::PairResult::Success) {
                std::cerr << "Error: Failed to register IDE public key.\n";
                return 1;
            }
            db.append_audit_log("mass-cli", "ide_register", "master", "ok");
            std::cout << "IDE ECDSA P-256 public key registered.\n";
            return 0;
        }
        if (sub == "revoke") {
            if (!db.revoke_ide_client()) {
                std::cerr << "Error: Failed to revoke IDE key.\n";
                return 1;
            }
            db.append_audit_log("mass-cli", "ide_revoke", "master", "ok");
            std::cout << "Pinned IDE ECDSA key revoked.\n";
            return 0;
        }
    } else if (cmd == "status") {
        const auto dev = db.get_paired_device();
        const auto ide_pub = db.get_ide_public_key();
        std::cout << "Version           : " MASS_VERSION_TAG "\n";
        std::cout << "Master Machine ID : " << mass::hw::get_master_machine_id() << "\n";
        std::cout << "Paired Device     : " << (dev ? ("ACTIVE (" + dev->paired_at + ")") : "NONE") << "\n";
        std::cout << "IDE ECDSA Key     : " << (ide_pub ? "PINNED" : "NONE") << "\n";
        std::cout << "Active Nodes      : " << db.count_active_nodes() << "\n";
        return 0;
    }

    print_usage();
    return 1;
}
