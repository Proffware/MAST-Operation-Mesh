#include "mass/db.hpp"
#include "mass/machine_id.hpp"
#include "mass/pc_control.hpp"

#include <gtest/gtest.h>

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <unistd.h>
#endif

namespace {

std::filesystem::path find_sibling_master_binary() {
    std::filesystem::path self_dir;
#ifdef _WIN32
    wchar_t buf[32768]{};
    const DWORD n = GetModuleFileNameW(nullptr, buf, 32768);
    if (n > 0 && n < 32768) {
        self_dir = std::filesystem::path(std::wstring(buf, n)).parent_path();
    }
    const std::filesystem::path cand = self_dir / L"mass_master.exe";
#else
    std::error_code ec;
    const auto exe = std::filesystem::read_symlink("/proc/self/exe", ec);
    if (!ec) self_dir = exe.parent_path();
    const std::filesystem::path cand = self_dir / "mass_master";
#endif
    std::error_code ex_ec;
    if (!self_dir.empty() && std::filesystem::exists(cand, ex_ec)) {
        return cand;
    }
    return {};
}

} // namespace

// Mast Operation Mesh is free, open source (GNU AGPLv3), with no license key and no device limit.
TEST(OpenSourceNoLicenseTest, UnlimitedNodeRegistrationAccepts1000Nodes) {
    const auto temp_db = std::filesystem::temp_directory_path() / "mass_test_1000_nodes.db";
    std::error_code ec;
    std::filesystem::remove(temp_db, ec);

    {
        mass::storage::Database db(temp_db);
        ASSERT_TRUE(db.init_schema());

        constexpr int kNodeCount = 1000;
        for (int i = 1; i <= kNodeCount; ++i) {
            const int octet3 = (i / 250) + 1;
            const int octet4 = (i % 250) + 1;
            mass::storage::NodeRecord n{
                "node-" + std::to_string(i),
                "host-" + std::to_string(i),
                "10.10." + std::to_string(octet3) + "." + std::to_string(octet4),
                "server",
                "online",
                "pk-" + std::to_string(i),
                ""
            };
            // Even if a legacy caller passes deprecated max_nodes=16, ZERO quota limit is enforced.
            const int legacy_arg = (i % 2 == 0) ? 16 : 0;
            ASSERT_EQ(db.register_or_update_node(n, legacy_arg), mass::storage::NodeRegisterResult::Registered)
                << "Failed to register node #" << i << " (device count must be unlimited)";
        }

        EXPECT_EQ(db.list_nodes().size(), static_cast<std::size_t>(kNodeCount));
        EXPECT_EQ(db.count_active_nodes(), kNodeCount);
    }

    std::filesystem::remove(temp_db, ec);
}

TEST(OpenSourceNoLicenseTest, MasterIgnoresMissingAndLegacyExpiredLicenseFiles) {
    const auto master_bin = find_sibling_master_binary();
    ASSERT_FALSE(master_bin.empty()) << "mass_master binary must be built alongside mass_tests";

    const auto tmp_root = std::filesystem::temp_directory_path() / "mass_test_no_license_boot";
    std::error_code ec;
    std::filesystem::remove_all(tmp_root, ec);

    const auto dir_no_lic = tmp_root / "no_license";
    const auto dir_legacy = tmp_root / "legacy_expired_license";
    ASSERT_TRUE(std::filesystem::create_directories(dir_no_lic, ec));
    ASSERT_TRUE(std::filesystem::create_directories(dir_legacy, ec));

    // Write a corrupt + expired legacy license.mass to verify it is SILENTLY ignored (never rejected!)
    {
        std::ofstream ofs(dir_legacy / "license.mass", std::ios::binary | std::ios::trunc);
        ASSERT_TRUE(ofs.is_open());
        ofs << R"({"payload":{"master_machine_id":"wrong-hw","max_nodes":1,"expires_at":"2020-01-01T00:00:00Z"},"signature":"INVALID"})";
    }

    // Run 1: No license.mass at all — must pass boot banner & initialize DB without LICENSE ERROR.
    // Point --cert to a missing path so mass_master exits promptly at TLS cert check (proving mTLS device auth stays enforced).
    const std::string master_utf8 = mass::node::path_to_utf8(master_bin);
    {
        const auto db_path = dir_no_lic / "boot_test.db";
        const std::string cmd = "\"" + master_utf8 +
            "\" --db \"" + mass::node::path_to_utf8(db_path) +
            "\" --cert \"" + mass::node::path_to_utf8(dir_no_lic / "nonexistent_master.crt") +
            "\" --key \"" + mass::node::path_to_utf8(dir_no_lic / "nonexistent_master.key") +
            "\" --ca \"" + mass::node::path_to_utf8(dir_no_lic / "nonexistent_ca.crt") + "\"";
        const auto res = mass::node::execute_timed_shell(cmd, mass::node::path_to_utf8(dir_no_lic), 15);
        const std::string combined = res.stdout_text + "\n" + res.stderr_text;
        EXPECT_EQ(combined.find("LICENSE ERROR"), std::string::npos)
            << "mass_master MUST NOT fail with LICENSE ERROR when license.mass is absent:\n" << combined;
        EXPECT_NE(combined.find("no license key, no device limit"), std::string::npos)
            << "Expected open-source boot banner:\n" << combined;
        EXPECT_TRUE(std::filesystem::exists(db_path, ec))
            << "mass_master should reach SQLite schema initialization without any license file";
    }

    // Run 2: Expired/tampered legacy license.mass + deprecated --license / --pubkey CLI flags — silently ignored!
    {
        const auto db_path = dir_legacy / "boot_legacy.db";
        const std::string cmd = "\"" + master_utf8 +
            "\" --db \"" + mass::node::path_to_utf8(db_path) +
            "\" --license \"" + mass::node::path_to_utf8(dir_legacy / "license.mass") +
            "\" --pubkey \"" + mass::node::path_to_utf8(dir_legacy / "nonexistent_vendor_pub.pem") +
            "\" --cert \"" + mass::node::path_to_utf8(dir_legacy / "nonexistent_master.crt") +
            "\" --key \"" + mass::node::path_to_utf8(dir_legacy / "nonexistent_master.key") +
            "\" --ca \"" + mass::node::path_to_utf8(dir_legacy / "nonexistent_ca.crt") + "\"";
        const auto res = mass::node::execute_timed_shell(cmd, mass::node::path_to_utf8(dir_legacy), 15);
        const std::string combined = res.stdout_text + "\n" + res.stderr_text;
        EXPECT_EQ(combined.find("LICENSE ERROR"), std::string::npos)
            << "Legacy expired license.mass MUST be silently ignored:\n" << combined;
        EXPECT_EQ(combined.find("vendor public key"), std::string::npos)
            << "Deprecated --pubkey flag MUST be silently ignored:\n" << combined;
        EXPECT_TRUE(std::filesystem::exists(db_path, ec))
            << "mass_master should initialize SQLite DB even when a legacy expired license.mass is present";
    }

    // Host identity module remains intact strictly for host identification (offline, zero license coupling)
    EXPECT_FALSE(mass::hw::get_master_machine_id().empty());

    std::filesystem::remove_all(tmp_root, ec);
}
