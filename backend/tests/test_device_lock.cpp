#include "mass/crypto.hpp"
#include "mass/db.hpp"
#include "mass/master_server.hpp"

#include <filesystem>
#include <gtest/gtest.h>

TEST(DeviceLockTest, SingleDeviceExclusiveLockAndRevoke) {
    const auto temp_db = std::filesystem::temp_directory_path() / "mass_test_lock.db";
    std::filesystem::remove(temp_db);

    {
        mass::storage::Database db(temp_db);
        ASSERT_TRUE(db.init_schema());

        auto dev1 = mass::crypto::generate_ecdsa_p256_keypair();
        auto dev2 = mass::crypto::generate_ecdsa_p256_keypair();
        ASSERT_TRUE(dev1.has_value());
        ASSERT_TRUE(dev2.has_value());

        EXPECT_EQ(db.pair_device_exclusive(dev1->public_pem), mass::storage::PairResult::Success);
        EXPECT_EQ(db.pair_device_exclusive(dev2->public_pem), mass::storage::PairResult::AlreadyPaired);

        EXPECT_TRUE(db.revoke_paired_device());
        EXPECT_EQ(db.pair_device_exclusive(dev2->public_pem), mass::storage::PairResult::Success);
    }

    std::filesystem::remove(temp_db);
}

TEST(DeviceLockTest, NodeDeduplicationByIpAndHostname) {
    const auto temp_db = std::filesystem::temp_directory_path() / "mass_test_dedup.db";
    std::filesystem::remove(temp_db);

    {
        mass::storage::Database db(temp_db);
        ASSERT_TRUE(db.init_schema());

        mass::storage::NodeRecord n1{"node-a", "srv-01", "192.168.1.50", "server", "online", "pk1", ""};
        mass::storage::NodeRecord n1_restarted{"node-b", "srv-01", "192.168.1.50", "server", "online", "pk2", ""};

        EXPECT_EQ(db.register_or_update_node(n1, 1), mass::storage::NodeRegisterResult::Registered);
        // A different node_id reporting the same IP+hostname must NOT delete the existing node
        EXPECT_EQ(db.register_or_update_node(n1_restarted, 1), mass::storage::NodeRegisterResult::Registered);
        EXPECT_EQ(db.list_nodes().size(), 2u);
        // Same node_id updates in place
        n1.status = "active";
        EXPECT_EQ(db.register_or_update_node(n1, 1), mass::storage::NodeRegisterResult::Updated);
        EXPECT_EQ(db.list_nodes().size(), 2u);
    }

    std::filesystem::remove(temp_db);
}

TEST(DeviceLockTest, PreservesMacAddressAcrossHeartbeats) {
    const auto temp_db = std::filesystem::temp_directory_path() / "mass_test_mac.db";
    std::filesystem::remove(temp_db);

    {
        mass::storage::Database db(temp_db);
        ASSERT_TRUE(db.init_schema());

        mass::storage::NodeRecord with_mac{
            "node-mac", "wkst-01", "192.168.1.40", "workstation", "online", "pk1", "", "AA:BB:CC:11:22:33"};
        EXPECT_EQ(db.register_or_update_node(with_mac, 2), mass::storage::NodeRegisterResult::Registered);

        mass::storage::NodeRecord empty_mac{
            "node-mac", "wkst-01", "192.168.1.40", "workstation", "online", "pk1", "", ""};
        EXPECT_EQ(db.register_or_update_node(empty_mac, 2), mass::storage::NodeRegisterResult::Updated);

        const auto loaded = db.get_node("node-mac");
        ASSERT_TRUE(loaded.has_value());
        EXPECT_EQ(loaded->mac_address, "AA:BB:CC:11:22:33");
    }

    std::filesystem::remove(temp_db);
}

TEST(DeviceLockTest, DeleteNodeRemovesFromDbAndRejectsMissing) {
    const auto temp_db = std::filesystem::temp_directory_path() / "mass_test_del_node.db";
    std::filesystem::remove(temp_db);

    {
        mass::storage::Database db(temp_db);
        ASSERT_TRUE(db.init_schema());

        mass::storage::NodeRecord n{"node-del", "wkst-del", "192.168.1.99", "pc", "offline", "pk", ""};
        EXPECT_EQ(db.register_or_update_node(n, 4), mass::storage::NodeRegisterResult::Registered);
        EXPECT_EQ(db.list_nodes().size(), 1u);

        EXPECT_TRUE(db.delete_node("node-del"));
        EXPECT_TRUE(db.list_nodes().empty());
        EXPECT_FALSE(db.delete_node("node-del"));
        EXPECT_FALSE(db.delete_node(""));
    }

    std::filesystem::remove(temp_db);
}

TEST(DeviceLockTest, WolMacParserAndMagicPacketLayout) {
    std::array<uint8_t, 6> mac{};
    ASSERT_TRUE(mass::master::parse_mac_address("aa-bb-cc-11-22-33", mac));
    EXPECT_EQ(mac[0], 0xAA);
    EXPECT_EQ(mac[5], 0x33);
    EXPECT_FALSE(mass::master::parse_mac_address("invalid-mac", mac));

    const auto pkt = mass::master::build_wol_magic_packet(mac);
    ASSERT_EQ(pkt.size(), 102u);
    for (int i = 0; i < 6; ++i) {
        EXPECT_EQ(pkt[static_cast<std::size_t>(i)], 0xFF);
    }
    for (int rep = 0; rep < 16; ++rep) {
        for (int j = 0; j < 6; ++j) {
            EXPECT_EQ(pkt[static_cast<std::size_t>(6 + rep * 6 + j)], mac[static_cast<std::size_t>(j)]);
        }
    }
}

TEST(DeviceLockTest, DetectLocalNetworkIdentityReturnsValidFormat) {
    const auto id = mass::master::detect_local_network_identity();
    EXPECT_FALSE(id.hostname.empty());
    if (!id.mac_address.empty()) {
        std::array<uint8_t, 6> parsed{};
        EXPECT_TRUE(mass::master::parse_mac_address(id.mac_address, parsed));
    }
}

TEST(DeviceLockTest, UnlimitedNodeQuotaAllowsBeyondBase16) {
    const auto temp_db = std::filesystem::temp_directory_path() / "mass_test_unlimited_nodes.db";
    std::filesystem::remove(temp_db);

    {
        mass::storage::Database db(temp_db);
        ASSERT_TRUE(db.init_schema());

        for (int i = 1; i <= 25; ++i) {
            mass::storage::NodeRecord n{
                "node-" + std::to_string(i),
                "host-" + std::to_string(i),
                "10.0.0." + std::to_string(i),
                "server",
                "online",
                "pk",
                ""
            };
            EXPECT_EQ(db.register_or_update_node(n, 0), mass::storage::NodeRegisterResult::Registered);
        }
        EXPECT_EQ(db.list_nodes().size(), 25u);
    }

    std::filesystem::remove(temp_db);
}
