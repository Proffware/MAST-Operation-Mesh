#include "mass/auth.hpp"
#include "mass/crypto.hpp"
#include "mass/master_server.hpp"
#include "mass/remote_desktop.hpp"
#include "mass/rotating_log.hpp"
#include "mass/shell_session.hpp"
#include "mass/ssa.hpp"

#include <chrono>
#include <filesystem>
#include <gtest/gtest.h>
#include <thread>

TEST(V2ShellTest, PersistentWorkingDirectoryAndPipes) {
#ifdef _WIN32
    const auto temp_dir = std::filesystem::canonical(std::filesystem::temp_directory_path());
    mass::node::ShellSession session(temp_dir.string());
    auto r1 = session.execute("Write-Output 'hello' | ForEach-Object { $_.ToUpper() }");
    ASSERT_TRUE(r1.ok);
    EXPECT_NE(r1.output.find("HELLO"), std::string::npos);

    auto r2 = session.execute("Set-Location ..");
    ASSERT_TRUE(r2.ok);
    EXPECT_EQ(std::filesystem::canonical(r2.cwd), std::filesystem::canonical(temp_dir.parent_path()));
#else
    mass::node::ShellSession session("/tmp");
    auto r1 = session.execute("pwd");
    ASSERT_TRUE(r1.ok);
    EXPECT_EQ(r1.cwd, "/tmp");

    auto r2 = session.execute("cd / && pwd | tr -d '\\n'");
    ASSERT_TRUE(r2.ok);
    EXPECT_EQ(r2.cwd, "/");
    EXPECT_EQ(r2.output, "/");
#endif
}

TEST(V2ShellTest, InteractiveSudoPromptsWhenPasswordAbsent) {
    EXPECT_TRUE(mass::node::ShellSession::command_uses_sudo("sudo systemctl status mass-master"));
    EXPECT_FALSE(mass::node::ShellSession::command_uses_sudo("echo hello"));

#ifndef _WIN32
    mass::node::ShellSession session("/tmp");
    auto res = session.execute("sudo whoami");
    ASSERT_TRUE(res.ok);
    EXPECT_TRUE(res.requires_password);
    EXPECT_EQ(res.prompt, "[sudo] password:");
#endif
}

TEST(V2DesktopTest, NormalizedCoordinateMappingClampsSafely) {
    const auto [x0, y0] = mass::node::map_normalized_coords(0.0, 0.0, 1920, 1080);
    EXPECT_EQ(x0, 0);
    EXPECT_EQ(y0, 0);

    const auto [xc, yc] = mass::node::map_normalized_coords(0.5, 0.5, 1920, 1080);
    EXPECT_NEAR(xc, 960, 1);
    EXPECT_NEAR(yc, 540, 1);

    const auto [xm, ym] = mass::node::map_normalized_coords(1.5, -0.2, 1920, 1080);
    EXPECT_EQ(xm, 1919);
    EXPECT_EQ(ym, 0);
}

TEST(V2DesktopTest, ExtractsMultipleJpegFramesFromMjpegStreamBuffer) {
    std::vector<uint8_t> buf = {
        0x00, 0x11,                   // leading garbage
        0xFF, 0xD8, 0xAA, 0xBB, 0xFF, 0xD9, // frame 1
        0xFF, 0xD8, 0xCC, 0xFF, 0xD9,       // frame 2
        0xFF, 0xD8, 0xDD                    // partial frame 3 (must remain in buffer)
    };
    auto frames = mass::node::extract_jpeg_frames_from_buffer(buf);
    ASSERT_EQ(frames.size(), 2u);
    EXPECT_EQ(frames[0].size(), 6u);
    EXPECT_EQ(frames[1].size(), 5u);
    EXPECT_EQ(buf.size(), 3u);
    EXPECT_EQ(buf[0], 0xFF);
    EXPECT_EQ(buf[1], 0xD8);
}

TEST(V2SsaTest, PreservesAndWrapsOverthinkerThinkingBlocks) {
    const std::string wrapped = mass::ssa::format_overthinker_response(
        "Checking thermal zone and GPU VRAM...",
        "CPU is at 54°C and VRAM usage is healthy.");
    EXPECT_NE(wrapped.find("<think>"), std::string::npos);
    EXPECT_NE(wrapped.find("</think>"), std::string::npos);
    EXPECT_NE(wrapped.find("CPU is at 54°C"), std::string::npos);

    const std::string inline_think = "<think>step 1</think>\nFinal answer.";
    EXPECT_EQ(mass::ssa::format_overthinker_response("ignored", inline_think), inline_think);
}

TEST(V4FeaturesTest, WolPacketBuilderAndSsaHelpers) {
    std::array<uint8_t, 6> mac{};
    EXPECT_TRUE(mass::master::parse_mac_address("aa:bb:cc:11:22:33", mac));
    EXPECT_TRUE(mass::master::parse_mac_address("AA-BB-CC-11-22-33", mac));
    EXPECT_FALSE(mass::master::parse_mac_address("ZZ:BB:CC:11:22:33", mac));
    EXPECT_FALSE(mass::master::parse_mac_address("aa:bb:cc", mac));

    const auto pkt = mass::master::build_wol_magic_packet(mac);
    ASSERT_EQ(pkt.size(), 102u);
    for (int i = 0; i < 6; ++i) {
        EXPECT_EQ(pkt[static_cast<std::size_t>(i)], 0xFFu);
    }
    for (int rep = 0; rep < 16; ++rep) {
        for (int j = 0; j < 6; ++j) {
            EXPECT_EQ(pkt[static_cast<std::size_t>(6 + rep * 6 + j)], mac[static_cast<std::size_t>(j)]);
        }
    }

    EXPECT_TRUE(mass::ssa::is_visual_screen_query("Ekranda ne görüyorsun?"));
    EXPECT_TRUE(mass::ssa::is_visual_screen_query("What is on screen right now?"));
    EXPECT_FALSE(mass::ssa::is_visual_screen_query("Açık pencereleri listele"));

    EXPECT_TRUE(mass::ssa::has_llm_action_tag(
        "<think>x</think><mass_action>{\"action\":\"windows.list\",\"target_node_id\":\"n1\"}</mass_action>"));
    EXPECT_FALSE(mass::ssa::has_llm_action_tag("Merhaba, sistem durumu normal."));
}

TEST(V4FeaturesTest, MonitorEnumerationReturnsAtLeastOneDisplay) {
    const auto mons = mass::node::list_monitors();
    ASSERT_GE(mons.size(), 1u);
    EXPECT_GT(mons.front().width, 0);
    EXPECT_GT(mons.front().height, 0);
}

TEST(V41HardeningTest, IpRateLimiterEnforcesWindowAndResets) {
    mass::auth::IpRateLimiter limiter(3, std::chrono::seconds{1});
    EXPECT_TRUE(limiter.allow("10.0.0.1"));
    EXPECT_TRUE(limiter.allow("10.0.0.1"));
    EXPECT_TRUE(limiter.allow("10.0.0.1"));
    EXPECT_FALSE(limiter.allow("10.0.0.1"));
    // Different IP retains independent quota
    EXPECT_TRUE(limiter.allow("10.0.0.2"));
    std::this_thread::sleep_for(std::chrono::milliseconds{1100});
    EXPECT_TRUE(limiter.allow("10.0.0.1"));
}

TEST(V41HardeningTest, NonceStoreEvictsOldestAtCapacity) {
    mass::auth::NonceStore store(std::chrono::seconds{30}, 4);
    const std::string n1 = store.issue();
    std::this_thread::sleep_for(std::chrono::milliseconds{15});
    const std::string n2 = store.issue();
    std::this_thread::sleep_for(std::chrono::milliseconds{15});
    const std::string n3 = store.issue();
    std::this_thread::sleep_for(std::chrono::milliseconds{15});
    const std::string n4 = store.issue();
    EXPECT_EQ(store.active_count(), 4u);

    const std::string n5 = store.issue();
    EXPECT_EQ(store.active_count(), 4u);
    EXPECT_FALSE(store.consume(n1));
    EXPECT_TRUE(store.consume(n2));
    EXPECT_TRUE(store.consume(n3));
    EXPECT_TRUE(store.consume(n4));
    EXPECT_TRUE(store.consume(n5));
}

TEST(V41HardeningTest, RotatingLogRotatesFilesAtMaxBytes) {
    const auto tmp_dir = std::filesystem::temp_directory_path() / "mass_rot_log_test";
    std::error_code ec;
    std::filesystem::remove_all(tmp_dir, ec);
    const std::string log_path = (tmp_dir / "test.log").string();
    {
        mass::logging::RotatingFileTee tee(log_path, 1024, 3);
        ASSERT_TRUE(tee.is_open());
        const std::string line(200, 'X');
        for (int i = 0; i < 15; ++i) {
            std::cout << line << "\n";
        }
    }
    EXPECT_TRUE(std::filesystem::exists(tmp_dir / "test.log"));
    EXPECT_TRUE(std::filesystem::exists(tmp_dir / "test.log.1"));
    EXPECT_TRUE(std::filesystem::exists(tmp_dir / "test.log.2"));
    std::filesystem::remove_all(tmp_dir, ec);
}

TEST(V41HardeningTest, SsaParserRepairsBackslashesWrappersAndCloseParams) {
    // Unescaped Windows backslashes inside <mass_action> JSON
    std::vector<mass::ssa::ExecutedActionRecord> execs;
    const std::string unescaped_reply =
        "<mass_action>{\"target_node_id\":\"WinNode\",\"action\":\"files.write\","
        "\"params\":{\"path\":\"C:\\Users\\every\\Desktop\\note.txt\",\"content\":\"hi\"}}</mass_action>";
    const auto actions_win = mass::ssa::resolve_proposed_actions(
        "create note", unescaped_reply, "WinNode", execs);
    ASSERT_EQ(actions_win.size(), 1u);
    EXPECT_EQ(actions_win[0].action, "files.write");
    EXPECT_EQ(actions_win[0].params.value("path", ""), "C:\\Users\\every\\Desktop\\note.txt");

    // <tool_call> wrapper + underscore normalization
    const std::string tool_call_reply =
        "<tool_call>{\"function\":{\"name\":\"shell_exec\",\"arguments\":{\"command\":\"dir\"}}}</tool_call>";
    const auto actions_tc = mass::ssa::resolve_proposed_actions(
        "run dir", tool_call_reply, "WinNode", execs);
    ASSERT_EQ(actions_tc.size(), 1u);
    EXPECT_EQ(actions_tc[0].action, "shell.exec");
    EXPECT_EQ(actions_tc[0].params.value("command", ""), "dir");

    // Deterministic notepad close uses valid title/process_name params
    const auto close_np = mass::ssa::resolve_proposed_actions("close notepad", "", "WinNode", execs);
    ASSERT_EQ(close_np.size(), 1u);
    EXPECT_EQ(close_np[0].action, "windows.close");
    EXPECT_TRUE(close_np[0].params.contains("title") || close_np[0].params.contains("process_name"));
    EXPECT_FALSE(close_np[0].params.contains("filter"));

    // Base64URL without padding
    const auto dec = mass::crypto::base64_decode("aGVsbG8td29ybGRfMTIz");
    ASSERT_TRUE(dec.has_value());
    EXPECT_EQ(std::string(dec->begin(), dec->end()), "hello-world_123");
}

TEST(V41HardeningTest, ExpandedSsaToolNormalizationAndDeterministicFastPaths) {
    std::vector<mass::ssa::ExecutedActionRecord> execs;

    const std::string search_tc =
        "<tool_call>{\"function\":{\"name\":\"files_search\",\"arguments\":{\"path\":\"C:/logs\",\"content_query\":\"ERROR\"}}}</tool_call>";
    const auto a_search = mass::ssa::resolve_proposed_actions("find error logs", search_tc, "NodeA", execs);
    ASSERT_EQ(a_search.size(), 1u);
    EXPECT_EQ(a_search[0].action, "files.search");
    EXPECT_EQ(a_search[0].params.value("content_query", ""), "ERROR");

    const std::string snap_act =
        "<mass_action>{\"action\":\"windows_move_resize\",\"params\":{\"title\":\"Notepad\",\"snap\":\"left_half\"}}</mass_action>";
    const auto a_snap = mass::ssa::resolve_proposed_actions("snap notepad left", snap_act, "NodeA", execs);
    ASSERT_EQ(a_snap.size(), 1u);
    EXPECT_EQ(a_snap[0].action, "windows.move_resize");
    EXPECT_EQ(a_snap[0].params.value("snap", ""), "left_half");

    const auto a_top = mass::ssa::resolve_proposed_actions("En çok RAM tüketen süreçleri göster", "", "NodeA", execs);
    ASSERT_EQ(a_top.size(), 1u);
    EXPECT_EQ(a_top[0].action, "system.top");

    const auto a_ports = mass::ssa::resolve_proposed_actions("Açık portları ve bağlantıları listele", "", "NodeA", execs);
    ASSERT_EQ(a_ports.size(), 1u);
    EXPECT_EQ(a_ports[0].action, "network.connections");

    const auto a_net = mass::ssa::resolve_proposed_actions("Ağ ve IP durumunu göster", "", "NodeA", execs);
    ASSERT_EQ(a_net.size(), 1u);
    EXPECT_EQ(a_net[0].action, "network.status");

    const auto a_svc = mass::ssa::resolve_proposed_actions("Çalışan servisleri listele", "", "NodeA", execs);
    ASSERT_EQ(a_svc.size(), 1u);
    EXPECT_EQ(a_svc[0].action, "system.services");
}
