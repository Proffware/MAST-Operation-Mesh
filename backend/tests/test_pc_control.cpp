#include "mass/crypto.hpp"
#include "mass/pc_control.hpp"
#include "mass/ssa.hpp"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>
#include <set>
#include <string>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#else
#include <unistd.h>
#endif

namespace {

namespace fs = std::filesystem;
using namespace mass::node;

struct ScopedTempDir {
    fs::path path;

    explicit ScopedTempDir(const std::string& folder_utf8) {
        const auto unique = std::to_string(
            std::chrono::steady_clock::now().time_since_epoch().count());
        path = fs::temp_directory_path() / utf8_to_path(folder_utf8 + "_" + unique);
        std::error_code ec;
        fs::create_directories(path, ec);
    }

    ~ScopedTempDir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }

    std::string utf8() const {
        return path_to_utf8(path);
    }
};

std::vector<WindowInfo> make_sample_windows(int count) {
    std::vector<WindowInfo> wins;
    wins.reserve(static_cast<std::size_t>(count));
    for (int i = 0; i < count; ++i) {
        WindowInfo w;
        w.window_id = "0x0000000" + std::to_string(i + 1);
        w.title = "Window " + std::to_string(i + 1);
        w.process_name = "app" + std::to_string(i + 1) + ".exe";
        w.pid = static_cast<std::uint64_t>(1000 + i);
        wins.push_back(std::move(w));
    }
    return wins;
}

bool rects_overlap(const WindowRect& a, const WindowRect& b) {
    const bool x_overlap = (a.x < b.x + b.width) && (b.x < a.x + a.width);
    const bool y_overlap = (a.y < b.y + b.height) && (b.y < a.y + a.height);
    return x_overlap && y_overlap;
}

} // namespace

TEST(PcControlLayoutTest, EmptyInputReturnsEmpty) {
    const WorkArea wa{0, 0, 1920, 1080};
    EXPECT_TRUE(compute_tile_layout({}, wa, TileLayoutMode::Grid).empty());
    EXPECT_TRUE(compute_tile_layout({}, wa, TileLayoutMode::Cascade).empty());
    EXPECT_TRUE(compute_tile_layout({}, wa, TileLayoutMode::Horizontal).empty());
    EXPECT_TRUE(compute_tile_layout({}, wa, TileLayoutMode::Vertical).empty());
    EXPECT_TRUE(compute_tile_layout({}, wa, TileLayoutMode::TitleAz).empty());
}

TEST(PcControlLayoutTest, ParseTileLayoutModeValidAndInvalid) {
    TileLayoutMode mode = TileLayoutMode::Grid;
    EXPECT_TRUE(parse_tile_layout_mode("grid", mode));
    EXPECT_EQ(mode, TileLayoutMode::Grid);
    EXPECT_TRUE(parse_tile_layout_mode("CASCADE", mode));
    EXPECT_EQ(mode, TileLayoutMode::Cascade);
    EXPECT_TRUE(parse_tile_layout_mode("horizontal", mode));
    EXPECT_EQ(mode, TileLayoutMode::Horizontal);
    EXPECT_TRUE(parse_tile_layout_mode("vertical", mode));
    EXPECT_EQ(mode, TileLayoutMode::Vertical);
    EXPECT_TRUE(parse_tile_layout_mode("title_az", mode));
    EXPECT_EQ(mode, TileLayoutMode::TitleAz);

    EXPECT_FALSE(parse_tile_layout_mode("diagonal", mode));
    EXPECT_FALSE(parse_tile_layout_mode("", mode));
}

TEST(PcControlLayoutTest, GridLayoutCoversWorkAreaWithoutOverlap) {
    const WorkArea wa{10, 20, 1900, 1000};
    for (int n : {1, 2, 3, 5, 8}) {
        const auto wins = make_sample_windows(n);
        const auto rects = compute_tile_layout(wins, wa, TileLayoutMode::Grid);
        ASSERT_EQ(rects.size(), wins.size());

        long long total_area = 0;
        for (std::size_t i = 0; i < rects.size(); ++i) {
            const auto& r = rects[i];
            EXPECT_GT(r.width, 0);
            EXPECT_GT(r.height, 0);
            EXPECT_GE(r.x, wa.x);
            EXPECT_GE(r.y, wa.y);
            EXPECT_LE(r.x + r.width, wa.x + wa.width);
            EXPECT_LE(r.y + r.height, wa.y + wa.height);
            total_area += static_cast<long long>(r.width) * static_cast<long long>(r.height);
            for (std::size_t j = i + 1; j < rects.size(); ++j) {
                EXPECT_FALSE(rects_overlap(r, rects[j]));
            }
        }
        EXPECT_EQ(total_area, static_cast<long long>(wa.width) * static_cast<long long>(wa.height));
    }
}

TEST(PcControlLayoutTest, HorizontalAndVerticalLayoutsFillAxes) {
    const WorkArea wa{0, 0, 1200, 900};
    const auto wins = make_sample_windows(3);

    const auto horiz = compute_tile_layout(wins, wa, TileLayoutMode::Horizontal);
    ASSERT_EQ(horiz.size(), 3u);
    int sum_w = 0;
    for (std::size_t i = 0; i < horiz.size(); ++i) {
        EXPECT_EQ(horiz[i].y, 0);
        EXPECT_EQ(horiz[i].height, 900);
        sum_w += horiz[i].width;
        if (i > 0) {
            EXPECT_EQ(horiz[i].x, horiz[i - 1].x + horiz[i - 1].width);
        }
    }
    EXPECT_EQ(sum_w, 1200);

    const auto vert = compute_tile_layout(wins, wa, TileLayoutMode::Vertical);
    ASSERT_EQ(vert.size(), 3u);
    int sum_h = 0;
    for (std::size_t i = 0; i < vert.size(); ++i) {
        EXPECT_EQ(vert[i].x, 0);
        EXPECT_EQ(vert[i].width, 1200);
        sum_h += vert[i].height;
        if (i > 0) {
            EXPECT_EQ(vert[i].y, vert[i - 1].y + vert[i - 1].height);
        }
    }
    EXPECT_EQ(sum_h, 900);
}

TEST(PcControlLayoutTest, CascadeLayoutStaysWithinBoundsForManyWindows) {
    const WorkArea wa{50, 40, 1600, 900};
    const auto wins = make_sample_windows(25);
    const auto rects = compute_tile_layout(wins, wa, TileLayoutMode::Cascade);
    ASSERT_EQ(rects.size(), 25u);

    for (const auto& r : rects) {
        EXPECT_GT(r.width, 0);
        EXPECT_GT(r.height, 0);
        EXPECT_GE(r.x, wa.x);
        EXPECT_GE(r.y, wa.y);
        EXPECT_LE(r.x + r.width, wa.x + wa.width);
        EXPECT_LE(r.y + r.height, wa.y + wa.height);
    }
    EXPECT_GT(rects[1].x, rects[0].x);
    EXPECT_GT(rects[1].y, rects[0].y);
}

TEST(PcControlLayoutTest, TitleAzSortsCaseInsensitivelyBeforeGrid) {
    std::vector<WindowInfo> wins(3);
    wins[0] = {"id_z", "zebra notes", "notepad.exe", 1, 0, 0, 100, 100, "normal", false};
    wins[1] = {"id_a", "Alpha Terminal", "wt.exe", 2, 0, 0, 100, 100, "normal", false};
    wins[2] = {"id_b", "beta browser", "firefox.exe", 3, 0, 0, 100, 100, "normal", false};

    const auto rects = compute_tile_layout(wins, WorkArea{0, 0, 1000, 1000}, TileLayoutMode::TitleAz);
    ASSERT_EQ(rects.size(), 3u);
    EXPECT_EQ(rects[0].window_id, "id_a");
    EXPECT_EQ(rects[1].window_id, "id_b");
    EXPECT_EQ(rects[2].window_id, "id_z");
}

TEST(PcControlLayoutTest, FilterWindowsMatchesTitleOrProcessCaseInsensitively) {
    auto wins = make_sample_windows(2);
    wins[0].title = "MASSPORTAL Editor";
    wins[0].process_name = "Code.exe";
    wins[1].title = "Terminal";
    wins[1].process_name = "WindowsTerminal.exe";

    const auto f1 = filter_windows(wins, "massportal");
    ASSERT_EQ(f1.size(), 1u);
    EXPECT_EQ(f1[0].window_id, wins[0].window_id);

    const auto f2 = filter_windows(wins, "windowsterminal");
    ASSERT_EQ(f2.size(), 1u);
    EXPECT_EQ(f2[0].window_id, wins[1].window_id);
}

TEST(PcControlLayoutTest, HorizontalAndVerticalStayWithinWorkAreaWhenCountExceedsDimension) {
    const WorkArea wa{0, 0, 100, 100};
    const auto wins = make_sample_windows(150);

    for (TileLayoutMode mode : {TileLayoutMode::Horizontal, TileLayoutMode::Vertical}) {
        const auto rects = compute_tile_layout(wins, wa, mode);
        ASSERT_EQ(rects.size(), 150u);
        for (const auto& r : rects) {
            EXPECT_GE(r.width, 1);
            EXPECT_GE(r.height, 1);
            EXPECT_GE(r.x, wa.x);
            EXPECT_GE(r.y, wa.y);
            EXPECT_LE(r.x + r.width, wa.x + wa.width);
            EXPECT_LE(r.y + r.height, wa.y + wa.height);
        }
    }
}

TEST(PcControlLayoutTest, GridAndTitleAzStayWithinWorkAreaWhenCountExceedsArea) {
    const WorkArea wa{10, 20, 100, 100};
    for (int n : {10001, 10205}) {
        const auto wins = make_sample_windows(n);
        for (TileLayoutMode mode : {TileLayoutMode::Grid, TileLayoutMode::TitleAz}) {
            const auto rects = compute_tile_layout(wins, wa, mode);
            ASSERT_EQ(rects.size(), static_cast<std::size_t>(n));
            for (const auto& r : rects) {
                EXPECT_GE(r.width, 1);
                EXPECT_GE(r.height, 1);
                EXPECT_GE(r.x, wa.x);
                EXPECT_GE(r.y, wa.y);
                EXPECT_LE(r.x + r.width, wa.x + wa.width);
                EXPECT_LE(r.y + r.height, wa.y + wa.height);
            }
        }
    }
}

TEST(PcControlLinuxBackendTest, ParsesWmctrlOutputFiltersStickyAndNormalizesFocusHex) {
    const std::string sample =
        "0x02000003 -1 1010   0    0 1920   32 xfce4-panel.Xfce4-panel host Top Panel\n"
        "0x04000003  0 2020 100  120  800  600 Navigator.firefox workstation Mozilla Firefox\n"
        "0x0600001a  0 3030 920  120  900  600 code.Code workstation main.cpp - VS Code\n"
        "0x08000001  0 4040   0    0 1920 1080 xfdesktop.Xfdesktop workstation Desktop\n";

    const auto wins = parse_wmctrl_list(sample, "0x4000003");
    ASSERT_EQ(wins.size(), 2u);
    EXPECT_EQ(wins[0].window_id, "0x04000003");
    EXPECT_EQ(wins[0].process_name, "firefox");
    EXPECT_EQ(wins[0].title, "Mozilla Firefox");
    EXPECT_EQ(wins[0].pid, 2020u);
    EXPECT_TRUE(wins[0].is_focused);

    EXPECT_EQ(wins[1].window_id, "0x0600001a");
    EXPECT_EQ(wins[1].process_name, "Code");
    EXPECT_EQ(wins[1].title, "main.cpp - VS Code");
    EXPECT_FALSE(wins[1].is_focused);
}

TEST(PcControlLinuxBackendTest, ParsesHyprctlClientsJsonAndFiltersHiddenUnmapped) {
    const std::string clients = R"([
        {
            "address": "0x55a1b2c3",
            "mapped": true,
            "hidden": false,
            "at": [10, 40],
            "size": [940, 1020],
            "class": "kitty",
            "title": "bash",
            "pid": 4412,
            "fullscreen": 0,
            "focusHistoryID": 0
        },
        {
            "address": "0x55a1ffff",
            "mapped": false,
            "hidden": true,
            "at": [0, 0],
            "size": [100, 100],
            "class": "hidden_app",
            "title": "Hidden",
            "pid": 9999
        }
    ])";

    const auto wins = parse_hyprctl_clients(clients);
    ASSERT_EQ(wins.size(), 1u);
    EXPECT_EQ(wins[0].window_id, "0x55a1b2c3");
    EXPECT_EQ(wins[0].process_name, "kitty");
    EXPECT_EQ(wins[0].title, "bash");
    EXPECT_EQ(wins[0].width, 940);
    EXPECT_EQ(wins[0].height, 1020);
    EXPECT_TRUE(wins[0].is_focused);
}

TEST(PcControlLinuxBackendTest, ParsesSwayTreeAndExcludesScratchpad) {
    const std::string tree = R"({
        "type": "root",
        "nodes": [
            {
                "type": "output",
                "name": "__i3",
                "nodes": [
                    {
                        "type": "workspace",
                        "name": "__i3_scratch",
                        "floating_nodes": [
                            {
                                "id": 999,
                                "type": "floating_con",
                                "name": "Scratchpad Term",
                                "pid": 555,
                                "app_id": "foot",
                                "rect": {"x": 0, "y": 0, "width": 800, "height": 500}
                            }
                        ]
                    }
                ]
            },
            {
                "type": "output",
                "name": "DP-1",
                "nodes": [
                    {
                        "type": "workspace",
                        "name": "1",
                        "nodes": [
                            {
                                "id": 4242,
                                "type": "con",
                                "name": "Alacritty",
                                "pid": 1234,
                                "app_id": "Alacritty",
                                "focused": true,
                                "fullscreen_mode": 0,
                                "rect": {"x": 0, "y": 24, "width": 1920, "height": 1056},
                                "nodes": [],
                                "floating_nodes": []
                            }
                        ]
                    }
                ]
            }
        ]
    })";

    const auto wins = parse_sway_tree(tree);
    ASSERT_EQ(wins.size(), 1u);
    EXPECT_EQ(wins[0].window_id, "4242");
    EXPECT_EQ(wins[0].title, "Alacritty");
    EXPECT_EQ(wins[0].process_name, "Alacritty");
    EXPECT_EQ(wins[0].pid, 1234u);
    EXPECT_TRUE(wins[0].is_focused);
}

TEST(PcControlLinuxBackendTest, ParsesXrandrPrimaryWorkAreaAndFallback) {
    const std::string xrandr =
        "Screen 0: minimum 8 x 8, current 4480 x 1440, maximum 32767 x 32767\n"
        "HDMI-1 connected 1920x1080+0+0 (normal left inverted right x axis y axis)\n"
        "DP-1 connected primary 2560x1440+1920+0 (normal left inverted right x axis y axis)\n";

    const WorkArea wa = parse_xrandr_work_area(xrandr);
    EXPECT_EQ(wa.x, 1920);
    EXPECT_EQ(wa.y, 0);
    EXPECT_EQ(wa.width, 2560);
    EXPECT_EQ(wa.height, 1440);
}

TEST(PcControlLinuxBackendTest, RejectsUnsafeWindowIdAndBuildsCommandsForX11HyprlandSway) {
    EXPECT_TRUE(is_safe_linux_window_id("0x04000003"));
    EXPECT_TRUE(is_safe_linux_window_id("4242"));
    EXPECT_FALSE(is_safe_linux_window_id("0x123; rm -rf /"));
    EXPECT_FALSE(is_safe_linux_window_id("$(whoami)"));
    EXPECT_FALSE(is_safe_linux_window_id(""));

    EXPECT_TRUE(build_linux_window_action_cmds(LinuxWmBackend::X11, "focus", "0x123; id").empty());

    const WindowRect rect{"0x04000003", 10, 20, 800, 600};
    const auto x11_mv = build_linux_window_action_cmds(LinuxWmBackend::X11, "move_resize", "0x04000003", &rect);
    ASSERT_EQ(x11_mv.size(), 2u);
    EXPECT_NE(x11_mv[1].find("wmctrl -ir 0x04000003 -e 0,10,20,800,600"), std::string::npos);

    const auto hypr_focus = build_linux_window_action_cmds(LinuxWmBackend::Hyprland, "focus", "0x55a1b2c3");
    ASSERT_EQ(hypr_focus.size(), 1u);
    EXPECT_EQ(hypr_focus[0], "hyprctl dispatch focuswindow address:0x55a1b2c3");

    const auto sway_close = build_linux_window_action_cmds(LinuxWmBackend::Sway, "close", "4242");
    ASSERT_EQ(sway_close.size(), 1u);
    EXPECT_EQ(sway_close[0], "swaymsg \"[con_id=4242] kill\"");
}

TEST(PcControlLinuxBackendTest, ShellSingleQuoteEscapesQuotesSafely) {
    EXPECT_EQ(shell_single_quote("hello world"), "'hello world'");
    EXPECT_EQ(shell_single_quote("it's safe"), "'it'\\''s safe'");
}

TEST(PcControlLinuxBackendTest, SanitizeUtf8ProducesJsonSafeOutput) {
    const std::string bad = std::string("Merhaba ") + '\xFF' + '\xFE' + " D\xC3\xBCnya" + '\x00' + "!";
    EXPECT_FALSE(is_valid_utf8_text(bad));
    const std::string clean = sanitize_utf8(bad);
    EXPECT_TRUE(is_valid_utf8_text(clean));

    nlohmann::json j = {{"text", clean}};
    EXPECT_NO_THROW({
        const std::string dumped = j.dump();
        EXPECT_FALSE(dumped.empty());
    });
}

TEST(PcControlLinuxBackendTest, ParsesSwayTreeWithNullNameAndNullAppIdFallback) {
    const std::string tree = R"({
        "type": "root",
        "name": "root",
        "nodes": [
            {
                "type": "output",
                "name": "DP-1",
                "nodes": [
                    {
                        "type": "workspace",
                        "name": "1",
                        "nodes": [
                            {
                                "type": "con",
                                "name": null,
                                "nodes": [
                                    {
                                        "id": 777,
                                        "type": "con",
                                        "name": "XTerm Window",
                                        "pid": 8888,
                                        "app_id": null,
                                        "window_properties": {"class": "XTerm"},
                                        "focused": null,
                                        "fullscreen_mode": null,
                                        "rect": {"x": 10, "y": 20, "width": 800, "height": 600},
                                        "nodes": [],
                                        "floating_nodes": []
                                    }
                                ]
                            }
                        ]
                    }
                ]
            }
        ]
    })";

    std::vector<WindowInfo> wins;
    EXPECT_NO_THROW({ wins = parse_sway_tree(tree); });
    ASSERT_EQ(wins.size(), 1u);
    EXPECT_EQ(wins[0].window_id, "777");
    EXPECT_EQ(wins[0].title, "XTerm Window");
    EXPECT_EQ(wins[0].process_name, "XTerm");
    EXPECT_EQ(wins[0].state, "normal");
    EXPECT_FALSE(wins[0].is_focused);
}

TEST(PcControlLinuxBackendTest, ParsesHyprctlClientsWithNullFieldsSafely) {
    const std::string clients = R"([
        {
            "address": "0x55a1b2c3",
            "mapped": null,
            "hidden": null,
            "at": [10, 40],
            "size": [940, 1020],
            "class": null,
            "title": "Untitled",
            "pid": 4412,
            "fullscreen": null,
            "focusHistoryID": null
        },
        {
            "address": "0x55a1b2c4",
            "mapped": true,
            "hidden": false,
            "at": [0, 0],
            "size": [800, 600],
            "class": "app",
            "title": null,
            "pid": 4413,
            "fullscreen": null
        }
    ])";

    std::vector<WindowInfo> wins;
    EXPECT_NO_THROW({ wins = parse_hyprctl_clients(clients); });
    ASSERT_EQ(wins.size(), 1u);
    EXPECT_EQ(wins[0].window_id, "0x55a1b2c3");
    EXPECT_EQ(wins[0].title, "Untitled");
    EXPECT_EQ(wins[0].process_name, "");
    EXPECT_EQ(wins[0].state, "normal");
    EXPECT_FALSE(wins[0].is_focused);
}

TEST(PcControlLinuxBackendTest, StrictWindowIdValidationRejectsMalformedHex) {
    EXPECT_TRUE(is_safe_linux_window_id("0"));
    EXPECT_TRUE(is_safe_linux_window_id("4242"));
    EXPECT_TRUE(is_safe_linux_window_id("0x04000003"));
    EXPECT_TRUE(is_safe_linux_window_id("0XABCDEF09"));

    EXPECT_FALSE(is_safe_linux_window_id("0x"));
    EXPECT_FALSE(is_safe_linux_window_id("0X"));
    EXPECT_FALSE(is_safe_linux_window_id("0xx1"));
    EXPECT_FALSE(is_safe_linux_window_id("1x2"));
    EXPECT_FALSE(is_safe_linux_window_id("x0"));
    EXPECT_FALSE(is_safe_linux_window_id("deadbeef"));
}

TEST(PcControlFilesTest, FullCrudAndUnicodeTurkishPaths) {
    ScopedTempDir root("mass_pc_test_Masaüstü_ğüşiöç");
    const std::string sub_dir = root.utf8() + "/alt_klasör_ŞİĞÜ";
    const std::string file_txt = sub_dir + "/merhaba_dünya.txt";
    const std::string file_bin = sub_dir + "/ikili_veri.bin";
    const std::string file_copy = root.utf8() + "/kopya_ğüşiöç.txt";
    const std::string file_moved = root.utf8() + "/taşınan_ğüşiöç.txt";

    const auto mk = dispatch_action({{"action", "files.mkdir"}, {"params", {{"path", sub_dir}}}});
    EXPECT_FALSE(mk.invalid_request);
    EXPECT_TRUE(mk.ok);

    const auto wr1 = dispatch_action({
        {"action", "files.write"},
        {"params", {{"path", file_txt}, {"content", "Satır 1: ğüşiöç\n"}, {"create_dirs", true}}}
    });
    ASSERT_TRUE(wr1.ok);

    const auto wr2 = dispatch_action({
        {"action", "files.write"},
        {"params", {{"path", file_txt}, {"content", "Satır 2: İŞĞÜ"}, {"append", true}}}
    });
    ASSERT_TRUE(wr2.ok);

    const auto st = dispatch_action({{"action", "files.stat"}, {"params", {{"path", file_txt}}}});
    ASSERT_TRUE(st.ok);
    EXPECT_TRUE(st.data["exists"].get<bool>());
    EXPECT_TRUE(st.data["is_file"].get<bool>());
    EXPECT_FALSE(st.data["is_dir"].get<bool>());
    EXPECT_GT(st.data["size"].get<std::uint64_t>(), 10u);

    const auto rd = dispatch_action({{"action", "files.read"}, {"params", {{"path", file_txt}}}});
    ASSERT_TRUE(rd.ok);
    EXPECT_EQ(rd.data["encoding"], "utf-8");
    EXPECT_EQ(rd.output, "Satır 1: ğüşiöç\nSatır 2: İŞĞÜ");
    EXPECT_FALSE(rd.data["truncated"].get<bool>());

    const auto rd_trunc = dispatch_action({
        {"action", "files.read"},
        {"params", {{"path", file_txt}, {"max_bytes", 5}}}
    });
    ASSERT_TRUE(rd_trunc.ok);
    EXPECT_EQ(rd_trunc.data["bytes_read"].get<std::size_t>(), 5u);
    EXPECT_TRUE(rd_trunc.data["truncated"].get<bool>());

    {
        std::ofstream bfs(utf8_to_path(file_bin), std::ios::binary);
        const char bin_bytes[] = {0x00, 0x01, '\xFE', '\xFF', 0x42};
        bfs.write(bin_bytes, sizeof(bin_bytes));
    }
    const auto rd_bin = dispatch_action({{"action", "files.read"}, {"params", {{"path", file_bin}}}});
    ASSERT_TRUE(rd_bin.ok);
    EXPECT_EQ(rd_bin.data["encoding"], "base64");
    ASSERT_TRUE(rd_bin.data.contains("content_b64"));
    const auto decoded = mass::crypto::base64_decode(rd_bin.data["content_b64"].get<std::string>());
    ASSERT_TRUE(decoded.has_value());
    ASSERT_EQ(decoded->size(), 5u);
    EXPECT_EQ((*decoded)[0], 0x00);
    EXPECT_EQ((*decoded)[4], 0x42);

    const auto ls_top = dispatch_action({{"action", "files.list"}, {"params", {{"path", root.utf8()}, {"recursive", false}}}});
    ASSERT_TRUE(ls_top.ok);
    EXPECT_EQ(ls_top.data["count"].get<std::size_t>(), 1u);

    const auto ls_rec = dispatch_action({{"action", "files.list"}, {"params", {{"path", root.utf8()}, {"recursive", true}}}});
    ASSERT_TRUE(ls_rec.ok);
    EXPECT_EQ(ls_rec.data["count"].get<std::size_t>(), 3u);

    const auto cp1 = dispatch_action({
        {"action", "files.copy"},
        {"params", {{"source", file_txt}, {"destination", file_copy}}}
    });
    ASSERT_TRUE(cp1.ok);

    const auto cp_fail = dispatch_action({
        {"action", "files.copy"},
        {"params", {{"source", file_txt}, {"destination", file_copy}, {"overwrite", false}}}
    });
    EXPECT_FALSE(cp_fail.ok);

    const auto cp_over = dispatch_action({
        {"action", "files.copy"},
        {"params", {{"source", file_txt}, {"destination", file_copy}, {"overwrite", true}}}
    });
    EXPECT_TRUE(cp_over.ok);

    const auto mv = dispatch_action({
        {"action", "files.move"},
        {"params", {{"source", file_copy}, {"destination", file_moved}}}
    });
    ASSERT_TRUE(mv.ok);
    EXPECT_FALSE(fs::exists(utf8_to_path(file_copy)));
    EXPECT_TRUE(fs::exists(utf8_to_path(file_moved)));

    // delete non-recursive fails on non-empty dir; recursive succeeds
    const auto del_nonempty = dispatch_action({
        {"action", "files.delete"},
        {"params", {{"path", sub_dir}, {"recursive", false}}}
    });
    EXPECT_FALSE(del_nonempty.ok);

    const auto del_rec = dispatch_action({
        {"action", "files.delete"},
        {"params", {{"path", sub_dir}, {"recursive", true}}}
    });
    EXPECT_TRUE(del_rec.ok);
    EXPECT_FALSE(fs::exists(utf8_to_path(sub_dir)));

    // root path deletion must be refused
#ifdef _WIN32
    const std::string root_path = "C:\\";
#else
    const std::string root_path = "/";
#endif
    const auto del_root = dispatch_action({
        {"action", "files.delete"},
        {"params", {{"path", root_path}, {"recursive", true}}}
    });
    EXPECT_FALSE(del_root.invalid_request);
    EXPECT_FALSE(del_root.ok);
}

TEST(PcControlFilesTest, MoveWithOverwriteDoesNotDeleteExistingNonEmptyDirectory) {
    ScopedTempDir root("mass_move_dir_guard");
    const std::string src_file = root.utf8() + "/source.txt";
    const std::string dst_dir = root.utf8() + "/target_dir";
    const std::string inner_file = dst_dir + "/keep_me.txt";

    ASSERT_TRUE(dispatch_action({
        {"action", "files.write"},
        {"params", {{"path", src_file}, {"content", "new content"}}}
    }).ok);
    ASSERT_TRUE(dispatch_action({
        {"action", "files.write"},
        {"params", {{"path", inner_file}, {"content", "precious data"}, {"create_dirs", true}}}
    }).ok);

    const auto mv_res = dispatch_action({
        {"action", "files.move"},
        {"params", {{"source", src_file}, {"destination", dst_dir}, {"overwrite", true}}}
    });
    EXPECT_FALSE(mv_res.invalid_request);
    EXPECT_FALSE(mv_res.ok);
    EXPECT_EQ(mv_res.exit_code, 1);

    EXPECT_TRUE(fs::exists(utf8_to_path(src_file)));
    EXPECT_TRUE(fs::is_directory(utf8_to_path(dst_dir)));
    EXPECT_TRUE(fs::exists(utf8_to_path(inner_file)));
    const auto rd_inner = dispatch_action({
        {"action", "files.read"},
        {"params", {{"path", inner_file}}}
    });
    ASSERT_TRUE(rd_inner.ok);
    EXPECT_EQ(rd_inner.output, "precious data");
}

TEST(PcControlFilesTest, IsSameOrDescendantPathEdgeCases) {
    ScopedTempDir root("mass_containment_edge");
    const fs::path d = root.path / "D";
    const fs::path d2 = root.path / "D2";
    const fs::path d_copy = root.path / "D_copy";
    std::error_code ec;
    fs::create_directories(d, ec);
    fs::create_directories(d2, ec);
    fs::create_directories(d_copy, ec);

    EXPECT_TRUE(is_same_or_descendant_path(d, d));
    EXPECT_TRUE(is_same_or_descendant_path(utf8_to_path(path_to_utf8(d) + "/"), utf8_to_path(path_to_utf8(d) + "/sub/")));
    EXPECT_TRUE(is_same_or_descendant_path(d, d / "sub" / "deep"));
    EXPECT_TRUE(is_same_or_descendant_path(d, d / "a" / ".." / "sub"));

    EXPECT_FALSE(is_same_or_descendant_path(d, d / ".." / "D_other"));
    EXPECT_FALSE(is_same_or_descendant_path(d, d2));
    EXPECT_FALSE(is_same_or_descendant_path(d, d_copy / "sub"));
    EXPECT_FALSE(is_same_or_descendant_path(fs::path{}, d));
    EXPECT_FALSE(is_same_or_descendant_path(d, fs::path{}));

#ifdef _WIN32
    EXPECT_TRUE(is_same_or_descendant_path(
        fs::path(L"C:\\Temp\\D"),
        fs::path(L"c:\\temp\\d\\sub")));
    const std::string d_utf8 = path_to_utf8(d);
    std::string upper_d_utf8 = d_utf8;
    for (char& c : upper_d_utf8) {
        if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
    }
    EXPECT_TRUE(is_same_or_descendant_path(d, utf8_to_path(upper_d_utf8 + "\\nested")));
#endif
}

TEST(PcControlFilesTest, RejectsMoveAndCopyIntoSelfOrDescendantWithoutSideEffects) {
    ScopedTempDir root("mass_self_descendant_guard");
    const std::string dir_d = root.utf8() + "/D";
    const std::string keep_file = dir_d + "/keep.txt";
    const std::string existing_sub = dir_d + "/existing_sub";
    const std::string nonexist_sub = dir_d + "/sub";
    const std::string dir_d2 = root.utf8() + "/D2";
    const std::string d2_sub = dir_d2 + "/sub";

    ASSERT_TRUE(dispatch_action({{"action", "files.mkdir"}, {"params", {{"path", existing_sub}}}}).ok);
    ASSERT_TRUE(dispatch_action({{"action", "files.mkdir"}, {"params", {{"path", dir_d2}}}}).ok);
    ASSERT_TRUE(dispatch_action({
        {"action", "files.write"},
        {"params", {{"path", keep_file}, {"content", "keep"}}}
    }).ok);

    // files.move D -> D/sub (overwrite: false and overwrite: true)
    for (bool ov : {false, true}) {
        const auto mv_sub = dispatch_action({
            {"action", "files.move"},
            {"params", {{"source", dir_d}, {"destination", nonexist_sub}, {"overwrite", ov}}}
        });
        EXPECT_FALSE(mv_sub.invalid_request);
        EXPECT_FALSE(mv_sub.ok);
        EXPECT_FALSE(fs::exists(utf8_to_path(nonexist_sub)));
        EXPECT_TRUE(fs::exists(utf8_to_path(keep_file)));
    }

    // files.move D -> D/existing_sub (overwrite: true) must not delete existing_sub
    const auto mv_exist_sub = dispatch_action({
        {"action", "files.move"},
        {"params", {{"source", dir_d}, {"destination", existing_sub}, {"overwrite", true}}}
    });
    EXPECT_FALSE(mv_exist_sub.ok);
    EXPECT_TRUE(fs::exists(utf8_to_path(existing_sub)));
    EXPECT_TRUE(fs::exists(utf8_to_path(keep_file)));

    // files.move D -> D (overwrite: false fails; overwrite: true is safe no-op)
    const auto mv_self_no = dispatch_action({
        {"action", "files.move"},
        {"params", {{"source", dir_d}, {"destination", dir_d}, {"overwrite", false}}}
    });
    EXPECT_FALSE(mv_self_no.ok);
    EXPECT_TRUE(fs::exists(utf8_to_path(keep_file)));

    const auto mv_self_yes = dispatch_action({
        {"action", "files.move"},
        {"params", {{"source", dir_d}, {"destination", dir_d}, {"overwrite", true}}}
    });
    EXPECT_TRUE(mv_self_yes.ok);
    EXPECT_TRUE(fs::exists(utf8_to_path(keep_file)));

    // files.copy D -> D/sub (overwrite: false and overwrite: true)
    for (bool ov : {false, true}) {
        const auto cp_sub = dispatch_action({
            {"action", "files.copy"},
            {"params", {{"source", dir_d}, {"destination", nonexist_sub}, {"overwrite", ov}}}
        });
        EXPECT_FALSE(cp_sub.invalid_request);
        EXPECT_FALSE(cp_sub.ok);
        EXPECT_FALSE(fs::exists(utf8_to_path(nonexist_sub)));
        EXPECT_TRUE(fs::exists(utf8_to_path(keep_file)));
    }

    // files.copy file -> same file (overwrite: true) rejected with content intact
    const auto cp_self_file = dispatch_action({
        {"action", "files.copy"},
        {"params", {{"source", keep_file}, {"destination", keep_file}, {"overwrite", true}}}
    });
    EXPECT_FALSE(cp_self_file.ok);
    const auto rd_keep = dispatch_action({{"action", "files.read"}, {"params", {{"path", keep_file}}}});
    ASSERT_TRUE(rd_keep.ok);
    EXPECT_EQ(rd_keep.output, "keep");

    // files.copy file -> existing directory (overwrite: true) rejected without writing dst/filename
    const auto cp_file_over_dir = dispatch_action({
        {"action", "files.copy"},
        {"params", {{"source", keep_file}, {"destination", dir_d}, {"overwrite", true}}}
    });
    EXPECT_FALSE(cp_file_over_dir.ok);
    const auto rd_keep2 = dispatch_action({{"action", "files.read"}, {"params", {{"path", keep_file}}}});
    ASSERT_TRUE(rd_keep2.ok);
    EXPECT_EQ(rd_keep2.output, "keep");

    // files.copy sibling D -> D2/sub must succeed (no false positive)
    const auto cp_sibling = dispatch_action({
        {"action", "files.copy"},
        {"params", {{"source", dir_d}, {"destination", d2_sub}}}
    });
    EXPECT_TRUE(cp_sibling.ok) << cp_sibling.error;
    EXPECT_TRUE(fs::exists(utf8_to_path(d2_sub + "/keep.txt")));
}

TEST(PcControlFilesTest, ErrorCodeMessagesAreValidUtf8) {
    ScopedTempDir root("mass_err_utf8");
    const std::string missing_file = root.utf8() + "/nonexistent_dosya_ğüş.txt";
    const std::string missing_dir = root.utf8() + "/nonexistent_klasör_çğıöşü";

    const auto rd = dispatch_action({{"action", "files.read"}, {"params", {{"path", missing_file}}}});
    EXPECT_FALSE(rd.ok);
    EXPECT_FALSE(rd.error.empty());
    EXPECT_TRUE(is_valid_utf8_text(rd.error));
    EXPECT_EQ(rd.error.find("\xEF\xBF\xBD"), std::string::npos);

    const auto ls = dispatch_action({{"action", "files.list"}, {"params", {{"path", missing_dir}}}});
    EXPECT_FALSE(ls.ok);
    EXPECT_FALSE(ls.error.empty());
    EXPECT_TRUE(is_valid_utf8_text(ls.error));
    EXPECT_EQ(ls.error.find("\xEF\xBF\xBD"), std::string::npos);
}

TEST(PcControlProcessTest, ListLaunchAndKillHeadlessProcess) {
    const auto ls = dispatch_action({{"action", "process.list"}, {"params", nlohmann::json::object()}});
    ASSERT_FALSE(ls.invalid_request);
    ASSERT_TRUE(ls.ok);
    ASSERT_TRUE(ls.data.contains("processes"));
    EXPECT_GT(ls.data["processes"].size(), 0u);

#ifdef _WIN32
    const nlohmann::json launch_req = {
        {"action", "process.launch"},
        {"params", {
            {"command", "ping.exe"},
            {"args", {"-n", "30", "127.0.0.1"}}
        }}
    };
#else
    const nlohmann::json launch_req = {
        {"action", "process.launch"},
        {"params", {
            {"command", "sleep"},
            {"args", {"30"}}
        }}
    };
#endif

    const auto launched = dispatch_action(launch_req);
    ASSERT_FALSE(launched.invalid_request);
    ASSERT_TRUE(launched.ok) << launched.error;
    ASSERT_TRUE(launched.data.contains("pid"));
    const std::uint64_t child_pid = launched.data["pid"].get<std::uint64_t>();
    EXPECT_GT(child_pid, 0u);

    const auto killed = dispatch_action({
        {"action", "process.kill"},
        {"params", {{"pid", child_pid}, {"force", true}}}
    });
    EXPECT_FALSE(killed.invalid_request);
    EXPECT_TRUE(killed.ok) << killed.error;

    // Self-PID kill must be refused
#ifdef _WIN32
    const std::uint64_t self_pid = static_cast<std::uint64_t>(GetCurrentProcessId());
#else
    const std::uint64_t self_pid = static_cast<std::uint64_t>(getpid());
#endif
    const auto self_kill = dispatch_action({
        {"action", "process.kill"},
        {"params", {{"pid", self_pid}, {"force", true}}}
    });
    EXPECT_FALSE(self_kill.ok);

    // 64-bit-to-32-bit PID truncation / negative pid_t / self-PID bypass guards
    const auto kill_ffffffff = dispatch_action({
        {"action", "process.kill"},
        {"params", {{"pid", 4294967295ULL}, {"force", true}}}
    });
    EXPECT_FALSE(kill_ffffffff.ok);
#ifndef _WIN32
    EXPECT_TRUE(kill_ffffffff.invalid_request);
#endif

    const std::uint64_t wrapped_self = (1ULL << 32) + self_pid;
    const auto kill_wrapped_self = dispatch_action({
        {"action", "process.kill"},
        {"params", {{"pid", wrapped_self}, {"force", true}}}
    });
    EXPECT_TRUE(kill_wrapped_self.invalid_request);
    EXPECT_FALSE(kill_wrapped_self.ok);
}

TEST(PcControlShellTest, ExecutesSuccessNonZeroCwdTimeoutAndLargeOutput) {
    ScopedTempDir tmp("mass_shell_Masaüstü_ğüş");

    const auto ok_res = dispatch_action({
        {"action", "shell.exec"},
        {"params", {{"command", "echo hello_mass_shell"}, {"cwd", tmp.utf8()}, {"timeout_sec", 10}}}
    });
    ASSERT_FALSE(ok_res.invalid_request);
    ASSERT_TRUE(ok_res.ok) << ok_res.error;
    EXPECT_EQ(ok_res.exit_code, 0);
    EXPECT_FALSE(ok_res.data["timed_out"].get<bool>());
    EXPECT_NE(ok_res.data["stdout"].get<std::string>().find("hello_mass_shell"), std::string::npos);

#ifdef _WIN32
    const std::string nz_cmd = "echo err_line 1>&2 & exit 42";
#else
    const std::string nz_cmd = "echo err_line 1>&2; exit 42";
#endif
    const auto nz_res = dispatch_action({
        {"action", "shell.exec"},
        {"params", {{"command", nz_cmd}}}
    });
    ASSERT_FALSE(nz_res.invalid_request);
    EXPECT_FALSE(nz_res.ok);
    EXPECT_EQ(nz_res.exit_code, 42);
    EXPECT_FALSE(nz_res.data["timed_out"].get<bool>());
    EXPECT_NE(nz_res.data["stderr"].get<std::string>().find("err_line"), std::string::npos);

#ifdef _WIN32
    const std::string sleep_cmd = "ping -n 15 127.0.0.1 >nul";
#else
    const std::string sleep_cmd = "sleep 15";
#endif
    const auto t0 = std::chrono::steady_clock::now();
    const auto to_res = dispatch_action({
        {"action", "shell.exec"},
        {"params", {{"command", sleep_cmd}, {"timeout_sec", 1}}}
    });
    const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0).count();
    ASSERT_FALSE(to_res.invalid_request);
    EXPECT_FALSE(to_res.ok);
    EXPECT_TRUE(to_res.data["timed_out"].get<bool>());
    EXPECT_LT(elapsed_ms, 8000);

    // Large output (>64KB) without pipe deadlock
#ifdef _WIN32
    const std::string big_cmd = "powershell -NoProfile -Command \"'A' * 80000\"";
#else
    const std::string big_cmd = "python3 -c \"print('A' * 80000)\" || printf '%80000s' | tr ' ' 'A'";
#endif
    const auto big_res = dispatch_action({
        {"action", "shell.exec"},
        {"params", {{"command", big_cmd}, {"timeout_sec", 15}}}
    });
    ASSERT_FALSE(big_res.invalid_request);
    ASSERT_TRUE(big_res.ok) << big_res.error;
    EXPECT_GE(big_res.data["stdout"].get<std::string>().size(), 80000u);
}

TEST(PcControlShellTest, ExecutesMultiLineCommandsCompletely) {
    const auto ml_res = dispatch_action({
        {"action", "shell.exec"},
        {"params", {{"command", "echo LINE_ONE\necho LINE_TWO"}, {"timeout_sec", 10}}}
    });
    ASSERT_FALSE(ml_res.invalid_request);
    ASSERT_TRUE(ml_res.ok) << ml_res.error;
    EXPECT_EQ(ml_res.exit_code, 0);
    const std::string out = ml_res.data["stdout"].get<std::string>();
    EXPECT_NE(out.find("LINE_ONE"), std::string::npos);
    EXPECT_NE(out.find("LINE_TWO"), std::string::npos);
}

TEST(PcControlShellTest, SingleLineTurkishUtf8AndSpecialOperators) {
    const auto echo_tr = dispatch_action({
        {"action", "shell.exec"},
        {"params", {{"command", "echo Masaüstü_çğıöşüÇĞİÖŞÜ"}, {"timeout_sec", 10}}}
    });
    ASSERT_FALSE(echo_tr.invalid_request);
    ASSERT_TRUE(echo_tr.ok) << echo_tr.error;
    EXPECT_EQ(echo_tr.exit_code, 0);
    const std::string echo_out = echo_tr.data["stdout"].get<std::string>();
    EXPECT_NE(echo_out.find("Masaüstü_çğıöşüÇĞİÖŞÜ"), std::string::npos) << echo_out;
    EXPECT_EQ(echo_out.find("\xEF\xBF\xBD"), std::string::npos) << echo_out;

    ScopedTempDir tmp("mass_shell_turkish_Masaüstü_ğüş");
    const std::string tr_filename = "dosya_şüğçöı_ŞÜĞÇÖİ.txt";
    ASSERT_TRUE(dispatch_action({
        {"action", "files.write"},
        {"params", {{"path", tmp.utf8() + "/" + tr_filename}, {"content", "ok"}}}
    }).ok);

#ifdef _WIN32
    const std::string list_cmd = "dir /b";
#else
    const std::string list_cmd = "ls -1";
#endif
    const auto list_res = dispatch_action({
        {"action", "shell.exec"},
        {"params", {{"command", list_cmd}, {"cwd", tmp.utf8()}, {"timeout_sec", 10}}}
    });
    ASSERT_FALSE(list_res.invalid_request);
    ASSERT_TRUE(list_res.ok) << list_res.error;
    EXPECT_EQ(list_res.exit_code, 0);
    const std::string list_out = list_res.data["stdout"].get<std::string>();
    EXPECT_NE(list_out.find(tr_filename), std::string::npos) << list_out;
    EXPECT_EQ(list_out.find("\xEF\xBF\xBD"), std::string::npos) << list_out;

    const auto amp_res = dispatch_action({
        {"action", "shell.exec"},
        {"params", {{"command", "echo \"a & b\""}, {"timeout_sec", 10}}}
    });
    ASSERT_FALSE(amp_res.invalid_request);
    ASSERT_TRUE(amp_res.ok) << amp_res.error;
    EXPECT_EQ(amp_res.exit_code, 0);
    EXPECT_NE(amp_res.data["stdout"].get<std::string>().find("a & b"), std::string::npos);

#ifdef _WIN32
    const std::string exit_cmd = "exit /b 7";
#else
    const std::string exit_cmd = "exit 7";
#endif
    const auto exit_res = dispatch_action({
        {"action", "shell.exec"},
        {"params", {{"command", exit_cmd}, {"timeout_sec", 10}}}
    });
    ASSERT_FALSE(exit_res.invalid_request);
    EXPECT_FALSE(exit_res.ok);
    EXPECT_EQ(exit_res.exit_code, 7);

#ifdef _WIN32
    // Verify no leftover mass_shell_<pid>_*.cmd files in %TEMP%
    std::error_code tmp_ec;
    const fs::path temp_dir = fs::temp_directory_path(tmp_ec);
    if (!tmp_ec && !temp_dir.empty()) {
        const std::string prefix = "mass_shell_" + std::to_string(GetCurrentProcessId()) + "_";
        for (const auto& entry : fs::directory_iterator(temp_dir, tmp_ec)) {
            const std::string fname = path_to_utf8(entry.path().filename());
            EXPECT_EQ(fname.rfind(prefix, 0), std::string::npos) << "Leftover temp script: " << fname;
        }
    }
#endif
}

TEST(PcControlDispatchValidationTest, ValidatesContractAndInvalidRequestsReturn400) {
    EXPECT_TRUE(dispatch_action(nlohmann::json::array()).invalid_request);
    EXPECT_TRUE(dispatch_action(nlohmann::json::object()).invalid_request);
    EXPECT_TRUE(dispatch_action({{"action", ""}}).invalid_request);
    EXPECT_TRUE(dispatch_action({{"action", "windows.list"}, {"params", "bad"}}).invalid_request);
    EXPECT_TRUE(dispatch_action({{"action", "unknown.op"}}).invalid_request);

    EXPECT_TRUE(dispatch_action({{"action", "windows.sort"}, {"params", {{"mode", "spiral"}}}}).invalid_request);
    EXPECT_TRUE(dispatch_action({{"action", "windows.focus"}, {"params", nlohmann::json::object()}}).invalid_request);
    EXPECT_TRUE(dispatch_action({{"action", "files.read"}, {"params", nlohmann::json::object()}}).invalid_request);
    EXPECT_TRUE(dispatch_action({{"action", "files.write"}, {"params", {{"path", "a.txt"}}}}).invalid_request);
    EXPECT_TRUE(dispatch_action({{"action", "files.move"}, {"params", {{"source", "a"}}}}).invalid_request);
    EXPECT_TRUE(dispatch_action({{"action", "process.launch"}, {"params", nlohmann::json::object()}}).invalid_request);
    EXPECT_TRUE(dispatch_action({{"action", "process.kill"}, {"params", nlohmann::json::object()}}).invalid_request);
    EXPECT_TRUE(dispatch_action({{"action", "shell.exec"}, {"params", {{"command", "echo 1"}, {"timeout_sec", 0}}}}).invalid_request);

    const auto err_res = dispatch_action({{"action", "unknown.op"}});
    const auto j = action_result_to_json(err_res);
    EXPECT_TRUE(j.contains("ok"));
    EXPECT_TRUE(j.contains("exit_code"));
    EXPECT_TRUE(j.contains("action"));
    EXPECT_TRUE(j.contains("platform"));
    EXPECT_TRUE(j.contains("summary"));
    EXPECT_TRUE(j.contains("output"));
    EXPECT_TRUE(j.contains("error"));
    EXPECT_TRUE(j.contains("data"));
    EXPECT_FALSE(j["ok"].get<bool>());

    // Safe read-only windows.list smoke test (does NOT move or close any user desktop window)
    const auto wlist = dispatch_action({{"action", "windows.list"}});
    EXPECT_FALSE(wlist.invalid_request);
    EXPECT_EQ(wlist.platform, current_platform_name());
    EXPECT_TRUE(wlist.ok);
    ASSERT_TRUE(wlist.data.contains("windows"));
    EXPECT_TRUE(wlist.data["windows"].is_array());
}

TEST(PcControlDispatchValidationTest, ActionResultToJsonSanitizesInvalidUtf8InActionAndNestedData) {
    ActionResult res;
    res.ok = false;
    res.exit_code = 1;
    res.action = std::string("bad_") + '\xFF' + '\xFE' + "_act";
    res.platform = std::string("win_") + '\xFF';
    res.summary = std::string("sum_") + '\xFE';
    res.output = std::string("out_") + '\x80';
    res.error = std::string("err_") + '\xC0';
    res.data = {
        {"path", std::string("/tmp/raw_") + '\xFF' + '\xFE'},
        {"nested", {
            {"items", {
                std::string("item_") + '\xFF',
                {{"deep", std::string("deep_") + '\xFE'}}
            }}
        }}
    };

    nlohmann::json j;
    EXPECT_NO_THROW({
        j = action_result_to_json(res);
        const std::string dumped = j.dump();
        EXPECT_FALSE(dumped.empty());
    });
    EXPECT_TRUE(is_valid_utf8_text(j["action"].get<std::string>()));
    EXPECT_TRUE(is_valid_utf8_text(j["data"]["path"].get<std::string>()));
    EXPECT_TRUE(is_valid_utf8_text(j["data"]["nested"]["items"][0].get<std::string>()));
    EXPECT_TRUE(is_valid_utf8_text(j["data"]["nested"]["items"][1]["deep"].get<std::string>()));

    const auto unknown_bad = dispatch_action({{"action", std::string("op_") + '\xFF' + '\xFE'}});
    EXPECT_TRUE(unknown_bad.invalid_request);
    EXPECT_NO_THROW({
        const std::string dumped = action_result_to_json(unknown_bad).dump();
        EXPECT_FALSE(dumped.empty());
    });
}

TEST(PcControlV4ExtensionsTest, FilesRootsPowerValidationAndMonitors) {
    const auto roots_res = dispatch_action({{"action", "files.roots"}});
    ASSERT_FALSE(roots_res.invalid_request);
    ASSERT_TRUE(roots_res.ok);
    ASSERT_TRUE(roots_res.data.contains("roots"));
    EXPECT_TRUE(roots_res.data["roots"].is_array());
    EXPECT_GE(roots_res.data["roots"].size(), 1u);

    const auto bad_power = dispatch_action({{"action", "power.control"}, {"params", {{"mode", "explode"}}}});
    EXPECT_TRUE(bad_power.invalid_request);
    EXPECT_FALSE(bad_power.ok);

    const auto bad_clip = dispatch_action({{"action", "clipboard.set"}, {"params", {{"text", 42}}}});
    EXPECT_TRUE(bad_clip.invalid_request);
    EXPECT_FALSE(bad_clip.ok);
}

TEST(PcControlV41HardeningTest, PathGuardBlocksProtectedFilesAndEnforcesAllowedRoots) {
    const auto root_dir = std::filesystem::temp_directory_path() / "mass_path_guard_test";
    const auto outside_dir = std::filesystem::temp_directory_path() / "mass_path_guard_outside";
    std::error_code ec;
    std::filesystem::remove_all(root_dir, ec);
    std::filesystem::remove_all(outside_dir, ec);
    std::filesystem::create_directories(root_dir, ec);
    std::filesystem::create_directories(outside_dir, ec);

    // Protected filenames must be blocked for write/delete even without allowed_roots
    mass::node::set_allowed_roots({});
    EXPECT_FALSE(mass::node::is_path_allowed(root_dir / "ca.key", true));
    EXPECT_FALSE(mass::node::is_path_allowed(root_dir / "license.mass", true));
    EXPECT_FALSE(mass::node::is_path_allowed(root_dir / "master.key", true));
    EXPECT_TRUE(mass::node::is_path_allowed(root_dir / "notes.txt", true));

    // When allowed_roots is configured, only descendants (no .. escape) pass
    mass::node::set_allowed_roots({root_dir.string()});
    EXPECT_TRUE(mass::node::is_path_allowed(root_dir / "sub" / "ok.txt", true));
    EXPECT_FALSE(mass::node::is_path_allowed(outside_dir / "nope.txt", false));
    EXPECT_FALSE(mass::node::is_path_allowed(root_dir / ".." / "mass_path_guard_outside" / "nope.txt", true));

    const auto blocked_write = dispatch_action({
        {"action", "files.write"},
        {"params", {{"path", (outside_dir / "x.txt").string()}, {"content", "blocked"}}}
    });
    EXPECT_FALSE(blocked_write.ok);

    mass::node::set_allowed_roots({});
    std::filesystem::remove_all(root_dir, ec);
    std::filesystem::remove_all(outside_dir, ec);
}

TEST(PcControlV41HardeningTest, FilesRootsRespectAllowedRootsAndFilesWriteCreatesDirsByDefault) {
    const auto root_dir = std::filesystem::temp_directory_path() / "mass_allowed_roots_test";
    std::error_code ec;
    std::filesystem::remove_all(root_dir, ec);
    std::filesystem::create_directories(root_dir, ec);

    mass::node::set_allowed_roots({path_to_utf8(root_dir)});
    const auto roots_res = dispatch_action({{"action", "files.roots"}});
    ASSERT_TRUE(roots_res.ok);
    ASSERT_TRUE(roots_res.data.contains("roots"));
    const auto& r_arr = roots_res.data["roots"];
    ASSERT_GE(r_arr.size(), 1u);
    for (const auto& item : r_arr) {
        EXPECT_TRUE(mass::node::is_path_allowed(mass::node::utf8_to_path(item.value("path", "")), false));
    }

    // files.write creates parent directories automatically unless create_dirs=false
    const auto nested_file = root_dir / "nested" / "sub" / "hello.txt";
    const auto w_res = dispatch_action({
        {"action", "files.write"},
        {"params", {{"path", path_to_utf8(nested_file)}, {"content", "merhaba"}}}
    });
    ASSERT_TRUE(w_res.ok);
    EXPECT_TRUE(std::filesystem::exists(nested_file));

    mass::node::set_allowed_roots({});
    std::filesystem::remove_all(root_dir, ec);
}

TEST(PcControlExpandedSsaToolsTest, SnapWindowRectPresetsAndValidation) {
    const WorkArea wa{10, 20, 1900, 1040};
    WindowRect r{};

    ASSERT_TRUE(mass::node::compute_snap_window_rect(wa, "left_half", 800, 600, r));
    EXPECT_EQ(r.x, 10);
    EXPECT_EQ(r.y, 20);
    EXPECT_EQ(r.width, 950);
    EXPECT_EQ(r.height, 1040);

    ASSERT_TRUE(mass::node::compute_snap_window_rect(wa, "right_half", 800, 600, r));
    EXPECT_EQ(r.x, 960);
    EXPECT_EQ(r.y, 20);
    EXPECT_EQ(r.width, 950);
    EXPECT_EQ(r.height, 1040);

    ASSERT_TRUE(mass::node::compute_snap_window_rect(wa, "bottom_right", 800, 600, r));
    EXPECT_EQ(r.x, 960);
    EXPECT_EQ(r.y, 540);
    EXPECT_EQ(r.width, 950);
    EXPECT_EQ(r.height, 520);

    ASSERT_TRUE(mass::node::compute_snap_window_rect(wa, "center", 800, 600, r));
    EXPECT_EQ(r.width, 800);
    EXPECT_EQ(r.height, 600);
    EXPECT_EQ(r.x, 10 + (1900 - 800) / 2);
    EXPECT_EQ(r.y, 20 + (1040 - 600) / 2);

    ASSERT_TRUE(mass::node::compute_snap_window_rect(wa, "fullscreen_workarea", 800, 600, r));
    EXPECT_EQ(r.x, 10);
    EXPECT_EQ(r.y, 20);
    EXPECT_EQ(r.width, 1900);
    EXPECT_EQ(r.height, 1040);

    EXPECT_FALSE(mass::node::compute_snap_window_rect(wa, "diagonal_quarter", 800, 600, r));

    const auto bad_snap = dispatch_action({
        {"action", "windows.move_resize"},
        {"params", {{"title", "Notepad"}, {"snap", "invalid_zone"}}}
    });
    EXPECT_TRUE(bad_snap.invalid_request);

    const auto missing_geom = dispatch_action({
        {"action", "windows.move_resize"},
        {"params", {{"title", "Notepad"}}}
    });
    EXPECT_TRUE(missing_geom.invalid_request);
}

TEST(PcControlExpandedSsaToolsTest, UpgradedFileToolsSearchEditHashTailAndMetadata) {
    mass::node::set_allowed_roots({});
    const auto base = std::filesystem::temp_directory_path() / "mass_expanded_file_tools_test";
    std::error_code ec;
    std::filesystem::remove_all(base, ec);
    std::filesystem::create_directories(base / "logs", ec);

    const auto cfg_path = base / "app.conf";
    const auto log_path = base / "logs" / "server.log";
    const auto bin_path = base / "payload.bin";

    const auto w_cfg = dispatch_action({
        {"action", "files.write"},
        {"params", {{"path", path_to_utf8(cfg_path)}, {"content", "host=127.0.0.1\nport=8080\nport=8080\nmode=dev\n"}}}
    });
    ASSERT_TRUE(w_cfg.ok);
    EXPECT_TRUE(w_cfg.data.value("created_new", false));
    EXPECT_EQ(w_cfg.data.value("sha256", "").size(), 64u);

    const auto w_bin = dispatch_action({
        {"action", "files.write"},
        {"params", {{"path", path_to_utf8(bin_path)}, {"content", "TUFTUw=="}, {"encoding", "base64"}}}
    });
    ASSERT_TRUE(w_bin.ok);
    EXPECT_EQ(w_bin.data.value("bytes_written", 0u), 4u);

    std::string log_body;
    for (int i = 1; i <= 12; ++i) {
        log_body += "line-" + std::to_string(i) + (i == 9 ? " [CRITICAL_TOKEN_42]" : " [INFO]") + "\n";
    }
    ASSERT_TRUE(dispatch_action({
        {"action", "files.write"},
        {"params", {{"path", path_to_utf8(log_path)}, {"content", log_body}}}
    }).ok);

    const auto r_raw = dispatch_action({
        {"action", "files.read"},
        {"params", {{"path", path_to_utf8(bin_path)}}}
    });
    ASSERT_TRUE(r_raw.ok);
    EXPECT_EQ(r_raw.output, "MASS");

    const auto r_slice = dispatch_action({
        {"action", "files.read"},
        {"params", {{"path", path_to_utf8(log_path)}, {"start_line", 8}, {"end_line", 10}, {"with_line_numbers", true}}}
    });
    ASSERT_TRUE(r_slice.ok);
    EXPECT_NE(r_slice.output.find("9: line-9 [CRITICAL_TOKEN_42]"), std::string::npos);
    EXPECT_EQ(r_slice.output.find("1: line-1"), std::string::npos);
    EXPECT_EQ(r_slice.data.value("line_count", 0u), 12u);

    const auto edit_mismatch = dispatch_action({
        {"action", "files.edit"},
        {"params", {{"path", path_to_utf8(cfg_path)}, {"find", "port=8080"}, {"replace", "port=9090"}, {"expected_occurrences", 1}}}
    });
    EXPECT_FALSE(edit_mismatch.ok);

    const auto edit_ok = dispatch_action({
        {"action", "files.edit"},
        {"params", {{"path", path_to_utf8(cfg_path)}, {"find", "port=8080"}, {"replace", "port=9443"}, {"replace_all", true}, {"expected_occurrences", 2}}}
    });
    ASSERT_TRUE(edit_ok.ok);
    EXPECT_EQ(edit_ok.data.value("replacements_made", 0u), 2u);

    const auto r_after = dispatch_action({{"action", "files.read"}, {"params", {{"path", path_to_utf8(cfg_path)}}}});
    EXPECT_NE(r_after.output.find("port=9443"), std::string::npos);
    EXPECT_EQ(r_after.output.find("port=8080"), std::string::npos);

    const auto prot_edit = dispatch_action({
        {"action", "files.edit"},
        {"params", {{"path", path_to_utf8(base / "ca.key")}, {"find", "a"}, {"replace", "b"}}}
    });
    EXPECT_FALSE(prot_edit.ok);

    const std::string expected_sha = edit_ok.data.value("sha256", "");
    const auto h_ok = dispatch_action({
        {"action", "files.hash"},
        {"params", {{"path", path_to_utf8(cfg_path)}, {"expected_sha256", expected_sha}}}
    });
    ASSERT_TRUE(h_ok.ok);
    EXPECT_TRUE(h_ok.data.value("verified", false));

    const auto h_bad = dispatch_action({
        {"action", "files.hash"},
        {"params", {{"path", path_to_utf8(cfg_path)}, {"expected_sha256", std::string(64, '0')}}}
    });
    EXPECT_FALSE(h_bad.ok);
    EXPECT_FALSE(h_bad.data.value("verified", true));

    const auto t_last = dispatch_action({
        {"action", "files.tail"},
        {"params", {{"path", path_to_utf8(log_path)}, {"lines", 3}}}
    });
    ASSERT_TRUE(t_last.ok);
    EXPECT_EQ(t_last.data.value("lines_returned", 0u), 3u);
    EXPECT_NE(t_last.output.find("line-12"), std::string::npos);

    const auto t_filt = dispatch_action({
        {"action", "files.tail"},
        {"params", {{"path", path_to_utf8(log_path)}, {"lines", 5}, {"filter", "CRITICAL_TOKEN_42"}}}
    });
    ASSERT_TRUE(t_filt.ok);
    EXPECT_EQ(t_filt.data.value("lines_returned", 0u), 1u);
    EXPECT_NE(t_filt.output.find("CRITICAL_TOKEN_42"), std::string::npos);

    const auto s_res = dispatch_action({
        {"action", "files.search"},
        {"params", {{"path", path_to_utf8(base)}, {"extensions", {"log"}}, {"content_query", "critical_token_42"}}}
    });
    ASSERT_TRUE(s_res.ok);
    ASSERT_EQ(s_res.data.value("count", 0u), 1u);
    EXPECT_EQ(s_res.data["matches"][0]["line_matches"][0]["line"].get<int>(), 9);

    const auto l_res = dispatch_action({
        {"action", "files.list"},
        {"params", {{"path", path_to_utf8(base)}, {"sort_by", "size"}, {"descending", true}}}
    });
    ASSERT_TRUE(l_res.ok);
    EXPECT_GE(l_res.data.value("total_files", 0u), 2u);
    EXPECT_GT(l_res.data.value("total_bytes", 0ULL), 0ULL);

    const auto st_dir = dispatch_action({{"action", "files.stat"}, {"params", {{"path", path_to_utf8(base)}}}});
    ASSERT_TRUE(st_dir.ok);
    EXPECT_GE(st_dir.data.value("dir_item_count", 0u), 3u);

    std::filesystem::remove_all(base, ec);
}

TEST(PcControlExpandedSsaToolsTest, SystemNetworkDesktopAndSecurityGuards) {
#ifdef _WIN32
    _putenv_s("MASS_TEST_SECRET_TOKEN", "s3cr3t_value");
    _putenv_s("MASS_TEST_PUBLIC_MODE", "production_ready");
#else
    setenv("MASS_TEST_SECRET_TOKEN", "s3cr3t_value", 1);
    setenv("MASS_TEST_PUBLIC_MODE", "production_ready", 1);
#endif
    const auto env_res = dispatch_action({
        {"action", "system.env"},
        {"params", {{"filter", "MASS_TEST_"}}}
    });
    ASSERT_TRUE(env_res.ok);
    ASSERT_TRUE(env_res.data.contains("variables"));
    EXPECT_EQ(env_res.data["variables"].value("MASS_TEST_SECRET_TOKEN", ""), "[REDACTED]");
    EXPECT_EQ(env_res.data["variables"].value("MASS_TEST_PUBLIC_MODE", ""), "production_ready");
    EXPECT_GE(env_res.data.value("redacted_count", 0u), 1u);

    const auto info_res = dispatch_action({{"action", "system.info"}});
    ASSERT_TRUE(info_res.ok);
    EXPECT_FALSE(info_res.data.value("hostname", "").empty());
    EXPECT_GE(info_res.data.value("cpu_logical_cores", 0u), 1u);
    EXPECT_GT(info_res.data.value("ram_total_gb", 0.0), 0.0);

    const auto top_res = dispatch_action({{"action", "system.top"}, {"params", {{"limit", 5}}}});
    ASSERT_TRUE(top_res.ok);
    EXPECT_LE(top_res.data["top_processes"].size(), 5u);
    EXPECT_GE(top_res.data.value("total_processes", 0u), 1u);

    // Verify backward-compatible 3-key schema on process.list when detailed=false
    const auto plist_compat = dispatch_action({{"action", "process.list"}, {"params", {{"limit", 5}}}});
    ASSERT_TRUE(plist_compat.ok);
    ASSERT_FALSE(plist_compat.data["processes"].empty());
    EXPECT_EQ(plist_compat.data["processes"][0].size(), 3u);
    EXPECT_GE(plist_compat.data["process_details"][0].size(), 6u);

    const auto svc_res = dispatch_action({{"action", "system.services"}, {"params", {{"limit", 10}}}});
    EXPECT_FALSE(svc_res.invalid_request);
    EXPECT_TRUE(svc_res.ok);

    const auto net_st = dispatch_action({{"action", "network.status"}});
    EXPECT_TRUE(net_st.ok);
    EXPECT_TRUE(net_st.data.contains("interfaces"));

    const auto net_conn = dispatch_action({
        {"action", "network.connections"},
        {"params", {{"protocol", "tcp"}, {"state", "listen"}, {"limit", 10}}}
    });
    EXPECT_TRUE(net_conn.ok);
    EXPECT_TRUE(net_conn.data.contains("connections"));

    const auto mon_res = dispatch_action({{"action", "desktop.monitors"}});
    ASSERT_TRUE(mon_res.ok);
    EXPECT_GE(mon_res.data.value("count", 0u), 1u);

    // Input validation & injection prevention checks
    EXPECT_TRUE(dispatch_action({
        {"action", "system.open_url"},
        {"params", {{"url", "javascript:alert(1)"}}}
    }).invalid_request);

    EXPECT_TRUE(dispatch_action({
        {"action", "network.ping"},
        {"params", {{"host", "127.0.0.1;whoami"}}}
    }).invalid_request);

    EXPECT_TRUE(dispatch_action({
        {"action", "network.http_check"},
        {"params", {{"url", "file:///etc/passwd"}}}
    }).invalid_request);

    EXPECT_TRUE(dispatch_action({
        {"action", "desktop.input"},
        {"params", {{"type", "key"}}}
    }).invalid_request);
}

TEST(PcControlTest, V5WebJsonAndContextRamGuard) {
    ScopedTempDir tmp("mass_v5_test");
    const fs::path html_file = tmp.path / "sample.html";
    const fs::path json_file = tmp.path / "sample.json";
    {
        std::ofstream hf(html_file, std::ios::binary | std::ios::trunc);
        hf << "<html><head><title>Profff Test</title><script>var bad=1;</script></head>"
              "<body><h1>Baslik</h1><p>Merhaba &amp; Selam</p>"
              "<a href=\"https://example.com\">Link</a></body></html>";
        std::ofstream jf(json_file, std::ios::binary | std::ios::trunc);
        jf << R"({"meta":{"version":"5.0.0","items":[1,2,3]}})";
    }

    const auto hres = dispatch_action({
        {"action", "web.read_html"},
        {"params", {{"source", path_to_utf8(html_file)}}}
    });
    ASSERT_TRUE(hres.ok);
    EXPECT_NE(hres.output.find("Profff Test"), std::string::npos);
    EXPECT_NE(hres.output.find("Baslik"), std::string::npos);
    EXPECT_NE(hres.output.find("Merhaba & Selam"), std::string::npos);
    EXPECT_EQ(hres.output.find("var bad=1"), std::string::npos);

    const auto jres = dispatch_action({
        {"action", "data.read_json"},
        {"params", {{"source", path_to_utf8(json_file)}, {"pointer", "meta.version"}}}
    });
    ASSERT_TRUE(jres.ok);
    EXPECT_NE(jres.output.find("5.0.0"), std::string::npos);

    EXPECT_FALSE(is_screen_watch_running());
    request_screen_watch_stop();
    EXPECT_FALSE(is_screen_watch_running());

    mass::ssa::LlmGenerationConfig cfg;
    cfg.num_ctx = 65536;
    cfg.max_tokens = 4096;
    cfg.temperature = 0.25;
    mass::ssa::set_llm_generation_config(cfg);
    const auto got = mass::ssa::get_llm_generation_config();
    EXPECT_EQ(got.num_ctx, 65536);
    EXPECT_EQ(got.max_tokens, 4096);

    const auto chk = mass::ssa::check_and_clamp_context_window(1000000);
    EXPECT_EQ(chk.requested_ctx, 1000000);
    EXPECT_GE(chk.effective_ctx, 4096);
    EXPECT_LE(chk.effective_ctx, 1000000);
    if (chk.clamped) {
        EXPECT_FALSE(chk.warning.empty());
    }
}
