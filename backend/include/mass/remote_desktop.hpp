#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace mass::node {

struct DesktopFrame {
    bool ok = false;
    int width = 0;
    int height = 0;
    std::vector<uint8_t> jpeg_bytes;
    std::string error;
};

struct MonitorInfo {
    int index = 0;
    std::string name;
    int x = 0;
    int y = 0;
    int width = 1920;
    int height = 1080;
    bool primary = true;
};

struct DesktopInputEvent {
    std::string type; // move, click, double_click, right_click, drag_start, drag_move, drag_end, scroll, key, text
    double x_norm = 0.0;
    double y_norm = 0.0;
    int button = 1;
    int delta_y = 0;
    std::string key;
    std::string text;
    int monitor_index = 0;
};

struct DesktopInputResult {
    bool ok = false;
    int mapped_x = 0;
    int mapped_y = 0;
    std::string backend; // "xdotool" | "ydotool" | "wtype"
    std::string error;
};

std::vector<MonitorInfo> list_monitors();
std::pair<int, int> detect_screen_resolution();
std::pair<int, int> map_normalized_coords(double x_norm, double y_norm, int screen_w, int screen_h);
DesktopFrame capture_desktop_jpeg(int quality = 65, int monitor_index = 0);
bool is_h264_stream_available();

void stream_desktop_h264(
    int fps,
    int bitrate_kbps,
    int max_width,
    const std::function<bool(const uint8_t*, std::size_t)>& on_chunk,
    int monitor_index = 0);

void stream_desktop_mjpeg(
    int fps,
    int quality,
    int max_width,
    const std::function<bool(const std::vector<uint8_t>&)>& on_frame,
    int monitor_index = 0);

// Extracts complete JPEG frames (SOI 0xFFD8..EOI 0xFFD9) and erases consumed bytes.
std::vector<std::vector<uint8_t>> extract_jpeg_frames_from_buffer(std::vector<uint8_t>& buffer);

DesktopInputResult inject_desktop_input(const DesktopInputEvent& ev);

} // namespace mass::node
