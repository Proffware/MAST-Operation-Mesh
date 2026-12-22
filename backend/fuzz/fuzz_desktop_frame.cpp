#include "mass/remote_desktop.hpp"

#include <cstdint>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, std::size_t size) {
    if (!data || size == 0 || size > 262144) return 0;

    std::vector<uint8_t> buf(data, data + size);
    (void)mass::node::extract_jpeg_frames_from_buffer(buf);

    if (size >= 16) {
        const int w = 1 + (data[0] % 64);
        const int h = 1 + (data[1] % 64);
        const int bpp = (data[2] & 1) ? 4 : 3;
        const std::size_t need = static_cast<std::size_t>(w * h * bpp);
        if (size >= 4 + need) {
            mass::node::DesktopTileDiffEngine eng(16);
            (void)eng.compute_dirty_tiles(data + 4, w, h, bpp);
        }
    }
    return 0;
}
