#include "mass/tunnel_protocol.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

namespace mass::tunnel {
namespace {

constexpr std::array<std::uint8_t, 12> kProxyV2Sig = {
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A
};

inline void write_u16_be(std::uint8_t* dst, std::uint16_t v) {
    dst[0] = static_cast<std::uint8_t>((v >> 8) & 0xFFU);
    dst[1] = static_cast<std::uint8_t>(v & 0xFFU);
}

inline void write_u32_be(std::uint8_t* dst, std::uint32_t v) {
    dst[0] = static_cast<std::uint8_t>((v >> 24) & 0xFFU);
    dst[1] = static_cast<std::uint8_t>((v >> 16) & 0xFFU);
    dst[2] = static_cast<std::uint8_t>((v >> 8) & 0xFFU);
    dst[3] = static_cast<std::uint8_t>(v & 0xFFU);
}

inline std::uint16_t read_u16_be(const std::uint8_t* src) {
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(src[0]) << 8) |
        static_cast<std::uint16_t>(src[1]));
}

inline std::uint32_t read_u32_be(const std::uint8_t* src) {
    return (static_cast<std::uint32_t>(src[0]) << 24) |
           (static_cast<std::uint32_t>(src[1]) << 16) |
           (static_cast<std::uint32_t>(src[2]) << 8) |
           static_cast<std::uint32_t>(src[3]);
}

bool is_valid_channel_type(std::uint8_t raw) {
    return raw >= static_cast<std::uint8_t>(ChannelType::Control) &&
           raw <= static_cast<std::uint8_t>(ChannelType::WindowUpdate);
}

} // namespace

std::size_t max_payload_for_channel(ChannelType ch) {
    switch (ch) {
        case ChannelType::Control:
            return kMaxControlPayloadBytes;
        case ChannelType::WindowUpdate:
            return 4;
        case ChannelType::DesktopMjpeg:
        case ChannelType::ConsolePty:
        case ChannelType::FileStream:
            return kMaxDataPayloadBytes;
    }
    return 0;
}

bool encode_frame_into(const TunnelFrame& frame, std::vector<std::uint8_t>& out, std::string* err) {
    if (frame.version != kFrameVersion) {
        if (err) *err = "Unsupported frame version";
        return false;
    }
    if (!is_valid_channel_type(static_cast<std::uint8_t>(frame.channel_type))) {
        if (err) *err = "Invalid channel_type";
        return false;
    }
    if ((frame.flags & ~kFlagKnownMask) != 0) {
        if (err) *err = "Reserved frame flags set";
        return false;
    }
    const std::size_t limit = max_payload_for_channel(frame.channel_type);
    if (frame.payload.size() > limit) {
        if (err) *err = "Frame payload exceeds channel limit";
        return false;
    }
    if (frame.channel_type == ChannelType::WindowUpdate && frame.payload.size() != 4) {
        if (err) *err = "WindowUpdate frame payload must be exactly 4 bytes";
        return false;
    }

    const std::size_t old_sz = out.size();
    out.resize(old_sz + kFrameHeaderSize + frame.payload.size());
    std::uint8_t* hdr = out.data() + old_sz;
    write_u16_be(hdr + 0, kFrameMagic);
    hdr[2] = frame.version;
    hdr[3] = static_cast<std::uint8_t>(frame.channel_type);
    write_u16_be(hdr + 4, frame.flags);
    write_u32_be(hdr + 6, frame.stream_id);
    write_u32_be(hdr + 10, static_cast<std::uint32_t>(frame.payload.size()));
    write_u16_be(hdr + 14, frame.seq);
    if (!frame.payload.empty()) {
        std::memcpy(hdr + kFrameHeaderSize, frame.payload.data(), frame.payload.size());
    }
    return true;
}

std::vector<std::uint8_t> encode_frame(const TunnelFrame& frame) {
    std::vector<std::uint8_t> buf;
    if (!encode_frame_into(frame, buf, nullptr)) return {};
    return buf;
}

FrameDecodeResult decode_frame(const std::uint8_t* data, std::size_t size) {
    FrameDecodeResult res;
    if (!data || size < kFrameHeaderSize) {
        res.need_more_data = true;
        return res;
    }

    const std::uint16_t magic = read_u16_be(data + 0);
    if (magic != kFrameMagic) {
        res.error = "Invalid frame magic";
        return res;
    }
    const std::uint8_t version = data[2];
    if (version != kFrameVersion) {
        res.error = "Unsupported frame version";
        return res;
    }
    const std::uint8_t ch_raw = data[3];
    if (!is_valid_channel_type(ch_raw)) {
        res.error = "Unknown channel_type";
        return res;
    }
    const std::uint16_t flags = read_u16_be(data + 4);
    if ((flags & ~kFlagKnownMask) != 0) {
        res.error = "Reserved frame flags rejected";
        return res;
    }
    const std::uint32_t stream_id = read_u32_be(data + 6);
    const std::uint32_t payload_len = read_u32_be(data + 10);
    const std::uint16_t seq = read_u16_be(data + 14);

    const auto ch = static_cast<ChannelType>(ch_raw);
    const std::size_t limit = max_payload_for_channel(ch);
    if (static_cast<std::size_t>(payload_len) > limit) {
        res.error = "Frame payload_len exceeds hard limit";
        return res;
    }
    if (ch == ChannelType::WindowUpdate && payload_len != 4) {
        res.error = "WindowUpdate payload_len must be 4";
        return res;
    }
    const std::size_t total_len = kFrameHeaderSize + static_cast<std::size_t>(payload_len);
    if (size < total_len) {
        res.need_more_data = true;
        return res;
    }

    res.ok = true;
    res.consumed_bytes = total_len;
    res.frame.version = version;
    res.frame.channel_type = ch;
    res.frame.flags = flags;
    res.frame.stream_id = stream_id;
    res.frame.seq = seq;
    if (payload_len > 0) {
        res.frame.payload.assign(data + kFrameHeaderSize, data + total_len);
    }
    return res;
}

StreamCreditWindow::StreamCreditWindow(std::size_t initial_credit)
    : max_window_(initial_credit > 0 ? initial_credit : kStreamCreditWindowBytes),
      available_(initial_credit > 0 ? initial_credit : kStreamCreditWindowBytes) {}

bool StreamCreditWindow::consume(std::size_t bytes) {
    if (bytes > available_) return false;
    available_ -= bytes;
    return true;
}

bool StreamCreditWindow::add_credit(std::size_t delta) {
    if (delta == 0) return false;
    if (delta > std::numeric_limits<std::size_t>::max() - available_) return false;
    if (available_ + delta > max_window_) return false;
    available_ += delta;
    return true;
}

ProxyV2Result parse_proxy_v2_header(const std::uint8_t* data, std::size_t size) {
    ProxyV2Result res;
    if (!data || size < 16) {
        res.error = "Buffer too short for PROXY v2 header";
        return res;
    }
    if (std::memcmp(data, kProxyV2Sig.data(), kProxyV2Sig.size()) != 0) {
        res.error = "PROXY v2 signature mismatch";
        return res;
    }
    const std::uint8_t ver_cmd = data[12];
    const std::uint8_t ver = (ver_cmd >> 4) & 0x0FU;
    const std::uint8_t cmd = ver_cmd & 0x0FU;
    if (ver != 2 || (cmd != 0 && cmd != 1)) {
        res.error = "Unsupported PROXY v2 version or command";
        return res;
    }
    const std::uint8_t fam_proto = data[13];
    const std::uint16_t addr_len = read_u16_be(data + 14);
    if (addr_len > 512) {
        res.error = "PROXY v2 address block exceeds safe cap";
        return res;
    }
    const std::size_t total_len = 16 + static_cast<std::size_t>(addr_len);
    if (size < total_len) {
        res.error = "Truncated PROXY v2 address block";
        return res;
    }

    res.header_len = total_len;
    if (cmd == 0) {
        res.ok = true;
        res.is_local = true;
        return res;
    }

    const std::uint8_t fam = (fam_proto >> 4) & 0x0FU;
    if (fam == 1) { // AF_INET
        if (addr_len < 12) {
            res.error = "Truncated PROXY v2 IPv4 addresses";
            return res;
        }
        char sbuf[INET_ADDRSTRLEN]{};
        char dbuf[INET_ADDRSTRLEN]{};
        if (!inet_ntop(AF_INET, data + 16, sbuf, sizeof(sbuf)) ||
            !inet_ntop(AF_INET, data + 20, dbuf, sizeof(dbuf))) {
            res.error = "Failed to format PROXY v2 IPv4";
            return res;
        }
        res.src_ip = sbuf;
        res.dst_ip = dbuf;
        res.src_port = read_u16_be(data + 24);
        res.dst_port = read_u16_be(data + 26);
        res.ok = true;
        return res;
    }
    if (fam == 2) { // AF_INET6
        if (addr_len < 36) {
            res.error = "Truncated PROXY v2 IPv6 addresses";
            return res;
        }
        char sbuf[INET6_ADDRSTRLEN]{};
        char dbuf[INET6_ADDRSTRLEN]{};
        if (!inet_ntop(AF_INET6, data + 16, sbuf, sizeof(sbuf)) ||
            !inet_ntop(AF_INET6, data + 32, dbuf, sizeof(dbuf))) {
            res.error = "Failed to format PROXY v2 IPv6";
            return res;
        }
        res.src_ip = sbuf;
        res.dst_ip = dbuf;
        res.src_port = read_u16_be(data + 48);
        res.dst_port = read_u16_be(data + 50);
        res.ok = true;
        return res;
    }

    res.error = "Unsupported PROXY v2 address family";
    return res;
}

std::vector<std::uint8_t> build_proxy_v2_header_ipv4(
    const std::string& src_ip, std::uint16_t src_port,
    const std::string& dst_ip, std::uint16_t dst_port) {
    in_addr sa{}, da{};
    if (inet_pton(AF_INET, src_ip.c_str(), &sa) != 1 ||
        inet_pton(AF_INET, dst_ip.c_str(), &da) != 1) {
        return {};
    }
    std::vector<std::uint8_t> out(28, 0);
    std::memcpy(out.data(), kProxyV2Sig.data(), kProxyV2Sig.size());
    out[12] = 0x21; // ver=2, cmd=PROXY
    out[13] = 0x11; // AF_INET, STREAM
    write_u16_be(out.data() + 14, 12);
    std::memcpy(out.data() + 16, &sa, 4);
    std::memcpy(out.data() + 20, &da, 4);
    write_u16_be(out.data() + 24, src_port);
    write_u16_be(out.data() + 26, dst_port);
    return out;
}

std::optional<std::string> extract_tls_sni_from_client_hello(const std::uint8_t* data, std::size_t size) {
    if (!data || size < 5 || data[0] != 0x16) return std::nullopt;
    const std::size_t rec_len = read_u16_be(data + 3);
    if (rec_len > 16384 || size < 5 + rec_len) return std::nullopt;

    std::size_t pos = 5;
    const std::size_t end = 5 + rec_len;
    if (pos + 4 > end || data[pos] != 0x01) return std::nullopt; // ClientHello
    const std::size_t hs_len =
        (static_cast<std::size_t>(data[pos + 1]) << 16) |
        (static_cast<std::size_t>(data[pos + 2]) << 8) |
        static_cast<std::size_t>(data[pos + 3]);
    pos += 4;
    if (pos + hs_len > end) return std::nullopt;
    const std::size_t hs_end = pos + hs_len;

    if (pos + 34 > hs_end) return std::nullopt;
    pos += 34;

    if (pos + 1 > hs_end) return std::nullopt;
    const std::size_t sid_len = data[pos++];
    if (pos + sid_len > hs_end) return std::nullopt;
    pos += sid_len;

    if (pos + 2 > hs_end) return std::nullopt;
    const std::size_t cs_len = read_u16_be(data + pos);
    pos += 2;
    if (pos + cs_len > hs_end) return std::nullopt;
    pos += cs_len;

    if (pos + 1 > hs_end) return std::nullopt;
    const std::size_t cm_len = data[pos++];
    if (pos + cm_len > hs_end) return std::nullopt;
    pos += cm_len;

    if (pos + 2 > hs_end) return std::nullopt;
    const std::size_t ext_total = read_u16_be(data + pos);
    pos += 2;
    if (pos + ext_total > hs_end) return std::nullopt;
    const std::size_t ext_end = pos + ext_total;

    while (pos + 4 <= ext_end) {
        const std::uint16_t ext_type = read_u16_be(data + pos);
        const std::uint16_t ext_len = read_u16_be(data + pos + 2);
        pos += 4;
        if (pos + ext_len > ext_end) return std::nullopt;
        if (ext_type == 0x0000) { // server_name
            if (ext_len < 2) return std::nullopt;
            const std::size_t list_len = read_u16_be(data + pos);
            if (2 + list_len > ext_len) return std::nullopt;
            std::size_t p = pos + 2;
            const std::size_t p_end = p + list_len;
            while (p + 3 <= p_end) {
                const std::uint8_t name_type = data[p];
                const std::uint16_t name_len = read_u16_be(data + p + 1);
                p += 3;
                if (p + name_len > p_end) return std::nullopt;
                if (name_type == 0x00 && name_len > 0 && name_len <= 253) {
                    std::string sni(reinterpret_cast<const char*>(data + p), name_len);
                    const bool safe = std::all_of(sni.begin(), sni.end(), [](unsigned char c) {
                        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                               (c >= '0' && c <= '9') || c == '-' || c == '.';
                    });
                    if (safe) return sni;
                    return std::nullopt;
                }
                p += name_len;
            }
            return std::nullopt;
        }
        pos += ext_len;
    }
    return std::nullopt;
}

} // namespace mass::tunnel
