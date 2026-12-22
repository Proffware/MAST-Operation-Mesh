#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace mass::tunnel {

inline constexpr std::uint16_t kFrameMagic = 0x4D54;
inline constexpr std::uint8_t kFrameVersion = 1;
inline constexpr std::size_t kFrameHeaderSize = 16;

inline constexpr std::size_t kMaxControlPayloadBytes = 64 * 1024;
inline constexpr std::size_t kMaxDataPayloadBytes = 256 * 1024;
inline constexpr std::size_t kStreamCreditWindowBytes = 1024 * 1024; // 1 MB
inline constexpr std::size_t kNodeBufferCapBytes = 4 * 1024 * 1024;    // 4 MB
inline constexpr std::size_t kGlobalBufferCapBytes = 256 * 1024 * 1024; // 256 MB
inline constexpr std::size_t kMaxConcurrentStreamsPerNode = 4;

enum class ChannelType : std::uint8_t {
    Control = 0x01,       // Heartbeat, RPC request/response, CERT_RENEW, CLOSE_CONFLICT, CLOSE_REVOKED
    DesktopMjpeg = 0x02,  // Interactive desktop data stream (Phase 6C)
    ConsolePty = 0x03,    // Interactive console stream (Phase 6C)
    FileStream = 0x04,    // Chunked file transfer stream (Phase 6C)
    WindowUpdate = 0x05   // Credit-based flow control update (4-byte big-endian credit increment)
};

inline constexpr std::uint16_t kFlagNone = 0x0000;
inline constexpr std::uint16_t kFlagStreamOpen = 0x0001;
inline constexpr std::uint16_t kFlagStreamClose = 0x0002;
inline constexpr std::uint16_t kFlagAck = 0x0004;
inline constexpr std::uint16_t kFlagError = 0x0008;
inline constexpr std::uint16_t kFlagKnownMask =
    kFlagStreamOpen | kFlagStreamClose | kFlagAck | kFlagError;

struct TunnelFrame {
    std::uint8_t version = kFrameVersion;
    ChannelType channel_type = ChannelType::Control;
    std::uint16_t flags = kFlagNone;
    std::uint32_t stream_id = 0;
    std::uint16_t seq = 0;
    std::vector<std::uint8_t> payload;
};

struct FrameDecodeResult {
    bool ok = false;
    bool need_more_data = false;
    std::size_t consumed_bytes = 0;
    TunnelFrame frame;
    std::string error;
};

std::size_t max_payload_for_channel(ChannelType ch);
std::vector<std::uint8_t> encode_frame(const TunnelFrame& frame);
bool encode_frame_into(const TunnelFrame& frame, std::vector<std::uint8_t>& out, std::string* err = nullptr);
FrameDecodeResult decode_frame(const std::uint8_t* data, std::size_t size);

class StreamCreditWindow {
public:
    explicit StreamCreditWindow(std::size_t initial_credit = kStreamCreditWindowBytes);

    bool consume(std::size_t bytes);
    bool add_credit(std::size_t delta);
    std::size_t available() const noexcept { return available_; }

private:
    std::size_t max_window_;
    std::size_t available_;
};

struct ProxyV2Result {
    bool ok = false;
    bool is_local = false;
    std::size_t header_len = 0;
    std::string src_ip;
    std::uint16_t src_port = 0;
    std::string dst_ip;
    std::uint16_t dst_port = 0;
    std::string error;
};

ProxyV2Result parse_proxy_v2_header(const std::uint8_t* data, std::size_t size);
std::vector<std::uint8_t> build_proxy_v2_header_ipv4(
    const std::string& src_ip, std::uint16_t src_port,
    const std::string& dst_ip, std::uint16_t dst_port);

std::optional<std::string> extract_tls_sni_from_client_hello(const std::uint8_t* data, std::size_t size);

} // namespace mass::tunnel
