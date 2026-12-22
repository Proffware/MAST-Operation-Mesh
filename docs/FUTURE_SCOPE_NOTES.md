# Future Scope Notes (Design Only — Not Yet Implemented)

This document captures architectural notes for **P2-10** items intentionally excluded from the current C++20 implementation to keep scope lean and zero-bloat.

## 1. macOS Agent (`mass_node` on Darwin `arm64` / `x86_64`)

### Feasibility
Core networking, TLS 1.3 mTLS, SQLite, OpenSSL 3, `cpp-httplib`, `nlohmann_json`, `node_agent.cpp`, and `rmm.cpp` (`__APPLE__` platform identifier) are already portable C++20.

### Required `#ifdef __APPLE__` Platform Modules
- **Telemetry (`backend/src/node/telemetry.cpp`):** `sysctlbyname` (CPU/RAM/uptime), `host_statistics64` (memory pressure/usage), `statvfs` (disk), and IOKit (`IOAccelerator` / SMC) for Apple Silicon GPU & thermal readouts.
- **Remote Desktop (`backend/src/node/remote_desktop.cpp`):** `ScreenCaptureKit` (`SCStream`, macOS 12.3+) + `CGEventPost` for input injection.
  - *Platform constraint:* Apple TCC requires explicit interactive user consent for **Screen Recording** and **Accessibility** permissions (cannot be granted silently without MDM PPPC profiles).
- **Patch, Software & Services (`backend/src/node/rmm_tools.cpp`):** `softwareupdate -l`, `pkgutil --pkgs` + `/Applications` bundle enumeration, non-root Homebrew invocations, `launchctl` service management, and a `launchd` plist (`/Library/LaunchDaemons/com.proffware.mast-node.plist`).
- **Distribution:** Universal binary (`lipo` arm64 + x86_64) signed with Apple Developer ID and notarized via `notarytool` (or self-built from source for homelabs).

## 2. Delegate / Probe-Based SNMPv3 & Subnet Discovery

### Architecture
Designate an existing enrolled LAN `mass_node` per Site as an explicit **Network Probe Delegate** (flagged in `sites` / `node_tenants`; no new daemon binary required).

### Planned Capabilities
- Rate-limited ICMP/ARP + common TCP port probe (22, 80, 161, 443, 3389, 5900), strictly restricted to **RFC 1918 / RFC 6598 / link-local CIDRs** configured per Site (blocks public-internet scanning abuse).
- **SNMPv3 USM (`authPriv`: HMAC-SHA-256 + AES-128)** implemented via OpenSSL EVP, replacing plaintext SNMPv2c community strings where supported.
- Bounded `GETNEXT` / `GETBULK` MIB walks (`sysDescr`, `sysObjectID`, `ifTable`) persisted into the existing `rmm_network_devices` table.

### Security Guardrails
- Probe target CIDRs explicitly allowlisted by Admin in Site policy; hard cap of `/22` (1,024 hosts) per scan job.
- SNMPv3 auth/priv passphrases encrypted at rest on Master (DPAPI / AES-GCM), transmitted strictly over mTLS to the designated delegate, and never written to logs.
