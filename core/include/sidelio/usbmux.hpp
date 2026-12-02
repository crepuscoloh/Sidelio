#pragma once

#include "sidelio/plist.hpp"
#include "sidelio/types.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace sidelio {

// Cross-platform socket wrapper (WinSock2 / POSIX / iOS)
using SocketHandle = intptr_t;
inline constexpr SocketHandle kInvalidSocket = -1;

struct PairRecord {
    std::string host_id;
    std::string system_buid;
    std::string wifi_mac;
    Bytes device_cert_pem;
    Bytes host_cert_pem;
    Bytes host_key_pem;
    Bytes root_cert_pem;
    Bytes root_key_pem;
    Bytes escrow_bag;
    Bytes raw_plist;

    bool is_valid() const {
        return !host_id.empty() && !host_cert_pem.empty() && !host_key_pem.empty();
    }

    static std::optional<PairRecord> from_plist_bytes(const Bytes& raw, std::string* err = nullptr);
    static std::optional<PairRecord> load_file(const std::string& path, std::string* err = nullptr);
    bool save_file(const std::string& path, std::string* err = nullptr) const;
};

struct UsbmuxDevice {
    uint32_t device_id = 0;
    std::string udid;
    std::string connection_type;  // "USB" or "Network"
    std::string network_address;  // IPv4/IPv6 if Network
    uint32_t product_id = 0;
};

class UsbmuxClient {
public:
    static void ensure_sockets_initialized();
    static void close_socket(SocketHandle fd);
    static bool send_all(SocketHandle fd, const uint8_t* data, size_t len);
    static bool recv_all(SocketHandle fd, uint8_t* data, size_t len, int timeout_ms = 15000);

    // Connect directly to usbmuxd (/var/run/usbmuxd on Linux/macOS, 127.0.0.1:27015 on Windows)
    static SocketHandle connect_usbmuxd(std::string* err = nullptr);

    // Connect directly over TCP (for Wi-Fi or iOS Loopback VPN e.g. 10.7.0.1:62078)
    static SocketHandle connect_tcp(const std::string& host, uint16_t port, int timeout_ms = 5000, std::string* err = nullptr);

    // List all attached USB & Network iOS devices via usbmuxd
    static bool list_devices(std::vector<UsbmuxDevice>& out_devices, std::string* err = nullptr);

    // Read Apple pairing record for a UDID via usbmuxd
    static bool read_pair_record(const std::string& udid, PairRecord& out_record, std::string* err = nullptr);

    // Read SystemBUID from usbmuxd
    static std::string read_buid(std::string* err = nullptr);

    // Open a raw multiplexed TCP tunnel to `device_port` (e.g. 62078 for lockdownd) on `device_id`
    static SocketHandle connect_device_port(uint32_t device_id, uint16_t device_port, std::string* err = nullptr);
};

} // namespace sidelio
