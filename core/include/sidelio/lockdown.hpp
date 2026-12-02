#pragma once

#include "sidelio/plist.hpp"
#include "sidelio/types.hpp"
#include "sidelio/usbmux.hpp"

#include <memory>
#include <string>

namespace sidelio {

// Bidirectional socket stream supporting transparent OpenSSL TLS upgrade
class DeviceStream {
public:
    DeviceStream();
    explicit DeviceStream(SocketHandle fd);
    ~DeviceStream();

    DeviceStream(const DeviceStream&) = delete;
    DeviceStream& operator=(const DeviceStream&) = delete;
    DeviceStream(DeviceStream&& other) noexcept;
    DeviceStream& operator=(DeviceStream&& other) noexcept;

    bool is_open() const { return fd_ != kInvalidSocket; }
    void close();

    bool upgrade_tls(const PairRecord& pair, std::string* err = nullptr);

    bool write_all(const uint8_t* data, size_t len);
    bool read_all(uint8_t* data, size_t len, int timeout_ms = 30000);

    // Apple 4-byte big-endian length-prefixed XML plist framing (lockdownd, instproxy, misagent)
    bool send_plist(const PlistValue& val, std::string* err = nullptr);
    std::optional<PlistValue> recv_plist(int timeout_ms = 30000, std::string* err = nullptr);

private:
    struct TlsState;
    SocketHandle fd_ = kInvalidSocket;
    std::unique_ptr<TlsState> tls_;
};

class LockdownClient {
public:
    LockdownClient() = default;
    ~LockdownClient();

    // Connect via USB/usbmuxd (Desktop Windows/Linux/macOS)
    bool connect_usb(uint32_t mux_device_id, const std::string& udid, std::string* err = nullptr);

    // Connect directly via TCP IP + Pairing File (Wi-Fi OR iOS On-Device Loopback VPN 10.7.0.1:62078!)
    bool connect_network(const std::string& host,
                         const PairRecord& pair_record,
                         uint16_t port = 62078,
                         std::string* err = nullptr);

    bool query_device_info(DeviceInfo& out_info, std::string* err = nullptr);
    bool start_session(std::string* err = nullptr);
    void stop_session();

    // Starts a lockdown service (e.g., "com.apple.afc", "com.apple.mobile.installation_proxy", "com.apple.misagent")
    // and returns an already-connected (and TLS-upgraded if required) DeviceStream!
    std::unique_ptr<DeviceStream> start_service(const std::string& service_name, std::string* err = nullptr);

    const PairRecord& pair_record() const { return pair_record_; }
    bool is_session_active() const { return !session_id_.empty(); }

    // Helper: enumerate all connected USB/Wi-Fi devices with full metadata
    static std::vector<DeviceInfo> discover_devices(std::string* err = nullptr);

    // Helper: export a device's .mobiledevicepairing file for Sidelio iOS On-Device Loopback mode
    static bool export_pairing_file(const std::string& udid, const std::string& output_path, std::string* err = nullptr);

    // Human-readable Apple model name lookup (e.g. "iPhone16,2" -> "iPhone 15 Pro Max")
    static std::string friendly_product_name(const std::string& product_type);

private:
    DeviceStream stream_;
    PairRecord pair_record_;
    uint32_t mux_device_id_ = 0;
    std::string network_host_;
    bool is_network_ = false;
    std::string session_id_;
};

} // namespace sidelio
