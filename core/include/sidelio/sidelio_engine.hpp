#pragma once

#include "sidelio/apple_auth.hpp"
#include "sidelio/ota_relay.hpp"
#include "sidelio/types.hpp"
#include "sidelio/vault.hpp"

#include <memory>
#include <string>
#include <vector>

namespace sidelio {

// High-level orchestrator uniting IPA inspection, Free Apple ID & Paid (.p12/.mobilecert) signing,
// Sideloadly++ patching, USB/Wi-Fi/Loopback VPN installation, Local HTTPS OTA, and Zero-Trust Relay!
class SidelioEngine {
public:
    explicit SidelioEngine(const std::string& data_dir = "");
    ~SidelioEngine();

    Vault& vault() { return vault_; }
    const Vault& vault() const { return vault_; }
    OtaRelayServer& local_relay() { return local_relay_; }

    // Discover USB & Wi-Fi iOS devices
    std::vector<DeviceInfo> list_devices(std::string* err = nullptr);

    // Inspect an IPA file (metadata + Apple CgBI icon decoding)
    bool inspect_ipa(const std::string& ipa_path, IPAInfo& out_info, std::string* err = nullptr);

    // Authenticate with Apple ID (SRP-6a + 2FA + Anisette v3)
    AuthStatus login_apple_id(const std::string& apple_id,
                              const std::string& password,
                              const TwoFactorCallback& two_factor_cb,
                              const LogCallback& log = nullptr,
                              std::string* err = nullptr);

    bool has_active_apple_session(const std::string& apple_id) const;
    const AppleAuthSession* get_apple_session(const std::string& apple_id) const;

    // Execute complete sideload pipeline (Inspect -> Provision -> Patch/Inject -> Sign -> Pack -> Install/OTA/Export)
    SideloadResult execute_sideload(const SideloadRequest& req,
                                    const TwoFactorCallback& two_factor_cb = nullptr,
                                    const LogCallback& log = nullptr,
                                    const ProgressCallback& progress = nullptr);

    // List installed apps on a USB/Wi-Fi device or Loopback VPN
    bool list_device_apps(const DeviceInfo& device,
                          std::vector<InstalledAppInfo>& out_apps,
                          const std::string& pairing_file_path = "",
                          std::string* err = nullptr);

    // Uninstall an app from a device
    bool uninstall_device_app(const DeviceInfo& device,
                              const std::string& bundle_id,
                              const std::string& pairing_file_path = "",
                              std::string* err = nullptr);

    // Export .mobiledevicepairing file for Sidelio iOS On-Device Loopback mode
    bool export_pairing_file(const std::string& udid,
                             const std::string& dest_path,
                             std::string* err = nullptr);

private:
    Vault vault_;
    OtaRelayServer local_relay_;
    std::map<std::string, AppleAuthSession> apple_sessions_;
};

} // namespace sidelio
