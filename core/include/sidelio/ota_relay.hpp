#pragma once

#include "sidelio/types.hpp"

#include <atomic>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>

namespace sidelio {

struct HostedOtaPackage {
    std::string token;
    std::string ipa_path;
    std::string bundle_id;
    std::string display_name;
    std::string version;
    int64_t created_at = 0;
    bool delete_after_download = false;
    int download_count = 0;
};

struct RelayServerConfig {
    std::string bind_address = "0.0.0.0";
    uint16_t port = 8443;
    bool use_https = true;
    std::string public_base_url;       // e.g. "https://192.168.1.10:8443" or "https://relay.example.com"
    std::string tls_cert_pem_path;     // Optional custom PEM; auto-generates self-signed if empty
    std::string tls_key_pem_path;
    std::string storage_dir;           // Temporary storage for uploaded signed IPAs
    std::string auth_token;            // Optional bearer token for private relays
    bool enable_anisette_proxy = true;
};

// Sidelio HTTPS OTA Manifest Server & Zero-Trust On-Device Relay
// Runs identically inside:
//   1. sidelio-server (dedicated Linux/macOS/Windows cloud/LAN relay)
//   2. Sidelio Desktop (LAN companion right from the GUI!)
//   3. Sidelio iOS On-Device (Local Ghost-Server 127.0.0.1:8443 for itms-services://!)
class OtaRelayServer {
public:
    OtaRelayServer();
    ~OtaRelayServer();

    bool start(const RelayServerConfig& cfg, const LogCallback& log = nullptr, std::string* err = nullptr);
    void stop();
    bool is_running() const { return running_.load(); }

    // Register a locally signed IPA and return its itms-services:// install URL
    std::string register_local_ipa(const std::string& ipa_path,
                                   const std::string& bundle_id,
                                   const std::string& display_name,
                                   const std::string& version,
                                   bool delete_after_download = false);

    std::string base_url() const;
    uint16_t port() const { return config_.port; }
    std::string ca_cert_pem() const { return active_cert_pem_; }

    // Build standard Apple OTA manifest.plist XML for itms-services://
    static std::string build_manifest_plist(const std::string& ipa_https_url,
                                            const std::string& bundle_id,
                                            const std::string& version,
                                            const std::string& display_name,
                                            const std::string& icon_url = "");

    static std::string build_itms_url(const std::string& manifest_https_url);
    static std::string url_encode(const std::string& value);

    // Client helper: upload an ALREADY-SIGNED IPA (Zero-Trust: private .p12 never leaves device!)
    // to a remote Sidelio Relay Server and receive the ephemeral itms-services:// URL
    static bool upload_to_relay(const std::string& relay_base_url,
                                const std::string& signed_ipa_path,
                                const std::string& bundle_id,
                                const std::string& display_name,
                                const std::string& version,
                                const std::string& auth_token,
                                std::string& out_itms_url,
                                const ProgressCallback& progress = nullptr,
                                std::string* err = nullptr);

    // Probe relay server health
    static bool ping_relay(const std::string& relay_base_url, std::string& out_info);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
    RelayServerConfig config_;
    std::atomic<bool> running_{false};
    std::thread server_thread_;
    mutable std::mutex mutex_;
    std::unordered_map<std::string, HostedOtaPackage> packages_;
    std::string active_cert_pem_;
    std::string active_key_pem_;
    LogCallback log_cb_;
};

} // namespace sidelio
