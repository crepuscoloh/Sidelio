#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace sidelio {

inline constexpr const char* kVersion = "1.1.3";
inline constexpr const char* kAppName = "Sidelio";
inline constexpr const char* kDeveloperName = "crepuscolo";
inline constexpr const char* kRepoUrl = "https://github.com/crepuscoloh/Sidelio";

using Bytes = std::vector<uint8_t>;

enum class LogLevel {
    Debug,
    Info,
    Success,
    Warning,
    Error,
};

using LogCallback = std::function<void(LogLevel, const std::string&)>;
using ProgressCallback = std::function<void(float /*0..1*/, const std::string& /*stage*/)>;

struct IPAInfo {
    std::string file_path;
    std::string app_dir_name;        // e.g. "MyApp.app"
    std::string bundle_id;           // CFBundleIdentifier
    std::string display_name;        // CFBundleDisplayName or CFBundleName
    std::string version;             // CFBundleShortVersionString
    std::string build_number;        // CFBundleVersion
    std::string executable;          // CFBundleExecutable
    std::string min_ios_version;     // MinimumOSVersion
    std::vector<std::string> plugins;
    std::vector<std::string> frameworks;
    std::vector<std::string> supported_devices;
    uint64_t file_size_bytes = 0;
    bool file_sharing_enabled = false;
    bool has_watch_app = false;
    Bytes icon_rgba;                 // Decoded RGBA (even from Apple CgBI PNG!)
    int icon_width = 0;
    int icon_height = 0;
};

enum class CertSourceType {
    FreeAppleID,      // 7-day free personal team dev cert
    PaidDeveloper,    // $99/yr Apple Developer Program
    PaidDistribution, // KravaSign / MapleSign / Ad-Hoc Distribution .p12 + .mobileprovision/.mobilecert
    Enterprise,       // Enterprise In-House Distribution
    Unknown,
};

enum class OcspStatus {
    Unknown,
    Good,
    Revoked,
    Error,
};

struct ProvisioningProfileInfo {
    std::string uuid;
    std::string name;
    std::string team_name;
    std::vector<std::string> team_ids;
    std::string app_id_name;
    std::string application_identifier; // e.g. "TEAMID.*" or "TEAMID.com.foo.bar"
    std::vector<std::string> provisioned_devices;
    bool provisions_all_devices = false; // Enterprise
    bool is_wildcard = false;
    int64_t creation_timestamp = 0;
    int64_t expiration_timestamp = 0;
    std::string entitlements_xml;
    Bytes raw_data;
};

struct SigningCertificate {
    std::string id;                      // Vault unique ID
    std::string label;                   // Friendly display label (e.g., "KravaSign Pro 2026")
    CertSourceType type = CertSourceType::Unknown;
    std::string common_name;
    std::string organization;
    std::string team_id;
    std::string serial_hex;
    std::string sha1_fingerprint;
    int64_t not_before = 0;
    int64_t not_after = 0;
    std::string p12_path;
    std::string p12_password;
    std::string mobileprovision_path;    // Supports .mobileprovision AND .mobilecert!
    Bytes cert_der;
    Bytes key_pem;
    std::vector<Bytes> ca_chain_der;
    ProvisioningProfileInfo profile;
    OcspStatus ocsp_status = OcspStatus::Unknown;
    std::string ocsp_detail;
    std::string ocsp_url;

    int days_remaining() const;
    bool is_expired() const;
};

struct AppleAccount {
    std::string apple_id;
    std::string first_name;
    std::string last_name;
    std::string dsid;
    std::string team_id;
    std::string team_name;
    bool is_paid_developer = false;
    std::string token;           // Xcode / GS token
    std::string adsid;
    std::string anisette_server;
    int64_t last_login = 0;
};

struct AppleAppIdRecord {
    std::string app_id_id;
    std::string name;
    std::string identifier;
    int64_t expiration_date = 0;
};

struct DeviceInfo {
    uint32_t mux_device_id = 0;
    std::string udid;
    std::string name;
    std::string product_type;      // e.g. "iPhone16,2"
    std::string product_name;      // e.g. "iPhone 15 Pro Max"
    std::string ios_version;       // e.g. "18.2"
    std::string build_version;
    std::string serial_number;
    std::string wifi_address;
    std::string connection_type;   // "USB", "Wi-Fi", "Loopback"
    std::string network_address;   // IP if Wi-Fi / Loopback (e.g., "10.7.0.1")
    int battery_percent = -1;
    bool paired = false;
};

struct InstalledAppInfo {
    std::string bundle_id;
    std::string display_name;
    std::string version;
    std::string team_id;
    std::string signer_identity;
    bool is_sideloaded = false;
    int64_t installed_at = 0;
    int64_t expires_at = 0;
    std::string source_ipa_path;
};

struct PatchOptions {
    std::string custom_display_name;
    std::string custom_bundle_id;
    std::string custom_version;
    std::string custom_min_ios;
    std::string custom_icon_path;
    std::vector<std::string> inject_tweaks; // .dylib, .framework, .deb paths
    bool use_weak_dylib = false;
    bool remove_supported_devices = true;
    bool enable_file_sharing = false;
    bool enable_documents_in_place = false;
    bool remove_plugins = false;            // Saves free Apple ID App ID slots!
    bool remove_watch_app = true;
    bool enable_jit_entitlement = false;    // get-task-allow
    bool force_unique_bundle_id = false;    // Appends team suffix for free Apple IDs
    bool clone_app = false;                 // Side-by-side duplicate install (unique bundle suffix + display suffix)
    bool remove_url_schemes = false;        // Strip CFBundleURLTypes to avoid clone conflicts
    bool strip_min_ios = false;             // Lower MinimumOSVersion to 14.0 for older iOS
    bool force_ipad_fullscreen = false;     // Support iPhone + iPad & flexible multitasking
    int compression_level = 6;              // 0 = Fast Store (3-5x faster on iOS), 6 = Balanced, 9 = Max
};

enum class InstallMethod {
    UsbOrWifiLockdown,   // Desktop usbmuxd / Wi-Fi lockdownd -> AFC -> installation_proxy
    LoopbackLockdown,    // On-device iOS via Loopback VPN (10.7.0.1:62078 + Pairing File)
    LocalHttpsOta,       // On-device iOS KSign/Feather Zero-Pairing local HTTP server + trusted HTTPS manifest (itms-services://)
    RelayServerOta,      // Zero-Trust Sidelio Relay Server HTTPS + itms-services://
    ExportSignedIpa,     // Sign and save to output path only
};

struct SideloadRequest {
    std::string ipa_path;
    PatchOptions patch;
    InstallMethod method = InstallMethod::UsbOrWifiLockdown;
    std::string output_ipa_path;       // Used when method == ExportSignedIpa
    std::string target_device_udid;    // Used when method == UsbOrWifiLockdown
    std::string loopback_host = "10.7.0.1";
    std::string pairing_file_path;     // Optional: only for LoopbackLockdown on iOS
    std::string relay_server_url;      // For RelayServerOta
    std::string ksign_plist_server;    // Optional override (default: https://api.palera.in/genPlist)
    bool use_paid_cert = false;
    std::string cert_vault_id;         // Paid/custom cert from vault
    std::string apple_id;              // Free Apple ID flow
    std::string apple_password;
};

struct SideloadResult {
    bool success = false;
    std::string error_message;
    std::string signed_ipa_path;
    std::string ota_itms_url;          // itms-services://?action=download-manifest&url=...
    std::string ota_install_page_url;  // http://127.0.0.1:<port>/install/<token> (KSign Safari handoff page)
    std::string final_bundle_id;
    std::string final_display_name;
    double elapsed_seconds = 0.0;
};

struct RepoAppEntry {
    std::string name;
    std::string bundle_id;
    std::string developer;
    std::string version;
    std::string version_date;
    std::string localized_description;
    std::string icon_url;
    std::string download_url;
    uint64_t size_bytes = 0;
    std::string source_name;
};

struct RepoSource {
    std::string url;
    std::string name;
    std::string subtitle;
    std::string icon_url;
    std::vector<RepoAppEntry> apps;
};

} // namespace sidelio
