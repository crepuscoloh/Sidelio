#pragma once

#include "sidelio/types.hpp"

#include <string>
#include <vector>

namespace sidelio {

// Persistent vault for:
// - Paid / Custom Certificates (.p12 + .mobileprovision / .mobilecert, including KravaSign .zip auto-import!)
// - Saved Free Apple ID accounts & Anisette settings
// - Tracked sideloaded apps for 7-day auto-refresh
// - Saved AltStore/SideStore JSON repo URLs
class Vault {
public:
    explicit Vault(const std::string& data_dir = "");

    static std::string default_data_dir();
    const std::string& data_dir() const { return data_dir_; }

    bool load();
    bool save() const;

    // Paid / Custom Certificates (.p12 + .mobileprovision OR .mobilecert)
    const std::vector<SigningCertificate>& certificates() const { return certs_; }
    std::vector<SigningCertificate>& certificates_mut() { return certs_; }
    const SigningCertificate* find_certificate(const std::string& id) const;

    // Import explicit .p12 + .mobileprovision/.mobilecert files into vault
    bool import_certificate(const std::string& label,
                            const std::string& p12_path,
                            const std::string& p12_password,
                            const std::string& mobileprovision_path,
                            SigningCertificate& out_cert,
                            std::string* err = nullptr);

    // Import a KravaSign / MapleSign / Certs .zip bundle automatically!
    // Auto-discovers .p12, .mobileprovision/.mobilecert, and optional password .txt file inside the zip!
    bool import_cert_zip_bundle(const std::string& zip_path,
                                const std::string& fallback_password,
                                SigningCertificate& out_cert,
                                std::string* err = nullptr);

    bool remove_certificate(const std::string& id);
    OcspStatus refresh_ocsp_status(const std::string& id);

    // Saved Apple IDs
    const std::vector<AppleAccount>& accounts() const { return accounts_; }
    void upsert_account(const AppleAccount& acc);
    void remove_account(const std::string& apple_id);

    // Tracked Sideloaded Apps (for 7-day auto-refresh)
    const std::vector<InstalledAppInfo>& tracked_apps() const { return tracked_apps_; }
    void track_installed_app(const InstalledAppInfo& app);
    void untrack_app(const std::string& bundle_id);

    // Repo Sources
    const std::vector<std::string>& repo_urls() const { return repo_urls_; }
    void add_repo_url(const std::string& url);
    void remove_repo_url(const std::string& url);

    // Settings
    std::string active_cert_id;
    std::string anisette_server;
    std::string relay_server_url;
    std::string ksign_plist_server = "https://api.palera.in/genPlist";
    bool ksign_use_lan_ip = false; // false = 127.0.0.1 (works on Wi-Fi & 5G), true = Wi-Fi LAN IP (en0)
    std::string pairing_file_path;
    std::string loopback_host = "10.7.0.1";
    std::string language = "it"; // "it" or "en"
    bool auto_refresh_enabled = true;
    int client_info_mode = 0;    // 0 = WindowsICloud (2026 fix), 1 = MacXcode
    int default_compression = 0; // 0 = Ultra-Fast Store (ideal on-device), 6 = Balanced

private:
    std::string data_dir_;
    std::string certs_dir_;
    std::string db_path_;
    std::vector<SigningCertificate> certs_;
    std::vector<AppleAccount> accounts_;
    std::vector<InstalledAppInfo> tracked_apps_;
    std::vector<std::string> repo_urls_;
};

} // namespace sidelio
