#include "sidelio/instproxy.hpp"
#include "sidelio/crypto.hpp"

#include <algorithm>

namespace sidelio {

InstallationProxyClient::InstallationProxyClient(std::unique_ptr<DeviceStream> stream)
    : stream_(std::move(stream)) {}

bool InstallationProxyClient::install_ipa(const std::string& afc_package_path,
                                          const ProgressCallback& progress,
                                          const LogCallback& log,
                                          std::string* err) {
    if (!stream_ || !stream_->is_open()) {
        if (err) *err = "installation_proxy stream closed";
        return false;
    }

    PlistDict client_opts;
    client_opts["PackageType"] = PlistValue("Developer");

    PlistDict req;
    req["Command"] = PlistValue("Install");
    req["PackagePath"] = PlistValue(afc_package_path);
    req["ClientOptions"] = PlistValue(std::move(client_opts));

    if (!stream_->send_plist(PlistValue(std::move(req)), err)) return false;

    while (true) {
        auto resp = stream_->recv_plist(120000, err);
        if (!resp) return false;

        if (auto* e = resp->get("Error")) {
            std::string desc = resp->get("ErrorDescription") ? resp->get("ErrorDescription")->as_string() : "";
            std::string full = e->as_string() + (desc.empty() ? "" : (": " + desc));
            if (err) *err = "iOS Install failed: " + full;
            if (log) log(LogLevel::Error, "iOS Install Error: " + full);
            return false;
        }
        std::string status = resp->get("Status") ? resp->get("Status")->as_string() : "";
        int pct = static_cast<int>(resp->get("PercentComplete") ? resp->get("PercentComplete")->as_int(0) : 0);

        if (status == "Complete") {
            if (progress) progress(1.0f, "Installation complete!");
            if (log) log(LogLevel::Success, "iOS reported installation Complete!");
            return true;
        }
        if (!status.empty()) {
            if (progress) {
                progress(std::clamp(static_cast<float>(pct) / 100.0f, 0.0f, 0.99f),
                         "Installing: " + status + " (" + std::to_string(pct) + "%)");
            }
            if (log) log(LogLevel::Info, "iOS Installer: " + status + " (" + std::to_string(pct) + "%)");
        }
    }
}

bool InstallationProxyClient::browse_apps(std::vector<InstalledAppInfo>& out_apps,
                                          bool user_only,
                                          std::string* err) {
    out_apps.clear();
    if (!stream_ || !stream_->is_open()) {
        if (err) *err = "installation_proxy stream closed";
        return false;
    }

    PlistDict client_opts;
    if (user_only) {
        client_opts["ApplicationType"] = PlistValue("User");
    }
    PlistArray attrs;
    for (const char* k : {"CFBundleIdentifier", "CFBundleDisplayName", "CFBundleName",
                          "CFBundleShortVersionString", "SignerIdentity", "ApplicationType"}) {
        attrs.push_back(PlistValue(k));
    }
    client_opts["ReturnAttributes"] = PlistValue(std::move(attrs));

    PlistDict req;
    req["Command"] = PlistValue("Browse");
    req["ClientOptions"] = PlistValue(std::move(client_opts));

    if (!stream_->send_plist(PlistValue(std::move(req)), err)) return false;

    while (true) {
        auto resp = stream_->recv_plist(30000, err);
        if (!resp) return false;
        if (auto* e = resp->get("Error")) {
            if (err) *err = "Browse error: " + e->as_string();
            return false;
        }
        if (auto* list = resp->get("CurrentList")) {
            for (const auto& item : list->as_array()) {
                InstalledAppInfo app;
                if (auto* v = item.get("CFBundleIdentifier")) app.bundle_id = v->as_string();
                if (auto* v = item.get("CFBundleDisplayName")) app.display_name = v->as_string();
                if (app.display_name.empty()) {
                    if (auto* v = item.get("CFBundleName")) app.display_name = v->as_string();
                }
                if (auto* v = item.get("CFBundleShortVersionString")) app.version = v->as_string();
                if (auto* v = item.get("SignerIdentity")) {
                    app.signer_identity = v->as_string();
                    app.is_sideloaded =
                        app.signer_identity.find("Apple Development") != std::string::npos ||
                        app.signer_identity.find("iPhone Developer") != std::string::npos ||
                        app.signer_identity.find("iPhone Distribution") != std::string::npos ||
                        app.signer_identity.find("Apple Distribution") != std::string::npos;
                }
                if (!app.bundle_id.empty()) out_apps.push_back(std::move(app));
            }
        }
        if (auto* st = resp->get("Status"); st && st->as_string() == "Complete") {
            break;
        }
    }
    return true;
}

bool InstallationProxyClient::uninstall_app(const std::string& bundle_id,
                                            const ProgressCallback& progress,
                                            std::string* err) {
    if (!stream_ || !stream_->is_open()) {
        if (err) *err = "installation_proxy stream closed";
        return false;
    }
    PlistDict req;
    req["Command"] = PlistValue("Uninstall");
    req["ApplicationIdentifier"] = PlistValue(bundle_id);
    if (!stream_->send_plist(PlistValue(std::move(req)), err)) return false;

    while (true) {
        auto resp = stream_->recv_plist(30000, err);
        if (!resp) return false;
        if (auto* e = resp->get("Error")) {
            if (err) *err = "Uninstall failed: " + e->as_string();
            return false;
        }
        std::string status = resp->get("Status") ? resp->get("Status")->as_string() : "";
        int pct = static_cast<int>(resp->get("PercentComplete") ? resp->get("PercentComplete")->as_int(0) : 0);
        if (progress) progress(static_cast<float>(pct) / 100.0f, "Uninstalling: " + status);
        if (status == "Complete") return true;
    }
}

// MisagentClient
MisagentClient::MisagentClient(std::unique_ptr<DeviceStream> stream)
    : stream_(std::move(stream)) {}

bool MisagentClient::install_profile(const Bytes& raw_mobileprovision, std::string* err) {
    if (!stream_ || !stream_->is_open()) {
        if (err) *err = "misagent stream closed";
        return false;
    }
    PlistDict req;
    req["MessageType"] = PlistValue("Install");
    req["Profile"] = PlistValue(raw_mobileprovision);
    req["ProfileType"] = PlistValue("Provisioning");
    if (!stream_->send_plist(PlistValue(std::move(req)), err)) return false;
    auto resp = stream_->recv_plist(15000, err);
    if (!resp) return false;
    int64_t status = resp->get("Status") ? resp->get("Status")->as_int(-1) : -1;
    if (status != 0) {
        if (err) *err = "misagent Install profile failed (status " + std::to_string(status) + ")";
        return false;
    }
    return true;
}

bool MisagentClient::remove_profile(const std::string& profile_uuid, std::string* err) {
    if (!stream_ || !stream_->is_open()) return false;
    PlistDict req;
    req["MessageType"] = PlistValue("Remove");
    req["ProfileID"] = PlistValue(profile_uuid);
    req["ProfileType"] = PlistValue("Provisioning");
    if (!stream_->send_plist(PlistValue(std::move(req)), err)) return false;
    auto resp = stream_->recv_plist(15000, err);
    return resp && resp->get("Status") && resp->get("Status")->as_int(-1) == 0;
}

bool MisagentClient::list_profiles(std::vector<ProvisioningProfileInfo>& out_profiles, std::string* err) {
    out_profiles.clear();
    if (!stream_ || !stream_->is_open()) return false;
    PlistDict req;
    req["MessageType"] = PlistValue("CopyAll");
    req["ProfileType"] = PlistValue("Provisioning");
    if (!stream_->send_plist(PlistValue(std::move(req)), err)) return false;
    auto resp = stream_->recv_plist(15000, err);
    if (!resp) return false;
    if (auto* payload = resp->get("Payload")) {
        for (const auto& item : payload->as_array()) {
            ProvisioningProfileInfo info;
            if (Crypto::parse_mobileprovision(item.as_bytes(), info, nullptr)) {
                out_profiles.push_back(std::move(info));
            }
        }
    }
    return true;
}

} // namespace sidelio
