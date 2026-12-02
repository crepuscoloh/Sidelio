#pragma once

#include "sidelio/lockdown.hpp"
#include "sidelio/types.hpp"

#include <memory>
#include <string>
#include <vector>

namespace sidelio {

// com.apple.mobile.installation_proxy client
class InstallationProxyClient {
public:
    explicit InstallationProxyClient(std::unique_ptr<DeviceStream> stream);

    // Install or upgrade an IPA already uploaded to AFC /PublicStaging/...
    bool install_ipa(const std::string& afc_package_path,
                     const ProgressCallback& progress = nullptr,
                     const LogCallback& log = nullptr,
                     std::string* err = nullptr);

    // List user-installed applications on the iOS device
    bool browse_apps(std::vector<InstalledAppInfo>& out_apps,
                     bool user_only = true,
                     std::string* err = nullptr);

    // Uninstall an application by bundle identifier
    bool uninstall_app(const std::string& bundle_id,
                       const ProgressCallback& progress = nullptr,
                       std::string* err = nullptr);

private:
    std::unique_ptr<DeviceStream> stream_;
};

// com.apple.misagent client (Provisioning Profile management on device)
class MisagentClient {
public:
    explicit MisagentClient(std::unique_ptr<DeviceStream> stream);

    bool install_profile(const Bytes& raw_mobileprovision, std::string* err = nullptr);
    bool remove_profile(const std::string& profile_uuid, std::string* err = nullptr);
    bool list_profiles(std::vector<ProvisioningProfileInfo>& out_profiles, std::string* err = nullptr);

private:
    std::unique_ptr<DeviceStream> stream_;
};

} // namespace sidelio
