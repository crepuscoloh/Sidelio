#pragma once

#include "sidelio/types.hpp"

#include <string>

namespace sidelio {

class IpaPatcher {
public:
    // Inspect an .ipa quickly without full extraction (reads Info.plist, icon, frameworks, plugins)
    static bool inspect_ipa(const std::string& ipa_path,
                            IPAInfo& out_info,
                            std::string* err = nullptr);

    // Find Payload/*.app inside an extracted IPA directory
    static std::string find_app_dir(const std::string& extracted_root);

    // Apply all Sideloadly++ patches to an already-extracted Payload/*.app directory
    // Returns updated bundle ID and display name
    static bool apply_patches(const std::string& app_dir,
                              const PatchOptions& opts,
                              const std::string& team_id_for_suffix,
                              std::string& out_final_bundle_id,
                              std::string& out_final_display_name,
                              const LogCallback& log = nullptr,
                              std::string* err = nullptr);

    // Extract .dylib/.framework files from a Debian .deb package (ar + tar.gz/uncompressed)
    static bool extract_deb_tweaks(const std::string& deb_path,
                                   const std::string& output_dir,
                                   std::vector<std::string>& out_dylib_paths,
                                   std::string* err = nullptr);

    // Build effective entitlements XML merged from provisioning profile + app options (e.g. JIT)
    static std::string build_effective_entitlements(const ProvisioningProfileInfo& profile,
                                                    const std::string& bundle_id,
                                                    bool enable_jit);
};

} // namespace sidelio
