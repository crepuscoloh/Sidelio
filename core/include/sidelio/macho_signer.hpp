#pragma once

#include "sidelio/types.hpp"

#include <string>
#include <vector>

namespace sidelio {

struct MachoSignOptions {
    std::string bundle_id;
    std::string team_id;
    std::string entitlements_xml;      // Only used for executables (.app / .appex), empty for dylibs
    Bytes info_plist_raw;              // Raw Info.plist bytes (for special slot -1)
    Bytes code_resources_raw;          // Raw _CodeSignature/CodeResources XML bytes (for special slot -3)
    bool is_main_executable = false;   // Sets CS_EXECSEG_MAIN_BINARY
    bool adhoc_only = false;           // If true, signs ad-hoc without CMS signature
    const SigningCertificate* cert = nullptr;
};

class MachoSigner {
public:
    // Check if file starts with Mach-O thin (32/64) or Fat/Universal magic
    static bool is_macho_file(const std::string& path);
    static bool is_macho_buffer(const Bytes& data);

    // Inject LC_LOAD_DYLIB or LC_LOAD_WEAK_DYLIB into a thin or fat Mach-O file
    // e.g. dylib_load_path = "@executable_path/Frameworks/MyTweak.dylib"
    static bool inject_dylib(const std::string& macho_path,
                             const std::string& dylib_load_path,
                             bool weak_dylib = false,
                             std::string* err = nullptr);

    // Rewrite an existing LC_LOAD_DYLIB install name (e.g. CydiaSubstrate -> @rpath/...)
    static bool rewrite_dylib_path(const std::string& macho_path,
                                   const std::string& old_prefix,
                                   const std::string& new_path,
                                   std::string* err = nullptr);

    // List all LC_LOAD_DYLIB / LC_LOAD_WEAK_DYLIB paths in a Mach-O binary
    static std::vector<std::string> list_linked_dylibs(const std::string& macho_path);

    // Sign a single Mach-O file (thin 32/64 or fat/universal) in-place
    static bool sign_macho_file(const std::string& macho_path,
                                const MachoSignOptions& opts,
                                std::string* err = nullptr);

    // Generate Apple _CodeSignature/CodeResources XML plist for an app/framework/appex bundle
    static bool generate_code_resources(const std::string& bundle_dir,
                                        const std::string& main_executable_rel,
                                        Bytes& out_code_resources_xml,
                                        std::string* err = nullptr);

    // Recursively sign an entire .app bundle (dylibs -> frameworks -> appex -> main .app)
    static bool sign_app_bundle(const std::string& app_dir,
                                const SigningCertificate& cert,
                                const std::string& override_entitlements_xml,
                                const LogCallback& log = nullptr,
                                const ProgressCallback& progress = nullptr,
                                std::string* err = nullptr);
};

} // namespace sidelio
