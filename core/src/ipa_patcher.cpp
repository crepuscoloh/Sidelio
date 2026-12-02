#include "sidelio/ipa_patcher.hpp"
#include "sidelio/macho_signer.hpp"
#include "sidelio/plist.hpp"
#include "sidelio/zip_archive.hpp"

#include "miniz.h"

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>

namespace fs = std::filesystem;

namespace sidelio {

namespace {

bool read_all_bytes(const fs::path& p, Bytes& out, std::string* err) {
    std::ifstream ifs(p, std::ios::binary);
    if (!ifs) {
        if (err) *err = "Cannot read file: " + p.string();
        return false;
    }
    out.assign(std::istreambuf_iterator<char>(ifs), std::istreambuf_iterator<char>());
    return true;
}

bool write_all_bytes(const fs::path& p, const Bytes& data, std::string* err) {
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    if (!ofs) {
        if (err) *err = "Cannot write file: " + p.string();
        return false;
    }
    ofs.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    return ofs.good();
}

// Gunzip a buffer using miniz raw inflate (for .deb data.tar.gz extraction!)
bool gunzip_buffer(const Bytes& gz, Bytes& out) {
    if (gz.size() < 18 || gz[0] != 0x1F || gz[1] != 0x8B || gz[2] != 8) return false;
    size_t pos = 10;
    uint8_t flags = gz[3];
    if (flags & 0x04) { // FEXTRA
        if (pos + 2 > gz.size()) return false;
        uint16_t xlen = static_cast<uint16_t>(gz[pos] | (gz[pos + 1] << 8));
        pos += 2 + xlen;
    }
    if (flags & 0x08) { // FNAME
        while (pos < gz.size() && gz[pos] != 0) ++pos;
        ++pos;
    }
    if (flags & 0x10) { // FCOMMENT
        while (pos < gz.size() && gz[pos] != 0) ++pos;
        ++pos;
    }
    if (flags & 0x02) pos += 2; // FHCRC
    if (pos + 8 >= gz.size()) return false;

    size_t comp_len = gz.size() - pos - 8;
    mz_stream zs{};
    if (mz_inflateInit2(&zs, -MZ_DEFAULT_WINDOW_BITS) != MZ_OK) return false;
    zs.next_in = gz.data() + pos;
    zs.avail_in = static_cast<unsigned int>(comp_len);

    out.clear();
    uint8_t chunk[65536];
    int ret = MZ_OK;
    while (ret == MZ_OK) {
        zs.next_out = chunk;
        zs.avail_out = sizeof(chunk);
        ret = mz_inflate(&zs, MZ_NO_FLUSH);
        size_t have = sizeof(chunk) - zs.avail_out;
        if (have > 0) out.insert(out.end(), chunk, chunk + have);
        if (ret == MZ_STREAM_END) break;
    }
    mz_inflateEnd(&zs);
    return ret == MZ_STREAM_END;
}

void extract_dylibs_from_tar(const Bytes& tar, const std::string& output_dir, std::vector<std::string>& out_dylibs) {
    std::error_code ec;
    fs::create_directories(output_dir, ec);
    size_t pos = 0;
    while (pos + 512 <= tar.size()) {
        const uint8_t* hdr = tar.data() + pos;
        bool all_zero = true;
        for (int i = 0; i < 512; ++i) {
            if (hdr[i] != 0) { all_zero = false; break; }
        }
        if (all_zero) break;

        std::string name(reinterpret_cast<const char*>(hdr), strnlen(reinterpret_cast<const char*>(hdr), 100));
        std::string size_str(reinterpret_cast<const char*>(hdr + 124), strnlen(reinterpret_cast<const char*>(hdr + 124), 12));
        uint64_t fsize = 0;
        try {
            fsize = std::stoull(size_str, nullptr, 8);
        } catch (...) {
            fsize = 0;
        }
        pos += 512;
        if (pos + fsize > tar.size()) break;

        if (fsize > 0 && name.size() > 6 && name.substr(name.size() - 6) == ".dylib") {
            fs::path fname = fs::path(name).filename();
            fs::path dest = fs::path(output_dir) / fname;
            Bytes fdata(tar.begin() + pos, tar.begin() + pos + static_cast<size_t>(fsize));
            if (write_all_bytes(dest, fdata, nullptr)) {
                out_dylibs.push_back(dest.string());
            }
        }
        pos += static_cast<size_t>((fsize + 511) & ~511ULL);
    }
}

} // namespace

bool IpaPatcher::inspect_ipa(const std::string& ipa_path, IPAInfo& out_info, std::string* err) {
    out_info = IPAInfo{};
    out_info.file_path = ipa_path;

    std::error_code ec;
    if (!fs::exists(ipa_path, ec)) {
        if (err) *err = "IPA file not found: " + ipa_path;
        return false;
    }
    out_info.file_size_bytes = fs::file_size(ipa_path, ec);

    std::vector<ZipEntryInfo> entries;
    if (!ZipArchive::list_entries(ipa_path, entries, err)) return false;

    // Locate Payload/<Name>.app/Info.plist
    std::string app_prefix;
    for (const auto& e : entries) {
        if (e.path.rfind("Payload/", 0) == 0) {
            auto slash1 = e.path.find('/', 8);
            if (slash1 != std::string::npos) {
                std::string candidate = e.path.substr(8, slash1 - 8);
                if (candidate.size() > 4 && candidate.substr(candidate.size() - 4) == ".app") {
                    if (e.path == "Payload/" + candidate + "/Info.plist") {
                        app_prefix = "Payload/" + candidate + "/";
                        out_info.app_dir_name = candidate;
                        break;
                    }
                }
            }
        }
    }
    if (app_prefix.empty()) {
        if (err) *err = "Invalid IPA: Payload/*.app/Info.plist not found";
        return false;
    }

    Bytes plist_raw;
    if (!ZipArchive::read_entry(ipa_path, app_prefix + "Info.plist", plist_raw, err)) return false;
    auto plist = Plist::parse(plist_raw, err);
    if (!plist || !plist->is_dict()) {
        if (err && err->empty()) *err = "Failed to parse Info.plist";
        return false;
    }

    if (auto* v = plist->get("CFBundleIdentifier")) out_info.bundle_id = v->as_string();
    if (auto* v = plist->get("CFBundleDisplayName")) out_info.display_name = v->as_string();
    if (out_info.display_name.empty()) {
        if (auto* v = plist->get("CFBundleName")) out_info.display_name = v->as_string();
    }
    if (auto* v = plist->get("CFBundleShortVersionString")) out_info.version = v->as_string();
    if (auto* v = plist->get("CFBundleVersion")) out_info.build_number = v->as_string();
    if (auto* v = plist->get("CFBundleExecutable")) out_info.executable = v->as_string();
    if (auto* v = plist->get("MinimumOSVersion")) out_info.min_ios_version = v->as_string();
    if (auto* v = plist->get("UIFileSharingEnabled")) out_info.file_sharing_enabled = v->as_bool();
    if (auto* v = plist->get("UISupportedDevices")) {
        for (const auto& item : v->as_array()) {
            out_info.supported_devices.push_back(item.as_string());
        }
    }

    // Collect plugins, frameworks, watch app, and best AppIcon PNG candidate
    std::string best_icon_entry;
    uint64_t best_icon_size = 0;
    std::vector<std::string> icon_prefixes;
    if (auto* icons = plist->get("CFBundleIcons")) {
        if (auto* prim = icons->get("CFBundlePrimaryIcon")) {
            if (auto* files = prim->get("CFBundleIconFiles")) {
                for (const auto& f : files->as_array()) icon_prefixes.push_back(f.as_string());
            }
        }
    }

    for (const auto& e : entries) {
        if (e.path.rfind(app_prefix, 0) != 0) continue;
        std::string rel = e.path.substr(app_prefix.size());
        if (rel.rfind("PlugIns/", 0) == 0 && rel.find(".appex/") != std::string::npos) {
            auto end = rel.find(".appex/");
            std::string name = rel.substr(8, end - 8 + 6);
            if (std::find(out_info.plugins.begin(), out_info.plugins.end(), name) == out_info.plugins.end()) {
                out_info.plugins.push_back(name);
            }
        } else if (rel.rfind("Frameworks/", 0) == 0 && rel.size() > 11) {
            auto slash = rel.find('/', 11);
            std::string name = (slash == std::string::npos) ? rel.substr(11) : rel.substr(11, slash - 11);
            if (!name.empty() && std::find(out_info.frameworks.begin(), out_info.frameworks.end(), name) == out_info.frameworks.end()) {
                out_info.frameworks.push_back(name);
            }
        } else if (rel.rfind("Watch/", 0) == 0) {
            out_info.has_watch_app = true;
        } else if (rel.find('/') == std::string::npos && rel.size() > 4 &&
                   rel.substr(rel.size() - 4) == ".png") {
            bool matches = false;
            for (const auto& pref : icon_prefixes) {
                if (!pref.empty() && rel.rfind(pref, 0) == 0) { matches = true; break; }
            }
            if (!matches && (rel.find("AppIcon") != std::string::npos || rel.find("Icon") != std::string::npos)) {
                matches = true;
            }
            if (matches && e.uncompressed_size > best_icon_size) {
                best_icon_size = e.uncompressed_size;
                best_icon_entry = e.path;
            }
        }
    }

    if (!best_icon_entry.empty()) {
        Bytes icon_raw;
        if (ZipArchive::read_entry(ipa_path, best_icon_entry, icon_raw, nullptr)) {
            AppleImageDecoder::decode_to_rgba(icon_raw, out_info.icon_rgba, out_info.icon_width, out_info.icon_height);
        }
    }
    return true;
}

std::string IpaPatcher::find_app_dir(const std::string& extracted_root) {
    std::error_code ec;
    fs::path payload = fs::path(extracted_root) / "Payload";
    if (!fs::exists(payload, ec)) return {};
    for (const auto& entry : fs::directory_iterator(payload, ec)) {
        if (entry.is_directory(ec) && entry.path().extension() == ".app") {
            return entry.path().string();
        }
    }
    return {};
}

bool IpaPatcher::extract_deb_tweaks(const std::string& deb_path,
                                    const std::string& output_dir,
                                    std::vector<std::string>& out_dylib_paths,
                                    std::string* err) {
    out_dylib_paths.clear();
    Bytes deb;
    if (!read_all_bytes(deb_path, deb, err)) return false;
    if (deb.size() < 8 || std::memcmp(deb.data(), "!<arch>\n", 8) != 0) {
        if (err) *err = "Invalid .deb archive (missing ar magic): " + deb_path;
        return false;
    }

    size_t pos = 8;
    while (pos + 60 <= deb.size()) {
        std::string name(reinterpret_cast<const char*>(deb.data() + pos), 16);
        std::string size_str(reinterpret_cast<const char*>(deb.data() + pos + 48), 10);
        uint64_t fsize = 0;
        try { fsize = std::stoull(size_str); } catch (...) { break; }
        pos += 60;
        if (pos + fsize > deb.size()) break;

        if (name.rfind("data.tar.gz", 0) == 0) {
            Bytes gz(deb.begin() + pos, deb.begin() + pos + static_cast<size_t>(fsize));
            Bytes tar;
            if (gunzip_buffer(gz, tar)) {
                extract_dylibs_from_tar(tar, output_dir, out_dylib_paths);
            }
        } else if (name.rfind("data.tar", 0) == 0 && name.find(".gz") == std::string::npos &&
                   name.find(".xz") == std::string::npos && name.find(".lzma") == std::string::npos) {
            Bytes tar(deb.begin() + pos, deb.begin() + pos + static_cast<size_t>(fsize));
            extract_dylibs_from_tar(tar, output_dir, out_dylib_paths);
        }
        pos += static_cast<size_t>(fsize);
        if (pos & 1) ++pos; // ar entries are 2-byte aligned
    }
    return true;
}

bool IpaPatcher::apply_patches(const std::string& app_dir,
                               const PatchOptions& opts,
                               const std::string& team_id_for_suffix,
                               std::string& out_final_bundle_id,
                               std::string& out_final_display_name,
                               const LogCallback& log,
                               std::string* err) {
    std::error_code ec;
    fs::path root(app_dir);
    fs::path info_path = root / "Info.plist";

    Bytes info_raw;
    if (!read_all_bytes(info_path, info_raw, err)) return false;
    bool was_binary = Plist::is_binary_plist(info_raw);
    auto plist_opt = Plist::parse(info_raw, err);
    if (!plist_opt || !plist_opt->is_dict()) {
        if (err && err->empty()) *err = "Cannot parse app Info.plist";
        return false;
    }
    PlistValue& plist = *plist_opt;

    std::string orig_bundle_id = plist.get("CFBundleIdentifier") ? plist.get("CFBundleIdentifier")->as_string() : "com.sidelio.app";
    std::string new_bundle_id = !opts.custom_bundle_id.empty() ? opts.custom_bundle_id : orig_bundle_id;
    if (opts.clone_app && new_bundle_id == orig_bundle_id) {
        new_bundle_id += ".clone2";
    }
    if (opts.force_unique_bundle_id && !team_id_for_suffix.empty() &&
        new_bundle_id.find(team_id_for_suffix) == std::string::npos) {
        new_bundle_id += "." + team_id_for_suffix;
    }
    if (new_bundle_id != orig_bundle_id) {
        plist.set("CFBundleIdentifier", new_bundle_id);
        if (log) log(LogLevel::Info, "Patched Bundle ID: " + orig_bundle_id + " -> " + new_bundle_id);
    }

    std::string orig_name = plist.get("CFBundleDisplayName")
                                ? plist.get("CFBundleDisplayName")->as_string()
                                : (plist.get("CFBundleName") ? plist.get("CFBundleName")->as_string() : root.stem().string());
    if (!opts.custom_display_name.empty()) {
        plist.set("CFBundleDisplayName", opts.custom_display_name);
        plist.set("CFBundleName", opts.custom_display_name);
        if (log) log(LogLevel::Info, "Patched Display Name: " + opts.custom_display_name);
    } else if (opts.clone_app) {
        std::string cloned_name = orig_name + " 2";
        plist.set("CFBundleDisplayName", cloned_name);
        plist.set("CFBundleName", cloned_name);
        if (log) log(LogLevel::Info, "Clone Mode Display Name: " + cloned_name);
    }
    if (!opts.custom_version.empty()) {
        plist.set("CFBundleShortVersionString", opts.custom_version);
        if (log) log(LogLevel::Info, "Patched Version: " + opts.custom_version);
    }
    if (!opts.custom_min_ios.empty()) {
        plist.set("MinimumOSVersion", opts.custom_min_ios);
        if (log) log(LogLevel::Info, "Patched MinimumOSVersion: " + opts.custom_min_ios);
    } else if (opts.strip_min_ios) {
        plist.set("MinimumOSVersion", "14.0");
        if (log) log(LogLevel::Info, "Lowered MinimumOSVersion to 14.0");
    }
    if (opts.remove_supported_devices && plist.contains("UISupportedDevices")) {
        plist.erase("UISupportedDevices");
        if (log) log(LogLevel::Info, "Removed UISupportedDevices restriction");
    }
    if (opts.remove_url_schemes && plist.contains("CFBundleURLTypes")) {
        plist.erase("CFBundleURLTypes");
        if (log) log(LogLevel::Info, "Removed CFBundleURLTypes (prevents clone conflicts)");
    }
    if (opts.force_ipad_fullscreen) {
        plist.set("UIDeviceFamily", PlistValue(PlistArray{PlistValue(int64_t{1}), PlistValue(int64_t{2})}));
        plist.set("UIRequiresFullScreen", false);
        if (log) log(LogLevel::Info, "Enabled Universal iPhone + iPad multitasking support");
    }
    if (opts.enable_file_sharing) {
        plist.set("UIFileSharingEnabled", true);
        if (log) log(LogLevel::Info, "Enabled UIFileSharingEnabled (Files app access)");
    }
    if (opts.enable_documents_in_place) {
        plist.set("LSSupportsOpeningDocumentsInPlace", true);
    }

    // Remove Watch / PlugIns if requested (huge help for 7-day free Apple IDs!)
    if (opts.remove_watch_app && fs::exists(root / "Watch", ec)) {
        fs::remove_all(root / "Watch", ec);
        if (log) log(LogLevel::Info, "Removed Watch companion app");
    }
    if (opts.remove_plugins && fs::exists(root / "PlugIns", ec)) {
        fs::remove_all(root / "PlugIns", ec);
        if (log) log(LogLevel::Info, "Removed PlugIns extensions (saves App ID slots)");
    } else if (new_bundle_id != orig_bundle_id && fs::exists(root / "PlugIns", ec)) {
        // Remap nested .appex bundle identifiers to stay prefixed with new_bundle_id
        for (const auto& entry : fs::directory_iterator(root / "PlugIns", ec)) {
            if (!entry.is_directory(ec) || entry.path().extension() != ".appex") continue;
            fs::path ext_info = entry.path() / "Info.plist";
            Bytes ext_raw;
            if (read_all_bytes(ext_info, ext_raw, nullptr)) {
                if (auto ep = Plist::parse(ext_raw)) {
                    std::string eb = ep->get("CFBundleIdentifier") ? ep->get("CFBundleIdentifier")->as_string() : "";
                    if (eb.rfind(orig_bundle_id, 0) == 0) {
                        std::string updated = new_bundle_id + eb.substr(orig_bundle_id.size());
                        ep->set("CFBundleIdentifier", updated);
                        if (ep->contains("WKCompanionAppBundleIdentifier")) {
                            ep->set("WKCompanionAppBundleIdentifier", new_bundle_id);
                        }
                        std::string xml = Plist::to_xml(*ep, true);
                        write_all_bytes(ext_info, Bytes(xml.begin(), xml.end()), nullptr);
                    }
                }
            }
        }
    }

    // Custom App Icon spoof
    if (!opts.custom_icon_path.empty() && fs::exists(opts.custom_icon_path, ec)) {
        Bytes custom_icon;
        if (read_all_bytes(opts.custom_icon_path, custom_icon, nullptr)) {
            fs::path dest_icon = root / "SidelioCustomIcon60x60@3x.png";
            write_all_bytes(dest_icon, custom_icon, nullptr);
            PlistDict primary;
            PlistArray files;
            files.push_back(PlistValue("SidelioCustomIcon60x60@3x.png"));
            primary["CFBundleIconFiles"] = PlistValue(std::move(files));
            PlistDict icons;
            icons["CFBundlePrimaryIcon"] = PlistValue(std::move(primary));
            plist.set("CFBundleIcons", PlistValue(std::move(icons)));
            if (log) log(LogLevel::Info, "Applied custom App Icon");
        }
    }

    // Persist updated Info.plist (preserve XML/binary format cleanly)
    if (was_binary) {
        Bytes bpl = Plist::to_binary(plist);
        if (!write_all_bytes(info_path, bpl, err)) return false;
    } else {
        std::string xml = Plist::to_xml(plist, true);
        if (!write_all_bytes(info_path, Bytes(xml.begin(), xml.end()), err)) return false;
    }

    // Inject tweaks (.dylib / .framework / .deb)
    std::string main_exec = plist.get("CFBundleExecutable")
                                ? plist.get("CFBundleExecutable")->as_string()
                                : root.stem().string();
    fs::path main_exec_path = root / main_exec;

    if (!opts.inject_tweaks.empty() && fs::exists(main_exec_path, ec)) {
        fs::path fw_dir = root / "Frameworks";
        fs::create_directories(fw_dir, ec);

        std::vector<fs::path> tweaks_to_inject;
        for (const auto& tpath_str : opts.inject_tweaks) {
            fs::path tp(tpath_str);
            if (!fs::exists(tp, ec)) {
                if (log) log(LogLevel::Warning, "Tweak not found, skipping: " + tpath_str);
                continue;
            }
            std::string ext = tp.extension().string();
            if (ext == ".deb") {
                std::vector<std::string> extracted;
                fs::path deb_tmp = root.parent_path() / ("_sidelio_deb_" + tp.stem().string());
                if (extract_deb_tweaks(tpath_str, deb_tmp.string(), extracted, err)) {
                    for (const auto& d : extracted) tweaks_to_inject.emplace_back(d);
                    if (log) log(LogLevel::Info, "Extracted " + std::to_string(extracted.size()) + " dylib(s) from " + tp.filename().string());
                }
            } else {
                tweaks_to_inject.push_back(tp);
            }
        }

        for (const auto& tp : tweaks_to_inject) {
            std::string ext = tp.extension().string();
            if (ext == ".dylib") {
                fs::path dest = fw_dir / tp.filename();
                fs::copy_file(tp, dest, fs::copy_options::overwrite_existing, ec);
                // Rewrite CydiaSubstrate references if present so tweaks load jailed via bundled substrate/ellekit
                MachoSigner::rewrite_dylib_path(
                    dest.string(),
                    "/Library/Frameworks/CydiaSubstrate.framework/CydiaSubstrate",
                    "@rpath/CydiaSubstrate.framework/CydiaSubstrate");
                std::string load_path = "@executable_path/Frameworks/" + tp.filename().string();
                if (!MachoSigner::inject_dylib(main_exec_path.string(), load_path, opts.use_weak_dylib, err)) {
                    return false;
                }
                if (log) log(LogLevel::Success, "Injected dylib: " + load_path);
            } else if (ext == ".framework" && fs::is_directory(tp, ec)) {
                fs::path dest = fw_dir / tp.filename();
                fs::remove_all(dest, ec);
                fs::copy(tp, dest, fs::copy_options::recursive, ec);
                std::string fw_bin = tp.stem().string();
                std::string load_path = "@executable_path/Frameworks/" + tp.filename().string() + "/" + fw_bin;
                if (!MachoSigner::inject_dylib(main_exec_path.string(), load_path, opts.use_weak_dylib, err)) {
                    return false;
                }
                if (log) log(LogLevel::Success, "Injected framework: " + load_path);
            }
        }
    }

    out_final_bundle_id = new_bundle_id;
    out_final_display_name = plist.get("CFBundleDisplayName")
                                 ? plist.get("CFBundleDisplayName")->as_string()
                                 : (plist.get("CFBundleName") ? plist.get("CFBundleName")->as_string() : root.stem().string());
    return true;
}

std::string IpaPatcher::build_effective_entitlements(const ProvisioningProfileInfo& profile,
                                                     const std::string& bundle_id,
                                                     bool enable_jit) {
    PlistValue ent;
    if (!profile.entitlements_xml.empty()) {
        if (auto parsed = Plist::parse_xml(profile.entitlements_xml)) {
            ent = std::move(*parsed);
        }
    }
    if (!ent.is_dict()) ent = PlistDict{};

    std::string team_prefix;
    if (!profile.team_ids.empty()) {
        team_prefix = profile.team_ids[0];
    } else if (auto* tp = ent.get("com.apple.developer.team-identifier")) {
        team_prefix = tp->as_string();
    }
    if (!team_prefix.empty() && !bundle_id.empty()) {
        std::string full_app_id = team_prefix + "." + bundle_id;
        ent.set("application-identifier", full_app_id);
        ent.set("com.apple.developer.team-identifier", team_prefix);
        // Replace wildcard keychain-access-groups with exact app ID
        PlistArray kcg;
        kcg.push_back(PlistValue(full_app_id));
        ent.set("keychain-access-groups", PlistValue(std::move(kcg)));
    }
    if (enable_jit) {
        ent.set("get-task-allow", true);
    }
    return Plist::to_xml(ent, true);
}

} // namespace sidelio
