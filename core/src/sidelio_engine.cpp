#include "sidelio/sidelio_engine.hpp"
#include "sidelio/afc.hpp"
#include "sidelio/crypto.hpp"
#include "sidelio/instproxy.hpp"
#include "sidelio/ipa_patcher.hpp"
#include "sidelio/lockdown.hpp"
#include "sidelio/macho_signer.hpp"
#include "sidelio/zip_archive.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <ctime>
#include <filesystem>

namespace fs = std::filesystem;

namespace sidelio {

namespace {
std::string norm_apple_id_key(std::string s) {
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.pop_back();
    size_t i = 0;
    while (i < s.size() && std::isspace(static_cast<unsigned char>(s[i]))) ++i;
    s = s.substr(i);
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return s;
}
} // namespace

SidelioEngine::SidelioEngine(const std::string& data_dir) : vault_(data_dir) {}
SidelioEngine::~SidelioEngine() { local_relay_.stop(); }

std::vector<DeviceInfo> SidelioEngine::list_devices(std::string* err) {
    return LockdownClient::discover_devices(err);
}

bool SidelioEngine::inspect_ipa(const std::string& ipa_path, IPAInfo& out_info, std::string* err) {
    return IpaPatcher::inspect_ipa(ipa_path, out_info, err);
}

AuthStatus SidelioEngine::login_apple_id(const std::string& apple_id,
                                         const std::string& password,
                                         const TwoFactorCallback& two_factor_cb,
                                         const LogCallback& log,
                                         std::string* err) {
    std::string id_key = norm_apple_id_key(apple_id);
    std::vector<std::string> servers;
    if (!vault_.anisette_server.empty()) servers.push_back(vault_.anisette_server);
    for (const auto& s : AnisetteClient::default_servers()) {
        if (s != vault_.anisette_server) servers.push_back(s);
    }

    auto mode = (vault_.client_info_mode == 1) ? ClientInfoMode::MacXcode : ClientInfoMode::WindowsICloud;
    AppleAuthSession session;
    AuthStatus st = AppleAuthClient::login(id_key, password, servers, mode, two_factor_cb, session, log, err);
    if (st == AuthStatus::Success) {
        apple_sessions_[id_key] = session;

        AppleAccount acc;
        acc.apple_id = id_key;
        acc.anisette_server = session.anisette_server;
        acc.last_login = static_cast<int64_t>(std::time(nullptr));

        std::vector<AppleTeam> teams;
        if (AppleAuthClient::list_teams(session, teams, nullptr) && !teams.empty()) {
            acc.team_id = teams[0].team_id;
            acc.team_name = teams[0].name;
            acc.is_paid_developer = !teams[0].is_free;
        }
        vault_.upsert_account(acc);
    }
    return st;
}

bool SidelioEngine::has_active_apple_session(const std::string& apple_id) const {
    return apple_sessions_.find(norm_apple_id_key(apple_id)) != apple_sessions_.end();
}

const AppleAuthSession* SidelioEngine::get_apple_session(const std::string& apple_id) const {
    auto it = apple_sessions_.find(norm_apple_id_key(apple_id));
    return (it == apple_sessions_.end()) ? nullptr : &it->second;
}

SideloadResult SidelioEngine::execute_sideload(const SideloadRequest& req,
                                               const TwoFactorCallback& two_factor_cb,
                                               const LogCallback& log,
                                               const ProgressCallback& progress) {
    auto t0 = std::chrono::steady_clock::now();
    SideloadResult res;

    auto report = [&](float p, const std::string& stage) {
        if (progress) progress(p, stage);
    };
    auto emit = [&](LogLevel lvl, const std::string& msg) {
        if (log) log(lvl, msg);
    };

    // 1. Inspect IPA
    report(0.05f, "Inspecting IPA...");
    IPAInfo ipa_info;
    if (!IpaPatcher::inspect_ipa(req.ipa_path, ipa_info, &res.error_message)) {
        emit(LogLevel::Error, res.error_message);
        return res;
    }
    emit(LogLevel::Info, "Loaded IPA: " + ipa_info.display_name + " (" + ipa_info.bundle_id + " v" + ipa_info.version + ")");

    // 2. Resolve target device UDID (needed for Free Apple ID provisioning / USB / Loopback)
    DeviceInfo target_device;
    bool need_lockdown = (req.method == InstallMethod::UsbOrWifiLockdown || req.method == InstallMethod::LoopbackLockdown);
    if (req.method == InstallMethod::UsbOrWifiLockdown) {
        auto devs = list_devices(&res.error_message);
        for (const auto& d : devs) {
            if (req.target_device_udid.empty() || d.udid == req.target_device_udid) {
                target_device = d;
                break;
            }
        }
        if (target_device.udid.empty()) {
            res.error_message = "No connected iOS device found. Connect your iPhone/iPad via USB or Wi-Fi.";
            emit(LogLevel::Error, res.error_message);
            return res;
        }
    }

    // 3. Acquire Signing Certificate (Paid .p12 + .mobileprovision/.mobilecert OR Free Apple ID)
    report(0.12f, "Preparing signing certificate...");
    SigningCertificate active_cert;
    if (req.use_paid_cert) {
        const SigningCertificate* found = vault_.find_certificate(req.cert_vault_id);
        if (!found) {
            res.error_message = "Selected paid certificate not found in Sidelio Vault.";
            emit(LogLevel::Error, res.error_message);
            return res;
        }
        active_cert = *found;
        if (active_cert.is_expired()) {
            res.error_message = "Selected certificate '" + active_cert.label + "' has expired.";
            emit(LogLevel::Error, res.error_message);
            return res;
        }
        emit(LogLevel::Info, "Using Paid/Custom Certificate: " + active_cert.label +
             " (Team " + active_cert.team_id + ", " + std::to_string(active_cert.days_remaining()) + "d left)");
    } else {
        // Free Apple ID flow (Sideloadly style!)
        if (!has_active_apple_session(req.apple_id)) {
            std::string login_err;
            AuthStatus st = login_apple_id(req.apple_id, req.apple_password, two_factor_cb, log, &login_err);
            if (st != AuthStatus::Success) {
                res.error_message = login_err.empty() ? "Apple ID authentication failed" : login_err;
                emit(LogLevel::Error, res.error_message);
                return res;
            }
        }
        const AppleAuthSession* sess = get_apple_session(req.apple_id);
        std::string desired_bid = !req.patch.custom_bundle_id.empty() ? req.patch.custom_bundle_id : ipa_info.bundle_id;
        std::string desired_name = !req.patch.custom_display_name.empty() ? req.patch.custom_display_name : ipa_info.display_name;
        if (!AppleAuthClient::provision_for_app(*sess, target_device.udid, target_device.name,
                                                desired_bid, desired_name,
                                                (fs::path(vault_.data_dir()) / "apple_certs").string(),
                                                active_cert, log, &res.error_message)) {
            emit(LogLevel::Error, res.error_message);
            return res;
        }
    }

    // 4. Extract IPA into isolated working directory
    std::error_code ec;
    fs::path work_dir = fs::path(vault_.data_dir()) / "work" / Crypto::random_uuid_upper();
    fs::create_directories(work_dir, ec);
    auto cleanup_work = [&]() { fs::remove_all(work_dir, ec); };

    report(0.22f, "Extracting IPA payload...");
    if (!ZipArchive::extract_all(req.ipa_path, work_dir.string(),
                                 [&](float p, const std::string& st) { report(0.22f + p * 0.15f, st); },
                                 &res.error_message)) {
        cleanup_work();
        emit(LogLevel::Error, res.error_message);
        return res;
    }

    std::string app_dir = IpaPatcher::find_app_dir(work_dir.string());
    if (app_dir.empty()) {
        cleanup_work();
        res.error_message = "Extracted IPA missing Payload/*.app directory";
        emit(LogLevel::Error, res.error_message);
        return res;
    }

    // 5. Apply Sideloadly++ patches & dylib/deb tweak injection
    report(0.40f, "Applying Sideloadly++ patches & tweaks...");
    PatchOptions effective_patch = req.patch;
    if (!req.use_paid_cert && effective_patch.custom_bundle_id.empty()) {
        effective_patch.force_unique_bundle_id = true;
    }
    if (!IpaPatcher::apply_patches(app_dir, effective_patch, active_cert.team_id,
                                   res.final_bundle_id, res.final_display_name, log, &res.error_message)) {
        cleanup_work();
        emit(LogLevel::Error, res.error_message);
        return res;
    }

    // 6. Native C++20 Mach-O Code Signing
    report(0.50f, "Signing Mach-O binaries & frameworks...");
    std::string ent_xml = IpaPatcher::build_effective_entitlements(
        active_cert.profile, res.final_bundle_id, req.patch.enable_jit_entitlement);

    if (!MachoSigner::sign_app_bundle(app_dir, active_cert, ent_xml, log,
                                      [&](float p, const std::string& st) { report(0.50f + p * 0.18f, st); },
                                      &res.error_message)) {
        cleanup_work();
        emit(LogLevel::Error, res.error_message);
        return res;
    }

    // 7. Repack signed IPA
    fs::path signed_ipa_dest;
    if (req.method == InstallMethod::ExportSignedIpa && !req.output_ipa_path.empty()) {
        signed_ipa_dest = req.output_ipa_path;
    } else {
        fs::path out_dir = fs::path(vault_.data_dir()) / "signed_ipas";
        fs::create_directories(out_dir, ec);
        signed_ipa_dest = out_dir / (res.final_bundle_id + "_signed.ipa");
    }

    report(0.70f, "Repacking signed IPA...");
    if (!ZipArchive::create_from_directory(work_dir.string(), signed_ipa_dest.string(),
                                           req.patch.compression_level,
                                           [&](float p, const std::string& st) { report(0.70f + p * 0.12f, st); },
                                           &res.error_message)) {
        cleanup_work();
        emit(LogLevel::Error, res.error_message);
        return res;
    }
    cleanup_work();
    res.signed_ipa_path = signed_ipa_dest.string();
    emit(LogLevel::Success, "Signed IPA ready: " + res.signed_ipa_path);

    // 8. Dispatch to chosen Installation Engine!
    if (req.method == InstallMethod::ExportSignedIpa) {
        report(1.0f, "Exported signed IPA!");
        res.success = true;
    } else if (need_lockdown) {
        LockdownClient ld;
        if (req.method == InstallMethod::UsbOrWifiLockdown) {
            report(0.83f, "Connecting to " + target_device.name + "...");
            if (!ld.connect_usb(target_device.mux_device_id, target_device.udid, &res.error_message)) {
                emit(LogLevel::Error, res.error_message);
                return res;
            }
        } else {
            // On-Device iOS Loopback VPN Lockdown Tunnel (e.g. 10.7.0.1:62078 + Pairing File!)
            std::string pfile = !req.pairing_file_path.empty() ? req.pairing_file_path : vault_.pairing_file_path;
            auto pair = PairRecord::load_file(pfile, &res.error_message);
            if (!pair) {
                emit(LogLevel::Error, "Loopback VPN requires a valid .mobiledevicepairing file: " + res.error_message);
                return res;
            }
            std::string host = !req.loopback_host.empty() ? req.loopback_host : vault_.loopback_host;
            report(0.83f, "Connecting via Loopback Lockdown (" + host + ":62078)...");
            if (!ld.connect_network(host, *pair, 62078, &res.error_message)) {
                emit(LogLevel::Error, res.error_message);
                return res;
            }
        }

        if (!ld.start_session(&res.error_message)) {
            emit(LogLevel::Error, res.error_message);
            return res;
        }

        // Install provisioning profile via misagent if present
        if (!active_cert.profile.raw_data.empty()) {
            if (auto mis = ld.start_service("com.apple.misagent", nullptr)) {
                MisagentClient mc(std::move(mis));
                mc.install_profile(active_cert.profile.raw_data, nullptr);
            }
        }

        // Upload signed IPA via AFC into /PublicStaging/
        auto afc_stream = ld.start_service("com.apple.afc", &res.error_message);
        if (!afc_stream) {
            emit(LogLevel::Error, res.error_message);
            return res;
        }
        AfcClient afc(std::move(afc_stream));
        afc.make_dir("PublicStaging", nullptr);
        std::string remote_ipa = "PublicStaging/" + res.final_bundle_id + ".ipa";
        if (!afc.upload_file(res.signed_ipa_path, remote_ipa,
                             [&](float p, const std::string& st) { report(0.84f + p * 0.08f, st); },
                             &res.error_message)) {
            emit(LogLevel::Error, res.error_message);
            return res;
        }

        // Trigger iOS installation_proxy
        auto ip_stream = ld.start_service("com.apple.mobile.installation_proxy", &res.error_message);
        if (!ip_stream) {
            emit(LogLevel::Error, res.error_message);
            return res;
        }
        InstallationProxyClient inst(std::move(ip_stream));
        if (!inst.install_ipa(remote_ipa,
                              [&](float p, const std::string& st) { report(0.92f + p * 0.08f, st); },
                              log, &res.error_message)) {
            return res;
        }
        res.success = true;
    } else if (req.method == InstallMethod::LocalHttpsOta) {
        // KSign / Feather Zero-Pairing Semi-Local Engine:
        // Serves the signed IPA over local loopback HTTP (127.0.0.1:<port>, or Wi-Fi IP if enabled)
        // and uses a trusted HTTPS plist generator (https://api.palera.in/genPlist) for itms-services://.
        // ZERO pairing file, ZERO VPN, ZERO root CA profile, ZERO IPA upload!
        std::string bind_addr = vault_.ksign_use_lan_ip ? "0.0.0.0" : "127.0.0.1";
        std::string host_ip = vault_.ksign_use_lan_ip ? OtaRelayServer::detect_local_lan_ip() : "127.0.0.1";
        bool need_restart = !local_relay_.is_running() ||
                            local_relay_.config().use_https ||
                            local_relay_.config().bind_address != bind_addr ||
                            local_relay_.config().public_host != host_ip;
        if (need_restart) {
            RelayServerConfig rcfg;
            rcfg.bind_address = bind_addr;
            rcfg.public_host = host_ip;
            rcfg.port = 8088; // Auto-falls back to any free port if 8088 is occupied
            rcfg.use_https = false;
            rcfg.storage_dir = (fs::path(vault_.data_dir()) / "local_ota").string();
            if (!local_relay_.start(rcfg, log, &res.error_message)) {
                emit(LogLevel::Error, res.error_message);
                return res;
            }
        }
        std::string plist_srv = !req.ksign_plist_server.empty() ? req.ksign_plist_server : vault_.ksign_plist_server;
        if (plist_srv.empty()) plist_srv = "https://api.palera.in/genPlist";

        std::string ver = !req.patch.custom_version.empty() ? req.patch.custom_version : ipa_info.version;
        local_relay_.register_ksign_local_ipa(
            res.signed_ipa_path, res.final_bundle_id, res.final_display_name, ver,
            plist_srv, res.ota_itms_url, res.ota_install_page_url, false);

        emit(LogLevel::Success, "KSign Zero-Pair pronto su " + local_relay_.base_url() + " (nessun pairing file richiesto!)");
        report(1.0f, "Pronto! Conferma l'installazione su iOS...");
        res.success = true;
    } else if (req.method == InstallMethod::RelayServerOta) {
        // Zero-Trust Cloud/LAN Relay Bridge
        std::string rurl = !req.relay_server_url.empty() ? req.relay_server_url : vault_.relay_server_url;
        if (rurl.empty()) {
            res.error_message = "No Sidelio Relay Server URL configured.";
            emit(LogLevel::Error, res.error_message);
            return res;
        }
        if (!OtaRelayServer::upload_to_relay(
                rurl, res.signed_ipa_path, res.final_bundle_id, res.final_display_name,
                !req.patch.custom_version.empty() ? req.patch.custom_version : ipa_info.version,
                "", res.ota_itms_url,
                [&](float p, const std::string& st) { report(0.84f + p * 0.16f, st); },
                &res.error_message)) {
            emit(LogLevel::Error, res.error_message);
            return res;
        }
        emit(LogLevel::Success, "Relay OTA URL ready: " + res.ota_itms_url);
        res.success = true;
    }

    if (res.success) {
        InstalledAppInfo tracked;
        tracked.bundle_id = res.final_bundle_id;
        tracked.display_name = res.final_display_name;
        tracked.version = !req.patch.custom_version.empty() ? req.patch.custom_version : ipa_info.version;
        tracked.team_id = active_cert.team_id;
        tracked.signer_identity = active_cert.label;
        tracked.is_sideloaded = true;
        tracked.installed_at = static_cast<int64_t>(std::time(nullptr));
        tracked.expires_at = (active_cert.type == CertSourceType::FreeAppleID)
                                 ? (tracked.installed_at + 7LL * 86400LL)
                                 : active_cert.not_after;
        tracked.source_ipa_path = req.ipa_path;
        vault_.track_installed_app(tracked);
    }

    auto t1 = std::chrono::steady_clock::now();
    res.elapsed_seconds = std::chrono::duration<double>(t1 - t0).count();
    return res;
}

bool SidelioEngine::list_device_apps(const DeviceInfo& device,
                                     std::vector<InstalledAppInfo>& out_apps,
                                     const std::string& pairing_file_path,
                                     std::string* err) {
    LockdownClient ld;
    if (device.connection_type == "Loopback") {
        auto pair = PairRecord::load_file(
            !pairing_file_path.empty() ? pairing_file_path : vault_.pairing_file_path, err);
        if (!pair) return false;
        if (!ld.connect_network(device.network_address.empty() ? vault_.loopback_host : device.network_address,
                                *pair, 62078, err)) return false;
    } else {
        if (!ld.connect_usb(device.mux_device_id, device.udid, err)) return false;
    }
    if (!ld.start_session(err)) return false;
    auto stream = ld.start_service("com.apple.mobile.installation_proxy", err);
    if (!stream) return false;
    InstallationProxyClient inst(std::move(stream));
    return inst.browse_apps(out_apps, true, err);
}

bool SidelioEngine::uninstall_device_app(const DeviceInfo& device,
                                         const std::string& bundle_id,
                                         const std::string& pairing_file_path,
                                         std::string* err) {
    LockdownClient ld;
    if (device.connection_type == "Loopback") {
        auto pair = PairRecord::load_file(
            !pairing_file_path.empty() ? pairing_file_path : vault_.pairing_file_path, err);
        if (!pair) return false;
        if (!ld.connect_network(device.network_address.empty() ? vault_.loopback_host : device.network_address,
                                *pair, 62078, err)) return false;
    } else {
        if (!ld.connect_usb(device.mux_device_id, device.udid, err)) return false;
    }
    if (!ld.start_session(err)) return false;
    auto stream = ld.start_service("com.apple.mobile.installation_proxy", err);
    if (!stream) return false;
    InstallationProxyClient inst(std::move(stream));
    bool ok = inst.uninstall_app(bundle_id, nullptr, err);
    if (ok) vault_.untrack_app(bundle_id);
    return ok;
}

bool SidelioEngine::export_pairing_file(const std::string& udid,
                                        const std::string& dest_path,
                                        std::string* err) {
    return LockdownClient::export_pairing_file(udid, dest_path, err);
}

} // namespace sidelio
