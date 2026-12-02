#include "sidelio/crypto.hpp"
#include "sidelio/ipa_patcher.hpp"
#include "sidelio/sidelio_engine.hpp"

#include <csignal>
#include <iostream>
#include <string>
#include <vector>

using namespace sidelio;

namespace {

void print_banner() {
    std::cout << "\033[1;35m"
              << "  ____  _     _      _ _       \n"
              << " / ___|(_) __| | ___| (_) ___  \n"
              << " \\___ \\| |/ _` |/ _ \\ | |/ _ \\ \n"
              << "  ___) | | (_| |  __/ | | (_) |\n"
              << " |____/|_|\\__,_|\\___|_|_|\\___/ \n"
              << "\033[0m"
              << "  Sidelio CLI v" << kVersion << "  •  C++20 iOS Sideload Engine by " << kDeveloperName << "\n\n";
}

void print_usage() {
    print_banner();
    std::cout << "Usage:\n"
              << "  sidelio-cli inspect <app.ipa>\n"
              << "  sidelio-cli devices\n"
              << "  sidelio-cli export-pairing <udid> <out.mobiledevicepairing>\n"
              << "  sidelio-cli cert-check --p12 <file.p12> [--pass <pwd>] --prov <file.mobileprovision|.mobilecert>\n"
              << "  sidelio-cli sign <in.ipa> --out <out.ipa> --p12 <cert.p12> [--pass <pwd>] --prov <profile>\n"
              << "                   [--name <Name>] [--bundle-id <id>] [--version <v>] [--min-ios <v>]\n"
              << "                   [--inject <tweak.dylib|.framework|.deb>] [--file-sharing] [--remove-plugins] [--jit]\n"
              << "  sidelio-cli install <in.ipa> [--p12 <c.p12> --pass <p> --prov <m> | --apple-id <id> --apple-pass <p>]\n"
              << "                      [--udid <udid>] [--loopback <10.7.0.1> --pairing <file>] [--relay <https://...>]\n"
              << "  sidelio-cli credits\n";
}

std::string get_arg(const std::vector<std::string>& args, const std::string& flag, const std::string& def = "") {
    for (size_t i = 0; i + 1 < args.size(); ++i) {
        if (args[i] == flag) return args[i + 1];
    }
    return def;
}

bool has_flag(const std::vector<std::string>& args, const std::string& flag) {
    for (const auto& a : args) {
        if (a == flag) return true;
    }
    return false;
}

std::vector<std::string> get_multi_arg(const std::vector<std::string>& args, const std::string& flag) {
    std::vector<std::string> out;
    for (size_t i = 0; i + 1 < args.size(); ++i) {
        if (args[i] == flag) out.push_back(args[i + 1]);
    }
    return out;
}

} // namespace

int main(int argc, char** argv) {
    std::vector<std::string> args(argv + 1, argv + argc);
    if (args.empty() || args[0] == "-h" || args[0] == "--help") {
        print_usage();
        return 0;
    }

    const std::string cmd = args[0];
    SidelioEngine engine;

    auto logger = [](LogLevel lvl, const std::string& msg) {
        const char* tag = "[*] ";
        if (lvl == LogLevel::Success) tag = "\033[1;32m[+]\033[0m ";
        else if (lvl == LogLevel::Warning) tag = "\033[1;33m[!]\033[0m ";
        else if (lvl == LogLevel::Error) tag = "\033[1;31m[-]\033[0m ";
        std::cout << tag << msg << "\n";
    };

    if (cmd == "credits") {
        print_banner();
        std::cout << "Developer : " << kDeveloperName << "\n"
                  << "Project   : Sidelio — Next-generation cross-platform C++20 iOS Sideloader\n"
                  << "Platforms : Windows, Linux, macOS, iOS On-Device (Tri-Core Engine) & Relay Server\n"
                  << "Repo      : " << kRepoUrl << "\n";
        return 0;
    }

    if (cmd == "inspect" && args.size() >= 2) {
        IPAInfo info;
        std::string err;
        if (!engine.inspect_ipa(args[1], info, &err)) {
            std::cerr << "Error: " << err << "\n";
            return 1;
        }
        std::cout << "App Name     : " << info.display_name << "\n"
                  << "Bundle ID    : " << info.bundle_id << "\n"
                  << "Version      : " << info.version << " (" << info.build_number << ")\n"
                  << "Executable   : " << info.executable << "\n"
                  << "Min iOS      : " << info.min_ios_version << "\n"
                  << "IPA Size     : " << (info.file_size_bytes / 1024) << " KB\n"
                  << "Frameworks   : " << info.frameworks.size() << "\n"
                  << "PlugIns      : " << info.plugins.size() << "\n"
                  << "App Icon     : " << info.icon_width << "x" << info.icon_height << " RGBA\n";
        return 0;
    }

    if (cmd == "devices") {
        std::string err;
        auto devs = engine.list_devices(&err);
        if (devs.empty()) {
            std::cout << "No iOS devices detected." << (err.empty() ? "" : (" (" + err + ")")) << "\n";
            return 0;
        }
        for (const auto& d : devs) {
            std::cout << "• " << d.name << " (" << d.product_name << ", iOS " << d.ios_version << ")\n"
                      << "  UDID: " << d.udid << "  |  " << d.connection_type
                      << "  |  Paired: " << (d.paired ? "Yes" : "No") << "\n";
        }
        return 0;
    }

    if (cmd == "export-pairing" && args.size() >= 3) {
        std::string err;
        if (!engine.export_pairing_file(args[1], args[2], &err)) {
            std::cerr << "Error: " << err << "\n";
            return 1;
        }
        std::cout << "Exported pairing file to: " << args[2] << "\n";
        return 0;
    }

    if (cmd == "cert-check") {
        std::string p12 = get_arg(args, "--p12");
        std::string pass = get_arg(args, "--pass");
        std::string prov = get_arg(args, "--prov");
        if (p12.empty() || prov.empty()) {
            std::cerr << "Missing --p12 or --prov\n";
            return 1;
        }
        SigningCertificate cert;
        std::string err;
        if (!Crypto::load_signing_identity(p12, pass, prov, cert, &err)) {
            std::cerr << "Invalid certificate: " << err << "\n";
            return 1;
        }
        std::string ocsp_detail;
        OcspStatus st = Crypto::check_ocsp_revocation(cert, ocsp_detail);
        std::cout << "Common Name  : " << cert.common_name << "\n"
                  << "Organization : " << cert.organization << "\n"
                  << "Team ID      : " << cert.team_id << "\n"
                  << "Profile Name : " << cert.profile.name << "\n"
                  << "App ID       : " << cert.profile.application_identifier << "\n"
                  << "Days Left    : " << cert.days_remaining() << "\n"
                  << "Devices      : " << (cert.profile.provisions_all_devices ? "ALL (Enterprise)" : std::to_string(cert.profile.provisioned_devices.size())) << "\n"
                  << "OCSP Status  : " << (st == OcspStatus::Good ? "GOOD" : (st == OcspStatus::Revoked ? "REVOKED" : "UNKNOWN"))
                  << " (" << ocsp_detail << ")\n";
        return 0;
    }

    if ((cmd == "sign" || cmd == "install") && args.size() >= 2) {
        print_banner();
        SideloadRequest req;
        req.ipa_path = args[1];
        req.patch.custom_display_name = get_arg(args, "--name");
        req.patch.custom_bundle_id = get_arg(args, "--bundle-id");
        req.patch.custom_version = get_arg(args, "--version");
        req.patch.custom_min_ios = get_arg(args, "--min-ios");
        req.patch.inject_tweaks = get_multi_arg(args, "--inject");
        req.patch.enable_file_sharing = has_flag(args, "--file-sharing");
        req.patch.remove_plugins = has_flag(args, "--remove-plugins");
        req.patch.enable_jit_entitlement = has_flag(args, "--jit");
        req.patch.use_weak_dylib = has_flag(args, "--weak");

        std::string p12 = get_arg(args, "--p12");
        std::string prov = get_arg(args, "--prov");
        std::string pass = get_arg(args, "--pass");
        if (!p12.empty() && !prov.empty()) {
            SigningCertificate imported;
            std::string cerr;
            if (!engine.vault().import_certificate("CLI Cert", p12, pass, prov, imported, &cerr)) {
                std::cerr << "Certificate error: " << cerr << "\n";
                return 1;
            }
            req.use_paid_cert = true;
            req.cert_vault_id = imported.id;
        } else {
            req.use_paid_cert = false;
            req.apple_id = get_arg(args, "--apple-id");
            req.apple_password = get_arg(args, "--apple-pass");
        }

        if (cmd == "sign") {
            req.method = InstallMethod::ExportSignedIpa;
            req.output_ipa_path = get_arg(args, "--out", "signed.ipa");
        } else {
            std::string loopback = get_arg(args, "--loopback");
            std::string relay = get_arg(args, "--relay");
            if (!loopback.empty()) {
                req.method = InstallMethod::LoopbackLockdown;
                req.loopback_host = loopback;
                req.pairing_file_path = get_arg(args, "--pairing");
            } else if (!relay.empty()) {
                req.method = InstallMethod::RelayServerOta;
                req.relay_server_url = relay;
            } else {
                req.method = InstallMethod::UsbOrWifiLockdown;
                req.target_device_udid = get_arg(args, "--udid");
            }
        }

        auto twofa = [](const std::string& prompt) -> std::string {
            std::cout << prompt << ": ";
            std::string code;
            std::cin >> code;
            return code;
        };

        auto res = engine.execute_sideload(req, twofa, logger, nullptr);
        if (!res.success) {
            std::cerr << "Failed: " << res.error_message << "\n";
            return 1;
        }
        std::cout << "\033[1;32mDone in " << res.elapsed_seconds << "s!\033[0m\n";
        if (!res.signed_ipa_path.empty()) std::cout << "Signed IPA : " << res.signed_ipa_path << "\n";
        if (!res.ota_itms_url.empty()) std::cout << "OTA URL    : " << res.ota_itms_url << "\n";
        return 0;
    }

    print_usage();
    return 1;
}
