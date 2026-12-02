#include "sidelio/ota_relay.hpp"

#include <atomic>
#include <chrono>
#include <csignal>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

using namespace sidelio;

namespace {
std::atomic<bool> g_stop{false};
void on_signal(int) { g_stop.store(true); }

std::string get_arg(const std::vector<std::string>& args, const std::string& flag, const std::string& def = "") {
    for (size_t i = 0; i + 1 < args.size(); ++i) {
        if (args[i] == flag) return args[i + 1];
    }
    return def;
}
bool has_flag(const std::vector<std::string>& args, const std::string& flag) {
    for (const auto& a : args) if (a == flag) return true;
    return false;
}
} // namespace

int main(int argc, char** argv) {
    std::vector<std::string> args(argv + 1, argv + argc);
    if (has_flag(args, "-h") || has_flag(args, "--help")) {
        std::cout << "Sidelio OTA & Zero-Trust Relay Server v" << kVersion << " by " << kDeveloperName << "\n\n"
                  << "Usage: sidelio-server [options]\n"
                  << "  --bind <addr>       Bind address (default: 0.0.0.0)\n"
                  << "  --port <port>       Listen port (default: 8443)\n"
                  << "  --public-url <url>  Public HTTPS base URL (e.g. https://relay.mydomain.com)\n"
                  << "  --cert <file.pem>   TLS certificate PEM (auto-generates self-signed if omitted)\n"
                  << "  --key <file.pem>    TLS private key PEM\n"
                  << "  --http              Run plain HTTP (when behind Cloudflare Tunnel / nginx TLS)\n"
                  << "  --token <secret>    Optional Bearer token to restrict uploads\n"
                  << "  --storage <dir>     Temporary IPA staging directory\n";
        return 0;
    }

    RelayServerConfig cfg;
    cfg.bind_address = get_arg(args, "--bind", "0.0.0.0");
    cfg.port = static_cast<uint16_t>(std::stoi(get_arg(args, "--port", "8443")));
    cfg.public_base_url = get_arg(args, "--public-url");
    cfg.tls_cert_pem_path = get_arg(args, "--cert");
    cfg.tls_key_pem_path = get_arg(args, "--key");
    cfg.auth_token = get_arg(args, "--token");
    cfg.storage_dir = get_arg(args, "--storage");
    cfg.use_https = !has_flag(args, "--http");
    cfg.enable_anisette_proxy = !has_flag(args, "--no-anisette");

    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);

    OtaRelayServer server;
    std::string err;
    auto logger = [](LogLevel lvl, const std::string& msg) {
        const char* p = "[INFO] ";
        if (lvl == LogLevel::Success) p = "[OK]   ";
        else if (lvl == LogLevel::Warning) p = "[WARN] ";
        else if (lvl == LogLevel::Error) p = "[ERR]  ";
        std::cout << p << msg << std::endl;
    };

    if (!server.start(cfg, logger, &err)) {
        std::cerr << "Fatal: " << err << "\n";
        return 1;
    }

    std::cout << "\nSidelio Relay Server v" << kVersion << " (by " << kDeveloperName << ") is active!\n"
              << "  Base URL       : " << server.base_url() << "\n"
              << "  Health Check   : " << server.base_url() << "/api/v1/health\n"
              << "  Zero-Trust OTA : POST " << server.base_url() << "/api/v1/ota/upload\n"
              << "  Anisette Proxy : GET  " << server.base_url() << "/api/v1/anisette\n"
              << "  iOS Local CA   : GET  " << server.base_url() << "/ca.crt\n"
              << "Press Ctrl+C to stop.\n";

    while (!g_stop.load() && server.is_running()) {
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
    server.stop();
    std::cout << "Sidelio Relay Server stopped.\n";
    return 0;
}
