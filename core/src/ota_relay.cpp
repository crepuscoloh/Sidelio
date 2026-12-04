#define CPPHTTPLIB_OPENSSL_SUPPORT

#include "sidelio/ota_relay.hpp"
#include "sidelio/anisette.hpp"
#include "sidelio/crypto.hpp"
#include "sidelio/plist.hpp"

#include "httplib.h"
#include "json.hpp"

#include <cctype>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <sstream>

#if !defined(_WIN32)
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#endif

namespace fs = std::filesystem;

namespace sidelio {

struct OtaRelayServer::Impl {
    std::unique_ptr<httplib::Server> http_srv;
    std::unique_ptr<httplib::SSLServer> https_srv;
    std::string temp_cert_file;
    std::string temp_key_file;

    httplib::Server* active() {
        return https_srv ? static_cast<httplib::Server*>(https_srv.get()) : http_srv.get();
    }
};

namespace {

bool split_url(const std::string& url, std::string& host_base, std::string& path) {
    auto pos = url.find("://");
    if (pos == std::string::npos) return false;
    auto slash = url.find('/', pos + 3);
    if (slash == std::string::npos) {
        host_base = url;
        path = "/";
    } else {
        host_base = url.substr(0, slash);
        path = url.substr(slash);
    }
    return true;
}

std::string html_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        switch (c) {
            case '&': out += "&amp;"; break;
            case '<': out += "&lt;"; break;
            case '>': out += "&gt;"; break;
            case '"': out += "&quot;"; break;
            case '\'': out += "&#39;"; break;
            default: out.push_back(c); break;
        }
    }
    return out;
}

} // namespace

OtaRelayServer::OtaRelayServer() : impl_(std::make_unique<Impl>()) {}
OtaRelayServer::~OtaRelayServer() { stop(); }

void OtaRelayServer::set_delivery_callback(DeliveryCallback cb) {
    std::lock_guard<std::mutex> lk(mutex_);
    delivery_cb_ = std::move(cb);
}

std::string OtaRelayServer::detect_local_lan_ip() {
#if !defined(_WIN32)
    struct ifaddrs* ifaddr = nullptr;
    if (getifaddrs(&ifaddr) == 0 && ifaddr) {
        std::string en0_ip, pdp_ip, fallback_ip;
        for (struct ifaddrs* ptr = ifaddr; ptr != nullptr; ptr = ptr->ifa_next) {
            if (!ptr->ifa_addr || ptr->ifa_addr->sa_family != AF_INET) continue;
            auto* sin = reinterpret_cast<struct sockaddr_in*>(ptr->ifa_addr);
            char buf[INET_ADDRSTRLEN]{};
            if (!inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf))) continue;
            std::string ip(buf);
            if (ip.rfind("127.", 0) == 0 || ip.rfind("169.254.", 0) == 0) continue;
            std::string ifname = ptr->ifa_name ? ptr->ifa_name : "";
            if (ifname == "en0" && en0_ip.empty()) en0_ip = ip;
            else if (ifname == "pdp_ip0" && pdp_ip.empty()) pdp_ip = ip;
            else if (fallback_ip.empty()) fallback_ip = ip;
        }
        freeifaddrs(ifaddr);
        if (!en0_ip.empty()) return en0_ip;
        if (!pdp_ip.empty()) return pdp_ip;
        if (!fallback_ip.empty()) return fallback_ip;
    }
#endif
    return "127.0.0.1";
}

std::string OtaRelayServer::url_encode(const std::string& value) {
    std::ostringstream escaped;
    escaped.fill('0');
    escaped << std::hex;
    for (unsigned char c : value) {
        if (std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
            escaped << c;
        } else {
            escaped << std::uppercase << '%' << std::setw(2) << int(c) << std::nouppercase;
        }
    }
    return escaped.str();
}

std::string OtaRelayServer::build_ksign_manifest_url(const std::string& plist_server_url,
                                                     const std::string& ipa_http_url,
                                                     const std::string& bundle_id,
                                                     const std::string& version,
                                                     const std::string& display_name) {
    std::string base = plist_server_url.empty() ? "https://api.palera.in/genPlist" : plist_server_url;
    char sep = (base.find('?') == std::string::npos) ? '?' : '&';
    return base + sep +
           "bundleid=" + url_encode(bundle_id.empty() ? "com.sidelio.app" : bundle_id) +
           "&name=" + url_encode(display_name.empty() ? "Sidelio App" : display_name) +
           "&version=" + url_encode(version.empty() ? "1.0" : version) +
           "&fetchurl=" + url_encode(ipa_http_url);
}

std::string OtaRelayServer::build_manifest_plist(const std::string& ipa_https_url,
                                                 const std::string& bundle_id,
                                                 const std::string& version,
                                                 const std::string& display_name,
                                                 const std::string& icon_url) {
    PlistArray assets;
    {
        PlistDict pkg;
        pkg["kind"] = PlistValue("software-package");
        pkg["url"] = PlistValue(ipa_https_url);
        assets.push_back(PlistValue(std::move(pkg)));
    }
    if (!icon_url.empty()) {
        PlistDict icon;
        icon["kind"] = PlistValue("display-image");
        icon["url"] = PlistValue(icon_url);
        assets.push_back(PlistValue(std::move(icon)));
    }

    PlistDict meta;
    meta["bundle-identifier"] = PlistValue(bundle_id.empty() ? "com.sidelio.app" : bundle_id);
    meta["bundle-version"] = PlistValue(version.empty() ? "1.0" : version);
    meta["kind"] = PlistValue("software");
    meta["title"] = PlistValue(display_name.empty() ? "Sidelio App" : display_name);

    PlistDict item;
    item["assets"] = PlistValue(std::move(assets));
    item["metadata"] = PlistValue(std::move(meta));

    PlistDict root;
    root["items"] = PlistValue(PlistArray{PlistValue(std::move(item))});
    return Plist::to_xml(PlistValue(std::move(root)), true);
}

std::string OtaRelayServer::build_itms_url(const std::string& manifest_https_url) {
    return "itms-services://?action=download-manifest&url=" + url_encode(manifest_https_url);
}

std::string OtaRelayServer::base_url() const {
    if (!config_.public_base_url.empty()) {
        std::string b = config_.public_base_url;
        while (!b.empty() && b.back() == '/') b.pop_back();
        return b;
    }
    std::string scheme = config_.use_https ? "https" : "http";
    std::string host = !config_.public_host.empty()
                           ? config_.public_host
                           : ((config_.bind_address == "0.0.0.0" || config_.bind_address.empty())
                                  ? "127.0.0.1"
                                  : config_.bind_address);
    return scheme + "://" + host + ":" + std::to_string(config_.port);
}

bool OtaRelayServer::start(const RelayServerConfig& cfg, const LogCallback& log, std::string* err) {
    stop();
    config_ = cfg;
    log_cb_ = log;

    std::error_code ec;
    if (config_.storage_dir.empty()) {
        config_.storage_dir = (fs::temp_directory_path(ec) / "sidelio_relay").string();
    }
    fs::create_directories(config_.storage_dir, ec);

    if (config_.use_https) {
        std::string cert_file = config_.tls_cert_pem_path;
        std::string key_file = config_.tls_key_pem_path;

        if (cert_file.empty() || key_file.empty() || !fs::exists(cert_file, ec)) {
            SelfSignedTlsCert tls;
            if (!Crypto::generate_self_signed_tls("sidelio.local", {"localhost", "127.0.0.1", "sidelio.local"}, tls, err)) {
                return false;
            }
            active_cert_pem_ = tls.cert_pem;
            active_key_pem_ = tls.key_pem;
            cert_file = (fs::path(config_.storage_dir) / "sidelio_relay_cert.pem").string();
            key_file = (fs::path(config_.storage_dir) / "sidelio_relay_key.pem").string();
            std::ofstream(cert_file) << active_cert_pem_;
            std::ofstream(key_file) << active_key_pem_;
            impl_->temp_cert_file = cert_file;
            impl_->temp_key_file = key_file;
        } else {
            std::ifstream cf(cert_file);
            active_cert_pem_.assign(std::istreambuf_iterator<char>(cf), {});
        }

        impl_->https_srv = std::make_unique<httplib::SSLServer>(cert_file.c_str(), key_file.c_str());
        if (!impl_->https_srv->is_valid()) {
            impl_->https_srv.reset();
            if (err) *err = "Failed to initialize HTTPS SSLServer (check TLS cert/key)";
            return false;
        }
    } else {
        impl_->http_srv = std::make_unique<httplib::Server>();
    }

    httplib::Server* srv = impl_->active();
    srv->set_payload_max_length(2ULL * 1024 * 1024 * 1024); // Up to 2 GB IPA files
    srv->set_read_timeout(30, 0);
    srv->set_write_timeout(120, 0);

    // Health endpoint
    srv->Get("/api/v1/health", [this](const httplib::Request&, httplib::Response& res) {
        nlohmann::json j = {
            {"service", "Sidelio OTA Relay"},
            {"version", kVersion},
            {"developer", kDeveloperName},
            {"https", config_.use_https},
            {"anisette_proxy", config_.enable_anisette_proxy},
        };
        res.set_content(j.dump(), "application/json");
    });

    // Download CA cert profile (optional legacy self-signed HTTPS mode)
    srv->Get("/ca.crt", [this](const httplib::Request&, httplib::Response& res) {
        res.set_header("Content-Disposition", "attachment; filename=\"Sidelio-Local-CA.crt\"");
        res.set_content(active_cert_pem_, "application/x-x509-ca-cert");
    });

    // Apple OTA manifest.plist for itms-services://
    srv->Get(R"(/ota/([A-Za-z0-9_-]+)/manifest\.plist)", [this](const httplib::Request& req, httplib::Response& res) {
        std::string token = req.matches[1];
        HostedOtaPackage pkg;
        DeliveryCallback dcb;
        {
            std::lock_guard<std::mutex> lk(mutex_);
            auto it = packages_.find(token);
            if (it == packages_.end()) {
                res.status = 404;
                res.set_content("Manifest token not found or expired", "text/plain");
                return;
            }
            pkg = it->second;
            dcb = delivery_cb_;
        }
        std::string ipa_url = base_url() + "/ota/" + token + "/app.ipa";
        std::string plist_xml = build_manifest_plist(ipa_url, pkg.bundle_id, pkg.version, pkg.display_name);
        res.set_header("Cache-Control", "no-store");
        res.set_content(plist_xml, "text/xml");
        if (dcb && req.method != "HEAD") dcb(token, "manifest");
        if (log_cb_) log_cb_(LogLevel::Info, "Served OTA manifest.plist for " + pkg.display_name + " (" + token + ")");
    });

    // Stream signed .ipa to iOS appstored / itunesstored (with full HEAD & HTTP Range support!)
    srv->Get(R"(/ota/([A-Za-z0-9_-]+)/app\.ipa)", [this](const httplib::Request& req, httplib::Response& res) {
        std::string token = req.matches[1];
        bool is_head = (req.method == "HEAD");
        HostedOtaPackage pkg;
        DeliveryCallback dcb;
        {
            std::lock_guard<std::mutex> lk(mutex_);
            auto it = packages_.find(token);
            if (it == packages_.end()) {
                res.status = 404;
                res.set_content("IPA token not found", "text/plain");
                return;
            }
            if (!is_head) it->second.download_count++;
            pkg = it->second;
            dcb = delivery_cb_;
        }
        std::error_code ec;
        if (!fs::exists(pkg.ipa_path, ec)) {
            res.status = 404;
            res.set_content("IPA file missing", "text/plain");
            return;
        }
        auto file_size = fs::file_size(pkg.ipa_path, ec);
        auto ifs = std::make_shared<std::ifstream>(pkg.ipa_path, std::ios::binary);
        if (!ifs->is_open()) {
            res.status = 500;
            return;
        }
        res.set_header("Accept-Ranges", "bytes");
        res.set_header("Cache-Control", "no-store");
        if (!is_head) {
            if (dcb) dcb(token, "downloading");
            if (log_cb_) log_cb_(LogLevel::Info, "iOS sta scaricando l'IPA firmata: " + pkg.display_name);
        }

        res.set_content_provider(
            file_size,
            "application/octet-stream",
            [ifs](size_t offset, size_t length, httplib::DataSink& sink) {
                ifs->clear();
                ifs->seekg(static_cast<std::streamoff>(offset));
                std::vector<char> buf(std::min<size_t>(length, 131072));
                ifs->read(buf.data(), static_cast<std::streamsize>(buf.size()));
                std::streamsize got = ifs->gcount();
                if (got <= 0) return false;
                sink.write(buf.data(), static_cast<size_t>(got));
                return true;
            },
            [this, token, pkg, is_head, dcb](bool success) {
                if (!is_head && success) {
                    if (dcb) dcb(token, "delivered");
                    if (log_cb_) log_cb_(LogLevel::Success, "IPA trasferita a iOS! Controlla la schermata Home.");
                }
                if (!is_head && success && pkg.delete_after_download) {
                    std::error_code ec2;
                    fs::remove(pkg.ipa_path, ec2);
                    std::lock_guard<std::mutex> lk(mutex_);
                    packages_.erase(token);
                }
            });
    });

    // KSign / Feather-style Stealth Carbon Safari handoff page (triggers itms-services:// immediately!)
    srv->Get(R"(/install/([A-Za-z0-9_-]+))", [this](const httplib::Request& req, httplib::Response& res) {
        std::string token = req.matches[1];
        HostedOtaPackage pkg;
        {
            std::lock_guard<std::mutex> lk(mutex_);
            auto it = packages_.find(token);
            if (it == packages_.end()) {
                res.status = 404;
                res.set_content("Install link expired", "text/plain");
                return;
            }
            pkg = it->second;
        }
        std::string itms = !pkg.custom_itms_url.empty()
                               ? pkg.custom_itms_url
                               : build_itms_url(base_url() + "/ota/" + token + "/manifest.plist");
        std::string safe_name = html_escape(pkg.display_name);
        std::string safe_bid = html_escape(pkg.bundle_id);
        std::string safe_ver = html_escape(pkg.version);
        std::ostringstream html;
        html << "<!DOCTYPE html><html><head><meta charset='utf-8'>"
             << "<meta name='viewport' content='width=device-width,initial-scale=1'>"
             << "<title>Sidelio Install - " << safe_name << "</title>"
             << "<style>body{background:#070708;color:#F5F5F7;font-family:-apple-system,sans-serif;"
             << "display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:20px;box-sizing:border-box}"
             << ".card{background:#141417;border:1px solid #28282E;border-radius:20px;padding:28px;max-width:360px;width:100%;text-align:center}"
             << "h2{margin:0 0 6px;font-size:20px}p{margin:6px 0;color:#9E9EA8;font-size:13px}"
             << "a.btn{display:block;margin-top:20px;padding:14px 20px;border-radius:12px;background:#F4F4F7;color:#070708;font-weight:700;text-decoration:none;font-size:15px}"
             << ".foot{font-size:11px;color:#6B6B75;margin-top:18px}</style>"
             << "<script>window.onload=function(){window.location=" << nlohmann::json(itms).dump() << ";};</script></head>"
             << "<body><div class='card'><h2>" << safe_name << "</h2><p>" << safe_bid
             << " &middot; v" << safe_ver << "</p><p>Avvio installazione iOS (KSign Zero-Pair)...</p>"
             << "<a class='btn' href='" << html_escape(itms) << "'>Installa su iPhone</a>"
             << "<p class='foot'>Sidelio by crepuscolo &middot; 100% On-Device</p></div></body></html>";
        res.set_header("Cache-Control", "no-store");
        res.set_content(html.str(), "text/html; charset=utf-8");
    });

    // Zero-Trust Signed IPA Upload Endpoint (for iOS On-Device Relay Mode)
    srv->Post("/api/v1/ota/upload", [this](const httplib::Request& req, httplib::Response& res) {
        if (!config_.auth_token.empty()) {
            auto auth = req.get_header_value("Authorization");
            if (auth != ("Bearer " + config_.auth_token)) {
                res.status = 401;
                res.set_content("{\"error\":\"Unauthorized\"}", "application/json");
                return;
            }
        }
        std::string bundle_id = req.get_header_value("X-Sidelio-Bundle-Id");
        std::string display_name = req.get_header_value("X-Sidelio-Display-Name");
        std::string version = req.get_header_value("X-Sidelio-Version");
        bool ephemeral = req.get_header_value("X-Sidelio-Ephemeral") != "0";

        std::string token = Crypto::to_hex(Crypto::random_bytes(12), false);
        fs::path ipa_dest = fs::path(config_.storage_dir) / (token + ".ipa");
        {
            std::ofstream ofs(ipa_dest, std::ios::binary | std::ios::trunc);
            ofs.write(req.body.data(), static_cast<std::streamsize>(req.body.size()));
            if (!ofs.good()) {
                res.status = 500;
                res.set_content("{\"error\":\"Failed saving IPA\"}", "application/json");
                return;
            }
        }

        HostedOtaPackage pkg;
        pkg.token = token;
        pkg.ipa_path = ipa_dest.string();
        pkg.bundle_id = bundle_id.empty() ? "com.sidelio.app" : bundle_id;
        pkg.display_name = display_name.empty() ? "Sidelio App" : display_name;
        pkg.version = version.empty() ? "1.0" : version;
        pkg.created_at = static_cast<int64_t>(std::time(nullptr));
        pkg.delete_after_download = ephemeral;
        {
            std::lock_guard<std::mutex> lk(mutex_);
            packages_[token] = pkg;
        }

        std::string manifest_url = base_url() + "/ota/" + token + "/manifest.plist";
        std::string itms_url = build_itms_url(manifest_url);
        nlohmann::json out = {
            {"ok", true},
            {"token", token},
            {"manifest_url", manifest_url},
            {"itms_url", itms_url},
            {"install_page", base_url() + "/install/" + token},
        };
        res.set_content(out.dump(), "application/json");
        if (log_cb_) log_cb_(LogLevel::Success, "Zero-Trust Relay staged signed IPA: " + pkg.display_name + " (" + token + ")");
    });

    // Optional Anisette caching proxy endpoint for iOS on-device clients
    if (config_.enable_anisette_proxy) {
        srv->Get("/api/v1/anisette", [](const httplib::Request&, httplib::Response& res) {
            AnisetteData ani;
            std::string aerr;
            if (!AnisetteClient::fetch_with_failover(AnisetteClient::default_servers(), ani, nullptr, &aerr)) {
                res.status = 502;
                res.set_content(nlohmann::json({{"error", aerr}}).dump(), "application/json");
                return;
            }
            nlohmann::json j = {
                {"X-Apple-I-MD-M", ani.machine_id},
                {"X-Apple-I-MD", ani.one_time_pwd},
                {"X-Apple-I-MD-RINFO", ani.routing_info},
                {"X-Mme-Device-Id", ani.device_id},
                {"X-Apple-I-MD-LU", ani.local_user_id},
                {"X-Apple-I-SRL-NO", ani.serial_number},
                {"X-Apple-I-Client-Time", ani.timestamp},
                {"X-Apple-Locale", ani.locale},
                {"X-Apple-I-TimeZone", ani.timezone},
            };
            res.set_content(j.dump(), "application/json");
        });
    }

    bool bound = false;
    if (config_.port != 0) {
        bound = srv->bind_to_port(config_.bind_address, config_.port);
    }
    if (!bound) {
        int ephemeral = srv->bind_to_any_port(config_.bind_address);
        if (ephemeral > 0) {
            config_.port = static_cast<uint16_t>(ephemeral);
            bound = true;
        }
    }
    if (!bound) {
        impl_->http_srv.reset();
        impl_->https_srv.reset();
        if (err) *err = "Failed to bind OTA Server on " + config_.bind_address + ":" + std::to_string(config_.port);
        return false;
    }

    running_.store(true);
    server_thread_ = std::thread([this]() {
        if (auto* s = impl_->active()) {
            s->listen_after_bind();
        }
        running_.store(false);
    });
    if (log_cb_) log_cb_(LogLevel::Success, "Sidelio OTA Server attivo su " + base_url());
    return true;
}

void OtaRelayServer::stop() {
    if (auto* s = impl_->active()) {
        s->stop();
    }
    if (server_thread_.joinable()) {
        server_thread_.join();
    }
    running_.store(false);
    impl_->https_srv.reset();
    impl_->http_srv.reset();
}

std::string OtaRelayServer::register_local_ipa(const std::string& ipa_path,
                                               const std::string& bundle_id,
                                               const std::string& display_name,
                                               const std::string& version,
                                               bool delete_after_download) {
    std::string token = Crypto::to_hex(Crypto::random_bytes(10), false);
    HostedOtaPackage pkg;
    pkg.token = token;
    pkg.ipa_path = ipa_path;
    pkg.bundle_id = bundle_id;
    pkg.display_name = display_name;
    pkg.version = version;
    pkg.created_at = static_cast<int64_t>(std::time(nullptr));
    pkg.delete_after_download = delete_after_download;
    {
        std::lock_guard<std::mutex> lk(mutex_);
        packages_[token] = std::move(pkg);
    }
    return build_itms_url(base_url() + "/ota/" + token + "/manifest.plist");
}

std::string OtaRelayServer::register_ksign_local_ipa(const std::string& ipa_path,
                                                     const std::string& bundle_id,
                                                     const std::string& display_name,
                                                     const std::string& version,
                                                     const std::string& plist_server_url,
                                                     std::string& out_itms_url,
                                                     std::string& out_install_page_url,
                                                     bool delete_after_download) {
    std::string token = Crypto::to_hex(Crypto::random_bytes(10), false);
    std::string b = base_url();
    std::string ipa_http_url = b + "/ota/" + token + "/app.ipa";
    std::string manifest_https_url = build_ksign_manifest_url(
        plist_server_url, ipa_http_url, bundle_id, version, display_name);
    out_itms_url = build_itms_url(manifest_https_url);
    out_install_page_url = b + "/install/" + token;

    HostedOtaPackage pkg;
    pkg.token = token;
    pkg.ipa_path = ipa_path;
    pkg.bundle_id = bundle_id.empty() ? "com.sidelio.app" : bundle_id;
    pkg.display_name = display_name.empty() ? "Sidelio App" : display_name;
    pkg.version = version.empty() ? "1.0" : version;
    pkg.custom_itms_url = out_itms_url;
    pkg.created_at = static_cast<int64_t>(std::time(nullptr));
    pkg.delete_after_download = delete_after_download;
    {
        std::lock_guard<std::mutex> lk(mutex_);
        packages_[token] = std::move(pkg);
    }
    return out_itms_url;
}

bool OtaRelayServer::upload_to_relay(const std::string& relay_base_url,
                                     const std::string& signed_ipa_path,
                                     const std::string& bundle_id,
                                     const std::string& display_name,
                                     const std::string& version,
                                     const std::string& auth_token,
                                     std::string& out_itms_url,
                                     const ProgressCallback& progress,
                                     std::string* err) {
    std::string host, path;
    if (!split_url(relay_base_url, host, path)) {
        if (err) *err = "Invalid Sidelio Relay URL: " + relay_base_url;
        return false;
    }

    std::ifstream ifs(signed_ipa_path, std::ios::binary);
    if (!ifs) {
        if (err) *err = "Cannot read signed IPA for relay upload";
        return false;
    }
    std::string body((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    if (progress) progress(0.3f, "Uploading signed IPA to Sidelio Relay...");

    httplib::Client cli(host);
    cli.set_connection_timeout(15);
    cli.set_write_timeout(120);
    cli.set_read_timeout(60);
    cli.enable_server_certificate_verification(false);

    httplib::Headers hdrs = {
        {"X-Sidelio-Bundle-Id", bundle_id},
        {"X-Sidelio-Display-Name", display_name},
        {"X-Sidelio-Version", version},
        {"X-Sidelio-Ephemeral", "1"},
    };
    if (!auth_token.empty()) {
        hdrs.emplace("Authorization", "Bearer " + auth_token);
    }

    auto res = cli.Post("/api/v1/ota/upload", hdrs, body, "application/octet-stream");
    if (!res || res->status != 200) {
        if (err) *err = "Relay upload failed (HTTP " + std::to_string(res ? res->status : 0) + ")";
        return false;
    }
    try {
        auto j = nlohmann::json::parse(res->body);
        out_itms_url = j.value("itms_url", "");
        if (out_itms_url.empty()) {
            if (err) *err = "Relay response missing itms_url";
            return false;
        }
        if (progress) progress(1.0f, "OTA Install URL ready!");
        return true;
    } catch (const std::exception& ex) {
        if (err) *err = std::string("Invalid relay JSON: ") + ex.what();
        return false;
    }
}

bool OtaRelayServer::ping_relay(const std::string& relay_base_url, std::string& out_info) {
    std::string host, path;
    if (!split_url(relay_base_url, host, path)) {
        out_info = "Invalid URL";
        return false;
    }
    httplib::Client cli(host);
    cli.set_connection_timeout(5);
    cli.set_read_timeout(5);
    cli.enable_server_certificate_verification(false);
    auto res = cli.Get("/api/v1/health");
    if (!res || res->status != 200) {
        out_info = "Unreachable";
        return false;
    }
    try {
        auto j = nlohmann::json::parse(res->body);
        out_info = j.value("service", "Sidelio Relay") + " v" + j.value("version", "1.0");
        return true;
    } catch (...) {
        out_info = "Online";
        return true;
    }
}

} // namespace sidelio
