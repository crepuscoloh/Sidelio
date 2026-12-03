#define CPPHTTPLIB_OPENSSL_SUPPORT

#include "sidelio/anisette.hpp"
#include "sidelio/crypto.hpp"
#include "sidelio/plist.hpp"

#include "httplib.h"
#include "json.hpp"

#include <chrono>
#include <ctime>

namespace sidelio {

namespace {

bool split_url(const std::string& url, std::string& scheme_host_port, std::string& path) {
    auto pos = url.find("://");
    if (pos == std::string::npos) return false;
    auto slash = url.find('/', pos + 3);
    if (slash == std::string::npos) {
        scheme_host_port = url;
        path = "/";
    } else {
        scheme_host_port = url.substr(0, slash);
        path = url.substr(slash);
    }
    return true;
}

std::string utc_now_iso8601() {
    std::time_t now = std::time(nullptr);
    std::tm gmt{};
#if defined(_WIN32)
    gmtime_s(&gmt, &now);
#else
    gmtime_r(&now, &gmt);
#endif
    char buf[40];
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02dZ",
                  gmt.tm_year + 1900, gmt.tm_mon + 1, gmt.tm_mday,
                  gmt.tm_hour, gmt.tm_min, gmt.tm_sec);
    return buf;
}

} // namespace

std::string AnisetteData::effective_client_info(ClientInfoMode mode,
                                                const std::string& custom_client_info) const {
    if (mode == ClientInfoMode::Custom && !custom_client_info.empty()) {
        return custom_client_info;
    }
    if (mode == ClientInfoMode::MacXcode) {
        return "<MacBookPro18,1> <macOS;15.2;24C101> <com.apple.AuthKit/1 (com.apple.akd/1.0)>";
    }
    // Prefer the exact Client-Info reported by the Anisette v3 server so it matches its ADI provenance
    // (critical to avoid Apple GSA -80045 / HTTP 503!). Normalize legacy Xcode tag if present.
    if (!client_info.empty() && client_info.find("com.apple.dt.Xcode") == std::string::npos) {
        return client_info;
    }
    return "<PC> <Windows;6.2(0,0);9200> <com.apple.AuthKit/1 (com.apple.iTunes/12.12.4.1)>";
}

std::string AnisetteData::effective_user_agent(ClientInfoMode mode) const {
    if (mode != ClientInfoMode::MacXcode && !user_agent.empty() &&
        user_agent.find("Xcode") == std::string::npos) {
        return user_agent;
    }
    if (mode == ClientInfoMode::MacXcode) {
        return "akd/1.0 CFNetwork/978.0.7 Darwin/18.7.0";
    }
    return "akd/1.0 CFNetwork/808.1.4";
}

std::map<std::string, std::string> AnisetteData::to_headers(ClientInfoMode mode,
                                                            const std::string& custom_client_info) const {
    std::map<std::string, std::string> h;
    if (!machine_id.empty()) h["X-Apple-I-MD-M"] = machine_id;
    if (!one_time_pwd.empty()) h["X-Apple-I-MD"] = one_time_pwd;
    h["X-Apple-I-MD-RINFO"] = routing_info.empty() ? "17106176" : routing_info;
    h["X-Mme-Device-Id"] = device_id.empty() ? Crypto::random_uuid_upper() : device_id;
    if (!local_user_id.empty()) h["X-Apple-I-MD-LU"] = local_user_id;
    h["X-Apple-I-SRL-NO"] = serial_number.empty() ? "0" : serial_number;
    h["X-Apple-I-Client-Time"] = timestamp.empty() ? utc_now_iso8601() : timestamp;
    h["X-Apple-Locale"] = locale.empty() ? "en_US" : locale;
    h["X-Apple-I-TimeZone"] = timezone.empty() ? "UTC" : timezone;
    h["X-MMe-Client-Info"] = effective_client_info(mode, custom_client_info);
    return h;
}

std::vector<std::string> AnisetteClient::default_servers() {
    return {
        "https://ani.jkcoxson.com",
        "https://ani2.stikstore.app",
        "https://ani.sidestore.io",
        "https://mac-ani.jkcoxson.com",
        "https://ani.npeg.us",
    };
}

bool AnisetteClient::fetch(const std::string& server_url,
                           AnisetteData& out_data,
                           std::string* err) {
    out_data = AnisetteData{};
    std::string host, path;
    if (!split_url(server_url, host, path)) {
        if (err) *err = "Invalid Anisette server URL: " + server_url;
        return false;
    }

    httplib::Client cli(host);
    cli.set_connection_timeout(6);
    cli.set_read_timeout(8);
    cli.set_follow_location(true);
    cli.enable_server_certificate_verification(false);

    httplib::Headers hdrs = {
        {"User-Agent", "Sidelio/1.1 (Anisette-v3)"},
        {"Accept", "application/json"},
        {"Connection", "close"},
    };
    auto res = cli.Get(path, hdrs);
    if (!res) {
        if (err) *err = "Failed to connect to Anisette server: " + server_url;
        return false;
    }
    if (res->status != 200) {
        if (err) *err = "Anisette server returned HTTP " + std::to_string(res->status);
        return false;
    }

    try {
        auto j = nlohmann::json::parse(res->body);
        auto get_str = [&](std::initializer_list<const char*> keys) -> std::string {
            for (const char* k : keys) {
                if (k && j.contains(k) && j[k].is_string()) return j[k].get<std::string>();
            }
            return {};
        };
        out_data.machine_id    = get_str({"X-Apple-I-MD-M", "machine_id"});
        out_data.one_time_pwd  = get_str({"X-Apple-I-MD", "one_time_password"});
        out_data.routing_info  = get_str({"X-Apple-I-MD-RINFO", "routing_info"});
        out_data.device_id     = get_str({"X-Mme-Device-Id", "X-MMe-Device-Id", "device_id"});
        out_data.local_user_id = get_str({"X-Apple-I-MD-LU", "local_user_id"});
        out_data.serial_number = get_str({"X-Apple-I-SRL-NO", "serial"});
        out_data.timestamp     = get_str({"X-Apple-I-Client-Time", "timestamp"});
        out_data.locale        = get_str({"X-Apple-Locale", "locale"});
        out_data.timezone      = get_str({"X-Apple-I-TimeZone", "timezone"});
        out_data.client_info   = get_str({"X-MMe-Client-Info", "X-Mme-Client-Info", "client_info"});
        out_data.user_agent    = get_str({"user_agent", "User-Agent"});

        if (out_data.machine_id.empty() || out_data.one_time_pwd.empty()) {
            if (err) *err = "Anisette JSON response missing X-Apple-I-MD / X-Apple-I-MD-M";
            return false;
        }

        // Best-effort probe of Anisette v3 /v3/client_info if root response omitted client_info
        if (out_data.client_info.empty()) {
            httplib::Client ci_cli(host);
            ci_cli.set_connection_timeout(3);
            ci_cli.set_read_timeout(4);
            ci_cli.enable_server_certificate_verification(false);
            if (auto ci_res = ci_cli.Get("/v3/client_info", hdrs); ci_res && ci_res->status == 200) {
                try {
                    auto cj = nlohmann::json::parse(ci_res->body);
                    if (cj.contains("client_info") && cj["client_info"].is_string()) {
                        out_data.client_info = cj["client_info"].get<std::string>();
                    }
                    if (cj.contains("user_agent") && cj["user_agent"].is_string()) {
                        out_data.user_agent = cj["user_agent"].get<std::string>();
                    }
                } catch (...) {}
            }
        }

        out_data.valid = true;
        return true;
    } catch (const std::exception& ex) {
        if (err) *err = std::string("Invalid Anisette JSON: ") + ex.what();
        return false;
    }
}

bool AnisetteClient::fetch_with_failover(const std::vector<std::string>& servers,
                                         AnisetteData& out_data,
                                         std::string* used_server,
                                         std::string* err) {
    std::string last_err;
    auto list = servers.empty() ? default_servers() : servers;
    for (const auto& url : list) {
        if (url.empty()) continue;
        if (fetch(url, out_data, &last_err)) {
            if (used_server) *used_server = url;
            return true;
        }
    }
    if (err) *err = last_err.empty() ? "All Anisette servers unreachable" : last_err;
    return false;
}

AnisetteServerStatus AnisetteClient::test_server(const std::string& server_url) {
    AnisetteServerStatus st;
    st.url = server_url;
    auto t0 = std::chrono::steady_clock::now();
    AnisetteData data;
    std::string err;
    st.online = fetch(server_url, data, &err);
    auto t1 = std::chrono::steady_clock::now();
    st.latency_ms = static_cast<int>(
        std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count());
    st.detail = st.online ? "OK (X-Apple-I-MD verified)" : err;
    return st;
}

} // namespace sidelio
