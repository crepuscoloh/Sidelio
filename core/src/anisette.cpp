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

std::map<std::string, std::string> AnisetteData::to_headers(ClientInfoMode mode,
                                                            const std::string& custom_client_info) const {
    std::map<std::string, std::string> h;
    if (!machine_id.empty()) h["X-Apple-I-MD-M"] = machine_id;
    if (!one_time_pwd.empty()) h["X-Apple-I-MD"] = one_time_pwd;
    h["X-Apple-I-MD-RINFO"] = routing_info.empty() ? "17106176" : routing_info;
    h["X-Mme-Device-Id"] = device_id.empty() ? Crypto::random_uuid_upper() : device_id;
    if (!local_user_id.empty()) h["X-Apple-I-MD-LU"] = local_user_id;
    if (!serial_number.empty()) h["X-Apple-I-SRL-NO"] = serial_number;
    h["X-Apple-I-Client-Time"] = timestamp.empty() ? utc_now_iso8601() : timestamp;
    h["X-Apple-Locale"] = locale.empty() ? "en_US" : locale;
    h["X-Apple-I-TimeZone"] = timezone.empty() ? "UTC" : timezone;

    // Late-2026 GSA -80045 workaround: Windows iCloud Client-Info avoids virtualized macOS ADI rejection
    if (mode == ClientInfoMode::Custom && !custom_client_info.empty()) {
        h["X-Mme-Client-Info"] = custom_client_info;
    } else if (mode == ClientInfoMode::MacXcode) {
        h["X-Mme-Client-Info"] =
            "<MacBookPro18,1> <macOS;15.2;24C101> <com.apple.AuthKit/1 (com.apple.dt.Xcode/3594.4.19)>";
    } else {
        h["X-Mme-Client-Info"] =
            "<PC> <Windows;6.2(0,0);9200> <com.apple.AuthKit/1 (com.apple.iCloud/7.21.0.23)>";
    }
    return h;
}

std::vector<std::string> AnisetteClient::default_servers() {
    return {
        "https://mac-ani.jkcoxson.com",
        "https://ani.sidestore.io",
        "https://ani.npeg.us",
        "https://anisette.crystall1ne.dev",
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
        {"User-Agent", "Sidelio/1.0 (Anisette-v3)"},
        {"Accept", "application/json"},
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
        auto get_str = [&](const char* k1, const char* k2 = nullptr) -> std::string {
            if (j.contains(k1) && j[k1].is_string()) return j[k1].get<std::string>();
            if (k2 && j.contains(k2) && j[k2].is_string()) return j[k2].get<std::string>();
            return {};
        };
        out_data.machine_id    = get_str("X-Apple-I-MD-M", "machine_id");
        out_data.one_time_pwd  = get_str("X-Apple-I-MD", "one_time_password");
        out_data.routing_info  = get_str("X-Apple-I-MD-RINFO", "routing_info");
        out_data.device_id     = get_str("X-Mme-Device-Id", "device_id");
        out_data.local_user_id = get_str("X-Apple-I-MD-LU", "local_user_id");
        out_data.serial_number = get_str("X-Apple-I-SRL-NO", "serial");
        out_data.timestamp     = get_str("X-Apple-I-Client-Time", "timestamp");
        out_data.locale        = get_str("X-Apple-Locale", "locale");
        out_data.timezone      = get_str("X-Apple-I-TimeZone", "timezone");
        out_data.client_info   = get_str("X-Mme-Client-Info", "client_info");

        if (out_data.machine_id.empty() || out_data.one_time_pwd.empty()) {
            if (err) *err = "Anisette JSON response missing X-Apple-I-MD / X-Apple-I-MD-M";
            return false;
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
