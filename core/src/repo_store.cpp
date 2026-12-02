#define CPPHTTPLIB_OPENSSL_SUPPORT

#include "sidelio/repo_store.hpp"

#include "httplib.h"
#include "json.hpp"

#include <filesystem>
#include <fstream>

namespace sidelio {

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

} // namespace

std::vector<std::string> RepoStore::curated_default_repos() {
    return {
        "https://apps.altstore.io",
        "https://community-apps.sidestore.io/sidecommunity.json",
    };
}

bool RepoStore::fetch_source(const std::string& url, RepoSource& out_source, std::string* err) {
    out_source = RepoSource{};
    out_source.url = url;
    std::string host, path;
    if (!split_url(url, host, path)) {
        if (err) *err = "Invalid repository URL: " + url;
        return false;
    }

    httplib::Client cli(host);
    cli.set_connection_timeout(10);
    cli.set_read_timeout(15);
    cli.set_follow_location(true);
    cli.enable_server_certificate_verification(false);

    httplib::Headers hdrs = {
        {"User-Agent", "Sidelio/1.0 (AltStore-Compatible)"},
        {"Accept", "application/json"},
    };
    auto res = cli.Get(path, hdrs);
    if (!res || res->status != 200) {
        if (err) *err = "Failed to fetch repo JSON (HTTP " + std::to_string(res ? res->status : 0) + ")";
        return false;
    }

    try {
        auto j = nlohmann::json::parse(res->body);
        out_source.name = j.value("name", url);
        out_source.subtitle = j.value("subtitle", "");
        out_source.icon_url = j.value("iconURL", "");

        if (j.contains("apps") && j["apps"].is_array()) {
            for (const auto& aj : j["apps"]) {
                RepoAppEntry app;
                app.source_name = out_source.name;
                app.name = aj.value("name", "");
                app.bundle_id = aj.value("bundleIdentifier", "");
                app.developer = aj.value("developerName", "");
                app.localized_description = aj.value("localizedDescription", "");
                app.icon_url = aj.value("iconURL", "");
                app.version = aj.value("version", "");
                app.version_date = aj.value("versionDate", "");
                app.download_url = aj.value("downloadURL", "");
                app.size_bytes = aj.value("size", uint64_t{0});

                // AltStore v2 format: versions array holds newest release
                if (aj.contains("versions") && aj["versions"].is_array() && !aj["versions"].empty()) {
                    const auto& latest = aj["versions"][0];
                    if (app.version.empty()) app.version = latest.value("version", "");
                    if (app.version_date.empty()) app.version_date = latest.value("date", "");
                    if (app.download_url.empty()) app.download_url = latest.value("downloadURL", "");
                    if (app.size_bytes == 0) app.size_bytes = latest.value("size", uint64_t{0});
                }
                if (!app.name.empty() && !app.download_url.empty()) {
                    out_source.apps.push_back(std::move(app));
                }
            }
        }
        return true;
    } catch (const std::exception& ex) {
        if (err) *err = std::string("Malformed repo JSON: ") + ex.what();
        return false;
    }
}

bool RepoStore::download_file(const std::string& url,
                              const std::string& dest_path,
                              const ProgressCallback& progress,
                              std::string* err) {
    std::string host, path;
    if (!split_url(url, host, path)) {
        if (err) *err = "Invalid download URL: " + url;
        return false;
    }

    std::error_code ec;
    std::filesystem::create_directories(std::filesystem::path(dest_path).parent_path(), ec);
    std::ofstream ofs(dest_path, std::ios::binary | std::ios::trunc);
    if (!ofs) {
        if (err) *err = "Cannot create output file: " + dest_path;
        return false;
    }

    httplib::Client cli(host);
    cli.set_connection_timeout(15);
    cli.set_read_timeout(60);
    cli.set_follow_location(true);
    cli.enable_server_certificate_verification(false);

    uint64_t received = 0;
    auto res = cli.Get(
        path,
        {{"User-Agent", "Sidelio/1.0"}},
        [&](const char* data, size_t data_len) {
            ofs.write(data, static_cast<std::streamsize>(data_len));
            received += data_len;
            return ofs.good();
        },
        [&](uint64_t cur, uint64_t total) {
            if (progress && total > 0) {
                progress(static_cast<float>(cur) / static_cast<float>(total),
                         "Downloading IPA (" + std::to_string(cur / (1024 * 1024)) + "/" +
                         std::to_string(std::max<uint64_t>(1, total / (1024 * 1024))) + " MB)");
            }
            return true;
        });

    ofs.close();
    if (!res || (res->status != 200 && res->status != 206)) {
        std::filesystem::remove(dest_path, ec);
        if (err) *err = "Download failed (HTTP " + std::to_string(res ? res->status : 0) + ")";
        return false;
    }
    return true;
}

} // namespace sidelio
