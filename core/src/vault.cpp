#include "sidelio/vault.hpp"
#include "sidelio/anisette.hpp"
#include "sidelio/crypto.hpp"
#include "sidelio/repo_store.hpp"
#include "sidelio/zip_archive.hpp"

#include "json.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <filesystem>
#include <fstream>

namespace fs = std::filesystem;

namespace sidelio {

namespace {

std::string lower_ext(const fs::path& p) {
    std::string e = p.extension().string();
    std::transform(e.begin(), e.end(), e.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return e;
}

std::string trim_str(std::string s) {
    while (!s.empty() && (s.back() == '\r' || s.back() == '\n' || s.back() == ' ' || s.back() == '\t')) s.pop_back();
    size_t i = 0;
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) ++i;
    return s.substr(i);
}

} // namespace

std::string Vault::default_data_dir() {
#if defined(_WIN32)
    const char* appdata = std::getenv("APPDATA");
    fs::path base = appdata ? fs::path(appdata) : fs::temp_directory_path();
    return (base / "Sidelio").string();
#elif defined(__APPLE__)
    const char* home = std::getenv("HOME");
    fs::path base = home ? fs::path(home) : fs::temp_directory_path();
    return (base / "Library" / "Application Support" / "Sidelio").string();
#else
    const char* xdg = std::getenv("XDG_DATA_HOME");
    if (xdg && xdg[0] != '\0') return (fs::path(xdg) / "Sidelio").string();
    const char* home = std::getenv("HOME");
    fs::path base = home ? fs::path(home) : fs::temp_directory_path();
    return (base / ".local" / "share" / "Sidelio").string();
#endif
}

Vault::Vault(const std::string& data_dir)
    : data_dir_(data_dir.empty() ? default_data_dir() : data_dir) {
    std::error_code ec;
    fs::create_directories(data_dir_, ec);
    certs_dir_ = (fs::path(data_dir_) / "certificates").string();
    fs::create_directories(certs_dir_, ec);
    db_path_ = (fs::path(data_dir_) / "vault.json").string();

    anisette_server = AnisetteClient::default_servers().front();
    repo_urls_ = RepoStore::curated_default_repos();
    load();
}

bool Vault::load() {
    std::ifstream ifs(db_path_);
    if (!ifs) return false;
    try {
        nlohmann::json j;
        ifs >> j;

        if (j.contains("active_cert_id")) active_cert_id = j["active_cert_id"].get<std::string>();
        if (j.contains("anisette_server")) anisette_server = j["anisette_server"].get<std::string>();
        if (j.contains("relay_server_url")) relay_server_url = j["relay_server_url"].get<std::string>();
        if (j.contains("pairing_file_path")) pairing_file_path = j["pairing_file_path"].get<std::string>();
        if (j.contains("loopback_host")) loopback_host = j["loopback_host"].get<std::string>();
        if (j.contains("language")) language = j["language"].get<std::string>();
        if (j.contains("auto_refresh_enabled")) auto_refresh_enabled = j["auto_refresh_enabled"].get<bool>();
        if (j.contains("client_info_mode")) client_info_mode = j["client_info_mode"].get<int>();
        if (j.contains("default_compression")) default_compression = j["default_compression"].get<int>();

        certs_.clear();
        if (j.contains("certificates") && j["certificates"].is_array()) {
            for (const auto& cj : j["certificates"]) {
                std::string p12 = cj.value("p12_path", "");
                std::string pwd = cj.value("p12_password", "");
                std::string mp  = cj.value("mobileprovision_path", "");
                SigningCertificate cert;
                if (Crypto::load_signing_identity(p12, pwd, mp, cert, nullptr)) {
                    cert.id = cj.value("id", Crypto::random_uuid_upper());
                    cert.label = cj.value("label", cert.label);
                    cert.ocsp_status = static_cast<OcspStatus>(cj.value("ocsp_status", 0));
                    cert.ocsp_detail = cj.value("ocsp_detail", "");
                    certs_.push_back(std::move(cert));
                }
            }
        }

        accounts_.clear();
        if (j.contains("accounts") && j["accounts"].is_array()) {
            for (const auto& aj : j["accounts"]) {
                AppleAccount a;
                a.apple_id = aj.value("apple_id", "");
                a.first_name = aj.value("first_name", "");
                a.last_name = aj.value("last_name", "");
                a.team_id = aj.value("team_id", "");
                a.team_name = aj.value("team_name", "");
                a.is_paid_developer = aj.value("is_paid_developer", false);
                a.anisette_server = aj.value("anisette_server", "");
                a.last_login = aj.value("last_login", int64_t{0});
                if (!a.apple_id.empty()) accounts_.push_back(std::move(a));
            }
        }

        tracked_apps_.clear();
        if (j.contains("tracked_apps") && j["tracked_apps"].is_array()) {
            for (const auto& tj : j["tracked_apps"]) {
                InstalledAppInfo app;
                app.bundle_id = tj.value("bundle_id", "");
                app.display_name = tj.value("display_name", "");
                app.version = tj.value("version", "");
                app.team_id = tj.value("team_id", "");
                app.signer_identity = tj.value("signer_identity", "");
                app.is_sideloaded = true;
                app.installed_at = tj.value("installed_at", int64_t{0});
                app.expires_at = tj.value("expires_at", int64_t{0});
                app.source_ipa_path = tj.value("source_ipa_path", "");
                if (!app.bundle_id.empty()) tracked_apps_.push_back(std::move(app));
            }
        }

        if (j.contains("repo_urls") && j["repo_urls"].is_array() && !j["repo_urls"].empty()) {
            repo_urls_.clear();
            for (const auto& u : j["repo_urls"]) {
                if (u.is_string()) repo_urls_.push_back(u.get<std::string>());
            }
        }
        return true;
    } catch (...) {
        return false;
    }
}

bool Vault::save() const {
    nlohmann::json j;
    j["active_cert_id"] = active_cert_id;
    j["anisette_server"] = anisette_server;
    j["relay_server_url"] = relay_server_url;
    j["pairing_file_path"] = pairing_file_path;
    j["loopback_host"] = loopback_host;
    j["language"] = language;
    j["auto_refresh_enabled"] = auto_refresh_enabled;
    j["client_info_mode"] = client_info_mode;
    j["default_compression"] = default_compression;

    nlohmann::json cj_arr = nlohmann::json::array();
    for (const auto& c : certs_) {
        cj_arr.push_back({
            {"id", c.id},
            {"label", c.label},
            {"p12_path", c.p12_path},
            {"p12_password", c.p12_password},
            {"mobileprovision_path", c.mobileprovision_path},
            {"ocsp_status", static_cast<int>(c.ocsp_status)},
            {"ocsp_detail", c.ocsp_detail},
        });
    }
    j["certificates"] = cj_arr;

    nlohmann::json acc_arr = nlohmann::json::array();
    for (const auto& a : accounts_) {
        acc_arr.push_back({
            {"apple_id", a.apple_id},
            {"first_name", a.first_name},
            {"last_name", a.last_name},
            {"team_id", a.team_id},
            {"team_name", a.team_name},
            {"is_paid_developer", a.is_paid_developer},
            {"anisette_server", a.anisette_server},
            {"last_login", a.last_login},
        });
    }
    j["accounts"] = acc_arr;

    nlohmann::json app_arr = nlohmann::json::array();
    for (const auto& app : tracked_apps_) {
        app_arr.push_back({
            {"bundle_id", app.bundle_id},
            {"display_name", app.display_name},
            {"version", app.version},
            {"team_id", app.team_id},
            {"signer_identity", app.signer_identity},
            {"installed_at", app.installed_at},
            {"expires_at", app.expires_at},
            {"source_ipa_path", app.source_ipa_path},
        });
    }
    j["tracked_apps"] = app_arr;
    j["repo_urls"] = repo_urls_;

    std::ofstream ofs(db_path_, std::ios::trunc);
    if (!ofs) return false;
    ofs << j.dump(2);
    return ofs.good();
}

const SigningCertificate* Vault::find_certificate(const std::string& id) const {
    for (const auto& c : certs_) {
        if (c.id == id) return &c;
    }
    return nullptr;
}

bool Vault::import_certificate(const std::string& label,
                               const std::string& p12_path,
                               const std::string& p12_password,
                               const std::string& mobileprovision_path,
                               SigningCertificate& out_cert,
                               std::string* err) {
    // Validate first before copying into vault
    SigningCertificate cert;
    if (!Crypto::load_signing_identity(p12_path, p12_password, mobileprovision_path, cert, err)) {
        return false;
    }

    std::string id = Crypto::random_uuid_upper();
    std::error_code ec;
    fs::path dest_dir = fs::path(certs_dir_) / id;
    fs::create_directories(dest_dir, ec);

    fs::path dest_p12 = dest_dir / "cert.p12";
    // Preserve original extension (.mobileprovision or .mobilecert)
    std::string mp_ext = lower_ext(mobileprovision_path);
    if (mp_ext != ".mobilecert" && mp_ext != ".mobileprovision") mp_ext = ".mobileprovision";
    fs::path dest_mp = dest_dir / ("profile" + mp_ext);

    fs::copy_file(p12_path, dest_p12, fs::copy_options::overwrite_existing, ec);
    fs::copy_file(mobileprovision_path, dest_mp, fs::copy_options::overwrite_existing, ec);

    cert.id = id;
    cert.p12_path = dest_p12.string();
    cert.mobileprovision_path = dest_mp.string();
    if (!label.empty()) cert.label = label;

    certs_.push_back(cert);
    active_cert_id = cert.id;
    out_cert = cert;
    save();
    return true;
}

bool Vault::import_cert_zip_bundle(const std::string& zip_path,
                                   const std::string& fallback_password,
                                   SigningCertificate& out_cert,
                                   std::string* err) {
    std::error_code ec;
    fs::path tmp = fs::path(data_dir_) / ("tmp_cert_import_" + Crypto::random_uuid_upper());
    if (!ZipArchive::extract_all(zip_path, tmp.string(), nullptr, err)) {
        return false;
    }

    std::string p12_file, mp_file;
    std::vector<std::string> candidate_passwords;
    if (!fallback_password.empty()) candidate_passwords.push_back(fallback_password);

    for (auto it = fs::recursive_directory_iterator(tmp, fs::directory_options::skip_permission_denied, ec);
         it != fs::recursive_directory_iterator(); ++it) {
        if (!it->is_regular_file(ec)) continue;
        std::string fname = it->path().filename().string();
        if (fname.rfind("._", 0) == 0) continue; // Ignore macOS resource forks
        std::string ext = lower_ext(it->path());
        if ((ext == ".p12" || ext == ".pfx") && p12_file.empty()) {
            p12_file = it->path().string();
        } else if ((ext == ".mobileprovision" || ext == ".mobilecert") && mp_file.empty()) {
            mp_file = it->path().string();
        } else if (ext == ".txt") {
            std::ifstream pf(it->path());
            std::string line;
            while (std::getline(pf, line)) {
                std::string t = trim_str(line);
                if (!t.empty() && t.size() < 128) {
                    candidate_passwords.push_back(t);
                    auto colon = t.find(':');
                    if (colon != std::string::npos && colon + 1 < t.size()) {
                        std::string rhs = trim_str(t.substr(colon + 1));
                        if (!rhs.empty()) candidate_passwords.push_back(rhs);
                    }
                }
            }
        }
    }

    if (p12_file.empty() || mp_file.empty()) {
        fs::remove_all(tmp, ec);
        if (err) *err = "ZIP bundle must contain both a .p12 and a .mobileprovision / .mobilecert file";
        return false;
    }

    // Add common provider defaults (KravaSign / MapleSign / AppleP12 / empty) as fallback candidates
    for (const char* def : {"", "1", "123456", "kravasign", "KravaSign", "maplesign", "applep12.com"}) {
        candidate_passwords.emplace_back(def);
    }

    std::string label = fs::path(zip_path).stem().string();
    std::string last_err;
    bool ok = false;
    for (const auto& pwd : candidate_passwords) {
        if (import_certificate(label, p12_file, pwd, mp_file, out_cert, &last_err)) {
            ok = true;
            break;
        }
    }
    if (!ok && err) *err = last_err;
    fs::remove_all(tmp, ec);
    return ok;
}

bool Vault::remove_certificate(const std::string& id) {
    auto it = std::find_if(certs_.begin(), certs_.end(), [&](const auto& c) { return c.id == id; });
    if (it == certs_.end()) return false;
    std::error_code ec;
    fs::remove_all(fs::path(certs_dir_) / id, ec);
    certs_.erase(it);
    if (active_cert_id == id) {
        active_cert_id = certs_.empty() ? "" : certs_.front().id;
    }
    save();
    return true;
}

OcspStatus Vault::refresh_ocsp_status(const std::string& id) {
    for (auto& c : certs_) {
        if (c.id == id) {
            c.ocsp_status = Crypto::check_ocsp_revocation(c, c.ocsp_detail);
            save();
            return c.ocsp_status;
        }
    }
    return OcspStatus::Error;
}

void Vault::upsert_account(const AppleAccount& acc) {
    for (auto& a : accounts_) {
        if (a.apple_id == acc.apple_id) {
            a = acc;
            save();
            return;
        }
    }
    accounts_.push_back(acc);
    save();
}

void Vault::remove_account(const std::string& apple_id) {
    accounts_.erase(
        std::remove_if(accounts_.begin(), accounts_.end(),
                       [&](const auto& a) { return a.apple_id == apple_id; }),
        accounts_.end());
    save();
}

void Vault::track_installed_app(const InstalledAppInfo& app) {
    for (auto& existing : tracked_apps_) {
        if (existing.bundle_id == app.bundle_id) {
            existing = app;
            save();
            return;
        }
    }
    tracked_apps_.push_back(app);
    save();
}

void Vault::untrack_app(const std::string& bundle_id) {
    tracked_apps_.erase(
        std::remove_if(tracked_apps_.begin(), tracked_apps_.end(),
                       [&](const auto& a) { return a.bundle_id == bundle_id; }),
        tracked_apps_.end());
    save();
}

void Vault::add_repo_url(const std::string& url) {
    if (url.empty()) return;
    if (std::find(repo_urls_.begin(), repo_urls_.end(), url) == repo_urls_.end()) {
        repo_urls_.push_back(url);
        save();
    }
}

void Vault::remove_repo_url(const std::string& url) {
    repo_urls_.erase(std::remove(repo_urls_.begin(), repo_urls_.end(), url), repo_urls_.end());
    save();
}

} // namespace sidelio
