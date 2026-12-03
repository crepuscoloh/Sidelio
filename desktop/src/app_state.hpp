#pragma once

#include "sidelio/anisette.hpp"
#include "sidelio/repo_store.hpp"
#include "sidelio/sidelio_engine.hpp"
#include "ui_theme.hpp"

#include <atomic>
#include <condition_variable>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace sidelio::ui {

enum class Page {
    Studio = 0,
    Vault,
    InstalledApps,
    Repos,
    OnDevice,
    Credits,
};

struct LogEntry {
    LogLevel level = LogLevel::Info;
    std::string message;
};

struct AppState {
    SidelioEngine engine;
    Fonts fonts;
    GlTexture tex_logo;
    GlTexture tex_crepuscolo;
    GlTexture tex_ipa_icon;
    bool pending_ipa_icon_upload = false;

    Page active_page = Page::Studio;
    bool italian = true; // Defaults to Italian (with 1-click IT/EN switch!)

    // Devices
    std::vector<DeviceInfo> devices;
    int selected_device_idx = 0; // 0..N-1 = devices, N = Export Signed IPA, N+1 = LAN OTA Link
    std::string device_scan_status;
    std::atomic<bool> scanning_devices{false};

    // Loaded IPA & Sideloadly++ Patch options
    bool has_ipa = false;
    IPAInfo ipa;
    char custom_name[128]{};
    char custom_bundle_id[192]{};
    char custom_version[64]{};
    char custom_min_ios[32]{};
    std::string custom_icon_path;
    std::vector<std::string> tweaks;
    bool use_weak_dylib = false;
    bool remove_supported_devices = true;
    bool enable_file_sharing = false;
    bool enable_docs_in_place = false;
    bool remove_plugins = false;
    bool remove_watch_app = true;
    bool enable_jit = false;
    bool clone_app = false;
    bool strip_min_ios = false;
    bool remove_url_schemes = false;
    bool force_ipad_fullscreen = false;
    int compression_level = 0; // 0 = Fast Store, 6 = Balanced, 9 = Max

    // Direct IPA URL downloader & Deep Inspector modals
    char ipa_url_input[512]{};
    std::atomic<bool> downloading_ipa{false};
    std::atomic<float> download_progress{0.0f};
    bool show_url_download_modal = false;
    bool show_ipa_inspector = false;
    int inspect_cert_idx = -1;

    // Signing mode: false = Free Apple ID, true = Paid/Custom Cert (.p12 + .mobileprovision/.mobilecert)
    bool use_paid_cert = false;
    int selected_cert_idx = 0;
    char apple_id[192]{};
    char apple_password[192]{};
    bool show_apple_pass = false;

    // Cert Vault import fields
    char import_label[128]{};
    char import_p12_path[512]{};
    char import_p12_pass[128]{};
    bool show_p12_pass = false;
    char import_prov_path[512]{};
    std::string vault_feedback;
    bool vault_feedback_err = false;

    // Anisette settings & status
    char anisette_url[256]{};
    AnisetteServerStatus anisette_status;
    std::atomic<bool> testing_anisette{false};

    // Installed apps view
    std::vector<InstalledAppInfo> device_apps;
    std::atomic<bool> loading_apps{false};

    // Repos view
    char new_repo_url[512]{};
    char repo_search[128]{};
    std::vector<RepoSource> loaded_repos;
    std::atomic<bool> loading_repos{false};

    // On-Device & LAN Relay Server
    char relay_bind[64] = "0.0.0.0";
    int relay_port = 8443;
    bool relay_https = true;
    char relay_public_url[256]{};
    char relay_remote_url[256]{};
    std::string last_ota_url;
    std::string pairing_export_msg;

    // Pipeline execution state
    std::atomic<bool> busy{false};
    std::atomic<float> progress{0.0f};
    std::mutex ui_mutex;
    std::string progress_stage;
    std::vector<LogEntry> logs;
    std::string toast_msg;
    bool toast_is_error = false;
    float toast_timer = 0.0f;

    // 2FA Modal synchronization between background auth thread and ImGui main loop
    std::mutex twofa_mutex;
    std::condition_variable twofa_cv;
    bool twofa_modal_open = false;
    bool twofa_submitted = false;
    bool twofa_cancelled = false;
    std::string twofa_prompt;
    char twofa_code[32]{};

    // Background threads joined on exit
    std::vector<std::thread> workers;

    const char* tr(const char* it, const char* en) const {
        return italian ? it : en;
    }

    void push_log(LogLevel lvl, const std::string& msg) {
        std::lock_guard<std::mutex> lk(ui_mutex);
        logs.push_back({lvl, msg});
        if (logs.size() > 300) logs.erase(logs.begin());
    }

    void set_toast(const std::string& msg, bool err = false) {
        std::lock_guard<std::mutex> lk(ui_mutex);
        toast_msg = msg;
        toast_is_error = err;
        toast_timer = 5.0f;
    }

    void join_all_workers() {
        for (auto& t : workers) {
            if (t.joinable()) t.join();
        }
        workers.clear();
    }
};

} // namespace sidelio::ui
