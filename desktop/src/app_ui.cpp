#include "app_ui.hpp"
#include "embedded_assets.hpp"
#include "file_dialog.hpp"

#include "sidelio/crypto.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <filesystem>

namespace fs = std::filesystem;

namespace sidelio::ui {

namespace {

void copy_str(char* dst, size_t cap, const std::string& src) {
    if (cap == 0) return;
    std::strncpy(dst, src.c_str(), cap - 1);
    dst[cap - 1] = '\0';
}

std::string lower_ext(const std::string& p) {
    std::string e = fs::path(p).extension().string();
    std::transform(e.begin(), e.end(), e.begin(), ::tolower);
    return e;
}

std::string format_size(uint64_t bytes) {
    char buf[64];
    if (bytes >= 1024ULL * 1024ULL) {
        std::snprintf(buf, sizeof(buf), "%.1f MB", static_cast<double>(bytes) / (1024.0 * 1024.0));
    } else if (bytes >= 1024ULL) {
        std::snprintf(buf, sizeof(buf), "%.1f KB", static_cast<double>(bytes) / 1024.0);
    } else {
        std::snprintf(buf, sizeof(buf), "%llu B", static_cast<unsigned long long>(bytes));
    }
    return buf;
}

void trigger_device_scan(AppState& s) {
    if (s.scanning_devices.exchange(true)) return;
    s.workers.emplace_back([&s]() {
        std::string err;
        auto devs = s.engine.list_devices(&err);
        {
            std::lock_guard<std::mutex> lk(s.ui_mutex);
            s.devices = std::move(devs);
            s.device_scan_status = err;
            if (s.selected_device_idx >= static_cast<int>(s.devices.size()) + 2) {
                s.selected_device_idx = 0;
            }
        }
        s.scanning_devices.store(false);
    });
}

void load_ipa_file(AppState& s, const std::string& path) {
    IPAInfo info;
    std::string err;
    if (!s.engine.inspect_ipa(path, info, &err)) {
        s.set_toast(err, true);
        s.push_log(LogLevel::Error, err);
        return;
    }
    s.ipa = std::move(info);
    s.has_ipa = true;
    s.pending_ipa_icon_upload = !s.ipa.icon_rgba.empty();
    copy_str(s.custom_name, sizeof(s.custom_name), s.ipa.display_name);
    copy_str(s.custom_bundle_id, sizeof(s.custom_bundle_id), s.ipa.bundle_id);
    copy_str(s.custom_version, sizeof(s.custom_version), s.ipa.version);
    copy_str(s.custom_min_ios, sizeof(s.custom_min_ios), s.ipa.min_ios_version);
    s.push_log(LogLevel::Success, "IPA caricata: " + s.ipa.display_name + " (" + s.ipa.bundle_id + " v" + s.ipa.version + ")");
    s.set_toast("IPA pronta: " + s.ipa.display_name);
}

void start_sideload_job(AppState& s) {
    if (s.busy.exchange(true)) return;

    SideloadRequest req;
    req.ipa_path = s.ipa.file_path;
    if (std::string(s.custom_name) != s.ipa.display_name) req.patch.custom_display_name = s.custom_name;
    if (std::string(s.custom_bundle_id) != s.ipa.bundle_id) req.patch.custom_bundle_id = s.custom_bundle_id;
    if (std::string(s.custom_version) != s.ipa.version) req.patch.custom_version = s.custom_version;
    if (std::string(s.custom_min_ios) != s.ipa.min_ios_version) req.patch.custom_min_ios = s.custom_min_ios;
    req.patch.custom_icon_path = s.custom_icon_path;
    req.patch.inject_tweaks = s.tweaks;
    req.patch.use_weak_dylib = s.use_weak_dylib;
    req.patch.remove_supported_devices = s.remove_supported_devices;
    req.patch.enable_file_sharing = s.enable_file_sharing;
    req.patch.enable_documents_in_place = s.enable_docs_in_place;
    req.patch.remove_plugins = s.remove_plugins;
    req.patch.remove_watch_app = s.remove_watch_app;
    req.patch.enable_jit_entitlement = s.enable_jit;
    req.patch.clone_app = s.clone_app;
    req.patch.strip_min_ios = s.strip_min_ios;
    req.patch.remove_url_schemes = s.remove_url_schemes;
    req.patch.force_ipad_fullscreen = s.force_ipad_fullscreen;
    req.patch.compression_level = std::clamp(s.compression_level, 0, 9);

    req.use_paid_cert = s.use_paid_cert;
    if (req.use_paid_cert) {
        const auto& certs = s.engine.vault().certificates();
        if (s.selected_cert_idx >= 0 && s.selected_cert_idx < static_cast<int>(certs.size())) {
            req.cert_vault_id = certs[s.selected_cert_idx].id;
        }
    } else {
        req.apple_id = s.apple_id;
        req.apple_password = s.apple_password;
    }

    int n_devs = static_cast<int>(s.devices.size());
    if (s.selected_device_idx < n_devs && n_devs > 0) {
        req.method = InstallMethod::UsbOrWifiLockdown;
        req.target_device_udid = s.devices[s.selected_device_idx].udid;
    } else if (s.selected_device_idx == n_devs) {
        req.method = InstallMethod::ExportSignedIpa;
        std::string out = save_file_dialog(
            s.tr("Salva IPA firmata", "Save Signed IPA"),
            s.ipa.display_name + "_signed.ipa",
            {{"iOS App Archive", "ipa"}});
        if (out.empty()) {
            s.busy.store(false);
            return;
        }
        req.output_ipa_path = out;
    } else {
        req.method = InstallMethod::LocalHttpsOta;
    }

    s.progress.store(0.02f);
    {
        std::lock_guard<std::mutex> lk(s.ui_mutex);
        s.progress_stage = s.tr("Avvio pipeline...", "Starting pipeline...");
    }

    s.workers.emplace_back([&s, req]() {
        auto twofa_cb = [&s](const std::string& prompt) -> std::string {
            {
                std::lock_guard<std::mutex> lk(s.twofa_mutex);
                s.twofa_prompt = prompt;
                s.twofa_code[0] = '\0';
                s.twofa_submitted = false;
                s.twofa_cancelled = false;
                s.twofa_modal_open = true;
            }
            std::unique_lock<std::mutex> lk(s.twofa_mutex);
            s.twofa_cv.wait(lk, [&]() { return s.twofa_submitted || s.twofa_cancelled; });
            s.twofa_modal_open = false;
            return s.twofa_submitted ? std::string(s.twofa_code) : std::string{};
        };

        auto log_cb = [&s](LogLevel lvl, const std::string& msg) {
            s.push_log(lvl, msg);
        };
        auto prog_cb = [&s](float p, const std::string& stage) {
            s.progress.store(p);
            std::lock_guard<std::mutex> lk(s.ui_mutex);
            s.progress_stage = stage;
        };

        auto res = s.engine.execute_sideload(req, twofa_cb, log_cb, prog_cb);
        if (res.success) {
            s.progress.store(1.0f);
            {
                std::lock_guard<std::mutex> lk(s.ui_mutex);
                if (!res.ota_itms_url.empty()) s.last_ota_url = res.ota_itms_url;
                s.progress_stage = s.tr("Completato!", "Completed!");
            }
            s.set_toast(std::string(s.tr("Sideload completato: ", "Sideload succeeded: ")) + res.final_display_name);
        } else {
            s.progress.store(0.0f);
            s.set_toast(res.error_message, true);
        }
        s.busy.store(false);
    });
}

void start_ipa_url_download(AppState& s, const std::string& url) {
    if (url.empty() || s.downloading_ipa.exchange(true)) return;
    s.download_progress.store(0.05f);
    std::string filename = "downloaded_" + Crypto::random_uuid_upper().substr(0, 8) + ".ipa";
    auto slash = url.find_last_of('/');
    if (slash != std::string::npos && slash + 1 < url.size()) {
        std::string cand = url.substr(slash + 1);
        auto q = cand.find('?');
        if (q != std::string::npos) cand = cand.substr(0, q);
        if (cand.size() > 4) filename = cand;
    }
    fs::path dl_dir = fs::path(s.engine.vault().data_dir()) / "downloads";
    std::error_code ec;
    fs::create_directories(dl_dir, ec);
    std::string dest = (dl_dir / filename).string();

    s.push_log(LogLevel::Info, std::string(s.tr("Download IPA da URL: ", "Downloading IPA from URL: ")) + url);
    s.set_toast(s.tr("Download IPA avviato...", "IPA download started..."));

    s.workers.emplace_back([&s, url, dest]() {
        std::string err;
        bool ok = RepoStore::download_file(
            url, dest,
            [&s](float p, const std::string&) { s.download_progress.store(p); },
            &err);
        if (ok) {
            load_ipa_file(s, dest);
        } else {
            s.set_toast(err.empty() ? "Download fallito" : err, true);
            s.push_log(LogLevel::Error, err);
        }
        s.downloading_ipa.store(false);
    });
}

// ======================= PAGE 1: SIDELOAD STUDIO =======================
void render_studio_page(AppState& s, float /*time_sec*/) {
    ImGui::PushFont(s.fonts.title);
    ImGui::TextUnformatted(s.tr("Sideload Studio", "Sideload Studio"));
    ImGui::PopFont();
    ImGui::SameLine();
    ImGui::SetCursorPosY(ImGui::GetCursorPosY() + 6.0f);
    status_badge("C++20 STEALTH ENGINE", colors::kVioletSoft, colors::kTextPrimary);

    ImGui::PushStyleColor(ImGuiCol_Text, colors::kVecMuted);
    ImGui::TextUnformatted(s.tr(
        "Trascina un file .ipa / .tipa, scarica da URL, personalizza opzioni Sideloadly++, firma con Apple ID gratuito o Cert Paid (.p12 / .mobilecert).",
        "Drop an .ipa / .tipa, download from URL, customize Sideloadly++ options, sign with Free Apple ID or Paid Cert (.p12 / .mobilecert)."));
    ImGui::PopStyleColor();
    ImGui::Spacing();

    float avail_w = ImGui::GetContentRegionAvail().x;
    float avail_h = ImGui::GetContentRegionAvail().y;
    float left_w = avail_w * 0.55f;
    float right_w = avail_w - left_w - 14.0f;

    // LEFT COLUMN: IPA Dropzone + Sideloadly++ Power Options
    ImGui::BeginGroup();
    {
        // Hero IPA Drop / Preview Card
        begin_glass_card("##ipa_hero", ImVec2(left_w, 142.0f), !s.has_ipa);
        if (!s.has_ipa) {
            ImVec2 cpos = ImGui::GetCursorScreenPos();
            ImVec2 csz = ImGui::GetContentRegionAvail();
            ImDrawList* dl = ImGui::GetWindowDrawList();
            dl->AddRect(cpos, ImVec2(cpos.x + csz.x, cpos.y + csz.y),
                        IM_COL32(95, 95, 108, 175), 12.0f, 0, 1.35f);

            ImGui::SetCursorPosY(ImGui::GetCursorPosY() + 8.0f);
            ImGui::PushFont(s.fonts.bold);
            const char* drop_txt = s.tr("Trascina qui la tua app .IPA", "Drop your .IPA file here");
            float tw = ImGui::CalcTextSize(drop_txt).x;
            ImGui::SetCursorPosX((ImGui::GetWindowWidth() - tw) * 0.5f);
            ImGui::TextUnformatted(drop_txt);
            ImGui::PopFont();

            ImGui::PushFont(s.fonts.small_text);
            ImGui::PushStyleColor(ImGuiCol_Text, colors::kVecMuted);
            const char* sub = s.tr("Supporta drag-and-drop di .ipa, .tipa, .p12, .mobilecert, .dylib, .deb",
                                   "Supports drag-and-drop for .ipa, .tipa, .p12, .mobilecert, .dylib, .deb");
            float sw = ImGui::CalcTextSize(sub).x;
            ImGui::SetCursorPosX(std::max(24.0f, (ImGui::GetWindowWidth() - sw) * 0.5f));
            ImGui::TextUnformatted(sub);
            ImGui::PopStyleColor();
            ImGui::PopFont();

            ImGui::Spacing();
            float btns_w = 176.0f + 10.0f + 158.0f;
            ImGui::SetCursorPosX(std::max(16.0f, (ImGui::GetWindowWidth() - btns_w) * 0.5f));
            if (glass_button(s.tr("Sfoglia file .IPA...", "Browse .IPA File..."), ImVec2(176, 34))) {
                std::string p = open_file_dialog("Select IPA", {{"iOS IPA Archive", "ipa,tipa"}});
                if (!p.empty()) load_ipa_file(s, p);
            }
            ImGui::SameLine(0, 10.0f);
            if (glass_button(s.downloading_ipa.load() ? "Download..." : s.tr("Scarica da URL", "Download URL"), ImVec2(158, 34))) {
                s.show_url_download_modal = true;
            }
            if (s.downloading_ipa.load()) {
                ImGui::Spacing();
                aurora_progress_bar(s.download_progress.load(), ImVec2(-1, 10.0f));
            }
        } else {
            // Loaded IPA Header with decoded CgBI App Icon!
            if (s.tex_ipa_icon.valid()) {
                draw_rounded_image(s.tex_ipa_icon, ImVec2(76, 76), 16.0f);
            } else {
                draw_rounded_image(s.tex_logo, ImVec2(76, 76), 16.0f);
            }
            ImGui::SameLine(0, 16.0f);
            ImGui::BeginGroup();
            ImGui::PushFont(s.fonts.title);
            ImGui::TextUnformatted(s.ipa.display_name.c_str());
            ImGui::PopFont();
            ImGui::PushFont(s.fonts.mono);
            ImGui::PushStyleColor(ImGuiCol_Text, colors::kVecCyan);
            ImGui::TextUnformatted(s.ipa.bundle_id.c_str());
            ImGui::PopStyleColor();
            ImGui::PopFont();
            ImGui::PushStyleColor(ImGuiCol_Text, colors::kVecMuted);
            ImGui::Text("v%s (%s)  •  iOS %s+  •  %s  •  %zu fw / %zu ext",
                        s.ipa.version.c_str(), s.ipa.build_number.c_str(),
                        s.ipa.min_ios_version.empty() ? "13.0" : s.ipa.min_ios_version.c_str(),
                        format_size(s.ipa.file_size_bytes).c_str(),
                        s.ipa.frameworks.size(), s.ipa.plugins.size());
            ImGui::PopStyleColor();

            ImGui::Spacing();
            if (glass_button(s.tr("Cambia IPA", "Change IPA"), ImVec2(108, 28))) {
                std::string p = open_file_dialog("Select IPA", {{"iOS IPA Archive", "ipa,tipa"}});
                if (!p.empty()) load_ipa_file(s, p);
            }
            ImGui::SameLine();
            if (glass_button(s.tr("Ispeziona IPA", "Inspect IPA"), ImVec2(116, 28))) {
                s.show_ipa_inspector = true;
            }
            ImGui::SameLine();
            if (glass_button(s.tr("Rimuovi", "Clear"), ImVec2(82, 28))) {
                s.has_ipa = false;
                destroy_texture(s.tex_ipa_icon);
            }
            ImGui::EndGroup();
        }
        end_glass_card();

        ImGui::Spacing();

        // Sideloadly++ Power Options Card
        begin_glass_card("##patch_opts", ImVec2(left_w, std::max(260.0f, avail_h - 154.0f)));
        ImGui::PushFont(s.fonts.bold);
        ImGui::TextUnformatted(s.tr("Opzioni Avanzate (Sideloadly++ Engine)", "Advanced Options (Sideloadly++ Engine)"));
        ImGui::PopFont();
        ImGui::Separator();

        ImGui::PushStyleVar(ImGuiStyleVar_CellPadding, ImVec2(6, 2));
        if (ImGui::BeginTable("##meta_grid", 2, ImGuiTableFlags_SizingStretchSame)) {
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            ImGui::TextColored(colors::kVecMuted, "%s", s.tr("Nome App", "App Name"));
            ImGui::TableNextColumn();
            ImGui::TextColored(colors::kVecMuted, "%s", s.tr("Bundle Identifier", "Bundle Identifier"));

            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            ImGui::SetNextItemWidth(-1.0f);
            ImGui::InputText("##cname", s.custom_name, sizeof(s.custom_name));
            ImGui::TableNextColumn();
            ImGui::SetNextItemWidth(-1.0f);
            ImGui::InputText("##cbid", s.custom_bundle_id, sizeof(s.custom_bundle_id));

            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            ImGui::TextColored(colors::kVecMuted, "%s", s.tr("Versione", "Version"));
            ImGui::TableNextColumn();
            ImGui::TextColored(colors::kVecMuted, "%s", s.tr("iOS Minimo", "Min iOS Version"));

            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            ImGui::SetNextItemWidth(-1.0f);
            ImGui::InputText("##cver", s.custom_version, sizeof(s.custom_version));
            ImGui::TableNextColumn();
            ImGui::SetNextItemWidth(-1.0f);
            ImGui::InputText("##cmin", s.custom_min_ios, sizeof(s.custom_min_ios));
            ImGui::EndTable();
        }
        ImGui::PopStyleVar();

        ImGui::Spacing();
        ImGui::PushStyleVar(ImGuiStyleVar_CellPadding, ImVec2(4, 1));
        if (ImGui::BeginTable("##toggles_grid", 2, ImGuiTableFlags_SizingStretchSame)) {
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            toggle_switch(s.tr("Clona App (2x)", "Clone App (2x)"), &s.clone_app);
            ImGui::TableNextColumn();
            toggle_switch(s.tr("Abilita File Sharing", "Enable File Sharing"), &s.enable_file_sharing);

            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            toggle_switch(s.tr("Abbassa iOS Min (14.0)", "Strip Min iOS (14.0)"), &s.strip_min_ios);
            ImGui::TableNextColumn();
            toggle_switch(s.tr("Rimuovi URL Schemes", "Remove URL Schemes"), &s.remove_url_schemes);

            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            toggle_switch(s.tr("Supporto iPad Full", "Universal iPad Full"), &s.force_ipad_fullscreen);
            ImGui::TableNextColumn();
            toggle_switch(s.tr("Rimuovi Watch App", "Remove Watch App"), &s.remove_watch_app);

            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            toggle_switch(s.tr("Rimuovi PlugIns", "Remove PlugIns"), &s.remove_plugins);
            ImGui::TableNextColumn();
            toggle_switch(s.tr("Abilita JIT / Debug", "Enable JIT / Debug"), &s.enable_jit);

            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            toggle_switch(s.tr("Rimuovi UISupportedDev", "Strip UISupportedDev"), &s.remove_supported_devices);
            ImGui::TableNextColumn();
            toggle_switch(s.tr("Documenti In-Place", "Docs In-Place"), &s.enable_docs_in_place);
            ImGui::EndTable();
        }
        ImGui::PopStyleVar();

        ImGui::Spacing();
        ImGui::TextColored(colors::kVecMuted, "%s",
                           s.tr("Compressione ZIP (0 = Istantanea / 6 = Bilanciata / 9 = Max)",
                                "ZIP Compression (0 = Ultra-Fast Store / 6 = Balanced / 9 = Max)"));
        ImGui::SetNextItemWidth(-1.0f);
        if (ImGui::SliderInt("##zip_comp", &s.compression_level, 0, 9,
                             s.compression_level == 0 ? "0 (Ultra-Fast Store)" : "%d")) {
            s.engine.vault().default_compression = s.compression_level;
            s.engine.vault().save();
        }

        ImGui::Spacing();
        ImGui::Separator();
        ImGui::Spacing();

        ImGui::PushFont(s.fonts.bold);
        ImGui::TextUnformatted(s.tr("Tweak Injection (.dylib / .framework / .deb)", "Tweak Injection (.dylib / .framework / .deb)"));
        ImGui::PopFont();
        if (glass_button(s.tr("+ Aggiungi Tweak", "+ Add Tweak"), ImVec2(156, 28))) {
            std::string tp = open_file_dialog("Select Tweak", {{"iOS Tweaks", "dylib,deb"}});
            if (!tp.empty()) s.tweaks.push_back(tp);
        }
        ImGui::SameLine();
        if (glass_button(s.tr("Icona Custom (.png)", "Custom Icon (.png)"), ImVec2(156, 28))) {
            std::string ip = open_file_dialog("Select PNG Icon", {{"PNG Image", "png"}});
            if (!ip.empty()) s.custom_icon_path = ip;
        }

        if (!s.custom_icon_path.empty()) {
            ImGui::TextColored(colors::kVecCyan, "Icon: %s", fs::path(s.custom_icon_path).filename().string().c_str());
        }
        if (s.tweaks.empty()) {
            ImGui::PushStyleColor(ImGuiCol_Text, colors::kVecMuted);
            ImGui::TextWrapped("%s", s.tr("Nessun tweak in coda. Trascina .dylib o .deb qui per iniettarli nel Mach-O!",
                                          "No tweaks queued. Drag .dylib or .deb files to inject into Mach-O!"));
            ImGui::PopStyleColor();
        } else {
            toggle_switch("LC_LOAD_WEAK_DYLIB", &s.use_weak_dylib);
            for (int i = 0; i < static_cast<int>(s.tweaks.size()); ++i) {
                ImGui::PushID(i);
                ImGui::TextColored(colors::kVecEmerald, "• %s", fs::path(s.tweaks[i]).filename().string().c_str());
                ImGui::SameLine();
                if (ImGui::SmallButton("x")) {
                    s.tweaks.erase(s.tweaks.begin() + i);
                    ImGui::PopID();
                    break;
                }
                ImGui::PopID();
            }
        }
        end_glass_card();
    }
    ImGui::EndGroup();

    ImGui::SameLine(0, 14.0f);

    // RIGHT COLUMN: Target + Signing Mode + CTA + Live Console
    ImGui::BeginGroup();
    {
        begin_glass_card("##sign_panel", ImVec2(right_w, 408.0f), true);
        ImGui::PushFont(s.fonts.bold);
        ImGui::TextUnformatted(s.tr("Destinazione & Firma", "Target & Signing"));
        ImGui::PopFont();
        ImGui::Spacing();

        // Target Device / Mode selector
        ImGui::TextColored(colors::kVecMuted, "%s", s.tr("Dispositivo iOS / Modalita Output", "iOS Device / Output Mode"));
        std::vector<std::string> targets;
        for (const auto& d : s.devices) {
            targets.push_back(d.name + " (" + d.product_name + " • iOS " + d.ios_version + " • " + d.connection_type + ")");
        }
        targets.push_back(s.tr("Esporta IPA Firmata (.ipa)", "Export Signed IPA (.ipa)"));
        targets.push_back(s.tr("Genera Link OTA Locale (itms-services://)", "Generate Local OTA Link (itms-services://)"));
        if (s.selected_device_idx >= static_cast<int>(targets.size())) s.selected_device_idx = 0;

        ImGui::SetNextItemWidth(ImGui::GetContentRegionAvail().x - 86.0f);
        if (ImGui::BeginCombo("##target_combo", targets[s.selected_device_idx].c_str())) {
            for (int i = 0; i < static_cast<int>(targets.size()); ++i) {
                bool sel = (i == s.selected_device_idx);
                if (ImGui::Selectable(targets[i].c_str(), sel)) s.selected_device_idx = i;
                if (sel) ImGui::SetItemDefaultFocus();
            }
            ImGui::EndCombo();
        }
        ImGui::SameLine();
        if (glass_button(s.tr("Aggiorna", "Scan"), ImVec2(78, 32))) {
            trigger_device_scan(s);
        }

        ImGui::Spacing();
        segmented_switch("##sign_mode",
                         s.tr("Apple ID Gratis (7g)", "Free Apple ID (7d)"),
                         s.tr("Cert Paid (.p12 / Krava)", "Paid Cert (.p12 / Krava)"),
                         &s.use_paid_cert, ImGui::GetContentRegionAvail().x);
        ImGui::Spacing();

        if (!s.use_paid_cert) {
            ImGui::TextColored(colors::kVecMuted, "Apple ID");
            ImGui::SetNextItemWidth(-1);
            ImGui::InputTextWithHint("##aid", "nome@icloud.com", s.apple_id, sizeof(s.apple_id));
            ImGui::TextColored(colors::kVecMuted, "Password");
            ImGui::SetNextItemWidth(ImGui::GetContentRegionAvail().x - 76.0f);
            ImGui::InputTextWithHint("##apw", "••••••••••••", s.apple_password, sizeof(s.apple_password),
                                     s.show_apple_pass ? 0 : ImGuiInputTextFlags_Password);
            ImGui::SameLine();
            if (glass_button(s.show_apple_pass ? s.tr("Nascondi", "Hide") : s.tr("Mostra", "Show"), ImVec2(68, 30))) {
                s.show_apple_pass = !s.show_apple_pass;
            }
            ImGui::PushFont(s.fonts.small_text);
            ImGui::TextColored(colors::kVecMuted, "%s",
                               s.tr("Autenticazione SRP-6a Apple + Anisette v3 (fix -80045 attivo).",
                                    "Apple SRP-6a GrandSlam auth + Anisette v3 (-80045 fix active)."));
            ImGui::PopFont();
        } else {
            const auto& certs = s.engine.vault().certificates();
            if (certs.empty()) {
                ImGui::TextColored(colors::kVecAmber, "%s",
                                   s.tr("Nessun certificato .p12 + .mobileprovision/.mobilecert nel Vault.",
                                        "No .p12 + .mobileprovision/.mobilecert certificates imported yet."));
                ImGui::Spacing();
                if (glass_button(s.tr("Vai a Certificati per importare KravaSign...", "Open Vault to import KravaSign / .p12..."), ImVec2(-1, 36))) {
                    s.active_page = Page::Vault;
                }
            } else {
                if (s.selected_cert_idx >= static_cast<int>(certs.size())) s.selected_cert_idx = 0;
                const auto& cur = certs[s.selected_cert_idx];
                ImGui::TextColored(colors::kVecMuted, "%s", s.tr("Certificato Attivo (KravaSign / Dev / Enterprise)", "Active Certificate (KravaSign / Dev / Enterprise)"));
                ImGui::SetNextItemWidth(-1);
                if (ImGui::BeginCombo("##cert_combo", (cur.label + " (" + cur.team_id + ")").c_str())) {
                    for (int i = 0; i < static_cast<int>(certs.size()); ++i) {
                        bool sel = (i == s.selected_cert_idx);
                        std::string item = certs[i].label + "  •  " + std::to_string(certs[i].days_remaining()) + "d";
                        if (ImGui::Selectable(item.c_str(), sel)) {
                            s.selected_cert_idx = i;
                            s.engine.vault().active_cert_id = certs[i].id;
                            s.engine.vault().save();
                        }
                    }
                    ImGui::EndCombo();
                }
                ImGui::Spacing();
                ImGui::TextColored(colors::kVecCyan, "Team: %s  •  %d %s",
                                   cur.team_id.c_str(), cur.days_remaining(),
                                   s.tr("giorni rimasti", "days remaining"));
                if (cur.ocsp_status == OcspStatus::Good) {
                    status_badge("OCSP: VALIDO", IM_COL32(34, 211, 153, 45), colors::kEmerald);
                } else if (cur.ocsp_status == OcspStatus::Revoked) {
                    status_badge("OCSP: REVOCATO", IM_COL32(251, 113, 133, 55), colors::kRose);
                } else {
                    status_badge(cur.profile.provisions_all_devices ? "ENTERPRISE" : "PAID AD-HOC / KRAVASIGN",
                                 colors::kVioletSoft, colors::kTextPrimary);
                }
            }
        }

        ImGui::Spacing();
        bool can_start = s.has_ipa && !s.busy.load();
        const char* cta = s.busy.load()
                              ? s.tr("FIRMA / INSTALLAZIONE IN CORSO...", "SIGNING / INSTALLING...")
                              : s.tr("AVVIA SIDELOAD", "START SIDELOAD");
        if (aurora_button(cta, ImVec2(-1, 46.0f), can_start)) {
            start_sideload_job(s);
        }
        end_glass_card();

        ImGui::Spacing();

        // Live Pipeline Progress & Console Card
        begin_glass_card("##console_card", ImVec2(right_w, std::max(140.0f, avail_h - 422.0f)));
        std::string stage_copy;
        std::vector<LogEntry> logs_copy;
        {
            std::lock_guard<std::mutex> lk(s.ui_mutex);
            stage_copy = s.progress_stage;
            logs_copy = s.logs;
        }
        ImGui::PushFont(s.fonts.bold);
        ImGui::TextUnformatted(s.tr("Pipeline & Console Live", "Live Pipeline & Console"));
        ImGui::PopFont();
        aurora_progress_bar(s.progress.load(), ImVec2(-1, 18.0f), stage_copy.c_str());
        ImGui::Spacing();

        ImGui::BeginChild("##log_scroll", ImVec2(0, 0), false);
        ImGui::PushFont(s.fonts.mono);
        for (const auto& entry : logs_copy) {
            ImVec4 col = colors::kVecMuted;
            if (entry.level == LogLevel::Success) col = colors::kVecEmerald;
            else if (entry.level == LogLevel::Warning) col = colors::kVecAmber;
            else if (entry.level == LogLevel::Error) col = colors::kVecRose;
            else if (entry.level == LogLevel::Info) col = ImVec4(0.88f, 0.88f, 0.91f, 1.0f);
            ImGui::TextColored(col, "%s", entry.message.c_str());
        }
        if (ImGui::GetScrollY() >= ImGui::GetScrollMaxY()) ImGui::SetScrollHereY(1.0f);
        ImGui::PopFont();
        ImGui::EndChild();
        end_glass_card();
    }
    ImGui::EndGroup();
}

// ======================= PAGE 2: CERTIFICATES & APPLE ID VAULT =======================
void render_vault_page(AppState& s) {
    ImGui::PushFont(s.fonts.title);
    ImGui::TextUnformatted(s.tr("Vault Certificati & Apple ID", "Certificate Vault & Apple ID"));
    ImGui::PopFont();
    ImGui::PushStyleColor(ImGuiCol_Text, colors::kVecMuted);
    ImGui::TextUnformatted(s.tr(
        "Importa certificati a pagamento (KravaSign, MapleSign, Apple Developer, Enterprise) con .p12 + .mobileprovision/.mobilecert o .zip, verifica revoca OCSP live e configura Anisette v3.",
        "Import paid certificates (KravaSign, MapleSign, Apple Developer, Enterprise) via .p12 + .mobileprovision/.mobilecert or .zip, verify live OCSP status, and configure Anisette v3."));
    ImGui::PopStyleColor();
    ImGui::Spacing();

    float avail_w = ImGui::GetContentRegionAvail().x;
    float avail_h = ImGui::GetContentRegionAvail().y;
    float left_w = avail_w * 0.56f;
    float right_w = avail_w - left_w - 14.0f;

    // LEFT: Paid Certs Importer + Vault List
    begin_glass_card("##paid_vault", ImVec2(left_w, avail_h), true);
    ImGui::PushFont(s.fonts.bold);
    ImGui::TextUnformatted(s.tr("Certificati a Pagamento (.p12 + .mobileprovision / .mobilecert)", "Paid Certificates (.p12 + .mobileprovision / .mobilecert)"));
    ImGui::PopFont();
    ImGui::Separator();
    ImGui::Spacing();

    if (aurora_button(s.tr("Importa Pacchetto .ZIP (KravaSign / MapleSign Auto-Import)", "Auto-Import KravaSign / MapleSign .ZIP Bundle"), ImVec2(-1, 38))) {
        std::string zp = open_file_dialog("Select Certificate ZIP", {{"ZIP Archive", "zip"}});
        if (!zp.empty()) {
            SigningCertificate out;
            std::string err;
            if (s.engine.vault().import_cert_zip_bundle(zp, s.import_p12_pass, out, &err)) {
                s.vault_feedback = "Importato: " + out.label + " (Team " + out.team_id + ")";
                s.vault_feedback_err = false;
                s.use_paid_cert = true;
                s.engine.vault().active_cert_id = out.id;
                s.engine.vault().save();
                s.selected_cert_idx = static_cast<int>(s.engine.vault().certificates().size()) - 1;
            } else {
                s.vault_feedback = err;
                s.vault_feedback_err = true;
            }
        }
    }

    ImGui::Spacing();
    ImGui::TextColored(colors::kVecMuted, "%s", s.tr("Oppure importa manualmente .p12 + .mobileprovision / .mobilecert:", "Or import .p12 + .mobileprovision / .mobilecert manually:"));
    ImGui::SetNextItemWidth(ImGui::GetContentRegionAvail().x * 0.44f);
    ImGui::InputTextWithHint("##clabel", s.tr("Nome certificato (es. KravaSign 2026)", "Cert label (e.g. KravaSign 2026)"), s.import_label, sizeof(s.import_label));
    ImGui::SameLine();
    ImGui::SetNextItemWidth(ImGui::GetContentRegionAvail().x - 76.0f);
    ImGui::InputTextWithHint("##cpass", s.tr("Password .p12", ".p12 Password"), s.import_p12_pass, sizeof(s.import_p12_pass),
                             s.show_p12_pass ? 0 : ImGuiInputTextFlags_Password);
    ImGui::SameLine();
    if (glass_button(s.show_p12_pass ? s.tr("Nascondi", "Hide") : s.tr("Mostra", "Show"), ImVec2(68, 30))) {
        s.show_p12_pass = !s.show_p12_pass;
    }

    ImGui::SetNextItemWidth(ImGui::GetContentRegionAvail().x - 108.0f);
    ImGui::InputTextWithHint("##cp12", "certificate.p12", s.import_p12_path, sizeof(s.import_p12_path));
    ImGui::SameLine();
    if (glass_button("Sfoglia .p12", ImVec2(100, 32))) {
        std::string p = open_file_dialog("Select .p12 Certificate", {{"PKCS#12", "p12,pfx"}});
        if (!p.empty()) copy_str(s.import_p12_path, sizeof(s.import_p12_path), p);
    }

    ImGui::SetNextItemWidth(ImGui::GetContentRegionAvail().x - 108.0f);
    ImGui::InputTextWithHint("##cprov", "profile.mobileprovision / .mobilecert", s.import_prov_path, sizeof(s.import_prov_path));
    ImGui::SameLine();
    if (glass_button("Sfoglia .prov", ImVec2(100, 32))) {
        std::string p = open_file_dialog("Select Provisioning Profile", {{"Apple Provisioning Profile", "mobileprovision,mobilecert"}});
        if (!p.empty()) copy_str(s.import_prov_path, sizeof(s.import_prov_path), p);
    }

    if (glass_button(s.tr("Aggiungi Certificato al Vault", "Add Certificate to Vault"), ImVec2(-1, 34))) {
        SigningCertificate out;
        std::string err;
        if (s.engine.vault().import_certificate(s.import_label, s.import_p12_path, s.import_p12_pass, s.import_prov_path, out, &err)) {
            s.vault_feedback = "Aggiunto: " + out.label + " (" + std::to_string(out.days_remaining()) + "g)";
            s.vault_feedback_err = false;
            s.use_paid_cert = true;
            s.engine.vault().active_cert_id = out.id;
            s.engine.vault().save();
            s.selected_cert_idx = static_cast<int>(s.engine.vault().certificates().size()) - 1;
        } else {
            s.vault_feedback = err;
            s.vault_feedback_err = true;
        }
    }

    if (!s.vault_feedback.empty()) {
        ImGui::TextColored(s.vault_feedback_err ? colors::kVecRose : colors::kVecEmerald, "%s", s.vault_feedback.c_str());
    }

    ImGui::Spacing();
    ImGui::Separator();
    ImGui::Spacing();

    const auto& certs = s.engine.vault().certificates();
    if (certs.empty()) {
        ImGui::PushStyleColor(ImGuiCol_Text, colors::kVecMuted);
        ImGui::TextWrapped("%s",
                           s.tr("Vault vuoto. Importa il tuo certificato KravaSign o Apple Developer per firmare app valide fino a 1 anno!",
                                "Vault is empty. Import your KravaSign or Apple Developer cert to sign apps valid up to 1 year!"));
        ImGui::PopStyleColor();
    } else {
        std::string remove_id;
        for (int idx = 0; idx < static_cast<int>(certs.size()); ++idx) {
            const auto& c = certs[idx];
            bool is_active = (s.engine.vault().active_cert_id == c.id) ||
                             (s.engine.vault().active_cert_id.empty() && idx == s.selected_cert_idx);
            ImGui::PushID(c.id.c_str());
            begin_glass_card("##citem", ImVec2(-1, 134.0f), is_active);
            ImGui::PushFont(s.fonts.bold);
            ImGui::TextUnformatted(c.label.c_str());
            ImGui::PopFont();
            ImGui::SameLine();
            if (is_active) {
                status_badge("ATTIVO", IM_COL32(236, 236, 240, 235), IM_COL32(10, 10, 12, 255));
                ImGui::SameLine();
            }
            status_badge(c.profile.provisions_all_devices ? "ENTERPRISE" : "PAID CERT", colors::kVioletSoft, colors::kTextPrimary);
            ImGui::SameLine();
            if (c.ocsp_status == OcspStatus::Good) status_badge("OCSP GOOD", IM_COL32(34, 211, 153, 50), colors::kEmerald);
            else if (c.ocsp_status == OcspStatus::Revoked) status_badge("REVOKED", IM_COL32(251, 113, 133, 60), colors::kRose);

            ImGui::PushStyleColor(ImGuiCol_Text, colors::kVecMuted);
            ImGui::Text("CN: %s  •  Team: %s  •  %d %s", c.common_name.c_str(), c.team_id.c_str(),
                        c.days_remaining(), s.tr("giorni rimasti", "days left"));
            ImGui::PopStyleColor();

            float life = std::clamp(static_cast<float>(c.days_remaining()) / 365.0f, 0.0f, 1.0f);
            aurora_progress_bar(life, ImVec2(-1.0f, 8.0f));
            ImGui::Spacing();
            if (!is_active) {
                if (glass_button(s.tr("Attiva", "Set Active"), ImVec2(82, 26))) {
                    s.selected_cert_idx = idx;
                    s.use_paid_cert = true;
                    s.engine.vault().active_cert_id = c.id;
                    s.engine.vault().save();
                    s.set_toast(std::string(s.tr("Certificato attivo: ", "Active certificate: ")) + c.label);
                }
                ImGui::SameLine();
            }
            if (glass_button(s.tr("Dettagli", "Inspect"), ImVec2(84, 26))) {
                s.inspect_cert_idx = idx;
            }
            ImGui::SameLine();
            if (glass_button(s.tr("Verifica OCSP", "Check OCSP"), ImVec2(114, 26))) {
                std::string cid = c.id;
                s.workers.emplace_back([&s, cid]() {
                    auto st = s.engine.vault().refresh_ocsp_status(cid);
                    s.set_toast(st == OcspStatus::Good ? "OCSP: Certificato VALIDO!" :
                                (st == OcspStatus::Revoked ? "OCSP: Certificato REVOCATO!" : "OCSP: Stato sconosciuto"),
                                st == OcspStatus::Revoked);
                });
            }
            ImGui::SameLine();
            if (glass_button(s.tr("Elimina", "Delete"), ImVec2(76, 26))) {
                remove_id = c.id;
            }
            end_glass_card();
            ImGui::Spacing();
            ImGui::PopID();
        }
        if (!remove_id.empty()) {
            if (s.engine.vault().active_cert_id == remove_id) s.engine.vault().active_cert_id.clear();
            s.engine.vault().remove_certificate(remove_id);
            s.inspect_cert_idx = -1;
        }
    }
    end_glass_card();

    ImGui::SameLine(0, 14.0f);

    // RIGHT: Anisette v3 & Free Apple ID Settings
    begin_glass_card("##anisette_panel", ImVec2(right_w, avail_h));
    ImGui::PushFont(s.fonts.bold);
    ImGui::TextUnformatted(s.tr("Anisette v3 & Protezione GSA 2026", "Anisette v3 & 2026 GSA Shield"));
    ImGui::PopFont();
    ImGui::Separator();
    ImGui::Spacing();

    ImGui::TextColored(colors::kVecMuted, "%s", s.tr("Server Anisette v3 attivo:", "Active Anisette v3 Server:"));
    ImGui::SetNextItemWidth(-1);
    if (ImGui::InputText("##ani_url", s.anisette_url, sizeof(s.anisette_url))) {
        s.engine.vault().anisette_server = s.anisette_url;
        s.engine.vault().save();
    }

    ImGui::Spacing();
    ImGui::TextColored(colors::kVecMuted, "%s", s.tr("Preset rapidi:", "Quick Presets:"));
    for (const auto& srv : AnisetteClient::default_servers()) {
        if (glass_button(srv.c_str(), ImVec2(-1, 28))) {
            copy_str(s.anisette_url, sizeof(s.anisette_url), srv);
            s.engine.vault().anisette_server = srv;
            s.engine.vault().save();
        }
    }

    ImGui::Spacing();
    if (aurora_button(s.testing_anisette.load() ? "Testing..." : s.tr("Test Latenza Anisette", "Test Anisette Latency"), ImVec2(-1, 36), !s.testing_anisette.load())) {
        s.testing_anisette.store(true);
        std::string url = s.anisette_url;
        s.workers.emplace_back([&s, url]() {
            auto st = AnisetteClient::test_server(url);
            {
                std::lock_guard<std::mutex> lk(s.ui_mutex);
                s.anisette_status = st;
            }
            s.testing_anisette.store(false);
        });
    }
    if (!s.anisette_status.url.empty()) {
        ImGui::TextColored(s.anisette_status.online ? colors::kVecEmerald : colors::kVecRose,
                           "%s (%d ms) — %s",
                           s.anisette_status.online ? "ONLINE" : "OFFLINE",
                           s.anisette_status.latency_ms,
                           s.anisette_status.detail.c_str());
    }

    ImGui::Spacing();
    ImGui::Separator();
    ImGui::Spacing();
    ImGui::PushFont(s.fonts.bold);
    ImGui::TextUnformatted(s.tr("Profilo Client-Info (Fix Errore -80045)", "Client-Info Profile (-80045 Fix)"));
    ImGui::PopFont();
    bool use_mac = (s.engine.vault().client_info_mode == 1);
    if (segmented_switch("##cinfo_mode", "Windows iCloud (Fix)", "macOS Xcode", &use_mac, ImGui::GetContentRegionAvail().x)) {
        s.engine.vault().client_info_mode = use_mac ? 1 : 0;
        s.engine.vault().save();
    }
    ImGui::PushFont(s.fonts.small_text);
    ImGui::TextWrapped("%s", s.tr(
        "Il profilo Windows iCloud evita il blocco Apple GrandSlam -80045 sui server Anisette v3 virtualizzati.",
        "Windows iCloud profile bypasses Apple GrandSlam -80045 rejection on virtualized Anisette v3 servers."));
    ImGui::PopFont();
    end_glass_card();
}

// ======================= PAGE 3: INSTALLED APPS & AUTO-REFRESH =======================
void render_apps_page(AppState& s) {
    ImGui::PushFont(s.fonts.title);
    ImGui::TextUnformatted(s.tr("App Installate & Auto-Refresh 7 Giorni", "Installed Apps & 7-Day Auto-Refresh"));
    ImGui::PopFont();
    ImGui::Spacing();

    begin_glass_card("##apps_bar", ImVec2(-1, 66.0f));
    bool ar = s.engine.vault().auto_refresh_enabled;
    if (toggle_switch(s.tr("Auto-Refresh automatico Wi-Fi prima della scadenza (7g)", "Automatic Wi-Fi Auto-Refresh before 7-day expiry"), &ar)) {
        s.engine.vault().auto_refresh_enabled = ar;
        s.engine.vault().save();
    }
    ImGui::SameLine(ImGui::GetContentRegionAvail().x - 190.0f);
    if (glass_button(s.loading_apps.load() ? "..." : s.tr("Scansiona Dispositivo", "Scan Device Apps"), ImVec2(180, 32))) {
        if (!s.devices.empty() && !s.loading_apps.exchange(true)) {
            DeviceInfo dev = s.devices[0];
            s.workers.emplace_back([&s, dev]() {
                std::vector<InstalledAppInfo> apps;
                std::string err;
                if (s.engine.list_device_apps(dev, apps, "", &err)) {
                    std::lock_guard<std::mutex> lk(s.ui_mutex);
                    s.device_apps = std::move(apps);
                } else {
                    s.set_toast(err, true);
                }
                s.loading_apps.store(false);
            });
        } else {
            s.set_toast(s.tr("Collega prima un iPhone/iPad via USB o Wi-Fi", "Connect an iPhone/iPad first"), true);
        }
    }
    end_glass_card();
    ImGui::Spacing();

    begin_glass_card("##apps_list", ImVec2(-1, ImGui::GetContentRegionAvail().y));
    const auto& tracked = s.engine.vault().tracked_apps();
    ImGui::PushFont(s.fonts.bold);
    ImGui::Text("%s (%zu)", s.tr("App firmate da Sidelio", "Apps Sideloaded via Sidelio"), tracked.size());
    ImGui::PopFont();
    ImGui::Separator();
    ImGui::Spacing();

    if (tracked.empty() && s.device_apps.empty()) {
        ImGui::TextColored(colors::kVecMuted, "%s",
                           s.tr("Nessuna app sideloadata tracciata finora. Le app installate con Sidelio appariranno qui con il countdown di scadenza.",
                                "No tracked sideloaded apps yet. Apps installed via Sidelio appear here with live expiry countdowns."));
    } else {
        int64_t now = static_cast<int64_t>(std::time(nullptr));
        for (const auto& app : tracked) {
            ImGui::PushID(app.bundle_id.c_str());
            int days = (app.expires_at > now) ? static_cast<int>((app.expires_at - now) / 86400LL) : 0;
            ImGui::PushFont(s.fonts.bold);
            ImGui::Text("%s", app.display_name.c_str());
            ImGui::PopFont();
            ImGui::SameLine();
            ImGui::TextColored(colors::kVecCyan, "%s  •  v%s", app.bundle_id.c_str(), app.version.c_str());
            ImGui::SameLine();
            status_badge((std::to_string(days) + "d left").c_str(),
                         days <= 2 ? IM_COL32(251, 113, 133, 55) : IM_COL32(34, 211, 153, 45),
                         days <= 2 ? colors::kRose : colors::kEmerald);
            if (!app.source_ipa_path.empty() && fs::exists(app.source_ipa_path)) {
                ImGui::SameLine();
                if (glass_button(s.tr("Ricarica in Studio", "Reload in Studio"), ImVec2(148, 26))) {
                    load_ipa_file(s, app.source_ipa_path);
                    s.active_page = Page::Studio;
                }
            }
            ImGui::Separator();
            ImGui::PopID();
        }
        if (!s.device_apps.empty()) {
            ImGui::Spacing();
            ImGui::PushFont(s.fonts.bold);
            ImGui::Text("%s (%zu)", s.tr("App rilevate sul dispositivo iOS", "Apps Detected on iOS Device"), s.device_apps.size());
            ImGui::PopFont();
            for (const auto& app : s.device_apps) {
                ImGui::Text("• %s (%s) v%s", app.display_name.c_str(), app.bundle_id.c_str(), app.version.c_str());
            }
        }
    }
    end_glass_card();
}

// ======================= PAGE 4: SOURCES & REPOS (ALTSTORE JSON) =======================
void render_repos_page(AppState& s) {
    ImGui::PushFont(s.fonts.title);
    ImGui::TextUnformatted(s.tr("Store & Repository IPA (Compatibile AltStore / SideStore)", "App Sources & Repos (AltStore / SideStore JSON)"));
    ImGui::PopFont();
    ImGui::Spacing();

    begin_glass_card("##repo_bar", ImVec2(-1, 66.0f));
    ImGui::SetNextItemWidth(ImGui::GetContentRegionAvail().x - 360.0f);
    ImGui::InputTextWithHint("##newrepo", "https://apps.altstore.io  /  JSON Repo URL...", s.new_repo_url, sizeof(s.new_repo_url));
    ImGui::SameLine();
    if (glass_button(s.tr("+ Aggiungi Repo", "+ Add Source"), ImVec2(132, 32))) {
        if (s.new_repo_url[0] != '\0') {
            s.engine.vault().add_repo_url(s.new_repo_url);
            s.new_repo_url[0] = '\0';
        }
    }
    ImGui::SameLine();
    if (aurora_button(s.loading_repos.load() ? "Loading..." : s.tr("Sincronizza Fonti", "Sync Sources"), ImVec2(145, 32), !s.loading_repos.load())) {
        s.loading_repos.store(true);
        auto urls = s.engine.vault().repo_urls();
        s.workers.emplace_back([&s, urls]() {
            std::vector<RepoSource> fetched;
            for (const auto& u : urls) {
                RepoSource src;
                if (RepoStore::fetch_source(u, src, nullptr)) fetched.push_back(std::move(src));
            }
            {
                std::lock_guard<std::mutex> lk(s.ui_mutex);
                s.loaded_repos = std::move(fetched);
            }
            s.loading_repos.store(false);
        });
    }
    end_glass_card();
    ImGui::Spacing();

    ImGui::SetNextItemWidth(320.0f);
    ImGui::InputTextWithHint("##rsearch", s.tr("Cerca app nei repository...", "Filter apps..."), s.repo_search, sizeof(s.repo_search));
    ImGui::Spacing();

    begin_glass_card("##repo_apps", ImVec2(-1, ImGui::GetContentRegionAvail().y));
    std::vector<RepoSource> repos_copy;
    {
        std::lock_guard<std::mutex> lk(s.ui_mutex);
        repos_copy = s.loaded_repos;
    }
    if (repos_copy.empty()) {
        ImGui::TextColored(colors::kVecMuted, "%s",
                           s.tr("Premi 'Sincronizza Fonti' per caricare le app dai repository configurati (AltStore, SideStore Community, ecc.).",
                                "Click 'Sync Sources' to load apps from configured AltStore/SideStore JSON sources."));
        ImGui::Spacing();
        for (const auto& u : s.engine.vault().repo_urls()) {
            ImGui::TextColored(colors::kVecCyan, "• %s", u.c_str());
        }
    } else {
        std::string query = s.repo_search;
        std::transform(query.begin(), query.end(), query.begin(), ::tolower);
        for (const auto& src : repos_copy) {
            ImGui::PushFont(s.fonts.bold);
            ImGui::TextColored(colors::kVecCyan, "%s (%zu app)", src.name.c_str(), src.apps.size());
            ImGui::PopFont();
            ImGui::Separator();
            for (const auto& app : src.apps) {
                if (!query.empty()) {
                    std::string low = app.name + " " + app.bundle_id + " " + app.developer;
                    std::transform(low.begin(), low.end(), low.begin(), ::tolower);
                    if (low.find(query) == std::string::npos) continue;
                }
                ImGui::PushID((src.name + app.bundle_id + app.version).c_str());
                ImGui::PushFont(s.fonts.bold);
                ImGui::Text("%s", app.name.c_str());
                ImGui::PopFont();
                ImGui::SameLine();
                ImGui::TextColored(colors::kVecMuted, "v%s  •  %s  •  %s", app.version.c_str(), app.developer.c_str(), format_size(app.size_bytes).c_str());
                ImGui::SameLine(ImGui::GetContentRegionAvail().x - 165.0f);
                if (glass_button(s.tr("Scarica & Carica", "Download & Load"), ImVec2(155, 28))) {
                    std::string dl_url = app.download_url;
                    std::string dest = (fs::path(s.engine.vault().data_dir()) / "downloads" / (app.bundle_id + ".ipa")).string();
                    s.set_toast("Download: " + app.name + "...");
                    s.workers.emplace_back([&s, dl_url, dest]() {
                        std::string err;
                        if (RepoStore::download_file(dl_url, dest, nullptr, &err)) {
                            load_ipa_file(s, dest);
                            s.active_page = Page::Studio;
                        } else {
                            s.set_toast(err, true);
                        }
                    });
                }
                ImGui::PopID();
            }
            ImGui::Spacing();
        }
    }
    end_glass_card();
}

// ======================= PAGE 5: ON-DEVICE iOS & RELAY BRIDGE =======================
void render_ondevice_page(AppState& s) {
    ImGui::PushFont(s.fonts.title);
    ImGui::TextUnformatted(s.tr("Motore On-Device iOS & Sidelio Relay Server", "iOS On-Device Tri-Core Engine & Relay Server"));
    ImGui::PopFont();
    ImGui::PushStyleColor(ImGuiCol_Text, colors::kVecMuted);
    ImGui::TextUnformatted(s.tr(
        "Sidelio porta il sideloading direttamente su iPhone/iPad (Sidelio-iOS.ipa) con 3 metodi rivoluzionari: Loopback VPN Lockdown, Local HTTPS Ghost-Server e Zero-Trust Relay!",
        "Sidelio brings sideloading straight onto iPhone/iPad (Sidelio-iOS.ipa) with 3 engines: Loopback VPN Lockdown, Local HTTPS Ghost-Server, and Zero-Trust Relay!"));
    ImGui::PopStyleColor();
    ImGui::Spacing();

    float avail_w = ImGui::GetContentRegionAvail().x;
    float half_w = (avail_w - 14.0f) * 0.5f;
    float avail_h = ImGui::GetContentRegionAvail().y;

    // LEFT: Pairing File Exporter (for Loopback Lockdown VPN Engine on iOS!)
    begin_glass_card("##pairing_card", ImVec2(half_w, avail_h), true);
    ImGui::PushFont(s.fonts.bold);
    ImGui::TextUnformatted(s.tr("1. Esporta Pairing File per Sidelio iOS (Metodo Loopback VPN)", "1. Export Pairing File for Sidelio iOS (Loopback VPN Method)"));
    ImGui::PopFont();
    ImGui::Separator();
    ImGui::Spacing();
    ImGui::TextWrapped("%s", s.tr(
        "Per installare e rinnovare app GRATIS direttamente da iPhone SENZA PC, Sidelio iOS si connette al proprio lockdownd locale (10.7.0.1:62078) tramite un tunnel VPN loopback (StosVPN / WireGuard) usando questo file .mobiledevicepairing.",
        "To install & refresh FREE apps directly on-device WITHOUT a PC, Sidelio iOS connects to its own local lockdownd (10.7.0.1:62078) over a loopback VPN tunnel (StosVPN / WireGuard) using this .mobiledevicepairing file."));
    ImGui::Spacing();

    if (s.devices.empty()) {
        ImGui::TextColored(colors::kVecAmber, "%s",
                           s.tr("Collega il tuo iPhone via USB (e premi 'Autorizza') per esportare il Pairing File.",
                                "Plug in your iPhone via USB (and tap Trust) to export its Pairing File."));
        ImGui::Spacing();
        if (glass_button(s.tr("Cerca iPhone USB", "Scan USB Devices"), ImVec2(-1, 36))) {
            trigger_device_scan(s);
        }
    } else {
        const auto& dev = s.devices[0];
        ImGui::TextColored(colors::kVecEmerald, "%s: %s (%s)", s.tr("Dispositivo pronto", "Ready Device"), dev.name.c_str(), dev.udid.c_str());
        ImGui::Spacing();
        if (aurora_button(s.tr("Esporta .mobiledevicepairing per iOS", "Export .mobiledevicepairing for iOS"), ImVec2(-1, 42))) {
            std::string out = save_file_dialog("Save Pairing File", dev.name + ".mobiledevicepairing",
                                               {{"Apple Pairing File", "mobiledevicepairing,plist"}});
            if (!out.empty()) {
                std::string err;
                if (s.engine.export_pairing_file(dev.udid, out, &err)) {
                    s.pairing_export_msg = "Esportato: " + out;
                    s.set_toast(s.tr("Pairing file esportato! Invialo all'iPhone via AirDrop/File.", "Pairing file exported! Transfer to iPhone."));
                } else {
                    s.pairing_export_msg = err;
                    s.set_toast(err, true);
                }
            }
        }
    }
    if (!s.pairing_export_msg.empty()) {
        ImGui::TextWrapped("%s", s.pairing_export_msg.c_str());
    }

    ImGui::Spacing();
    ImGui::Separator();
    ImGui::Spacing();
    ImGui::PushFont(s.fonts.bold);
    ImGui::TextUnformatted(s.tr("2. Certificati Paid su iOS (KravaSign .p12 + .mobilecert)", "2. Paid Certificates on iOS (KravaSign .p12 + .mobilecert)"));
    ImGui::PopFont();
    ImGui::TextWrapped("%s", s.tr(
        "Con un certificato a pagamento (es. KravaSign), l'app Sidelio su iOS firma localmente sul processore dell'iPhone in C++20 (la tua chiave .p12 non lascia MAI il telefono!) e installa con 1 tap tramite Local HTTPS Ghost-Server o Sidelio Relay.",
        "With a paid certificate (e.g. KravaSign), Sidelio iOS signs natively on the iPhone CPU in C++20 (your .p12 private key NEVER leaves your device!) and installs in 1 tap via Local HTTPS Ghost-Server or Sidelio Relay."));
    end_glass_card();

    ImGui::SameLine(0, 14.0f);

    // RIGHT: Built-in Zero-Trust Sidelio Relay Server
    begin_glass_card("##relay_card", ImVec2(half_w, avail_h));
    ImGui::PushFont(s.fonts.bold);
    ImGui::TextUnformatted(s.tr("3. Sidelio OTA & Zero-Trust Relay Server", "3. Sidelio OTA & Zero-Trust Relay Server"));
    ImGui::PopFont();
    ImGui::SameLine();
    bool running = s.engine.local_relay().is_running();
    status_badge(running ? "ACTIVE" : "STOPPED",
                 running ? IM_COL32(34, 211, 153, 55) : IM_COL32(120, 130, 160, 45),
                 running ? colors::kEmerald : colors::kTextSecondary);
    ImGui::Separator();
    ImGui::Spacing();

    ImGui::TextWrapped("%s", s.tr(
        "Avvia il server Relay HTTPS integrato sul tuo PC/Mac/Server: l'app iOS Sidelio si connette per ottenere link itms-services:// istantanei e proxy Anisette v3 senza inviare le tue chiavi private!",
        "Run the built-in HTTPS Relay Server on your PC/Mac/VPS: Sidelio iOS connects for instant itms-services:// OTA manifests and Anisette v3 proxying without ever exposing private keys!"));
    ImGui::Spacing();

    ImGui::SetNextItemWidth(160.0f);
    ImGui::InputText("Bind IP", s.relay_bind, sizeof(s.relay_bind));
    ImGui::SameLine(0, 14.0f);
    ImGui::SetNextItemWidth(100.0f);
    ImGui::InputInt("Port", &s.relay_port, 0, 0);
    s.relay_port = std::clamp(s.relay_port, 1024, 65535);
    toggle_switch("HTTPS / TLS", &s.relay_https);
    ImGui::SetNextItemWidth(-1);
    ImGui::InputTextWithHint("##puburl", s.tr("URL Pubblico/LAN (es. https://192.168.1.10:8443)", "Public/LAN URL (e.g. https://192.168.1.10:8443)"),
                             s.relay_public_url, sizeof(s.relay_public_url));

    ImGui::Spacing();
    if (!running) {
        if (aurora_button(s.tr("Avvia Sidelio Relay Server", "Start Sidelio Relay Server"), ImVec2(-1, 42))) {
            RelayServerConfig rcfg;
            rcfg.bind_address = s.relay_bind;
            rcfg.port = static_cast<uint16_t>(s.relay_port);
            rcfg.use_https = s.relay_https;
            rcfg.public_base_url = s.relay_public_url;
            std::string err;
            if (!s.engine.local_relay().start(rcfg, [&](LogLevel l, const std::string& m) { s.push_log(l, m); }, &err)) {
                s.set_toast(err, true);
            } else {
                s.set_toast("Relay attivo su " + s.engine.local_relay().base_url());
            }
        }
    } else {
        if (glass_button(s.tr("Ferma Relay Server", "Stop Relay Server"), ImVec2(-1, 40))) {
            s.engine.local_relay().stop();
            s.set_toast(s.tr("Relay Server fermato.", "Relay Server stopped."));
        }
        ImGui::Spacing();
        ImGui::PushFont(s.fonts.mono);
        ImGui::TextColored(colors::kVecCyan, "Endpoint : %s", s.engine.local_relay().base_url().c_str());
        ImGui::TextColored(colors::kVecMuted, "CA Cert  : %s/ca.crt", s.engine.local_relay().base_url().c_str());
        ImGui::TextColored(colors::kVecMuted, "Anisette : %s/api/v1/anisette", s.engine.local_relay().base_url().c_str());
        if (!s.last_ota_url.empty()) {
            ImGui::Spacing();
            ImGui::TextColored(colors::kVecEmerald, "OTA URL  :");
            ImGui::TextWrapped("%s", s.last_ota_url.c_str());
        }
        ImGui::PopFont();
    }
    end_glass_card();
}

// ======================= PAGE 6: CREDITS (CREPUSCOLO!) =======================
void render_credits_page(AppState& s, float time_sec) {
    float avail_w = ImGui::GetContentRegionAvail().x;
    float avail_h = ImGui::GetContentRegionAvail().y;

    float card_w = std::min(740.0f, avail_w - 24.0f);
    float card_h = std::min(580.0f, avail_h - 12.0f);
    ImGui::SetCursorPosX(ImGui::GetCursorPosX() + (avail_w - card_w) * 0.5f);
    ImGui::SetCursorPosY(ImGui::GetCursorPosY() + std::max(0.0f, (avail_h - card_h) * 0.42f));

    begin_glass_card("##credits_hero", ImVec2(card_w, card_h), true);

    // Centered circular aurora avatar of crepuscolo (using the exact attached crepuscolo.png!)
    constexpr float kAvatarSize = 148.0f;
    ImGui::SetCursorPosY(ImGui::GetCursorPosY() + 14.0f);
    ImGui::SetCursorPosX((card_w - kAvatarSize) * 0.5f);
    draw_circular_aurora_avatar(s.tex_crepuscolo, kAvatarSize, time_sec, true);

    ImGui::Spacing();
    ImGui::Spacing();

    // Developer name: "crepuscolo"
    ImGui::PushFont(s.fonts.hero);
    const char* dev_name = kDeveloperName;
    float dnw = ImGui::CalcTextSize(dev_name).x;
    ImGui::SetCursorPosX((card_w - dnw) * 0.5f);
    ImGui::TextUnformatted(dev_name);
    ImGui::PopFont();

    // Role pill centered
    const char* role = s.tr("Creatore & Sviluppatore di Sidelio", "Creator & Lead Developer of Sidelio");
    float rw = ImGui::CalcTextSize(role).x + 22.0f;
    ImGui::SetCursorPosX((card_w - rw) * 0.5f);
    status_badge(role, colors::kVioletSoft, colors::kTextPrimary);

    ImGui::Spacing();
    ImGui::Spacing();

    // Brief project description
    ImGui::SetCursorPosX(42.0f);
    ImGui::PushTextWrapPos(card_w - 42.0f);
    ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(0.86f, 0.86f, 0.89f, 1.0f));
    ImGui::TextWrapped("%s", s.tr(
        "Sidelio è una suite rivoluzionaria per il sideloading iOS scritta interamente in C++20 nativo ad alte prestazioni. "
        "Nato per offrire velocità estrema, un design clean nero e grigio e libertà completa su Windows, Linux, macOS e direttamente On-Device su iOS, "
        "Sidelio integra firma Mach-O nativa, supporto per Apple ID gratuiti (GrandSlam SRP-6a + Anisette v3), "
        "certificati a pagamento come KravaSign (.p12 + .mobileprovision / .mobilecert) con verifica OCSP live, "
        "tweak injection (.dylib / .deb), clone app e l'esclusivo motore Tri-Core On-Device.",
        "Sidelio is a revolutionary next-generation iOS sideloading suite written entirely in native high-performance C++20. "
        "Engineered for blazing speed, clean black & grey aesthetics, and total freedom across Windows, Linux, macOS, and On-Device iOS, "
        "Sidelio features native Mach-O signing, Free Apple ID support (GrandSlam SRP-6a + Anisette v3), "
        "paid certificate support such as KravaSign (.p12 + .mobileprovision / .mobilecert) with live OCSP checks, "
        "tweak injection (.dylib / .deb), app cloning, and the Tri-Core On-Device Engine."));
    ImGui::PopStyleColor();
    ImGui::PopTextWrapPos();

    ImGui::Spacing();
    ImGui::Spacing();

    // Platform & tech chips row
    const char* chips[] = {"C++20 Core", "Windows", "Linux", "macOS", "iOS On-Device", "KravaSign .p12"};
    float total_chips_w = 0.0f;
    for (const char* ch : chips) total_chips_w += ImGui::CalcTextSize(ch).x + 28.0f;
    ImGui::SetCursorPosX(std::max(24.0f, (card_w - total_chips_w) * 0.5f));
    for (int i = 0; i < 6; ++i) {
        if (i > 0) ImGui::SameLine(0, 8.0f);
        status_badge(chips[i], IM_COL32(34, 34, 40, 235), colors::kTextPrimary);
    }

    ImGui::Spacing();
    ImGui::Spacing();
    ImGui::Separator();
    ImGui::Spacing();

    // Version & GitHub CTA
    float btn_w = 230.0f;
    ImGui::SetCursorPosX((card_w - btn_w) * 0.5f);
    if (aurora_button("GitHub  •  crepuscoloh/Sidelio", ImVec2(btn_w, 38.0f))) {
        open_url_in_browser(kRepoUrl);
    }

    ImGui::Spacing();
    ImGui::PushFont(s.fonts.small_text);
    std::string oss_str = std::string("Sidelio v") + kVersion +
                          "  •  Stealth Carbon Edition  •  OpenSSL 3, Dear ImGui, GLFW, miniz, cpp-httplib & stb";
    float osw = ImGui::CalcTextSize(oss_str.c_str()).x;
    ImGui::SetCursorPosX(std::max(16.0f, (card_w - osw) * 0.5f));
    ImGui::TextColored(colors::kVecMuted, "%s", oss_str.c_str());
    ImGui::PopFont();

    end_glass_card();
}

} // namespace

void init_app_ui(AppState& s) {
    s.tex_logo = create_texture_from_encoded(assets::kSidelioIcon, assets::kSidelioIconSize);
    s.tex_crepuscolo = create_texture_from_encoded(assets::kCrepuscoloAvatar, assets::kCrepuscoloAvatarSize);

    s.italian = (s.engine.vault().language != "en");
    s.compression_level = std::clamp(s.engine.vault().default_compression, 0, 9);
    copy_str(s.anisette_url, sizeof(s.anisette_url), s.engine.vault().anisette_server);
    copy_str(s.relay_remote_url, sizeof(s.relay_remote_url), s.engine.vault().relay_server_url);

    if (!s.engine.vault().accounts().empty()) {
        copy_str(s.apple_id, sizeof(s.apple_id), s.engine.vault().accounts().front().apple_id);
    }
    const auto& certs = s.engine.vault().certificates();
    if (!certs.empty()) {
        s.use_paid_cert = true;
        s.selected_cert_idx = 0;
        if (!s.engine.vault().active_cert_id.empty()) {
            for (int i = 0; i < static_cast<int>(certs.size()); ++i) {
                if (certs[i].id == s.engine.vault().active_cert_id) {
                    s.selected_cert_idx = i;
                    break;
                }
            }
        }
    }

    s.push_log(LogLevel::Info, std::string("Sidelio v") + kVersion + " ready — Stealth Carbon C++20 Engine by " + kDeveloperName);
    trigger_device_scan(s);
}

void shutdown_app_ui(AppState& s) {
    {
        std::lock_guard<std::mutex> lk(s.twofa_mutex);
        s.twofa_cancelled = true;
    }
    s.twofa_cv.notify_all();
    s.engine.local_relay().stop();
    s.join_all_workers();
    destroy_texture(s.tex_logo);
    destroy_texture(s.tex_crepuscolo);
    destroy_texture(s.tex_ipa_icon);
}

void handle_dropped_file(AppState& s, const std::string& path) {
    std::string ext = lower_ext(path);
    if (ext == ".ipa" || ext == ".tipa") {
        load_ipa_file(s, path);
        s.active_page = Page::Studio;
    } else if (ext == ".p12" || ext == ".pfx") {
        copy_str(s.import_p12_path, sizeof(s.import_p12_path), path);
        s.active_page = Page::Vault;
        s.set_toast("Caricato .p12: " + fs::path(path).filename().string());
    } else if (ext == ".mobileprovision" || ext == ".mobilecert") {
        copy_str(s.import_prov_path, sizeof(s.import_prov_path), path);
        s.active_page = Page::Vault;
        s.set_toast("Caricato profilo: " + fs::path(path).filename().string());
    } else if (ext == ".zip") {
        SigningCertificate out;
        std::string err;
        if (s.engine.vault().import_cert_zip_bundle(path, s.import_p12_pass, out, &err)) {
            s.use_paid_cert = true;
            s.engine.vault().active_cert_id = out.id;
            s.engine.vault().save();
            s.selected_cert_idx = static_cast<int>(s.engine.vault().certificates().size()) - 1;
            s.active_page = Page::Vault;
            s.set_toast("Certificato ZIP importato: " + out.label);
        } else {
            s.set_toast(err, true);
        }
    } else if (ext == ".dylib" || ext == ".deb" || ext == ".framework") {
        s.tweaks.push_back(path);
        s.active_page = Page::Studio;
        s.set_toast("Tweak aggiunto: " + fs::path(path).filename().string());
    }
}

void render_app_ui(AppState& s, float dt, float time_sec) {
    // Upload newly decoded IPA icon texture on the OpenGL main thread
    if (s.pending_ipa_icon_upload) {
        s.pending_ipa_icon_upload = false;
        destroy_texture(s.tex_ipa_icon);
        if (!s.ipa.icon_rgba.empty() && s.ipa.icon_width > 0 && s.ipa.icon_height > 0) {
            s.tex_ipa_icon = create_texture_from_rgba(s.ipa.icon_rgba.data(), s.ipa.icon_width, s.ipa.icon_height);
        }
    }

    ImGuiViewport* vp = ImGui::GetMainViewport();
    ImGui::SetNextWindowPos(vp->Pos);
    ImGui::SetNextWindowSize(vp->Size);

    ImGuiWindowFlags root_flags = ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoResize |
                                  ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoCollapse |
                                  ImGuiWindowFlags_NoBringToFrontOnFocus | ImGuiWindowFlags_NoNavFocus |
                                  ImGuiWindowFlags_NoScrollbar;

    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(0, 0));
    ImGui::Begin("##SidelioRoot", nullptr, root_flags);
    ImGui::PopStyleVar();

    draw_aurora_background(ImGui::GetWindowDrawList(), vp->Pos, vp->Size, time_sec);

    constexpr float kSidebarW = 240.0f;

    // =================== CLEAN CARBON SIDEBAR ===================
    ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0.047f, 0.047f, 0.055f, 0.98f));
    ImGui::PushStyleColor(ImGuiCol_Border, ImVec4(0.200f, 0.200f, 0.230f, 0.65f));
    ImGui::PushStyleVar(ImGuiStyleVar_ChildRounding, 0.0f);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(14, 18));
    ImGui::BeginChild("##Sidebar", ImVec2(kSidebarW, vp->Size.y), ImGuiChildFlags_Borders);

    // Brand Header
    draw_rounded_image(s.tex_logo, ImVec2(42, 42), 11.0f);
    ImGui::SameLine(0, 12.0f);
    ImGui::BeginGroup();
    ImGui::PushFont(s.fonts.title);
    ImGui::TextUnformatted("Sidelio");
    ImGui::PopFont();
    ImGui::PushFont(s.fonts.small_text);
    ImGui::TextColored(colors::kVecMuted, "v%s  •  by %s", kVersion, kDeveloperName);
    ImGui::PopFont();
    ImGui::EndGroup();

    ImGui::Spacing();
    ImGui::Separator();
    ImGui::Spacing();

    float nav_w = kSidebarW - 28.0f;
    if (nav_pill_button(s.tr("Sideload Studio", "Sideload Studio"), NavIcon::Studio, s.active_page == Page::Studio, nav_w))
        s.active_page = Page::Studio;
    if (nav_pill_button(s.tr("Certificati & ID", "Cert Vault & ID"), NavIcon::Vault, s.active_page == Page::Vault, nav_w))
        s.active_page = Page::Vault;
    if (nav_pill_button(s.tr("App Installate", "Installed Apps"), NavIcon::Apps, s.active_page == Page::InstalledApps, nav_w))
        s.active_page = Page::InstalledApps;
    if (nav_pill_button(s.tr("Store & Repo", "Sources & Repos"), NavIcon::Repos, s.active_page == Page::Repos, nav_w))
        s.active_page = Page::Repos;
    if (nav_pill_button(s.tr("On-Device & Relay", "On-Device & Relay"), NavIcon::OnDevice, s.active_page == Page::OnDevice, nav_w))
        s.active_page = Page::OnDevice;
    if (nav_pill_button(s.tr("Crediti", "Credits"), NavIcon::Credits, s.active_page == Page::Credits, nav_w))
        s.active_page = Page::Credits;

    // Bottom status card & IT/EN switcher pinned to bottom of sidebar
    float bottom_h = 132.0f;
    float cur_y = ImGui::GetCursorPosY();
    float target_y = vp->Size.y - bottom_h - 18.0f;
    if (target_y > cur_y) ImGui::SetCursorPosY(target_y);

    begin_glass_card("##dev_pill", ImVec2(nav_w, 72.0f));
    bool has_dev = !s.devices.empty();
    ImVec2 dot_pos = ImGui::GetCursorScreenPos();
    ImGui::GetWindowDrawList()->AddCircleFilled(
        ImVec2(dot_pos.x + 6, dot_pos.y + 8), 5.0f,
        has_dev ? colors::kEmerald : colors::kAmber, 16);
    ImGui::SetCursorPosX(ImGui::GetCursorPosX() + 18.0f);
    ImGui::PushFont(s.fonts.bold);
    if (has_dev) {
        ImGui::TextUnformatted(s.devices[0].name.c_str());
    } else {
        ImGui::TextUnformatted(s.tr("Nessun iPhone", "No iOS Device"));
    }
    ImGui::PopFont();
    ImGui::PushFont(s.fonts.small_text);
    if (has_dev) {
        ImGui::TextColored(colors::kVecCyan, "%s • iOS %s", s.devices[0].product_name.c_str(), s.devices[0].ios_version.c_str());
    } else {
        ImGui::TextColored(colors::kVecMuted, "%s", s.tr("Collega USB / Wi-Fi o Esporta IPA", "Connect USB / Wi-Fi or Export"));
    }
    ImGui::PopFont();
    end_glass_card();

    ImGui::Spacing();
    bool is_en = !s.italian;
    if (segmented_switch("##lang_sw", "Italiano", "English", &is_en, nav_w)) {
        s.italian = !is_en;
        s.engine.vault().language = s.italian ? "it" : "en";
        s.engine.vault().save();
    }

    ImGui::EndChild();
    ImGui::PopStyleVar(2);
    ImGui::PopStyleColor(2);

    // =================== MAIN CONTENT VIEWPORT ===================
    ImGui::SameLine(0, 0);
    ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0, 0, 0, 0));
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(24, 20));
    ImGui::BeginChild("##MainContent", ImVec2(vp->Size.x - kSidebarW, vp->Size.y), ImGuiChildFlags_AlwaysUseWindowPadding);

    switch (s.active_page) {
        case Page::Studio:        render_studio_page(s, time_sec); break;
        case Page::Vault:         render_vault_page(s); break;
        case Page::InstalledApps: render_apps_page(s); break;
        case Page::Repos:         render_repos_page(s); break;
        case Page::OnDevice:      render_ondevice_page(s); break;
        case Page::Credits:       render_credits_page(s, time_sec); break;
    }

    ImGui::EndChild();
    ImGui::PopStyleVar();
    ImGui::PopStyleColor();

    // =================== FLOATING TOAST NOTIFICATION ===================
    {
        std::lock_guard<std::mutex> lk(s.ui_mutex);
        if (s.toast_timer > 0.0f) {
            s.toast_timer = std::max(0.0f, s.toast_timer - dt);
            ImVec2 tsz = ImGui::CalcTextSize(s.toast_msg.c_str());
            float w = std::min(560.0f, tsz.x + 36.0f);
            float h = 42.0f;
            ImVec2 pos(vp->Size.x - w - 24.0f, vp->Size.y - h - 20.0f);
            ImDrawList* dl = ImGui::GetForegroundDrawList();
            dl->AddRectFilled(pos, ImVec2(pos.x + w, pos.y + h), IM_COL32(20, 20, 24, 248), 10.0f);
            dl->AddRect(pos, ImVec2(pos.x + w, pos.y + h),
                        s.toast_is_error ? colors::kRose : colors::kCardBorderGlow, 10.0f, 0, 1.35f);
            dl->AddText(ImVec2(pos.x + 18.0f, pos.y + (h - tsz.y) * 0.5f),
                        s.toast_is_error ? colors::kRose : colors::kTextPrimary, s.toast_msg.c_str());
        }
    }

    // =================== DIRECT IPA URL DOWNLOAD MODAL ===================
    if (s.show_url_download_modal) {
        ImGui::OpenPopup("Download IPA URL");
        s.show_url_download_modal = false;
    }
    if (ImGui::BeginPopupModal("Download IPA URL", nullptr, ImGuiWindowFlags_AlwaysAutoResize)) {
        ImGui::TextUnformatted(s.tr("Inserisci il link diretto a un file .ipa o .tipa:", "Enter a direct .ipa or .tipa download URL:"));
        ImGui::Spacing();
        ImGui::SetNextItemWidth(440.0f);
        ImGui::InputTextWithHint("##ipa_url_in", "https://example.com/MyApp.ipa", s.ipa_url_input, sizeof(s.ipa_url_input));
        ImGui::Spacing();
        if (aurora_button(s.tr("Scarica e Carica", "Download & Load"), ImVec2(170, 34), s.ipa_url_input[0] != '\0')) {
            start_ipa_url_download(s, s.ipa_url_input);
            ImGui::CloseCurrentPopup();
        }
        ImGui::SameLine();
        if (glass_button(s.tr("Annulla", "Cancel"), ImVec2(110, 34))) {
            ImGui::CloseCurrentPopup();
        }
        ImGui::EndPopup();
    }

    // =================== DEEP IPA INSPECTOR MODAL ===================
    if (s.show_ipa_inspector && s.has_ipa) {
        ImGui::OpenPopup("Deep IPA Inspector");
        s.show_ipa_inspector = false;
    }
    if (ImGui::BeginPopupModal("Deep IPA Inspector", nullptr, ImGuiWindowFlags_AlwaysAutoResize)) {
        ImGui::PushFont(s.fonts.bold);
        ImGui::Text("%s  (%s)", s.ipa.display_name.c_str(), s.ipa.app_dir_name.c_str());
        ImGui::PopFont();
        ImGui::Separator();
        ImGui::Spacing();

        ImGui::PushFont(s.fonts.mono);
        ImGui::Text("Bundle ID   : %s", s.ipa.bundle_id.c_str());
        ImGui::Text("Version     : %s (Build %s)", s.ipa.version.c_str(), s.ipa.build_number.c_str());
        ImGui::Text("Executable  : %s", s.ipa.executable.c_str());
        ImGui::Text("Min iOS     : %s", s.ipa.min_ios_version.empty() ? "N/A" : s.ipa.min_ios_version.c_str());
        ImGui::Text("Archive Size: %s", format_size(s.ipa.file_size_bytes).c_str());
        ImGui::Text("File Sharing: %s  |  Watch App: %s",
                    s.ipa.file_sharing_enabled ? "YES" : "NO",
                    s.ipa.has_watch_app ? "YES" : "NO");
        ImGui::PopFont();

        ImGui::Spacing();
        ImGui::BeginChild("##ipa_inspect_scroll", ImVec2(520.0f, 220.0f), ImGuiChildFlags_Borders);
        ImGui::PushFont(s.fonts.bold);
        ImGui::Text("Frameworks (%zu)", s.ipa.frameworks.size());
        ImGui::PopFont();
        for (const auto& fw : s.ipa.frameworks) ImGui::TextColored(colors::kVecMuted, "  • %s", fw.c_str());
        ImGui::Spacing();
        ImGui::PushFont(s.fonts.bold);
        ImGui::Text("PlugIns / Extensions (%zu)", s.ipa.plugins.size());
        ImGui::PopFont();
        for (const auto& pl : s.ipa.plugins) ImGui::TextColored(colors::kVecMuted, "  • %s", pl.c_str());
        if (!s.ipa.supported_devices.empty()) {
            ImGui::Spacing();
            ImGui::PushFont(s.fonts.bold);
            ImGui::Text("UISupportedDevices (%zu)", s.ipa.supported_devices.size());
            ImGui::PopFont();
            for (const auto& sd : s.ipa.supported_devices) ImGui::TextColored(colors::kVecMuted, "  • %s", sd.c_str());
        }
        ImGui::EndChild();

        ImGui::Spacing();
        if (aurora_button(s.tr("Chiudi", "Close"), ImVec2(120, 34))) {
            ImGui::CloseCurrentPopup();
        }
        ImGui::EndPopup();
    }

    // =================== CERTIFICATE INSPECTOR MODAL ===================
    if (s.inspect_cert_idx >= 0) {
        const auto& certs = s.engine.vault().certificates();
        if (s.inspect_cert_idx < static_cast<int>(certs.size())) {
            if (!ImGui::IsPopupOpen("Certificate Inspector")) {
                ImGui::OpenPopup("Certificate Inspector");
            }
        } else {
            s.inspect_cert_idx = -1;
        }
    }
    if (ImGui::BeginPopupModal("Certificate Inspector", nullptr, ImGuiWindowFlags_AlwaysAutoResize)) {
        const auto& certs = s.engine.vault().certificates();
        if (s.inspect_cert_idx >= 0 && s.inspect_cert_idx < static_cast<int>(certs.size())) {
            const auto& c = certs[s.inspect_cert_idx];
            ImGui::PushFont(s.fonts.bold);
            ImGui::TextUnformatted(c.label.c_str());
            ImGui::PopFont();
            ImGui::Separator();
            ImGui::Spacing();

            ImGui::PushFont(s.fonts.mono);
            ImGui::Text("Common Name : %s", c.common_name.c_str());
            ImGui::Text("Organization: %s", c.organization.empty() ? "-" : c.organization.c_str());
            ImGui::Text("Team ID     : %s", c.team_id.c_str());
            ImGui::Text("Serial      : %s", c.serial_hex.c_str());
            ImGui::Text("SHA-1       : %s", c.sha1_fingerprint.c_str());
            ImGui::Text("App ID      : %s", c.profile.application_identifier.c_str());
            ImGui::Text("Days Left   : %d", c.days_remaining());
            ImGui::Text("Devices     : %s",
                        c.profile.provisions_all_devices
                            ? "ALL (Enterprise)"
                            : (std::to_string(c.profile.provisioned_devices.size()) + " UDID(s)").c_str());
            ImGui::PopFont();

            if (!c.profile.provisioned_devices.empty() || !c.profile.entitlements_xml.empty()) {
                ImGui::Spacing();
                ImGui::BeginChild("##cert_detail_scroll", ImVec2(560.0f, 200.0f), ImGuiChildFlags_Borders);
                if (!c.profile.provisioned_devices.empty()) {
                    ImGui::PushFont(s.fonts.bold);
                    ImGui::TextUnformatted("Provisioned UDIDs:");
                    ImGui::PopFont();
                    ImGui::PushFont(s.fonts.mono);
                    for (const auto& u : c.profile.provisioned_devices) {
                        ImGui::TextColored(colors::kVecMuted, "  %s", u.c_str());
                    }
                    ImGui::PopFont();
                    ImGui::Spacing();
                }
                if (!c.profile.entitlements_xml.empty()) {
                    ImGui::PushFont(s.fonts.bold);
                    ImGui::TextUnformatted("Entitlements XML:");
                    ImGui::PopFont();
                    ImGui::PushFont(s.fonts.mono);
                    ImGui::TextUnformatted(c.profile.entitlements_xml.c_str());
                    ImGui::PopFont();
                }
                ImGui::EndChild();
            }
        }
        ImGui::Spacing();
        if (aurora_button(s.tr("Chiudi", "Close"), ImVec2(120, 34))) {
            s.inspect_cert_idx = -1;
            ImGui::CloseCurrentPopup();
        }
        ImGui::EndPopup();
    }

    // =================== APPLE 2FA MODAL POPUP ===================
    bool show_2fa = false;
    std::string prompt_2fa;
    {
        std::lock_guard<std::mutex> lk(s.twofa_mutex);
        show_2fa = s.twofa_modal_open;
        prompt_2fa = s.twofa_prompt;
    }
    if (show_2fa && !ImGui::IsPopupOpen("Apple ID 2FA")) {
        ImGui::OpenPopup("Apple ID 2FA");
    }
    if (ImGui::BeginPopupModal("Apple ID 2FA", nullptr, ImGuiWindowFlags_AlwaysAutoResize)) {
        ImGui::TextWrapped("%s", prompt_2fa.c_str());
        ImGui::Spacing();
        ImGui::SetNextItemWidth(240.0f);
        ImGui::InputTextWithHint("##2facode", "000000", s.twofa_code, sizeof(s.twofa_code));
        ImGui::Spacing();
        if (aurora_button(s.tr("Verifica", "Verify"), ImVec2(115, 34))) {
            {
                std::lock_guard<std::mutex> lk(s.twofa_mutex);
                s.twofa_submitted = true;
            }
            s.twofa_cv.notify_all();
            ImGui::CloseCurrentPopup();
        }
        ImGui::SameLine();
        if (glass_button(s.tr("Annulla", "Cancel"), ImVec2(115, 34))) {
            {
                std::lock_guard<std::mutex> lk(s.twofa_mutex);
                s.twofa_cancelled = true;
            }
            s.twofa_cv.notify_all();
            ImGui::CloseCurrentPopup();
        }
        ImGui::EndPopup();
    }

    ImGui::End();
}

} // namespace sidelio::ui
