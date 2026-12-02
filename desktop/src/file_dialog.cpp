#include "file_dialog.hpp"

#include <cstdlib>
#include <sstream>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <commdlg.h>
#include <shellapi.h>
#elif !defined(__APPLE__)
#include <cstdio>
#endif

namespace sidelio::ui {

#if defined(_WIN32)

namespace {
std::wstring utf8_to_wide(const std::string& s) {
    if (s.empty()) return {};
    int sz = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, nullptr, 0);
    std::wstring w(static_cast<size_t>(sz), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, w.data(), sz);
    if (!w.empty() && w.back() == L'\0') w.pop_back();
    return w;
}

std::string wide_to_utf8(const std::wstring& w) {
    if (w.empty()) return {};
    int sz = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), -1, nullptr, 0, nullptr, nullptr);
    std::string s(static_cast<size_t>(sz), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), -1, s.data(), sz, nullptr, nullptr);
    if (!s.empty() && s.back() == '\0') s.pop_back();
    return s;
}

std::wstring build_win_filter(const std::vector<FileFilter>& filters) {
    std::wstring out;
    for (const auto& f : filters) {
        std::wstring pattern;
        std::stringstream ss(f.extensions);
        std::string ext;
        while (std::getline(ss, ext, ',')) {
            if (!pattern.empty()) pattern += L";";
            pattern += L"*." + utf8_to_wide(ext);
        }
        if (pattern.empty()) pattern = L"*.*";
        out += utf8_to_wide(f.label) + L" (" + pattern + L")";
        out.push_back(L'\0');
        out += pattern;
        out.push_back(L'\0');
    }
    out += L"All Files (*.*)";
    out.push_back(L'\0');
    out += L"*.*";
    out.push_back(L'\0');
    out.push_back(L'\0');
    return out;
}
} // namespace

std::string open_file_dialog(const std::string& title, const std::vector<FileFilter>& filters) {
    wchar_t file_buf[4096]{};
    std::wstring wtitle = utf8_to_wide(title);
    std::wstring wfilt = build_win_filter(filters);
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.lpstrFilter = wfilt.c_str();
    ofn.lpstrFile = file_buf;
    ofn.nMaxFile = 4096;
    ofn.lpstrTitle = wtitle.c_str();
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    if (GetOpenFileNameW(&ofn)) return wide_to_utf8(file_buf);
    return {};
}

std::string save_file_dialog(const std::string& title, const std::string& default_name, const std::vector<FileFilter>& filters) {
    wchar_t file_buf[4096]{};
    std::wstring def = utf8_to_wide(default_name);
    wcsncpy_s(file_buf, def.c_str(), 4095);
    std::wstring wtitle = utf8_to_wide(title);
    std::wstring wfilt = build_win_filter(filters);
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.lpstrFilter = wfilt.c_str();
    ofn.lpstrFile = file_buf;
    ofn.nMaxFile = 4096;
    ofn.lpstrTitle = wtitle.c_str();
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_NOCHANGEDIR;
    if (GetSaveFileNameW(&ofn)) return wide_to_utf8(file_buf);
    return {};
}

void open_url_in_browser(const std::string& url) {
    ShellExecuteW(nullptr, L"open", utf8_to_wide(url).c_str(), nullptr, nullptr, SW_SHOWNORMAL);
}

#elif !defined(__APPLE__)

namespace {
std::string run_popen_trim(const std::string& cmd) {
    FILE* fp = popen(cmd.c_str(), "r");
    if (!fp) return {};
    std::string out;
    char buf[512];
    while (fgets(buf, sizeof(buf), fp)) out += buf;
    pclose(fp);
    while (!out.empty() && (out.back() == '\n' || out.back() == '\r')) out.pop_back();
    return out;
}

std::string shell_quote(const std::string& s) {
    std::string out = "'";
    for (char c : s) {
        if (c == '\'') out += "'\\''";
        else out.push_back(c);
    }
    out += "'";
    return out;
}
} // namespace

std::string open_file_dialog(const std::string& title, const std::vector<FileFilter>& filters) {
    std::ostringstream cmd;
    cmd << "zenity --file-selection --title=" << shell_quote(title);
    for (const auto& f : filters) {
        std::string filt = f.label + " |";
        std::stringstream ss(f.extensions);
        std::string ext;
        while (std::getline(ss, ext, ',')) filt += " *." + ext;
        cmd << " --file-filter=" << shell_quote(filt);
    }
    cmd << " --file-filter='All files | *' 2>/dev/null";
    return run_popen_trim(cmd.str());
}

std::string save_file_dialog(const std::string& title, const std::string& default_name, const std::vector<FileFilter>& filters) {
    std::ostringstream cmd;
    cmd << "zenity --file-selection --save --confirm-overwrite --title=" << shell_quote(title);
    if (!default_name.empty()) cmd << " --filename=" << shell_quote(default_name);
    for (const auto& f : filters) {
        std::string filt = f.label + " |";
        std::stringstream ss(f.extensions);
        std::string ext;
        while (std::getline(ss, ext, ',')) filt += " *." + ext;
        cmd << " --file-filter=" << shell_quote(filt);
    }
    cmd << " 2>/dev/null";
    return run_popen_trim(cmd.str());
}

void open_url_in_browser(const std::string& url) {
    std::string cmd = "xdg-open " + shell_quote(url) + " >/dev/null 2>&1 &";
    (void)std::system(cmd.c_str());
}

#endif

} // namespace sidelio::ui
