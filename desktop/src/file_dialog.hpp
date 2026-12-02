#pragma once

#include <string>
#include <vector>

namespace sidelio::ui {

struct FileFilter {
    std::string label;       // e.g. "iOS IPA Archives"
    std::string extensions;  // comma-separated without dots, e.g. "ipa" or "mobileprovision,mobilecert"
};

std::string open_file_dialog(const std::string& title, const std::vector<FileFilter>& filters);
std::string save_file_dialog(const std::string& title, const std::string& default_name, const std::vector<FileFilter>& filters);
void open_url_in_browser(const std::string& url);

} // namespace sidelio::ui
