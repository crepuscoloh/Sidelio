#pragma once

#include "sidelio/types.hpp"

#include <string>
#include <vector>

namespace sidelio {

// AltStore / SideStore / Feather JSON Repository client
class RepoStore {
public:
    static std::vector<std::string> curated_default_repos();

    static bool fetch_source(const std::string& url,
                             RepoSource& out_source,
                             std::string* err = nullptr);

    static bool download_file(const std::string& url,
                              const std::string& dest_path,
                              const ProgressCallback& progress = nullptr,
                              std::string* err = nullptr);
};

} // namespace sidelio
