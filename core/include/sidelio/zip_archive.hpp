#pragma once

#include "sidelio/types.hpp"

#include <string>
#include <vector>

namespace sidelio {

struct ZipEntryInfo {
    std::string path;
    uint64_t uncompressed_size = 0;
    uint64_t compressed_size = 0;
    uint32_t external_attr = 0; // Unix permissions in upper 16 bits
    bool is_directory = false;
};

class ZipArchive {
public:
    // Inspect entries without extracting full archive
    static bool list_entries(const std::string& zip_path,
                             std::vector<ZipEntryInfo>& out_entries,
                             std::string* err = nullptr);

    // Extract single entry directly into memory
    static bool read_entry(const std::string& zip_path,
                           const std::string& entry_path,
                           Bytes& out_data,
                           std::string* err = nullptr);

    // Extract entire archive preserving Unix executable bits & symlinks
    static bool extract_all(const std::string& zip_path,
                            const std::string& dest_dir,
                            const ProgressCallback& progress = nullptr,
                            std::string* err = nullptr);

    // Create ZIP/IPA from directory preserving Unix executable bits & directory structure
    static bool create_from_directory(const std::string& src_dir,
                                      const std::string& zip_path,
                                      int compression_level = 6,
                                      const ProgressCallback& progress = nullptr,
                                      std::string* err = nullptr);
};

// Decodes standard PNG/JPEG AND Apple's proprietary iOS CgBI-crushed PNG format
// (used inside almost all real iOS .ipa AppIcon assets!) into standard RGBA8888.
class AppleImageDecoder {
public:
    static bool decode_to_rgba(const Bytes& raw_image,
                               Bytes& out_rgba,
                               int& out_width,
                               int& out_height,
                               std::string* err = nullptr);

    static bool is_cgbi_png(const Bytes& raw_png);
};

} // namespace sidelio
