#include "sidelio/zip_archive.hpp"

#include "miniz.h"

#define STB_IMAGE_IMPLEMENTATION
#define STBI_ONLY_PNG
#define STBI_ONLY_JPEG
#include "stb_image.h"

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <vector>

#if !defined(_WIN32)
#include <sys/stat.h>
#endif

namespace fs = std::filesystem;

namespace sidelio {

namespace {

uint32_t read_be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

void write_be32(Bytes& out, uint32_t v) {
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>(v & 0xFF));
}

bool is_safe_relative_path(const std::string& p) {
    if (p.empty() || p[0] == '/' || p[0] == '\\') return false;
    if (p.find("..") != std::string::npos) {
        fs::path fp(p);
        for (const auto& part : fp) {
            if (part == "..") return false;
        }
    }
    return true;
}

} // namespace

bool ZipArchive::list_entries(const std::string& zip_path,
                              std::vector<ZipEntryInfo>& out_entries,
                              std::string* err) {
    out_entries.clear();
    mz_zip_archive zip{};
    if (!mz_zip_reader_init_file(&zip, zip_path.c_str(), 0)) {
        if (err) *err = "Failed to open ZIP/IPA archive: " + zip_path;
        return false;
    }
    mz_uint count = mz_zip_reader_get_num_files(&zip);
    out_entries.reserve(count);
    for (mz_uint i = 0; i < count; ++i) {
        mz_zip_archive_file_stat st{};
        if (!mz_zip_reader_file_stat(&zip, i, &st)) continue;
        ZipEntryInfo info;
        info.path = st.m_filename;
        info.uncompressed_size = st.m_uncomp_size;
        info.compressed_size = st.m_comp_size;
        info.external_attr = st.m_external_attr;
        info.is_directory = mz_zip_reader_is_file_a_directory(&zip, i) != 0;
        out_entries.push_back(std::move(info));
    }
    mz_zip_reader_end(&zip);
    return true;
}

bool ZipArchive::read_entry(const std::string& zip_path,
                            const std::string& entry_path,
                            Bytes& out_data,
                            std::string* err) {
    out_data.clear();
    mz_zip_archive zip{};
    if (!mz_zip_reader_init_file(&zip, zip_path.c_str(), 0)) {
        if (err) *err = "Failed to open ZIP archive: " + zip_path;
        return false;
    }
    size_t uncomp_size = 0;
    void* buf = mz_zip_reader_extract_file_to_heap(&zip, entry_path.c_str(), &uncomp_size, 0);
    mz_zip_reader_end(&zip);
    if (!buf) {
        if (err) *err = "Entry not found in ZIP: " + entry_path;
        return false;
    }
    out_data.assign(static_cast<uint8_t*>(buf), static_cast<uint8_t*>(buf) + uncomp_size);
    mz_free(buf);
    return true;
}

bool ZipArchive::extract_all(const std::string& zip_path,
                             const std::string& dest_dir,
                             const ProgressCallback& progress,
                             std::string* err) {
    mz_zip_archive zip{};
    if (!mz_zip_reader_init_file(&zip, zip_path.c_str(), 0)) {
        if (err) *err = "Failed to open IPA/ZIP for extraction: " + zip_path;
        return false;
    }
    std::error_code ec;
    fs::create_directories(dest_dir, ec);

    mz_uint count = mz_zip_reader_get_num_files(&zip);
    for (mz_uint i = 0; i < count; ++i) {
        mz_zip_archive_file_stat st{};
        if (!mz_zip_reader_file_stat(&zip, i, &st)) continue;

        std::string rel = st.m_filename;
        if (!is_safe_relative_path(rel)) continue;

        fs::path full_path = fs::path(dest_dir) / fs::u8path(rel);
        if (mz_zip_reader_is_file_a_directory(&zip, i)) {
            fs::create_directories(full_path, ec);
        } else {
            fs::create_directories(full_path.parent_path(), ec);
            uint32_t unix_mode = (st.m_external_attr >> 16) & 0xFFFF;
            bool is_symlink = (unix_mode & 0170000) == 0120000;
            if (is_symlink) {
                size_t sz = 0;
                void* buf = mz_zip_reader_extract_to_heap(&zip, i, &sz, 0);
                if (buf) {
                    std::string target(static_cast<const char*>(buf), sz);
                    mz_free(buf);
#if !defined(_WIN32)
                    fs::remove(full_path, ec);
                    fs::create_symlink(target, full_path, ec);
#else
                    std::ofstream ofs(full_path, std::ios::binary);
                    ofs.write(target.data(), static_cast<std::streamsize>(target.size()));
#endif
                }
            } else {
                if (!mz_zip_reader_extract_to_file(&zip, i, full_path.string().c_str(), 0)) {
                    mz_zip_reader_end(&zip);
                    if (err) *err = "Failed to extract entry: " + rel;
                    return false;
                }
#if !defined(_WIN32)
                if (unix_mode != 0) {
                    chmod(full_path.c_str(), static_cast<mode_t>(unix_mode & 0777));
                }
#endif
            }
        }
        if (progress && (i % 25 == 0 || i + 1 == count)) {
            progress(static_cast<float>(i + 1) / static_cast<float>(std::max<mz_uint>(1, count)),
                     "Extracting IPA (" + std::to_string(i + 1) + "/" + std::to_string(count) + ")");
        }
    }
    mz_zip_reader_end(&zip);
    return true;
}

bool ZipArchive::create_from_directory(const std::string& src_dir,
                                       const std::string& zip_path,
                                       int compression_level,
                                       const ProgressCallback& progress,
                                       std::string* err) {
    std::error_code ec;
    fs::path root = fs::path(src_dir);
    if (!fs::exists(root, ec)) {
        if (err) *err = "Source directory does not exist: " + src_dir;
        return false;
    }

    // Collect entries deterministically
    std::vector<fs::path> entries;
    for (auto it = fs::recursive_directory_iterator(root, fs::directory_options::skip_permission_denied, ec);
         it != fs::recursive_directory_iterator(); ++it) {
        entries.push_back(it->path());
    }
    std::sort(entries.begin(), entries.end());

    fs::create_directories(fs::path(zip_path).parent_path(), ec);
    fs::remove(zip_path, ec);

    mz_zip_archive zip{};
    if (!mz_zip_writer_init_file(&zip, zip_path.c_str(), 0)) {
        if (err) *err = "Failed to initialize output IPA/ZIP: " + zip_path;
        return false;
    }

    mz_uint flags = static_cast<mz_uint>(std::clamp(compression_level, 0, 9));
    for (size_t i = 0; i < entries.size(); ++i) {
        const fs::path& p = entries[i];
        std::string rel = fs::relative(p, root, ec).generic_string();
        if (rel.empty()) continue;

        auto status = fs::symlink_status(p, ec);
        if (fs::is_directory(status)) {
            if (rel.back() != '/') rel.push_back('/');
            mz_zip_writer_add_mem(&zip, rel.c_str(), nullptr, 0, MZ_NO_COMPRESSION);
        } else if (fs::is_symlink(status)) {
            std::string target = fs::read_symlink(p, ec).generic_string();
            mz_zip_writer_add_mem(&zip, rel.c_str(), target.data(), target.size(), MZ_NO_COMPRESSION);
        } else if (fs::is_regular_file(status)) {
            if (!mz_zip_writer_add_file(&zip, rel.c_str(), p.string().c_str(), nullptr, 0, flags)) {
                mz_zip_writer_end(&zip);
                if (err) *err = "Failed adding file to IPA: " + rel;
                return false;
            }
        }
        if (progress && (i % 25 == 0 || i + 1 == entries.size())) {
            progress(static_cast<float>(i + 1) / static_cast<float>(std::max<size_t>(1, entries.size())),
                     "Packing IPA (" + std::to_string(i + 1) + "/" + std::to_string(entries.size()) + ")");
        }
    }

    if (!mz_zip_writer_finalize_archive(&zip)) {
        mz_zip_writer_end(&zip);
        if (err) *err = "Failed to finalize output IPA archive";
        return false;
    }
    mz_zip_writer_end(&zip);
    return true;
}

// Apple CgBI PNG detector & converter
bool AppleImageDecoder::is_cgbi_png(const Bytes& raw_png) {
    if (raw_png.size() < 16) return false;
    static constexpr uint8_t kSig[8] = {0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A};
    if (std::memcmp(raw_png.data(), kSig, 8) != 0) return false;
    return std::memcmp(raw_png.data() + 12, "CgBI", 4) == 0;
}

bool AppleImageDecoder::decode_to_rgba(const Bytes& raw_image,
                                       Bytes& out_rgba,
                                       int& out_width,
                                       int& out_height,
                                       std::string* err) {
    out_rgba.clear();
    out_width = 0;
    out_height = 0;
    if (raw_image.empty()) {
        if (err) *err = "Empty image buffer";
        return false;
    }

    if (!is_cgbi_png(raw_image)) {
        int ch = 0;
        unsigned char* pix = stbi_load_from_memory(
            raw_image.data(), static_cast<int>(raw_image.size()), &out_width, &out_height, &ch, 4);
        if (!pix) {
            if (err) *err = std::string("stbi_load failed: ") + (stbi_failure_reason() ? stbi_failure_reason() : "unknown");
            return false;
        }
        out_rgba.assign(pix, pix + static_cast<size_t>(out_width) * static_cast<size_t>(out_height) * 4);
        stbi_image_free(pix);
        return true;
    }

    // Un-crush Apple CgBI PNG:
    // 1. Strip CgBI chunk
    // 2. Concatenate all IDAT payloads, inflate with raw deflate (-15 window bits)
    // 3. Re-wrap with zlib deflate and write a valid standard PNG, then decode via stbi + swap R/B & un-premultiply!
    Bytes std_png(raw_image.begin(), raw_image.begin() + 8);
    Bytes idat_concat;
    uint32_t width = 0, height = 0;
    uint8_t color_type = 6;
    size_t pos = 8;
    while (pos + 12 <= raw_image.size()) {
        uint32_t chunk_len = read_be32(raw_image.data() + pos);
        const char* ctype = reinterpret_cast<const char*>(raw_image.data() + pos + 4);
        if (pos + 12 + chunk_len > raw_image.size()) break;
        const uint8_t* cdata = raw_image.data() + pos + 8;

        if (std::memcmp(ctype, "CgBI", 4) == 0) {
            // Skip Apple CgBI proprietary chunk
        } else if (std::memcmp(ctype, "IHDR", 4) == 0 && chunk_len >= 13) {
            width = read_be32(cdata);
            height = read_be32(cdata + 4);
            color_type = cdata[9];
            std_png.insert(std_png.end(), raw_image.begin() + pos, raw_image.begin() + pos + 12 + chunk_len);
        } else if (std::memcmp(ctype, "IDAT", 4) == 0) {
            idat_concat.insert(idat_concat.end(), cdata, cdata + chunk_len);
        } else if (std::memcmp(ctype, "IEND", 4) == 0) {
            // Raw inflate idat_concat -> re-deflate with zlib header -> write IDAT chunk
            if (!idat_concat.empty() && width > 0 && height > 0) {
                size_t bpp = (color_type == 6) ? 4 : ((color_type == 2) ? 3 : 4);
                size_t expected = static_cast<size_t>(height) * (1 + static_cast<size_t>(width) * bpp);
                Bytes raw_scanlines(expected + 4096);

                mz_stream zs{};
                zs.next_in = idat_concat.data();
                zs.avail_in = static_cast<unsigned int>(idat_concat.size());
                zs.next_out = raw_scanlines.data();
                zs.avail_out = static_cast<unsigned int>(raw_scanlines.size());

                if (mz_inflateInit2(&zs, -MZ_DEFAULT_WINDOW_BITS) == MZ_OK) {
                    int ret = mz_inflate(&zs, MZ_FINISH);
                    size_t produced = zs.total_out;
                    mz_inflateEnd(&zs);
                    if (ret == MZ_STREAM_END || ret == MZ_OK) {
                        raw_scanlines.resize(produced);
                        mz_ulong comp_bound = mz_compressBound(static_cast<mz_ulong>(raw_scanlines.size()));
                        Bytes zlib_idat(comp_bound);
                        if (mz_compress(zlib_idat.data(), &comp_bound,
                                        raw_scanlines.data(), static_cast<mz_ulong>(raw_scanlines.size())) == MZ_OK) {
                            zlib_idat.resize(comp_bound);
                            write_be32(std_png, static_cast<uint32_t>(zlib_idat.size()));
                            size_t type_start = std_png.size();
                            std_png.push_back('I'); std_png.push_back('D');
                            std_png.push_back('A'); std_png.push_back('T');
                            std_png.insert(std_png.end(), zlib_idat.begin(), zlib_idat.end());
                            mz_ulong crc = mz_crc32(MZ_CRC32_INIT, std_png.data() + type_start,
                                                    std_png.size() - type_start);
                            write_be32(std_png, static_cast<uint32_t>(crc));
                        }
                    }
                }
            }
            std_png.insert(std_png.end(), raw_image.begin() + pos, raw_image.begin() + pos + 12 + chunk_len);
            break;
        } else {
            std_png.insert(std_png.end(), raw_image.begin() + pos, raw_image.begin() + pos + 12 + chunk_len);
        }
        pos += 12 + chunk_len;
    }

    int ch = 0;
    unsigned char* pix = stbi_load_from_memory(
        std_png.data(), static_cast<int>(std_png.size()), &out_width, &out_height, &ch, 4);
    if (!pix) {
        if (err) *err = "Failed to decode un-crushed CgBI PNG";
        return false;
    }
    size_t npixels = static_cast<size_t>(out_width) * static_cast<size_t>(out_height);
    out_rgba.resize(npixels * 4);
    for (size_t i = 0; i < npixels; ++i) {
        // CgBI stores premultiplied BGRA -> convert to straight RGBA
        uint8_t b = pix[i * 4 + 0];
        uint8_t g = pix[i * 4 + 1];
        uint8_t r = pix[i * 4 + 2];
        uint8_t a = pix[i * 4 + 3];
        if (a > 0 && a < 255) {
            r = static_cast<uint8_t>(std::min<int>(255, (static_cast<int>(r) * 255) / a));
            g = static_cast<uint8_t>(std::min<int>(255, (static_cast<int>(g) * 255) / a));
            b = static_cast<uint8_t>(std::min<int>(255, (static_cast<int>(b) * 255) / a));
        }
        out_rgba[i * 4 + 0] = r;
        out_rgba[i * 4 + 1] = g;
        out_rgba[i * 4 + 2] = b;
        out_rgba[i * 4 + 3] = a;
    }
    stbi_image_free(pix);
    return true;
}

} // namespace sidelio
