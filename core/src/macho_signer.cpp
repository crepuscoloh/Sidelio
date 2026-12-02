#include "sidelio/macho_signer.hpp"
#include "sidelio/crypto.hpp"
#include "sidelio/plist.hpp"

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>

namespace fs = std::filesystem;

namespace sidelio {

namespace {

// Portable Mach-O & CodeSignature constants (independent of Apple SDK headers!)
constexpr uint32_t kMhMagic     = 0xfeedface;
constexpr uint32_t kMhMagic64   = 0xfeedfacf;
constexpr uint32_t kFatMagic    = 0xcafebabe;
constexpr uint32_t kFatCigam    = 0xbebafeca;

constexpr uint32_t kLcSegment        = 0x01;
constexpr uint32_t kLcSegment64      = 0x19;
constexpr uint32_t kLcLoadDylib      = 0x0c;
constexpr uint32_t kLcLoadWeakDylib  = 0x80000018;
constexpr uint32_t kLcCodeSignature  = 0x1d;

constexpr uint32_t kCsMagicRequirement       = 0xfade0c00;
constexpr uint32_t kCsMagicRequirements      = 0xfade0c01;
constexpr uint32_t kCsMagicCodeDirectory     = 0xfade0c02;
constexpr uint32_t kCsMagicEmbeddedSignature = 0xfade0cc0;
constexpr uint32_t kCsMagicEntitlements      = 0xfade7171;
constexpr uint32_t kCsMagicDerEntitlements   = 0xfade7172;
constexpr uint32_t kCsMagicBlobWrapper       = 0xfade0b01;

constexpr uint32_t kCsSlotCodeDirectory        = 0x00000;
constexpr uint32_t kCsSlotRequirements         = 0x00002;
constexpr uint32_t kCsSlotEntitlements         = 0x00005;
constexpr uint32_t kCsSlotDerEntitlements      = 0x00007;
constexpr uint32_t kCsSlotAlternateCodeDir     = 0x01000;
constexpr uint32_t kCsSlotSignature            = 0x10000;

constexpr uint32_t kCsAdhocFlag = 0x00000002;
constexpr uint32_t kCsExecSegMainBinary = 0x00000001;
constexpr uint32_t kPageSize = 4096;
constexpr uint8_t  kPageShift = 12;

#pragma pack(push, 1)
struct MachHeader32 {
    uint32_t magic;
    int32_t  cputype;
    int32_t  cpusubtype;
    uint32_t filetype;
    uint32_t ncmds;
    uint32_t sizeofcmds;
    uint32_t flags;
};

struct MachHeader64 {
    uint32_t magic;
    int32_t  cputype;
    int32_t  cpusubtype;
    uint32_t filetype;
    uint32_t ncmds;
    uint32_t sizeofcmds;
    uint32_t flags;
    uint32_t reserved;
};

struct LoadCommand {
    uint32_t cmd;
    uint32_t cmdsize;
};

struct SegmentCommand32 {
    uint32_t cmd;
    uint32_t cmdsize;
    char     segname[16];
    uint32_t vmaddr;
    uint32_t vmsize;
    uint32_t fileoff;
    uint32_t filesize;
    int32_t  maxprot;
    int32_t  initprot;
    uint32_t nsects;
    uint32_t flags;
};

struct SegmentCommand64 {
    uint32_t cmd;
    uint32_t cmdsize;
    char     segname[16];
    uint64_t vmaddr;
    uint64_t vmsize;
    uint64_t fileoff;
    uint64_t filesize;
    int32_t  maxprot;
    int32_t  initprot;
    uint32_t nsects;
    uint32_t flags;
};

struct Section32 {
    char     sectname[16];
    char     segname[16];
    uint32_t addr;
    uint32_t size;
    uint32_t offset;
    uint32_t align;
    uint32_t reloff;
    uint32_t nreloc;
    uint32_t flags;
    uint32_t reserved1;
    uint32_t reserved2;
};

struct Section64 {
    char     sectname[16];
    char     segname[16];
    uint64_t addr;
    uint64_t size;
    uint32_t offset;
    uint32_t align;
    uint32_t reloff;
    uint32_t nreloc;
    uint32_t flags;
    uint32_t reserved1;
    uint32_t reserved2;
    uint32_t reserved3;
};

struct LinkeditDataCommand {
    uint32_t cmd;
    uint32_t cmdsize;
    uint32_t dataoff;
    uint32_t datasize;
};

struct DylibCommand {
    uint32_t cmd;
    uint32_t cmdsize;
    uint32_t name_offset;
    uint32_t timestamp;
    uint32_t current_version;
    uint32_t compatibility_version;
};

struct FatHeader {
    uint32_t magic;
    uint32_t nfat_arch;
};

struct FatArch {
    uint32_t cputype;
    uint32_t cpusubtype;
    uint32_t offset;
    uint32_t size;
    uint32_t align;
};
#pragma pack(pop)

uint32_t bswap32(uint32_t v) {
    return ((v & 0x000000FFu) << 24) |
           ((v & 0x0000FF00u) << 8) |
           ((v & 0x00FF0000u) >> 8) |
           ((v & 0xFF000000u) >> 24);
}

void push_be32(Bytes& out, uint32_t v) {
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>(v & 0xFF));
}

void push_be64(Bytes& out, uint64_t v) {
    push_be32(out, static_cast<uint32_t>(v >> 32));
    push_be32(out, static_cast<uint32_t>(v & 0xFFFFFFFFULL));
}

uint64_t align_up(uint64_t val, uint64_t align) {
    if (align == 0) return val;
    return (val + align - 1) & ~(align - 1);
}

bool read_file(const std::string& path, Bytes& out, std::string* err) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) {
        if (err) *err = "Cannot read file: " + path;
        return false;
    }
    out.assign(std::istreambuf_iterator<char>(ifs), std::istreambuf_iterator<char>());
    return true;
}

bool write_file(const std::string& path, const Bytes& data, std::string* err) {
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (!ofs) {
        if (err) *err = "Cannot write file: " + path;
        return false;
    }
    ofs.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    if (!ofs.good()) {
        if (err) *err = "I/O error writing file: " + path;
        return false;
    }
    return true;
}

struct FatSlice {
    uint32_t cputype = 0;
    uint32_t cpusubtype = 0;
    uint32_t align = 14;
    Bytes data;
};

bool unpack_fat_or_thin(const Bytes& raw, bool& is_fat, std::vector<FatSlice>& slices, std::string* err) {
    slices.clear();
    if (raw.size() < 4) {
        if (err) *err = "File too small to be Mach-O";
        return false;
    }
    uint32_t magic = 0;
    std::memcpy(&magic, raw.data(), 4);

    if (magic == kFatMagic || magic == kFatCigam) {
        is_fat = true;
        if (raw.size() < sizeof(FatHeader)) {
            if (err) *err = "Truncated Fat Mach-O header";
            return false;
        }
        FatHeader fh{};
        std::memcpy(&fh, raw.data(), sizeof(FatHeader));
        uint32_t count = (magic == kFatCigam) ? bswap32(fh.nfat_arch) : fh.nfat_arch;
        if (count == 0 || count > 16 || sizeof(FatHeader) + count * sizeof(FatArch) > raw.size()) {
            if (err) *err = "Invalid Fat Mach-O arch count";
            return false;
        }
        for (uint32_t i = 0; i < count; ++i) {
            FatArch fa{};
            std::memcpy(&fa, raw.data() + sizeof(FatHeader) + i * sizeof(FatArch), sizeof(FatArch));
            uint32_t cputype = (magic == kFatCigam) ? bswap32(fa.cputype) : fa.cputype;
            uint32_t cpusub  = (magic == kFatCigam) ? bswap32(fa.cpusubtype) : fa.cpusubtype;
            uint32_t off     = (magic == kFatCigam) ? bswap32(fa.offset) : fa.offset;
            uint32_t sz      = (magic == kFatCigam) ? bswap32(fa.size) : fa.size;
            uint32_t al      = (magic == kFatCigam) ? bswap32(fa.align) : fa.align;
            if (static_cast<uint64_t>(off) + sz > raw.size()) {
                if (err) *err = "Truncated Fat Mach-O slice";
                return false;
            }
            FatSlice sl;
            sl.cputype = cputype;
            sl.cpusubtype = cpusub;
            sl.align = std::clamp<uint32_t>(al, 12, 16);
            sl.data.assign(raw.begin() + off, raw.begin() + off + sz);
            slices.push_back(std::move(sl));
        }
        return true;
    }

    if (magic == kMhMagic64 || magic == kMhMagic) {
        is_fat = false;
        FatSlice sl;
        sl.data = raw;
        slices.push_back(std::move(sl));
        return true;
    }

    if (err) *err = "Not a recognized Mach-O binary";
    return false;
}

Bytes repack_fat_or_thin(bool is_fat, const std::vector<FatSlice>& slices) {
    if (!is_fat) {
        return slices.empty() ? Bytes{} : slices[0].data;
    }
    Bytes out;
    push_be32(out, kFatMagic);
    push_be32(out, static_cast<uint32_t>(slices.size()));

    uint64_t cursor = sizeof(FatHeader) + slices.size() * sizeof(FatArch);
    std::vector<uint32_t> offsets;
    offsets.reserve(slices.size());
    for (const auto& sl : slices) {
        uint64_t al = 1ULL << std::clamp<uint32_t>(sl.align, 12, 16);
        cursor = align_up(cursor, al);
        offsets.push_back(static_cast<uint32_t>(cursor));
        push_be32(out, sl.cputype);
        push_be32(out, sl.cpusubtype);
        push_be32(out, static_cast<uint32_t>(cursor));
        push_be32(out, static_cast<uint32_t>(sl.data.size()));
        push_be32(out, sl.align);
        cursor += sl.data.size();
    }
    for (size_t i = 0; i < slices.size(); ++i) {
        if (out.size() < offsets[i]) {
            out.resize(offsets[i], 0);
        }
        out.insert(out.end(), slices[i].data.begin(), slices[i].data.end());
    }
    return out;
}

bool inject_dylib_thin(Bytes& slice, const std::string& dylib_path, bool weak_dylib, std::string* err) {
    if (slice.size() < sizeof(MachHeader32)) {
        if (err) *err = "Slice too small";
        return false;
    }
    uint32_t magic = 0;
    std::memcpy(&magic, slice.data(), 4);
    bool is64 = (magic == kMhMagic64);
    if (!is64 && magic != kMhMagic) {
        if (err) *err = "Unsupported Mach-O endianness/magic";
        return false;
    }

    size_t hdr_size = is64 ? sizeof(MachHeader64) : sizeof(MachHeader32);
    uint32_t ncmds = 0, sizeofcmds = 0;
    if (is64) {
        MachHeader64 h{};
        std::memcpy(&h, slice.data(), sizeof(h));
        ncmds = h.ncmds;
        sizeofcmds = h.sizeofcmds;
    } else {
        MachHeader32 h{};
        std::memcpy(&h, slice.data(), sizeof(h));
        ncmds = h.ncmds;
        sizeofcmds = h.sizeofcmds;
    }

    // Check if already injected & find earliest section file offset to verify header padding space
    size_t cmd_pos = hdr_size;
    uint64_t min_sect_off = slice.size();
    for (uint32_t i = 0; i < ncmds && cmd_pos + sizeof(LoadCommand) <= slice.size(); ++i) {
        LoadCommand lc{};
        std::memcpy(&lc, slice.data() + cmd_pos, sizeof(lc));
        if (lc.cmdsize < sizeof(LoadCommand) || cmd_pos + lc.cmdsize > slice.size()) break;

        if (lc.cmd == kLcLoadDylib || lc.cmd == kLcLoadWeakDylib) {
            DylibCommand dc{};
            std::memcpy(&dc, slice.data() + cmd_pos, sizeof(dc));
            if (dc.name_offset < lc.cmdsize) {
                const char* name_p = reinterpret_cast<const char*>(slice.data() + cmd_pos + dc.name_offset);
                size_t max_len = lc.cmdsize - dc.name_offset;
                std::string existing(name_p, strnlen(name_p, max_len));
                if (existing == dylib_path) {
                    return true; // Already injected!
                }
            }
        } else if (lc.cmd == kLcSegment64 && lc.cmdsize >= sizeof(SegmentCommand64)) {
            SegmentCommand64 seg{};
            std::memcpy(&seg, slice.data() + cmd_pos, sizeof(seg));
            size_t spos = cmd_pos + sizeof(SegmentCommand64);
            for (uint32_t s = 0; s < seg.nsects && spos + sizeof(Section64) <= cmd_pos + lc.cmdsize; ++s) {
                Section64 sec{};
                std::memcpy(&sec, slice.data() + spos, sizeof(sec));
                if (sec.offset > 0 && sec.offset < min_sect_off) min_sect_off = sec.offset;
                spos += sizeof(Section64);
            }
        } else if (lc.cmd == kLcSegment && lc.cmdsize >= sizeof(SegmentCommand32)) {
            SegmentCommand32 seg{};
            std::memcpy(&seg, slice.data() + cmd_pos, sizeof(seg));
            size_t spos = cmd_pos + sizeof(SegmentCommand32);
            for (uint32_t s = 0; s < seg.nsects && spos + sizeof(Section32) <= cmd_pos + lc.cmdsize; ++s) {
                Section32 sec{};
                std::memcpy(&sec, slice.data() + spos, sizeof(sec));
                if (sec.offset > 0 && sec.offset < min_sect_off) min_sect_off = sec.offset;
                spos += sizeof(Section32);
            }
        }
        cmd_pos += lc.cmdsize;
    }

    uint32_t align_bytes = is64 ? 8 : 4;
    uint32_t needed = static_cast<uint32_t>(
        align_up(sizeof(DylibCommand) + dylib_path.size() + 1, align_bytes));
    size_t write_pos = hdr_size + sizeofcmds;
    if (write_pos + needed > min_sect_off) {
        if (err) *err = "Not enough Mach-O header padding space to inject " + dylib_path;
        return false;
    }

    DylibCommand dc{};
    dc.cmd = weak_dylib ? kLcLoadWeakDylib : kLcLoadDylib;
    dc.cmdsize = needed;
    dc.name_offset = sizeof(DylibCommand);
    dc.timestamp = 2;
    dc.current_version = 0x00010000;
    dc.compatibility_version = 0x00010000;

    std::memset(slice.data() + write_pos, 0, needed);
    std::memcpy(slice.data() + write_pos, &dc, sizeof(dc));
    std::memcpy(slice.data() + write_pos + sizeof(dc), dylib_path.data(), dylib_path.size());

    if (is64) {
        MachHeader64 h{};
        std::memcpy(&h, slice.data(), sizeof(h));
        h.ncmds += 1;
        h.sizeofcmds += needed;
        std::memcpy(slice.data(), &h, sizeof(h));
    } else {
        MachHeader32 h{};
        std::memcpy(&h, slice.data(), sizeof(h));
        h.ncmds += 1;
        h.sizeofcmds += needed;
        std::memcpy(slice.data(), &h, sizeof(h));
    }
    return true;
}

Bytes build_requirements_blob() {
    // Empty CS_SuperBlob for Requirements (magic 0xfade0c01, length 12, count 0)
    Bytes b;
    push_be32(b, kCsMagicRequirements);
    push_be32(b, 12);
    push_be32(b, 0);
    return b;
}

Bytes build_generic_blob(uint32_t magic, const uint8_t* data, size_t len) {
    Bytes b;
    b.reserve(8 + len);
    push_be32(b, magic);
    push_be32(b, static_cast<uint32_t>(8 + len));
    b.insert(b.end(), data, data + len);
    return b;
}

Bytes build_code_directory(const Bytes& slice_code,
                           uint32_t code_limit,
                           uint64_t exec_seg_base,
                           uint64_t exec_seg_limit,
                           uint64_t exec_seg_flags,
                           const std::string& identifier,
                           const std::string& team_id,
                           uint8_t hash_type, // 1 = SHA1, 2 = SHA256
                           bool adhoc,
                           const Bytes& info_plist_hash,
                           const Bytes& req_hash,
                           const Bytes& res_hash,
                           const Bytes& ent_xml_hash,
                           const Bytes& ent_der_hash) {
    const uint8_t hash_size = (hash_type == 1) ? 20 : 32;
    const uint32_t n_code_slots = (code_limit + kPageSize - 1) / kPageSize;

    // Determine nSpecialSlots (highest non-empty special slot: up to 7 for DER entitlements)
    uint32_t n_special_slots = 0;
    if (!ent_der_hash.empty()) n_special_slots = 7;
    else if (!ent_xml_hash.empty()) n_special_slots = 5;
    else if (!res_hash.empty()) n_special_slots = 3;
    else if (!req_hash.empty()) n_special_slots = 2;
    else if (!info_plist_hash.empty()) n_special_slots = 1;

    // CodeDirectory v0x20400 header size is 88 bytes
    constexpr uint32_t kHeaderSize = 88;
    uint32_t ident_offset = kHeaderSize;
    uint32_t team_offset = 0;
    uint32_t cursor = ident_offset + static_cast<uint32_t>(identifier.size()) + 1;
    if (!team_id.empty()) {
        team_offset = cursor;
        cursor += static_cast<uint32_t>(team_id.size()) + 1;
    }

    uint32_t special_start = cursor;
    uint32_t hash_offset = special_start + n_special_slots * hash_size;
    uint32_t total_len = hash_offset + n_code_slots * hash_size;

    Bytes cd;
    cd.reserve(total_len);
    push_be32(cd, kCsMagicCodeDirectory);           // magic (0)
    push_be32(cd, total_len);                       // length (4)
    push_be32(cd, 0x00020400);                      // version (8)
    push_be32(cd, adhoc ? kCsAdhocFlag : 0);        // flags (12)
    push_be32(cd, hash_offset);                     // hashOffset (16)
    push_be32(cd, ident_offset);                    // identOffset (20)
    push_be32(cd, n_special_slots);                 // nSpecialSlots (24)
    push_be32(cd, n_code_slots);                    // nCodeSlots (28)
    push_be32(cd, code_limit);                      // codeLimit (32)
    cd.push_back(hash_size);                        // hashSize (36)
    cd.push_back(hash_type);                        // hashType (37)
    cd.push_back(0);                                // platform (38)
    cd.push_back(kPageShift);                       // pageSize (39)
    push_be32(cd, 0);                               // spare2 (40)
    push_be32(cd, 0);                               // scatterOffset (44)
    push_be32(cd, team_offset);                     // teamOffset (48)
    push_be32(cd, 0);                               // spare3 (52)
    push_be64(cd, 0);                               // codeLimit64 (56)
    push_be64(cd, exec_seg_base);                   // execSegBase (64)
    push_be64(cd, exec_seg_limit);                  // execSegLimit (72)
    push_be64(cd, exec_seg_flags);                  // execSegFlags (80)
    // Total header = 88 bytes!

    cd.insert(cd.end(), identifier.begin(), identifier.end());
    cd.push_back(0);
    if (!team_id.empty()) {
        cd.insert(cd.end(), team_id.begin(), team_id.end());
        cd.push_back(0);
    }

    // Special slots written in descending order: -nSpecialSlots .. -1
    Bytes zero_hash(hash_size, 0);
    auto get_slot = [&](uint32_t slot) -> const Bytes& {
        switch (slot) {
            case 1: return info_plist_hash.size() == hash_size ? info_plist_hash : zero_hash;
            case 2: return req_hash.size() == hash_size ? req_hash : zero_hash;
            case 3: return res_hash.size() == hash_size ? res_hash : zero_hash;
            case 5: return ent_xml_hash.size() == hash_size ? ent_xml_hash : zero_hash;
            case 7: return ent_der_hash.size() == hash_size ? ent_der_hash : zero_hash;
            default: return zero_hash;
        }
    };
    for (uint32_t s = n_special_slots; s >= 1; --s) {
        const Bytes& h = get_slot(s);
        cd.insert(cd.end(), h.begin(), h.end());
    }

    // Code page hashes
    for (uint32_t page = 0; page < n_code_slots; ++page) {
        uint32_t start = page * kPageSize;
        uint32_t len = std::min<uint32_t>(kPageSize, code_limit - start);
        Bytes h = (hash_type == 1)
                      ? Crypto::sha1(slice_code.data() + start, len)
                      : Crypto::sha256(slice_code.data() + start, len);
        cd.insert(cd.end(), h.begin(), h.end());
    }
    return cd;
}

bool sign_thin_slice(Bytes& slice, const MachoSignOptions& opts, std::string* err) {
    if (slice.size() < sizeof(MachHeader32)) {
        if (err) *err = "Mach-O slice too small";
        return false;
    }
    uint32_t magic = 0;
    std::memcpy(&magic, slice.data(), 4);
    bool is64 = (magic == kMhMagic64);
    if (!is64 && magic != kMhMagic) {
        if (err) *err = "Unsupported Mach-O magic";
        return false;
    }

    size_t hdr_size = is64 ? sizeof(MachHeader64) : sizeof(MachHeader32);
    uint32_t ncmds = 0, sizeofcmds = 0;
    if (is64) {
        MachHeader64 h{};
        std::memcpy(&h, slice.data(), sizeof(h));
        ncmds = h.ncmds;
        sizeofcmds = h.sizeofcmds;
    } else {
        MachHeader32 h{};
        std::memcpy(&h, slice.data(), sizeof(h));
        ncmds = h.ncmds;
        sizeofcmds = h.sizeofcmds;
    }

    size_t linkedit_cmd_pos = 0;
    bool has_linkedit = false;
    uint64_t linkedit_fileoff = 0;
    size_t codesig_cmd_pos = 0;
    bool has_codesig = false;
    uint32_t old_codesig_off = 0;
    uint64_t text_fileoff = 0;
    uint64_t text_filesize = 0;
    uint64_t min_sect_off = slice.size();

    size_t pos = hdr_size;
    for (uint32_t i = 0; i < ncmds && pos + sizeof(LoadCommand) <= slice.size(); ++i) {
        LoadCommand lc{};
        std::memcpy(&lc, slice.data() + pos, sizeof(lc));
        if (lc.cmdsize < sizeof(LoadCommand) || pos + lc.cmdsize > slice.size()) break;

        if (lc.cmd == kLcSegment64 && lc.cmdsize >= sizeof(SegmentCommand64)) {
            SegmentCommand64 seg{};
            std::memcpy(&seg, slice.data() + pos, sizeof(seg));
            if (std::strncmp(seg.segname, "__LINKEDIT", 16) == 0) {
                has_linkedit = true;
                linkedit_cmd_pos = pos;
                linkedit_fileoff = seg.fileoff;
            } else if (std::strncmp(seg.segname, "__TEXT", 16) == 0) {
                text_fileoff = seg.fileoff;
                text_filesize = seg.filesize;
            }
            size_t spos = pos + sizeof(SegmentCommand64);
            for (uint32_t s = 0; s < seg.nsects && spos + sizeof(Section64) <= pos + lc.cmdsize; ++s) {
                Section64 sec{};
                std::memcpy(&sec, slice.data() + spos, sizeof(sec));
                if (sec.offset > 0 && sec.offset < min_sect_off) min_sect_off = sec.offset;
                spos += sizeof(Section64);
            }
        } else if (lc.cmd == kLcSegment && lc.cmdsize >= sizeof(SegmentCommand32)) {
            SegmentCommand32 seg{};
            std::memcpy(&seg, slice.data() + pos, sizeof(seg));
            if (std::strncmp(seg.segname, "__LINKEDIT", 16) == 0) {
                has_linkedit = true;
                linkedit_cmd_pos = pos;
                linkedit_fileoff = seg.fileoff;
            } else if (std::strncmp(seg.segname, "__TEXT", 16) == 0) {
                text_fileoff = seg.fileoff;
                text_filesize = seg.filesize;
            }
            size_t spos = pos + sizeof(SegmentCommand32);
            for (uint32_t s = 0; s < seg.nsects && spos + sizeof(Section32) <= pos + lc.cmdsize; ++s) {
                Section32 sec{};
                std::memcpy(&sec, slice.data() + spos, sizeof(sec));
                if (sec.offset > 0 && sec.offset < min_sect_off) min_sect_off = sec.offset;
                spos += sizeof(Section32);
            }
        } else if (lc.cmd == kLcCodeSignature && lc.cmdsize >= sizeof(LinkeditDataCommand)) {
            LinkeditDataCommand cs{};
            std::memcpy(&cs, slice.data() + pos, sizeof(cs));
            has_codesig = true;
            codesig_cmd_pos = pos;
            old_codesig_off = cs.dataoff;
        }
        pos += lc.cmdsize;
    }

    // Strip any existing embedded code signature at end of slice
    uint32_t code_limit = static_cast<uint32_t>(slice.size());
    if (has_codesig && old_codesig_off > 0 && old_codesig_off <= slice.size()) {
        code_limit = old_codesig_off;
    }
    code_limit = static_cast<uint32_t>(align_up(code_limit, 16));
    slice.resize(code_limit, 0);

    // If LC_CODE_SIGNATURE did not exist yet, append it to load commands
    if (!has_codesig) {
        size_t insert_pos = hdr_size + sizeofcmds;
        if (insert_pos + sizeof(LinkeditDataCommand) > min_sect_off) {
            if (err) *err = "No header space to add LC_CODE_SIGNATURE";
            return false;
        }
        LinkeditDataCommand ldc{};
        ldc.cmd = kLcCodeSignature;
        ldc.cmdsize = sizeof(LinkeditDataCommand);
        ldc.dataoff = code_limit;
        ldc.datasize = 0;
        std::memcpy(slice.data() + insert_pos, &ldc, sizeof(ldc));
        codesig_cmd_pos = insert_pos;
        has_codesig = true;
        if (is64) {
            MachHeader64 h{};
            std::memcpy(&h, slice.data(), sizeof(h));
            h.ncmds += 1;
            h.sizeofcmds += sizeof(LinkeditDataCommand);
            std::memcpy(slice.data(), &h, sizeof(h));
        } else {
            MachHeader32 h{};
            std::memcpy(&h, slice.data(), sizeof(h));
            h.ncmds += 1;
            h.sizeofcmds += sizeof(LinkeditDataCommand);
            std::memcpy(slice.data(), &h, sizeof(h));
        }
    }

    // Prepare auxiliary blobs (Requirements, XML Entitlements, DER Entitlements)
    Bytes req_blob = build_requirements_blob();
    Bytes ent_xml_blob, ent_der_blob;
    if (!opts.entitlements_xml.empty()) {
        ent_xml_blob = build_generic_blob(
            kCsMagicEntitlements,
            reinterpret_cast<const uint8_t*>(opts.entitlements_xml.data()),
            opts.entitlements_xml.size());
        Bytes der_payload;
        if (Crypto::build_der_entitlements(opts.entitlements_xml, der_payload)) {
            ent_der_blob = build_generic_blob(kCsMagicDerEntitlements, der_payload.data(), der_payload.size());
        }
    }

    // Compute special slot hashes (SHA-1 & SHA-256)
    Bytes info_s1 = opts.info_plist_raw.empty() ? Bytes{} : Crypto::sha1(opts.info_plist_raw);
    Bytes info_s2 = opts.info_plist_raw.empty() ? Bytes{} : Crypto::sha256(opts.info_plist_raw);
    Bytes req_s1  = Crypto::sha1(req_blob);
    Bytes req_s2  = Crypto::sha256(req_blob);
    Bytes res_s1  = opts.code_resources_raw.empty() ? Bytes{} : Crypto::sha1(opts.code_resources_raw);
    Bytes res_s2  = opts.code_resources_raw.empty() ? Bytes{} : Crypto::sha256(opts.code_resources_raw);
    Bytes ent_s1  = ent_xml_blob.empty() ? Bytes{} : Crypto::sha1(ent_xml_blob);
    Bytes ent_s2  = ent_xml_blob.empty() ? Bytes{} : Crypto::sha256(ent_xml_blob);
    Bytes der_s1  = ent_der_blob.empty() ? Bytes{} : Crypto::sha1(ent_der_blob);
    Bytes der_s2  = ent_der_blob.empty() ? Bytes{} : Crypto::sha256(ent_der_blob);

    // Reserve accurate LC_CODE_SIGNATURE and __LINKEDIT sizes BEFORE hashing Mach-O pages!
    // Because page 0 contains the Mach-O header & load commands (including LC_CODE_SIGNATURE.datasize and __LINKEDIT.filesize/vmsize),
    // we compute exact blob sizes in a 2-pass step so page 0's hash matches the final written file byte-for-byte!
    uint64_t exec_flags = opts.is_main_executable ? kCsExecSegMainBinary : 0;
    std::string ident = opts.bundle_id.empty() ? "com.sidelio.app" : opts.bundle_id;
    std::string team = opts.adhoc_only ? "" : opts.team_id;

    // Pass 1: estimate exact SuperBlob size (CMS signature size depends on cert chain, typically ~4-6KB;
    // we pad CMS wrapper to fixed 16-byte aligned size or compute exact CMS size after fixing header!)
    // Actually: notice CMS signs the CodeDirectory, NOT the CMS blob itself!
    // Wait: LC_CODE_SIGNATURE.datasize includes the CMS blob size! So if we pad SuperBlob to a
    // clean fixed size (e.g. align_up(non_cms_size + estimated_cms_size + 1024, 16)) and write
    // SuperBlob.length = exact actual length while LC_CODE_SIGNATURE.datasize = padded_size,
    // wait — Apple's AMFI checks LC_CODE_SIGNATURE.datasize >= SuperBlob.length! Even better:
    // we generate a dummy CMS of the exact signing cert once, know the EXACT deterministic RSA-2048 CMS length
    // (or pad the trailing bytes inside the allocated datasize region after SuperBlob, which is 100% standard
    // in Apple codesign / ldid / zsign!), so LC_CODE_SIGNATURE.datasize AND __LINKEDIT.filesize NEVER change!

    Bytes dummy_cd1 = build_code_directory(slice, code_limit, text_fileoff, text_filesize, exec_flags,
                                           ident, team, 1, opts.adhoc_only,
                                           info_s1, req_s1, res_s1, ent_s1, der_s1);
    Bytes dummy_cd2 = build_code_directory(slice, code_limit, text_fileoff, text_filesize, exec_flags,
                                           ident, team, 2, opts.adhoc_only,
                                           info_s2, req_s2, res_s2, ent_s2, der_s2);

    size_t blob_count = 3; // CD1, Requirements, CD2
    if (!ent_xml_blob.empty()) ++blob_count;
    if (!ent_der_blob.empty()) ++blob_count;
    if (!opts.adhoc_only && opts.cert) ++blob_count;

    size_t non_cms_size = 12 + blob_count * 8 + dummy_cd1.size() + req_blob.size() +
                          ent_xml_blob.size() + ent_der_blob.size() + dummy_cd2.size();

    size_t cms_budget = 0;
    if (!opts.adhoc_only && opts.cert) {
        Bytes probe_cms;
        if (!Crypto::sign_cms_code_directory(dummy_cd1, Crypto::sha1(dummy_cd1), Crypto::sha256(dummy_cd2),
                                             opts.cert->cert_der, opts.cert->key_pem, opts.cert->ca_chain_der,
                                             probe_cms, err)) {
            return false;
        }
        cms_budget = align_up(8 + probe_cms.size() + 256, 16);
    }

    uint32_t reserved_sig_size = static_cast<uint32_t>(align_up(non_cms_size + cms_budget, 16));
    uint64_t final_file_size = static_cast<uint64_t>(code_limit) + reserved_sig_size;

    // Patch LC_CODE_SIGNATURE & __LINKEDIT in the slice BEFORE computing final CodeDirectories!
    {
        LinkeditDataCommand ldc{};
        std::memcpy(&ldc, slice.data() + codesig_cmd_pos, sizeof(ldc));
        ldc.dataoff = code_limit;
        ldc.datasize = reserved_sig_size;
        std::memcpy(slice.data() + codesig_cmd_pos, &ldc, sizeof(ldc));
    }
    if (has_linkedit) {
        if (is64) {
            SegmentCommand64 seg{};
            std::memcpy(&seg, slice.data() + linkedit_cmd_pos, sizeof(seg));
            seg.filesize = final_file_size - linkedit_fileoff;
            seg.vmsize = align_up(seg.filesize, 0x4000);
            std::memcpy(slice.data() + linkedit_cmd_pos, &seg, sizeof(seg));
        } else {
            SegmentCommand32 seg{};
            std::memcpy(&seg, slice.data() + linkedit_cmd_pos, sizeof(seg));
            seg.filesize = static_cast<uint32_t>(final_file_size - linkedit_fileoff);
            seg.vmsize = static_cast<uint32_t>(align_up(seg.filesize, 0x4000));
            std::memcpy(slice.data() + linkedit_cmd_pos, &seg, sizeof(seg));
        }
    }

    // Pass 2: Build final SHA-1 and SHA-256 CodeDirectories over the finalized Mach-O headers & pages!
    Bytes cd1 = build_code_directory(slice, code_limit, text_fileoff, text_filesize, exec_flags,
                                     ident, team, 1, opts.adhoc_only,
                                     info_s1, req_s1, res_s1, ent_s1, der_s1);
    Bytes cd2 = build_code_directory(slice, code_limit, text_fileoff, text_filesize, exec_flags,
                                     ident, team, 2, opts.adhoc_only,
                                     info_s2, req_s2, res_s2, ent_s2, der_s2);

    Bytes cms_blob;
    if (!opts.adhoc_only && opts.cert) {
        Bytes cms_der;
        if (!Crypto::sign_cms_code_directory(cd1, Crypto::sha1(cd1), Crypto::sha256(cd2),
                                             opts.cert->cert_der, opts.cert->key_pem, opts.cert->ca_chain_der,
                                             cms_der, err)) {
            return false;
        }
        cms_blob = build_generic_blob(kCsMagicBlobWrapper, cms_der.data(), cms_der.size());
    }

    // Assemble CS_SuperBlob
    std::vector<std::pair<uint32_t, const Bytes*>> blobs;
    blobs.push_back({kCsSlotCodeDirectory, &cd1});
    blobs.push_back({kCsSlotRequirements, &req_blob});
    if (!ent_xml_blob.empty()) blobs.push_back({kCsSlotEntitlements, &ent_xml_blob});
    if (!ent_der_blob.empty()) blobs.push_back({kCsSlotDerEntitlements, &ent_der_blob});
    blobs.push_back({kCsSlotAlternateCodeDir, &cd2});
    if (!cms_blob.empty()) blobs.push_back({kCsSlotSignature, &cms_blob});

    uint32_t header_len = 12 + static_cast<uint32_t>(blobs.size()) * 8;
    uint32_t total_super = header_len;
    for (const auto& [slot, b] : blobs) total_super += static_cast<uint32_t>(b->size());

    if (total_super > reserved_sig_size) {
        if (err) *err = "CMS signature exceeded reserved SuperBlob budget";
        return false;
    }

    Bytes superblob;
    superblob.reserve(reserved_sig_size);
    push_be32(superblob, kCsMagicEmbeddedSignature);
    push_be32(superblob, total_super);
    push_be32(superblob, static_cast<uint32_t>(blobs.size()));

    uint32_t off = header_len;
    for (const auto& [slot, b] : blobs) {
        push_be32(superblob, slot);
        push_be32(superblob, off);
        off += static_cast<uint32_t>(b->size());
    }
    for (const auto& [slot, b] : blobs) {
        superblob.insert(superblob.end(), b->begin(), b->end());
    }
    // Zero-pad up to reserved_sig_size so __LINKEDIT.filesize & LC_CODE_SIGNATURE.datasize match exact file length
    superblob.resize(reserved_sig_size, 0);

    slice.insert(slice.end(), superblob.begin(), superblob.end());
    return true;
}

} // namespace

bool MachoSigner::is_macho_buffer(const Bytes& data) {
    if (data.size() < 4) return false;
    uint32_t magic = 0;
    std::memcpy(&magic, data.data(), 4);
    return magic == kMhMagic64 || magic == kMhMagic || magic == kFatMagic || magic == kFatCigam;
}

bool MachoSigner::is_macho_file(const std::string& path) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) return false;
    Bytes hdr(4);
    ifs.read(reinterpret_cast<char*>(hdr.data()), 4);
    if (ifs.gcount() < 4) return false;
    return is_macho_buffer(hdr);
}

bool MachoSigner::inject_dylib(const std::string& macho_path,
                               const std::string& dylib_load_path,
                               bool weak_dylib,
                               std::string* err) {
    Bytes raw;
    if (!read_file(macho_path, raw, err)) return false;
    bool is_fat = false;
    std::vector<FatSlice> slices;
    if (!unpack_fat_or_thin(raw, is_fat, slices, err)) return false;

    for (auto& sl : slices) {
        if (!inject_dylib_thin(sl.data, dylib_load_path, weak_dylib, err)) return false;
    }
    Bytes out = repack_fat_or_thin(is_fat, slices);
    return write_file(macho_path, out, err);
}

bool MachoSigner::rewrite_dylib_path(const std::string& macho_path,
                                     const std::string& old_prefix,
                                     const std::string& new_path,
                                     std::string* err) {
    Bytes raw;
    if (!read_file(macho_path, raw, err)) return false;
    bool is_fat = false;
    std::vector<FatSlice> slices;
    if (!unpack_fat_or_thin(raw, is_fat, slices, err)) return false;

    bool changed = false;
    for (auto& sl : slices) {
        if (sl.data.size() < sizeof(MachHeader32)) continue;
        uint32_t magic = 0;
        std::memcpy(&magic, sl.data.data(), 4);
        bool is64 = (magic == kMhMagic64);
        size_t hdr_size = is64 ? sizeof(MachHeader64) : sizeof(MachHeader32);
        uint32_t ncmds = 0;
        if (is64) {
            MachHeader64 h{}; std::memcpy(&h, sl.data.data(), sizeof(h)); ncmds = h.ncmds;
        } else {
            MachHeader32 h{}; std::memcpy(&h, sl.data.data(), sizeof(h)); ncmds = h.ncmds;
        }
        size_t pos = hdr_size;
        for (uint32_t i = 0; i < ncmds && pos + sizeof(LoadCommand) <= sl.data.size(); ++i) {
            LoadCommand lc{};
            std::memcpy(&lc, sl.data.data() + pos, sizeof(lc));
            if (lc.cmdsize < sizeof(LoadCommand) || pos + lc.cmdsize > sl.data.size()) break;
            if (lc.cmd == kLcLoadDylib || lc.cmd == kLcLoadWeakDylib) {
                DylibCommand dc{};
                std::memcpy(&dc, sl.data.data() + pos, sizeof(dc));
                if (dc.name_offset < lc.cmdsize) {
                    size_t avail = lc.cmdsize - dc.name_offset;
                    char* np = reinterpret_cast<char*>(sl.data.data() + pos + dc.name_offset);
                    std::string cur(np, strnlen(np, avail));
                    if (cur.rfind(old_prefix, 0) == 0 && new_path.size() < avail) {
                        std::memset(np, 0, avail);
                        std::memcpy(np, new_path.data(), new_path.size());
                        changed = true;
                    }
                }
            }
            pos += lc.cmdsize;
        }
    }
    if (!changed) return true;
    Bytes out = repack_fat_or_thin(is_fat, slices);
    return write_file(macho_path, out, err);
}

std::vector<std::string> MachoSigner::list_linked_dylibs(const std::string& macho_path) {
    std::vector<std::string> result;
    Bytes raw;
    if (!read_file(macho_path, raw, nullptr)) return result;
    bool is_fat = false;
    std::vector<FatSlice> slices;
    if (!unpack_fat_or_thin(raw, is_fat, slices, nullptr) || slices.empty()) return result;

    const auto& data = slices[0].data;
    if (data.size() < sizeof(MachHeader32)) return result;
    uint32_t magic = 0;
    std::memcpy(&magic, data.data(), 4);
    bool is64 = (magic == kMhMagic64);
    size_t hdr_size = is64 ? sizeof(MachHeader64) : sizeof(MachHeader32);
    uint32_t ncmds = 0;
    if (is64) {
        MachHeader64 h{}; std::memcpy(&h, data.data(), sizeof(h)); ncmds = h.ncmds;
    } else {
        MachHeader32 h{}; std::memcpy(&h, data.data(), sizeof(h)); ncmds = h.ncmds;
    }

    size_t pos = hdr_size;
    for (uint32_t i = 0; i < ncmds && pos + sizeof(LoadCommand) <= data.size(); ++i) {
        LoadCommand lc{};
        std::memcpy(&lc, data.data() + pos, sizeof(lc));
        if (lc.cmdsize < sizeof(LoadCommand) || pos + lc.cmdsize > data.size()) break;
        if (lc.cmd == kLcLoadDylib || lc.cmd == kLcLoadWeakDylib) {
            DylibCommand dc{};
            std::memcpy(&dc, data.data() + pos, sizeof(dc));
            if (dc.name_offset < lc.cmdsize) {
                const char* np = reinterpret_cast<const char*>(data.data() + pos + dc.name_offset);
                result.emplace_back(np, strnlen(np, lc.cmdsize - dc.name_offset));
            }
        }
        pos += lc.cmdsize;
    }
    return result;
}

bool MachoSigner::sign_macho_file(const std::string& macho_path,
                                  const MachoSignOptions& opts,
                                  std::string* err) {
    Bytes raw;
    if (!read_file(macho_path, raw, err)) return false;
    bool is_fat = false;
    std::vector<FatSlice> slices;
    if (!unpack_fat_or_thin(raw, is_fat, slices, err)) return false;

    for (auto& sl : slices) {
        if (!sign_thin_slice(sl.data, opts, err)) return false;
    }
    Bytes out = repack_fat_or_thin(is_fat, slices);
    return write_file(macho_path, out, err);
}

bool MachoSigner::generate_code_resources(const std::string& bundle_dir,
                                          const std::string& main_executable_rel,
                                          Bytes& out_code_resources_xml,
                                          std::string* err) {
    std::error_code ec;
    fs::path root(bundle_dir);
    if (!fs::exists(root, ec)) {
        if (err) *err = "Bundle directory missing: " + bundle_dir;
        return false;
    }

    PlistDict files1;
    PlistDict files2;

    for (auto it = fs::recursive_directory_iterator(root, fs::directory_options::skip_permission_denied, ec);
         it != fs::recursive_directory_iterator(); ++it) {
        if (!it->is_regular_file(ec)) continue;
        std::string rel = fs::relative(it->path(), root, ec).generic_string();
        if (rel.empty()) continue;

        // Exclude _CodeSignature/*, main executable, and Info.plist from CodeResources (hashed separately in special slots)
        if (rel.rfind("_CodeSignature/", 0) == 0) continue;
        if (rel == main_executable_rel) continue;
        if (rel == "Info.plist") continue;

        Bytes content;
        if (!read_file(it->path().string(), content, err)) return false;
        Bytes s1 = Crypto::sha1(content);
        Bytes s2 = Crypto::sha256(content);

        files1[rel] = PlistValue(s1);

        PlistDict f2_entry;
        f2_entry["hash"] = PlistValue(s1);
        f2_entry["hash2"] = PlistValue(s2);
        files2[rel] = PlistValue(std::move(f2_entry));
    }

    PlistDict rules1;
    rules1["^.*"] = PlistValue(true);
    {
        PlistDict r; r["omit"] = PlistValue(true); r["weight"] = PlistValue(20.0);
        rules1["^.*\\.lproj/locversion.plist$"] = PlistValue(std::move(r));
    }
    {
        PlistDict r; r["optional"] = PlistValue(true); r["weight"] = PlistValue(1000.0);
        rules1["^.*\\.lproj/"] = PlistValue(std::move(r));
    }

    PlistDict rules2;
    rules2["^.*"] = PlistValue(true);
    {
        PlistDict r; r["omit"] = PlistValue(true); r["weight"] = PlistValue(20.0);
        rules2["^.*\\.lproj/locversion.plist$"] = PlistValue(std::move(r));
    }
    {
        PlistDict r; r["nested"] = PlistValue(true); r["weight"] = PlistValue(10.0);
        rules2["^.*\\.(framework|appex|app|bundle|xpc)/"] = PlistValue(std::move(r));
    }
    {
        PlistDict r; r["omit"] = PlistValue(true); r["weight"] = PlistValue(11.0);
        rules2["^(Info\\.plist|PkgInfo)$"] = PlistValue(std::move(r));
    }

    PlistDict root_dict;
    root_dict["files"] = PlistValue(std::move(files1));
    root_dict["files2"] = PlistValue(std::move(files2));
    root_dict["rules"] = PlistValue(std::move(rules1));
    root_dict["rules2"] = PlistValue(std::move(rules2));

    std::string xml = Plist::to_xml(PlistValue(std::move(root_dict)), true);
    out_code_resources_xml.assign(xml.begin(), xml.end());

    fs::path cs_dir = root / "_CodeSignature";
    fs::create_directories(cs_dir, ec);
    return write_file((cs_dir / "CodeResources").string(), out_code_resources_xml, err);
}

bool MachoSigner::sign_app_bundle(const std::string& app_dir,
                                  const SigningCertificate& cert,
                                  const std::string& override_entitlements_xml,
                                  const LogCallback& log,
                                  const ProgressCallback& progress,
                                  std::string* err) {
    std::error_code ec;
    fs::path root(app_dir);

    // 1. Embed provisioning profile into .app/embedded.mobileprovision
    if (!cert.profile.raw_data.empty()) {
        if (!write_file((root / "embedded.mobileprovision").string(), cert.profile.raw_data, err)) {
            return false;
        }
    }

    // 2. Collect all nested Mach-O dylibs, frameworks, and appex bundles bottom-up (deepest paths first!)
    std::vector<fs::path> nested_bundles; // .framework, .appex, .bundle
    std::vector<fs::path> standalone_dylibs;

    for (auto it = fs::recursive_directory_iterator(root, fs::directory_options::skip_permission_denied, ec);
         it != fs::recursive_directory_iterator(); ++it) {
        std::string ext = it->path().extension().string();
        if (it->is_directory(ec) && (ext == ".framework" || ext == ".appex")) {
            nested_bundles.push_back(it->path());
        } else if (it->is_regular_file(ec) && (ext == ".dylib" || ext == ".so")) {
            standalone_dylibs.push_back(it->path());
        }
    }
    // Sort deepest first so nested frameworks inside appex are signed before the appex itself
    auto by_depth_desc = [](const fs::path& a, const fs::path& b) {
        return a.generic_string().size() > b.generic_string().size();
    };
    std::sort(nested_bundles.begin(), nested_bundles.end(), by_depth_desc);
    std::sort(standalone_dylibs.begin(), standalone_dylibs.end(), by_depth_desc);

    size_t total_steps = standalone_dylibs.size() + nested_bundles.size() + 1;
    size_t step = 0;

    // 3. Sign standalone .dylibs
    for (const auto& dylib : standalone_dylibs) {
        if (!is_macho_file(dylib.string())) continue;
        MachoSignOptions dopt;
        dopt.bundle_id = dylib.filename().string();
        dopt.team_id = cert.team_id;
        dopt.is_main_executable = false;
        dopt.cert = &cert;
        if (!sign_macho_file(dylib.string(), dopt, err)) return false;
        if (log) log(LogLevel::Debug, "Signed dylib: " + dylib.filename().string());
        ++step;
        if (progress) progress(static_cast<float>(step) / static_cast<float>(total_steps), "Signing dylibs...");
    }

    // 4. Sign nested .framework and .appex bundles
    for (const auto& bundle : nested_bundles) {
        fs::path info_path = bundle / "Info.plist";
        Bytes info_raw;
        std::string b_id = bundle.stem().string();
        std::string exec_name = bundle.stem().string();
        if (fs::exists(info_path, ec) && read_file(info_path.string(), info_raw, nullptr)) {
            if (auto pv = Plist::parse(info_raw)) {
                if (auto* v = pv->get("CFBundleIdentifier")) b_id = v->as_string();
                if (auto* v = pv->get("CFBundleExecutable")) exec_name = v->as_string();
            }
        }
        fs::path exec_path = bundle / exec_name;
        if (!fs::exists(exec_path, ec) || !is_macho_file(exec_path.string())) {
            ++step;
            continue;
        }

        Bytes code_res;
        if (!generate_code_resources(bundle.string(), exec_name, code_res, err)) return false;

        MachoSignOptions bopt;
        bopt.bundle_id = b_id;
        bopt.team_id = cert.team_id;
        bopt.info_plist_raw = info_raw;
        bopt.code_resources_raw = code_res;
        bopt.is_main_executable = (bundle.extension() == ".appex");
        if (bundle.extension() == ".appex") {
            bopt.entitlements_xml = override_entitlements_xml.empty()
                                        ? cert.profile.entitlements_xml
                                        : override_entitlements_xml;
            if (!cert.profile.raw_data.empty()) {
                write_file((bundle / "embedded.mobileprovision").string(), cert.profile.raw_data, nullptr);
            }
        }
        bopt.cert = &cert;
        if (!sign_macho_file(exec_path.string(), bopt, err)) return false;
        if (log) log(LogLevel::Debug, "Signed nested bundle: " + bundle.filename().string());
        ++step;
        if (progress) progress(static_cast<float>(step) / static_cast<float>(total_steps), "Signing frameworks & extensions...");
    }

    // 5. Generate main app _CodeSignature/CodeResources and sign main executable!
    Bytes main_info_raw;
    fs::path main_info_path = root / "Info.plist";
    if (!read_file(main_info_path.string(), main_info_raw, err)) return false;
    auto main_plist = Plist::parse(main_info_raw, err);
    if (!main_plist) return false;

    std::string main_bundle_id = main_plist->get("CFBundleIdentifier")
                                     ? main_plist->get("CFBundleIdentifier")->as_string()
                                     : "com.sidelio.app";
    std::string main_exec = main_plist->get("CFBundleExecutable")
                                ? main_plist->get("CFBundleExecutable")->as_string()
                                : root.stem().string();
    fs::path main_exec_path = root / main_exec;
    if (!fs::exists(main_exec_path, ec)) {
        if (err) *err = "Main executable not found in .app: " + main_exec;
        return false;
    }

    Bytes main_code_res;
    if (!generate_code_resources(root.string(), main_exec, main_code_res, err)) return false;

    MachoSignOptions mopt;
    mopt.bundle_id = main_bundle_id;
    mopt.team_id = cert.team_id;
    mopt.entitlements_xml = override_entitlements_xml.empty()
                                ? cert.profile.entitlements_xml
                                : override_entitlements_xml;
    mopt.info_plist_raw = main_info_raw;
    mopt.code_resources_raw = main_code_res;
    mopt.is_main_executable = true;
    mopt.cert = &cert;

    if (!sign_macho_file(main_exec_path.string(), mopt, err)) return false;
    if (log) log(LogLevel::Success, "Signed main executable: " + main_exec + " (" + main_bundle_id + ")");
    if (progress) progress(1.0f, "Code signing complete");
    return true;
}

} // namespace sidelio
