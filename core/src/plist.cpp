#include "sidelio/plist.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <iomanip>
#include <sstream>

namespace sidelio {

namespace {
const Bytes kEmptyBytes{};
const PlistArray kEmptyArray{};
const PlistDict kEmptyDict{};

uint64_t read_be_uint(const uint8_t* p, size_t nbytes) {
    uint64_t v = 0;
    for (size_t i = 0; i < nbytes; ++i) {
        v = (v << 8) | p[i];
    }
    return v;
}

void write_be_uint(Bytes& out, uint64_t v, size_t nbytes) {
    for (size_t i = nbytes; i > 0; --i) {
        out.push_back(static_cast<uint8_t>((v >> ((i - 1) * 8)) & 0xFF));
    }
}

std::string xml_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 16);
    for (char c : s) {
        switch (c) {
            case '&': out += "&amp;"; break;
            case '<': out += "&lt;"; break;
            case '>': out += "&gt;"; break;
            case '"': out += "&quot;"; break;
            case '\'': out += "&apos;"; break;
            default: out.push_back(c); break;
        }
    }
    return out;
}

std::string xml_unescape(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '&') {
            auto semi = s.find(';', i);
            if (semi != std::string::npos) {
                std::string ent = s.substr(i + 1, semi - i - 1);
                if (ent == "amp") { out.push_back('&'); i = semi; continue; }
                if (ent == "lt") { out.push_back('<'); i = semi; continue; }
                if (ent == "gt") { out.push_back('>'); i = semi; continue; }
                if (ent == "quot") { out.push_back('"'); i = semi; continue; }
                if (ent == "apos") { out.push_back('\''); i = semi; continue; }
                if (!ent.empty() && ent[0] == '#') {
                    int cp = 0;
                    if (ent.size() > 1 && (ent[1] == 'x' || ent[1] == 'X')) {
                        cp = std::stoi(ent.substr(2), nullptr, 16);
                    } else {
                        cp = std::stoi(ent.substr(1), nullptr, 10);
                    }
                    if (cp > 0 && cp < 128) {
                        out.push_back(static_cast<char>(cp));
                        i = semi;
                        continue;
                    }
                }
            }
        }
        out.push_back(s[i]);
    }
    return out;
}

std::string format_iso8601(int64_t unix_ts) {
    std::time_t tt = static_cast<std::time_t>(unix_ts);
    std::tm gmt{};
#if defined(_WIN32)
    gmtime_s(&gmt, &tt);
#else
    gmtime_r(&tt, &gmt);
#endif
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02dZ",
                  gmt.tm_year + 1900, gmt.tm_mon + 1, gmt.tm_mday,
                  gmt.tm_hour, gmt.tm_min, gmt.tm_sec);
    return buf;
}

int64_t parse_iso8601(const std::string& iso) {
    int y = 0, mo = 0, d = 0, h = 0, mi = 0, s = 0;
    if (std::sscanf(iso.c_str(), "%d-%d-%dT%d:%d:%d", &y, &mo, &d, &h, &mi, &s) < 3) {
        return 0;
    }
    // Civil date to Unix days (Howard Hinnant algorithm - portable across all OSes!)
    int yr = y - (mo <= 2 ? 1 : 0);
    int era = (yr >= 0 ? yr : yr - 399) / 400;
    unsigned yoe = static_cast<unsigned>(yr - era * 400);
    unsigned doy = (153 * (mo + (mo > 2 ? -3 : 9)) + 2) / 5 + static_cast<unsigned>(d) - 1;
    unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    int64_t days = static_cast<int64_t>(era) * 146097 + static_cast<int64_t>(doe) - 719468;
    return days * 86400LL + h * 3600LL + mi * 60LL + s;
}

// Minimal recursive-descent XML plist parser
struct XmlParser {
    const std::string& src;
    size_t pos = 0;
    std::string error;

    void skip_ws_and_misc() {
        while (pos < src.size()) {
            while (pos < src.size() && (src[pos] == ' ' || src[pos] == '\t' || src[pos] == '\r' || src[pos] == '\n')) {
                ++pos;
            }
            if (src.compare(pos, 4, "<!--") == 0) {
                auto end = src.find("-->", pos + 4);
                pos = (end == std::string::npos) ? src.size() : end + 3;
            } else if (src.compare(pos, 2, "<?") == 0) {
                auto end = src.find("?>", pos + 2);
                pos = (end == std::string::npos) ? src.size() : end + 2;
            } else if (src.compare(pos, 9, "<!DOCTYPE") == 0) {
                auto end = src.find('>', pos + 9);
                pos = (end == std::string::npos) ? src.size() : end + 1;
            } else {
                break;
            }
        }
    }

    bool read_open_tag(std::string& tag, bool& self_closing) {
        skip_ws_and_misc();
        if (pos >= src.size() || src[pos] != '<') return false;
        if (pos + 1 < src.size() && src[pos + 1] == '/') return false;
        ++pos;
        size_t start = pos;
        while (pos < src.size() && src[pos] != '>' && src[pos] != '/' &&
               src[pos] != ' ' && src[pos] != '\t' && src[pos] != '\r' && src[pos] != '\n') {
            ++pos;
        }
        tag = src.substr(start, pos - start);
        self_closing = false;
        while (pos < src.size() && src[pos] != '>') {
            if (src[pos] == '/' && pos + 1 < src.size() && src[pos + 1] == '>') {
                self_closing = true;
                pos += 2;
                return true;
            }
            ++pos;
        }
        if (pos < src.size() && src[pos] == '>') {
            ++pos;
            return true;
        }
        return false;
    }

    bool read_close_tag(const std::string& expected) {
        skip_ws_and_misc();
        if (src.compare(pos, 2, "</") != 0) return false;
        pos += 2;
        size_t start = pos;
        while (pos < src.size() && src[pos] != '>') ++pos;
        std::string got = src.substr(start, pos - start);
        while (!got.empty() && (got.back() == ' ' || got.back() == '\t')) got.pop_back();
        if (pos < src.size()) ++pos;
        return got == expected;
    }

    std::string read_text_until_close(const std::string& tag) {
        std::string closer = "</" + tag + ">";
        size_t end = src.find(closer, pos);
        if (end == std::string::npos) {
            std::string rest = src.substr(pos);
            pos = src.size();
            return xml_unescape(rest);
        }
        std::string content = src.substr(pos, end - pos);
        pos = end + closer.size();
        return xml_unescape(content);
    }

    std::optional<PlistValue> parse_node() {
        std::string tag;
        bool self_closing = false;
        if (!read_open_tag(tag, self_closing)) {
            error = "Expected XML open tag at offset " + std::to_string(pos);
            return std::nullopt;
        }
        if (tag == "plist") {
            if (self_closing) return PlistDict{};
            auto inner = parse_node();
            read_close_tag("plist");
            return inner;
        }
        if (tag == "true") {
            if (!self_closing) read_close_tag("true");
            return PlistValue(true);
        }
        if (tag == "false") {
            if (!self_closing) read_close_tag("false");
            return PlistValue(false);
        }
        if (tag == "string") {
            if (self_closing) return PlistValue(std::string());
            return PlistValue(read_text_until_close("string"));
        }
        if (tag == "integer") {
            if (self_closing) return PlistValue(int64_t{0});
            std::string txt = read_text_until_close("integer");
            try {
                if (txt.size() > 2 && txt[0] == '0' && (txt[1] == 'x' || txt[1] == 'X')) {
                    return PlistValue(static_cast<int64_t>(std::stoull(txt, nullptr, 16)));
                }
                return PlistValue(static_cast<int64_t>(std::stoll(txt)));
            } catch (...) {
                return PlistValue(int64_t{0});
            }
        }
        if (tag == "real") {
            if (self_closing) return PlistValue(0.0);
            std::string txt = read_text_until_close("real");
            try {
                return PlistValue(std::stod(txt));
            } catch (...) {
                return PlistValue(0.0);
            }
        }
        if (tag == "data") {
            if (self_closing) return PlistValue(Bytes{});
            std::string b64 = read_text_until_close("data");
            return PlistValue(Plist::base64_decode(b64));
        }
        if (tag == "date") {
            if (self_closing) return PlistValue(PlistDate{0.0});
            std::string iso = read_text_until_close("date");
            return PlistValue(PlistDate::from_unix_timestamp(parse_iso8601(iso)));
        }
        if (tag == "array") {
            PlistArray arr;
            if (self_closing) return PlistValue(std::move(arr));
            while (pos < src.size()) {
                skip_ws_and_misc();
                if (src.compare(pos, 8, "</array>") == 0) {
                    pos += 8;
                    break;
                }
                auto item = parse_node();
                if (!item) return std::nullopt;
                arr.push_back(std::move(*item));
            }
            return PlistValue(std::move(arr));
        }
        if (tag == "dict") {
            PlistDict dict;
            if (self_closing) return PlistValue(std::move(dict));
            while (pos < src.size()) {
                skip_ws_and_misc();
                if (src.compare(pos, 7, "</dict>") == 0) {
                    pos += 7;
                    break;
                }
                std::string ktag;
                bool kself = false;
                if (!read_open_tag(ktag, kself) || ktag != "key") {
                    error = "Expected <key> inside <dict> at offset " + std::to_string(pos);
                    return std::nullopt;
                }
                std::string key = kself ? "" : read_text_until_close("key");
                auto val = parse_node();
                if (!val) return std::nullopt;
                dict[std::move(key)] = std::move(*val);
            }
            return PlistValue(std::move(dict));
        }
        error = "Unknown plist tag <" + tag + ">";
        return std::nullopt;
    }
};

void write_xml_value(std::ostringstream& os, const PlistValue& v, int indent) {
    auto pad = [&]() {
        for (int i = 0; i < indent; ++i) os << '\t';
    };
    if (v.is_bool()) {
        pad();
        os << (v.as_bool() ? "<true/>\n" : "<false/>\n");
    } else if (v.is_int()) {
        pad();
        os << "<integer>" << v.as_int() << "</integer>\n";
    } else if (v.is_real()) {
        pad();
        os << "<real>" << std::setprecision(15) << v.as_real() << "</real>\n";
    } else if (v.is_string()) {
        pad();
        os << "<string>" << xml_escape(v.as_string()) << "</string>\n";
    } else if (v.is_date()) {
        pad();
        os << "<date>" << format_iso8601(v.as_date().to_unix_timestamp()) << "</date>\n";
    } else if (v.is_bytes()) {
        const auto& b = v.as_bytes();
        std::string b64 = Plist::base64_encode(b);
        pad();
        if (b64.empty()) {
            os << "<data/>\n";
        } else {
            os << "<data>\n";
            for (size_t i = 0; i < b64.size(); i += 68) {
                pad();
                os << b64.substr(i, 68) << '\n';
            }
            pad();
            os << "</data>\n";
        }
    } else if (v.is_array()) {
        const auto& arr = v.as_array();
        pad();
        if (arr.empty()) {
            os << "<array/>\n";
        } else {
            os << "<array>\n";
            for (const auto& item : arr) {
                write_xml_value(os, item, indent + 1);
            }
            pad();
            os << "</array>\n";
        }
    } else if (v.is_dict()) {
        const auto& dict = v.as_dict();
        pad();
        if (dict.empty()) {
            os << "<dict/>\n";
        } else {
            os << "<dict>\n";
            for (const auto& [k, val] : dict) {
                for (int i = 0; i < indent + 1; ++i) os << '\t';
                os << "<key>" << xml_escape(k) << "</key>\n";
                write_xml_value(os, val, indent + 1);
            }
            pad();
            os << "</dict>\n";
        }
    } else {
        pad();
        os << "<string></string>\n";
    }
}

// Binary plist (bplist00) decoder
struct BplistReader {
    const Bytes& raw;
    uint8_t offset_int_size = 0;
    uint8_t object_ref_size = 0;
    uint64_t num_objects = 0;
    uint64_t top_object = 0;
    uint64_t offset_table_offset = 0;
    std::vector<uint64_t> offsets;
    std::string error;

    bool read_length(size_t& cur, uint8_t low_nibble, uint64_t& out_len) {
        if (low_nibble != 0x0F) {
            out_len = low_nibble;
            return true;
        }
        if (cur >= raw.size()) return false;
        uint8_t marker = raw[cur++];
        if ((marker & 0xF0) != 0x10) return false;
        size_t nbytes = 1ULL << (marker & 0x0F);
        if (nbytes > 8 || cur + nbytes > raw.size()) return false;
        out_len = read_be_uint(raw.data() + cur, nbytes);
        cur += nbytes;
        return true;
    }

    std::optional<PlistValue> parse_object(uint64_t idx, int depth = 0) {
        if (depth > 128 || idx >= offsets.size()) {
            error = "bplist object index out of range or recursion limit";
            return std::nullopt;
        }
        size_t cur = static_cast<size_t>(offsets[static_cast<size_t>(idx)]);
        if (cur >= raw.size()) {
            error = "bplist object offset out of range";
            return std::nullopt;
        }
        uint8_t marker = raw[cur++];
        uint8_t high = marker & 0xF0;
        uint8_t low = marker & 0x0F;

        switch (high) {
            case 0x00: {
                if (low == 0x08) return PlistValue(false);
                if (low == 0x09) return PlistValue(true);
                return PlistValue(); // null/fill
            }
            case 0x10: { // integer
                size_t nbytes = 1ULL << low;
                if (cur + nbytes > raw.size()) return std::nullopt;
                if (nbytes == 16) {
                    // 128-bit signed big-endian integer (take low 64 bits)
                    int64_t v = static_cast<int64_t>(read_be_uint(raw.data() + cur + 8, 8));
                    return PlistValue(v);
                }
                if (nbytes > 8) return std::nullopt;
                uint64_t uv = read_be_uint(raw.data() + cur, nbytes);
                if (nbytes == 8) return PlistValue(static_cast<int64_t>(uv));
                return PlistValue(static_cast<int64_t>(uv));
            }
            case 0x20: { // real
                size_t nbytes = 1ULL << low;
                if (cur + nbytes > raw.size()) return std::nullopt;
                if (nbytes == 4) {
                    uint32_t bits = static_cast<uint32_t>(read_be_uint(raw.data() + cur, 4));
                    float f = 0.0f;
                    std::memcpy(&f, &bits, 4);
                    return PlistValue(static_cast<double>(f));
                }
                if (nbytes == 8) {
                    uint64_t bits = read_be_uint(raw.data() + cur, 8);
                    double d = 0.0;
                    std::memcpy(&d, &bits, 8);
                    return PlistValue(d);
                }
                return std::nullopt;
            }
            case 0x30: { // date (8-byte IEEE 754 double since 2001-01-01)
                if (cur + 8 > raw.size()) return std::nullopt;
                uint64_t bits = read_be_uint(raw.data() + cur, 8);
                double secs = 0.0;
                std::memcpy(&secs, &bits, 8);
                return PlistValue(PlistDate{secs});
            }
            case 0x40: { // data
                uint64_t len = 0;
                if (!read_length(cur, low, len) || cur + len > raw.size()) return std::nullopt;
                return PlistValue(Bytes(raw.begin() + cur, raw.begin() + cur + static_cast<size_t>(len)));
            }
            case 0x50: { // ASCII string
                uint64_t len = 0;
                if (!read_length(cur, low, len) || cur + len > raw.size()) return std::nullopt;
                return PlistValue(std::string(reinterpret_cast<const char*>(raw.data() + cur), static_cast<size_t>(len)));
            }
            case 0x60: { // UTF-16BE string -> UTF-8
                uint64_t count = 0;
                if (!read_length(cur, low, count) || cur + count * 2 > raw.size()) return std::nullopt;
                std::string utf8;
                utf8.reserve(static_cast<size_t>(count));
                for (uint64_t i = 0; i < count; ++i) {
                    uint16_t u = static_cast<uint16_t>((raw[cur + i * 2] << 8) | raw[cur + i * 2 + 1]);
                    uint32_t cp = u;
                    if (u >= 0xD800 && u <= 0xDBFF && i + 1 < count) {
                        uint16_t u2 = static_cast<uint16_t>((raw[cur + (i + 1) * 2] << 8) | raw[cur + (i + 1) * 2 + 1]);
                        if (u2 >= 0xDC00 && u2 <= 0xDFFF) {
                            cp = 0x10000 + (((u - 0xD800) << 10) | (u2 - 0xDC00));
                            ++i;
                        }
                    }
                    if (cp < 0x80) {
                        utf8.push_back(static_cast<char>(cp));
                    } else if (cp < 0x800) {
                        utf8.push_back(static_cast<char>(0xC0 | (cp >> 6)));
                        utf8.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                    } else if (cp < 0x10000) {
                        utf8.push_back(static_cast<char>(0xE0 | (cp >> 12)));
                        utf8.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                        utf8.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                    } else {
                        utf8.push_back(static_cast<char>(0xF0 | (cp >> 18)));
                        utf8.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
                        utf8.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                        utf8.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                    }
                }
                return PlistValue(std::move(utf8));
            }
            case 0x80: { // UID
                size_t nbytes = static_cast<size_t>(low) + 1;
                if (nbytes > 8 || cur + nbytes > raw.size()) return std::nullopt;
                return PlistValue(PlistUid{read_be_uint(raw.data() + cur, nbytes)});
            }
            case 0xA0: // array
            case 0xC0: { // set
                uint64_t count = 0;
                if (!read_length(cur, low, count)) return std::nullopt;
                if (cur + count * object_ref_size > raw.size()) return std::nullopt;
                PlistArray arr;
                arr.reserve(static_cast<size_t>(count));
                for (uint64_t i = 0; i < count; ++i) {
                    uint64_t ref = read_be_uint(raw.data() + cur + i * object_ref_size, object_ref_size);
                    auto item = parse_object(ref, depth + 1);
                    if (!item) return std::nullopt;
                    arr.push_back(std::move(*item));
                }
                return PlistValue(std::move(arr));
            }
            case 0xD0: { // dict
                uint64_t count = 0;
                if (!read_length(cur, low, count)) return std::nullopt;
                if (cur + count * 2 * object_ref_size > raw.size()) return std::nullopt;
                PlistDict dict;
                for (uint64_t i = 0; i < count; ++i) {
                    uint64_t kref = read_be_uint(raw.data() + cur + i * object_ref_size, object_ref_size);
                    uint64_t vref = read_be_uint(raw.data() + cur + (count + i) * object_ref_size, object_ref_size);
                    auto k = parse_object(kref, depth + 1);
                    auto v = parse_object(vref, depth + 1);
                    if (!k || !v) return std::nullopt;
                    dict[k->as_string()] = std::move(*v);
                }
                return PlistValue(std::move(dict));
            }
            default:
                error = "Unsupported bplist marker";
                return std::nullopt;
        }
    }
};

// Binary plist writer
struct BplistWriter {
    std::vector<const PlistValue*> objects;
    std::vector<PlistValue> owned_keys;

    // Flatten tree into flat object table (pre-order)
    struct Node {
        const PlistValue* val = nullptr;
        std::string key_str;
        bool is_key = false;
        std::vector<uint32_t> child_refs;
    };
    std::vector<Node> nodes;

    uint32_t add_value(const PlistValue& v) {
        uint32_t id = static_cast<uint32_t>(nodes.size());
        nodes.push_back(Node{&v, {}, false, {}});
        if (v.is_array()) {
            std::vector<uint32_t> refs;
            for (const auto& item : v.as_array()) {
                refs.push_back(add_value(item));
            }
            nodes[id].child_refs = std::move(refs);
        } else if (v.is_dict()) {
            const auto& d = v.as_dict();
            std::vector<uint32_t> krefs, vrefs;
            krefs.reserve(d.size());
            vrefs.reserve(d.size());
            for (const auto& [k, val] : d) {
                uint32_t kid = static_cast<uint32_t>(nodes.size());
                nodes.push_back(Node{nullptr, k, true, {}});
                krefs.push_back(kid);
                vrefs.push_back(add_value(val));
            }
            nodes[id].child_refs = std::move(krefs);
            nodes[id].child_refs.insert(nodes[id].child_refs.end(), vrefs.begin(), vrefs.end());
        }
        return id;
    }

    static void write_len_marker(Bytes& out, uint8_t high_type, uint64_t len) {
        if (len < 15) {
            out.push_back(static_cast<uint8_t>(high_type | len));
        } else {
            out.push_back(static_cast<uint8_t>(high_type | 0x0F));
            if (len <= 0xFF) {
                out.push_back(0x10);
                out.push_back(static_cast<uint8_t>(len));
            } else if (len <= 0xFFFF) {
                out.push_back(0x11);
                write_be_uint(out, len, 2);
            } else if (len <= 0xFFFFFFFFULL) {
                out.push_back(0x12);
                write_be_uint(out, len, 4);
            } else {
                out.push_back(0x13);
                write_be_uint(out, len, 8);
            }
        }
    }

    static void write_string(Bytes& out, const std::string& s) {
        bool ascii = true;
        for (unsigned char c : s) {
            if (c >= 0x80) { ascii = false; break; }
        }
        if (ascii) {
            write_len_marker(out, 0x50, s.size());
            out.insert(out.end(), s.begin(), s.end());
        } else {
            // Convert UTF-8 to UTF-16BE
            std::vector<uint16_t> u16;
            for (size_t i = 0; i < s.size();) {
                uint32_t cp = 0;
                unsigned char c = static_cast<unsigned char>(s[i]);
                if (c < 0x80) { cp = c; i += 1; }
                else if ((c & 0xE0) == 0xC0 && i + 1 < s.size()) {
                    cp = ((c & 0x1F) << 6) | (static_cast<unsigned char>(s[i + 1]) & 0x3F);
                    i += 2;
                } else if ((c & 0xF0) == 0xE0 && i + 2 < s.size()) {
                    cp = ((c & 0x0F) << 12) | ((static_cast<unsigned char>(s[i + 1]) & 0x3F) << 6) |
                         (static_cast<unsigned char>(s[i + 2]) & 0x3F);
                    i += 3;
                } else if ((c & 0xF8) == 0xF0 && i + 3 < s.size()) {
                    cp = ((c & 0x07) << 18) | ((static_cast<unsigned char>(s[i + 1]) & 0x3F) << 12) |
                         ((static_cast<unsigned char>(s[i + 2]) & 0x3F) << 6) |
                         (static_cast<unsigned char>(s[i + 3]) & 0x3F);
                    i += 4;
                } else {
                    cp = '?'; i += 1;
                }
                if (cp < 0x10000) {
                    u16.push_back(static_cast<uint16_t>(cp));
                } else {
                    cp -= 0x10000;
                    u16.push_back(static_cast<uint16_t>(0xD800 + (cp >> 10)));
                    u16.push_back(static_cast<uint16_t>(0xDC00 + (cp & 0x3FF)));
                }
            }
            write_len_marker(out, 0x60, u16.size());
            for (uint16_t u : u16) {
                out.push_back(static_cast<uint8_t>((u >> 8) & 0xFF));
                out.push_back(static_cast<uint8_t>(u & 0xFF));
            }
        }
    }

    Bytes serialize(const PlistValue& root) {
        add_value(root);
        uint8_t ref_size = (nodes.size() <= 0xFF) ? 1 : ((nodes.size() <= 0xFFFF) ? 2 : 4);
        Bytes out = {'b', 'p', 'l', 'i', 's', 't', '0', '0'};
        std::vector<uint64_t> offsets;
        offsets.reserve(nodes.size());

        for (const auto& n : nodes) {
            offsets.push_back(out.size());
            if (n.is_key) {
                write_string(out, n.key_str);
                continue;
            }
            const PlistValue& v = *n.val;
            if (v.is_null()) {
                out.push_back(0x00);
            } else if (v.is_bool()) {
                out.push_back(v.as_bool() ? 0x09 : 0x08);
            } else if (v.is_int()) {
                int64_t iv = v.as_int();
                if (iv >= 0 && iv <= 0xFF) {
                    out.push_back(0x10);
                    out.push_back(static_cast<uint8_t>(iv));
                } else if (iv >= 0 && iv <= 0xFFFF) {
                    out.push_back(0x11);
                    write_be_uint(out, static_cast<uint64_t>(iv), 2);
                } else if (iv >= 0 && iv <= 0xFFFFFFFFLL) {
                    out.push_back(0x12);
                    write_be_uint(out, static_cast<uint64_t>(iv), 4);
                } else {
                    out.push_back(0x13);
                    write_be_uint(out, static_cast<uint64_t>(iv), 8);
                }
            } else if (v.is_real()) {
                out.push_back(0x23);
                double d = v.as_real();
                uint64_t bits = 0;
                std::memcpy(&bits, &d, 8);
                write_be_uint(out, bits, 8);
            } else if (v.is_date()) {
                out.push_back(0x33);
                double d = v.as_date().apple_seconds;
                uint64_t bits = 0;
                std::memcpy(&bits, &d, 8);
                write_be_uint(out, bits, 8);
            } else if (v.is_bytes()) {
                const auto& b = v.as_bytes();
                write_len_marker(out, 0x40, b.size());
                out.insert(out.end(), b.begin(), b.end());
            } else if (v.is_string()) {
                write_string(out, v.as_string());
            } else if (v.is_array()) {
                write_len_marker(out, 0xA0, n.child_refs.size());
                for (uint32_t r : n.child_refs) {
                    write_be_uint(out, r, ref_size);
                }
            } else if (v.is_dict()) {
                write_len_marker(out, 0xD0, n.child_refs.size() / 2);
                for (uint32_t r : n.child_refs) {
                    write_be_uint(out, r, ref_size);
                }
            } else {
                out.push_back(0x00);
            }
        }

        uint64_t offset_table_pos = out.size();
        uint8_t off_size = (offset_table_pos <= 0xFF) ? 1 : ((offset_table_pos <= 0xFFFF) ? 2 : 4);
        for (uint64_t off : offsets) {
            write_be_uint(out, off, off_size);
        }

        // 32-byte trailer
        for (int i = 0; i < 6; ++i) out.push_back(0);
        out.push_back(off_size);
        out.push_back(ref_size);
        write_be_uint(out, nodes.size(), 8);
        write_be_uint(out, 0, 8); // top object
        write_be_uint(out, offset_table_pos, 8);
        return out;
    }
};

} // namespace

// PlistValue methods
bool PlistValue::as_bool(bool def) const {
    if (auto* p = std::get_if<bool>(&data)) return *p;
    if (auto* p = std::get_if<int64_t>(&data)) return *p != 0;
    return def;
}

int64_t PlistValue::as_int(int64_t def) const {
    if (auto* p = std::get_if<int64_t>(&data)) return *p;
    if (auto* p = std::get_if<bool>(&data)) return *p ? 1 : 0;
    if (auto* p = std::get_if<double>(&data)) return static_cast<int64_t>(*p);
    if (auto* p = std::get_if<std::string>(&data)) {
        try { return std::stoll(*p); } catch (...) {}
    }
    return def;
}

double PlistValue::as_real(double def) const {
    if (auto* p = std::get_if<double>(&data)) return *p;
    if (auto* p = std::get_if<int64_t>(&data)) return static_cast<double>(*p);
    return def;
}

std::string PlistValue::as_string(const std::string& def) const {
    if (auto* p = std::get_if<std::string>(&data)) return *p;
    if (auto* p = std::get_if<int64_t>(&data)) return std::to_string(*p);
    if (auto* p = std::get_if<bool>(&data)) return *p ? "true" : "false";
    return def;
}

const Bytes& PlistValue::as_bytes() const {
    if (auto* p = std::get_if<Bytes>(&data)) return *p;
    return kEmptyBytes;
}

PlistDate PlistValue::as_date() const {
    if (auto* p = std::get_if<PlistDate>(&data)) return *p;
    return PlistDate{};
}

const PlistArray& PlistValue::as_array() const {
    if (auto* p = std::get_if<PlistArray>(&data)) return *p;
    return kEmptyArray;
}

PlistArray& PlistValue::as_array_mut() {
    if (!is_array()) data = PlistArray{};
    return std::get<PlistArray>(data);
}

const PlistDict& PlistValue::as_dict() const {
    if (auto* p = std::get_if<PlistDict>(&data)) return *p;
    return kEmptyDict;
}

PlistDict& PlistValue::as_dict_mut() {
    if (!is_dict()) data = PlistDict{};
    return std::get<PlistDict>(data);
}

const PlistValue* PlistValue::get(const std::string& key) const {
    if (!is_dict()) return nullptr;
    const auto& d = std::get<PlistDict>(data);
    auto it = d.find(key);
    return (it == d.end()) ? nullptr : &it->second;
}

PlistValue* PlistValue::get_mut(const std::string& key) {
    if (!is_dict()) return nullptr;
    auto& d = std::get<PlistDict>(data);
    auto it = d.find(key);
    return (it == d.end()) ? nullptr : &it->second;
}

bool PlistValue::contains(const std::string& key) const {
    return get(key) != nullptr;
}

void PlistValue::set(const std::string& key, PlistValue val) {
    as_dict_mut()[key] = std::move(val);
}

void PlistValue::erase(const std::string& key) {
    if (is_dict()) std::get<PlistDict>(data).erase(key);
}

// Plist static API
bool Plist::is_binary_plist(const Bytes& raw) {
    return raw.size() >= 8 && std::memcmp(raw.data(), "bplist00", 8) == 0;
}

std::optional<PlistValue> Plist::parse(const Bytes& raw, std::string* err) {
    if (is_binary_plist(raw)) {
        return parse_binary(raw, err);
    }
    std::string xml(reinterpret_cast<const char*>(raw.data()), raw.size());
    return parse_xml(xml, err);
}

std::optional<PlistValue> Plist::parse_xml(const std::string& xml, std::string* err) {
    XmlParser p{xml, 0, {}};
    auto res = p.parse_node();
    if (!res && err) *err = p.error;
    return res;
}

std::optional<PlistValue> Plist::parse_binary(const Bytes& raw, std::string* err) {
    if (raw.size() < 40 || !is_binary_plist(raw)) {
        if (err) *err = "Invalid bplist00 header";
        return std::nullopt;
    }
    BplistReader r{raw};
    const uint8_t* trailer = raw.data() + raw.size() - 32;
    r.offset_int_size = trailer[6];
    r.object_ref_size = trailer[7];
    r.num_objects = read_be_uint(trailer + 8, 8);
    r.top_object = read_be_uint(trailer + 16, 8);
    r.offset_table_offset = read_be_uint(trailer + 24, 8);

    if (r.offset_int_size == 0 || r.offset_int_size > 8 ||
        r.object_ref_size == 0 || r.object_ref_size > 8 ||
        r.offset_table_offset + r.num_objects * r.offset_int_size > raw.size() - 32) {
        if (err) *err = "Corrupt bplist00 trailer";
        return std::nullopt;
    }
    r.offsets.resize(static_cast<size_t>(r.num_objects));
    for (uint64_t i = 0; i < r.num_objects; ++i) {
        r.offsets[static_cast<size_t>(i)] =
            read_be_uint(raw.data() + r.offset_table_offset + i * r.offset_int_size, r.offset_int_size);
    }
    auto res = r.parse_object(r.top_object);
    if (!res && err) *err = r.error;
    return res;
}

std::string Plist::to_xml(const PlistValue& root, bool include_header) {
    std::ostringstream os;
    if (include_header) {
        os << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";
        os << "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n";
        os << "<plist version=\"1.0\">\n";
    }
    write_xml_value(os, root, 0);
    if (include_header) {
        os << "</plist>\n";
    }
    return os.str();
}

Bytes Plist::to_binary(const PlistValue& root) {
    BplistWriter w;
    return w.serialize(root);
}

std::string Plist::base64_encode(const uint8_t* data, size_t len) {
    static constexpr char kTable[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((len + 2) / 3) * 4);
    size_t i = 0;
    while (i + 3 <= len) {
        uint32_t v = (static_cast<uint32_t>(data[i]) << 16) |
                     (static_cast<uint32_t>(data[i + 1]) << 8) |
                     static_cast<uint32_t>(data[i + 2]);
        out.push_back(kTable[(v >> 18) & 0x3F]);
        out.push_back(kTable[(v >> 12) & 0x3F]);
        out.push_back(kTable[(v >> 6) & 0x3F]);
        out.push_back(kTable[v & 0x3F]);
        i += 3;
    }
    if (i + 1 == len) {
        uint32_t v = static_cast<uint32_t>(data[i]) << 16;
        out.push_back(kTable[(v >> 18) & 0x3F]);
        out.push_back(kTable[(v >> 12) & 0x3F]);
        out.push_back('=');
        out.push_back('=');
    } else if (i + 2 == len) {
        uint32_t v = (static_cast<uint32_t>(data[i]) << 16) |
                     (static_cast<uint32_t>(data[i + 1]) << 8);
        out.push_back(kTable[(v >> 18) & 0x3F]);
        out.push_back(kTable[(v >> 12) & 0x3F]);
        out.push_back(kTable[(v >> 6) & 0x3F]);
        out.push_back('=');
    }
    return out;
}

std::string Plist::base64_encode(const Bytes& data) {
    return base64_encode(data.data(), data.size());
}

Bytes Plist::base64_decode(const std::string& b64) {
    static const std::array<int8_t, 256> kDec = []() {
        std::array<int8_t, 256> t{};
        t.fill(-1);
        for (int i = 0; i < 26; ++i) t['A' + i] = static_cast<int8_t>(i);
        for (int i = 0; i < 26; ++i) t['a' + i] = static_cast<int8_t>(26 + i);
        for (int i = 0; i < 10; ++i) t['0' + i] = static_cast<int8_t>(52 + i);
        t['+'] = 62;
        t['/'] = 63;
        return t;
    }();
    Bytes out;
    out.reserve((b64.size() * 3) / 4);
    uint32_t val = 0;
    int valb = -8;
    for (unsigned char c : b64) {
        int8_t d = kDec[c];
        if (d == -1) continue;
        val = (val << 6) | static_cast<uint32_t>(d);
        valb += 6;
        if (valb >= 0) {
            out.push_back(static_cast<uint8_t>((val >> valb) & 0xFF));
            valb -= 8;
        }
    }
    return out;
}

} // namespace sidelio
