#pragma once

#include "sidelio/types.hpp"

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <variant>
#include <vector>

namespace sidelio {

struct PlistValue;
using PlistArray = std::vector<PlistValue>;
using PlistDict = std::map<std::string, PlistValue>;

struct PlistDate {
    // Seconds since 2001-01-01 00:00:00 UTC (Apple CFAbsoluteTime epoch)
    // Unix epoch offset is 978307200.0
    double apple_seconds = 0.0;

    int64_t to_unix_timestamp() const {
        return static_cast<int64_t>(apple_seconds + 978307200.0);
    }
    static PlistDate from_unix_timestamp(int64_t unix_ts) {
        return PlistDate{static_cast<double>(unix_ts) - 978307200.0};
    }
};

struct PlistUid {
    uint64_t value = 0;
};

struct PlistValue {
    using Storage = std::variant<
        std::monostate,
        bool,
        int64_t,
        double,
        std::string,
        Bytes,
        PlistDate,
        PlistUid,
        PlistArray,
        PlistDict
    >;

    Storage data;

    PlistValue() = default;
    PlistValue(bool v) : data(v) {}
    PlistValue(int v) : data(static_cast<int64_t>(v)) {}
    PlistValue(int64_t v) : data(v) {}
    PlistValue(uint64_t v) : data(static_cast<int64_t>(v)) {}
    PlistValue(double v) : data(v) {}
    PlistValue(const char* v) : data(std::string(v)) {}
    PlistValue(std::string v) : data(std::move(v)) {}
    PlistValue(Bytes v) : data(std::move(v)) {}
    PlistValue(PlistDate v) : data(v) {}
    PlistValue(PlistUid v) : data(v) {}
    PlistValue(PlistArray v) : data(std::move(v)) {}
    PlistValue(PlistDict v) : data(std::move(v)) {}

    bool is_null() const { return std::holds_alternative<std::monostate>(data); }
    bool is_bool() const { return std::holds_alternative<bool>(data); }
    bool is_int() const { return std::holds_alternative<int64_t>(data); }
    bool is_real() const { return std::holds_alternative<double>(data); }
    bool is_string() const { return std::holds_alternative<std::string>(data); }
    bool is_bytes() const { return std::holds_alternative<Bytes>(data); }
    bool is_date() const { return std::holds_alternative<PlistDate>(data); }
    bool is_array() const { return std::holds_alternative<PlistArray>(data); }
    bool is_dict() const { return std::holds_alternative<PlistDict>(data); }

    bool as_bool(bool def = false) const;
    int64_t as_int(int64_t def = 0) const;
    double as_real(double def = 0.0) const;
    std::string as_string(const std::string& def = "") const;
    const Bytes& as_bytes() const;
    PlistDate as_date() const;
    const PlistArray& as_array() const;
    PlistArray& as_array_mut();
    const PlistDict& as_dict() const;
    PlistDict& as_dict_mut();

    const PlistValue* get(const std::string& key) const;
    PlistValue* get_mut(const std::string& key);
    bool contains(const std::string& key) const;
    void set(const std::string& key, PlistValue val);
    void erase(const std::string& key);
};

class Plist {
public:
    // Auto-detects binary ("bplist00") or XML plist
    static std::optional<PlistValue> parse(const Bytes& raw, std::string* err = nullptr);
    static std::optional<PlistValue> parse_xml(const std::string& xml, std::string* err = nullptr);
    static std::optional<PlistValue> parse_binary(const Bytes& raw, std::string* err = nullptr);

    static std::string to_xml(const PlistValue& root, bool include_header = true);
    static Bytes to_binary(const PlistValue& root);

    static bool is_binary_plist(const Bytes& raw);

    // Base64 helpers used across XML plist, GSA, and mobileprovision
    static std::string base64_encode(const uint8_t* data, size_t len);
    static std::string base64_encode(const Bytes& data);
    static Bytes base64_decode(const std::string& b64);
};

} // namespace sidelio
