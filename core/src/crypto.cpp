#define OPENSSL_SUPPRESS_DEPRECATED
#define CPPHTTPLIB_OPENSSL_SUPPORT

#include "sidelio/crypto.hpp"
#include "sidelio/plist.hpp"

#include "httplib.h"

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/cms.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/objects.h>
#include <openssl/ocsp.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>
#include <openssl/provider.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <sstream>

#if defined(_WIN32)
#include <windows.h>
#elif defined(__APPLE__)
#include <TargetConditionals.h>
#include <mach-o/dyld.h>
#elif defined(__linux__)
#include <unistd.h>
#endif

namespace sidelio {

#if defined(__APPLE__) && TARGET_OS_IPHONE
bool ios_native_parse_p12(const Bytes& p12_bytes,
                          const std::vector<std::string>& password_candidates,
                          Bytes& out_cert_der,
                          Bytes& out_key_raw,
                          bool& out_is_ec_key,
                          std::vector<Bytes>& out_ca_chain_der,
                          std::string* out_err);
#endif

int SigningCertificate::days_remaining() const {
    if (not_after <= 0) return 0;
    int64_t now = static_cast<int64_t>(std::time(nullptr));
    int64_t diff = not_after - now;
    if (diff <= 0) return 0;
    return static_cast<int>(diff / 86400LL);
}

bool SigningCertificate::is_expired() const {
    if (not_after <= 0) return false;
    return static_cast<int64_t>(std::time(nullptr)) >= not_after;
}

namespace {

bool g_legacy_provider_ok = false;

// Load BOTH OpenSSL 3 "default" and "legacy" providers once per process.
// Required for Apple Keychain / KravaSign / MapleSign .p12 files encrypted with RC2-40-CBC / PBE-SHA1-RC2-40!
void ensure_openssl_providers() {
    static std::once_flag once;
    static OSSL_PROVIDER* g_default = nullptr;
    static OSSL_PROVIDER* g_legacy = nullptr;
    std::call_once(once, []() {
        g_default = OSSL_PROVIDER_load(nullptr, "default");
        g_legacy = OSSL_PROVIDER_load(nullptr, "legacy");
        if (!g_legacy) {
            std::error_code ec;
            std::filesystem::path exe_dir;
#if defined(_WIN32)
            char buf[MAX_PATH]{};
            DWORD len = GetModuleFileNameA(nullptr, buf, MAX_PATH);
            if (len > 0) exe_dir = std::filesystem::path(buf).parent_path();
#elif defined(__APPLE__)
            uint32_t sz = 0;
            _NSGetExecutablePath(nullptr, &sz);
            if (sz > 0) {
                std::string buf(sz, '\0');
                if (_NSGetExecutablePath(buf.data(), &sz) == 0) {
                    exe_dir = std::filesystem::path(buf.c_str()).parent_path();
                }
            }
#elif defined(__linux__)
            char buf[4096]{};
            ssize_t len = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
            if (len > 0) exe_dir = std::filesystem::path(std::string(buf, static_cast<size_t>(len))).parent_path();
#endif
            std::vector<std::filesystem::path> search_dirs;
            if (!exe_dir.empty()) {
                search_dirs.push_back(exe_dir);
                search_dirs.push_back(exe_dir / "ossl-modules");
                search_dirs.push_back(exe_dir / ".." / "Frameworks" / "ossl-modules");
                search_dirs.push_back(exe_dir / ".." / "Frameworks");
            }
            for (const auto& d : search_dirs) {
                if (std::filesystem::exists(d, ec)) {
                    OSSL_PROVIDER_set_default_search_path(nullptr, d.string().c_str());
                    ERR_clear_error();
                    g_legacy = OSSL_PROVIDER_load(nullptr, "legacy");
                    if (g_legacy) break;
                }
            }
        }
        g_legacy_provider_ok = (g_legacy != nullptr) || (OSSL_PROVIDER_available(nullptr, "legacy") == 1);
        ERR_clear_error();
    });
}

std::string openssl_last_error() {
    unsigned long code = ERR_get_error();
    if (code == 0) return "Unknown OpenSSL error";
    char buf[256];
    ERR_error_string_n(code, buf, sizeof(buf));
    return buf;
}

bool read_file_bytes(const std::string& path, Bytes& out, std::string* err) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) {
        if (err) *err = "Cannot open file: " + path;
        return false;
    }
    out.assign(std::istreambuf_iterator<char>(ifs), std::istreambuf_iterator<char>());
    return true;
}

int64_t asn1_time_to_unix(const ASN1_TIME* t) {
    if (!t) return 0;
    struct tm tm_val{};
    if (ASN1_TIME_to_tm(t, &tm_val) != 1) return 0;
    // Civil date to Unix seconds
    int y = tm_val.tm_year + 1900;
    int m = tm_val.tm_mon + 1;
    int d = tm_val.tm_mday;
    int yr = y - (m <= 2 ? 1 : 0);
    int era = (yr >= 0 ? yr : yr - 399) / 400;
    unsigned yoe = static_cast<unsigned>(yr - era * 400);
    unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + static_cast<unsigned>(d) - 1;
    unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    int64_t days = static_cast<int64_t>(era) * 146097 + static_cast<int64_t>(doe) - 719468;
    return days * 86400LL + tm_val.tm_hour * 3600LL + tm_val.tm_min * 60LL + tm_val.tm_sec;
}

std::string x509_name_entry(X509_NAME* name, int nid) {
    if (!name) return {};
    int idx = X509_NAME_get_index_by_NID(name, nid, -1);
    if (idx < 0) return {};
    X509_NAME_ENTRY* entry = X509_NAME_get_entry(name, idx);
    if (!entry) return {};
    ASN1_STRING* str = X509_NAME_ENTRY_get_data(entry);
    if (!str) return {};
    unsigned char* utf8 = nullptr;
    int len = ASN1_STRING_to_UTF8(&utf8, str);
    if (len < 0 || !utf8) return {};
    std::string out(reinterpret_cast<char*>(utf8), static_cast<size_t>(len));
    OPENSSL_free(utf8);
    return out;
}

// ASN.1 DER encoding helpers for Apple CoreEntitlements (0xfade7172) & CDHashes (1.2.840.113635.100.9.2)
void der_append_len(Bytes& out, size_t len) {
    if (len < 0x80) {
        out.push_back(static_cast<uint8_t>(len));
    } else if (len <= 0xFF) {
        out.push_back(0x81);
        out.push_back(static_cast<uint8_t>(len));
    } else if (len <= 0xFFFF) {
        out.push_back(0x82);
        out.push_back(static_cast<uint8_t>((len >> 8) & 0xFF));
        out.push_back(static_cast<uint8_t>(len & 0xFF));
    } else {
        out.push_back(0x83);
        out.push_back(static_cast<uint8_t>((len >> 16) & 0xFF));
        out.push_back(static_cast<uint8_t>((len >> 8) & 0xFF));
        out.push_back(static_cast<uint8_t>(len & 0xFF));
    }
}

Bytes der_wrap(uint8_t tag, const Bytes& body) {
    Bytes out;
    out.push_back(tag);
    der_append_len(out, body.size());
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

Bytes der_encode_int(int64_t val) {
    Bytes body;
    uint64_t uv = static_cast<uint64_t>(val);
    // Minimal two's complement big-endian bytes
    uint8_t tmp[8];
    for (int i = 7; i >= 0; --i) {
        tmp[i] = static_cast<uint8_t>(uv & 0xFF);
        uv >>= 8;
    }
    int start = 0;
    if (val >= 0) {
        while (start < 7 && tmp[start] == 0 && (tmp[start + 1] & 0x80) == 0) ++start;
    } else {
        while (start < 7 && tmp[start] == 0xFF && (tmp[start + 1] & 0x80) != 0) ++start;
    }
    body.assign(tmp + start, tmp + 8);
    return der_wrap(0x02, body);
}

Bytes der_encode_plist_value(const PlistValue& v) {
    if (v.is_bool()) {
        return {0x01, 0x01, static_cast<uint8_t>(v.as_bool() ? 0xFF : 0x00)};
    }
    if (v.is_int()) {
        return der_encode_int(v.as_int());
    }
    if (v.is_string()) {
        const std::string s = v.as_string();
        return der_wrap(0x0C, Bytes(s.begin(), s.end())); // UTF8String
    }
    if (v.is_bytes()) {
        return der_wrap(0x04, v.as_bytes()); // OCTET STRING
    }
    if (v.is_array()) {
        Bytes body;
        for (const auto& item : v.as_array()) {
            Bytes enc = der_encode_plist_value(item);
            body.insert(body.end(), enc.begin(), enc.end());
        }
        return der_wrap(0x30, body); // SEQUENCE
    }
    if (v.is_dict()) {
        // Apple CoreEntitlements encodes dicts as SEQUENCE of (UTF8String key, value) sorted lexicographically
        Bytes body;
        for (const auto& [k, val] : v.as_dict()) {
            Bytes pair_body = der_wrap(0x0C, Bytes(k.begin(), k.end()));
            Bytes venc = der_encode_plist_value(val);
            pair_body.insert(pair_body.end(), venc.begin(), venc.end());
            Bytes pair = der_wrap(0x30, pair_body);
            body.insert(body.end(), pair.begin(), pair.end());
        }
        return der_wrap(0x31, body); // SET
    }
    return {0x05, 0x00}; // NULL
}

// Build Apple's DER CDHashes attribute (OID 1.2.840.113635.100.9.2)
// SEQUENCE { SEQUENCE { INTEGER 1, OCTET STRING sha1 }, SEQUENCE { INTEGER 2, OCTET STRING sha256 } }
Bytes build_apple_cdhashes_der(const Bytes& cdhash_sha1, const Bytes& cdhash_sha256) {
    auto make_entry = [](int hash_type, const Bytes& digest) {
        Bytes body = der_encode_int(hash_type);
        Bytes oct = der_wrap(0x04, digest);
        body.insert(body.end(), oct.begin(), oct.end());
        return der_wrap(0x30, body);
    };
    Bytes outer;
    if (!cdhash_sha1.empty()) {
        Bytes e1 = make_entry(1, cdhash_sha1);
        outer.insert(outer.end(), e1.begin(), e1.end());
    }
    if (!cdhash_sha256.empty()) {
        Bytes e2 = make_entry(2, cdhash_sha256);
        outer.insert(outer.end(), e2.begin(), e2.end());
    }
    return der_wrap(0x30, outer);
}

bool parse_http_url(const std::string& url, std::string& scheme_host_port, std::string& path) {
    auto pos = url.find("://");
    if (pos == std::string::npos) return false;
    auto slash = url.find('/', pos + 3);
    if (slash == std::string::npos) {
        scheme_host_port = url;
        path = "/";
    } else {
        scheme_host_port = url.substr(0, slash);
        path = url.substr(slash);
    }
    return true;
}

} // namespace

Bytes Crypto::sha1(const uint8_t* data, size_t len) {
    Bytes out(SHA_DIGEST_LENGTH);
    SHA1(data, len, out.data());
    return out;
}

Bytes Crypto::sha1(const Bytes& data) {
    return sha1(data.data(), data.size());
}

Bytes Crypto::sha256(const uint8_t* data, size_t len) {
    Bytes out(SHA256_DIGEST_LENGTH);
    SHA256(data, len, out.data());
    return out;
}

Bytes Crypto::sha256(const Bytes& data) {
    return sha256(data.data(), data.size());
}

Bytes Crypto::hmac_sha256(const Bytes& key, const Bytes& msg) {
    Bytes out(EVP_MAX_MD_SIZE);
    unsigned int out_len = 0;
    HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()),
         msg.data(), msg.size(), out.data(), &out_len);
    out.resize(out_len);
    return out;
}

Bytes Crypto::pbkdf2_hmac_sha256(const Bytes& password, const Bytes& salt, int iterations, size_t key_len) {
    Bytes out(key_len);
    PKCS5_PBKDF2_HMAC(reinterpret_cast<const char*>(password.data()), static_cast<int>(password.size()),
                      salt.data(), static_cast<int>(salt.size()),
                      iterations, EVP_sha256(),
                      static_cast<int>(key_len), out.data());
    return out;
}

Bytes Crypto::aes256_cbc_decrypt(const Bytes& key, const Bytes& iv, const Bytes& ciphertext, bool* ok) {
    if (ok) *ok = false;
    if (key.size() != 32 || iv.size() != 16 || ciphertext.empty()) return {};
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return {};
    Bytes out(ciphertext.size() + 32);
    int len1 = 0, len2 = 0;
    bool success =
        EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), nullptr, key.data(), iv.data()) == 1 &&
        EVP_DecryptUpdate(ctx, out.data(), &len1, ciphertext.data(), static_cast<int>(ciphertext.size())) == 1 &&
        EVP_DecryptFinal_ex(ctx, out.data() + len1, &len2) == 1;
    EVP_CIPHER_CTX_free(ctx);
    if (!success) return {};
    out.resize(static_cast<size_t>(len1 + len2));
    if (ok) *ok = true;
    return out;
}

Bytes Crypto::aes256_cbc_encrypt(const Bytes& key, const Bytes& iv, const Bytes& plaintext, bool* ok) {
    if (ok) *ok = false;
    if (key.size() != 32 || iv.size() != 16) return {};
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return {};
    Bytes out(plaintext.size() + 32);
    int len1 = 0, len2 = 0;
    bool success =
        EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), nullptr, key.data(), iv.data()) == 1 &&
        EVP_EncryptUpdate(ctx, out.data(), &len1, plaintext.data(), static_cast<int>(plaintext.size())) == 1 &&
        EVP_EncryptFinal_ex(ctx, out.data() + len1, &len2) == 1;
    EVP_CIPHER_CTX_free(ctx);
    if (!success) return {};
    out.resize(static_cast<size_t>(len1 + len2));
    if (ok) *ok = true;
    return out;
}

Bytes Crypto::aes256_gcm_decrypt(const Bytes& key, const Bytes& iv, const Bytes& aad,
                                 const Bytes& ciphertext, const Bytes& tag, bool* ok) {
    if (ok) *ok = false;
    if (key.size() != 32 || iv.empty() || tag.size() != 16) return {};
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return {};

    Bytes out(ciphertext.size() + 16);
    int len1 = 0, len2 = 0, aad_len = 0;
    bool success =
        EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(iv.size()), nullptr) == 1 &&
        EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), iv.data()) == 1;

    if (success && !aad.empty()) {
        success = EVP_DecryptUpdate(ctx, nullptr, &aad_len, aad.data(), static_cast<int>(aad.size())) == 1;
    }
    if (success && !ciphertext.empty()) {
        success = EVP_DecryptUpdate(ctx, out.data(), &len1, ciphertext.data(), static_cast<int>(ciphertext.size())) == 1;
    }
    if (success) {
        success = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, static_cast<int>(tag.size()),
                                      const_cast<uint8_t*>(tag.data())) == 1 &&
                  EVP_DecryptFinal_ex(ctx, out.data() + len1, &len2) == 1;
    }
    EVP_CIPHER_CTX_free(ctx);
    if (!success) return {};
    out.resize(static_cast<size_t>(len1 + len2));
    if (ok) *ok = true;
    return out;
}

Bytes Crypto::random_bytes(size_t count) {
    Bytes out(count);
    if (count > 0) RAND_bytes(out.data(), static_cast<int>(count));
    return out;
}

std::string Crypto::to_hex(const Bytes& data, bool upper) {
    static constexpr char kLo[] = "0123456789abcdef";
    static constexpr char kHi[] = "0123456789ABCDEF";
    const char* t = upper ? kHi : kLo;
    std::string out;
    out.reserve(data.size() * 2);
    for (uint8_t b : data) {
        out.push_back(t[b >> 4]);
        out.push_back(t[b & 0x0F]);
    }
    return out;
}

std::string Crypto::random_uuid_upper() {
    Bytes b = random_bytes(16);
    b[6] = static_cast<uint8_t>((b[6] & 0x0F) | 0x40);
    b[8] = static_cast<uint8_t>((b[8] & 0x3F) | 0x80);
    char buf[40];
    std::snprintf(buf, sizeof(buf),
                  "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
                  b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                  b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
    return buf;
}

bool Crypto::legacy_provider_loaded() {
    ensure_openssl_providers();
    return g_legacy_provider_ok;
}

bool Crypto::generate_rsa_csr(const std::string& common_name,
                              const std::string& email,
                              GeneratedKeyPair& out,
                              std::string* err) {
    EVP_PKEY_CTX* kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
    EVP_PKEY* pkey = nullptr;
    if (!kctx || EVP_PKEY_keygen_init(kctx) <= 0 ||
        EVP_PKEY_CTX_set_rsa_keygen_bits(kctx, 2048) <= 0 ||
        EVP_PKEY_keygen(kctx, &pkey) <= 0) {
        if (kctx) EVP_PKEY_CTX_free(kctx);
        if (err) *err = "Failed to generate RSA-2048 key: " + openssl_last_error();
        return false;
    }
    EVP_PKEY_CTX_free(kctx);

    // Export private key PEM
    BIO* key_bio = BIO_new(BIO_s_mem());
    PEM_write_bio_PrivateKey(key_bio, pkey, nullptr, nullptr, 0, nullptr, nullptr);
    BUF_MEM* bptr = nullptr;
    BIO_get_mem_ptr(key_bio, &bptr);
    out.private_key_pem.assign(reinterpret_cast<uint8_t*>(bptr->data),
                               reinterpret_cast<uint8_t*>(bptr->data) + bptr->length);
    BIO_free(key_bio);

    // Build X.509 CSR
    X509_REQ* req = X509_REQ_new();
    X509_REQ_set_version(req, 0);
    X509_NAME* subj = X509_REQ_get_subject_name(req);
    X509_NAME_add_entry_by_txt(subj, "C", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>("US"), -1, -1, 0);
    X509_NAME_add_entry_by_txt(subj, "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>(common_name.c_str()), -1, -1, 0);
    if (!email.empty()) {
        X509_NAME_add_entry_by_txt(subj, "emailAddress", MBSTRING_ASC,
                                   reinterpret_cast<const unsigned char*>(email.c_str()), -1, -1, 0);
    }
    X509_REQ_set_pubkey(req, pkey);
    if (X509_REQ_sign(req, pkey, EVP_sha256()) <= 0) {
        X509_REQ_free(req);
        EVP_PKEY_free(pkey);
        if (err) *err = "Failed to sign CSR: " + openssl_last_error();
        return false;
    }

    BIO* csr_bio = BIO_new(BIO_s_mem());
    PEM_write_bio_X509_REQ(csr_bio, req);
    BIO_get_mem_ptr(csr_bio, &bptr);
    out.csr_pem.assign(reinterpret_cast<uint8_t*>(bptr->data),
                       reinterpret_cast<uint8_t*>(bptr->data) + bptr->length);
    BIO_free(csr_bio);

    int der_len = i2d_X509_REQ(req, nullptr);
    if (der_len > 0) {
        out.csr_der.resize(static_cast<size_t>(der_len));
        unsigned char* p = out.csr_der.data();
        i2d_X509_REQ(req, &p);
    }

    X509_REQ_free(req);
    EVP_PKEY_free(pkey);
    return true;
}

namespace {

std::string normalize_p12_password_smart_chars(std::string s) {
    auto replace_all = [&](const char* from, const char* to) {
        size_t pos = 0;
        size_t flen = std::strlen(from);
        size_t tlen = std::strlen(to);
        while ((pos = s.find(from, pos)) != std::string::npos) {
            s.replace(pos, flen, to);
            pos += tlen;
        }
    };
    // Strip UTF-8 BOM if present
    if (s.size() >= 3 &&
        static_cast<unsigned char>(s[0]) == 0xEF &&
        static_cast<unsigned char>(s[1]) == 0xBB &&
        static_cast<unsigned char>(s[2]) == 0xBF) {
        s.erase(0, 3);
    }
    // Convert iOS/macOS smart quotes and smart dashes to ASCII equivalents
    replace_all("\xE2\x80\x98", "'");  // ‘
    replace_all("\xE2\x80\x99", "'");  // ’
    replace_all("\xE2\x80\x9C", "\""); // “
    replace_all("\xE2\x80\x9D", "\""); // ”
    replace_all("\xE2\x80\x93", "-");  // –
    replace_all("\xE2\x80\x94", "-");  // —
    return s;
}

std::string trim_p12_whitespace(std::string s) {
    if (s.size() >= 3 &&
        static_cast<unsigned char>(s[0]) == 0xEF &&
        static_cast<unsigned char>(s[1]) == 0xBB &&
        static_cast<unsigned char>(s[2]) == 0xBF) {
        s.erase(0, 3);
    }
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) {
        s.pop_back();
    }
    size_t start = 0;
    while (start < s.size() && (s[start] == ' ' || s[start] == '\t' || s[start] == '\r' || s[start] == '\n')) {
        ++start;
    }
    return s.substr(start);
}

void collect_safebags_recursive(const STACK_OF(PKCS12_SAFEBAG)* bags,
                                const char* pass_ptr,
                                std::vector<X509*>& out_certs,
                                std::vector<EVP_PKEY*>& out_keys) {
    if (!bags) return;
    int pass_len = pass_ptr ? static_cast<int>(std::strlen(pass_ptr)) : 0;
    int count = sk_PKCS12_SAFEBAG_num(bags);
    for (int i = 0; i < count; ++i) {
        const PKCS12_SAFEBAG* bag = sk_PKCS12_SAFEBAG_value(bags, i);
        if (!bag) continue;
        int bag_nid = PKCS12_SAFEBAG_get_nid(bag);
        if (bag_nid == NID_safeContentsBag) {
            collect_safebags_recursive(PKCS12_SAFEBAG_get0_safes(bag), pass_ptr, out_certs, out_keys);
        } else if (bag_nid == NID_certBag) {
            if (PKCS12_SAFEBAG_get_bag_nid(bag) == NID_x509Certificate) {
                X509* x = PKCS12_SAFEBAG_get1_cert(bag);
                if (x) out_certs.push_back(x);
            }
        } else if (bag_nid == NID_keyBag) {
            const PKCS8_PRIV_KEY_INFO* p8 = PKCS12_SAFEBAG_get0_p8inf(bag);
            if (p8) {
                EVP_PKEY* k = EVP_PKCS82PKEY(p8);
                if (k) out_keys.push_back(k);
            }
        } else if (bag_nid == NID_pkcs8ShroudedKeyBag) {
            ERR_clear_error();
            PKCS8_PRIV_KEY_INFO* p8 = PKCS12_decrypt_skey(bag, pass_ptr, pass_len);
            if (!p8 && pass_ptr && pass_ptr[0] != '\0') {
                // Some .p12 bundles use an empty/null passphrase on the inner KeyBag
                ERR_clear_error();
                p8 = PKCS12_decrypt_skey(bag, "", 0);
                if (!p8) {
                    ERR_clear_error();
                    p8 = PKCS12_decrypt_skey(bag, nullptr, 0);
                }
            } else if (!p8 && pass_ptr && pass_ptr[0] == '\0') {
                ERR_clear_error();
                p8 = PKCS12_decrypt_skey(bag, nullptr, 0);
            }
            if (p8) {
                EVP_PKEY* k = EVP_PKCS82PKEY(p8);
                PKCS8_PRIV_KEY_INFO_free(p8);
                if (k) out_keys.push_back(k);
            }
        }
    }
}

// Layer 2: Manual SafeBag unpacker — tolerates missing/broken outer PKCS#12 MAC (-nomac),
// missing/mismatched localKeyID, mixed cert/key passphrases, and nested SafeContentsBags!
bool manual_unpack_p12(PKCS12* p12,
                       const char* pass_ptr,
                       EVP_PKEY*& out_pkey,
                       X509*& out_cert,
                       STACK_OF(X509)*& out_ca,
                       bool& out_decrypted_any_bag) {
    out_pkey = nullptr;
    out_cert = nullptr;
    out_ca = nullptr;
    out_decrypted_any_bag = false;

    ERR_clear_error();
    STACK_OF(PKCS7)* authsafes = PKCS12_unpack_authsafes(p12);
    if (!authsafes) return false;

    int pass_len = pass_ptr ? static_cast<int>(std::strlen(pass_ptr)) : 0;
    std::vector<X509*> all_certs;
    std::vector<EVP_PKEY*> all_keys;

    int n = sk_PKCS7_num(authsafes);
    for (int i = 0; i < n; ++i) {
        PKCS7* p7 = sk_PKCS7_value(authsafes, i);
        if (!p7) continue;
        STACK_OF(PKCS12_SAFEBAG)* bags = nullptr;
        int nid = OBJ_obj2nid(p7->type);
        if (nid == NID_pkcs7_data) {
            bags = PKCS12_unpack_p7data(p7);
        } else if (nid == NID_pkcs7_encrypted) {
            ERR_clear_error();
            bags = PKCS12_unpack_p7encdata(p7, pass_ptr, pass_len);
            if (!bags && pass_ptr && pass_ptr[0] != '\0') {
                // Some exporters encrypt CertBag with empty/null password while encrypting KeyBag with user password
                ERR_clear_error();
                bags = PKCS12_unpack_p7encdata(p7, "", 0);
                if (!bags) {
                    ERR_clear_error();
                    bags = PKCS12_unpack_p7encdata(p7, nullptr, 0);
                }
            } else if (!bags && pass_ptr && pass_ptr[0] == '\0') {
                ERR_clear_error();
                bags = PKCS12_unpack_p7encdata(p7, nullptr, 0);
            }
        }
        if (bags) {
            out_decrypted_any_bag = true;
            collect_safebags_recursive(bags, pass_ptr, all_certs, all_keys);
            sk_PKCS12_SAFEBAG_pop_free(bags, PKCS12_SAFEBAG_free);
        }
    }
    sk_PKCS7_pop_free(authsafes, PKCS7_free);

    // Find matching (X509*, EVP_PKEY*) pair via X509_check_private_key
    size_t matched_cert_idx = all_certs.size();
    size_t matched_key_idx = all_keys.size();
    for (size_t ki = 0; ki < all_keys.size() && matched_cert_idx == all_certs.size(); ++ki) {
        for (size_t ci = 0; ci < all_certs.size(); ++ci) {
            ERR_clear_error();
            if (X509_check_private_key(all_certs[ci], all_keys[ki]) == 1) {
                matched_cert_idx = ci;
                matched_key_idx = ki;
                break;
            }
        }
    }
    ERR_clear_error();

    if (matched_cert_idx < all_certs.size() && matched_key_idx < all_keys.size()) {
        out_cert = all_certs[matched_cert_idx];
        out_pkey = all_keys[matched_key_idx];
        out_ca = sk_X509_new_null();
        for (size_t ci = 0; ci < all_certs.size(); ++ci) {
            if (ci != matched_cert_idx) sk_X509_push(out_ca, all_certs[ci]);
        }
        for (size_t ki = 0; ki < all_keys.size(); ++ki) {
            if (ki != matched_key_idx) EVP_PKEY_free(all_keys[ki]);
        }
        return true;
    }

    for (X509* c : all_certs) X509_free(c);
    for (EVP_PKEY* k : all_keys) EVP_PKEY_free(k);
    return false;
}

#if defined(__APPLE__) && TARGET_OS_IPHONE
EVP_PKEY* evp_pkey_from_ios_external_repr(const Bytes& key_raw, bool is_ec) {
    if (key_raw.empty()) return nullptr;
    if (!is_ec) {
        const unsigned char* kp = key_raw.data();
        EVP_PKEY* pk = d2i_PrivateKey(EVP_PKEY_RSA, nullptr, &kp, static_cast<long>(key_raw.size()));
        if (pk) return pk;
        kp = key_raw.data();
        return d2i_AutoPrivateKey(nullptr, &kp, static_cast<long>(key_raw.size()));
    }

    // Apple SecKeyCopyExternalRepresentation for EC returns ANSI X9.63: 0x04 || X || Y || K
    int nid = 0;
    size_t coord_len = 0;
    if (key_raw.size() == 97 && key_raw[0] == 0x04) {
        nid = NID_X9_62_prime256v1;
        coord_len = 32;
    } else if (key_raw.size() == 145 && key_raw[0] == 0x04) {
        nid = NID_secp384r1;
        coord_len = 48;
    } else if (key_raw.size() == 199 && key_raw[0] == 0x04) {
        nid = NID_secp521r1;
        coord_len = 66;
    }
    if (nid != 0) {
        EC_KEY* ec = EC_KEY_new_by_curve_name(nid);
        if (ec) {
            BIGNUM* priv = BN_bin2bn(key_raw.data() + 1 + 2 * coord_len, static_cast<int>(coord_len), nullptr);
            bool ok = priv &&
                      EC_KEY_oct2key(ec, key_raw.data(), 1 + 2 * coord_len, nullptr) == 1 &&
                      EC_KEY_set_private_key(ec, priv) == 1;
            if (priv) BN_free(priv);
            if (ok) {
                EVP_PKEY* pk = EVP_PKEY_new();
                if (pk && EVP_PKEY_assign_EC_KEY(pk, ec) == 1) {
                    return pk;
                }
                if (pk) EVP_PKEY_free(pk);
            }
            EC_KEY_free(ec);
        }
    }
    const unsigned char* kp = key_raw.data();
    return d2i_AutoPrivateKey(nullptr, &kp, static_cast<long>(key_raw.size()));
}
#endif

} // namespace

bool Crypto::parse_p12(const Bytes& p12_bytes,
                       const std::string& password,
                       SigningCertificate& out_cert,
                       std::string* err) {
    ensure_openssl_providers();
    ERR_clear_error();

    if (p12_bytes.empty()) {
        if (err) *err = "Empty .p12 certificate data";
        return false;
    }

    // Build deduplicated password candidates (exact first, then trimmed/BOM-stripped, then smart-quote normalized)
    std::vector<std::string> pass_candidates;
    auto add_cand = [&](const std::string& s) {
        if (std::find(pass_candidates.begin(), pass_candidates.end(), s) == pass_candidates.end()) {
            pass_candidates.push_back(s);
        }
    };
    add_cand(password);
    std::string trimmed = trim_p12_whitespace(password);
    add_cand(trimmed);
    std::string norm = normalize_p12_password_smart_chars(password);
    add_cand(norm);
    add_cand(trim_p12_whitespace(norm));

    // Accept either raw DER PKCS#12 or accidentally Base64-wrapped .p12
    Bytes effective_p12 = p12_bytes;
    BIO* bio = BIO_new_mem_buf(effective_p12.data(), static_cast<int>(effective_p12.size()));
    PKCS12* p12 = d2i_PKCS12_bio(bio, nullptr);
    BIO_free(bio);
    if (!p12) {
        std::string as_str(reinterpret_cast<const char*>(p12_bytes.data()), p12_bytes.size());
        Bytes decoded = Plist::base64_decode(as_str);
        if (!decoded.empty()) {
            ERR_clear_error();
            BIO* b2 = BIO_new_mem_buf(decoded.data(), static_cast<int>(decoded.size()));
            p12 = d2i_PKCS12_bio(b2, nullptr);
            BIO_free(b2);
            if (p12) effective_p12 = std::move(decoded);
        }
    }
    if (!p12) {
        if (err) *err = "Invalid PKCS#12 (.p12) format: " + openssl_last_error();
        return false;
    }

    EVP_PKEY* pkey = nullptr;
    X509* cert = nullptr;
    STACK_OF(X509)* ca = nullptr;

    std::string primary_openssl_err;
    bool decrypted_but_missing_pair = false;

    auto reset_parsed = [&]() {
        if (pkey) { EVP_PKEY_free(pkey); pkey = nullptr; }
        if (cert) { X509_free(cert); cert = nullptr; }
        if (ca)   { sk_X509_pop_free(ca, X509_free); ca = nullptr; }
    };

    // Layer 1: Standard OpenSSL PKCS12_parse + localKeyID/ca-stack matching fix!
    // Fixes the notorious OpenSSL behavior where PKCS12_parse returns 1 with cert == nullptr
    // (putting all certs in `ca`) whenever the .p12 lacks matching localKeyID attributes!
    auto try_layer1 = [&](const char* pass_ptr) -> bool {
        reset_parsed();
        ERR_clear_error();
        if (PKCS12_parse(p12, pass_ptr, &pkey, &cert, &ca) != 1) {
            if (primary_openssl_err.empty()) {
                primary_openssl_err = openssl_last_error();
            }
            return false;
        }
        if (pkey != nullptr) {
            // If cert is missing OR doesn't match pkey, locate the matching leaf cert inside `ca`!
            bool cert_matches = (cert != nullptr && X509_check_private_key(cert, pkey) == 1);
            ERR_clear_error();
            if (!cert_matches && ca != nullptr) {
                int n = sk_X509_num(ca);
                for (int i = 0; i < n; ++i) {
                    X509* cand = sk_X509_value(ca, i);
                    ERR_clear_error();
                    if (cand && X509_check_private_key(cand, pkey) == 1) {
                        sk_X509_delete(ca, i);
                        if (cert != nullptr) {
                            sk_X509_push(ca, cert);
                        }
                        cert = cand;
                        cert_matches = true;
                        break;
                    }
                }
                ERR_clear_error();
            }
            if (cert != nullptr && cert_matches) {
                return true;
            }
            decrypted_but_missing_pair = true;
        } else if (cert != nullptr || (ca != nullptr && sk_X509_num(ca) > 0)) {
            decrypted_but_missing_pair = true;
        }
        return false;
    };

    // Layer 2: Manual SafeBag unpacker (handles -nomac, broken MAC, mixed cert/key passwords, nested bags)
    auto try_layer2 = [&](const char* pass_ptr) -> bool {
        reset_parsed();
        bool dec_any = false;
        if (manual_unpack_p12(p12, pass_ptr, pkey, cert, ca, dec_any)) {
            return true;
        }
        if (dec_any) decrypted_but_missing_pair = true;
        return false;
    };

    bool ok = false;
    for (const auto& cand : pass_candidates) {
        if (try_layer1(cand.c_str())) { ok = true; break; }
        if (cand.empty() && try_layer1(nullptr)) { ok = true; break; }
    }
    if (!ok) {
        for (const auto& cand : pass_candidates) {
            if (try_layer2(cand.c_str())) { ok = true; break; }
            if (cand.empty() && try_layer2(nullptr)) { ok = true; break; }
        }
    }
    PKCS12_free(p12);

    // Layer 3 (iOS): Native Apple Security.framework (SecPKCS12Import) fallback!
    std::string ios_err;
#if defined(__APPLE__) && TARGET_OS_IPHONE
    if (!ok) {
        Bytes ios_cert_der, ios_key_raw;
        bool ios_is_ec = false;
        std::vector<Bytes> ios_ca_chain;
        if (ios_native_parse_p12(effective_p12, pass_candidates, ios_cert_der, ios_key_raw,
                                 ios_is_ec, ios_ca_chain, &ios_err)) {
            reset_parsed();
            const unsigned char* cp = ios_cert_der.data();
            cert = d2i_X509(nullptr, &cp, static_cast<long>(ios_cert_der.size()));
            pkey = evp_pkey_from_ios_external_repr(ios_key_raw, ios_is_ec);
            if (cert && pkey) {
                ca = sk_X509_new_null();
                for (const auto& ca_der : ios_ca_chain) {
                    const unsigned char* ip = ca_der.data();
                    X509* ic = d2i_X509(nullptr, &ip, static_cast<long>(ca_der.size()));
                    if (ic) sk_X509_push(ca, ic);
                }
                ok = true;
            }
        }
    }
#endif

    if (!ok || !cert || !pkey) {
        reset_parsed();
        if (err) {
            std::string detail = !primary_openssl_err.empty() ? primary_openssl_err : openssl_last_error();
            if (!ios_err.empty()) {
                detail += " | " + ios_err;
            }
            if (detail.find("unsupported") != std::string::npos) {
                *err = "Unsupported .p12 cipher (legacy_provider=" +
                       std::string(g_legacy_provider_ok ? "loaded" : "missing") + "): " + detail;
            } else if (decrypted_but_missing_pair &&
                       detail.find("mac verify") == std::string::npos &&
                       detail.find("bad decrypt") == std::string::npos &&
                       detail.find("cipherfinal") == std::string::npos) {
                *err = "Decrypted .p12 successfully, but no matching certificate + private key pair was found inside.";
            } else {
                *err = "Failed to decrypt .p12 (wrong password or missing key): " + detail;
            }
        }
        return false;
    }

    X509_NAME* subj = X509_get_subject_name(cert);
    out_cert.common_name = x509_name_entry(subj, NID_commonName);
    out_cert.organization = x509_name_entry(subj, NID_organizationName);
    out_cert.team_id = x509_name_entry(subj, NID_organizationalUnitName);
    if (out_cert.team_id.empty()) {
        out_cert.team_id = x509_name_entry(subj, NID_userId);
    }

    // Extract serial hex
    const ASN1_INTEGER* serial = X509_get0_serialNumber(cert);
    if (serial) {
        BIGNUM* bn = ASN1_INTEGER_to_BN(serial, nullptr);
        if (bn) {
            char* hex = BN_bn2hex(bn);
            if (hex) {
                out_cert.serial_hex = hex;
                OPENSSL_free(hex);
            }
            BN_free(bn);
        }
    }

    // Validity window
    out_cert.not_before = asn1_time_to_unix(X509_get0_notBefore(cert));
    out_cert.not_after = asn1_time_to_unix(X509_get0_notAfter(cert));

    // Export DER cert & SHA-1 fingerprint
    int der_len = i2d_X509(cert, nullptr);
    out_cert.cert_der.resize(static_cast<size_t>(der_len));
    unsigned char* p = out_cert.cert_der.data();
    i2d_X509(cert, &p);
    out_cert.sha1_fingerprint = to_hex(sha1(out_cert.cert_der), true);

    // Extract OCSP URL from AIA extension if present
    out_cert.ocsp_url.clear();
    STACK_OF(OPENSSL_STRING)* ocsp_urls = X509_get1_ocsp(cert);
    if (ocsp_urls) {
        if (sk_OPENSSL_STRING_num(ocsp_urls) > 0) {
            out_cert.ocsp_url = sk_OPENSSL_STRING_value(ocsp_urls, 0);
        }
        X509_email_free(ocsp_urls);
    }

    // Export private key PEM
    BIO* key_bio = BIO_new(BIO_s_mem());
    PEM_write_bio_PrivateKey(key_bio, pkey, nullptr, nullptr, 0, nullptr, nullptr);
    BUF_MEM* bptr = nullptr;
    BIO_get_mem_ptr(key_bio, &bptr);
    out_cert.key_pem.assign(reinterpret_cast<uint8_t*>(bptr->data),
                            reinterpret_cast<uint8_t*>(bptr->data) + bptr->length);
    BIO_free(key_bio);

    // Export intermediate CA chain
    out_cert.ca_chain_der.clear();
    if (ca) {
        int n = sk_X509_num(ca);
        for (int i = 0; i < n; ++i) {
            X509* ic = sk_X509_value(ca, i);
            int ilen = i2d_X509(ic, nullptr);
            if (ilen > 0) {
                Bytes ider(static_cast<size_t>(ilen));
                unsigned char* ip = ider.data();
                i2d_X509(ic, &ip);
                out_cert.ca_chain_der.push_back(std::move(ider));
            }
        }
        sk_X509_pop_free(ca, X509_free);
    }

    // Infer certificate type from Common Name
    std::string cn_low = out_cert.common_name;
    std::transform(cn_low.begin(), cn_low.end(), cn_low.begin(), ::tolower);
    if (cn_low.find("distribution") != std::string::npos) {
        out_cert.type = CertSourceType::PaidDistribution;
    } else if (cn_low.find("development") != std::string::npos) {
        out_cert.type = CertSourceType::PaidDeveloper;
    } else {
        out_cert.type = CertSourceType::PaidDistribution;
    }

    EVP_PKEY_free(pkey);
    X509_free(cert);
    return true;
}

bool Crypto::parse_mobileprovision(const Bytes& raw_data,
                                   ProvisioningProfileInfo& out_profile,
                                   std::string* err) {
    if (raw_data.empty()) {
        if (err) *err = "Empty .mobileprovision / .mobilecert data";
        return false;
    }
    out_profile = ProvisioningProfileInfo{};
    out_profile.raw_data = raw_data;

    // Extract XML plist payload from CMS SignedData envelope (fast & resilient even with Apple DER padding)
    std::string raw_str(reinterpret_cast<const char*>(raw_data.data()), raw_data.size());
    std::string xml;

    // Try OpenSSL CMS extraction first
    BIO* in_bio = BIO_new_mem_buf(raw_data.data(), static_cast<int>(raw_data.size()));
    CMS_ContentInfo* cms = d2i_CMS_bio(in_bio, nullptr);
    BIO_free(in_bio);
    if (cms) {
        ASN1_OCTET_STRING** content = CMS_get0_content(cms);
        if (content && *content && (*content)->data && (*content)->length > 0) {
            xml.assign(reinterpret_cast<const char*>((*content)->data),
                       static_cast<size_t>((*content)->length));
        }
        CMS_ContentInfo_free(cms);
    }
    if (xml.empty()) {
        // Fallback: locate <?xml ... </plist> directly inside raw CMS envelope
        size_t start = raw_str.find("<?xml");
        if (start == std::string::npos) start = raw_str.find("<plist");
        size_t end = raw_str.find("</plist>");
        if (start != std::string::npos && end != std::string::npos && end > start) {
            xml = raw_str.substr(start, end - start + 8);
        }
    }
    if (xml.empty()) {
        if (err) *err = "Could not extract XML plist from .mobileprovision / .mobilecert";
        return false;
    }

    auto parsed = Plist::parse_xml(xml, err);
    if (!parsed || !parsed->is_dict()) {
        if (err && err->empty()) *err = "Invalid plist inside provisioning profile";
        return false;
    }

    if (auto* v = parsed->get("UUID")) out_profile.uuid = v->as_string();
    if (auto* v = parsed->get("Name")) out_profile.name = v->as_string();
    if (auto* v = parsed->get("TeamName")) out_profile.team_name = v->as_string();
    if (auto* v = parsed->get("AppIDName")) out_profile.app_id_name = v->as_string();
    if (auto* v = parsed->get("ProvisionsAllDevices")) out_profile.provisions_all_devices = v->as_bool();
    if (auto* v = parsed->get("CreationDate")) out_profile.creation_timestamp = v->as_date().to_unix_timestamp();
    if (auto* v = parsed->get("ExpirationDate")) out_profile.expiration_timestamp = v->as_date().to_unix_timestamp();

    if (auto* v = parsed->get("TeamIdentifier")) {
        for (const auto& item : v->as_array()) {
            out_profile.team_ids.push_back(item.as_string());
        }
    }
    if (auto* v = parsed->get("ProvisionedDevices")) {
        for (const auto& item : v->as_array()) {
            out_profile.provisioned_devices.push_back(item.as_string());
        }
    }
    if (auto* ent = parsed->get("Entitlements")) {
        out_profile.entitlements_xml = Plist::to_xml(*ent, true);
        if (auto* appid = ent->get("application-identifier")) {
            out_profile.application_identifier = appid->as_string();
            out_profile.is_wildcard =
                (!out_profile.application_identifier.empty() && out_profile.application_identifier.back() == '*');
        }
    }
    return true;
}

bool Crypto::load_signing_identity(const std::string& p12_path,
                                   const std::string& password,
                                   const std::string& mobileprovision_path,
                                   SigningCertificate& out_cert,
                                   std::string* err) {
    Bytes p12_bytes, mp_bytes;
    if (!read_file_bytes(p12_path, p12_bytes, err)) return false;
    if (!read_file_bytes(mobileprovision_path, mp_bytes, err)) return false;

    if (!parse_p12(p12_bytes, password, out_cert, err)) return false;
    if (!parse_mobileprovision(mp_bytes, out_cert.profile, err)) return false;

    out_cert.p12_path = p12_path;
    out_cert.p12_password = password;
    out_cert.mobileprovision_path = mobileprovision_path;
    if (out_cert.team_id.empty() && !out_cert.profile.team_ids.empty()) {
        out_cert.team_id = out_cert.profile.team_ids[0];
    }
    if (out_cert.profile.provisions_all_devices) {
        out_cert.type = CertSourceType::Enterprise;
    } else if (out_cert.type == CertSourceType::Unknown) {
        out_cert.type = CertSourceType::PaidDistribution;
    }
    if (out_cert.label.empty()) {
        out_cert.label = !out_cert.profile.team_name.empty()
                             ? out_cert.profile.team_name
                             : out_cert.common_name;
    }
    return true;
}

bool Crypto::build_p12(const Bytes& cert_der,
                       const Bytes& key_pem,
                       const std::string& password,
                       const std::string& friendly_name,
                       Bytes& out_p12,
                       std::string* err) {
    ensure_openssl_providers();
    ERR_clear_error();
    const unsigned char* cp = cert_der.data();
    X509* cert = d2i_X509(nullptr, &cp, static_cast<long>(cert_der.size()));
    BIO* kbio = BIO_new_mem_buf(key_pem.data(), static_cast<int>(key_pem.size()));
    EVP_PKEY* pkey = PEM_read_bio_PrivateKey(kbio, nullptr, nullptr, nullptr);
    BIO_free(kbio);
    if (!cert || !pkey) {
        if (cert) X509_free(cert);
        if (pkey) EVP_PKEY_free(pkey);
        if (err) *err = "Invalid cert or key for PKCS#12 creation";
        return false;
    }

    PKCS12* p12 = PKCS12_create(password.c_str(), friendly_name.c_str(), pkey, cert, nullptr, 0, 0, 0, 0, 0);
    X509_free(cert);
    EVP_PKEY_free(pkey);
    if (!p12) {
        if (err) *err = "PKCS12_create failed: " + openssl_last_error();
        return false;
    }
    BIO* obio = BIO_new(BIO_s_mem());
    i2d_PKCS12_bio(obio, p12);
    PKCS12_free(p12);
    BUF_MEM* bptr = nullptr;
    BIO_get_mem_ptr(obio, &bptr);
    out_p12.assign(reinterpret_cast<uint8_t*>(bptr->data),
                   reinterpret_cast<uint8_t*>(bptr->data) + bptr->length);
    BIO_free(obio);
    return true;
}

OcspStatus Crypto::check_ocsp_revocation(const SigningCertificate& cert, std::string& out_detail) {
    if (cert.cert_der.empty()) {
        out_detail = "No certificate data";
        return OcspStatus::Error;
    }
    if (cert.is_expired()) {
        out_detail = "Certificate expired";
        return OcspStatus::Revoked;
    }
    std::string ocsp_url = cert.ocsp_url;
    if (ocsp_url.empty()) {
        ocsp_url = "http://ocsp.apple.com/ocsp03-wwdrg3";
    }

    const unsigned char* cp = cert.cert_der.data();
    X509* leaf = d2i_X509(nullptr, &cp, static_cast<long>(cert.cert_der.size()));
    if (!leaf) {
        out_detail = "Cannot parse X.509 cert";
        return OcspStatus::Error;
    }

    // Locate issuer cert (from bundled CA chain, or download Apple WWDR G3 from cert AIA CA Issuers URL)
    X509* issuer = nullptr;
    for (const auto& ca_der : cert.ca_chain_der) {
        const unsigned char* ip = ca_der.data();
        X509* cand = d2i_X509(nullptr, &ip, static_cast<long>(ca_der.size()));
        if (cand) {
            if (X509_check_issued(cand, leaf) == X509_V_OK) {
                issuer = cand;
                break;
            }
            X509_free(cand);
        }
    }

    // If not bundled in p12, try fetching Apple WWDR issuer via AIA CA Issuers URL
    if (!issuer) {
        AUTHORITY_INFO_ACCESS* aia = static_cast<AUTHORITY_INFO_ACCESS*>(
            X509_get_ext_d2i(leaf, NID_info_access, nullptr, nullptr));
        std::string ca_url;
        if (aia) {
            for (int i = 0; i < sk_ACCESS_DESCRIPTION_num(aia); ++i) {
                ACCESS_DESCRIPTION* ad = sk_ACCESS_DESCRIPTION_value(aia, i);
                if (OBJ_obj2nid(ad->method) == NID_ad_ca_issuers && ad->location->type == GEN_URI) {
                    ca_url.assign(reinterpret_cast<const char*>(ASN1_STRING_get0_data(ad->location->d.uniformResourceIdentifier)),
                                  static_cast<size_t>(ASN1_STRING_length(ad->location->d.uniformResourceIdentifier)));
                    break;
                }
            }
            AUTHORITY_INFO_ACCESS_free(aia);
        }
        if (!ca_url.empty()) {
            std::string host, path;
            if (parse_http_url(ca_url, host, path)) {
                httplib::Client cli(host);
                cli.set_connection_timeout(5);
                cli.set_read_timeout(5);
                if (auto res = cli.Get(path); res && res->status == 200) {
                    const unsigned char* ip = reinterpret_cast<const unsigned char*>(res->body.data());
                    issuer = d2i_X509(nullptr, &ip, static_cast<long>(res->body.size()));
                }
            }
        }
    }

    if (!issuer) {
        X509_free(leaf);
        out_detail = "Issuer CA unavailable (offline or self-signed)";
        return OcspStatus::Unknown;
    }

    OCSP_REQUEST* req = OCSP_REQUEST_new();
    OCSP_CERTID* cid = OCSP_cert_to_id(EVP_sha1(), leaf, issuer);
    X509_free(leaf);
    X509_free(issuer);
    if (!cid) {
        OCSP_REQUEST_free(req);
        out_detail = "Failed to construct OCSP CertID";
        return OcspStatus::Error;
    }
    OCSP_request_add0_id(req, cid);

    int req_len = i2d_OCSP_REQUEST(req, nullptr);
    std::string req_der(static_cast<size_t>(req_len), '\0');
    unsigned char* rp = reinterpret_cast<unsigned char*>(req_der.data());
    i2d_OCSP_REQUEST(req, &rp);
    OCSP_REQUEST_free(req);

    std::string host, path;
    if (!parse_http_url(ocsp_url, host, path)) {
        out_detail = "Invalid OCSP URL: " + ocsp_url;
        return OcspStatus::Error;
    }

    httplib::Client cli(host);
    cli.set_connection_timeout(6);
    cli.set_read_timeout(6);
    auto res = cli.Post(path, req_der, "application/ocsp-request");
    if (!res || res->status != 200) {
        out_detail = "OCSP responder unreachable (" + ocsp_url + ")";
        return OcspStatus::Error;
    }

    const unsigned char* resp_p = reinterpret_cast<const unsigned char*>(res->body.data());
    OCSP_RESPONSE* resp = d2i_OCSP_RESPONSE(nullptr, &resp_p, static_cast<long>(res->body.size()));
    if (!resp) {
        out_detail = "Malformed OCSP response";
        return OcspStatus::Error;
    }

    if (OCSP_response_status(resp) != OCSP_RESPONSE_STATUS_SUCCESSFUL) {
        OCSP_RESPONSE_free(resp);
        out_detail = "OCSP responder returned non-success status";
        return OcspStatus::Error;
    }

    OCSP_BASICRESP* basic = OCSP_response_get1_basic(resp);
    OCSP_RESPONSE_free(resp);
    if (!basic) {
        out_detail = "No OCSP basic response";
        return OcspStatus::Error;
    }

    OcspStatus status = OcspStatus::Unknown;
    if (OCSP_resp_count(basic) > 0) {
        OCSP_SINGLERESP* single = OCSP_resp_get0(basic, 0);
        int reason = 0;
        ASN1_GENERALIZEDTIME* revtime = nullptr;
        int st = OCSP_single_get0_status(single, &reason, &revtime, nullptr, nullptr);
        if (st == V_OCSP_CERTSTATUS_GOOD) {
            status = OcspStatus::Good;
            out_detail = "Valid / Active (Apple OCSP Verified)";
        } else if (st == V_OCSP_CERTSTATUS_REVOKED) {
            status = OcspStatus::Revoked;
            out_detail = "REVOKED by Apple OCSP";
        } else {
            status = OcspStatus::Unknown;
            out_detail = "Unknown OCSP status";
        }
    }
    OCSP_BASICRESP_free(basic);
    return status;
}

bool Crypto::sign_cms_code_directory(const Bytes& cd_sha1_blob,
                                     const Bytes& cdhash_sha1,
                                     const Bytes& cdhash_sha256,
                                     const Bytes& cert_der,
                                     const Bytes& key_pem,
                                     const std::vector<Bytes>& ca_chain_der,
                                     Bytes& out_cms_der,
                                     std::string* err) {
    out_cms_der.clear();
    const unsigned char* cp = cert_der.data();
    X509* signer_cert = d2i_X509(nullptr, &cp, static_cast<long>(cert_der.size()));
    BIO* kbio = BIO_new_mem_buf(key_pem.data(), static_cast<int>(key_pem.size()));
    EVP_PKEY* pkey = PEM_read_bio_PrivateKey(kbio, nullptr, nullptr, nullptr);
    BIO_free(kbio);

    if (!signer_cert || !pkey) {
        if (signer_cert) X509_free(signer_cert);
        if (pkey) EVP_PKEY_free(pkey);
        if (err) *err = "Invalid signing certificate or private key";
        return false;
    }

    STACK_OF(X509)* chain = sk_X509_new_null();
    for (const auto& ca_der : ca_chain_der) {
        const unsigned char* ip = ca_der.data();
        X509* ic = d2i_X509(nullptr, &ip, static_cast<long>(ca_der.size()));
        if (ic) sk_X509_push(chain, ic);
    }

    BIO* data_bio = BIO_new_mem_buf(cd_sha1_blob.data(), static_cast<int>(cd_sha1_blob.size()));
    unsigned int flags = CMS_DETACHED | CMS_BINARY | CMS_PARTIAL | CMS_NOSMIMECAP;
    CMS_ContentInfo* cms = CMS_sign(nullptr, nullptr, chain, data_bio, flags);
    if (!cms) {
        BIO_free(data_bio);
        sk_X509_pop_free(chain, X509_free);
        X509_free(signer_cert);
        EVP_PKEY_free(pkey);
        if (err) *err = "CMS_sign init failed: " + openssl_last_error();
        return false;
    }

    CMS_SignerInfo* si = CMS_add1_signer(cms, signer_cert, pkey, EVP_sha256(), flags);
    if (!si) {
        CMS_ContentInfo_free(cms);
        BIO_free(data_bio);
        sk_X509_pop_free(chain, X509_free);
        X509_free(signer_cert);
        EVP_PKEY_free(pkey);
        if (err) *err = "CMS_add1_signer failed: " + openssl_last_error();
        return false;
    }

    // Add Apple CDHashes XML Plist attribute (OID 1.2.840.113635.100.9.1)
    {
        PlistDict d;
        PlistArray hashes;
        if (!cdhash_sha1.empty()) {
            Bytes h1(cdhash_sha1.begin(), cdhash_sha1.begin() + std::min<size_t>(20, cdhash_sha1.size()));
            hashes.push_back(PlistValue(h1));
        }
        if (!cdhash_sha256.empty()) {
            Bytes h2(cdhash_sha256.begin(), cdhash_sha256.begin() + std::min<size_t>(20, cdhash_sha256.size()));
            hashes.push_back(PlistValue(h2));
        }
        d["cdhashes"] = PlistValue(std::move(hashes));
        std::string xml = Plist::to_xml(PlistValue(std::move(d)), true);

        ASN1_OBJECT* oid1 = OBJ_txt2obj("1.2.840.113635.100.9.1", 1);
        CMS_signed_add1_attr_by_OBJ(si, oid1, V_ASN1_OCTET_STRING,
                                    xml.data(), static_cast<int>(xml.size()));
        ASN1_OBJECT_free(oid1);
    }

    // Add Apple CDHashes DER Sequence attribute (OID 1.2.840.113635.100.9.2)
    {
        Bytes cdhashes_der = build_apple_cdhashes_der(cdhash_sha1, cdhash_sha256);
        ASN1_OBJECT* oid2 = OBJ_txt2obj("1.2.840.113635.100.9.2", 1);
        X509_ATTRIBUTE* attr = X509_ATTRIBUTE_create_by_OBJ(nullptr, oid2, V_ASN1_SEQUENCE,
                                                            cdhashes_der.data(), static_cast<int>(cdhashes_der.size()));
        if (attr) {
            CMS_signed_add1_attr(si, attr);
            X509_ATTRIBUTE_free(attr);
        }
        ASN1_OBJECT_free(oid2);
    }

    // Finalize CMS signature
    if (CMS_final(cms, data_bio, nullptr, flags) != 1) {
        CMS_ContentInfo_free(cms);
        BIO_free(data_bio);
        sk_X509_pop_free(chain, X509_free);
        X509_free(signer_cert);
        EVP_PKEY_free(pkey);
        if (err) *err = "CMS_final failed: " + openssl_last_error();
        return false;
    }

    int len = i2d_CMS_ContentInfo(cms, nullptr);
    if (len > 0) {
        out_cms_der.resize(static_cast<size_t>(len));
        unsigned char* p = out_cms_der.data();
        i2d_CMS_ContentInfo(cms, &p);
    }

    CMS_ContentInfo_free(cms);
    BIO_free(data_bio);
    sk_X509_pop_free(chain, X509_free);
    X509_free(signer_cert);
    EVP_PKEY_free(pkey);
    return !out_cms_der.empty();
}

bool Crypto::generate_self_signed_tls(const std::string& common_name,
                                      const std::vector<std::string>& san_dns_or_ips,
                                      SelfSignedTlsCert& out,
                                      std::string* err) {
    EVP_PKEY_CTX* kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
    EVP_PKEY* pkey = nullptr;
    if (!kctx || EVP_PKEY_keygen_init(kctx) <= 0 ||
        EVP_PKEY_CTX_set_rsa_keygen_bits(kctx, 2048) <= 0 ||
        EVP_PKEY_keygen(kctx, &pkey) <= 0) {
        if (kctx) EVP_PKEY_CTX_free(kctx);
        if (err) *err = "Failed to generate TLS RSA key";
        return false;
    }
    EVP_PKEY_CTX_free(kctx);

    X509* x = X509_new();
    X509_set_version(x, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x), static_cast<long>(std::time(nullptr) & 0x7FFFFFFF));
    X509_gmtime_adj(X509_get_notBefore(x), -3600);
    X509_gmtime_adj(X509_get_notAfter(x), 86400L * 365L);
    X509_set_pubkey(x, pkey);

    X509_NAME* name = X509_get_subject_name(x);
    X509_NAME_add_entry_by_txt(name, "O", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("Sidelio Relay"), -1, -1, 0);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>(common_name.c_str()), -1, -1, 0);
    X509_set_issuer_name(x, name);

    if (!san_dns_or_ips.empty()) {
        std::string san_val;
        for (size_t i = 0; i < san_dns_or_ips.size(); ++i) {
            if (i > 0) san_val += ",";
            const auto& entry = san_dns_or_ips[i];
            bool is_ip = std::all_of(entry.begin(), entry.end(), [](char c) {
                return (c >= '0' && c <= '9') || c == '.' || c == ':';
            });
            san_val += (is_ip ? "IP:" : "DNS:") + entry;
        }
        X509V3_CTX v3ctx;
        X509V3_set_ctx_nodb(&v3ctx);
        X509V3_set_ctx(&v3ctx, x, x, nullptr, nullptr, 0);
        X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, &v3ctx, NID_subject_alt_name, san_val.c_str());
        if (ext) {
            X509_add_ext(x, ext, -1);
            X509_EXTENSION_free(ext);
        }
    }

    if (X509_sign(x, pkey, EVP_sha256()) <= 0) {
        X509_free(x);
        EVP_PKEY_free(pkey);
        if (err) *err = "Failed to sign TLS cert";
        return false;
    }

    BIO* cbio = BIO_new(BIO_s_mem());
    PEM_write_bio_X509(cbio, x);
    BUF_MEM* bptr = nullptr;
    BIO_get_mem_ptr(cbio, &bptr);
    out.cert_pem.assign(bptr->data, bptr->length);
    BIO_free(cbio);

    BIO* kbio = BIO_new(BIO_s_mem());
    PEM_write_bio_PrivateKey(kbio, pkey, nullptr, nullptr, 0, nullptr, nullptr);
    BIO_get_mem_ptr(kbio, &bptr);
    out.key_pem.assign(bptr->data, bptr->length);
    BIO_free(kbio);

    X509_free(x);
    EVP_PKEY_free(pkey);
    return true;
}

bool Crypto::build_der_entitlements(const std::string& entitlements_xml,
                                    Bytes& out_der,
                                    std::string* err) {
    out_der.clear();
    if (entitlements_xml.empty()) return true;
    auto parsed = Plist::parse_xml(entitlements_xml, err);
    if (!parsed || !parsed->is_dict()) {
        if (err && err->empty()) *err = "Entitlements must be a plist dictionary";
        return false;
    }
    // Apple DER entitlements format (CoreEntitlements):
    // APPLICATION 16 [0x70] { INTEGER 1 (version), SET { SEQUENCE { UTF8String key, value } ... } }
    Bytes inner = der_encode_int(1);
    Bytes dict_set = der_encode_plist_value(*parsed);
    inner.insert(inner.end(), dict_set.begin(), dict_set.end());
    out_der = der_wrap(0x70, inner);
    return true;
}

} // namespace sidelio
