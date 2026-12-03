#define OPENSSL_SUPPRESS_DEPRECATED
#define CPPHTTPLIB_OPENSSL_SUPPORT

#include "sidelio/apple_auth.hpp"
#include "sidelio/crypto.hpp"
#include "sidelio/plist.hpp"

#include "httplib.h"

#include <openssl/bn.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <thread>

namespace fs = std::filesystem;

namespace sidelio {

namespace {

// RFC 5054 2048-bit SRP-6a prime N (used by Apple GrandSlam GsService2 / corecrypto)
constexpr const char* kSrp2048NHex =
    "AC6BDB41324A9A9BF166DE5E1389582FAF72B6651987EE07FC3192943DB56050"
    "A37329CBB4A099ED8193E0757767A13DD52312AB4B03310DCD7F48A9DA04FD50"
    "E8083969EDB767B0CF6095179A163AB3661A05FBD5FAAAE82918A9962F0B93B8"
    "55F97993EC975EEAA80D740ADBF4FF747359D041D5C33EA71D281E446B14773B"
    "CA97B43A23FB801676BD207A436C6481F1D2B9078717461A5B9D32E688F87748"
    "544523B524B0D57D5EA77A2775D2ECFA032CFBDBF52FB3786160279004E57AE6"
    "AF874E7303CE53299CCC041C7BC308D82A5698F3A8D0C38271AE35F8E9DBFBB6"
    "94B5C803D89F7AE435DE236D525F54759B65E372FCD68EF20FA7111F9E4AFF73";

std::string normalize_apple_id(std::string s) {
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.pop_back();
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) ++start;
    s = s.substr(start);
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return s;
}

Bytes bn_to_padded_bytes(const BIGNUM* bn, size_t len) {
    Bytes out(len, 0);
    int n = BN_num_bytes(bn);
    if (n <= 0) return out;
    if (static_cast<size_t>(n) > len) {
        Bytes tmp(static_cast<size_t>(n));
        BN_bn2bin(bn, tmp.data());
        std::copy(tmp.end() - static_cast<ptrdiff_t>(len), tmp.end(), out.begin());
        return out;
    }
    BN_bn2bin(bn, out.data() + (len - static_cast<size_t>(n)));
    return out;
}

Bytes concat(std::initializer_list<Bytes> parts) {
    size_t total = 0;
    for (const auto& p : parts) total += p.size();
    Bytes out;
    out.reserve(total);
    for (const auto& p : parts) out.insert(out.end(), p.begin(), p.end());
    return out;
}

Bytes xor_bytes(const Bytes& a, const Bytes& b) {
    size_t n = std::min(a.size(), b.size());
    Bytes out(n);
    for (size_t i = 0; i < n; ++i) out[i] = a[i] ^ b[i];
    return out;
}

// Build complete Apple GrandSlam `cpd` (Client Provided Data) dictionary including Anisette attestation!
PlistDict build_gsa_cpd(const AnisetteData& anisette, ClientInfoMode mode) {
    auto hdrs = anisette.to_headers(mode);
    PlistDict cpd;
    cpd["bootstrap"] = PlistValue(true);
    cpd["icscrec"] = PlistValue(true);
    cpd["pbe"] = PlistValue(false);
    cpd["prkgen"] = PlistValue(true);
    cpd["svct"] = PlistValue("iCloud");
    cpd["loc"] = PlistValue(hdrs["X-Apple-Locale"]);

    cpd["X-Apple-I-Client-Time"] = PlistValue(hdrs["X-Apple-I-Client-Time"]);
    cpd["X-Apple-Locale"] = PlistValue(hdrs["X-Apple-Locale"]);
    cpd["X-Apple-I-TimeZone"] = PlistValue(hdrs["X-Apple-I-TimeZone"]);
    if (hdrs.count("X-Apple-I-MD")) cpd["X-Apple-I-MD"] = PlistValue(hdrs["X-Apple-I-MD"]);
    if (hdrs.count("X-Apple-I-MD-M")) cpd["X-Apple-I-MD-M"] = PlistValue(hdrs["X-Apple-I-MD-M"]);
    if (hdrs.count("X-Apple-I-MD-LU") && !hdrs["X-Apple-I-MD-LU"].empty()) {
        cpd["X-Apple-I-MD-LU"] = PlistValue(hdrs["X-Apple-I-MD-LU"]);
    } else {
        std::string dev = hdrs["X-Mme-Device-Id"];
        Bytes lu_hash = Crypto::sha256(reinterpret_cast<const uint8_t*>(dev.data()), dev.size());
        cpd["X-Apple-I-MD-LU"] = PlistValue(Crypto::to_hex(lu_hash, true));
    }
    int64_t rinfo_num = 17106176;
    try {
        if (hdrs.count("X-Apple-I-MD-RINFO") && !hdrs["X-Apple-I-MD-RINFO"].empty()) {
            rinfo_num = std::stoll(hdrs["X-Apple-I-MD-RINFO"]);
        }
    } catch (...) {}
    cpd["X-Apple-I-MD-RINFO"] = PlistValue(rinfo_num);
    cpd["X-Apple-I-SRL-NO"] = PlistValue(hdrs["X-Apple-I-SRL-NO"]);
    cpd["X-Mme-Device-Id"] = PlistValue(hdrs["X-Mme-Device-Id"]);
    return cpd;
}

std::optional<PlistValue> gsa_post_plist(const PlistValue& body_plist,
                                         const AnisetteData& anisette,
                                         ClientInfoMode mode,
                                         int* out_http_status,
                                         std::string* err) {
    if (out_http_status) *out_http_status = 0;

    // Fresh HTTP/1.1 connection with Connection: close (avoids late-2026 GSA HTTP 503 on keep-alive reuse!)
    httplib::Client cli("https://gsa.apple.com");
    cli.set_connection_timeout(15);
    cli.set_read_timeout(30);
    cli.enable_server_certificate_verification(false);

    httplib::Headers hdrs;
    for (const auto& [k, v] : anisette.to_headers(mode)) {
        hdrs.emplace(k, v);
    }
    hdrs.emplace("Content-Type", "text/x-xml-plist");
    hdrs.emplace("Accept", "*/*");
    hdrs.emplace("Accept-Language", "en-us");
    hdrs.emplace("User-Agent", anisette.effective_user_agent(mode));
    hdrs.emplace("X-MMe-Country", "US");
    hdrs.emplace("Connection", "close");

    std::string xml = Plist::to_xml(body_plist, true);
    auto res = cli.Post("/grandslam/GsService2", hdrs, xml, "text/x-xml-plist");
    if (!res) {
        if (err) *err = "Network error contacting Apple GrandSlam (gsa.apple.com)";
        return std::nullopt;
    }
    if (out_http_status) *out_http_status = res->status;
    if (res->status != 200 && res->body.find("<plist") == std::string::npos) {
        if (err) *err = "Apple GSA returned HTTP " + std::to_string(res->status);
        return std::nullopt;
    }
    return Plist::parse_xml(res->body, err);
}

httplib::Headers make_2fa_headers(const AppleAuthSession& session) {
    httplib::Headers hdrs;
    for (const auto& [k, v] : session.anisette.to_headers(session.client_mode)) {
        hdrs.emplace(k, v);
    }
    std::string auth_pair = session.adsid + ":" + session.identity_token;
    hdrs.emplace("X-Apple-Identity-Token",
                 Plist::base64_encode(reinterpret_cast<const uint8_t*>(auth_pair.data()), auth_pair.size()));
    hdrs.emplace("Content-Type", "text/x-xml-plist");
    hdrs.emplace("Accept", "text/x-xml-plist");
    hdrs.emplace("Accept-Language", "en-us");
    hdrs.emplace("User-Agent", "Xcode");
    hdrs.emplace("X-Apple-App-Info", "com.apple.gs.xcode.auth");
    hdrs.emplace("X-Xcode-Version", "15.4 (15F31d)");
    hdrs.emplace("Connection", "close");
    return hdrs;
}

std::optional<PlistValue> dev_portal_post(const AppleAuthSession& session,
                                          const std::string& action,
                                          PlistDict params,
                                          std::string* err) {
    httplib::Client cli("https://developerservices2.apple.com");
    cli.set_connection_timeout(15);
    cli.set_read_timeout(20);
    cli.enable_server_certificate_verification(false);

    params["clientId"] = PlistValue("XABBG36SBA");
    params["myacinfo"] = PlistValue(session.gs_token);
    params["protocolVersion"] = PlistValue("QH65B2");
    params["requestId"] = PlistValue(Crypto::random_uuid_upper());
    params["userLocale"] = PlistValue(PlistArray{PlistValue("en_US")});

    httplib::Headers hdrs;
    for (const auto& [k, v] : session.anisette.to_headers(session.client_mode)) {
        hdrs.emplace(k, v);
    }
    hdrs.emplace("Content-Type", "text/x-xml-plist");
    hdrs.emplace("Accept", "text/x-xml-plist");
    hdrs.emplace("User-Agent", "Xcode");
    hdrs.emplace("X-Xcode-Version", "15.4 (15F31d)");
    hdrs.emplace("Connection", "close");
    if (!session.adsid.empty() && !session.gs_token.empty()) {
        hdrs.emplace("X-Apple-GS-Token", session.gs_token);
        hdrs.emplace("X-Apple-I-Identity-Id", session.adsid);
    }

    std::string xml = Plist::to_xml(PlistValue(std::move(params)), true);
    std::string path = "/services/QH65B2/" + action + "?clientId=XABBG36SBA";
    auto res = cli.Post(path, hdrs, xml, "text/x-xml-plist");
    if (!res) {
        if (err) *err = "Network error contacting Apple Developer Portal (" + action + ")";
        return std::nullopt;
    }
    auto parsed = Plist::parse_xml(res->body, err);
    if (!parsed || !parsed->is_dict()) {
        if (err && err->empty()) *err = "Unexpected response from Apple Developer Portal (HTTP " + std::to_string(res->status) + ")";
        return std::nullopt;
    }
    if (auto* rc = parsed->get("resultCode")) {
        int64_t code = rc->as_int(0);
        if (code != 0) {
            std::string msg = parsed->get("userString") ? parsed->get("userString")->as_string()
                            : (parsed->get("resultString") ? parsed->get("resultString")->as_string() : "Apple API error");
            if (err) *err = "Apple Developer API error (" + std::to_string(code) + "): " + msg;
            return std::nullopt;
        }
    }
    return parsed;
}

AuthStatus login_with_anisette(const std::string& apple_id_lower,
                               const std::string& password,
                               const AnisetteData& anisette,
                               const std::string& anisette_server,
                               ClientInfoMode client_mode,
                               const TwoFactorCallback& two_factor_cb,
                               bool allow_2fa,
                               AppleAuthSession& out_session,
                               const LogCallback& log,
                               std::string* err) {
    out_session = AppleAuthSession{};
    out_session.apple_id = apple_id_lower;
    out_session.client_mode = client_mode;
    out_session.anisette = anisette;
    out_session.anisette_server = anisette_server;

    // Generate ephemeral private key a (256-bit) and public key A = g^a mod N (256 bytes)
    BN_CTX* ctx = BN_CTX_new();
    BIGNUM* N = nullptr;
    BN_hex2bn(&N, kSrp2048NHex);
    BIGNUM* g = BN_new();
    BN_set_word(g, 2);
    Bytes a_bytes = Crypto::random_bytes(32);
    BIGNUM* a = BN_bin2bn(a_bytes.data(), static_cast<int>(a_bytes.size()), nullptr);
    BIGNUM* A = BN_new();
    BN_mod_exp(A, g, a, N, ctx);
    Bytes A_bytes = bn_to_padded_bytes(A, 256);
    BN_free(A);
    BN_free(a);
    BN_free(g);
    BN_free(N);
    BN_CTX_free(ctx);

    PlistDict cpd = build_gsa_cpd(anisette, client_mode);

    // Phase 1: SRP init (o=init)
    PlistDict req_init;
    req_init["A2k"] = PlistValue(A_bytes);
    req_init["cpd"] = PlistValue(cpd);
    req_init["o"] = PlistValue("init");
    req_init["ps"] = PlistValue(PlistArray{PlistValue("s2k"), PlistValue("s2k_fo")});
    req_init["u"] = PlistValue(apple_id_lower);

    PlistDict header;
    header["Version"] = PlistValue("1.0.1");
    PlistDict env1;
    env1["Header"] = PlistValue(header);
    env1["Request"] = PlistValue(req_init);

    if (log) log(LogLevel::Info, "Authenticating via Apple GrandSlam SRP-6a (Phase 1)...");
    int http1 = 0;
    auto resp1 = gsa_post_plist(PlistValue(env1), anisette, client_mode, &http1, err);
    if (!resp1) {
        return (http1 == 502 || http1 == 503 || http1 == 504) ? AuthStatus::AnisetteRejected : AuthStatus::NetworkError;
    }

    const PlistValue* rdict1 = resp1->get("Response");
    if (!rdict1) {
        if (err) *err = "Missing Response dictionary from GSA init";
        return AuthStatus::Error;
    }
    if (auto* st = rdict1->get("Status")) {
        int64_t ec = st->get("ec") ? st->get("ec")->as_int(0) : 0;
        if (ec != 0) {
            std::string em = st->get("em") ? st->get("em")->as_string() : "GSA init error";
            if (err) *err = "Apple GSA (" + std::to_string(ec) + "): " + em;
            if (ec == -80045 || ec == -36607) return AuthStatus::AnisetteRejected;
            return AuthStatus::InvalidCredentials;
        }
    }

    const Bytes B_bytes = rdict1->get("B") ? rdict1->get("B")->as_bytes() : Bytes{};
    const Bytes salt = rdict1->get("s") ? rdict1->get("s")->as_bytes() : Bytes{};
    int iterations = static_cast<int>(rdict1->get("i") ? rdict1->get("i")->as_int(20000) : 20000);
    std::string sp = rdict1->get("sp") ? rdict1->get("sp")->as_string() : "s2k";
    out_session.c_cookie = rdict1->get("c") ? rdict1->get("c")->as_string() : "";

    if (B_bytes.empty() || salt.empty()) {
        if (err) *err = "GSA init response missing SRP challenge B or salt";
        return AuthStatus::Error;
    }

    // Compute Apple corecrypto SRP-6a proof (NoUsernameInX + 256-byte padded g, A, B, S!)
    SrpClientProof proof;
    if (!AppleAuthClient::srp_compute_client_proof(
            apple_id_lower, password, a_bytes, salt, iterations, sp == "s2k_fo", B_bytes, proof, err)) {
        return AuthStatus::Error;
    }

    // Phase 2: SRP complete (o=complete)
    PlistDict req_comp;
    req_comp["M1"] = PlistValue(proof.M1);
    req_comp["c"] = PlistValue(out_session.c_cookie);
    req_comp["cpd"] = PlistValue(cpd);
    req_comp["o"] = PlistValue("complete");
    req_comp["u"] = PlistValue(apple_id_lower);

    PlistDict env2;
    env2["Header"] = PlistValue(header);
    env2["Request"] = PlistValue(req_comp);

    if (log) log(LogLevel::Info, "Verifying SRP-6a proof with Apple (Phase 2)...");
    int http2 = 0;
    auto resp2 = gsa_post_plist(PlistValue(env2), anisette, client_mode, &http2, err);
    if (!resp2) {
        return (http2 == 502 || http2 == 503 || http2 == 504) ? AuthStatus::AnisetteRejected : AuthStatus::NetworkError;
    }

    const PlistValue* rdict2 = resp2->get("Response");
    if (!rdict2) {
        if (err) *err = "Missing Response dictionary from GSA complete";
        return AuthStatus::Error;
    }

    const PlistValue* st2 = rdict2->get("Status");
    int64_t ec2 = (st2 && st2->get("ec")) ? st2->get("ec")->as_int(0) : 0;
    int64_t hsc2 = (st2 && st2->get("hsc")) ? st2->get("hsc")->as_int(200) : 200;
    std::string au = (st2 && st2->get("au")) ? st2->get("au")->as_string() : "";
    if (ec2 != 0 && au.empty()) {
        std::string em = (st2 && st2->get("em")) ? st2->get("em")->as_string() : "Invalid Apple ID or password";
        if (err) *err = "Apple ID Login failed (" + std::to_string(ec2) + "): " + em;
        if (ec2 == -80045 || ec2 == -36607) return AuthStatus::AnisetteRejected;
        return AuthStatus::InvalidCredentials;
    }

    // Verify server SRP proof M2
    if (auto* m2_val = rdict2->get("M2")) {
        const Bytes& server_m2 = m2_val->as_bytes();
        if (!server_m2.empty() && server_m2 != proof.expected_M2) {
            if (err) *err = "Apple SRP server verification proof (M2) mismatch";
            return AuthStatus::Error;
        }
    }

    // Decrypt SPD (Server Protected Data) using HMAC-derived AES-256-CBC key & IV
    if (auto* spd_val = rdict2->get("spd")) {
        const Bytes& spd_enc = spd_val->as_bytes();
        std::string key_label = "extra data key:";
        std::string iv_label = "extra data iv:";
        Bytes spd_key = Crypto::hmac_sha256(proof.K, Bytes(key_label.begin(), key_label.end()));
        Bytes spd_iv_full = Crypto::hmac_sha256(proof.K, Bytes(iv_label.begin(), iv_label.end()));
        Bytes spd_iv(spd_iv_full.begin(), spd_iv_full.begin() + 16);

        bool dec_ok = false;
        Bytes spd_plain = Crypto::aes256_cbc_decrypt(spd_key, spd_iv, spd_enc, &dec_ok);
        if (!dec_ok) {
            if (err) *err = "Failed to decrypt Apple SPD response payload";
            return AuthStatus::Error;
        }
        if (auto spd_plist = Plist::parse(spd_plain)) {
            if (auto* v = spd_plist->get("adsid")) out_session.adsid = v->as_string();
            if (auto* v = spd_plist->get("GsIdmsToken")) out_session.identity_token = v->as_string();
            if (auto* v = spd_plist->get("sk")) {
                out_session.sk_raw = v->as_bytes();
                out_session.sk = Crypto::to_hex(out_session.sk_raw);
            }
            if (auto* v = spd_plist->get("c")) {
                if (v->is_bytes()) {
                    out_session.spd_c = v->as_bytes();
                } else if (v->is_string()) {
                    const std::string& cs = v->as_string();
                    out_session.spd_c.assign(cs.begin(), cs.end());
                    out_session.c_cookie = cs;
                }
            }
            if (auto* v = spd_plist->get("dsid")) out_session.dsid = v->as_string();
        }
    }

    // Handle 2FA Trusted Device / SMS challenge if required (hsc == 409)
    bool needs_2fa = (au == "trustedDeviceSecondaryAuth" || au == "secondaryAuth") ||
                     (hsc2 == 409 && au != "repair" && (out_session.sk_raw.empty() || out_session.spd_c.empty()));
    if (needs_2fa) {
        bool use_sms = (au == "secondaryAuth");
        if (log) log(LogLevel::Warning, "Apple Two-Factor Authentication (2FA) required.");
        if (!allow_2fa || !two_factor_cb) {
            if (err) *err = "Two-Factor Authentication (2FA) code required";
            return AuthStatus::Needs2FA;
        }
        // Trigger Apple's 6-digit popup on trusted devices BEFORE prompting the user!
        if (log) log(LogLevel::Info, "Requesting 6-digit 2FA verification code on your Apple devices...");
        AppleAuthClient::request_2fa_code(out_session, use_sms, nullptr);

        std::string raw_code = two_factor_cb("Enter the 6-digit Apple ID verification code shown on your device");
        std::string clean_code;
        for (char ch : raw_code) {
            if (ch >= '0' && ch <= '9') clean_code.push_back(ch);
        }
        if (clean_code.empty()) {
            if (err) *err = "2FA verification cancelled";
            return AuthStatus::Needs2FA;
        }
        if (!AppleAuthClient::submit_2fa_code(out_session, clean_code, use_sms, err)) {
            return AuthStatus::InvalidCredentials;
        }
        // Re-authenticate once after 2FA so Apple returns the full authenticated spd (with sk & binary c)!
        if (log) log(LogLevel::Info, "2FA accepted! Completing GrandSlam authentication...");
        return login_with_anisette(apple_id_lower, password, anisette, anisette_server,
                                   client_mode, nullptr, false, out_session, log, err);
    }

    // Phase 3: Mint Xcode Developer Portal GS Token (com.apple.gs.xcode.auth)
    if (!out_session.identity_token.empty() && !out_session.adsid.empty() &&
        !out_session.sk_raw.empty() && !out_session.spd_c.empty()) {
        std::string app_name = "com.apple.gs.xcode.auth";
        std::string chk_msg = "apptokens" + out_session.adsid + app_name;
        Bytes checksum = Crypto::hmac_sha256(out_session.sk_raw, Bytes(chk_msg.begin(), chk_msg.end()));

        PlistDict req_tok;
        req_tok["app"] = PlistValue(PlistArray{PlistValue(app_name)});
        req_tok["c"] = PlistValue(out_session.spd_c); // binary <data> cookie from spd!
        req_tok["checksum"] = PlistValue(checksum);
        req_tok["cpd"] = PlistValue(cpd);
        req_tok["o"] = PlistValue("apptokens");
        req_tok["t"] = PlistValue(out_session.identity_token);
        req_tok["u"] = PlistValue(out_session.adsid);

        PlistDict env3;
        env3["Header"] = PlistValue(header);
        env3["Request"] = PlistValue(req_tok);

        if (log) log(LogLevel::Info, "Requesting Xcode Developer token (apptokens)...");
        std::optional<PlistValue> resp3;
        int http3 = 0;
        std::string tok_err;
        for (int attempt = 0; attempt < 3; ++attempt) {
            if (attempt > 0) {
                int delay_s = attempt * 2;
                if (log) log(LogLevel::Warning, "Apple GSA apptokens HTTP " + std::to_string(http3) + ", retrying in " + std::to_string(delay_s) + "s...");
                std::this_thread::sleep_for(std::chrono::seconds(delay_s));
            }
            tok_err.clear();
            resp3 = gsa_post_plist(PlistValue(env3), anisette, client_mode, &http3, &tok_err);
            if (resp3) break;
            if (http3 != 502 && http3 != 503 && http3 != 504) break;
        }

        if (resp3) {
            if (auto* r3 = resp3->get("Response")) {
                if (auto* et = r3->get("et")) {
                    Bytes plain_et;
                    if (AppleAuthClient::decrypt_gsa_et_gcm(out_session.sk_raw, et->as_bytes(), plain_et, &tok_err)) {
                        if (auto et_plist = Plist::parse(plain_et)) {
                            if (auto* t_dict = et_plist->get("t")) {
                                if (auto* app_dict = t_dict->get(app_name)) {
                                    if (auto* tok_v = app_dict->get("token")) {
                                        out_session.gs_token = tok_v->as_string();
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        if (out_session.gs_token.empty()) {
            // Fallback to GsIdmsToken if apptokens endpoint transiently failed
            out_session.gs_token = out_session.identity_token;
        }
    } else if (!out_session.identity_token.empty()) {
        out_session.gs_token = out_session.identity_token;
    }

    if (out_session.adsid.empty() || out_session.gs_token.empty()) {
        if (err) *err = "Apple login response missing adsid / token";
        return AuthStatus::Error;
    }

    if (log) log(LogLevel::Success, "Signed in to Apple ID: " + apple_id_lower);
    return AuthStatus::Success;
}

} // namespace

Bytes AppleAuthClient::srp_password_digest(const std::string& password,
                                           const Bytes& salt,
                                           int iterations,
                                           bool legacy_s2k_fo) {
    Bytes pw_hash = Crypto::sha256(reinterpret_cast<const uint8_t*>(password.data()), password.size());
    if (legacy_s2k_fo) {
        std::string hex = Crypto::to_hex(pw_hash, false);
        pw_hash.assign(hex.begin(), hex.end());
    }
    return Crypto::pbkdf2_hmac_sha256(pw_hash, salt, iterations, 32);
}

bool AppleAuthClient::srp_compute_client_proof(const std::string& apple_id,
                                               const std::string& password,
                                               const Bytes& a_secret,
                                               const Bytes& salt,
                                               int iterations,
                                               bool legacy_s2k_fo,
                                               const Bytes& B_server,
                                               SrpClientProof& out_proof,
                                               std::string* err) {
    out_proof = SrpClientProof{};
    if (a_secret.empty() || salt.empty() || B_server.empty() || iterations <= 0) {
        if (err) *err = "Invalid SRP-6a challenge inputs";
        return false;
    }

    std::string u_lower = normalize_apple_id(apple_id);

    BN_CTX* ctx = BN_CTX_new();
    BIGNUM* N = nullptr;
    BN_hex2bn(&N, kSrp2048NHex);
    BIGNUM* g = BN_new();
    BN_set_word(g, 2);
    BIGNUM* a = BN_bin2bn(a_secret.data(), static_cast<int>(a_secret.size()), nullptr);
    BIGNUM* A = BN_new();
    BN_mod_exp(A, g, a, N, ctx);
    Bytes A_pad = bn_to_padded_bytes(A, 256);

    BIGNUM* B = BN_bin2bn(B_server.data(), static_cast<int>(B_server.size()), nullptr);
    BIGNUM* B_mod = BN_new();
    BN_mod(B_mod, B, N, ctx);

    auto cleanup = [&](BIGNUM* k, BIGNUM* u, BIGNUM* x, BIGNUM* S) {
        if (k) BN_free(k);
        if (u) BN_free(u);
        if (x) BN_free(x);
        if (S) BN_free(S);
        BN_free(B_mod);
        BN_free(B);
        BN_free(A);
        BN_free(a);
        BN_free(g);
        BN_free(N);
        BN_CTX_free(ctx);
    };

    if (BN_is_zero(B_mod)) {
        cleanup(nullptr, nullptr, nullptr, nullptr);
        if (err) *err = "SRP-6a safety check failed: server B mod N == 0";
        return false;
    }

    // Apple corecrypto CCSRP_OPTION_SRP6a_HASH: ALL group integers (N, g, A, B, S) are 256-byte zero-padded!
    Bytes N_pad = bn_to_padded_bytes(N, 256);
    Bytes g_pad = bn_to_padded_bytes(g, 256);
    Bytes B_pad = bn_to_padded_bytes(B, 256);

    Bytes k_hash = Crypto::sha256(concat({N_pad, g_pad}));
    BIGNUM* k = BN_bin2bn(k_hash.data(), static_cast<int>(k_hash.size()), nullptr);

    Bytes u_hash = Crypto::sha256(concat({A_pad, B_pad}));
    BIGNUM* u = BN_bin2bn(u_hash.data(), static_cast<int>(u_hash.size()), nullptr);
    if (BN_is_zero(u)) {
        cleanup(k, u, nullptr, nullptr);
        if (err) *err = "SRP-6a safety check failed: scrambling parameter u == 0";
        return false;
    }

    // CRITICAL APPLE GRANDSLAM QUIRK (`ccsrp_client_set_noUsernameInX(true)`):
    // x = SHA256(salt || SHA256(":" || pbkdf2_pw))  — EMPTY username before ":"!
    Bytes pw_derived = srp_password_digest(password, salt, iterations, legacy_s2k_fo);
    Bytes colon_pw;
    colon_pw.reserve(1 + pw_derived.size());
    colon_pw.push_back(':');
    colon_pw.insert(colon_pw.end(), pw_derived.begin(), pw_derived.end());
    Bytes x_hash = Crypto::sha256(concat({salt, Crypto::sha256(colon_pw)}));
    BIGNUM* x = BN_bin2bn(x_hash.data(), static_cast<int>(x_hash.size()), nullptr);

    // S = (B - k * g^x mod N)^(a + u * x) mod N
    BIGNUM* gx = BN_new();
    BIGNUM* kgx = BN_new();
    BIGNUM* base = BN_new();
    BIGNUM* ux = BN_new();
    BIGNUM* exp = BN_new();
    BIGNUM* S = BN_new();

    BN_mod_exp(gx, g, x, N, ctx);
    BN_mod_mul(kgx, k, gx, N, ctx);
    BN_mod_sub(base, B, kgx, N, ctx);
    BN_mul(ux, u, x, ctx);
    BN_add(exp, a, ux);
    BN_mod_exp(S, base, exp, N, ctx);

    BN_free(gx);
    BN_free(kgx);
    BN_free(base);
    BN_free(ux);
    BN_free(exp);

    // K = SHA256(pad256(S))
    Bytes S_pad = bn_to_padded_bytes(S, 256);
    Bytes K_bytes = Crypto::sha256(S_pad);

    // H(N) XOR H(pad256(g)) — matches Apple corecrypto ccsrp_generate_M_ws (skip_leading_zeroes = false)
    Bytes H_N_xor_H_g = xor_bytes(Crypto::sha256(N_pad), Crypto::sha256(g_pad));
    Bytes H_I = Crypto::sha256(reinterpret_cast<const uint8_t*>(u_lower.data()), u_lower.size());

    // M1 = SHA256((H(N) XOR H(pad256(g))) || H(I) || salt || pad256(A) || pad256(B) || K)
    Bytes M1 = Crypto::sha256(concat({H_N_xor_H_g, H_I, salt, A_pad, B_pad, K_bytes}));

    // expected M2 = SHA256(pad256(A) || M1 || K)
    Bytes expected_M2 = Crypto::sha256(concat({A_pad, M1, K_bytes}));

    cleanup(k, u, x, S);

    out_proof.A = std::move(A_pad);
    out_proof.K = std::move(K_bytes);
    out_proof.M1 = std::move(M1);
    out_proof.expected_M2 = std::move(expected_M2);
    return true;
}

bool AppleAuthClient::decrypt_gsa_et_gcm(const Bytes& sk_raw,
                                         const Bytes& encrypted_token,
                                         Bytes& out_plaintext,
                                         std::string* err) {
    out_plaintext.clear();
    if (sk_raw.size() != 32) {
        if (err) *err = "Invalid GSA session key length for apptokens decryption";
        return false;
    }
    if (encrypted_token.size() < 35) {
        if (err) *err = "Encrypted GSA apptokens payload too short";
        return false;
    }
    if (encrypted_token[0] != 'X' || encrypted_token[1] != 'Y' || encrypted_token[2] != 'Z') {
        if (err) *err = "Unexpected GSA apptokens header magic (expected XYZ)";
        return false;
    }
    Bytes aad(encrypted_token.begin(), encrypted_token.begin() + 3);
    Bytes iv(encrypted_token.begin() + 3, encrypted_token.begin() + 19);
    Bytes ct(encrypted_token.begin() + 19, encrypted_token.end() - 16);
    Bytes tag(encrypted_token.end() - 16, encrypted_token.end());

    bool ok = false;
    out_plaintext = Crypto::aes256_gcm_decrypt(sk_raw, iv, aad, ct, tag, &ok);
    if (!ok) {
        if (err) *err = "AES-256-GCM authentication failed decrypting Apple apptokens";
        return false;
    }
    return true;
}

AuthStatus AppleAuthClient::login(const std::string& apple_id,
                                  const std::string& password,
                                  const std::vector<std::string>& anisette_servers,
                                  ClientInfoMode client_mode,
                                  const TwoFactorCallback& two_factor_cb,
                                  AppleAuthSession& out_session,
                                  const LogCallback& log,
                                  std::string* err) {
    out_session = AppleAuthSession{};
    std::string apple_id_lower = normalize_apple_id(apple_id);
    if (apple_id_lower.empty() || password.empty()) {
        if (err) *err = "Apple ID and password are required";
        return AuthStatus::InvalidCredentials;
    }

    // Build deduplicated server list with built-in resilient failover
    std::vector<std::string> servers;
    auto push_unique = [&](const std::string& u) {
        if (!u.empty() && std::find(servers.begin(), servers.end(), u) == servers.end()) {
            servers.push_back(u);
        }
    };
    for (const auto& s : anisette_servers) push_unique(s);
    for (const auto& s : AnisetteClient::default_servers()) push_unique(s);

    std::string last_err;
    AuthStatus last_status = AuthStatus::NetworkError;

    for (const auto& srv : servers) {
        if (log) log(LogLevel::Info, "Fetching Anisette v3 headers from " + srv + "...");
        AnisetteData ani;
        std::string ani_err;
        if (!AnisetteClient::fetch(srv, ani, &ani_err)) {
            if (log) log(LogLevel::Warning, "Anisette server unavailable (" + srv + "): " + ani_err);
            last_err = ani_err;
            last_status = AuthStatus::NetworkError;
            continue;
        }
        if (log) log(LogLevel::Info, "Using Anisette server: " + srv);

        std::string cur_err;
        AuthStatus st = login_with_anisette(apple_id_lower, password, ani, srv,
                                            client_mode, two_factor_cb, true,
                                            out_session, log, &cur_err);
        if (st == AuthStatus::Success) {
            return AuthStatus::Success;
        }
        last_err = cur_err;
        last_status = st;

        // Fail over to the next Anisette server ONLY if Apple rejected the Anisette server (-80045 / 503).
        // NEVER retry on InvalidCredentials (-22406 / -20209) or Needs2FA to protect the user's account!
        if (st == AuthStatus::AnisetteRejected) {
            if (log) log(LogLevel::Warning, "Server rejected by Apple GSA (" + cur_err + "), trying next Anisette server...");
            continue;
        }
        if (err) *err = cur_err;
        return st;
    }

    if (err) *err = last_err.empty() ? "All Anisette servers unreachable or rejected by Apple" : last_err;
    return last_status;
}

bool AppleAuthClient::request_2fa_code(const AppleAuthSession& session,
                                       bool use_sms,
                                       std::string* err) {
    httplib::Client cli("https://gsa.apple.com");
    cli.set_connection_timeout(12);
    cli.set_read_timeout(15);
    cli.enable_server_certificate_verification(false);

    httplib::Headers hdrs = make_2fa_headers(session);
    std::string endpoint = use_sms ? "/auth/verify/phone" : "/auth/verify/trusteddevice";
    auto res = cli.Get(endpoint, hdrs);
    if (!res || (res->status != 200 && res->status != 204)) {
        if (err) *err = "Failed to request 2FA code from Apple (HTTP " +
                        std::to_string(res ? res->status : 0) + ")";
        return false;
    }
    return true;
}

bool AppleAuthClient::submit_2fa_code(AppleAuthSession& session,
                                      const std::string& code,
                                      bool use_sms,
                                      std::string* err) {
    httplib::Client cli("https://gsa.apple.com");
    cli.set_connection_timeout(12);
    cli.set_read_timeout(15);
    cli.enable_server_certificate_verification(false);

    httplib::Headers hdrs = make_2fa_headers(session);
    if (use_sms) {
        std::string json_body = "{\"securityCode\":{\"code\":\"" + code + "\"},\"phoneNumber\":{\"id\":1},\"mode\":\"sms\"}";
        auto res = cli.Post("/auth/verify/phone/securitycode", hdrs, json_body, "application/json");
        if (!res || (res->status != 200 && res->status != 204)) {
            if (err) *err = "SMS 2FA code rejected by Apple (HTTP " +
                            std::to_string(res ? res->status : 0) + ")";
            return false;
        }
        return true;
    }

    // Trusted Device 2FA validation endpoint (matches AltSign & Dadoum/Sideloader!)
    hdrs.emplace("security-code", code);
    auto res = cli.Get("/grandslam/GsService2/validate", hdrs);
    if (!res) {
        if (err) *err = "Network error validating 2FA code with Apple";
        return false;
    }
    if (auto parsed = Plist::parse_xml(res->body, nullptr); parsed && parsed->is_dict()) {
        int64_t ec = parsed->get("ec") ? parsed->get("ec")->as_int(0) : 0;
        if (ec != 0) {
            std::string em = parsed->get("em") ? parsed->get("em")->as_string() : "Invalid 2FA verification code";
            if (err) *err = "Apple 2FA error (" + std::to_string(ec) + "): " + em;
            return false;
        }
        return true;
    }
    if (res->status != 200 && res->status != 204) {
        if (err) *err = "2FA code verification rejected by Apple (HTTP " + std::to_string(res->status) + ")";
        return false;
    }
    return true;
}

bool AppleAuthClient::list_teams(const AppleAuthSession& session,
                                 std::vector<AppleTeam>& out_teams,
                                 std::string* err) {
    out_teams.clear();
    auto resp = dev_portal_post(session, "listTeams.action", {}, err);
    if (!resp) return false;
    if (auto* teams = resp->get("teams")) {
        for (const auto& t : teams->as_array()) {
            AppleTeam at;
            if (auto* v = t.get("teamId")) at.team_id = v->as_string();
            if (auto* v = t.get("name")) at.name = v->as_string();
            if (auto* v = t.get("type")) at.type = v->as_string();
            if (auto* v = t.get("status")) at.status = v->as_string();
            at.is_free = (at.type == "Individual");
            if (!at.team_id.empty()) out_teams.push_back(std::move(at));
        }
    }
    return !out_teams.empty();
}

bool AppleAuthClient::list_devices(const AppleAuthSession& session,
                                   const std::string& team_id,
                                   std::vector<AppleDeviceRecord>& out_devices,
                                   std::string* err) {
    out_devices.clear();
    PlistDict p;
    p["teamId"] = PlistValue(team_id);
    auto resp = dev_portal_post(session, "ios/listDevices.action", std::move(p), err);
    if (!resp) return false;
    if (auto* devs = resp->get("devices")) {
        for (const auto& d : devs->as_array()) {
            AppleDeviceRecord rec;
            if (auto* v = d.get("deviceId")) rec.device_id = v->as_string();
            if (auto* v = d.get("name")) rec.name = v->as_string();
            if (auto* v = d.get("deviceNumber")) rec.udid = v->as_string();
            if (auto* v = d.get("status")) rec.status = v->as_string();
            out_devices.push_back(std::move(rec));
        }
    }
    return true;
}

bool AppleAuthClient::add_device(const AppleAuthSession& session,
                                 const std::string& team_id,
                                 const std::string& device_name,
                                 const std::string& udid,
                                 AppleDeviceRecord& out_device,
                                 std::string* err) {
    PlistDict p;
    p["teamId"] = PlistValue(team_id);
    p["deviceNumber"] = PlistValue(udid);
    p["name"] = PlistValue(device_name.empty() ? "Sidelio Device" : device_name);
    auto resp = dev_portal_post(session, "ios/addDevice.action", std::move(p), err);
    if (!resp) return false;
    if (auto* d = resp->get("device")) {
        if (auto* v = d->get("deviceId")) out_device.device_id = v->as_string();
        if (auto* v = d->get("name")) out_device.name = v->as_string();
        if (auto* v = d->get("deviceNumber")) out_device.udid = v->as_string();
    }
    return true;
}

bool AppleAuthClient::list_dev_certs(const AppleAuthSession& session,
                                     const std::string& team_id,
                                     std::vector<AppleDevCert>& out_certs,
                                     std::string* err) {
    out_certs.clear();
    PlistDict p;
    p["teamId"] = PlistValue(team_id);
    auto resp = dev_portal_post(session, "ios/listAllDevelopmentCerts.action", std::move(p), err);
    if (!resp) return false;
    if (auto* certs = resp->get("certificates")) {
        for (const auto& c : certs->as_array()) {
            AppleDevCert dc;
            if (auto* v = c.get("certificateId")) dc.cert_id = v->as_string();
            if (auto* v = c.get("name")) dc.name = v->as_string();
            if (auto* v = c.get("serialNumber")) dc.serial_number = v->as_string();
            if (auto* v = c.get("machineName")) dc.machine_name = v->as_string();
            if (auto* v = c.get("certContent")) dc.cert_content_der = v->as_bytes();
            out_certs.push_back(std::move(dc));
        }
    }
    return true;
}

bool AppleAuthClient::submit_dev_csr(const AppleAuthSession& session,
                                     const std::string& team_id,
                                     const std::string& csr_pem,
                                     const std::string& machine_name,
                                     AppleDevCert& out_cert,
                                     std::string* err) {
    PlistDict p;
    p["teamId"] = PlistValue(team_id);
    p["csrContent"] = PlistValue(csr_pem);
    p["machineId"] = PlistValue(Crypto::random_uuid_upper());
    p["machineName"] = PlistValue(machine_name.empty() ? "Sidelio" : machine_name);
    auto resp = dev_portal_post(session, "ios/submitDevelopmentCSR.action", std::move(p), err);
    if (!resp) return false;
    if (auto* c = resp->get("certRequest")) {
        if (auto* v = c->get("certificateId")) out_cert.cert_id = v->as_string();
        if (auto* v = c->get("serialNum")) out_cert.serial_number = v->as_string();
        if (auto* v = c->get("certContent")) out_cert.cert_content_der = v->as_bytes();
    }
    return true;
}

bool AppleAuthClient::revoke_dev_cert(const AppleAuthSession& session,
                                      const std::string& team_id,
                                      const std::string& serial_number,
                                      std::string* err) {
    PlistDict p;
    p["teamId"] = PlistValue(team_id);
    p["serialNumber"] = PlistValue(serial_number);
    return dev_portal_post(session, "ios/revokeDevelopmentCert.action", std::move(p), err).has_value();
}

bool AppleAuthClient::list_app_ids(const AppleAuthSession& session,
                                   const std::string& team_id,
                                   std::vector<AppleAppIdRecord>& out_app_ids,
                                   std::string* err) {
    out_app_ids.clear();
    PlistDict p;
    p["teamId"] = PlistValue(team_id);
    auto resp = dev_portal_post(session, "ios/listAppIds.action", std::move(p), err);
    if (!resp) return false;
    if (auto* ids = resp->get("appIds")) {
        for (const auto& item : ids->as_array()) {
            AppleAppIdRecord r;
            if (auto* v = item.get("appIdId")) r.app_id_id = v->as_string();
            if (auto* v = item.get("name")) r.name = v->as_string();
            if (auto* v = item.get("identifier")) r.identifier = v->as_string();
            if (auto* v = item.get("expirationDate")) r.expiration_date = v->as_date().to_unix_timestamp();
            out_app_ids.push_back(std::move(r));
        }
    }
    return true;
}

bool AppleAuthClient::add_app_id(const AppleAuthSession& session,
                                 const std::string& team_id,
                                 const std::string& app_name,
                                 const std::string& bundle_id,
                                 AppleAppIdRecord& out_record,
                                 std::string* err) {
    PlistDict p;
    p["teamId"] = PlistValue(team_id);
    p["name"] = PlistValue(app_name.empty() ? "Sidelio App" : app_name);
    p["identifier"] = PlistValue(bundle_id);
    auto resp = dev_portal_post(session, "ios/addAppId.action", std::move(p), err);
    if (!resp) return false;
    if (auto* a = resp->get("appId")) {
        if (auto* v = a->get("appIdId")) out_record.app_id_id = v->as_string();
        if (auto* v = a->get("name")) out_record.name = v->as_string();
        if (auto* v = a->get("identifier")) out_record.identifier = v->as_string();
    }
    return !out_record.app_id_id.empty();
}

bool AppleAuthClient::delete_app_id(const AppleAuthSession& session,
                                    const std::string& team_id,
                                    const std::string& app_id_id,
                                    std::string* err) {
    PlistDict p;
    p["teamId"] = PlistValue(team_id);
    p["appIdId"] = PlistValue(app_id_id);
    return dev_portal_post(session, "ios/deleteAppId.action", std::move(p), err).has_value();
}

bool AppleAuthClient::download_provisioning_profile(const AppleAuthSession& session,
                                                    const std::string& team_id,
                                                    const std::string& app_id_id,
                                                    ProvisioningProfileInfo& out_profile,
                                                    std::string* err) {
    PlistDict p;
    p["teamId"] = PlistValue(team_id);
    p["appIdId"] = PlistValue(app_id_id);
    auto resp = dev_portal_post(session, "ios/downloadTeamProvisioningProfile.action", std::move(p), err);
    if (!resp) return false;
    if (auto* pp = resp->get("provisioningProfile")) {
        if (auto* encoded = pp->get("encodedProfile")) {
            return Crypto::parse_mobileprovision(encoded->as_bytes(), out_profile, err);
        }
    }
    if (err) *err = "Apple response missing encodedProfile";
    return false;
}

bool AppleAuthClient::provision_for_app(const AppleAuthSession& session,
                                        const std::string& udid,
                                        const std::string& device_name,
                                        const std::string& bundle_id,
                                        const std::string& app_name,
                                        const std::string& storage_dir,
                                        SigningCertificate& out_cert,
                                        const LogCallback& log,
                                        std::string* err) {
    // 1. Fetch team
    std::vector<AppleTeam> teams;
    if (!list_teams(session, teams, err) || teams.empty()) return false;
    const auto& team = teams[0];
    if (log) log(LogLevel::Info, "Apple Developer Team: " + team.name + " (" + team.team_id + ")");

    // 2. Register UDID if not yet registered
    if (!udid.empty()) {
        std::vector<AppleDeviceRecord> devs;
        if (list_devices(session, team.team_id, devs, nullptr)) {
            bool found = std::any_of(devs.begin(), devs.end(), [&](const auto& d) { return d.udid == udid; });
            if (!found) {
                AppleDeviceRecord added;
                if (log) log(LogLevel::Info, "Registering device UDID with Apple...");
                if (!add_device(session, team.team_id, device_name, udid, added, err)) return false;
            }
        }
    }

    // 3. Ensure RSA private key + Apple Development Certificate exist
    std::error_code ec;
    fs::create_directories(storage_dir, ec);
    fs::path key_path = fs::path(storage_dir) / ("apple_" + team.team_id + ".key.pem");
    fs::path cert_path = fs::path(storage_dir) / ("apple_" + team.team_id + ".cer");

    Bytes key_pem, cert_der;
    bool have_local = fs::exists(key_path, ec) && fs::exists(cert_path, ec);
    if (have_local) {
        std::ifstream kf(key_path, std::ios::binary);
        std::ifstream cf(cert_path, std::ios::binary);
        key_pem.assign(std::istreambuf_iterator<char>(kf), {});
        cert_der.assign(std::istreambuf_iterator<char>(cf), {});
    }

    if (key_pem.empty() || cert_der.empty()) {
        if (log) log(LogLevel::Info, "Generating RSA-2048 CSR and requesting Apple Development Certificate...");
        GeneratedKeyPair kp;
        if (!Crypto::generate_rsa_csr("Sidelio (" + session.apple_id + ")", session.apple_id, kp, err)) return false;

        // Revoke old Sidelio cert if free tier hits certificate limit
        std::vector<AppleDevCert> existing_certs;
        if (list_dev_certs(session, team.team_id, existing_certs, nullptr)) {
            for (const auto& c : existing_certs) {
                if (c.machine_name == "Sidelio" && !c.serial_number.empty()) {
                    revoke_dev_cert(session, team.team_id, c.serial_number, nullptr);
                }
            }
        }

        AppleDevCert minted;
        std::string csr_str(reinterpret_cast<const char*>(kp.csr_pem.data()), kp.csr_pem.size());
        if (!submit_dev_csr(session, team.team_id, csr_str, "Sidelio", minted, err)) return false;

        if (minted.cert_content_der.empty()) {
            std::vector<AppleDevCert> refreshed;
            if (list_dev_certs(session, team.team_id, refreshed, err)) {
                for (const auto& c : refreshed) {
                    if (!c.cert_content_der.empty()) { minted = c; break; }
                }
            }
        }
        key_pem = kp.private_key_pem;
        cert_der = minted.cert_content_der;

        std::ofstream kf(key_path, std::ios::binary);
        kf.write(reinterpret_cast<const char*>(key_pem.data()), static_cast<std::streamsize>(key_pem.size()));
        std::ofstream cf(cert_path, std::ios::binary);
        cf.write(reinterpret_cast<const char*>(cert_der.data()), static_cast<std::streamsize>(cert_der.size()));
    }

    // 4. Ensure App ID exists (respecting Apple's 10 App IDs / 7-day limit on free accounts)
    std::vector<AppleAppIdRecord> app_ids;
    std::string app_id_id;
    if (list_app_ids(session, team.team_id, app_ids, err)) {
        for (const auto& a : app_ids) {
            if (a.identifier == bundle_id) {
                app_id_id = a.app_id_id;
                break;
            }
        }
    }
    if (app_id_id.empty()) {
        if (log) log(LogLevel::Info, "Registering App ID: " + bundle_id);
        AppleAppIdRecord rec;
        if (!add_app_id(session, team.team_id, app_name, bundle_id, rec, err)) return false;
        app_id_id = rec.app_id_id;
    }

    // 5. Download team provisioning profile
    if (log) log(LogLevel::Info, "Downloading Apple Provisioning Profile...");
    ProvisioningProfileInfo prof;
    if (!download_provisioning_profile(session, team.team_id, app_id_id, prof, err)) return false;

    // 6. Populate SigningCertificate
    out_cert = SigningCertificate{};
    out_cert.id = "apple-" + team.team_id;
    out_cert.label = "Apple ID (" + session.apple_id + ")";
    out_cert.type = team.is_free ? CertSourceType::FreeAppleID : CertSourceType::PaidDeveloper;
    out_cert.team_id = team.team_id;
    out_cert.cert_der = cert_der;
    out_cert.key_pem = key_pem;
    out_cert.profile = std::move(prof);
    return true;
}

} // namespace sidelio
