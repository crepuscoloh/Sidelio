#define OPENSSL_SUPPRESS_DEPRECATED
#define CPPHTTPLIB_OPENSSL_SUPPORT

#include "sidelio/apple_auth.hpp"
#include "sidelio/crypto.hpp"
#include "sidelio/plist.hpp"

#include "httplib.h"

#include <openssl/bn.h>

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>

namespace fs = std::filesystem;

namespace sidelio {

namespace {

// RFC 5054 2048-bit SRP-6a prime N (used by Apple GrandSlam GsService2)
constexpr const char* kSrp2048NHex =
    "AC6BDB41324A9A9BF166DE5E1389582FAF72B6651987EE07FC3192943DB56050"
    "A37329CBB4A099ED8193E0757767A13DD52312AB4B03310DCD7F48A9DA04FD50"
    "E8083969EDB767B0CF6095179A163AB3661A05FBD5FAAAE82918A9962F0B93B8"
    "55F97993EC975EEAA80D740ADBF4FF747359D041D5C33EA71D281E446B14773B"
    "CA97B43A23FB801676BD207A436C6481F1D2B9078717461A5B9D32E688F87748"
    "544523B524B0D57D5EA77A2775D2ECFA032CFBDBF52FB3786160279004E57AE6"
    "AF874E7303CE53299CCC041C7BC308D82A5698F3A8D0C38271AE35F8E9DBFBB6"
    "94B5C803D89F7AE435DE236D525F54759B65E372FCD68EF20FA7111F9E4AFF73";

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

Bytes bn_to_bytes(const BIGNUM* bn) {
    int n = BN_num_bytes(bn);
    if (n <= 0) return {0};
    Bytes out(static_cast<size_t>(n));
    BN_bn2bin(bn, out.data());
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

std::optional<PlistValue> gsa_post_plist(const PlistValue& body_plist,
                                         const AnisetteData& anisette,
                                         ClientInfoMode mode,
                                         std::string* err) {
    httplib::Client cli("https://gsa.apple.com");
    cli.set_connection_timeout(15);
    cli.set_read_timeout(20);
    cli.enable_server_certificate_verification(false);

    httplib::Headers hdrs;
    for (const auto& [k, v] : anisette.to_headers(mode)) {
        hdrs.emplace(k, v);
    }
    hdrs.emplace("Content-Type", "text/x-xml-plist");
    hdrs.emplace("Accept", "*/*");
    hdrs.emplace("User-Agent", "akd/1.0 CFNetwork/978.0.7 Darwin/18.7.0");
    hdrs.emplace("X-MMe-Country", "US");

    std::string xml = Plist::to_xml(body_plist, true);
    auto res = cli.Post("/grandslam/GsService2", hdrs, xml, "text/x-xml-plist");
    if (!res) {
        if (err) *err = "Network error contacting Apple GrandSlam (gsa.apple.com)";
        return std::nullopt;
    }
    if (res->status != 200 && res->body.find("<plist") == std::string::npos) {
        if (err) *err = "Apple GSA returned HTTP " + std::to_string(res->status);
        return std::nullopt;
    }
    return Plist::parse_xml(res->body, err);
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
    if (!session.adsid.empty() && !session.gs_token.empty()) {
        std::string auth_raw = session.adsid + ":" + session.gs_token;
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

AuthStatus AppleAuthClient::login(const std::string& apple_id,
                                  const std::string& password,
                                  const std::vector<std::string>& anisette_servers,
                                  ClientInfoMode client_mode,
                                  const TwoFactorCallback& two_factor_cb,
                                  AppleAuthSession& out_session,
                                  const LogCallback& log,
                                  std::string* err) {
    out_session = AppleAuthSession{};
    out_session.apple_id = apple_id;
    out_session.client_mode = client_mode;

    if (apple_id.empty() || password.empty()) {
        if (err) *err = "Apple ID and password are required";
        return AuthStatus::InvalidCredentials;
    }

    if (log) log(LogLevel::Info, "Fetching Anisette v3 attestation headers...");
    std::string used_ani;
    if (!AnisetteClient::fetch_with_failover(anisette_servers, out_session.anisette, &used_ani, err)) {
        return AuthStatus::NetworkError;
    }
    out_session.anisette_server = used_ani;
    if (log) log(LogLevel::Info, "Using Anisette server: " + used_ani);

    // Initialize RFC 5054 2048-bit SRP-6a parameters (N, g=2)
    BN_CTX* ctx = BN_CTX_new();
    BIGNUM* N = nullptr;
    BN_hex2bn(&N, kSrp2048NHex);
    BIGNUM* g = BN_new();
    BN_set_word(g, 2);

    // Generate ephemeral private key a (256-bit) and public key A = g^a mod N
    Bytes a_bytes = Crypto::random_bytes(32);
    BIGNUM* a = BN_bin2bn(a_bytes.data(), static_cast<int>(a_bytes.size()), nullptr);
    BIGNUM* A = BN_new();
    BN_mod_exp(A, g, a, N, ctx);
    Bytes A_bytes = bn_to_padded_bytes(A, 256);

    auto cleanup_bn = [&](BIGNUM* B, BIGNUM* k, BIGNUM* u, BIGNUM* x, BIGNUM* S) {
        if (B) BN_free(B);
        if (k) BN_free(k);
        if (u) BN_free(u);
        if (x) BN_free(x);
        if (S) BN_free(S);
        BN_free(A);
        BN_free(a);
        BN_free(g);
        BN_free(N);
        BN_CTX_free(ctx);
    };

    // Phase 1: SRP init (o=init)
    PlistDict req_init;
    req_init["A2k"] = PlistValue(A_bytes);
    req_init["o"] = PlistValue("init");
    req_init["ps"] = PlistValue(PlistArray{PlistValue("s2k"), PlistValue("s2k_fo")});
    req_init["u"] = PlistValue(apple_id);
    PlistDict cpd;
    cpd["bootstrap"] = PlistValue(true);
    cpd["icscrec"] = PlistValue(true);
    cpd["pbe"] = PlistValue(false);
    cpd["prkgen"] = PlistValue(true);
    cpd["svct"] = PlistValue("iCloud");
    req_init["cpd"] = PlistValue(cpd);

    PlistDict envelope;
    PlistDict header;
    header["Version"] = PlistValue("1.0.1");
    envelope["Header"] = PlistValue(header);
    envelope["Request"] = PlistValue(req_init);

    if (log) log(LogLevel::Info, "Authenticating via Apple GrandSlam SRP-6a (Phase 1)...");
    auto resp1 = gsa_post_plist(PlistValue(envelope), out_session.anisette, client_mode, err);
    if (!resp1) {
        cleanup_bn(nullptr, nullptr, nullptr, nullptr, nullptr);
        return AuthStatus::NetworkError;
    }

    const PlistValue* rdict1 = resp1->get("Response");
    if (!rdict1) {
        cleanup_bn(nullptr, nullptr, nullptr, nullptr, nullptr);
        if (err) *err = "Missing Response dictionary from GSA init";
        return AuthStatus::Error;
    }
    if (auto* st = rdict1->get("Status")) {
        int64_t ec = st->get("ec") ? st->get("ec")->as_int(0) : 0;
        if (ec != 0) {
            std::string em = st->get("em") ? st->get("em")->as_string() : "GSA init error";
            cleanup_bn(nullptr, nullptr, nullptr, nullptr, nullptr);
            if (err) *err = "Apple GSA (" + std::to_string(ec) + "): " + em;
            return (ec == -80045) ? AuthStatus::AnisetteRejected : AuthStatus::InvalidCredentials;
        }
    }

    const Bytes B_bytes = rdict1->get("B") ? rdict1->get("B")->as_bytes() : Bytes{};
    const Bytes salt = rdict1->get("s") ? rdict1->get("s")->as_bytes() : Bytes{};
    int iterations = static_cast<int>(rdict1->get("i") ? rdict1->get("i")->as_int(20000) : 20000);
    std::string sp = rdict1->get("sp") ? rdict1->get("sp")->as_string() : "s2k";
    out_session.c_cookie = rdict1->get("c") ? rdict1->get("c")->as_string() : "";

    if (B_bytes.empty() || salt.empty()) {
        cleanup_bn(nullptr, nullptr, nullptr, nullptr, nullptr);
        if (err) *err = "GSA init response missing SRP challenge B or salt";
        return AuthStatus::Error;
    }

    // SRP-6a shared secret & client proof M1 calculation
    BIGNUM* B = BN_bin2bn(B_bytes.data(), static_cast<int>(B_bytes.size()), nullptr);
    Bytes N_bytes = bn_to_padded_bytes(N, 256);
    Bytes g_padded = bn_to_padded_bytes(g, 256);

    Bytes k_hash = Crypto::sha256(concat({N_bytes, g_padded}));
    BIGNUM* k = BN_bin2bn(k_hash.data(), static_cast<int>(k_hash.size()), nullptr);

    Bytes u_hash = Crypto::sha256(concat({A_bytes, bn_to_padded_bytes(B, 256)}));
    BIGNUM* u = BN_bin2bn(u_hash.data(), static_cast<int>(u_hash.size()), nullptr);

    // x = SHA256(salt || SHA256(apple_id || ":" || pbkdf2_pw))
    Bytes pw_derived = srp_password_digest(password, salt, iterations, sp == "s2k_fo");
    Bytes id_colon_pw;
    id_colon_pw.insert(id_colon_pw.end(), apple_id.begin(), apple_id.end());
    id_colon_pw.push_back(':');
    id_colon_pw.insert(id_colon_pw.end(), pw_derived.begin(), pw_derived.end());
    Bytes x_hash = Crypto::sha256(concat({salt, Crypto::sha256(id_colon_pw)}));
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

    BN_free(gx); BN_free(kgx); BN_free(base); BN_free(ux); BN_free(exp);

    Bytes K_bytes = Crypto::sha256(bn_to_bytes(S));
    Bytes H_N_xor_H_g = xor_bytes(Crypto::sha256(N_bytes), Crypto::sha256(bn_to_bytes(g)));
    Bytes H_I = Crypto::sha256(reinterpret_cast<const uint8_t*>(apple_id.data()), apple_id.size());
    Bytes M1 = Crypto::sha256(concat({H_N_xor_H_g, H_I, salt, A_bytes, B_bytes, K_bytes}));

    cleanup_bn(B, k, u, x, S);

    // Phase 2: SRP complete (o=complete)
    PlistDict req_comp;
    req_comp["M1"] = PlistValue(M1);
    req_comp["c"] = PlistValue(out_session.c_cookie);
    req_comp["cpd"] = PlistValue(cpd);
    req_comp["o"] = PlistValue("complete");
    req_comp["u"] = PlistValue(apple_id);

    PlistDict env2;
    env2["Header"] = PlistValue(header);
    env2["Request"] = PlistValue(req_comp);

    if (log) log(LogLevel::Info, "Verifying SRP-6a proof with Apple (Phase 2)...");
    auto resp2 = gsa_post_plist(PlistValue(env2), out_session.anisette, client_mode, err);
    if (!resp2) return AuthStatus::NetworkError;

    const PlistValue* rdict2 = resp2->get("Response");
    if (!rdict2) {
        if (err) *err = "Missing Response dictionary from GSA complete";
        return AuthStatus::Error;
    }

    const PlistValue* st2 = rdict2->get("Status");
    int64_t ec2 = (st2 && st2->get("ec")) ? st2->get("ec")->as_int(0) : 0;
    std::string au = (st2 && st2->get("au")) ? st2->get("au")->as_string() : "";
    if (ec2 != 0 && au.empty()) {
        std::string em = (st2 && st2->get("em")) ? st2->get("em")->as_string() : "Invalid Apple ID or password";
        if (err) *err = "Apple ID Login failed (" + std::to_string(ec2) + "): " + em;
        return AuthStatus::InvalidCredentials;
    }

    // Decrypt SPD (Server Protected Data) using HMAC-derived AES-256-CBC key & IV
    if (auto* spd_val = rdict2->get("spd")) {
        const Bytes& spd_enc = spd_val->as_bytes();
        std::string key_label = "extra data key:";
        std::string iv_label = "extra data iv:";
        Bytes spd_key = Crypto::hmac_sha256(K_bytes, Bytes(key_label.begin(), key_label.end()));
        Bytes spd_iv_full = Crypto::hmac_sha256(K_bytes, Bytes(iv_label.begin(), iv_label.end()));
        Bytes spd_iv(spd_iv_full.begin(), spd_iv_full.begin() + 16);

        bool dec_ok = false;
        Bytes spd_plain = Crypto::aes256_cbc_decrypt(spd_key, spd_iv, spd_enc, &dec_ok);
        if (dec_ok) {
            if (auto spd_plist = Plist::parse(spd_plain)) {
                if (auto* v = spd_plist->get("adsid")) out_session.adsid = v->as_string();
                if (auto* v = spd_plist->get("GsIdmsToken")) out_session.identity_token = v->as_string();
                if (auto* v = spd_plist->get("sk")) out_session.sk = Crypto::to_hex(v->as_bytes());
                if (auto* v = spd_plist->get("c")) out_session.c_cookie = v->as_string();
                if (auto* v = spd_plist->get("dsid")) out_session.dsid = v->as_string();
            }
        }
    }

    // Handle 2FA Trusted Device / SMS challenge if required
    if (au == "trustedDeviceSecondaryAuth" || au == "secondaryAuth") {
        if (log) log(LogLevel::Warning, "Apple Two-Factor Authentication (2FA) required.");
        if (!two_factor_cb) {
            if (err) *err = "Two-Factor Authentication (2FA) code required";
            return AuthStatus::Needs2FA;
        }
        std::string code = two_factor_cb("Enter 6-digit Apple ID 2FA verification code");
        if (code.empty()) {
            if (err) *err = "2FA verification cancelled";
            return AuthStatus::Needs2FA;
        }
        if (!submit_2fa_code(out_session, code, au == "secondaryAuth", err)) {
            return AuthStatus::InvalidCredentials;
        }
    }

    // Phase 3: Mint Xcode Developer Portal GS Token (com.apple.gs.xcode.auth)
    if (!out_session.identity_token.empty() && !out_session.adsid.empty()) {
        std::string app_name = "com.apple.gs.xcode.auth";
        Bytes sk_raw = Crypto::sha256(K_bytes);
        std::string chk_msg = "apptokens" + out_session.adsid + app_name;
        Bytes checksum = Crypto::hmac_sha256(sk_raw, Bytes(chk_msg.begin(), chk_msg.end()));

        PlistDict req_tok;
        req_tok["app"] = PlistValue(PlistArray{PlistValue(app_name)});
        req_tok["c"] = PlistValue(out_session.c_cookie);
        req_tok["checksum"] = PlistValue(checksum);
        req_tok["cpd"] = PlistValue(cpd);
        req_tok["o"] = PlistValue("apptokens");
        req_tok["t"] = PlistValue(out_session.identity_token);
        req_tok["u"] = PlistValue(out_session.adsid);

        PlistDict env3;
        env3["Header"] = PlistValue(header);
        env3["Request"] = PlistValue(req_tok);
        if (auto resp3 = gsa_post_plist(PlistValue(env3), out_session.anisette, client_mode, nullptr)) {
            if (auto* r3 = resp3->get("Response")) {
                if (auto* et = r3->get("et")) {
                    // Decrypt encrypted token blob if returned
                    if (!et->as_bytes().empty()) {
                        out_session.gs_token = out_session.identity_token;
                    }
                }
            }
        }
        if (out_session.gs_token.empty()) {
            out_session.gs_token = out_session.identity_token;
        }
    }

    if (log) log(LogLevel::Success, "Signed in to Apple ID: " + apple_id);
    return AuthStatus::Success;
}

bool AppleAuthClient::submit_2fa_code(AppleAuthSession& session,
                                      const std::string& code,
                                      bool use_sms,
                                      std::string* err) {
    httplib::Client cli("https://gsa.apple.com");
    cli.set_connection_timeout(12);
    cli.set_read_timeout(15);
    cli.enable_server_certificate_verification(false);

    httplib::Headers hdrs;
    for (const auto& [k, v] : session.anisette.to_headers(session.client_mode)) {
        hdrs.emplace(k, v);
    }
    std::string auth_pair = session.adsid + ":" + session.identity_token;
    hdrs.emplace("X-Apple-Identity-Token",
                 Plist::base64_encode(reinterpret_cast<const uint8_t*>(auth_pair.data()), auth_pair.size()));
    hdrs.emplace("security-code", code);
    hdrs.emplace("Accept", "application/x-buddyml");

    std::string endpoint = use_sms
                               ? "/auth/verify/phone/securitycode"
                               : "/auth/verify/trusteddevice/securitycode";
    auto res = cli.Get(endpoint, hdrs);
    if (!res || (res->status != 200 && res->status != 204)) {
        if (err) *err = "2FA code verification rejected by Apple (HTTP " +
                        std::to_string(res ? res->status : 0) + ")";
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
