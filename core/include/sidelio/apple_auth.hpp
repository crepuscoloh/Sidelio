#pragma once

#include "sidelio/anisette.hpp"
#include "sidelio/types.hpp"

#include <functional>
#include <string>
#include <vector>

namespace sidelio {

enum class AuthStatus {
    Success,
    Needs2FA,
    InvalidCredentials,
    AnisetteRejected, // e.g. -80045
    NetworkError,
    Error,
};

struct AppleAuthSession {
    std::string apple_id;
    std::string dsid;
    std::string adsid;
    std::string identity_token; // GsIdmsToken
    std::string gs_token;       // com.apple.gs.xcode.auth token
    std::string sk;             // SRP session key (hex)
    Bytes sk_raw;               // Raw 32-byte sk from decrypted spd
    Bytes spd_c;                // Raw binary cookie c from decrypted spd (used by apptokens)
    std::string c_cookie;       // String cookie c from init response
    AnisetteData anisette;
    ClientInfoMode client_mode = ClientInfoMode::WindowsICloud;
    std::string anisette_server;
};

struct SrpClientProof {
    Bytes A;           // 256-byte big-endian g^a mod N
    Bytes K;           // 32-byte SHA-256(pad256(S))
    Bytes M1;          // 32-byte client proof
    Bytes expected_M2; // 32-byte expected server proof
};

struct AppleTeam {
    std::string team_id;
    std::string name;
    std::string type;   // "Individual", "Company/Organization"
    std::string status;
    bool is_free = true;
};

struct AppleDevCert {
    std::string cert_id;
    std::string name;
    std::string serial_number;
    std::string machine_name;
    Bytes cert_content_der;
};

struct AppleDeviceRecord {
    std::string device_id;
    std::string name;
    std::string udid;
    std::string status;
};

// Callback invoked when Apple requires a 6-digit 2FA verification code
using TwoFactorCallback = std::function<std::string(const std::string& /*prompt*/)>;

class AppleAuthClient {
public:
    // Authenticate with Apple GrandSlam (https://gsa.apple.com/grandslam/GsService2) using Apple corecrypto SRP-6a (2048-bit, NoUsernameInX)
    // Automatically handles PBKDF2-HMAC-SHA256 (s2k / s2k_fo), SPD AES-256-CBC decryption, 2FA trusted device / SMS, and XYZ AES-256-GCM apptokens!
    static AuthStatus login(const std::string& apple_id,
                            const std::string& password,
                            const std::vector<std::string>& anisette_servers,
                            ClientInfoMode client_mode,
                            const TwoFactorCallback& two_factor_cb,
                            AppleAuthSession& out_session,
                            const LogCallback& log = nullptr,
                            std::string* err = nullptr);

    // Trigger 2FA challenge notification on trusted Apple devices (or SMS)
    static bool request_2fa_code(const AppleAuthSession& session,
                                 bool use_sms = false,
                                 std::string* err = nullptr);

    // Submit 6-digit 2FA code for an ongoing session
    static bool submit_2fa_code(AppleAuthSession& session,
                                const std::string& code,
                                bool use_sms = false,
                                std::string* err = nullptr);

    // Apple Xcode Developer Portal API (https://developerservices2.apple.com/services/QH65B2/...)
    static bool list_teams(const AppleAuthSession& session,
                           std::vector<AppleTeam>& out_teams,
                           std::string* err = nullptr);

    static bool list_devices(const AppleAuthSession& session,
                             const std::string& team_id,
                             std::vector<AppleDeviceRecord>& out_devices,
                             std::string* err = nullptr);

    static bool add_device(const AppleAuthSession& session,
                           const std::string& team_id,
                           const std::string& device_name,
                           const std::string& udid,
                           AppleDeviceRecord& out_device,
                           std::string* err = nullptr);

    static bool list_dev_certs(const AppleAuthSession& session,
                               const std::string& team_id,
                               std::vector<AppleDevCert>& out_certs,
                               std::string* err = nullptr);

    static bool submit_dev_csr(const AppleAuthSession& session,
                               const std::string& team_id,
                               const std::string& csr_pem,
                               const std::string& machine_name,
                               AppleDevCert& out_cert,
                               std::string* err = nullptr);

    static bool revoke_dev_cert(const AppleAuthSession& session,
                                const std::string& team_id,
                                const std::string& serial_number,
                                std::string* err = nullptr);

    static bool list_app_ids(const AppleAuthSession& session,
                             const std::string& team_id,
                             std::vector<AppleAppIdRecord>& out_app_ids,
                             std::string* err = nullptr);

    static bool add_app_id(const AppleAuthSession& session,
                           const std::string& team_id,
                           const std::string& app_name,
                           const std::string& bundle_id,
                           AppleAppIdRecord& out_record,
                           std::string* err = nullptr);

    static bool delete_app_id(const AppleAuthSession& session,
                              const std::string& team_id,
                              const std::string& app_id_id,
                              std::string* err = nullptr);

    static bool download_provisioning_profile(const AppleAuthSession& session,
                                              const std::string& team_id,
                                              const std::string& app_id_id,
                                              ProvisioningProfileInfo& out_profile,
                                              std::string* err = nullptr);

    // High-level helper: ensures device UDID, dev cert, App ID, and provisioning profile exist for a free/paid Apple ID
    static bool provision_for_app(const AppleAuthSession& session,
                                  const std::string& udid,
                                  const std::string& device_name,
                                  const std::string& bundle_id,
                                  const std::string& app_name,
                                  const std::string& storage_dir,
                                  SigningCertificate& out_cert,
                                  const LogCallback& log = nullptr,
                                  std::string* err = nullptr);

    // Exposed SRP-6a & GSA decryption primitives for deterministic unit testing
    static Bytes srp_password_digest(const std::string& password,
                                     const Bytes& salt,
                                     int iterations,
                                     bool legacy_s2k_fo);

    static bool srp_compute_client_proof(const std::string& apple_id,
                                         const std::string& password,
                                         const Bytes& a_secret,
                                         const Bytes& salt,
                                         int iterations,
                                         bool legacy_s2k_fo,
                                         const Bytes& B_server,
                                         SrpClientProof& out_proof,
                                         std::string* err = nullptr);

    static bool decrypt_gsa_et_gcm(const Bytes& sk_raw,
                                   const Bytes& encrypted_token,
                                   Bytes& out_plaintext,
                                   std::string* err = nullptr);
};

} // namespace sidelio
