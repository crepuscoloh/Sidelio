#pragma once

#include "sidelio/types.hpp"

#include <string>
#include <vector>

namespace sidelio {

struct GeneratedKeyPair {
    Bytes private_key_pem;
    Bytes csr_pem;
    Bytes csr_der;
};

struct SelfSignedTlsCert {
    std::string cert_pem;
    std::string key_pem;
};

class Crypto {
public:
    // Digests
    static Bytes sha1(const uint8_t* data, size_t len);
    static Bytes sha1(const Bytes& data);
    static Bytes sha256(const uint8_t* data, size_t len);
    static Bytes sha256(const Bytes& data);
    static Bytes hmac_sha256(const Bytes& key, const Bytes& msg);
    static Bytes pbkdf2_hmac_sha256(const Bytes& password, const Bytes& salt, int iterations, size_t key_len);
    static Bytes aes256_cbc_decrypt(const Bytes& key, const Bytes& iv, const Bytes& ciphertext, bool* ok = nullptr);
    static Bytes aes256_cbc_encrypt(const Bytes& key, const Bytes& iv, const Bytes& plaintext, bool* ok = nullptr);
    static Bytes aes256_gcm_decrypt(const Bytes& key, const Bytes& iv, const Bytes& aad,
                                    const Bytes& ciphertext, const Bytes& tag, bool* ok = nullptr);
    static Bytes random_bytes(size_t count);
    static std::string to_hex(const Bytes& data, bool upper = false);
    static std::string random_uuid_upper();
    static bool legacy_provider_loaded();

    // Generate RSA-2048 keypair and X.509 CSR for Apple Developer Portal
    static bool generate_rsa_csr(const std::string& common_name,
                                 const std::string& email,
                                 GeneratedKeyPair& out,
                                 std::string* err = nullptr);

    // Parse PKCS#12 (.p12 / .pfx) certificate bundle (KravaSign, MapleSign, Apple Developer, Enterprise)
    static bool parse_p12(const Bytes& p12_bytes,
                          const std::string& password,
                          SigningCertificate& out_cert,
                          std::string* err = nullptr);

    // Parse .mobileprovision OR .mobilecert (CMS SignedData envelope containing XML plist)
    static bool parse_mobileprovision(const Bytes& raw_data,
                                      ProvisioningProfileInfo& out_profile,
                                      std::string* err = nullptr);

    // Load and validate a pair of .p12 + .mobileprovision/.mobilecert files into a SigningCertificate
    static bool load_signing_identity(const std::string& p12_path,
                                      const std::string& password,
                                      const std::string& mobileprovision_path,
                                      SigningCertificate& out_cert,
                                      std::string* err = nullptr);

    // Build PKCS#12 (.p12) in memory from X.509 DER cert + PEM private key
    static bool build_p12(const Bytes& cert_der,
                          const Bytes& key_pem,
                          const std::string& password,
                          const std::string& friendly_name,
                          Bytes& out_p12,
                          std::string* err = nullptr);

    // Live OCSP revocation status check against Apple OCSP responder (crucial for KravaSign/Enterprise certs!)
    static OcspStatus check_ocsp_revocation(const SigningCertificate& cert,
                                            std::string& out_detail);

    // Build Apple CMS PKCS#7 detached signature for Mach-O CodeDirectory
    // Includes Apple signed attributes 1.2.840.113635.100.9.1 (CDHashes plist)
    // and 1.2.840.113635.100.9.2 (CDHashes DER).
    static bool sign_cms_code_directory(const Bytes& cd_sha1_blob,
                                        const Bytes& cdhash_sha1,
                                        const Bytes& cdhash_sha256,
                                        const Bytes& cert_der,
                                        const Bytes& key_pem,
                                        const std::vector<Bytes>& ca_chain_der,
                                        Bytes& out_cms_der,
                                        std::string* err = nullptr);

    // Generate ephemeral self-signed X.509 TLS cert + RSA key for embedded HTTPS / Relay server
    static bool generate_self_signed_tls(const std::string& common_name,
                                         const std::vector<std::string>& san_dns_or_ips,
                                         SelfSignedTlsCert& out,
                                         std::string* err = nullptr);

    // Build Apple DER-encoded entitlements (CS_MAGIC_EMBEDDED_DER_ENTITLEMENTS) from XML plist string
    static bool build_der_entitlements(const std::string& entitlements_xml,
                                       Bytes& out_der,
                                       std::string* err = nullptr);
};

} // namespace sidelio
