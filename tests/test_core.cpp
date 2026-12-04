#define CPPHTTPLIB_OPENSSL_SUPPORT

#include "sidelio/apple_auth.hpp"
#include "sidelio/crypto.hpp"
#include "sidelio/ipa_patcher.hpp"
#include "sidelio/macho_signer.hpp"
#include "sidelio/ota_relay.hpp"
#include "sidelio/plist.hpp"
#include "sidelio/sidelio_engine.hpp"
#include "sidelio/usbmux.hpp"
#include "sidelio/zip_archive.hpp"

#include "httplib.h"

#include <atomic>
#include <cassert>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>

#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>
#include <openssl/x509.h>

namespace fs = std::filesystem;
using namespace sidelio;

namespace {

// Build a minimal valid 64-bit arm64 Mach-O binary with __TEXT and __LINKEDIT segments for real signer & injector testing!
Bytes build_synthetic_macho64() {
    #pragma pack(push, 1)
    struct Hdr { uint32_t magic; int32_t cpu, sub; uint32_t ft, ncmds, sizeofcmds, flags, res; };
    struct Seg { uint32_t cmd, cmdsize; char name[16]; uint64_t vmaddr, vmsize, fileoff, filesize; int32_t maxp, initp; uint32_t nsects, flags; };
    struct Sec { char sect[16], seg[16]; uint64_t addr, size; uint32_t offset, align, reloff, nreloc, flags, r1, r2, r3; };
    #pragma pack(pop)

    Bytes bin(8192, 0);
    Hdr hdr{};
    hdr.magic = 0xfeedfacf;
    hdr.cpu = 0x0100000c; // CPU_TYPE_ARM64
    hdr.sub = 0;
    hdr.ft = 2; // MH_EXECUTE
    hdr.ncmds = 2;
    hdr.sizeofcmds = sizeof(Seg) + sizeof(Sec) + sizeof(Seg);
    hdr.flags = 0x00200085;

    Seg text{};
    text.cmd = 0x19;
    text.cmdsize = sizeof(Seg) + sizeof(Sec);
    std::strncpy(text.name, "__TEXT", 16);
    text.vmaddr = 0x100000000ULL;
    text.vmsize = 0x4000;
    text.fileoff = 0;
    text.filesize = 4096;
    text.maxp = 5; text.initp = 5;
    text.nsects = 1;

    Sec tsec{};
    std::strncpy(tsec.sect, "__text", 16);
    std::strncpy(tsec.seg, "__TEXT", 16);
    tsec.addr = 0x100001000ULL;
    tsec.size = 64;
    tsec.offset = 2048; // Leave generous header padding for LC_LOAD_DYLIB + LC_CODE_SIGNATURE!
    tsec.align = 2;

    Seg link{};
    link.cmd = 0x19;
    link.cmdsize = sizeof(Seg);
    std::strncpy(link.name, "__LINKEDIT", 16);
    link.vmaddr = 0x100004000ULL;
    link.vmsize = 0x4000;
    link.fileoff = 4096;
    link.filesize = 4096;
    link.maxp = 1; link.initp = 1;

    size_t pos = 0;
    std::memcpy(bin.data() + pos, &hdr, sizeof(hdr)); pos += sizeof(hdr);
    std::memcpy(bin.data() + pos, &text, sizeof(text)); pos += sizeof(text);
    std::memcpy(bin.data() + pos, &tsec, sizeof(tsec)); pos += sizeof(tsec);
    std::memcpy(bin.data() + pos, &link, sizeof(link));
    return bin;
}

bool create_test_p12_and_mobilecert(const fs::path& dir, std::string& p12_path, std::string& prov_path) {
    SelfSignedTlsCert tls;
    if (!Crypto::generate_self_signed_tls("Apple Distribution: KravaSign Test (TEAM998877)", {}, tls)) return false;

    BIO* cbio = BIO_new_mem_buf(tls.cert_pem.data(), static_cast<int>(tls.cert_pem.size()));
    X509* x = PEM_read_bio_X509(cbio, nullptr, nullptr, nullptr);
    BIO_free(cbio);
    int dlen = i2d_X509(x, nullptr);
    Bytes cert_der(static_cast<size_t>(dlen));
    unsigned char* p = cert_der.data();
    i2d_X509(x, &p);
    X509_free(x);

    Bytes p12;
    Bytes key_bytes(tls.key_pem.begin(), tls.key_pem.end());
    if (!Crypto::build_p12(cert_der, key_bytes, "krava123", "KravaSign Test", p12)) return false;

    p12_path = (dir / "krava_test.p12").string();
    std::ofstream(p12_path, std::ios::binary).write(reinterpret_cast<const char*>(p12.data()), static_cast<std::streamsize>(p12.size()));

    // Create a .mobilecert file (verifying .mobilecert extension compatibility!)
    PlistDict ent;
    ent["application-identifier"] = PlistValue("TEAM998877.*");
    ent["com.apple.developer.team-identifier"] = PlistValue("TEAM998877");
    ent["get-task-allow"] = PlistValue(false);

    PlistDict prof;
    prof["UUID"] = PlistValue("11223344-5566-7788-99AA-BBCCDDEEFF00");
    prof["Name"] = PlistValue("KravaSign Wildcard Profile");
    prof["TeamName"] = PlistValue("KravaSign Test Org");
    prof["TeamIdentifier"] = PlistValue(PlistArray{PlistValue("TEAM998877")});
    prof["ProvisionedDevices"] = PlistValue(PlistArray{PlistValue("00008130-0011223344556677")});
    prof["Entitlements"] = PlistValue(std::move(ent));
    prof["ExpirationDate"] = PlistValue(PlistDate::from_unix_timestamp(static_cast<int64_t>(std::time(nullptr)) + 365LL * 86400LL));

    std::string xml = Plist::to_xml(PlistValue(std::move(prof)), true);
    prov_path = (dir / "krava_test.mobilecert").string();
    std::ofstream(prov_path, std::ios::binary).write(xml.data(), static_cast<std::streamsize>(xml.size()));
    return true;
}

} // namespace

#define CHECK(expr) do { if (!(expr)) { std::cerr << "CHECK FAILED at line " << __LINE__ << ": " #expr "\n"; return 1; } } while (0)

int main() {
    std::cout << "[TEST] Running Sidelio Core C++20 Test Suite...\n";
    fs::path tmp = fs::temp_directory_path() / ("sidelio_test_" + Crypto::random_uuid_upper());
    fs::create_directories(tmp);

    // 1. Test XML & Binary Plist roundtrip
    {
        PlistDict d;
        d["CFBundleIdentifier"] = PlistValue("com.crepuscolo.testapp");
        d["CFBundleDisplayName"] = PlistValue("Sidelio Test");
        d["UIFileSharingEnabled"] = PlistValue(true);
        d["VersionCode"] = PlistValue(int64_t{42});
        d["RawBlob"] = PlistValue(Bytes{0xDE, 0xAD, 0xBE, 0xEF});
        d["Tags"] = PlistValue(PlistArray{PlistValue("ios"), PlistValue("sidelio")});

        std::string xml = Plist::to_xml(PlistValue(d), true);
        auto parsed_xml = Plist::parse_xml(xml);
        CHECK(parsed_xml && parsed_xml->get("CFBundleIdentifier")->as_string() == "com.crepuscolo.testapp");
        CHECK(parsed_xml->get("UIFileSharingEnabled")->as_bool() == true);
        CHECK(parsed_xml->get("RawBlob")->as_bytes().size() == 4);

        Bytes bplist = Plist::to_binary(PlistValue(d));
        CHECK(Plist::is_binary_plist(bplist));
        auto parsed_bin = Plist::parse(bplist);
        CHECK(parsed_bin && parsed_bin->get("CFBundleDisplayName")->as_string() == "Sidelio Test");
        CHECK(parsed_bin->get("VersionCode")->as_int() == 42);
        CHECK(parsed_bin->get("Tags")->as_array().size() == 2);
        std::cout << "  [OK] XML & Binary (bplist00) Plist roundtrip\n";
    }

    // 2. Test SRP-6a password digest + CSR generation
    {
        Bytes salt = {1, 2, 3, 4, 5, 6, 7, 8};
        Bytes d1 = AppleAuthClient::srp_password_digest("test_pass", salt, 1000, false);
        Bytes d2 = AppleAuthClient::srp_password_digest("test_pass", salt, 1000, true);
        CHECK(d1.size() == 32 && d2.size() == 32 && d1 != d2);

        GeneratedKeyPair kp;
        std::string err;
        CHECK(Crypto::generate_rsa_csr("Sidelio Test", "test@example.com", kp, &err));
        CHECK(!kp.private_key_pem.empty() && !kp.csr_pem.empty());
        std::cout << "  [OK] SRP-6a KDF & RSA-2048 CSR generation\n";
    }

    // 2b. Test Legacy Apple/KravaSign RC2-40-CBC + 3DES PKCS#12 decryption (verifies OpenSSL 3 legacy provider!)
    {
        SelfSignedTlsCert tls;
        CHECK(Crypto::generate_self_signed_tls("Apple Distribution: Legacy RC2 Test (LEGACY01)", {}, tls));
        BIO* cbio = BIO_new_mem_buf(tls.cert_pem.data(), static_cast<int>(tls.cert_pem.size()));
        X509* x = PEM_read_bio_X509(cbio, nullptr, nullptr, nullptr);
        BIO_free(cbio);
        BIO* kbio = BIO_new_mem_buf(tls.key_pem.data(), static_cast<int>(tls.key_pem.size()));
        EVP_PKEY* pkey = PEM_read_bio_PrivateKey(kbio, nullptr, nullptr, nullptr);
        BIO_free(kbio);
        CHECK(x != nullptr && pkey != nullptr);

        // Ensure Crypto's OpenSSL 3 legacy provider is loaded before creating & parsing an RC2-40-CBC PKCS#12!
        SigningCertificate warmup;
        Crypto::parse_p12({}, "", warmup, nullptr);

        PKCS12* legacy_p12 = PKCS12_create("kravasign", "Legacy Apple Keychain Cert", pkey, x, nullptr,
                                           NID_pbe_WithSHA1And3_Key_TripleDES_CBC,
                                           NID_pbe_WithSHA1And40BitRC2_CBC, 2048, 1, 0);
        X509_free(x);
        EVP_PKEY_free(pkey);
        CHECK(legacy_p12 != nullptr);

        BIO* obio = BIO_new(BIO_s_mem());
        i2d_PKCS12_bio(obio, legacy_p12);
        PKCS12_free(legacy_p12);
        BUF_MEM* bptr = nullptr;
        BIO_get_mem_ptr(obio, &bptr);
        Bytes legacy_bytes(reinterpret_cast<uint8_t*>(bptr->data), reinterpret_cast<uint8_t*>(bptr->data) + bptr->length);
        BIO_free(obio);

        SigningCertificate parsed_legacy;
        std::string lerr;
        if (!Crypto::parse_p12(legacy_bytes, "kravasign", parsed_legacy, &lerr)) {
            std::cerr << "Legacy RC2-40-CBC .p12 parse failed: " << lerr << "\n";
            return 1;
        }
        CHECK(parsed_legacy.common_name.find("Legacy RC2 Test") != std::string::npos);
        CHECK(!parsed_legacy.key_pem.empty() && !parsed_legacy.cert_der.empty());
        CHECK(Crypto::legacy_provider_loaded());
        std::cout << "  [OK] Legacy RC2-40-CBC / 3DES PKCS#12 (.p12) decryption via OpenSSL 3 legacy provider\n";
    }

    // 2c. Test Apple GrandSlam SRP-6a (NoUsernameInX + 256-byte padded g, A, B, S + lowercase Apple ID + M2)
    //     against an independent mock Apple GSA SRP-6a server!
    {
        constexpr const char* kNHex =
            "AC6BDB41324A9A9BF166DE5E1389582FAF72B6651987EE07FC3192943DB56050"
            "A37329CBB4A099ED8193E0757767A13DD52312AB4B03310DCD7F48A9DA04FD50"
            "E8083969EDB767B0CF6095179A163AB3661A05FBD5FAAAE82918A9962F0B93B8"
            "55F97993EC975EEAA80D740ADBF4FF747359D041D5C33EA71D281E446B14773B"
            "CA97B43A23FB801676BD207A436C6481F1D2B9078717461A5B9D32E688F87748"
            "544523B524B0D57D5EA77A2775D2ECFA032CFBDBF52FB3786160279004E57AE6"
            "AF874E7303CE53299CCC041C7BC308D82A5698F3A8D0C38271AE35F8E9DBFBB6"
            "94B5C803D89F7AE435DE236D525F54759B65E372FCD68EF20FA7111F9E4AFF73";
        auto bn_pad256 = [](const BIGNUM* bn) -> Bytes {
            Bytes out(256, 0);
            int n = BN_num_bytes(bn);
            BN_bn2bin(bn, out.data() + (256 - n));
            return out;
        };
        auto cat = [](std::initializer_list<Bytes> parts) -> Bytes {
            Bytes r;
            for (const auto& p : parts) r.insert(r.end(), p.begin(), p.end());
            return r;
        };

        for (bool is_s2k_fo : {false, true}) {
            std::string user_mixed = "  Crepuscolo.Test@iCloud.COM ";
            std::string user_lower = "crepuscolo.test@icloud.com";
            std::string pass = "MyS3cret!Pass-2026";
            Bytes salt = {0x10, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01};
            int iters = 200;
            Bytes a_sec(32, 0x42);
            Bytes b_sec(32, 0x77);

            BN_CTX* ctx = BN_CTX_new();
            BIGNUM* N = nullptr; BN_hex2bn(&N, kNHex);
            BIGNUM* g = BN_new(); BN_set_word(g, 2);
            Bytes N_pad = bn_pad256(N);
            Bytes g_pad = bn_pad256(g);
            Bytes k_h = Crypto::sha256(cat({N_pad, g_pad}));
            BIGNUM* k = BN_bin2bn(k_h.data(), static_cast<int>(k_h.size()), nullptr);

            // Server verifier v = g^x mod N with NoUsernameInX: x = SHA256(salt || SHA256(":" || pbkdf2))
            Bytes pw_k = AppleAuthClient::srp_password_digest(pass, salt, iters, is_s2k_fo);
            Bytes colon_pw = {':'}; colon_pw.insert(colon_pw.end(), pw_k.begin(), pw_k.end());
            Bytes x_h = Crypto::sha256(cat({salt, Crypto::sha256(colon_pw)}));
            BIGNUM* x = BN_bin2bn(x_h.data(), static_cast<int>(x_h.size()), nullptr);
            BIGNUM* v = BN_new(); BN_mod_exp(v, g, x, N, ctx);

            // Server B = (k*v + g^b) mod N
            BIGNUM* b = BN_bin2bn(b_sec.data(), static_cast<int>(b_sec.size()), nullptr);
            BIGNUM* gb = BN_new(); BN_mod_exp(gb, g, b, N, ctx);
            BIGNUM* kv = BN_new(); BN_mod_mul(kv, k, v, N, ctx);
            BIGNUM* B = BN_new(); BN_mod_add(B, kv, gb, N, ctx);
            Bytes B_pad = bn_pad256(B);

            // Run Sidelio client proof
            SrpClientProof proof;
            std::string srp_err;
            CHECK(AppleAuthClient::srp_compute_client_proof(user_mixed, pass, a_sec, salt, iters, is_s2k_fo, B_pad, proof, &srp_err));

            // Server computes S_srv = (A * v^u)^b mod N and expected M1/M2
            BIGNUM* A = BN_bin2bn(proof.A.data(), static_cast<int>(proof.A.size()), nullptr);
            Bytes u_h = Crypto::sha256(cat({proof.A, B_pad}));
            BIGNUM* u = BN_bin2bn(u_h.data(), static_cast<int>(u_h.size()), nullptr);
            BIGNUM* vu = BN_new(); BN_mod_exp(vu, v, u, N, ctx);
            BIGNUM* Avu = BN_new(); BN_mod_mul(Avu, A, vu, N, ctx);
            BIGNUM* S_srv = BN_new(); BN_mod_exp(S_srv, Avu, b, N, ctx);
            Bytes K_srv = Crypto::sha256(bn_pad256(S_srv));

            Bytes hN = Crypto::sha256(N_pad), hG = Crypto::sha256(g_pad);
            Bytes hXor(32); for (size_t i = 0; i < 32; ++i) hXor[i] = hN[i] ^ hG[i];
            Bytes hI = Crypto::sha256(reinterpret_cast<const uint8_t*>(user_lower.data()), user_lower.size());
            Bytes M1_srv = Crypto::sha256(cat({hXor, hI, salt, proof.A, B_pad, K_srv}));
            Bytes M2_srv = Crypto::sha256(cat({proof.A, M1_srv, K_srv}));

            CHECK(proof.K == K_srv);
            CHECK(proof.M1 == M1_srv);
            CHECK(proof.expected_M2 == M2_srv);

            // Wrong password MUST produce a different M1
            SrpClientProof wrong_proof;
            CHECK(AppleAuthClient::srp_compute_client_proof(user_mixed, "WrongPassword!", a_sec, salt, iters, is_s2k_fo, B_pad, wrong_proof, &srp_err));
            CHECK(wrong_proof.M1 != M1_srv);

            BN_free(S_srv); BN_free(Avu); BN_free(vu); BN_free(u); BN_free(A);
            BN_free(B); BN_free(kv); BN_free(gb); BN_free(b); BN_free(v); BN_free(x);
            BN_free(k); BN_free(g); BN_free(N); BN_CTX_free(ctx);
        }
        std::cout << "  [OK] Apple GrandSlam SRP-6a (NoUsernameInX, pad256 g/A/B/S, M1/M2, s2k & s2k_fo)\n";
    }

    // 2d. Test Apple GSA apptokens "XYZ" AES-256-GCM decryption (16-byte IV + 3-byte AAD + 16-byte tag)
    {
        Bytes sk = Crypto::random_bytes(32);
        Bytes iv = Crypto::random_bytes(16);
        std::string aad_str = "XYZ";
        std::string plist_xml =
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
            "<plist version=\"1.0\"><dict><key>t</key><dict>"
            "<key>com.apple.gs.xcode.auth</key><dict><key>token</key><string>GS_TOKEN_12345</string></dict>"
            "</dict></dict></plist>";

        EVP_CIPHER_CTX* gctx = EVP_CIPHER_CTX_new();
        Bytes ct(plist_xml.size() + 16);
        Bytes tag(16);
        int l1 = 0, l2 = 0, aad_l = 0;
        CHECK(EVP_EncryptInit_ex(gctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1);
        CHECK(EVP_CIPHER_CTX_ctrl(gctx, EVP_CTRL_GCM_SET_IVLEN, 16, nullptr) == 1);
        CHECK(EVP_EncryptInit_ex(gctx, nullptr, nullptr, sk.data(), iv.data()) == 1);
        CHECK(EVP_EncryptUpdate(gctx, nullptr, &aad_l, reinterpret_cast<const uint8_t*>(aad_str.data()), 3) == 1);
        CHECK(EVP_EncryptUpdate(gctx, ct.data(), &l1, reinterpret_cast<const uint8_t*>(plist_xml.data()), static_cast<int>(plist_xml.size())) == 1);
        CHECK(EVP_EncryptFinal_ex(gctx, ct.data() + l1, &l2) == 1);
        ct.resize(static_cast<size_t>(l1 + l2));
        CHECK(EVP_CIPHER_CTX_ctrl(gctx, EVP_CTRL_GCM_GET_TAG, 16, tag.data()) == 1);
        EVP_CIPHER_CTX_free(gctx);

        Bytes envelope;
        envelope.insert(envelope.end(), aad_str.begin(), aad_str.end());
        envelope.insert(envelope.end(), iv.begin(), iv.end());
        envelope.insert(envelope.end(), ct.begin(), ct.end());
        envelope.insert(envelope.end(), tag.begin(), tag.end());

        Bytes plain;
        std::string gerr;
        CHECK(AppleAuthClient::decrypt_gsa_et_gcm(sk, envelope, plain, &gerr));
        auto parsed_et = Plist::parse(plain);
        CHECK(parsed_et && parsed_et->get("t") && parsed_et->get("t")->get("com.apple.gs.xcode.auth"));
        CHECK(parsed_et->get("t")->get("com.apple.gs.xcode.auth")->get("token")->as_string() == "GS_TOKEN_12345");
        std::cout << "  [OK] Apple GSA apptokens XYZ AES-256-GCM (16-byte IV) decryption\n";
    }

    // 2e. Test Paid .p12 tough edge cases: -nomac, mismatched/missing localKeyID (cert in ca stack),
    //     empty password, iOS smart-quote password, Base64-wrapped .p12, and ZIP with UTF-8 BOM / __MACOSX / bad profile!
    {
        SelfSignedTlsCert tls;
        CHECK(Crypto::generate_self_signed_tls("Apple Distribution: EdgeCase Cert (EDGE9999)", {}, tls));
        BIO* cbio = BIO_new_mem_buf(tls.cert_pem.data(), static_cast<int>(tls.cert_pem.size()));
        X509* x = PEM_read_bio_X509(cbio, nullptr, nullptr, nullptr);
        BIO_free(cbio);
        BIO* kbio = BIO_new_mem_buf(tls.key_pem.data(), static_cast<int>(tls.key_pem.size()));
        EVP_PKEY* pkey = PEM_read_bio_PrivateKey(kbio, nullptr, nullptr, nullptr);
        BIO_free(kbio);
        CHECK(x != nullptr && pkey != nullptr);

        auto serialize_p12 = [](PKCS12* p) -> Bytes {
            BIO* obio = BIO_new(BIO_s_mem());
            i2d_PKCS12_bio(obio, p);
            BUF_MEM* bp = nullptr;
            BIO_get_mem_ptr(obio, &bp);
            Bytes out(reinterpret_cast<uint8_t*>(bp->data), reinterpret_cast<uint8_t*>(bp->data) + bp->length);
            BIO_free(obio);
            return out;
        };

        // (a) No-MAC (-nomac, mac_iter = -1) .p12 -> decrypted via Layer 2 manual SafeBag unpacker!
        {
            PKCS12* nomac = PKCS12_create("nomac-pass", "NoMac Cert", pkey, x, nullptr, 0, 0, 0, -1, 0);
            CHECK(nomac != nullptr);
            Bytes b = serialize_p12(nomac);
            PKCS12_free(nomac);
            SigningCertificate out;
            std::string perr;
            CHECK(Crypto::parse_p12(b, "nomac-pass", out, &perr));
            CHECK(out.common_name.find("EdgeCase Cert") != std::string::npos);
            // Wrong password on -nomac MUST fail
            CHECK(!Crypto::parse_p12(b, "definitely-wrong", out, &perr));
        }

        // (b) Missing localKeyID .p12 (cert inside ca stack instead of *cert in OpenSSL PKCS12_parse!)
        {
            STACK_OF(X509)* only_ca = sk_X509_new_null();
            sk_X509_push(only_ca, X509_dup(x));
            PKCS12* no_kid = PKCS12_create("kid'pass-1", "NoLocalKeyID", pkey, nullptr, only_ca, 0, 0, 0, 0, 0);
            sk_X509_pop_free(only_ca, X509_free);
            CHECK(no_kid != nullptr);
            Bytes b = serialize_p12(no_kid);
            PKCS12_free(no_kid);

            SigningCertificate out;
            std::string perr;
            // Also verify iOS smart-quote (’) & smart-dash (–) normalization!
            CHECK(Crypto::parse_p12(b, "kid\xE2\x80\x99pass\xE2\x80\x93" "1", out, &perr));
            CHECK(out.common_name.find("EdgeCase Cert") != std::string::npos);

            // Also verify Base64-wrapped .p12 auto-decoding!
            std::string b64 = Plist::base64_encode(b.data(), b.size());
            Bytes b64_bytes(b64.begin(), b64.end());
            SigningCertificate out_b64;
            CHECK(Crypto::parse_p12(b64_bytes, "kid'pass-1", out_b64, &perr));
            CHECK(out_b64.common_name.find("EdgeCase Cert") != std::string::npos);
        }

        // (c) Empty password .p12
        {
            PKCS12* empty_p12 = PKCS12_create("", "EmptyPass", pkey, x, nullptr, 0, 0, 0, 0, 0);
            CHECK(empty_p12 != nullptr);
            Bytes b = serialize_p12(empty_p12);
            PKCS12_free(empty_p12);
            SigningCertificate out;
            std::string perr;
            CHECK(Crypto::parse_p12(b, "", out, &perr));
        }

        // (d) KravaSign .zip bundle with __MACOSX junk + UTF-8 BOM password.txt + RC2-40-CBC .p12 + .mobilecert
        {
            fs::path zsrc = tmp / "krava_zip_src";
            fs::create_directories(zsrc / "__MACOSX");
            std::ofstream(zsrc / "__MACOSX" / "._cert.p12", std::ios::binary) << "junk";

            PKCS12* rc2_p12 = PKCS12_create("krava-bom-77", "KravaBOM", pkey, x, nullptr,
                                            NID_pbe_WithSHA1And3_Key_TripleDES_CBC,
                                            NID_pbe_WithSHA1And40BitRC2_CBC, 2048, 1, 0);
            CHECK(rc2_p12 != nullptr);
            Bytes rc2_bytes = serialize_p12(rc2_p12);
            PKCS12_free(rc2_p12);
            std::ofstream(zsrc / "cert.p12", std::ios::binary).write(
                reinterpret_cast<const char*>(rc2_bytes.data()), static_cast<std::streamsize>(rc2_bytes.size()));

            // UTF-8 BOM + quoted password
            std::ofstream(zsrc / "password.txt", std::ios::binary) << "\xEF\xBB\xBFPassword: \"krava-bom-77\"\r\n";

            PlistDict prof;
            prof["UUID"] = PlistValue("AABBCCDD-1122-3344-5566-778899001122");
            prof["Name"] = PlistValue("KravaBOM Profile");
            prof["TeamName"] = PlistValue("KravaBOM Team");
            prof["TeamIdentifier"] = PlistValue(PlistArray{PlistValue("EDGE9999")});
            prof["ExpirationDate"] = PlistValue(PlistDate::from_unix_timestamp(static_cast<int64_t>(std::time(nullptr)) + 365LL * 86400LL));
            std::string pxml = Plist::to_xml(PlistValue(prof), true);
            std::ofstream(zsrc / "cert.mobilecert", std::ios::binary).write(pxml.data(), static_cast<std::streamsize>(pxml.size()));

            std::string zip_ok = (tmp / "krava_bom.zip").string();
            std::string zerr;
            CHECK(ZipArchive::create_from_directory(zsrc.string(), zip_ok, 0, nullptr, &zerr));

            Vault zv((tmp / "zip_vault").string());
            SigningCertificate zcert;
            CHECK(zv.import_cert_zip_bundle(zip_ok, "", zcert, &zerr));
            CHECK(zcert.team_id == "EDGE9999");

            // Now corrupt the .mobilecert and verify error is NOT falsely reported as wrong password!
            std::ofstream(zsrc / "cert.mobilecert", std::ios::binary) << "not-a-valid-profile";
            std::string zip_bad_prof = (tmp / "krava_bad_prof.zip").string();
            CHECK(ZipArchive::create_from_directory(zsrc.string(), zip_bad_prof, 0, nullptr, &zerr));
            std::string bad_err;
            CHECK(!zv.import_cert_zip_bundle(zip_bad_prof, "", zcert, &bad_err));
            CHECK(bad_err.find("wrong password") == std::string::npos);
            CHECK(bad_err.find("mobileprovision") != std::string::npos || bad_err.find("plist") != std::string::npos);
        }

        X509_free(x);
        EVP_PKEY_free(pkey);
        std::cout << "  [OK] .p12 -nomac, missing localKeyID, smart-quotes, Base64, empty pass & ZIP BOM/__MACOSX tests\n";
    }

    // 3. Test Paid Cert (.p12 + .mobilecert), Mach-O Dylib Injection, Mach-O CMS Code Signing, IPA Patch & Repack!
    {
        std::string p12_path, prov_path;
        CHECK(create_test_p12_and_mobilecert(tmp, p12_path, prov_path));

        // Build synthetic IPA containing binary Info.plist + synthetic arm64 Mach-O executable
        fs::path ipa_src = tmp / "src_ipa_tree";
        fs::path app_dir = ipa_src / "Payload" / "DemoApp.app";
        fs::create_directories(app_dir);

        PlistDict info;
        info["CFBundleIdentifier"] = PlistValue("com.example.demo");
        info["CFBundleDisplayName"] = PlistValue("DemoApp");
        info["CFBundleExecutable"] = PlistValue("DemoApp");
        info["CFBundleShortVersionString"] = PlistValue("1.2.3");
        info["CFBundleVersion"] = PlistValue("123");
        info["MinimumOSVersion"] = PlistValue("15.0");
        Bytes binfo = Plist::to_binary(PlistValue(info));
        std::ofstream(app_dir / "Info.plist", std::ios::binary).write(
            reinterpret_cast<const char*>(binfo.data()), static_cast<std::streamsize>(binfo.size()));

        Bytes macho = build_synthetic_macho64();
        std::ofstream(app_dir / "DemoApp", std::ios::binary).write(
            reinterpret_cast<const char*>(macho.data()), static_cast<std::streamsize>(macho.size()));

        // Also create a synthetic tweak .dylib
        fs::path tweak_path = tmp / "SuperTweak.dylib";
        std::ofstream(tweak_path, std::ios::binary).write(
            reinterpret_cast<const char*>(macho.data()), static_cast<std::streamsize>(macho.size()));

        std::string unsigned_ipa = (tmp / "DemoApp.ipa").string();
        std::string err;
        CHECK(ZipArchive::create_from_directory(ipa_src.string(), unsigned_ipa, 6, nullptr, &err));

        // Run full SidelioEngine pipeline (Vault import + IPA Inspect + Patch + Dylib Inject + CMS Mach-O Sign + Export!)
        SidelioEngine engine((tmp / "vault").string());
        SigningCertificate imported;
        CHECK(engine.vault().import_certificate("KravaSign Test", p12_path, "krava123", prov_path, imported, &err));
        CHECK(imported.team_id == "TEAM998877");
        CHECK(imported.days_remaining() >= 360);

        IPAInfo inspected;
        CHECK(engine.inspect_ipa(unsigned_ipa, inspected, &err));
        CHECK(inspected.bundle_id == "com.example.demo");
        CHECK(inspected.display_name == "DemoApp");

        SideloadRequest req;
        req.ipa_path = unsigned_ipa;
        req.method = InstallMethod::ExportSignedIpa;
        req.output_ipa_path = (tmp / "DemoApp_Signed.ipa").string();
        req.use_paid_cert = true;
        req.cert_vault_id = imported.id;
        req.patch.custom_display_name = "DemoApp Pro";
        req.patch.custom_bundle_id = "com.crepuscolo.demopro";
        req.patch.enable_file_sharing = true;
        req.patch.enable_jit_entitlement = true;
        req.patch.inject_tweaks = {tweak_path.string()};

        auto res = engine.execute_sideload(req);
        if (!res.success) {
            std::cerr << "Sideload failed: " << res.error_message << "\n";
            return 1;
        }
        CHECK(res.final_bundle_id == "com.crepuscolo.demopro");
        CHECK(fs::exists(req.output_ipa_path));

        // Re-inspect signed IPA & verify LC_LOAD_DYLIB injection, embedded.mobileprovision, and _CodeSignature/CodeResources!
        IPAInfo signed_info;
        CHECK(engine.inspect_ipa(req.output_ipa_path, signed_info, &err));
        CHECK(signed_info.bundle_id == "com.crepuscolo.demopro");
        CHECK(signed_info.display_name == "DemoApp Pro");
        CHECK(signed_info.file_sharing_enabled == true);

        Bytes code_res, emb_prov, signed_bin;
        CHECK(ZipArchive::read_entry(req.output_ipa_path, "Payload/DemoApp.app/_CodeSignature/CodeResources", code_res, &err));
        CHECK(ZipArchive::read_entry(req.output_ipa_path, "Payload/DemoApp.app/embedded.mobileprovision", emb_prov, &err));
        CHECK(ZipArchive::read_entry(req.output_ipa_path, "Payload/DemoApp.app/DemoApp", signed_bin, &err));

        fs::path verify_bin = tmp / "verify_exec";
        std::ofstream(verify_bin, std::ios::binary).write(
            reinterpret_cast<const char*>(signed_bin.data()), static_cast<std::streamsize>(signed_bin.size()));
        auto dylibs = MachoSigner::list_linked_dylibs(verify_bin.string());
        CHECK(dylibs.size() == 1 && dylibs[0] == "@executable_path/Frameworks/SuperTweak.dylib");
        CHECK(signed_bin.size() > macho.size()); // Embedded CMS SuperBlob appended!
        std::cout << "  [OK] Paid .p12 + .mobilecert import, Dylib Injection, Mach-O CMS Code Signing & IPA Repack\n";

        // 3b. Test v1.1.0 features: Clone App, Strip Min iOS, Remove URL Schemes, Universal iPad, Fast Store (0), and active_cert_id persistence
        {
            // Persist active_cert_id and default_compression and verify reload
            engine.vault().active_cert_id = imported.id;
            engine.vault().default_compression = 0;
            CHECK(engine.vault().save());

            SidelioEngine engine2((tmp / "vault").string());
            CHECK(engine2.vault().active_cert_id == imported.id);
            CHECK(engine2.vault().default_compression == 0);

            // Add CFBundleURLTypes to Info.plist to verify remove_url_schemes
            fs::path clone_src = tmp / "clone_ipa_tree";
            fs::path clone_app = clone_src / "Payload" / "CloneTest.app";
            fs::create_directories(clone_app);
            PlistDict cinfo;
            cinfo["CFBundleIdentifier"] = PlistValue("com.example.original");
            cinfo["CFBundleDisplayName"] = PlistValue("OriginalApp");
            cinfo["CFBundleExecutable"] = PlistValue("CloneTest");
            cinfo["CFBundleShortVersionString"] = PlistValue("2.0");
            cinfo["MinimumOSVersion"] = PlistValue("17.4");
            cinfo["CFBundleURLTypes"] = PlistValue(PlistArray{PlistValue("demo-scheme")});
            Bytes cbinfo = Plist::to_binary(PlistValue(cinfo));
            std::ofstream(clone_app / "Info.plist", std::ios::binary).write(
                reinterpret_cast<const char*>(cbinfo.data()), static_cast<std::streamsize>(cbinfo.size()));
            std::ofstream(clone_app / "CloneTest", std::ios::binary).write(
                reinterpret_cast<const char*>(macho.data()), static_cast<std::streamsize>(macho.size()));

            std::string clone_in = (tmp / "CloneIn.ipa").string();
            CHECK(ZipArchive::create_from_directory(clone_src.string(), clone_in, 0, nullptr, &err));

            SideloadRequest creq;
            creq.ipa_path = clone_in;
            creq.method = InstallMethod::ExportSignedIpa;
            creq.output_ipa_path = (tmp / "CloneOut.ipa").string();
            creq.use_paid_cert = true;
            creq.cert_vault_id = imported.id;
            creq.patch.clone_app = true;
            creq.patch.strip_min_ios = true;
            creq.patch.remove_url_schemes = true;
            creq.patch.force_ipad_fullscreen = true;
            creq.patch.compression_level = 0;

            auto cres = engine2.execute_sideload(creq);
            CHECK(cres.success);
            CHECK(cres.final_bundle_id == "com.example.original.clone2");
            CHECK(cres.final_display_name == "OriginalApp 2");

            Bytes patched_plist_raw;
            CHECK(ZipArchive::read_entry(creq.output_ipa_path, "Payload/CloneTest.app/Info.plist", patched_plist_raw, &err));
            auto pp = Plist::parse(patched_plist_raw, &err);
            CHECK(pp && pp->is_dict());
            CHECK(pp->get("MinimumOSVersion")->as_string() == "14.0");
            CHECK(!pp->contains("CFBundleURLTypes"));
            CHECK(pp->contains("UIDeviceFamily") && pp->get("UIDeviceFamily")->as_array().size() == 2);
            CHECK(pp->get("UIRequiresFullScreen")->as_bool() == false);
            std::cout << "  [OK] v1.1.0 Clone App, Strip Min iOS, Remove URL Schemes, Universal iPad & Fast Store (0)\n";
        }

        // 4. Test OtaRelayServer manifest & live HTTP roundtrip!
        OtaRelayServer relay;
        RelayServerConfig rcfg;
        rcfg.bind_address = "127.0.0.1";
        rcfg.port = 18443;
        rcfg.use_https = false;
        rcfg.storage_dir = (tmp / "relay_store").string();
        CHECK(relay.start(rcfg, nullptr, &err));
        std::string health_info;
        CHECK(OtaRelayServer::ping_relay("http://127.0.0.1:18443", health_info));
        std::string itms_url;
        CHECK(OtaRelayServer::upload_to_relay("http://127.0.0.1:18443", req.output_ipa_path,
                                               "com.crepuscolo.demopro", "DemoApp Pro", "1.2.3", "",
                                               itms_url, nullptr, &err));
        CHECK(itms_url.rfind("itms-services://?action=download-manifest&url=", 0) == 0);
        relay.stop();
        std::cout << "  [OK] Zero-Trust OTA Relay Server upload & itms-services:// manifest generation\n";

        // 5. Test PairRecord multi-format parser (XML <string> PEM, nested PairRecord dict, JSON Jitterbug/SideStore/pymobiledevice3!)
        {
            const std::string fake_cert = "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END CERTIFICATE-----\n";
            const std::string fake_key  = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\n";

            // (a) XML plist where HostCertificate & HostPrivateKey are <string> PEM instead of <data>
            {
                PlistDict pd;
                pd["HostID"] = PlistValue("HOST-STRING-PEM-001");
                pd["SystemBUID"] = PlistValue("BUID-001");
                pd["HostCertificate"] = PlistValue(fake_cert);
                pd["HostPrivateKey"] = PlistValue(fake_key);
                std::string xml = Plist::to_xml(PlistValue(pd), true);
                Bytes raw(xml.begin(), xml.end());
                std::string perr;
                auto pr = PairRecord::from_plist_bytes(raw, &perr);
                CHECK(pr.has_value());
                CHECK(pr->host_id == "HOST-STRING-PEM-001");
                CHECK(std::string(pr->host_cert_pem.begin(), pr->host_cert_pem.end()) == fake_cert);
                CHECK(std::string(pr->host_key_pem.begin(), pr->host_key_pem.end()) == fake_key);
            }

            // (b) Nested {"PairRecord": {...}} dictionary + binary plist
            {
                PlistDict inner;
                inner["HostID"] = PlistValue("HOST-NESTED-002");
                inner["HostCertificate"] = PlistValue(Bytes(fake_cert.begin(), fake_cert.end()));
                inner["HostPrivateKey"] = PlistValue(Bytes(fake_key.begin(), fake_key.end()));
                PlistDict outer;
                outer["PairRecord"] = PlistValue(std::move(inner));
                Bytes bplist = Plist::to_binary(PlistValue(outer));
                std::string perr;
                auto pr = PairRecord::from_plist_bytes(bplist, &perr);
                CHECK(pr.has_value());
                CHECK(pr->host_id == "HOST-NESTED-002");
            }

            // (c) JSON pairing file (JitterbugPair / SideStore / StikDebug / pymobiledevice3 format)
            {
                std::string cert_b64 = Plist::base64_encode(reinterpret_cast<const uint8_t*>(fake_cert.data()), fake_cert.size());
                std::string key_b64 = Plist::base64_encode(reinterpret_cast<const uint8_t*>(fake_key.data()), fake_key.size());
                std::string json_pair = "{\"host_id\":\"HOST-JSON-003\",\"host_certificate\":\"" + cert_b64 +
                                        "\",\"host_private_key\":\"" + key_b64 + "\"}";
                Bytes raw(json_pair.begin(), json_pair.end());
                std::string perr;
                auto pr = PairRecord::from_plist_bytes(raw, &perr);
                CHECK(pr.has_value());
                CHECK(pr->host_id == "HOST-JSON-003");
                CHECK(std::string(pr->host_cert_pem.begin(), pr->host_cert_pem.end()) == fake_cert);
                CHECK(std::string(pr->host_key_pem.begin(), pr->host_key_pem.end()) == fake_key);
            }

            // (d) Missing fields produce clear diagnostic + KSign hint
            {
                std::string bad = "{\"HostID\":\"ONLY-ID\"}";
                Bytes raw(bad.begin(), bad.end());
                std::string perr;
                auto pr = PairRecord::from_plist_bytes(raw, &perr);
                CHECK(!pr.has_value());
                CHECK(perr.find("HostCertificate") != std::string::npos);
                CHECK(perr.find("HostPrivateKey") != std::string::npos);
                CHECK(perr.find("KSign") != std::string::npos);
            }
            std::cout << "  [OK] PairRecord multi-format parser (XML <string> PEM, nested bplist, JSON Jitterbug/SideStore)\n";
        }

        // 6. Test KSign / Feather Zero-Pairing Local HTTP Server (HEAD, Range 206, Stealth Carbon Safari handoff,
        //    DeliveryCallback, ephemeral port fallback & end-to-end SidelioEngine LocalHttpsOta with NO pairing file!)
        {
            OtaRelayServer ksign_srv;
            std::atomic<int> dl_started{0};
            std::atomic<int> dl_delivered{0};
            ksign_srv.set_delivery_callback([&](const std::string&, const std::string& ev) {
                if (ev == "downloading") dl_started.fetch_add(1);
                if (ev == "delivered") dl_delivered.fetch_add(1);
            });

            RelayServerConfig kcfg;
            kcfg.bind_address = "127.0.0.1";
            kcfg.port = 0; // Ephemeral port via bind_to_any_port
            kcfg.use_https = false;
            kcfg.storage_dir = (tmp / "ksign_ota").string();
            CHECK(ksign_srv.start(kcfg, nullptr, &err));
            CHECK(ksign_srv.port() > 0);

            std::string k_itms, k_page;
            ksign_srv.register_ksign_local_ipa(
                req.output_ipa_path, "com.crepuscolo.demopro", "DemoApp Pro", "1.2.3",
                "https://api.palera.in/genPlist", k_itms, k_page, false);

            CHECK(k_itms.rfind("itms-services://?action=download-manifest&url=https%3A%2F%2Fapi.palera.in%2FgenPlist%3F", 0) == 0);
            CHECK(k_itms.find("fetchurl%3Dhttp%253A%252F%252F127.0.0.1") != std::string::npos);
            CHECK(k_page.rfind("http://127.0.0.1:" + std::to_string(ksign_srv.port()) + "/install/", 0) == 0);

            std::string token = k_page.substr(k_page.rfind('/') + 1);
            std::ifstream orig_ifs(req.output_ipa_path, std::ios::binary);
            std::string orig_bytes((std::istreambuf_iterator<char>(orig_ifs)), std::istreambuf_iterator<char>());
            CHECK(orig_bytes.size() > 128);

            httplib::Client cli("127.0.0.1", ksign_srv.port());
            cli.set_connection_timeout(5);
            cli.set_read_timeout(10);

            // (a) Stealth Carbon Safari handoff page (/install/<token>)
            auto page_res = cli.Get("/install/" + token);
            CHECK(page_res && page_res->status == 200);
            CHECK(page_res->body.find("#070708") != std::string::npos);
            CHECK(page_res->body.find("window.location=") != std::string::npos);
            CHECK(page_res->body.find("itms-services://") != std::string::npos);

            // (b) HEAD request to /ota/<token>/app.ipa (iOS itunesstored probes size first, must NOT fire delivered!)
            auto head_res = cli.Head("/ota/" + token + "/app.ipa");
            CHECK(head_res && head_res->status == 200);
            CHECK(head_res->get_header_value("Accept-Ranges") == "bytes");
            CHECK(std::stoull(head_res->get_header_value("Content-Length")) == orig_bytes.size());
            CHECK(dl_delivered.load() == 0);

            // (c) Range request (206 Partial Content) used by iOS appstored
            httplib::Headers rhdr = {{"Range", "bytes=0-63"}};
            auto range_res = cli.Get("/ota/" + token + "/app.ipa", rhdr);
            CHECK(range_res && range_res->status == 206);
            CHECK(range_res->body.size() == 64);
            CHECK(range_res->body == orig_bytes.substr(0, 64));

            // (d) Full GET download matches signed IPA byte-for-byte & fires DeliveryCallback!
            auto full_res = cli.Get("/ota/" + token + "/app.ipa");
            CHECK(full_res && full_res->status == 200);
            CHECK(full_res->body == orig_bytes);
            CHECK(dl_started.load() >= 1);
            CHECK(dl_delivered.load() >= 1);
            ksign_srv.stop();

            // (e) End-to-end SidelioEngine LocalHttpsOta with Paid cert & ZERO pairing file + Vault persistence!
            engine.vault().pairing_file_path.clear();
            engine.vault().ksign_plist_server = "https://api.palera.in/genPlist";
            engine.vault().ksign_use_lan_ip = false;
            CHECK(engine.vault().save());

            SidelioEngine engine_ksign((tmp / "vault").string());
            CHECK(engine_ksign.vault().ksign_plist_server == "https://api.palera.in/genPlist");
            CHECK(engine_ksign.vault().ksign_use_lan_ip == false);

            SideloadRequest kreq;
            kreq.ipa_path = unsigned_ipa;
            kreq.method = InstallMethod::LocalHttpsOta;
            kreq.use_paid_cert = true;
            kreq.cert_vault_id = imported.id;
            kreq.patch.compression_level = 0;

            auto kres = engine_ksign.execute_sideload(kreq);
            CHECK(kres.success);
            CHECK(kres.ota_itms_url.rfind("itms-services://?action=download-manifest&url=", 0) == 0);
            CHECK(kres.ota_install_page_url.find("/install/") != std::string::npos);
            engine_ksign.local_relay().stop();
            std::cout << "  [OK] KSign Zero-Pair local HTTP server (HEAD, Range 206, Safari handoff, DeliveryCallback, no pairing file!)\n";
        }
    }

    fs::remove_all(tmp);
    std::cout << "[PASS] All Sidelio Core C++20 tests passed!\n";
    return 0;
}
