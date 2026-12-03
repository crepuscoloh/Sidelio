#include "sidelio/apple_auth.hpp"
#include "sidelio/crypto.hpp"
#include "sidelio/ipa_patcher.hpp"
#include "sidelio/macho_signer.hpp"
#include "sidelio/ota_relay.hpp"
#include "sidelio/plist.hpp"
#include "sidelio/sidelio_engine.hpp"
#include "sidelio/zip_archive.hpp"

#include <cassert>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>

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
        std::cout << "  [OK] Legacy RC2-40-CBC / 3DES PKCS#12 (.p12) decryption via OpenSSL 3 legacy provider\n";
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
    }

    fs::remove_all(tmp);
    std::cout << "[PASS] All Sidelio Core C++20 tests passed!\n";
    return 0;
}
