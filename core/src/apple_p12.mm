#include <TargetConditionals.h>

#if defined(__APPLE__) && TARGET_OS_IPHONE

#import <Foundation/Foundation.h>
#import <Security/Security.h>

#include "sidelio/types.hpp"

#include <string>
#include <vector>

namespace sidelio {

// Native Apple iOS Security.framework PKCS#12 (.p12) decoder fallback.
// Uses SecPKCS12Import (the exact same native parser as iOS Settings, Feather, ESign, and AltStore)
// so every valid .p12 (RC2-40-CBC, 3DES, AES-256, PBES2, Keychain, KravaSign, MapleSign, etc.)
// decrypts cleanly on iOS without Keychain prompts.
bool ios_native_parse_p12(const Bytes& p12_bytes,
                          const std::vector<std::string>& password_candidates,
                          Bytes& out_cert_der,
                          Bytes& out_key_raw,
                          bool& out_is_ec_key,
                          std::vector<Bytes>& out_ca_chain_der,
                          std::string* out_err) {
    out_cert_der.clear();
    out_key_raw.clear();
    out_is_ec_key = false;
    out_ca_chain_der.clear();

    if (p12_bytes.empty()) {
        if (out_err) *out_err = "Empty .p12 buffer";
        return false;
    }

    @autoreleasepool {
        NSData *p12Data = [NSData dataWithBytes:p12_bytes.data() length:p12_bytes.size()];
        OSStatus first_err = errSecSuccess;
        bool saw_auth_failed = false;

        for (const auto& pwd : password_candidates) {
            NSString *passStr = [NSString stringWithUTF8String:pwd.c_str()];
            if (!passStr) passStr = @"";

            NSDictionary *options = @{ (__bridge id)kSecImportExportPassphrase: passStr };
            CFArrayRef rawItems = NULL;
            OSStatus status = SecPKCS12Import((__bridge CFDataRef)p12Data,
                                              (__bridge CFDictionaryRef)options,
                                              &rawItems);
            if (status != errSecSuccess || rawItems == NULL) {
                if (rawItems != NULL) CFRelease(rawItems);
                if (first_err == errSecSuccess) first_err = status;
                if (status == errSecAuthFailed) saw_auth_failed = true;
                continue;
            }

            NSArray *items = CFBridgingRelease(rawItems);
            for (id itemObj in items) {
                if (![itemObj isKindOfClass:[NSDictionary class]]) continue;
                NSDictionary *dict = (NSDictionary *)itemObj;
                id idObj = dict[(__bridge id)kSecImportItemIdentity];
                if (!idObj) continue;
                SecIdentityRef identity = (__bridge SecIdentityRef)idObj;

                SecCertificateRef certRef = NULL;
                if (SecIdentityCopyCertificate(identity, &certRef) != errSecSuccess || !certRef) {
                    continue;
                }
                NSData *certData = CFBridgingRelease(SecCertificateCopyData(certRef));
                CFRelease(certRef);
                if (!certData || certData.length == 0) continue;

                SecKeyRef keyRef = NULL;
                if (SecIdentityCopyPrivateKey(identity, &keyRef) != errSecSuccess || !keyRef) {
                    continue;
                }

                bool is_ec = false;
                NSDictionary *attrs = CFBridgingRelease(SecKeyCopyAttributes(keyRef));
                if (attrs) {
                    id keyType = attrs[(__bridge id)kSecAttrKeyType];
                    if ([keyType isEqual:(__bridge id)kSecAttrKeyTypeECSECPrimeRandom] ||
                        [keyType isEqual:(__bridge id)kSecAttrKeyTypeEC]) {
                        is_ec = true;
                    }
                }

                CFErrorRef cfErr = NULL;
                NSData *keyData = CFBridgingRelease(SecKeyCopyExternalRepresentation(keyRef, &cfErr));
                CFRelease(keyRef);
                if (!keyData || keyData.length == 0) {
                    if (cfErr) {
                        NSError *nsErr = CFBridgingRelease(cfErr);
                        if (out_err && out_err->empty()) {
                            *out_err = std::string("iOS SecKeyCopyExternalRepresentation failed: ") +
                                       (nsErr.localizedDescription ? nsErr.localizedDescription.UTF8String : "unknown");
                        }
                    }
                    continue;
                }

                const uint8_t *cb = static_cast<const uint8_t *>(certData.bytes);
                out_cert_der.assign(cb, cb + certData.length);
                const uint8_t *kb = static_cast<const uint8_t *>(keyData.bytes);
                out_key_raw.assign(kb, kb + keyData.length);
                out_is_ec_key = is_ec;

                NSArray *chain = dict[(__bridge id)kSecImportItemCertChain];
                if ([chain isKindOfClass:[NSArray class]]) {
                    for (id caObj in chain) {
                        SecCertificateRef caRef = (__bridge SecCertificateRef)caObj;
                        NSData *caData = CFBridgingRelease(SecCertificateCopyData(caRef));
                        if (!caData || caData.length == 0) continue;
                        if ([caData isEqualToData:certData]) continue;
                        const uint8_t *cab = static_cast<const uint8_t *>(caData.bytes);
                        out_ca_chain_der.emplace_back(cab, cab + caData.length);
                    }
                }
                return true;
            }
        }

        if (out_err && out_err->empty()) {
            if (saw_auth_failed || first_err == errSecAuthFailed) {
                *out_err = "SecPKCS12Import: errSecAuthFailed (-25293, wrong password)";
            } else {
                *out_err = "SecPKCS12Import failed (OSStatus " + std::to_string(static_cast<int>(first_err)) + ")";
            }
        }
        return false;
    }
}

} // namespace sidelio

#endif // defined(__APPLE__) && TARGET_OS_IPHONE
