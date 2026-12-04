#import <UIKit/UIKit.h>
#include "sidelio/sidelio_engine.hpp"

@interface SidelioBridge : NSObject

+ (instancetype)shared;
- (sidelio::SidelioEngine &)engine;
- (NSString *)documentsDir;
- (NSString *)importedDir;

// FIXED iOS file picker (asCopy:YES + full UTType list + extension visibility!)
+ (UIDocumentPickerViewController *)makeFilePickerWithDelegate:(id<UIDocumentPickerDelegate>)delegate;

// Bulletproof file importer using NSFileCoordinator + NSData fallback
- (NSString *)importInboxFile:(NSURL *)url error:(NSString *__autoreleasing *)outError;

// Scan On My iPhone -> Sidelio (Documents/, Imported/, SidelioVault/signed_ipas/) for local .ipa/.tipa files
- (NSArray<NSString *> *)listLocalIpaPaths;

- (UIImage *)imageFromRGBA:(const sidelio::Bytes &)rgba width:(int)w height:(int)h;

// Active paid certificate helper
- (const sidelio::SigningCertificate *)activeCertificate;

// KSign / Feather background keep-alive so iOS keeps the local HTTP server running
// while appstored / itunesstored streams the signed IPA to the Home Screen
- (void)startInstallBackgroundKeepAlive;
- (void)stopInstallBackgroundKeepAlive;

@property (nonatomic, assign) NSInteger onDeviceEngineMode; // 0 = KSign Zero-Pair (Default), 1 = Loopback VPN, 2 = Relay Server
@property (nonatomic, copy) NSString *activeIpaPath;
@property (nonatomic, copy) NSString *lastSignedIpaPath;
@property (nonatomic, copy) NSString *lastOtaItmsUrl;
@property (nonatomic, copy) NSString *lastOtaInstallPageUrl;
@property (nonatomic, copy) NSString *pendingAppleId;
@property (nonatomic, copy) NSString *pendingApplePassword;

@end
