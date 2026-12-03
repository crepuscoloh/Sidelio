#import "SidelioBridge.h"
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#include <memory>

@implementation SidelioBridge {
    std::unique_ptr<sidelio::SidelioEngine> _engine;
}

+ (instancetype)shared {
    static SidelioBridge *instance = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        instance = [[SidelioBridge alloc] init];
    });
    return instance;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        NSString *docs = [self documentsDir];
        NSString *vaultDir = [docs stringByAppendingPathComponent:@"SidelioVault"];
        [[NSFileManager defaultManager] createDirectoryAtPath:vaultDir
                                  withIntermediateDirectories:YES
                                                   attributes:nil
                                                        error:nil];
        [[NSFileManager defaultManager] createDirectoryAtPath:[self importedDir]
                                  withIntermediateDirectories:YES
                                                   attributes:nil
                                                        error:nil];
        _engine = std::make_unique<sidelio::SidelioEngine>([vaultDir UTF8String]);
        _onDeviceEngineMode = _engine->vault().certificates().empty() ? 0 : 1;
        if (!_engine->vault().accounts().empty()) {
            _pendingAppleId = [NSString stringWithUTF8String:_engine->vault().accounts().front().apple_id.c_str()];
        }
    }
    return self;
}

- (sidelio::SidelioEngine &)engine {
    return *_engine;
}

- (NSString *)documentsDir {
    NSArray<NSString *> *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    return paths.firstObject ?: NSTemporaryDirectory();
}

- (NSString *)importedDir {
    return [[self documentsDir] stringByAppendingPathComponent:@"Imported"];
}

// CRITICAL FIX FOR iOS 15–26:
// Always pass `asCopy:YES` plus `UTTypeItem`, `UTTypeData`, Apple system UTIs (`com.apple.itunes.ipa`,
// `com.apple.mobileprovision`), and explicit `[UTType typeWithFilenameExtension:ext conformingToType:UTTypeData]`!
// Without `asCopy:YES`, iOS Files disables/ignores taps or denies sandbox reads on .ipa/.p12/.mobilecert/.zip/.dylib/.deb!
+ (UIDocumentPickerViewController *)makeFilePickerWithDelegate:(id<UIDocumentPickerDelegate>)delegate {
    NSMutableArray<UTType *> *types = [NSMutableArray arrayWithObjects:
        UTTypeItem,
        UTTypeData,
        UTTypeContent,
        UTTypeArchive,
        UTTypeZIP,
        UTTypePKCS12,
        UTTypePropertyList,
        UTTypePNG,
        UTTypeJPEG,
        nil];

    NSArray<NSString *> *knownIds = @[
        @"com.apple.itunes.ipa",
        @"com.apple.mobileprovision",
        @"com.rsa.pkcs-12",
        @"com.crepuscolo.sidelio.ipa",
        @"com.crepuscolo.sidelio.mobilecert",
        @"com.crepuscolo.sidelio.tweak",
    ];
    for (NSString *ident in knownIds) {
        UTType *t = [UTType typeWithIdentifier:ident];
        if (t && ![types containsObject:t]) {
            [types addObject:t];
        }
    }

    NSArray<NSString *> *exts = @[
        @"ipa", @"tipa", @"zip",
        @"p12", @"pfx", @"mobileprovision", @"mobilecert",
        @"dylib", @"deb", @"mobiledevicepairing", @"plist", @"png"
    ];
    for (NSString *ext in exts) {
        UTType *t = [UTType typeWithFilenameExtension:ext conformingToType:UTTypeData];
        if (!t) t = [UTType typeWithFilenameExtension:ext];
        if (t && ![types containsObject:t]) {
            [types addObject:t];
        }
    }

    UIDocumentPickerViewController *picker =
        [[UIDocumentPickerViewController alloc] initForOpeningContentTypes:types asCopy:YES];
    picker.delegate = delegate;
    picker.allowsMultipleSelection = NO;
    picker.shouldShowFileExtensions = YES;
    picker.modalPresentationStyle = UIModalPresentationFormSheet;
    return picker;
}

- (NSString *)importInboxFile:(NSURL *)url error:(NSString *__autoreleasing *)outError {
    if (!url) {
        if (outError) *outError = @"URL file non valido";
        return nil;
    }

    BOOL scoped = [url startAccessingSecurityScopedResource];
    NSString *inbox = [self importedDir];
    [[NSFileManager defaultManager] createDirectoryAtPath:inbox withIntermediateDirectories:YES attributes:nil error:nil];

    NSString *fileName = url.lastPathComponent;
    if (fileName.length == 0) fileName = @"imported_file.dat";
    NSString *destPath = [inbox stringByAppendingPathComponent:fileName];
    NSURL *destURL = [NSURL fileURLWithPath:destPath];

    auto copyOrStream = ^BOOL(NSURL *srcURL, NSError **errOut) {
        NSFileManager *fm = [NSFileManager defaultManager];
        if ([srcURL.path isEqualToString:destPath]) return YES;
        [fm removeItemAtURL:destURL error:nil];
        if ([fm copyItemAtURL:srcURL toURL:destURL error:errOut]) {
            return YES;
        }
        // Streaming chunked copy fallback (handles cross-container edge cases + multi-GB IPAs safely)
        NSInputStream *inStream = [NSInputStream inputStreamWithURL:srcURL];
        NSOutputStream *outStream = [NSOutputStream outputStreamWithURL:destURL append:NO];
        if (!inStream || !outStream) return NO;
        [inStream open];
        [outStream open];
        uint8_t buf[65536];
        BOOL ok = YES;
        while (YES) {
            NSInteger n = [inStream read:buf maxLength:sizeof(buf)];
            if (n < 0) {
                if (errOut) *errOut = inStream.streamError;
                ok = NO;
                break;
            }
            if (n == 0) break;
            NSInteger written = 0;
            while (written < n) {
                NSInteger w = [outStream write:(buf + written) maxLength:(NSUInteger)(n - written)];
                if (w <= 0) {
                    if (errOut) *errOut = outStream.streamError;
                    ok = NO;
                    break;
                }
                written += w;
            }
            if (!ok) break;
        }
        [inStream close];
        [outStream close];
        if (!ok) [fm removeItemAtURL:destURL error:nil];
        return ok;
    };

    __block BOOL success = NO;
    __block NSError *copyErr = nil;

    // Fast path for already-materialized local temp copy (asCopy:YES)
    if (url.isFileURL && [[NSFileManager defaultManager] isReadableFileAtPath:url.path]) {
        NSError *directErr = nil;
        if (copyOrStream(url, &directErr)) {
            success = YES;
        } else {
            copyErr = directErr;
        }
    }

    // Coordinated read fallback for iCloud Drive / FileProvider / Share Sheet URLs
    if (!success) {
        NSFileCoordinator *coordinator = [[NSFileCoordinator alloc] initWithFilePresenter:nil];
        NSError *coordErr = nil;
        [coordinator coordinateReadingItemAtURL:url
                                        options:NSFileCoordinatorReadingWithoutChanges
                                          error:&coordErr
                                     byAccessor:^(NSURL *newURL) {
            NSError *innerErr = nil;
            if (copyOrStream(newURL, &innerErr)) {
                success = YES;
                copyErr = nil;
            } else {
                copyErr = innerErr;
            }
        }];
        if (!success && !copyErr) copyErr = coordErr;
    }

    if (scoped) [url stopAccessingSecurityScopedResource];

    if (!success) {
        if (outError) {
            *outError = copyErr ? copyErr.localizedDescription : @"Impossibile copiare il file selezionato";
        }
        return nil;
    }
    return destPath;
}

- (NSArray<NSString *> *)listLocalIpaPaths {
    NSMutableArray<NSString *> *results = [NSMutableArray array];
    NSFileManager *fm = [NSFileManager defaultManager];
    NSArray<NSString *> *dirs = @[
        [self documentsDir],
        [self importedDir],
        [[[self documentsDir] stringByAppendingPathComponent:@"SidelioVault"] stringByAppendingPathComponent:@"signed_ipas"],
    ];
    NSMutableSet<NSString *> *seen = [NSMutableSet set];
    for (NSString *dir in dirs) {
        NSArray<NSString *> *items = [fm contentsOfDirectoryAtPath:dir error:nil];
        for (NSString *name in items) {
            NSString *ext = name.pathExtension.lowercaseString;
            if ([ext isEqualToString:@"ipa"] || [ext isEqualToString:@"tipa"]) {
                NSString *full = [dir stringByAppendingPathComponent:name];
                if (![seen containsObject:full]) {
                    [seen addObject:full];
                    [results addObject:full];
                }
            }
        }
    }
    [results sortUsingComparator:^NSComparisonResult(NSString *a, NSString *b) {
        NSDictionary *aa = [fm attributesOfItemAtPath:a error:nil];
        NSDictionary *bb = [fm attributesOfItemAtPath:b error:nil];
        NSDate *da = aa[NSFileModificationDate] ?: [NSDate distantPast];
        NSDate *db = bb[NSFileModificationDate] ?: [NSDate distantPast];
        return [db compare:da];
    }];
    return results;
}

- (const sidelio::SigningCertificate *)activeCertificate {
    auto &vault = _engine->vault();
    if (vault.certificates().empty()) return nullptr;
    if (!vault.active_cert_id.empty()) {
        if (const auto *found = vault.find_certificate(vault.active_cert_id)) return found;
    }
    return &vault.certificates().front();
}

- (UIImage *)imageFromRGBA:(const sidelio::Bytes &)rgba width:(int)w height:(int)h {
    if (rgba.empty() || w <= 0 || h <= 0) return nil;
    CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
    CGContextRef ctx = CGBitmapContextCreate(
        const_cast<uint8_t *>(rgba.data()), (size_t)w, (size_t)h, 8, (size_t)w * 4,
        cs, kCGImageAlphaPremultipliedLast | kCGBitmapByteOrder32Big);
    CGImageRef cg = CGBitmapContextCreateImage(ctx);
    UIImage *img = cg ? [UIImage imageWithCGImage:cg] : nil;
    if (cg) CGImageRelease(cg);
    CGContextRelease(ctx);
    CGColorSpaceRelease(cs);
    return img;
}

@end
