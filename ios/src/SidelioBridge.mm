#import "SidelioBridge.h"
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
        _engine = std::make_unique<sidelio::SidelioEngine>([vaultDir UTF8String]);
        // Default to Local HTTPS Ghost-Server if user has paid certs, else Loopback VPN
        _onDeviceEngineMode = _engine->vault().certificates().empty() ? 0 : 1;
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

- (NSString *)importInboxFile:(NSURL *)url {
    BOOL scoped = [url startAccessingSecurityScopedResource];
    NSString *inbox = [[self documentsDir] stringByAppendingPathComponent:@"Imported"];
    [[NSFileManager defaultManager] createDirectoryAtPath:inbox withIntermediateDirectories:YES attributes:nil error:nil];
    NSString *dest = [inbox stringByAppendingPathComponent:url.lastPathComponent ?: @"file.dat"];
    [[NSFileManager defaultManager] removeItemAtPath:dest error:nil];
    NSError *err = nil;
    [[NSFileManager defaultManager] copyItemAtURL:url toURL:[NSURL fileURLWithPath:dest] error:&err];
    if (scoped) [url stopAccessingSecurityScopedResource];
    return err ? nil : dest;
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
