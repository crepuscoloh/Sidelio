#import <UIKit/UIKit.h>
#include "sidelio/sidelio_engine.hpp"

@interface SidelioBridge : NSObject

+ (instancetype)shared;
- (sidelio::SidelioEngine &)engine;
- (NSString *)documentsDir;
- (NSString *)importInboxFile:(NSURL *)url;
- (UIImage *)imageFromRGBA:(const sidelio::Bytes &)rgba width:(int)w height:(int)h;

// Tri-Core On-Device Install Engine Mode:
// 0 = Loopback Lockdown VPN (Free Apple ID + Paid Cert, 100% On-Device)
// 1 = Local HTTPS Ghost-Server (itms-services://, Paid Cert, 100% On-Device)
// 2 = Sidelio Zero-Trust Relay Server (itms-services://, Paid Cert)
@property (nonatomic, assign) NSInteger onDeviceEngineMode;
@property (nonatomic, copy) NSString *activeIpaPath;
@property (nonatomic, copy) NSString *pendingAppleId;
@property (nonatomic, copy) NSString *pendingApplePassword;

@end
