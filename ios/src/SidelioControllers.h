#import <UIKit/UIKit.h>

@interface SideloadStudioVC : UIViewController <UIDocumentPickerDelegate>
- (void)loadIpaAtPath:(NSString *)path;
@end

@interface CertVaultVC : UIViewController <UIDocumentPickerDelegate>
- (void)reloadVaultUI;
@end

@interface SourcesVC : UIViewController
@end

@interface OnDeviceEngineVC : UIViewController <UIDocumentPickerDelegate>
@end

@interface CreditsVC : UIViewController
@end

@interface AppDelegate : UIResponder <UIApplicationDelegate>
@property (nonatomic, strong) UIWindow *window;
@end
