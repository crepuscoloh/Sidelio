#import "SidelioControllers.h"
#import "SidelioBridge.h"
#import "SidelioTheme.h"

@implementation AppDelegate {
    UITabBarController *_tabs;
    SideloadStudioVC *_studioVC;
    CertVaultVC *_vaultVC;
}

- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)launchOptions {
    self.window = [[UIWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];

    UINavigationBarAppearance *navApp = [[UINavigationBarAppearance alloc] init];
    [navApp configureWithOpaqueBackground];
    navApp.backgroundColor = [SidelioTheme bgCanvas];
    navApp.titleTextAttributes = @{NSForegroundColorAttributeName: [SidelioTheme textPrimary]};
    navApp.largeTitleTextAttributes = @{NSForegroundColorAttributeName: [SidelioTheme textPrimary]};
    [UINavigationBar appearance].standardAppearance = navApp;
    [UINavigationBar appearance].scrollEdgeAppearance = navApp;
    [UINavigationBar appearance].tintColor = [SidelioTheme cyan];

    UITabBarAppearance *tabApp = [[UITabBarAppearance alloc] init];
    [tabApp configureWithOpaqueBackground];
    tabApp.backgroundColor = [UIColor colorWithRed:0.047 green:0.059 blue:0.106 alpha:0.96];
    [UITabBar appearance].standardAppearance = tabApp;
    if (@available(iOS 15.0, *)) {
        [UITabBar appearance].scrollEdgeAppearance = tabApp;
    }
    [UITabBar appearance].tintColor = [SidelioTheme cyan];
    [UITabBar appearance].unselectedItemTintColor = [SidelioTheme textSecondary];

    _studioVC = [[SideloadStudioVC alloc] init];
    _vaultVC = [[CertVaultVC alloc] init];
    SourcesVC *sourcesVC = [[SourcesVC alloc] init];
    OnDeviceEngineVC *onDevVC = [[OnDeviceEngineVC alloc] init];
    CreditsVC *creditsVC = [[CreditsVC alloc] init];

    auto wrap = ^UINavigationController *(UIViewController *vc, NSString *title, NSString *sfSymbol) {
        UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:vc];
        nav.tabBarItem = [[UITabBarItem alloc] initWithTitle:title
                                                       image:[UIImage systemImageNamed:sfSymbol]
                                                         tag:0];
        return nav;
    };

    _tabs = [[UITabBarController alloc] init];
    _tabs.viewControllers = @[
        wrap(_studioVC, @"Studio", @"sparkles"),
        wrap(_vaultVC, @"Certificati", @"key.fill"),
        wrap(sourcesVC, @"Store", @"square.grid.2x2.fill"),
        wrap(onDevVC, @"On-Device", @"antenna.radiowaves.left.and.right"),
        wrap(creditsVC, @"Crediti", @"person.crop.circle.fill"),
    ];

    self.window.rootViewController = _tabs;
    [self.window makeKeyAndVisible];
    return YES;
}

- (BOOL)application:(UIApplication *)app openURL:(NSURL *)url options:(NSDictionary<UIApplicationOpenURLOptionsKey, id> *)options {
    NSString *localPath = [[SidelioBridge shared] importInboxFile:url];
    if (!localPath) return NO;
    NSString *ext = localPath.pathExtension.lowercaseString;
    if ([ext isEqualToString:@"ipa"]) {
        _tabs.selectedIndex = 0;
        [_studioVC loadIpaAtPath:localPath];
        return YES;
    }
    if ([ext isEqualToString:@"zip"]) {
        sidelio::SigningCertificate out;
        if ([SidelioBridge shared].engine.vault().import_cert_zip_bundle([localPath UTF8String], "", out, nullptr)) {
            _tabs.selectedIndex = 1;
            [_vaultVC reloadVaultUI];
            return YES;
        }
    }
    if ([ext isEqualToString:@"mobiledevicepairing"] || [ext isEqualToString:@"plist"]) {
        auto &vault = [SidelioBridge shared].engine.vault();
        vault.pairing_file_path = [localPath UTF8String];
        vault.save();
        _tabs.selectedIndex = 3;
        return YES;
    }
    return YES;
}

@end
