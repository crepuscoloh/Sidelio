#import "SidelioControllers.h"
#import "SidelioBridge.h"
#import "SidelioTheme.h"
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#include <condition_variable>
#include <mutex>

@implementation SideloadStudioVC {
    UIScrollView *_scroll;
    UIStackView *_stack;
    UIImageView *_appIconView;
    UILabel *_appTitleLbl;
    UILabel *_appMetaLbl;
    UITextField *_nameField;
    UITextField *_bundleField;
    UISegmentedControl *_certModeSeg;
    UILabel *_certInfoLbl;
    UISegmentedControl *_engineSeg;
    UISwitch *_fileShareSw;
    UISwitch *_removePluginsSw;
    UISwitch *_jitSw;
    UIButton *_installBtn;
    UIProgressView *_progressBar;
    UILabel *_stageLbl;
    UITextView *_logView;
    NSMutableArray<NSString *> *_tweaks;
    NSInteger _pickerTarget; // 0 = IPA, 1 = Tweak
    BOOL _busy;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"Sidelio Studio";
    _tweaks = [NSMutableArray array];
    [SidelioTheme applyAuroraBackdropToView:self.view];

    _scroll = [[UIScrollView alloc] init];
    _scroll.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:_scroll];
    [NSLayoutConstraint activateConstraints:@[
        [_scroll.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor],
        [_scroll.bottomAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.bottomAnchor],
        [_scroll.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [_scroll.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
    ]];

    _stack = [[UIStackView alloc] init];
    _stack.axis = UILayoutConstraintAxisVertical;
    _stack.spacing = 14.0;
    _stack.translatesAutoresizingMaskIntoConstraints = NO;
    [_scroll addSubview:_stack];
    [NSLayoutConstraint activateConstraints:@[
        [_stack.topAnchor constraintEqualToAnchor:_scroll.topAnchor constant:16],
        [_stack.bottomAnchor constraintEqualToAnchor:_scroll.bottomAnchor constant:-24],
        [_stack.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:16],
        [_stack.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-16],
    ]];

    [self buildIpaCard];
    [self buildSigningCard];
    [self buildOptionsCard];
    [self buildActionCard];
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    [self refreshCertSummary];
    _engineSeg.selectedSegmentIndex = [SidelioBridge shared].onDeviceEngineMode;
    NSString *ipaPath = [SidelioBridge shared].activeIpaPath;
    if (ipaPath.length > 0) [self loadIpaAtPath:ipaPath];
}

- (void)buildIpaCard {
    UIView *card = [SidelioTheme makeGlassCard];
    UIStackView *inner = [[UIStackView alloc] init];
    inner.axis = UILayoutConstraintAxisVertical;
    inner.spacing = 12;
    inner.translatesAutoresizingMaskIntoConstraints = NO;
    [card addSubview:inner];
    [NSLayoutConstraint activateConstraints:@[
        [inner.topAnchor constraintEqualToAnchor:card.topAnchor constant:16],
        [inner.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-16],
        [inner.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16],
        [inner.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],
    ]];

    UIStackView *row = [[UIStackView alloc] init];
    row.axis = UILayoutConstraintAxisHorizontal;
    row.spacing = 14;
    row.alignment = UIStackViewAlignmentCenter;

    _appIconView = [[UIImageView alloc] initWithImage:[UIImage imageNamed:@"AppIcon-180"]];
    _appIconView.translatesAutoresizingMaskIntoConstraints = NO;
    _appIconView.contentMode = UIViewContentModeScaleAspectFill;
    _appIconView.layer.cornerRadius = 16;
    _appIconView.clipsToBounds = YES;
    [NSLayoutConstraint activateConstraints:@[
        [_appIconView.widthAnchor constraintEqualToConstant:64],
        [_appIconView.heightAnchor constraintEqualToConstant:64],
    ]];

    UIStackView *metaStack = [[UIStackView alloc] init];
    metaStack.axis = UILayoutConstraintAxisVertical;
    metaStack.spacing = 4;
    _appTitleLbl = [[UILabel alloc] init];
    _appTitleLbl.text = @"Nessuna IPA selezionata";
    _appTitleLbl.font = [UIFont systemFontOfSize:18 weight:UIFontWeightBold];
    _appTitleLbl.textColor = [SidelioTheme textPrimary];
    _appMetaLbl = [[UILabel alloc] init];
    _appMetaLbl.text = @"Scegli un file .ipa da File o da Store";
    _appMetaLbl.font = [UIFont systemFontOfSize:13];
    _appMetaLbl.textColor = [SidelioTheme textSecondary];
    _appMetaLbl.numberOfLines = 2;
    [metaStack addArrangedSubview:_appTitleLbl];
    [metaStack addArrangedSubview:_appMetaLbl];

    [row addArrangedSubview:_appIconView];
    [row addArrangedSubview:metaStack];
    [inner addArrangedSubview:row];

    UIButton *pickIpa = [SidelioTheme makeGlassButtonWithTitle:@"Seleziona file .IPA da File"];
    [pickIpa addTarget:self action:@selector(onPickIpa) forControlEvents:UIControlEventTouchUpInside];
    [inner addArrangedSubview:pickIpa];

    [_stack addArrangedSubview:card];
}

- (void)buildSigningCard {
    UIView *card = [SidelioTheme makeGlassCard];
    UIStackView *inner = [[UIStackView alloc] init];
    inner.axis = UILayoutConstraintAxisVertical;
    inner.spacing = 10;
    inner.translatesAutoresizingMaskIntoConstraints = NO;
    [card addSubview:inner];
    [NSLayoutConstraint activateConstraints:@[
        [inner.topAnchor constraintEqualToAnchor:card.topAnchor constant:16],
        [inner.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-16],
        [inner.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16],
        [inner.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],
    ]];

    UILabel *hdr = [[UILabel alloc] init];
    hdr.text = @"Certificato & Motore On-Device";
    hdr.font = [UIFont systemFontOfSize:15 weight:UIFontWeightBold];
    hdr.textColor = [SidelioTheme textPrimary];
    [inner addArrangedSubview:hdr];

    _certModeSeg = [[UISegmentedControl alloc] initWithItems:@[@"Apple ID Gratis (7g)", @"Cert Paid (.p12 / Krava)"]];
    _certModeSeg.selectedSegmentIndex = [SidelioBridge shared].engine.vault().certificates().empty() ? 0 : 1;
    _certModeSeg.selectedSegmentTintColor = [SidelioTheme violet];
    [_certModeSeg addTarget:self action:@selector(refreshCertSummary) forControlEvents:UIControlEventValueChanged];
    [inner addArrangedSubview:_certModeSeg];

    _certInfoLbl = [[UILabel alloc] init];
    _certInfoLbl.font = [UIFont systemFontOfSize:12.5];
    _certInfoLbl.textColor = [SidelioTheme cyan];
    _certInfoLbl.numberOfLines = 2;
    [inner addArrangedSubview:_certInfoLbl];

    _engineSeg = [[UISegmentedControl alloc] initWithItems:@[@"Loopback VPN", @"Local HTTPS", @"Relay Server"]];
    _engineSeg.selectedSegmentIndex = [SidelioBridge shared].onDeviceEngineMode;
    _engineSeg.selectedSegmentTintColor = [SidelioTheme violet];
    [_engineSeg addTarget:self action:@selector(onEngineChanged) forControlEvents:UIControlEventValueChanged];
    [inner addArrangedSubview:_engineSeg];

    [_stack addArrangedSubview:card];
}

- (void)buildOptionsCard {
    UIView *card = [SidelioTheme makeGlassCard];
    UIStackView *inner = [[UIStackView alloc] init];
    inner.axis = UILayoutConstraintAxisVertical;
    inner.spacing = 10;
    inner.translatesAutoresizingMaskIntoConstraints = NO;
    [card addSubview:inner];
    [NSLayoutConstraint activateConstraints:@[
        [inner.topAnchor constraintEqualToAnchor:card.topAnchor constant:16],
        [inner.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-16],
        [inner.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16],
        [inner.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],
    ]];

    UILabel *hdr = [[UILabel alloc] init];
    hdr.text = @"Opzioni Sideloadly++";
    hdr.font = [UIFont systemFontOfSize:15 weight:UIFontWeightBold];
    hdr.textColor = [SidelioTheme textPrimary];
    [inner addArrangedSubview:hdr];

    _nameField = [SidelioTheme makeTextFieldWithPlaceholder:@"Nome App personalizzato (opzionale)" secure:NO];
    _bundleField = [SidelioTheme makeTextFieldWithPlaceholder:@"Bundle ID personalizzato (opzionale)" secure:NO];
    [inner addArrangedSubview:_nameField];
    [inner addArrangedSubview:_bundleField];

    auto makeSwitchRow = ^UIView *(NSString *title, UISwitch **outSw, BOOL on) {
        UIStackView *r = [[UIStackView alloc] init];
        r.axis = UILayoutConstraintAxisHorizontal;
        r.alignment = UIStackViewAlignmentCenter;
        UILabel *l = [[UILabel alloc] init];
        l.text = title;
        l.font = [UIFont systemFontOfSize:13.5];
        l.textColor = [SidelioTheme textPrimary];
        UISwitch *sw = [[UISwitch alloc] init];
        sw.on = on;
        sw.onTintColor = [SidelioTheme violet];
        *outSw = sw;
        [r addArrangedSubview:l];
        [r addArrangedSubview:sw];
        return r;
    };

    [inner addArrangedSubview:makeSwitchRow(@"Abilita File Sharing (App File)", &_fileShareSw, NO)];
    [inner addArrangedSubview:makeSwitchRow(@"Rimuovi PlugIns (risparmia App ID)", &_removePluginsSw, NO)];
    [inner addArrangedSubview:makeSwitchRow(@"Abilita JIT (get-task-allow)", &_jitSw, NO)];

    UIButton *tweakBtn = [SidelioTheme makeGlassButtonWithTitle:@"+ Inietta Tweak (.dylib / .deb)"];
    [tweakBtn addTarget:self action:@selector(onPickTweak) forControlEvents:UIControlEventTouchUpInside];
    [inner addArrangedSubview:tweakBtn];

    [_stack addArrangedSubview:card];
}

- (void)buildActionCard {
    UIView *card = [SidelioTheme makeGlassCard];
    UIStackView *inner = [[UIStackView alloc] init];
    inner.axis = UILayoutConstraintAxisVertical;
    inner.spacing = 10;
    inner.translatesAutoresizingMaskIntoConstraints = NO;
    [card addSubview:inner];
    [NSLayoutConstraint activateConstraints:@[
        [inner.topAnchor constraintEqualToAnchor:card.topAnchor constant:16],
        [inner.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-16],
        [inner.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16],
        [inner.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],
    ]];

    _installBtn = [SidelioTheme makeAuroraButtonWithTitle:@"FIRMA & INSTALLA ON-DEVICE"];
    [_installBtn addTarget:self action:@selector(onStartSideload) forControlEvents:UIControlEventTouchUpInside];
    [inner addArrangedSubview:_installBtn];

    _progressBar = [[UIProgressView alloc] initWithProgressViewStyle:UIProgressViewStyleDefault];
    _progressBar.progressTintColor = [SidelioTheme cyan];
    _progressBar.trackTintColor = [UIColor colorWithWhite:0.2 alpha:0.5];
    [inner addArrangedSubview:_progressBar];

    _stageLbl = [[UILabel alloc] init];
    _stageLbl.text = @"Pronto — Motore C++20 Sidelio attivo";
    _stageLbl.font = [UIFont systemFontOfSize:12.5];
    _stageLbl.textColor = [SidelioTheme textSecondary];
    [inner addArrangedSubview:_stageLbl];

    _logView = [[UITextView alloc] init];
    _logView.translatesAutoresizingMaskIntoConstraints = NO;
    _logView.editable = NO;
    _logView.backgroundColor = [UIColor colorWithRed:0.03 green:0.04 blue:0.08 alpha:1.0];
    _logView.textColor = [SidelioTheme textSecondary];
    _logView.font = [UIFont monospacedSystemFontOfSize:11.5 weight:UIFontWeightRegular];
    _logView.layer.cornerRadius = 10;
    [_logView.heightAnchor constraintEqualToConstant:115].active = YES;
    [inner addArrangedSubview:_logView];

    [_stack addArrangedSubview:card];
}

- (void)refreshCertSummary {
    auto &vault = [SidelioBridge shared].engine.vault();
    if (_certModeSeg.selectedSegmentIndex == 1) {
        if (vault.certificates().empty()) {
            _certInfoLbl.text = @"Nessun certificato Paid nel Vault. Vai in 'Certificati' per aggiungere .p12 + .mobilecert / KravaSign .zip!";
            _certInfoLbl.textColor = [SidelioTheme amber];
        } else {
            const auto &c = vault.certificates().front();
            _certInfoLbl.text = [NSString stringWithFormat:@"Attivo: %s • Team %s • %d giorni rimasti",
                                 c.label.c_str(), c.team_id.c_str(), c.days_remaining()];
            _certInfoLbl.textColor = [SidelioTheme emerald];
        }
    } else {
        if (!vault.accounts().empty()) {
            _certInfoLbl.text = [NSString stringWithFormat:@"Apple ID: %s (7 giorni • Anisette v3)",
                                 vault.accounts().front().apple_id.c_str()];
            _certInfoLbl.textColor = [SidelioTheme cyan];
        } else {
            _certInfoLbl.text = @"Configura il tuo Apple ID gratuito nella scheda 'Certificati'.";
            _certInfoLbl.textColor = [SidelioTheme amber];
        }
    }
}

- (void)onEngineChanged {
    [SidelioBridge shared].onDeviceEngineMode = _engineSeg.selectedSegmentIndex;
}

- (void)onPickIpa {
    _pickerTarget = 0;
    UIDocumentPickerViewController *picker = [[UIDocumentPickerViewController alloc]
        initForOpeningContentTypes:@[UTTypeData, UTTypeItem]];
    picker.delegate = self;
    [self presentViewController:picker animated:YES completion:nil];
}

- (void)onPickTweak {
    _pickerTarget = 1;
    UIDocumentPickerViewController *picker = [[UIDocumentPickerViewController alloc]
        initForOpeningContentTypes:@[UTTypeData, UTTypeItem]];
    picker.delegate = self;
    [self presentViewController:picker animated:YES completion:nil];
}

- (void)documentPicker:(UIDocumentPickerViewController *)controller didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls {
    NSURL *url = urls.firstObject;
    if (!url) return;
    NSString *localPath = [[SidelioBridge shared] importInboxFile:url];
    if (!localPath) return;
    if (_pickerTarget == 0) {
        [self loadIpaAtPath:localPath];
    } else {
        [_tweaks addObject:localPath];
        [self appendLog:[NSString stringWithFormat:@"[+] Tweak in coda: %@", localPath.lastPathComponent]];
    }
}

- (void)loadIpaAtPath:(NSString *)path {
    [SidelioBridge shared].activeIpaPath = path;
    sidelio::IPAInfo info;
    std::string err;
    if (![SidelioBridge shared].engine.inspect_ipa([path UTF8String], info, &err)) {
        [self appendLog:[NSString stringWithFormat:@"[-] Errore IPA: %s", err.c_str()]];
        return;
    }
    _appTitleLbl.text = [NSString stringWithUTF8String:info.display_name.c_str()];
    _appMetaLbl.text = [NSString stringWithFormat:@"%s • v%s • %.1f MB",
                        info.bundle_id.c_str(), info.version.c_str(),
                        (double)info.file_size_bytes / (1024.0 * 1024.0)];
    _nameField.text = [NSString stringWithUTF8String:info.display_name.c_str()];
    _bundleField.text = [NSString stringWithUTF8String:info.bundle_id.c_str()];
    UIImage *icon = [[SidelioBridge shared] imageFromRGBA:info.icon_rgba width:info.icon_width height:info.icon_height];
    if (icon) _appIconView.image = icon;
    [self appendLog:[NSString stringWithFormat:@"[*] Caricata IPA: %s (%s)", info.display_name.c_str(), info.bundle_id.c_str()]];
}

- (void)appendLog:(NSString *)line {
    dispatch_async(dispatch_get_main_queue(), ^{
        self->_logView.text = [self->_logView.text stringByAppendingFormat:@"%@\n", line];
        NSRange bottom = NSMakeRange(self->_logView.text.length - 1, 1);
        [self->_logView scrollRangeToVisible:bottom];
    });
}

- (void)onStartSideload {
    if (_busy) return;
    NSString *ipaPath = [SidelioBridge shared].activeIpaPath;
    if (ipaPath.length == 0) {
        [self appendLog:@"[!] Seleziona prima un file .ipa"];
        return;
    }

    sidelio::SideloadRequest req;
    req.ipa_path = [ipaPath UTF8String];
    if (_nameField.text.length > 0) req.patch.custom_display_name = [_nameField.text UTF8String];
    if (_bundleField.text.length > 0) req.patch.custom_bundle_id = [_bundleField.text UTF8String];
    req.patch.enable_file_sharing = _fileShareSw.on;
    req.patch.remove_plugins = _removePluginsSw.on;
    req.patch.enable_jit_entitlement = _jitSw.on;
    for (NSString *t in _tweaks) req.patch.inject_tweaks.push_back([t UTF8String]);

    auto &vault = [SidelioBridge shared].engine.vault();
    req.use_paid_cert = (_certModeSeg.selectedSegmentIndex == 1);
    if (req.use_paid_cert && !vault.certificates().empty()) {
        req.cert_vault_id = vault.certificates().front().id;
    } else if (!req.use_paid_cert) {
        req.apple_id = ([SidelioBridge shared].pendingAppleId ?: @"").UTF8String;
        req.apple_password = ([SidelioBridge shared].pendingApplePassword ?: @"").UTF8String;
    }

    NSInteger eng = _engineSeg.selectedSegmentIndex;
    if (eng == 0) {
        req.method = sidelio::InstallMethod::LoopbackLockdown;
        req.loopback_host = vault.loopback_host;
        req.pairing_file_path = vault.pairing_file_path;
    } else if (eng == 1) {
        req.method = sidelio::InstallMethod::LocalHttpsOta;
    } else {
        req.method = sidelio::InstallMethod::RelayServerOta;
        req.relay_server_url = vault.relay_server_url;
    }

    _busy = YES;
    _installBtn.enabled = NO;
    _progressBar.progress = 0.05f;

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        auto twofa = [self](const std::string &prompt) -> std::string {
            std::mutex m;
            std::condition_variable cv;
            bool done = false;
            std::string code;
            dispatch_async(dispatch_get_main_queue(), ^{
                UIAlertController *ac = [UIAlertController alertControllerWithTitle:@"Apple ID 2FA"
                                                                            message:[NSString stringWithUTF8String:prompt.c_str()]
                                                                     preferredStyle:UIAlertControllerStyleAlert];
                [ac addTextFieldWithConfigurationHandler:^(UITextField *tf) {
                    tf.placeholder = @"000000";
                    tf.keyboardType = UIKeyboardTypeNumberPad;
                }];
                [ac addAction:[UIAlertAction actionWithTitle:@"Verifica" style:UIAlertActionStyleDefault handler:^(UIAlertAction *) {
                    std::lock_guard<std::mutex> lk(m);
                    code = (ac.textFields.firstObject.text ?: @"").UTF8String;
                    done = true;
                    cv.notify_one();
                }]];
                [ac addAction:[UIAlertAction actionWithTitle:@"Annulla" style:UIAlertActionStyleCancel handler:^(UIAlertAction *) {
                    std::lock_guard<std::mutex> lk(m);
                    done = true;
                    cv.notify_one();
                }]];
                [self presentViewController:ac animated:YES completion:nil];
            });
            std::unique_lock<std::mutex> lk(m);
            cv.wait(lk, [&]() { return done; });
            return code;
        };

        auto res = [SidelioBridge shared].engine.execute_sideload(
            req,
            twofa,
            [self](sidelio::LogLevel, const std::string &msg) {
                [self appendLog:[NSString stringWithUTF8String:msg.c_str()]];
            },
            [self](float p, const std::string &stage) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    self->_progressBar.progress = p;
                    self->_stageLbl.text = [NSString stringWithUTF8String:stage.c_str()];
                });
            });

        dispatch_async(dispatch_get_main_queue(), ^{
            self->_busy = NO;
            self->_installBtn.enabled = YES;
            if (res.success) {
                self->_progressBar.progress = 1.0f;
                if (!res.ota_itms_url.empty()) {
                    NSURL *itms = [NSURL URLWithString:[NSString stringWithUTF8String:res.ota_itms_url.c_str()]];
                    if (itms) {
                        [[UIApplication sharedApplication] openURL:itms options:@{} completionHandler:nil];
                    }
                }
                [self appendLog:[NSString stringWithFormat:@"[+] Completato in %.1fs!", res.elapsed_seconds]];
            } else {
                [self appendLog:[NSString stringWithFormat:@"[-] Errore: %s", res.error_message.c_str()]];
            }
        });
    });
}

@end
