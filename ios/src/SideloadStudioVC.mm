#import "SidelioControllers.h"
#import "SidelioBridge.h"
#import "SidelioTheme.h"
#import <SafariServices/SafariServices.h>
#include "sidelio/repo_store.hpp"

@implementation SideloadStudioVC {
    UIScrollView *_scroll;
    UIStackView *_stack;
    UIImageView *_appIconView;
    UILabel *_appTitleLbl;
    UILabel *_appMetaLbl;
    UIButton *_inspectBtn;
    UIButton *_safariInstallBtn;
    UIButton *_shareSignedBtn;

    UITextField *_nameField;
    UITextField *_bundleField;
    UITextField *_versionField;
    UISegmentedControl *_certModeSeg;
    UILabel *_certInfoLbl;
    UISegmentedControl *_engineSeg;
    UILabel *_engineHintLbl;
    UISegmentedControl *_compSeg;

    UISwitch *_cloneSw;
    UISwitch *_fileShareSw;
    UISwitch *_removePluginsSw;
    UISwitch *_stripMinIosSw;
    UISwitch *_removeUrlSchemesSw;
    UISwitch *_ipadSw;
    UISwitch *_jitSw;

    UILabel *_tweaksLbl;
    UIButton *_installBtn;
    UIProgressView *_progressBar;
    UILabel *_stageLbl;
    UITextView *_logView;

    NSMutableArray<NSString *> *_tweaks;
    sidelio::IPAInfo _loadedIpa;
    BOOL _hasIpa;
    NSInteger _pickerTarget; // 0 = IPA, 1 = Tweak, 2 = Custom Icon
    NSString *_customIconPath;
    BOOL _busy;
    SFSafariViewController *__weak _activeSafariVC;
    uint64_t _keepAliveGeneration;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"Sidelio";
    _tweaks = [NSMutableArray array];
    [SidelioTheme applyCleanBackdropToView:self.view];
    [SidelioTheme attachKeyboardDismissToView:self.view];

    _scroll = [[UIScrollView alloc] init];
    _scroll.translatesAutoresizingMaskIntoConstraints = NO;
    _scroll.keyboardDismissMode = UIScrollViewKeyboardDismissModeOnDrag;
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
        [_stack.bottomAnchor constraintEqualToAnchor:_scroll.bottomAnchor constant:-28],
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
    NSInteger bridgeMode = [SidelioBridge shared].onDeviceEngineMode;
    if (_engineSeg.selectedSegmentIndex != 3 && bridgeMode >= 0 && bridgeMode <= 2) {
        _engineSeg.selectedSegmentIndex = bridgeMode;
    }
    [self refreshCertSummary];
    NSString *ipaPath = [SidelioBridge shared].activeIpaPath;
    if (ipaPath.length > 0 && (!_hasIpa || ![ipaPath isEqualToString:[NSString stringWithUTF8String:_loadedIpa.file_path.c_str()]])) {
        [self loadIpaAtPath:ipaPath];
    }
}

- (UIStackView *)addInnerStackToCard:(UIView *)card {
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
    return inner;
}

- (void)buildIpaCard {
    UIView *card = [SidelioTheme makeCard];
    UIStackView *inner = [self addInnerStackToCard:card];

    UIStackView *row = [[UIStackView alloc] init];
    row.axis = UILayoutConstraintAxisHorizontal;
    row.spacing = 14;
    row.alignment = UIStackViewAlignmentCenter;

    _appIconView = [[UIImageView alloc] initWithImage:[UIImage imageNamed:@"AppIcon-180"]];
    _appIconView.translatesAutoresizingMaskIntoConstraints = NO;
    _appIconView.contentMode = UIViewContentModeScaleAspectFill;
    _appIconView.layer.cornerRadius = 15;
    _appIconView.layer.borderWidth = 1.0;
    _appIconView.layer.borderColor = [SidelioTheme cardBorder].CGColor;
    _appIconView.clipsToBounds = YES;
    [NSLayoutConstraint activateConstraints:@[
        [_appIconView.widthAnchor constraintEqualToConstant:62],
        [_appIconView.heightAnchor constraintEqualToConstant:62],
    ]];

    UIStackView *metaStack = [[UIStackView alloc] init];
    metaStack.axis = UILayoutConstraintAxisVertical;
    metaStack.spacing = 3;
    _appTitleLbl = [[UILabel alloc] init];
    _appTitleLbl.text = @"Nessuna IPA caricata";
    _appTitleLbl.font = [UIFont systemFontOfSize:17 weight:UIFontWeightBold];
    _appTitleLbl.textColor = [SidelioTheme textPrimary];
    _appMetaLbl = [[UILabel alloc] init];
    _appMetaLbl.text = @"Seleziona da File, dalla Libreria Locale o da URL";
    _appMetaLbl.font = [UIFont systemFontOfSize:12.5];
    _appMetaLbl.textColor = [SidelioTheme textSecondary];
    _appMetaLbl.numberOfLines = 2;
    [metaStack addArrangedSubview:_appTitleLbl];
    [metaStack addArrangedSubview:_appMetaLbl];

    [row addArrangedSubview:_appIconView];
    [row addArrangedSubview:metaStack];
    [inner addArrangedSubview:row];

    UIButton *pickIpa = [SidelioTheme makePrimaryButtonWithTitle:@"Seleziona .IPA da File"];
    [pickIpa addTarget:self action:@selector(onPickIpa) forControlEvents:UIControlEventTouchUpInside];
    [inner addArrangedSubview:pickIpa];

    UIStackView *subBtns = [[UIStackView alloc] init];
    subBtns.axis = UILayoutConstraintAxisHorizontal;
    subBtns.distribution = UIStackViewDistributionFillEqually;
    subBtns.spacing = 8;

    UIButton *libBtn = [SidelioTheme makeSecondaryButtonWithTitle:@"Libreria Locale"];
    [libBtn addTarget:self action:@selector(onOpenLocalLibrary) forControlEvents:UIControlEventTouchUpInside];

    UIButton *urlBtn = [SidelioTheme makeSecondaryButtonWithTitle:@"Importa da URL"];
    [urlBtn addTarget:self action:@selector(onImportFromUrl) forControlEvents:UIControlEventTouchUpInside];

    [subBtns addArrangedSubview:libBtn];
    [subBtns addArrangedSubview:urlBtn];
    [inner addArrangedSubview:subBtns];

    _inspectBtn = [SidelioTheme makeSecondaryButtonWithTitle:@"Ispeziona IPA (Frameworks, PlugIns, Info.plist)"];
    _inspectBtn.hidden = YES;
    [_inspectBtn addTarget:self action:@selector(onInspectIpa) forControlEvents:UIControlEventTouchUpInside];
    [inner addArrangedSubview:_inspectBtn];

    [_stack addArrangedSubview:card];
}

- (void)buildSigningCard {
    UIView *card = [SidelioTheme makeCard];
    UIStackView *inner = [self addInnerStackToCard:card];

    [inner addArrangedSubview:[SidelioTheme makeSectionHeader:@"Certificato & Motore On-Device"]];

    _certModeSeg = [[UISegmentedControl alloc] initWithItems:@[@"Apple ID (7g)", @"Cert Paid (.p12)"]];
    _certModeSeg.selectedSegmentIndex = [SidelioBridge shared].engine.vault().certificates().empty() ? 0 : 1;
    _certModeSeg.selectedSegmentTintColor = [SidelioTheme cardElevated];
    [_certModeSeg setTitleTextAttributes:@{NSForegroundColorAttributeName: [SidelioTheme textSecondary]} forState:UIControlStateNormal];
    [_certModeSeg setTitleTextAttributes:@{NSForegroundColorAttributeName: [SidelioTheme textPrimary]} forState:UIControlStateSelected];
    [_certModeSeg addTarget:self action:@selector(refreshCertSummary) forControlEvents:UIControlEventValueChanged];
    [inner addArrangedSubview:_certModeSeg];

    _certInfoLbl = [[UILabel alloc] init];
    _certInfoLbl.font = [UIFont systemFontOfSize:12.5];
    _certInfoLbl.textColor = [SidelioTheme textSecondary];
    _certInfoLbl.numberOfLines = 2;
    [inner addArrangedSubview:_certInfoLbl];

    UILabel *engLbl = [[UILabel alloc] init];
    engLbl.text = @"Modalita Installazione";
    engLbl.font = [UIFont systemFontOfSize:12 weight:UIFontWeightMedium];
    engLbl.textColor = [SidelioTheme textMuted];
    [inner addArrangedSubview:engLbl];

    _engineSeg = [[UISegmentedControl alloc] initWithItems:@[@"KSign", @"Loopback", @"Relay", @"Solo IPA"]];
    _engineSeg.selectedSegmentIndex = [SidelioBridge shared].onDeviceEngineMode;
    _engineSeg.selectedSegmentTintColor = [SidelioTheme cardElevated];
    [_engineSeg setTitleTextAttributes:@{NSForegroundColorAttributeName: [SidelioTheme textSecondary]} forState:UIControlStateNormal];
    [_engineSeg setTitleTextAttributes:@{NSForegroundColorAttributeName: [SidelioTheme textPrimary]} forState:UIControlStateSelected];
    [_engineSeg addTarget:self action:@selector(onEngineChanged) forControlEvents:UIControlEventValueChanged];
    [inner addArrangedSubview:_engineSeg];

    _engineHintLbl = [[UILabel alloc] init];
    _engineHintLbl.font = [UIFont systemFontOfSize:12];
    _engineHintLbl.textColor = [SidelioTheme textSecondary];
    _engineHintLbl.numberOfLines = 2;
    [inner addArrangedSubview:_engineHintLbl];

    [_stack addArrangedSubview:card];
}

- (void)buildOptionsCard {
    UIView *card = [SidelioTheme makeCard];
    UIStackView *inner = [self addInnerStackToCard:card];

    [inner addArrangedSubview:[SidelioTheme makeSectionHeader:@"Opzioni Avanzate (Sideloadly++)"]];

    _nameField = [SidelioTheme makeTextFieldWithPlaceholder:@"Nome App (opzionale)" secure:NO];
    _bundleField = [SidelioTheme makeTextFieldWithPlaceholder:@"Bundle ID (opzionale)" secure:NO];
    _versionField = [SidelioTheme makeTextFieldWithPlaceholder:@"Versione (opzionale)" secure:NO];
    [inner addArrangedSubview:_nameField];
    [inner addArrangedSubview:_bundleField];
    [inner addArrangedSubview:_versionField];

    [inner addArrangedSubview:[SidelioTheme makeDivider]];

    auto makeSwitchRow = ^UIView *(NSString *title, UISwitch *sw) {
        UIStackView *r = [[UIStackView alloc] init];
        r.axis = UILayoutConstraintAxisHorizontal;
        r.alignment = UIStackViewAlignmentCenter;
        UILabel *l = [[UILabel alloc] init];
        l.text = title;
        l.font = [UIFont systemFontOfSize:13.5];
        l.textColor = [SidelioTheme textPrimary];
        sw.onTintColor = [SidelioTheme accentSilver];
        sw.thumbTintColor = [SidelioTheme accentWhite];
        [r addArrangedSubview:l];
        [r addArrangedSubview:sw];
        return r;
    };

    _cloneSw = [[UISwitch alloc] init];
    _fileShareSw = [[UISwitch alloc] init];
    _removePluginsSw = [[UISwitch alloc] init];
    _stripMinIosSw = [[UISwitch alloc] init];
    _removeUrlSchemesSw = [[UISwitch alloc] init];
    _ipadSw = [[UISwitch alloc] init];
    _jitSw = [[UISwitch alloc] init];

    [inner addArrangedSubview:makeSwitchRow(@"Clona App (Installa 2a copia)", _cloneSw)];
    [inner addArrangedSubview:makeSwitchRow(@"Abilita File Sharing (App File)", _fileShareSw)];
    [inner addArrangedSubview:makeSwitchRow(@"Rimuovi PlugIns (risparmia App ID)", _removePluginsSw)];
    [inner addArrangedSubview:makeSwitchRow(@"Abbassa iOS Minimo a 14.0", _stripMinIosSw)];
    [inner addArrangedSubview:makeSwitchRow(@"Rimuovi URL Schemes (anti-conflitto)", _removeUrlSchemesSw)];
    [inner addArrangedSubview:makeSwitchRow(@"Forza Supporto Universale iPad", _ipadSw)];
    [inner addArrangedSubview:makeSwitchRow(@"Abilita JIT / Debug (get-task-allow)", _jitSw)];

    [inner addArrangedSubview:[SidelioTheme makeDivider]];

    UILabel *compLbl = [[UILabel alloc] init];
    compLbl.text = @"Velocita Compressione IPA";
    compLbl.font = [UIFont systemFontOfSize:12 weight:UIFontWeightMedium];
    compLbl.textColor = [SidelioTheme textMuted];
    [inner addArrangedSubview:compLbl];

    _compSeg = [[UISegmentedControl alloc] initWithItems:@[@"Istantanea (Store)", @"Bilanciata", @"Compatta"]];
    _compSeg.selectedSegmentIndex = 0; // Ultra-fast on iPhone CPU!
    _compSeg.selectedSegmentTintColor = [SidelioTheme cardElevated];
    [_compSeg setTitleTextAttributes:@{NSForegroundColorAttributeName: [SidelioTheme textSecondary]} forState:UIControlStateNormal];
    [_compSeg setTitleTextAttributes:@{NSForegroundColorAttributeName: [SidelioTheme textPrimary]} forState:UIControlStateSelected];
    [inner addArrangedSubview:_compSeg];

    [inner addArrangedSubview:[SidelioTheme makeDivider]];

    UIStackView *tweakBtns = [[UIStackView alloc] init];
    tweakBtns.axis = UILayoutConstraintAxisHorizontal;
    tweakBtns.distribution = UIStackViewDistributionFillEqually;
    tweakBtns.spacing = 8;

    UIButton *tweakBtn = [SidelioTheme makeSecondaryButtonWithTitle:@"+ Tweak (.dylib/.deb)"];
    [tweakBtn addTarget:self action:@selector(onPickTweak) forControlEvents:UIControlEventTouchUpInside];

    UIButton *iconBtn = [SidelioTheme makeSecondaryButtonWithTitle:@"Icona (.png)"];
    [iconBtn addTarget:self action:@selector(onPickIcon) forControlEvents:UIControlEventTouchUpInside];

    [tweakBtns addArrangedSubview:tweakBtn];
    [tweakBtns addArrangedSubview:iconBtn];
    [inner addArrangedSubview:tweakBtns];

    _tweaksLbl = [[UILabel alloc] init];
    _tweaksLbl.text = @"Nessun tweak o icona custom in coda";
    _tweaksLbl.font = [UIFont systemFontOfSize:12];
    _tweaksLbl.textColor = [SidelioTheme textMuted];
    _tweaksLbl.numberOfLines = 0;
    [inner addArrangedSubview:_tweaksLbl];

    [_stack addArrangedSubview:card];
}

- (void)buildActionCard {
    UIView *card = [SidelioTheme makeCard];
    UIStackView *inner = [self addInnerStackToCard:card];

    _installBtn = [SidelioTheme makePrimaryButtonWithTitle:@"FIRMA & INSTALLA"];
    [_installBtn addTarget:self action:@selector(onStartSideload) forControlEvents:UIControlEventTouchUpInside];
    [inner addArrangedSubview:_installBtn];

    _safariInstallBtn = [SidelioTheme makeSecondaryButtonWithTitle:@"Installa / Riapri via Safari (KSign)"];
    _safariInstallBtn.hidden = YES;
    [_safariInstallBtn addTarget:self action:@selector(onOpenSafariInstall) forControlEvents:UIControlEventTouchUpInside];
    [inner addArrangedSubview:_safariInstallBtn];

    _shareSignedBtn = [SidelioTheme makeSecondaryButtonWithTitle:@"Condividi / Salva IPA Firmata"];
    _shareSignedBtn.hidden = YES;
    [_shareSignedBtn addTarget:self action:@selector(onShareSignedIpa) forControlEvents:UIControlEventTouchUpInside];
    [inner addArrangedSubview:_shareSignedBtn];

    _progressBar = [[UIProgressView alloc] initWithProgressViewStyle:UIProgressViewStyleDefault];
    _progressBar.progressTintColor = [SidelioTheme accentWhite];
    _progressBar.trackTintColor = [SidelioTheme cardBorder];
    [inner addArrangedSubview:_progressBar];

    _stageLbl = [[UILabel alloc] init];
    _stageLbl.text = [NSString stringWithFormat:@"Pronto • Sidelio C++20 v%s", sidelio::kVersion];
    _stageLbl.font = [UIFont systemFontOfSize:12.5];
    _stageLbl.textColor = [SidelioTheme textSecondary];
    [inner addArrangedSubview:_stageLbl];

    _logView = [[UITextView alloc] init];
    _logView.translatesAutoresizingMaskIntoConstraints = NO;
    _logView.editable = NO;
    _logView.backgroundColor = [SidelioTheme bgCanvas];
    _logView.textColor = [SidelioTheme textSecondary];
    _logView.font = [UIFont monospacedSystemFontOfSize:11.5 weight:UIFontWeightRegular];
    _logView.layer.cornerRadius = 10;
    _logView.layer.borderWidth = 1.0;
    _logView.layer.borderColor = [SidelioTheme cardBorder].CGColor;
    [_logView.heightAnchor constraintEqualToConstant:120].active = YES;
    [inner addArrangedSubview:_logView];

    [_stack addArrangedSubview:card];
}

- (void)refreshCertSummary {
    auto &engine = [SidelioBridge shared].engine;
    auto &vault = engine.vault();
    if (_certModeSeg.selectedSegmentIndex == 1) {
        const auto *active = [[SidelioBridge shared] activeCertificate];
        if (!active) {
            _certInfoLbl.text = @"Nessun certificato Paid nel Vault. Vai in 'Certificati' per importare .p12 + .mobilecert o KravaSign .zip.";
            _certInfoLbl.textColor = [SidelioTheme amber];
        } else {
            _certInfoLbl.text = [NSString stringWithFormat:@"Attivo: %s  •  Team %s  •  %dg rimasti",
                                 active->label.c_str(), active->team_id.c_str(), active->days_remaining()];
            _certInfoLbl.textColor = [SidelioTheme emerald];
        }
    } else {
        std::string aid;
        if ([SidelioBridge shared].pendingAppleId.length > 0) {
            aid = [[SidelioBridge shared].pendingAppleId UTF8String];
        } else if (!vault.accounts().empty()) {
            aid = vault.accounts().front().apple_id;
        }
        if (!aid.empty() && engine.has_active_apple_session(aid)) {
            _certInfoLbl.text = [NSString stringWithFormat:@"Apple ID connesso: %s (Sessione attiva)", aid.c_str()];
            _certInfoLbl.textColor = [SidelioTheme emerald];
        } else if (!aid.empty()) {
            BOOL hasPw = ([SidelioBridge shared].pendingApplePassword.length > 0);
            _certInfoLbl.text = [NSString stringWithFormat:@"Apple ID: %s (%@)",
                                 aid.c_str(), hasPw ? @"pronto per login" : @"verra chiesta password"];
            _certInfoLbl.textColor = [SidelioTheme textPrimary];
        } else {
            _certInfoLbl.text = @"Inserisci il tuo Apple ID gratuito in 'Certificati' o verra richiesto alla firma.";
            _certInfoLbl.textColor = [SidelioTheme amber];
        }
    }

    NSInteger eng = _engineSeg.selectedSegmentIndex;
    if (eng == 0) {
        if (_certModeSeg.selectedSegmentIndex == 1) {
            _engineHintLbl.text = @"KSign Zero-Pair: nessun pairing file e nessuna VPN — installazione diretta sul dispositivo!";
            _engineHintLbl.textColor = [SidelioTheme emerald];
        } else {
            _engineHintLbl.text = @"KSign Zero-Pair usa itms-services (ottimale con cert Paid/KravaSign). Per Apple ID 7g usa 'Loopback' o Desktop.";
            _engineHintLbl.textColor = [SidelioTheme amber];
        }
    } else if (eng == 1) {
        if (vault.pairing_file_path.empty()) {
            _engineHintLbl.text = @"Loopback VPN richiede StosVPN + file .mobiledevicepairing (configura nella scheda On-Device).";
            _engineHintLbl.textColor = [SidelioTheme amber];
        } else {
            _engineHintLbl.text = [NSString stringWithFormat:@"Loopback VPN pronto: %@",
                                   [NSString stringWithUTF8String:vault.pairing_file_path.c_str()].lastPathComponent];
            _engineHintLbl.textColor = [SidelioTheme emerald];
        }
    } else if (eng == 2) {
        _engineHintLbl.text = vault.relay_server_url.empty()
            ? @"Configura l'URL del Sidelio Relay Server nella scheda On-Device."
            : [NSString stringWithFormat:@"Relay Server: %s", vault.relay_server_url.c_str()];
        _engineHintLbl.textColor = vault.relay_server_url.empty() ? [SidelioTheme amber] : [SidelioTheme textSecondary];
    } else {
        _engineHintLbl.text = @"Esporta l'IPA firmata in File senza avviare l'installazione immediata.";
        _engineHintLbl.textColor = [SidelioTheme textSecondary];
    }
}

- (void)onEngineChanged {
    [SidelioTheme hapticLight];
    if (_engineSeg.selectedSegmentIndex < 3) {
        [SidelioBridge shared].onDeviceEngineMode = _engineSeg.selectedSegmentIndex;
    }
    [self refreshCertSummary];
}

- (void)presentAlertTitle:(NSString *)title message:(NSString *)msg {
    UIAlertController *ac = [UIAlertController alertControllerWithTitle:title message:msg preferredStyle:UIAlertControllerStyleAlert];
    [ac addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
    [self presentViewController:ac animated:YES completion:nil];
}

// === FIXED FILE PICKER (asCopy:YES!) ===
- (void)onPickIpa {
    [SidelioTheme hapticLight];
    _pickerTarget = 0;
    UIDocumentPickerViewController *picker = [SidelioBridge makeFilePickerWithDelegate:self];
    [self presentViewController:picker animated:YES completion:nil];
}

- (void)onPickTweak {
    [SidelioTheme hapticLight];
    _pickerTarget = 1;
    UIDocumentPickerViewController *picker = [SidelioBridge makeFilePickerWithDelegate:self];
    [self presentViewController:picker animated:YES completion:nil];
}

- (void)onPickIcon {
    [SidelioTheme hapticLight];
    _pickerTarget = 2;
    UIDocumentPickerViewController *picker = [SidelioBridge makeFilePickerWithDelegate:self];
    [self presentViewController:picker animated:YES completion:nil];
}

- (void)documentPicker:(UIDocumentPickerViewController *)controller didPickDocumentAtURL:(NSURL *)url {
    if (url) [self documentPicker:controller didPickDocumentsAtURLs:@[url]];
}

- (void)documentPicker:(UIDocumentPickerViewController *)controller didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls {
    NSURL *url = urls.firstObject;
    if (!url) return;
    NSInteger target = _pickerTarget;
    _stageLbl.text = [NSString stringWithFormat:@"Importazione %@...", url.lastPathComponent ?: @"file"];
    [self appendLog:[NSString stringWithFormat:@"[*] Import file: %@", url.lastPathComponent ?: @"file"]];

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSString *importErr = nil;
        NSString *localPath = [[SidelioBridge shared] importInboxFile:url error:&importErr];
        dispatch_async(dispatch_get_main_queue(), ^{
            if (!localPath) {
                [SidelioTheme hapticError];
                self->_stageLbl.text = @"Errore importazione file";
                [self appendLog:[NSString stringWithFormat:@"[-] Errore import file: %@", importErr ?: @"sconosciuto"]];
                [self presentAlertTitle:@"Errore Importazione" message:importErr ?: @"Impossibile leggere il file selezionato."];
                return;
            }
            [SidelioTheme hapticSuccess];
            if (target == 0) {
                [self loadIpaAtPath:localPath];
            } else if (target == 1) {
                [self->_tweaks addObject:localPath];
                [self refreshTweaksLabel];
                [self appendLog:[NSString stringWithFormat:@"[+] Tweak aggiunto: %@", localPath.lastPathComponent]];
            } else {
                self->_customIconPath = localPath;
                [self refreshTweaksLabel];
                [self appendLog:[NSString stringWithFormat:@"[+] Icona custom: %@", localPath.lastPathComponent]];
            }
        });
    });
}

- (void)documentPickerWasCancelled:(UIDocumentPickerViewController *)controller {
    [self appendLog:@"[i] Selezione file annullata."];
}

- (void)refreshTweaksLabel {
    NSMutableArray<NSString *> *parts = [NSMutableArray array];
    for (NSString *t in _tweaks) [parts addObject:[NSString stringWithFormat:@"Tweak: %@", t.lastPathComponent]];
    if (_customIconPath.length > 0) [parts addObject:[NSString stringWithFormat:@"Icona: %@", _customIconPath.lastPathComponent]];
    _tweaksLbl.text = parts.count > 0 ? [parts componentsJoinedByString:@"  •  "] : @"Nessun tweak o icona custom in coda";
    _tweaksLbl.textColor = parts.count > 0 ? [SidelioTheme textPrimary] : [SidelioTheme textMuted];
}

// === BUILT-IN LOCAL IPA LIBRARY SHEET ===
- (void)onOpenLocalLibrary {
    [SidelioTheme hapticLight];
    NSArray<NSString *> *ipas = [[SidelioBridge shared] listLocalIpaPaths];
    if (ipas.count == 0) {
        [self presentAlertTitle:@"Libreria Locale Vuota"
                        message:@"Nessun file .ipa trovato in 'Sul mio iPhone -> Sidelio'. Seleziona un file con 'Seleziona .IPA da File' oppure copialo nella cartella Sidelio dall'app File."];
        return;
    }
    UIAlertController *sheet = [UIAlertController alertControllerWithTitle:@"Libreria IPA Locale"
                                                                   message:@"Scegli un file .ipa salvato sul dispositivo"
                                                            preferredStyle:UIAlertControllerStyleActionSheet];
    for (NSString *path in ipas) {
        NSString *title = path.lastPathComponent;
        [sheet addAction:[UIAlertAction actionWithTitle:title style:UIAlertActionStyleDefault handler:^(UIAlertAction *) {
            [self loadIpaAtPath:path];
        }]];
    }
    [sheet addAction:[UIAlertAction actionWithTitle:@"Annulla" style:UIAlertActionStyleCancel handler:nil]];
    sheet.popoverPresentationController.sourceView = self.view;
    sheet.popoverPresentationController.sourceRect = CGRectMake(self.view.bounds.size.width * 0.5, 200, 1, 1);
    [self presentViewController:sheet animated:YES completion:nil];
}

// === DIRECT IPA URL DOWNLOADER ===
- (void)onImportFromUrl {
    [SidelioTheme hapticLight];
    UIAlertController *ac = [UIAlertController alertControllerWithTitle:@"Scarica IPA da URL"
                                                                message:@"Inserisci il link diretto (.ipa) da scaricare sul dispositivo"
                                                         preferredStyle:UIAlertControllerStyleAlert];
    [ac addTextFieldWithConfigurationHandler:^(UITextField *tf) {
        tf.placeholder = @"https://esempio.com/app.ipa";
        tf.keyboardType = UIKeyboardTypeURL;
    }];
    [ac addAction:[UIAlertAction actionWithTitle:@"Scarica" style:UIAlertActionStyleDefault handler:^(UIAlertAction *) {
        NSString *urlStr = ac.textFields.firstObject.text;
        if (urlStr.length < 8) return;
        NSString *fname = [NSURL URLWithString:urlStr].lastPathComponent;
        if (![fname.pathExtension.lowercaseString isEqualToString:@"ipa"]) fname = @"downloaded_app.ipa";
        NSString *dest = [[[SidelioBridge shared] importedDir] stringByAppendingPathComponent:fname];
        self->_stageLbl.text = @"Download IPA in corso...";
        self->_progressBar.progress = 0.05f;
        [self appendLog:[NSString stringWithFormat:@"[*] Download: %@", urlStr]];
        std::string cppUrl = [urlStr UTF8String];
        std::string cppDest = [dest UTF8String];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            std::string err;
            bool ok = sidelio::RepoStore::download_file(
                cppUrl, cppDest,
                [self](float p, const std::string &st) {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        self->_progressBar.progress = p;
                        self->_stageLbl.text = [NSString stringWithUTF8String:st.c_str()];
                    });
                }, &err);
            dispatch_async(dispatch_get_main_queue(), ^{
                if (ok) {
                    [SidelioTheme hapticSuccess];
                    self->_progressBar.progress = 1.0f;
                    [self loadIpaAtPath:dest];
                } else {
                    [SidelioTheme hapticError];
                    [self appendLog:[NSString stringWithFormat:@"[-] Errore download: %s", err.c_str()]];
                    [self presentAlertTitle:@"Download Fallito" message:[NSString stringWithUTF8String:err.c_str()]];
                }
            });
        });
    }]];
    [ac addAction:[UIAlertAction actionWithTitle:@"Annulla" style:UIAlertActionStyleCancel handler:nil]];
    [self presentViewController:ac animated:YES completion:nil];
}

// === DEEP IPA INSPECTOR ===
- (void)onInspectIpa {
    if (!_hasIpa) return;
    [SidelioTheme hapticLight];
    NSMutableString *info = [NSMutableString string];
    [info appendFormat:@"Nome: %s\n", _loadedIpa.display_name.c_str()];
    [info appendFormat:@"Bundle ID: %s\n", _loadedIpa.bundle_id.c_str()];
    [info appendFormat:@"Versione: %s (%s)\n", _loadedIpa.version.c_str(), _loadedIpa.build_number.c_str()];
    [info appendFormat:@"Eseguibile: %s\n", _loadedIpa.executable.c_str()];
    [info appendFormat:@"iOS Minimo: %s\n", _loadedIpa.min_ios_version.empty() ? "N/A" : _loadedIpa.min_ios_version.c_str()];
    [info appendFormat:@"Dimensione: %.2f MB\n", (double)_loadedIpa.file_size_bytes / (1024.0 * 1024.0)];
    [info appendFormat:@"File Sharing: %@\n", _loadedIpa.file_sharing_enabled ? @"Si" : @"No"];
    [info appendFormat:@"Frameworks (%zu): ", _loadedIpa.frameworks.size()];
    for (size_t i = 0; i < std::min<size_t>(_loadedIpa.frameworks.size(), 8); ++i) {
        [info appendFormat:@"%@%s", i > 0 ? @", " : @"", _loadedIpa.frameworks[i].c_str()];
    }
    [info appendFormat:@"\nPlugIns (%zu): ", _loadedIpa.plugins.size()];
    for (size_t i = 0; i < std::min<size_t>(_loadedIpa.plugins.size(), 6); ++i) {
        [info appendFormat:@"%@%s", i > 0 ? @", " : @"", _loadedIpa.plugins[i].c_str()];
    }
    [self presentAlertTitle:@"Ispezione IPA" message:info];
}

- (void)presentSafariHandoff:(NSString *)urlStr {
    if (urlStr.length == 0) return;
    NSURL *u = [NSURL URLWithString:urlStr];
    if (!u) return;
    SFSafariViewController *existing = _activeSafariVC;
    if (existing && existing.presentingViewController) {
        [existing dismissViewControllerAnimated:NO completion:nil];
    }
    SFSafariViewController *sf = [[SFSafariViewController alloc] initWithURL:u];
    sf.preferredBarTintColor = [SidelioTheme bgBar];
    sf.preferredControlTintColor = [SidelioTheme accentWhite];
    sf.modalPresentationStyle = UIModalPresentationPageSheet;
    _activeSafariVC = sf;
    [self presentViewController:sf animated:YES completion:nil];
}

- (void)onOpenSafariInstall {
    [SidelioTheme hapticLight];
    NSString *pageUrl = [SidelioBridge shared].lastOtaInstallPageUrl;
    if (pageUrl.length > 0) {
        [[SidelioBridge shared] startInstallBackgroundKeepAlive];
        [self presentSafariHandoff:pageUrl];
    } else if ([SidelioBridge shared].lastOtaItmsUrl.length > 0) {
        NSURL *itms = [NSURL URLWithString:[SidelioBridge shared].lastOtaItmsUrl];
        if (itms) [[UIApplication sharedApplication] openURL:itms options:@{} completionHandler:nil];
    }
}

- (void)onShareSignedIpa {
    NSString *path = [SidelioBridge shared].lastSignedIpaPath;
    if (path.length == 0 || ![[NSFileManager defaultManager] fileExistsAtPath:path]) return;
    NSURL *fileUrl = [NSURL fileURLWithPath:path];
    UIActivityViewController *avc = [[UIActivityViewController alloc] initWithActivityItems:@[fileUrl] applicationActivities:nil];
    avc.popoverPresentationController.sourceView = _shareSignedBtn;
    avc.popoverPresentationController.sourceRect = _shareSignedBtn.bounds;
    [self presentViewController:avc animated:YES completion:nil];
}

- (void)loadIpaAtPath:(NSString *)path {
    [SidelioBridge shared].activeIpaPath = path;
    sidelio::IPAInfo info;
    std::string err;
    if (![SidelioBridge shared].engine.inspect_ipa([path UTF8String], info, &err)) {
        [SidelioTheme hapticError];
        [self appendLog:[NSString stringWithFormat:@"[-] Errore IPA: %s", err.c_str()]];
        [self presentAlertTitle:@"IPA non valida" message:[NSString stringWithUTF8String:err.c_str()]];
        return;
    }
    _loadedIpa = info;
    _hasIpa = YES;
    _inspectBtn.hidden = NO;
    _appTitleLbl.text = [NSString stringWithUTF8String:info.display_name.c_str()];
    _appMetaLbl.text = [NSString stringWithFormat:@"%s  •  v%s  •  %.1f MB",
                        info.bundle_id.c_str(), info.version.c_str(),
                        (double)info.file_size_bytes / (1024.0 * 1024.0)];
    _nameField.text = [NSString stringWithUTF8String:info.display_name.c_str()];
    _bundleField.text = [NSString stringWithUTF8String:info.bundle_id.c_str()];
    _versionField.text = [NSString stringWithUTF8String:info.version.c_str()];
    UIImage *icon = [[SidelioBridge shared] imageFromRGBA:info.icon_rgba width:info.icon_width height:info.icon_height];
    if (icon) _appIconView.image = icon;
    _stageLbl.text = [NSString stringWithFormat:@"Caricata: %s", info.display_name.c_str()];
    [self appendLog:[NSString stringWithFormat:@"[+] Caricata IPA: %s (%s)", info.display_name.c_str(), info.bundle_id.c_str()]];
}

- (void)appendLog:(NSString *)line {
    dispatch_async(dispatch_get_main_queue(), ^{
        self->_logView.text = [self->_logView.text stringByAppendingFormat:@"%@\n", line];
        if (self->_logView.text.length > 0) {
            NSRange bottom = NSMakeRange(self->_logView.text.length - 1, 1);
            [self->_logView scrollRangeToVisible:bottom];
        }
    });
}

- (void)onStartSideload {
    if (_busy) return;
    [self.view endEditing:YES];
    NSString *ipaPath = [SidelioBridge shared].activeIpaPath;
    if (ipaPath.length == 0 || !_hasIpa) {
        [SidelioTheme hapticError];
        [self presentAlertTitle:@"Nessuna IPA" message:@"Seleziona prima un file .ipa da firmare."];
        return;
    }

    sidelio::SideloadRequest req;
    req.ipa_path = [ipaPath UTF8String];
    if (_nameField.text.length > 0 && ![_nameField.text isEqualToString:[NSString stringWithUTF8String:_loadedIpa.display_name.c_str()]]) {
        req.patch.custom_display_name = [_nameField.text UTF8String];
    }
    if (_bundleField.text.length > 0 && ![_bundleField.text isEqualToString:[NSString stringWithUTF8String:_loadedIpa.bundle_id.c_str()]]) {
        req.patch.custom_bundle_id = [_bundleField.text UTF8String];
    }
    if (_versionField.text.length > 0 && ![_versionField.text isEqualToString:[NSString stringWithUTF8String:_loadedIpa.version.c_str()]]) {
        req.patch.custom_version = [_versionField.text UTF8String];
    }
    if (_customIconPath.length > 0) req.patch.custom_icon_path = [_customIconPath UTF8String];
    req.patch.clone_app = _cloneSw.on;
    req.patch.enable_file_sharing = _fileShareSw.on;
    req.patch.remove_plugins = _removePluginsSw.on;
    req.patch.strip_min_ios = _stripMinIosSw.on;
    req.patch.remove_url_schemes = _removeUrlSchemesSw.on;
    req.patch.force_ipad_fullscreen = _ipadSw.on;
    req.patch.enable_jit_entitlement = _jitSw.on;
    req.patch.compression_level = (_compSeg.selectedSegmentIndex == 0) ? 0 : ((_compSeg.selectedSegmentIndex == 1) ? 5 : 9);
    for (NSString *t in _tweaks) req.patch.inject_tweaks.push_back([t UTF8String]);

    auto &engine = [SidelioBridge shared].engine;
    auto &vault = engine.vault();
    req.use_paid_cert = (_certModeSeg.selectedSegmentIndex == 1);
    if (req.use_paid_cert) {
        const auto *active = [[SidelioBridge shared] activeCertificate];
        if (!active) {
            [SidelioTheme hapticError];
            [self presentAlertTitle:@"Certificato Mancante" message:@"Importa prima un certificato .p12 + .mobilecert nella scheda Certificati."];
            return;
        }
        req.cert_vault_id = active->id;
    } else {
        std::string aid = ([SidelioBridge shared].pendingAppleId ?: @"").UTF8String;
        if (aid.empty() && !vault.accounts().empty()) {
            aid = vault.accounts().front().apple_id;
        }
        std::string apw = ([SidelioBridge shared].pendingApplePassword ?: @"").UTF8String;

        if (!engine.has_active_apple_session(aid) && (aid.empty() || apw.empty())) {
            UIAlertController *ac = [UIAlertController alertControllerWithTitle:@"Accesso Apple ID"
                                                                        message:@"Inserisci Apple ID e Password per firmare gratuitamente (7 giorni)."
                                                                 preferredStyle:UIAlertControllerStyleAlert];
            NSString *prefill = [NSString stringWithUTF8String:aid.c_str()];
            [ac addTextFieldWithConfigurationHandler:^(UITextField *tf) {
                tf.placeholder = @"email@icloud.com";
                tf.text = prefill;
                tf.keyboardType = UIKeyboardTypeEmailAddress;
                tf.autocapitalizationType = UITextAutocapitalizationTypeNone;
                tf.autocorrectionType = UITextAutocorrectionTypeNo;
                tf.smartQuotesType = UITextSmartQuotesTypeNo;
                tf.smartDashesType = UITextSmartDashesTypeNo;
            }];
            [ac addTextFieldWithConfigurationHandler:^(UITextField *tf) {
                tf.placeholder = @"Password Apple ID";
                tf.secureTextEntry = YES;
                tf.autocapitalizationType = UITextAutocapitalizationTypeNone;
                tf.autocorrectionType = UITextAutocorrectionTypeNo;
                tf.smartQuotesType = UITextSmartQuotesTypeNo;
                tf.smartDashesType = UITextSmartDashesTypeNo;
            }];
            [ac addAction:[UIAlertAction actionWithTitle:@"Continua" style:UIAlertActionStyleDefault handler:^(UIAlertAction *) {
                NSString *newId = ac.textFields[0].text ?: @"";
                NSString *newPw = ac.textFields[1].text ?: @"";
                if (newId.length == 0 || newPw.length == 0) return;
                [SidelioBridge shared].pendingAppleId = newId;
                [SidelioBridge shared].pendingApplePassword = newPw;
                [self refreshCertSummary];
                [self onStartSideload];
            }]];
            [ac addAction:[UIAlertAction actionWithTitle:@"Annulla" style:UIAlertActionStyleCancel handler:nil]];
            [self presentViewController:ac animated:YES completion:nil];
            return;
        }
        req.apple_id = aid;
        req.apple_password = apw;
    }

    NSInteger eng = _engineSeg.selectedSegmentIndex;
    if (eng == 0) {
        // KSign / Feather Zero-Pairing Semi-Local Engine (NO pairing file, NO VPN!)
        req.method = sidelio::InstallMethod::LocalHttpsOta;
        req.ksign_plist_server = vault.ksign_plist_server;
        __weak SideloadStudioVC *weakSelf = self;
        engine.local_relay().set_delivery_callback([weakSelf](const std::string &, const std::string &event) {
            std::string ev = event;
            dispatch_async(dispatch_get_main_queue(), ^{
                SideloadStudioVC *strongSelf = weakSelf;
                if (!strongSelf) return;
                if (ev == "downloading") {
                    strongSelf->_stageLbl.text = @"iOS sta scaricando l'app dal server locale...";
                    [strongSelf appendLog:@"[*] iOS ha avviato il download dell'IPA locale!"];
                    SFSafariViewController *sf = strongSelf->_activeSafariVC;
                    if (sf && sf.presentingViewController) {
                        [sf dismissViewControllerAnimated:YES completion:nil];
                    }
                } else if (ev == "delivered") {
                    [SidelioTheme hapticSuccess];
                    strongSelf->_stageLbl.text = @"App consegnata a iOS! Controlla la Home.";
                    [strongSelf appendLog:@"[+] App consegnata a iOS! Controlla la schermata Home."];
                    uint64_t gen = ++strongSelf->_keepAliveGeneration;
                    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(45 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                        SideloadStudioVC *s2 = weakSelf;
                        if (s2 && s2->_keepAliveGeneration == gen) {
                            [[SidelioBridge shared] stopInstallBackgroundKeepAlive];
                        }
                    });
                }
            });
        });
    } else if (eng == 1) {
        req.method = sidelio::InstallMethod::LoopbackLockdown;
        req.loopback_host = vault.loopback_host;
        req.pairing_file_path = vault.pairing_file_path;
    } else if (eng == 2) {
        req.method = sidelio::InstallMethod::RelayServerOta;
        req.relay_server_url = vault.relay_server_url;
    } else {
        req.method = sidelio::InstallMethod::ExportSignedIpa;
        NSString *outName = [NSString stringWithFormat:@"%s_signed.ipa", _loadedIpa.display_name.c_str()];
        req.output_ipa_path = [[[SidelioBridge shared] documentsDir] stringByAppendingPathComponent:outName].UTF8String;
    }

    _busy = YES;
    _installBtn.enabled = NO;
    _progressBar.progress = 0.04f;
    [SidelioTheme hapticLight];

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        auto twofa = [self](const std::string &prompt) -> std::string {
            dispatch_semaphore_t sem = dispatch_semaphore_create(0);
            __block NSString *enteredCode = nil;
            NSString *msg = [NSString stringWithUTF8String:prompt.c_str()];
            dispatch_async(dispatch_get_main_queue(), ^{
                UIAlertController *ac = [UIAlertController alertControllerWithTitle:@"Apple ID 2FA"
                                                                            message:msg
                                                                     preferredStyle:UIAlertControllerStyleAlert];
                [ac addTextFieldWithConfigurationHandler:^(UITextField *tf) {
                    tf.placeholder = @"000000";
                    tf.keyboardType = UIKeyboardTypeNumberPad;
                }];
                [ac addAction:[UIAlertAction actionWithTitle:@"Verifica" style:UIAlertActionStyleDefault handler:^(UIAlertAction *) {
                    enteredCode = ac.textFields.firstObject.text;
                    dispatch_semaphore_signal(sem);
                }]];
                [ac addAction:[UIAlertAction actionWithTitle:@"Annulla" style:UIAlertActionStyleCancel handler:^(UIAlertAction *) {
                    enteredCode = nil;
                    dispatch_semaphore_signal(sem);
                }]];
                [self presentViewController:ac animated:YES completion:nil];
            });
            dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
            return enteredCode ? std::string([enteredCode UTF8String]) : std::string{};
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
                [SidelioTheme hapticSuccess];
                self->_progressBar.progress = 1.0f;
                if (!res.signed_ipa_path.empty()) {
                    [SidelioBridge shared].lastSignedIpaPath = [NSString stringWithUTF8String:res.signed_ipa_path.c_str()];
                    self->_shareSignedBtn.hidden = NO;
                }
                if (!res.ota_itms_url.empty()) {
                    NSString *itmsStr = [NSString stringWithUTF8String:res.ota_itms_url.c_str()];
                    NSString *pageStr = res.ota_install_page_url.empty()
                        ? nil
                        : [NSString stringWithUTF8String:res.ota_install_page_url.c_str()];
                    [SidelioBridge shared].lastOtaItmsUrl = itmsStr;
                    [SidelioBridge shared].lastOtaInstallPageUrl = pageStr;
                    self->_safariInstallBtn.hidden = (pageStr.length == 0);

                    uint64_t startGen = ++self->_keepAliveGeneration;
                    [[SidelioBridge shared] startInstallBackgroundKeepAlive];
                    __weak SideloadStudioVC *weakSelf = self;
                    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(300 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                        SideloadStudioVC *s2 = weakSelf;
                        if (s2 && s2->_keepAliveGeneration == startGen) {
                            [[SidelioBridge shared] stopInstallBackgroundKeepAlive];
                        }
                    });

                    NSURL *itms = [NSURL URLWithString:itmsStr];
                    if (itms) {
                        [[UIApplication sharedApplication] openURL:itms options:@{} completionHandler:^(BOOL opened) {
                            if (!opened && pageStr.length > 0) {
                                dispatch_async(dispatch_get_main_queue(), ^{
                                    [self presentSafariHandoff:pageStr];
                                });
                            }
                        }];
                    } else if (pageStr.length > 0) {
                        [self presentSafariHandoff:pageStr];
                    }
                }
                [self appendLog:[NSString stringWithFormat:@"[+] Completato in %.1fs!", res.elapsed_seconds]];
            } else {
                [SidelioTheme hapticError];
                [self appendLog:[NSString stringWithFormat:@"[-] Errore: %s", res.error_message.c_str()]];
                [self presentAlertTitle:@"Errore Sideload" message:[NSString stringWithUTF8String:res.error_message.c_str()]];
            }
        });
    });
}

@end
