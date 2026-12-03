#import "SidelioControllers.h"
#import "SidelioBridge.h"
#import "SidelioTheme.h"
#include "sidelio/anisette.hpp"

@implementation CertVaultVC {
    UIScrollView *_scroll;
    UIStackView *_stack;
    UIStackView *_certsListStack;
    UITextField *_p12PassField;
    UITextField *_appleIdField;
    UITextField *_applePassField;
    UITextField *_anisetteField;
    UISegmentedControl *_clientModeSeg;
    UILabel *_statusLbl;
    UILabel *_anisetteStatusLbl;
    NSString *_pickedP12Path;
    NSString *_pickedProvPath;
    NSInteger _pickMode; // 0 = ZIP bundle (KravaSign), 1 = .p12, 2 = .mobileprovision / .mobilecert
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"Certificati";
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
    _stack.spacing = 14;
    _stack.translatesAutoresizingMaskIntoConstraints = NO;
    [_scroll addSubview:_stack];
    [NSLayoutConstraint activateConstraints:@[
        [_stack.topAnchor constraintEqualToAnchor:_scroll.topAnchor constant:16],
        [_stack.bottomAnchor constraintEqualToAnchor:_scroll.bottomAnchor constant:-28],
        [_stack.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:16],
        [_stack.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-16],
    ]];

    [self buildPaidCertCard];
    [self buildVaultListCard];
    [self buildFreeAppleIdCard];
    [self reloadVaultUI];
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

- (void)buildPaidCertCard {
    UIView *card = [SidelioTheme makeCard];
    UIStackView *inner = [self addInnerStackToCard:card];

    [inner addArrangedSubview:[SidelioTheme makeSectionHeader:@"Certificati Paid (KravaSign / MapleSign / Dev)"]];

    UILabel *sub = [[UILabel alloc] init];
    sub.text = @"Importa uno .ZIP (rileva la password in automatico) oppure seleziona .p12 e .mobileprovision / .mobilecert.";
    sub.font = [UIFont systemFontOfSize:12.5];
    sub.textColor = [SidelioTheme textSecondary];
    sub.numberOfLines = 0;
    [inner addArrangedSubview:sub];

    _p12PassField = [SidelioTheme makeTextFieldWithPlaceholder:@"Password .p12 (opzionale per ZIP)" secure:YES];
    [inner addArrangedSubview:_p12PassField];

    UIButton *zipBtn = [SidelioTheme makePrimaryButtonWithTitle:@"Importa .ZIP (KravaSign Auto-Import)"];
    [zipBtn addTarget:self action:@selector(onImportZip) forControlEvents:UIControlEventTouchUpInside];
    [inner addArrangedSubview:zipBtn];

    UIStackView *row = [[UIStackView alloc] init];
    row.axis = UILayoutConstraintAxisHorizontal;
    row.distribution = UIStackViewDistributionFillEqually;
    row.spacing = 8;

    UIButton *p12Btn = [SidelioTheme makeSecondaryButtonWithTitle:@"Scegli .p12"];
    [p12Btn addTarget:self action:@selector(onPickP12) forControlEvents:UIControlEventTouchUpInside];
    UIButton *provBtn = [SidelioTheme makeSecondaryButtonWithTitle:@"Scegli .mobilecert"];
    [provBtn addTarget:self action:@selector(onPickProv) forControlEvents:UIControlEventTouchUpInside];
    [row addArrangedSubview:p12Btn];
    [row addArrangedSubview:provBtn];
    [inner addArrangedSubview:row];

    UIButton *saveBtn = [SidelioTheme makeSecondaryButtonWithTitle:@"Salva .p12 + .mobilecert nel Vault"];
    [saveBtn addTarget:self action:@selector(onSaveManualCert) forControlEvents:UIControlEventTouchUpInside];
    [inner addArrangedSubview:saveBtn];

    _statusLbl = [[UILabel alloc] init];
    _statusLbl.font = [UIFont systemFontOfSize:12.5];
    _statusLbl.textColor = [SidelioTheme textSecondary];
    _statusLbl.numberOfLines = 0;
    [inner addArrangedSubview:_statusLbl];

    [_stack addArrangedSubview:card];
}

- (void)buildVaultListCard {
    UIView *card = [SidelioTheme makeCard];
    UIStackView *inner = [self addInnerStackToCard:card];

    [inner addArrangedSubview:[SidelioTheme makeSectionHeader:@"Vault Certificati"]];

    _certsListStack = [[UIStackView alloc] init];
    _certsListStack.axis = UILayoutConstraintAxisVertical;
    _certsListStack.spacing = 10;
    [inner addArrangedSubview:_certsListStack];

    [_stack addArrangedSubview:card];
}

- (void)buildFreeAppleIdCard {
    UIView *card = [SidelioTheme makeCard];
    UIStackView *inner = [self addInnerStackToCard:card];

    [inner addArrangedSubview:[SidelioTheme makeSectionHeader:@"Apple ID Gratuito (7 Giorni) & Anisette v3"]];

    _appleIdField = [SidelioTheme makeTextFieldWithPlaceholder:@"Apple ID (email@icloud.com)" secure:NO];
    _appleIdField.keyboardType = UIKeyboardTypeEmailAddress;
    _applePassField = [SidelioTheme makeTextFieldWithPlaceholder:@"Password Apple ID" secure:YES];
    _anisetteField = [SidelioTheme makeTextFieldWithPlaceholder:@"Server Anisette v3" secure:NO];

    [_appleIdField addTarget:self action:@selector(onAppleFieldsChanged) forControlEvents:UIControlEventEditingChanged];
    [_applePassField addTarget:self action:@selector(onAppleFieldsChanged) forControlEvents:UIControlEventEditingChanged];

    auto &vault = [SidelioBridge shared].engine.vault();
    if ([SidelioBridge shared].pendingAppleId.length > 0) {
        _appleIdField.text = [SidelioBridge shared].pendingAppleId;
    } else if (!vault.accounts().empty()) {
        _appleIdField.text = [NSString stringWithUTF8String:vault.accounts().front().apple_id.c_str()];
        [SidelioBridge shared].pendingAppleId = _appleIdField.text;
    }
    if ([SidelioBridge shared].pendingApplePassword.length > 0) {
        _applePassField.text = [SidelioBridge shared].pendingApplePassword;
    }
    _anisetteField.text = [NSString stringWithUTF8String:vault.anisette_server.c_str()];

    [inner addArrangedSubview:_appleIdField];
    [inner addArrangedSubview:_applePassField];
    [inner addArrangedSubview:_anisetteField];

    _clientModeSeg = [[UISegmentedControl alloc] initWithItems:@[@"Windows / Auto (-80045 Fix)", @"macOS"]];
    _clientModeSeg.selectedSegmentIndex = vault.client_info_mode == 1 ? 1 : 0;
    _clientModeSeg.selectedSegmentTintColor = [SidelioTheme cardElevated];
    [_clientModeSeg setTitleTextAttributes:@{NSForegroundColorAttributeName: [SidelioTheme textSecondary]} forState:UIControlStateNormal];
    [_clientModeSeg setTitleTextAttributes:@{NSForegroundColorAttributeName: [SidelioTheme textPrimary]} forState:UIControlStateSelected];
    [inner addArrangedSubview:_clientModeSeg];

    UIButton *loginBtn = [SidelioTheme makePrimaryButtonWithTitle:@"Accedi / Verifica Apple ID (2FA)"];
    [loginBtn addTarget:self action:@selector(onTestAppleLogin) forControlEvents:UIControlEventTouchUpInside];
    [inner addArrangedSubview:loginBtn];

    UIStackView *btnRow = [[UIStackView alloc] init];
    btnRow.axis = UILayoutConstraintAxisHorizontal;
    btnRow.distribution = UIStackViewDistributionFillEqually;
    btnRow.spacing = 8;

    UIButton *saveAccBtn = [SidelioTheme makeSecondaryButtonWithTitle:@"Salva Impostazioni"];
    [saveAccBtn addTarget:self action:@selector(onSaveAppleId) forControlEvents:UIControlEventTouchUpInside];

    UIButton *testAniBtn = [SidelioTheme makeSecondaryButtonWithTitle:@"Test Anisette"];
    [testAniBtn addTarget:self action:@selector(onTestAnisette) forControlEvents:UIControlEventTouchUpInside];

    [btnRow addArrangedSubview:saveAccBtn];
    [btnRow addArrangedSubview:testAniBtn];
    [inner addArrangedSubview:btnRow];

    _anisetteStatusLbl = [[UILabel alloc] init];
    _anisetteStatusLbl.font = [UIFont systemFontOfSize:12];
    _anisetteStatusLbl.textColor = [SidelioTheme textMuted];
    _anisetteStatusLbl.numberOfLines = 0;
    [inner addArrangedSubview:_anisetteStatusLbl];

    [_stack addArrangedSubview:card];
}

- (void)reloadVaultUI {
    for (UIView *v in _certsListStack.arrangedSubviews) {
        [_certsListStack removeArrangedSubview:v];
        [v removeFromSuperview];
    }
    auto &vault = [SidelioBridge shared].engine.vault();
    const auto &certs = vault.certificates();
    if (certs.empty()) {
        UILabel *empty = [[UILabel alloc] init];
        empty.text = @"Nessun certificato importato. Importa il tuo KravaSign .zip o .p12 + .mobilecert sopra.";
        empty.font = [UIFont systemFontOfSize:13];
        empty.textColor = [SidelioTheme textMuted];
        empty.numberOfLines = 0;
        [_certsListStack addArrangedSubview:empty];
        return;
    }

    const auto *active = [[SidelioBridge shared] activeCertificate];
    for (size_t i = 0; i < certs.size(); ++i) {
        const auto &c = certs[i];
        BOOL isActive = (active && active->id == c.id);
        UIView *rowCard = isActive ? [SidelioTheme makeElevatedCard] : [SidelioTheme makeCard];
        UIStackView *v = [[UIStackView alloc] init];
        v.axis = UILayoutConstraintAxisVertical;
        v.spacing = 6;
        v.translatesAutoresizingMaskIntoConstraints = NO;
        [rowCard addSubview:v];
        [NSLayoutConstraint activateConstraints:@[
            [v.topAnchor constraintEqualToAnchor:rowCard.topAnchor constant:12],
            [v.bottomAnchor constraintEqualToAnchor:rowCard.bottomAnchor constant:-12],
            [v.leadingAnchor constraintEqualToAnchor:rowCard.leadingAnchor constant:12],
            [v.trailingAnchor constraintEqualToAnchor:rowCard.trailingAnchor constant:-12],
        ]];

        UIStackView *headRow = [[UIStackView alloc] init];
        headRow.axis = UILayoutConstraintAxisHorizontal;
        headRow.alignment = UIStackViewAlignmentCenter;
        headRow.spacing = 8;

        UILabel *t = [[UILabel alloc] init];
        t.text = [NSString stringWithUTF8String:c.label.c_str()];
        t.font = [UIFont systemFontOfSize:15 weight:UIFontWeightBold];
        t.textColor = [SidelioTheme textPrimary];
        [headRow addArrangedSubview:t];

        if (isActive) {
            UILabel *badge = [SidelioTheme makeBadgeWithText:@"ATTIVO" bg:[SidelioTheme accentWhite] fg:[SidelioTheme bgCanvas]];
            [headRow addArrangedSubview:badge];
        }
        [v addArrangedSubview:headRow];

        UILabel *m = [[UILabel alloc] init];
        m.text = [NSString stringWithFormat:@"Team: %s  •  %d giorni  •  OCSP: %s",
                  c.team_id.c_str(), c.days_remaining(),
                  c.ocsp_status == sidelio::OcspStatus::Good ? "VALIDO" :
                  (c.ocsp_status == sidelio::OcspStatus::Revoked ? "REVOCATO" : "Non verificato")];
        m.font = [UIFont systemFontOfSize:12];
        m.textColor = c.ocsp_status == sidelio::OcspStatus::Good ? [SidelioTheme emerald] :
                      (c.ocsp_status == sidelio::OcspStatus::Revoked ? [SidelioTheme rose] : [SidelioTheme textSecondary]);
        [v addArrangedSubview:m];

        UIStackView *btns = [[UIStackView alloc] init];
        btns.axis = UILayoutConstraintAxisHorizontal;
        btns.spacing = 6;
        btns.distribution = UIStackViewDistributionFillEqually;

        if (!isActive) {
            UIButton *useBtn = [SidelioTheme makeSecondaryButtonWithTitle:@"Attiva"];
            useBtn.tag = (NSInteger)i;
            [useBtn addTarget:self action:@selector(onActivateCert:) forControlEvents:UIControlEventTouchUpInside];
            [btns addArrangedSubview:useBtn];
        }

        UIButton *infoBtn = [SidelioTheme makeSecondaryButtonWithTitle:@"Dettagli"];
        infoBtn.tag = (NSInteger)i;
        [infoBtn addTarget:self action:@selector(onInspectCert:) forControlEvents:UIControlEventTouchUpInside];
        [btns addArrangedSubview:infoBtn];

        UIButton *ocspBtn = [SidelioTheme makeSecondaryButtonWithTitle:@"OCSP"];
        ocspBtn.tag = (NSInteger)i;
        [ocspBtn addTarget:self action:@selector(onCheckOcsp:) forControlEvents:UIControlEventTouchUpInside];
        [btns addArrangedSubview:ocspBtn];

        UIButton *delBtn = [SidelioTheme makeSecondaryButtonWithTitle:@"Elimina"];
        delBtn.tag = (NSInteger)i;
        [delBtn setTitleColor:[SidelioTheme rose] forState:UIControlStateNormal];
        [delBtn addTarget:self action:@selector(onDeleteCert:) forControlEvents:UIControlEventTouchUpInside];
        [btns addArrangedSubview:delBtn];

        [v addArrangedSubview:btns];
        [_certsListStack addArrangedSubview:rowCard];
    }
}

- (void)presentFilePicker {
    [self.view endEditing:YES];
    [SidelioTheme hapticLight];
    UIDocumentPickerViewController *picker = [SidelioBridge makeFilePickerWithDelegate:self];
    [self presentViewController:picker animated:YES completion:nil];
}

- (void)onImportZip { _pickMode = 0; [self presentFilePicker]; }
- (void)onPickP12   { _pickMode = 1; [self presentFilePicker]; }
- (void)onPickProv  { _pickMode = 2; [self presentFilePicker]; }

- (void)documentPicker:(UIDocumentPickerViewController *)controller didPickDocumentAtURL:(NSURL *)url {
    if (url) [self documentPicker:controller didPickDocumentsAtURLs:@[url]];
}

- (void)documentPicker:(UIDocumentPickerViewController *)controller didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls {
    NSURL *url = urls.firstObject;
    if (!url) return;
    NSString *importErr = nil;
    NSString *localPath = [[SidelioBridge shared] importInboxFile:url error:&importErr];
    if (!localPath) {
        [SidelioTheme hapticError];
        _statusLbl.text = importErr ?: @"Errore lettura file";
        _statusLbl.textColor = [SidelioTheme rose];
        return;
    }

    if (_pickMode == 0) {
        sidelio::SigningCertificate out;
        std::string err;
        std::string pass = (_p12PassField.text ?: @"").UTF8String;
        if ([SidelioBridge shared].engine.vault().import_cert_zip_bundle([localPath UTF8String], pass, out, &err)) {
            [SidelioTheme hapticSuccess];
            _statusLbl.text = [NSString stringWithFormat:@"Importato %s (Team %s, %dg)!", out.label.c_str(), out.team_id.c_str(), out.days_remaining()];
            _statusLbl.textColor = [SidelioTheme emerald];
            [self reloadVaultUI];
        } else {
            [SidelioTheme hapticError];
            _statusLbl.text = [NSString stringWithUTF8String:err.c_str()];
            _statusLbl.textColor = [SidelioTheme rose];
        }
    } else if (_pickMode == 1) {
        [SidelioTheme hapticSuccess];
        _pickedP12Path = localPath;
        _statusLbl.text = [NSString stringWithFormat:@".p12 selezionato: %@", localPath.lastPathComponent];
        _statusLbl.textColor = [SidelioTheme textPrimary];
    } else {
        [SidelioTheme hapticSuccess];
        _pickedProvPath = localPath;
        _statusLbl.text = [NSString stringWithFormat:@"Profilo selezionato: %@", localPath.lastPathComponent];
        _statusLbl.textColor = [SidelioTheme textPrimary];
    }
}

- (void)onSaveManualCert {
    [self.view endEditing:YES];
    if (!_pickedP12Path || !_pickedProvPath) {
        [SidelioTheme hapticError];
        _statusLbl.text = @"Seleziona sia il file .p12 che il file .mobileprovision / .mobilecert!";
        _statusLbl.textColor = [SidelioTheme amber];
        return;
    }
    sidelio::SigningCertificate out;
    std::string err;
    std::string pass = (_p12PassField.text ?: @"").UTF8String;
    if ([SidelioBridge shared].engine.vault().import_certificate("", [_pickedP12Path UTF8String], pass, [_pickedProvPath UTF8String], out, &err)) {
        [SidelioTheme hapticSuccess];
        _statusLbl.text = [NSString stringWithFormat:@"Salvato: %s (Team %s, %dg)!", out.label.c_str(), out.team_id.c_str(), out.days_remaining()];
        _statusLbl.textColor = [SidelioTheme emerald];
        [self reloadVaultUI];
    } else {
        [SidelioTheme hapticError];
        _statusLbl.text = [NSString stringWithUTF8String:err.c_str()];
        _statusLbl.textColor = [SidelioTheme rose];
    }
}

- (void)onActivateCert:(UIButton *)sender {
    auto &vault = [SidelioBridge shared].engine.vault();
    if (sender.tag < 0 || (size_t)sender.tag >= vault.certificates().size()) return;
    vault.active_cert_id = vault.certificates()[sender.tag].id;
    vault.save();
    [SidelioTheme hapticSuccess];
    [self reloadVaultUI];
}

- (void)onInspectCert:(UIButton *)sender {
    const auto &certs = [SidelioBridge shared].engine.vault().certificates();
    if (sender.tag < 0 || (size_t)sender.tag >= certs.size()) return;
    const auto &c = certs[sender.tag];
    NSString *msg = [NSString stringWithFormat:
                     @"CN: %s\nOrg: %s\nTeam ID: %s\nSeriale: %s\nSHA-1: %s\nProfilo: %s\nApp ID: %s\nDispositivi: %@\nGiorni rimasti: %d\nOCSP: %s",
                     c.common_name.c_str(), c.organization.c_str(), c.team_id.c_str(),
                     c.serial_hex.c_str(), c.sha1_fingerprint.c_str(),
                     c.profile.name.c_str(), c.profile.application_identifier.c_str(),
                     c.profile.provisions_all_devices ? @"Tutti (Enterprise)" : [NSString stringWithFormat:@"%zu UDID", c.profile.provisioned_devices.size()],
                     c.days_remaining(),
                     c.ocsp_detail.empty() ? "Non verificato" : c.ocsp_detail.c_str()];
    UIAlertController *ac = [UIAlertController alertControllerWithTitle:@"Dettagli Certificato" message:msg preferredStyle:UIAlertControllerStyleAlert];
    [ac addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
    [self presentViewController:ac animated:YES completion:nil];
}

- (void)onCheckOcsp:(UIButton *)sender {
    const auto &certs = [SidelioBridge shared].engine.vault().certificates();
    if (sender.tag < 0 || (size_t)sender.tag >= certs.size()) return;
    std::string cid = certs[sender.tag].id;
    _statusLbl.text = @"Verifica OCSP su Apple in corso...";
    _statusLbl.textColor = [SidelioTheme textSecondary];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        auto st = [SidelioBridge shared].engine.vault().refresh_ocsp_status(cid);
        dispatch_async(dispatch_get_main_queue(), ^{
            if (st == sidelio::OcspStatus::Good) [SidelioTheme hapticSuccess]; else [SidelioTheme hapticError];
            self->_statusLbl.text = (st == sidelio::OcspStatus::Good) ? @"OCSP Apple: VALIDO!" :
                                    (st == sidelio::OcspStatus::Revoked ? @"OCSP Apple: REVOCATO!" : @"OCSP: Stato sconosciuto");
            self->_statusLbl.textColor = (st == sidelio::OcspStatus::Good) ? [SidelioTheme emerald] : [SidelioTheme rose];
            [self reloadVaultUI];
        });
    });
}

- (void)onDeleteCert:(UIButton *)sender {
    const auto &certs = [SidelioBridge shared].engine.vault().certificates();
    if (sender.tag < 0 || (size_t)sender.tag >= certs.size()) return;
    [SidelioBridge shared].engine.vault().remove_certificate(certs[sender.tag].id);
    [SidelioTheme hapticLight];
    [self reloadVaultUI];
}

- (void)onAppleFieldsChanged {
    [SidelioBridge shared].pendingAppleId = _appleIdField.text;
    [SidelioBridge shared].pendingApplePassword = _applePassField.text;
}

- (void)onSaveAppleId {
    [self.view endEditing:YES];
    [SidelioBridge shared].pendingAppleId = _appleIdField.text;
    [SidelioBridge shared].pendingApplePassword = _applePassField.text;
    auto &vault = [SidelioBridge shared].engine.vault();
    if (_anisetteField.text.length > 0) vault.anisette_server = [_anisetteField.text UTF8String];
    vault.client_info_mode = (int)_clientModeSeg.selectedSegmentIndex;
    if (_appleIdField.text.length > 0) {
        sidelio::AppleAccount acc;
        acc.apple_id = [_appleIdField.text UTF8String];
        acc.anisette_server = vault.anisette_server;
        vault.upsert_account(acc);
    }
    vault.save();
    [SidelioTheme hapticSuccess];
    _anisetteStatusLbl.text = @"Impostazioni Apple ID & Anisette salvate!";
    _anisetteStatusLbl.textColor = [SidelioTheme emerald];
}

- (void)onTestAppleLogin {
    [self.view endEditing:YES];
    NSString *aidStr = _appleIdField.text ?: @"";
    NSString *pwStr = _applePassField.text ?: @"";
    if (aidStr.length == 0 || pwStr.length == 0) {
        [SidelioTheme hapticError];
        _anisetteStatusLbl.text = @"Inserisci sia l'Apple ID che la Password prima di accedere.";
        _anisetteStatusLbl.textColor = [SidelioTheme amber];
        return;
    }

    [SidelioBridge shared].pendingAppleId = aidStr;
    [SidelioBridge shared].pendingApplePassword = pwStr;
    auto &vault = [SidelioBridge shared].engine.vault();
    if (_anisetteField.text.length > 0) vault.anisette_server = [_anisetteField.text UTF8String];
    vault.client_info_mode = (int)_clientModeSeg.selectedSegmentIndex;
    vault.save();

    std::string aid = [aidStr UTF8String];
    std::string pw = [pwStr UTF8String];
    _anisetteStatusLbl.text = @"Accesso Apple GrandSlam SRP-6a in corso...";
    _anisetteStatusLbl.textColor = [SidelioTheme textSecondary];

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

        std::string err;
        auto st = [SidelioBridge shared].engine.login_apple_id(aid, pw, twofa, nullptr, &err);
        dispatch_async(dispatch_get_main_queue(), ^{
            if (st == sidelio::AuthStatus::Success) {
                [SidelioTheme hapticSuccess];
                self->_anisetteStatusLbl.text = @"Accesso riuscito! Sessione Apple ID attiva e verificata.";
                self->_anisetteStatusLbl.textColor = [SidelioTheme emerald];
            } else {
                [SidelioTheme hapticError];
                self->_anisetteStatusLbl.text = [NSString stringWithFormat:@"Errore login: %s", err.c_str()];
                self->_anisetteStatusLbl.textColor = [SidelioTheme rose];
            }
        });
    });
}

- (void)onTestAnisette {
    [self.view endEditing:YES];
    std::string url = (_anisetteField.text ?: @"").UTF8String;
    _anisetteStatusLbl.text = @"Test latenza Anisette v3...";
    _anisetteStatusLbl.textColor = [SidelioTheme textSecondary];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        auto st = sidelio::AnisetteClient::test_server(url);
        dispatch_async(dispatch_get_main_queue(), ^{
            self->_anisetteStatusLbl.text = [NSString stringWithFormat:@"%@ (%d ms) — %s",
                                             st.online ? @"ONLINE" : @"OFFLINE", st.latency_ms, st.detail.c_str()];
            self->_anisetteStatusLbl.textColor = st.online ? [SidelioTheme emerald] : [SidelioTheme rose];
        });
    });
}

@end
