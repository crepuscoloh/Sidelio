#import "SidelioControllers.h"
#import "SidelioBridge.h"
#import "SidelioTheme.h"
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>

@implementation CertVaultVC {
    UIScrollView *_scroll;
    UIStackView *_stack;
    UIStackView *_certsListStack;
    UITextField *_p12PassField;
    UITextField *_appleIdField;
    UITextField *_applePassField;
    UITextField *_anisetteField;
    UILabel *_statusLbl;
    NSString *_pickedP12Path;
    NSString *_pickedProvPath;
    NSInteger _pickMode; // 0 = ZIP bundle (KravaSign), 1 = .p12, 2 = .mobileprovision / .mobilecert
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"Certificati & ID";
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
    _stack.spacing = 14;
    _stack.translatesAutoresizingMaskIntoConstraints = NO;
    [_scroll addSubview:_stack];
    [NSLayoutConstraint activateConstraints:@[
        [_stack.topAnchor constraintEqualToAnchor:_scroll.topAnchor constant:16],
        [_stack.bottomAnchor constraintEqualToAnchor:_scroll.bottomAnchor constant:-24],
        [_stack.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:16],
        [_stack.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-16],
    ]];

    [self buildPaidCertCard];
    [self buildVaultListCard];
    [self buildFreeAppleIdCard];
    [self reloadVaultUI];
}

- (void)buildPaidCertCard {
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
    hdr.text = @"Certificati Paid (KravaSign / MapleSign / Dev)";
    hdr.font = [UIFont systemFontOfSize:16 weight:UIFontWeightBold];
    hdr.textColor = [SidelioTheme textPrimary];
    [inner addArrangedSubview:hdr];

    UILabel *sub = [[UILabel alloc] init];
    sub.text = @"Importa un pacchetto .ZIP (KravaSign) oppure scegli separatamente .p12 e .mobileprovision / .mobilecert.";
    sub.font = [UIFont systemFontOfSize:12.5];
    sub.textColor = [SidelioTheme textSecondary];
    sub.numberOfLines = 0;
    [inner addArrangedSubview:sub];

    _p12PassField = [SidelioTheme makeTextFieldWithPlaceholder:@"Password del certificato .p12 (opzionale per ZIP)" secure:YES];
    [inner addArrangedSubview:_p12PassField];

    UIButton *zipBtn = [SidelioTheme makeAuroraButtonWithTitle:@"Auto-Import .ZIP (KravaSign / Cert Bundle)"];
    [zipBtn addTarget:self action:@selector(onImportZip) forControlEvents:UIControlEventTouchUpInside];
    [inner addArrangedSubview:zipBtn];

    UIStackView *row = [[UIStackView alloc] init];
    row.axis = UILayoutConstraintAxisHorizontal;
    row.distribution = UIStackViewDistributionFillEqually;
    row.spacing = 8;

    UIButton *p12Btn = [SidelioTheme makeGlassButtonWithTitle:@"Scegli .p12"];
    [p12Btn addTarget:self action:@selector(onPickP12) forControlEvents:UIControlEventTouchUpInside];
    UIButton *provBtn = [SidelioTheme makeGlassButtonWithTitle:@"Scegli .mobilecert"];
    [provBtn addTarget:self action:@selector(onPickProv) forControlEvents:UIControlEventTouchUpInside];
    [row addArrangedSubview:p12Btn];
    [row addArrangedSubview:provBtn];
    [inner addArrangedSubview:row];

    UIButton *saveBtn = [SidelioTheme makeGlassButtonWithTitle:@"Salva .p12 + .mobilecert nel Vault"];
    [saveBtn addTarget:self action:@selector(onSaveManualCert) forControlEvents:UIControlEventTouchUpInside];
    [inner addArrangedSubview:saveBtn];

    _statusLbl = [[UILabel alloc] init];
    _statusLbl.font = [UIFont systemFontOfSize:12.5];
    _statusLbl.textColor = [SidelioTheme cyan];
    _statusLbl.numberOfLines = 0;
    [inner addArrangedSubview:_statusLbl];

    [_stack addArrangedSubview:card];
}

- (void)buildVaultListCard {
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
    hdr.text = @"Certificati nel Vault";
    hdr.font = [UIFont systemFontOfSize:15 weight:UIFontWeightBold];
    hdr.textColor = [SidelioTheme textPrimary];
    [inner addArrangedSubview:hdr];

    _certsListStack = [[UIStackView alloc] init];
    _certsListStack.axis = UILayoutConstraintAxisVertical;
    _certsListStack.spacing = 10;
    [inner addArrangedSubview:_certsListStack];

    [_stack addArrangedSubview:card];
}

- (void)buildFreeAppleIdCard {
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
    hdr.text = @"Account Apple ID Gratuito (7 Giorni)";
    hdr.font = [UIFont systemFontOfSize:15 weight:UIFontWeightBold];
    hdr.textColor = [SidelioTheme textPrimary];
    [inner addArrangedSubview:hdr];

    _appleIdField = [SidelioTheme makeTextFieldWithPlaceholder:@"Apple ID (email@icloud.com)" secure:NO];
    _applePassField = [SidelioTheme makeTextFieldWithPlaceholder:@"Password Apple ID" secure:YES];
    _anisetteField = [SidelioTheme makeTextFieldWithPlaceholder:@"Server Anisette v3" secure:NO];
    _anisetteField.text = [NSString stringWithUTF8String:[SidelioBridge shared].engine.vault().anisette_server.c_str()];

    [inner addArrangedSubview:_appleIdField];
    [inner addArrangedSubview:_applePassField];
    [inner addArrangedSubview:_anisetteField];

    UIButton *saveAccBtn = [SidelioTheme makeGlassButtonWithTitle:@"Salva Credenziali & Anisette"];
    [saveAccBtn addTarget:self action:@selector(onSaveAppleId) forControlEvents:UIControlEventTouchUpInside];
    [inner addArrangedSubview:saveAccBtn];

    [_stack addArrangedSubview:card];
}

- (void)reloadVaultUI {
    for (UIView *v in _certsListStack.arrangedSubviews) {
        [_certsListStack removeArrangedSubview:v];
        [v removeFromSuperview];
    }
    const auto &certs = [SidelioBridge shared].engine.vault().certificates();
    if (certs.empty()) {
        UILabel *empty = [[UILabel alloc] init];
        empty.text = @"Nessun certificato importato.";
        empty.font = [UIFont systemFontOfSize:13];
        empty.textColor = [SidelioTheme textSecondary];
        [_certsListStack addArrangedSubview:empty];
        return;
    }
    for (size_t i = 0; i < certs.size(); ++i) {
        const auto &c = certs[i];
        UIView *rowCard = [SidelioTheme makeGlassCard];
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

        UILabel *t = [[UILabel alloc] init];
        t.text = [NSString stringWithUTF8String:c.label.c_str()];
        t.font = [UIFont systemFontOfSize:15 weight:UIFontWeightBold];
        t.textColor = [SidelioTheme textPrimary];
        [v addArrangedSubview:t];

        UILabel *m = [[UILabel alloc] init];
        m.text = [NSString stringWithFormat:@"Team: %s • %d giorni • OCSP: %s",
                  c.team_id.c_str(), c.days_remaining(),
                  c.ocsp_status == sidelio::OcspStatus::Good ? "VALIDO" :
                  (c.ocsp_status == sidelio::OcspStatus::Revoked ? "REVOCATO" : "Non verificato")];
        m.font = [UIFont systemFontOfSize:12];
        m.textColor = c.ocsp_status == sidelio::OcspStatus::Revoked ? [SidelioTheme rose] : [SidelioTheme cyan];
        [v addArrangedSubview:m];

        UIStackView *btns = [[UIStackView alloc] init];
        btns.axis = UILayoutConstraintAxisHorizontal;
        btns.spacing = 8;
        btns.distribution = UIStackViewDistributionFillEqually;

        UIButton *ocspBtn = [SidelioTheme makeGlassButtonWithTitle:@"Verifica OCSP"];
        ocspBtn.tag = (NSInteger)i;
        [ocspBtn addTarget:self action:@selector(onCheckOcsp:) forControlEvents:UIControlEventTouchUpInside];

        UIButton *delBtn = [SidelioTheme makeGlassButtonWithTitle:@"Elimina"];
        delBtn.tag = (NSInteger)i;
        [delBtn setTitleColor:[SidelioTheme rose] forState:UIControlStateNormal];
        [delBtn addTarget:self action:@selector(onDeleteCert:) forControlEvents:UIControlEventTouchUpInside];

        [btns addArrangedSubview:ocspBtn];
        [btns addArrangedSubview:delBtn];
        [v addArrangedSubview:btns];

        [_certsListStack addArrangedSubview:rowCard];
    }
}

- (void)presentFilePicker {
    UIDocumentPickerViewController *picker = [[UIDocumentPickerViewController alloc]
        initForOpeningContentTypes:@[UTTypeData, UTTypeItem]];
    picker.delegate = self;
    [self presentViewController:picker animated:YES completion:nil];
}

- (void)onImportZip { _pickMode = 0; [self presentFilePicker]; }
- (void)onPickP12   { _pickMode = 1; [self presentFilePicker]; }
- (void)onPickProv  { _pickMode = 2; [self presentFilePicker]; }

- (void)documentPicker:(UIDocumentPickerViewController *)controller didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls {
    NSURL *url = urls.firstObject;
    if (!url) return;
    NSString *localPath = [[SidelioBridge shared] importInboxFile:url];
    if (!localPath) return;

    if (_pickMode == 0) {
        sidelio::SigningCertificate out;
        std::string err;
        std::string pass = (_p12PassField.text ?: @"").UTF8String;
        if ([SidelioBridge shared].engine.vault().import_cert_zip_bundle([localPath UTF8String], pass, out, &err)) {
            _statusLbl.text = [NSString stringWithFormat:@"Importato %s (Team %s, %dg)!", out.label.c_str(), out.team_id.c_str(), out.days_remaining()];
            _statusLbl.textColor = [SidelioTheme emerald];
            [self reloadVaultUI];
        } else {
            _statusLbl.text = [NSString stringWithUTF8String:err.c_str()];
            _statusLbl.textColor = [SidelioTheme rose];
        }
    } else if (_pickMode == 1) {
        _pickedP12Path = localPath;
        _statusLbl.text = [NSString stringWithFormat:@".p12 selezionato: %@", localPath.lastPathComponent];
        _statusLbl.textColor = [SidelioTheme cyan];
    } else {
        _pickedProvPath = localPath;
        _statusLbl.text = [NSString stringWithFormat:@"Profilo selezionato: %@", localPath.lastPathComponent];
        _statusLbl.textColor = [SidelioTheme cyan];
    }
}

- (void)onSaveManualCert {
    if (!_pickedP12Path || !_pickedProvPath) {
        _statusLbl.text = @"Seleziona sia il file .p12 che il file .mobileprovision / .mobilecert!";
        _statusLbl.textColor = [SidelioTheme amber];
        return;
    }
    sidelio::SigningCertificate out;
    std::string err;
    std::string pass = (_p12PassField.text ?: @"").UTF8String;
    if ([SidelioBridge shared].engine.vault().import_certificate("", [_pickedP12Path UTF8String], pass, [_pickedProvPath UTF8String], out, &err)) {
        _statusLbl.text = [NSString stringWithFormat:@"Certificato salvato: %s (%dg)!", out.label.c_str(), out.days_remaining()];
        _statusLbl.textColor = [SidelioTheme emerald];
        [self reloadVaultUI];
    } else {
        _statusLbl.text = [NSString stringWithUTF8String:err.c_str()];
        _statusLbl.textColor = [SidelioTheme rose];
    }
}

- (void)onCheckOcsp:(UIButton *)sender {
    const auto &certs = [SidelioBridge shared].engine.vault().certificates();
    if (sender.tag < 0 || (size_t)sender.tag >= certs.size()) return;
    std::string cid = certs[sender.tag].id;
    _statusLbl.text = @"Verifica OCSP su server Apple in corso...";
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        auto st = [SidelioBridge shared].engine.vault().refresh_ocsp_status(cid);
        dispatch_async(dispatch_get_main_queue(), ^{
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
    [self reloadVaultUI];
}

- (void)onSaveAppleId {
    [SidelioBridge shared].pendingAppleId = _appleIdField.text;
    [SidelioBridge shared].pendingApplePassword = _applePassField.text;
    auto &vault = [SidelioBridge shared].engine.vault();
    if (_anisetteField.text.length > 0) vault.anisette_server = [_anisetteField.text UTF8String];
    if (_appleIdField.text.length > 0) {
        sidelio::AppleAccount acc;
        acc.apple_id = [_appleIdField.text UTF8String];
        acc.anisette_server = vault.anisette_server;
        vault.upsert_account(acc);
    }
    vault.save();
    _statusLbl.text = @"Credenziali Apple ID e Anisette v3 salvate!";
    _statusLbl.textColor = [SidelioTheme emerald];
}

@end
