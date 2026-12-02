#import "SidelioControllers.h"
#import "SidelioBridge.h"
#import "SidelioTheme.h"
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#include "sidelio/ota_relay.hpp"

@implementation OnDeviceEngineVC {
    UIScrollView *_scroll;
    UIStackView *_stack;
    UITextField *_loopbackHostField;
    UILabel *_pairingStatusLbl;
    UITextField *_relayUrlField;
    UILabel *_relayStatusLbl;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"Motore On-Device";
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

    auto &vault = [SidelioBridge shared].engine.vault();

    // Card 1: Loopback Lockdown VPN Engine
    {
        UIView *card = [SidelioTheme makeGlassCard];
        UIStackView *v = [[UIStackView alloc] init];
        v.axis = UILayoutConstraintAxisVertical; v.spacing = 10; v.translatesAutoresizingMaskIntoConstraints = NO;
        [card addSubview:v];
        [NSLayoutConstraint activateConstraints:@[
            [v.topAnchor constraintEqualToAnchor:card.topAnchor constant:16],
            [v.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-16],
            [v.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16],
            [v.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],
        ]];
        UILabel *h = [[UILabel alloc] init];
        h.text = @"Engine 1: Loopback Lockdown VPN (Gratis & Paid)";
        h.font = [UIFont systemFontOfSize:15 weight:UIFontWeightBold];
        h.textColor = [SidelioTheme textPrimary];
        UILabel *d = [[UILabel alloc] init];
        d.text = @"Sidelio parla direttamente con il lockdownd interno dell'iPhone (10.7.0.1:62078) via tunnel loopback (StosVPN / WireGuard) usando il file .mobiledevicepairing esportato da Sidelio Desktop.";
        d.font = [UIFont systemFontOfSize:12.5]; d.textColor = [SidelioTheme textSecondary]; d.numberOfLines = 0;

        _loopbackHostField = [SidelioTheme makeTextFieldWithPlaceholder:@"10.7.0.1" secure:NO];
        _loopbackHostField.text = [NSString stringWithUTF8String:vault.loopback_host.c_str()];

        _pairingStatusLbl = [[UILabel alloc] init];
        _pairingStatusLbl.font = [UIFont systemFontOfSize:12.5];
        _pairingStatusLbl.text = vault.pairing_file_path.empty()
            ? @"Nessun file .mobiledevicepairing importato"
            : [NSString stringWithFormat:@"Pairing attivo: %s", vault.pairing_file_path.c_str()];
        _pairingStatusLbl.textColor = vault.pairing_file_path.empty() ? [SidelioTheme amber] : [SidelioTheme emerald];
        _pairingStatusLbl.numberOfLines = 2;

        UIButton *importBtn = [SidelioTheme makeAuroraButtonWithTitle:@"Importa .mobiledevicepairing"];
        [importBtn addTarget:self action:@selector(onImportPairing) forControlEvents:UIControlEventTouchUpInside];

        [v addArrangedSubview:h]; [v addArrangedSubview:d];
        [v addArrangedSubview:_loopbackHostField]; [v addArrangedSubview:_pairingStatusLbl];
        [v addArrangedSubview:importBtn];
        [_stack addArrangedSubview:card];
    }

    // Card 2: Local HTTPS Ghost-Server
    {
        UIView *card = [SidelioTheme makeGlassCard];
        UIStackView *v = [[UIStackView alloc] init];
        v.axis = UILayoutConstraintAxisVertical; v.spacing = 10; v.translatesAutoresizingMaskIntoConstraints = NO;
        [card addSubview:v];
        [NSLayoutConstraint activateConstraints:@[
            [v.topAnchor constraintEqualToAnchor:card.topAnchor constant:16],
            [v.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-16],
            [v.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16],
            [v.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],
        ]];
        UILabel *h = [[UILabel alloc] init];
        h.text = @"Engine 2: Local HTTPS Ghost-Server (itms-services)";
        h.font = [UIFont systemFontOfSize:15 weight:UIFontWeightBold];
        h.textColor = [SidelioTheme textPrimary];
        UILabel *d = [[UILabel alloc] init];
        d.text = @"Server HTTPS C++20 integrato in Sidelio iOS su 127.0.0.1:8443. Firma sul dispositivo con certificato Paid (KravaSign) e avvia l'installazione OTA nativa di iOS.";
        d.font = [UIFont systemFontOfSize:12.5]; d.textColor = [SidelioTheme textSecondary]; d.numberOfLines = 0;

        UIButton *caBtn = [SidelioTheme makeGlassButtonWithTitle:@"Avvia Ghost-Server & Installa CA Locale"];
        [caBtn addTarget:self action:@selector(onStartGhostServer) forControlEvents:UIControlEventTouchUpInside];

        [v addArrangedSubview:h]; [v addArrangedSubview:d]; [v addArrangedSubview:caBtn];
        [_stack addArrangedSubview:card];
    }

    // Card 3: Zero-Trust Sidelio Relay Server
    {
        UIView *card = [SidelioTheme makeGlassCard];
        UIStackView *v = [[UIStackView alloc] init];
        v.axis = UILayoutConstraintAxisVertical; v.spacing = 10; v.translatesAutoresizingMaskIntoConstraints = NO;
        [card addSubview:v];
        [NSLayoutConstraint activateConstraints:@[
            [v.topAnchor constraintEqualToAnchor:card.topAnchor constant:16],
            [v.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-16],
            [v.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16],
            [v.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],
        ]];
        UILabel *h = [[UILabel alloc] init];
        h.text = @"Engine 3: Sidelio Zero-Trust Relay Server";
        h.font = [UIFont systemFontOfSize:15 weight:UIFontWeightBold];
        h.textColor = [SidelioTheme textPrimary];
        UILabel *d = [[UILabel alloc] init];
        d.text = @"Connettiti a sidelio-server (su PC, Mac o VPS HTTPS): l'iPhone firma l'IPA localmente (il .p12 non lascia mai il telefono) e il Relay ospita solo il link OTA effimero itms-services://.";
        d.font = [UIFont systemFontOfSize:12.5]; d.textColor = [SidelioTheme textSecondary]; d.numberOfLines = 0;

        _relayUrlField = [SidelioTheme makeTextFieldWithPlaceholder:@"https://relay.tuodominio.com" secure:NO];
        _relayUrlField.text = [NSString stringWithUTF8String:vault.relay_server_url.c_str()];

        _relayStatusLbl = [[UILabel alloc] init];
        _relayStatusLbl.font = [UIFont systemFontOfSize:12.5];
        _relayStatusLbl.textColor = [SidelioTheme cyan];

        UIButton *pingBtn = [SidelioTheme makeGlassButtonWithTitle:@"Salva & Verifica Connessione Relay"];
        [pingBtn addTarget:self action:@selector(onSaveAndPingRelay) forControlEvents:UIControlEventTouchUpInside];

        [v addArrangedSubview:h]; [v addArrangedSubview:d];
        [v addArrangedSubview:_relayUrlField]; [v addArrangedSubview:_relayStatusLbl];
        [v addArrangedSubview:pingBtn];
        [_stack addArrangedSubview:card];
    }
}

- (void)onImportPairing {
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
    auto &vault = [SidelioBridge shared].engine.vault();
    vault.pairing_file_path = [localPath UTF8String];
    if (_loopbackHostField.text.length > 0) vault.loopback_host = [_loopbackHostField.text UTF8String];
    vault.save();
    _pairingStatusLbl.text = [NSString stringWithFormat:@"Pairing importato: %@", localPath.lastPathComponent];
    _pairingStatusLbl.textColor = [SidelioTheme emerald];
}

- (void)onStartGhostServer {
    auto &eng = [SidelioBridge shared].engine;
    if (!eng.local_relay().is_running()) {
        sidelio::RelayServerConfig cfg;
        cfg.bind_address = "127.0.0.1";
        cfg.port = 8443;
        cfg.use_https = true;
        eng.local_relay().start(cfg);
    }
    NSURL *caUrl = [NSURL URLWithString:@"https://127.0.0.1:8443/ca.crt"];
    if (caUrl) [[UIApplication sharedApplication] openURL:caUrl options:@{} completionHandler:nil];
}

- (void)onSaveAndPingRelay {
    auto &vault = [SidelioBridge shared].engine.vault();
    vault.relay_server_url = (_relayUrlField.text ?: @"").UTF8String;
    if (_loopbackHostField.text.length > 0) vault.loopback_host = [_loopbackHostField.text UTF8String];
    vault.save();
    std::string url = vault.relay_server_url;
    _relayStatusLbl.text = @"Ping in corso...";
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        std::string info;
        bool ok = sidelio::OtaRelayServer::ping_relay(url, info);
        dispatch_async(dispatch_get_main_queue(), ^{
            self->_relayStatusLbl.text = [NSString stringWithFormat:@"%@: %s", ok ? @"ONLINE" : @"OFFLINE", info.c_str()];
            self->_relayStatusLbl.textColor = ok ? [SidelioTheme emerald] : [SidelioTheme rose];
        });
    });
}

@end
