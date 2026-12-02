#import "SidelioControllers.h"
#import "SidelioBridge.h"
#import "SidelioTheme.h"
#include "sidelio/lockdown.hpp"
#include "sidelio/ota_relay.hpp"

@implementation OnDeviceEngineVC {
    UIScrollView *_scroll;
    UIStackView *_stack;
    UITextField *_loopbackHostField;
    UILabel *_pairingStatusLbl;
    UITextField *_relayUrlField;
    UILabel *_relayStatusLbl;
    UILabel *_ghostStatusLbl;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"On-Device";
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

    auto &vault = [SidelioBridge shared].engine.vault();

    // Card 1: Loopback Lockdown VPN Engine
    {
        UIView *card = [SidelioTheme makeCard];
        UIStackView *v = [[UIStackView alloc] init];
        v.axis = UILayoutConstraintAxisVertical; v.spacing = 10; v.translatesAutoresizingMaskIntoConstraints = NO;
        [card addSubview:v];
        [NSLayoutConstraint activateConstraints:@[
            [v.topAnchor constraintEqualToAnchor:card.topAnchor constant:16],
            [v.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-16],
            [v.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16],
            [v.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],
        ]];
        [v addArrangedSubview:[SidelioTheme makeSectionHeader:@"1. Loopback Lockdown VPN (Gratis & Paid)"]];
        UILabel *d = [[UILabel alloc] init];
        d.text = @"Comunica con il lockdownd interno dell'iPhone (10.7.0.1:62078) via tunnel loopback (StosVPN / WireGuard) usando il file .mobiledevicepairing.";
        d.font = [UIFont systemFontOfSize:12.5]; d.textColor = [SidelioTheme textSecondary]; d.numberOfLines = 0;

        _loopbackHostField = [SidelioTheme makeTextFieldWithPlaceholder:@"10.7.0.1" secure:NO];
        _loopbackHostField.text = [NSString stringWithUTF8String:vault.loopback_host.c_str()];

        _pairingStatusLbl = [[UILabel alloc] init];
        _pairingStatusLbl.font = [UIFont systemFontOfSize:12.5];
        _pairingStatusLbl.text = vault.pairing_file_path.empty()
            ? @"Nessun file .mobiledevicepairing importato"
            : [NSString stringWithFormat:@"Pairing: %@", [NSString stringWithUTF8String:vault.pairing_file_path.c_str()].lastPathComponent];
        _pairingStatusLbl.textColor = vault.pairing_file_path.empty() ? [SidelioTheme amber] : [SidelioTheme emerald];
        _pairingStatusLbl.numberOfLines = 2;

        UIButton *importBtn = [SidelioTheme makePrimaryButtonWithTitle:@"Importa .mobiledevicepairing"];
        [importBtn addTarget:self action:@selector(onImportPairing) forControlEvents:UIControlEventTouchUpInside];

        UIButton *testLoopBtn = [SidelioTheme makeSecondaryButtonWithTitle:@"Test Connessione Tunnel Loopback"];
        [testLoopBtn addTarget:self action:@selector(onTestLoopback) forControlEvents:UIControlEventTouchUpInside];

        [v addArrangedSubview:d];
        [v addArrangedSubview:_loopbackHostField]; [v addArrangedSubview:_pairingStatusLbl];
        [v addArrangedSubview:importBtn]; [v addArrangedSubview:testLoopBtn];
        [_stack addArrangedSubview:card];
    }

    // Card 2: Local HTTPS Ghost-Server
    {
        UIView *card = [SidelioTheme makeCard];
        UIStackView *v = [[UIStackView alloc] init];
        v.axis = UILayoutConstraintAxisVertical; v.spacing = 10; v.translatesAutoresizingMaskIntoConstraints = NO;
        [card addSubview:v];
        [NSLayoutConstraint activateConstraints:@[
            [v.topAnchor constraintEqualToAnchor:card.topAnchor constant:16],
            [v.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-16],
            [v.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16],
            [v.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],
        ]];
        [v addArrangedSubview:[SidelioTheme makeSectionHeader:@"2. Local HTTPS Ghost-Server (itms-services)"]];
        UILabel *d = [[UILabel alloc] init];
        d.text = @"Server HTTPS C++20 locale su 127.0.0.1:8443. Firma on-device con certificato Paid (KravaSign) senza mai esporre la chiave .p12.";
        d.font = [UIFont systemFontOfSize:12.5]; d.textColor = [SidelioTheme textSecondary]; d.numberOfLines = 0;

        _ghostStatusLbl = [[UILabel alloc] init];
        _ghostStatusLbl.font = [UIFont systemFontOfSize:12];
        _ghostStatusLbl.text = [SidelioBridge shared].engine.local_relay().is_running()
            ? @"Stato: ATTIVO su https://127.0.0.1:8443"
            : @"Stato: Pronto (si avvia automaticamente alla firma)";
        _ghostStatusLbl.textColor = [SidelioTheme textSecondary];

        UIButton *caBtn = [SidelioTheme makeSecondaryButtonWithTitle:@"Avvia Server & Scarica Profilo CA Locale"];
        [caBtn addTarget:self action:@selector(onStartGhostServer) forControlEvents:UIControlEventTouchUpInside];

        [v addArrangedSubview:d]; [v addArrangedSubview:_ghostStatusLbl]; [v addArrangedSubview:caBtn];
        [_stack addArrangedSubview:card];
    }

    // Card 3: Zero-Trust Sidelio Relay Server
    {
        UIView *card = [SidelioTheme makeCard];
        UIStackView *v = [[UIStackView alloc] init];
        v.axis = UILayoutConstraintAxisVertical; v.spacing = 10; v.translatesAutoresizingMaskIntoConstraints = NO;
        [card addSubview:v];
        [NSLayoutConstraint activateConstraints:@[
            [v.topAnchor constraintEqualToAnchor:card.topAnchor constant:16],
            [v.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-16],
            [v.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16],
            [v.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],
        ]];
        [v addArrangedSubview:[SidelioTheme makeSectionHeader:@"3. Sidelio Zero-Trust Relay Server"]];
        UILabel *d = [[UILabel alloc] init];
        d.text = @"Connettiti a sidelio-server su PC, Mac o VPS HTTPS per link OTA effimeri itms-services:// e proxy Anisette v3.";
        d.font = [UIFont systemFontOfSize:12.5]; d.textColor = [SidelioTheme textSecondary]; d.numberOfLines = 0;

        _relayUrlField = [SidelioTheme makeTextFieldWithPlaceholder:@"https://relay.tuodominio.com" secure:NO];
        _relayUrlField.text = [NSString stringWithUTF8String:vault.relay_server_url.c_str()];

        _relayStatusLbl = [[UILabel alloc] init];
        _relayStatusLbl.font = [UIFont systemFontOfSize:12.5];
        _relayStatusLbl.textColor = [SidelioTheme textSecondary];

        UIButton *pingBtn = [SidelioTheme makeSecondaryButtonWithTitle:@"Salva & Verifica Connessione Relay"];
        [pingBtn addTarget:self action:@selector(onSaveAndPingRelay) forControlEvents:UIControlEventTouchUpInside];

        [v addArrangedSubview:d];
        [v addArrangedSubview:_relayUrlField]; [v addArrangedSubview:_relayStatusLbl];
        [v addArrangedSubview:pingBtn];
        [_stack addArrangedSubview:card];
    }
}

- (void)onImportPairing {
    [SidelioTheme hapticLight];
    UIDocumentPickerViewController *picker = [SidelioBridge makeFilePickerWithDelegate:self];
    [self presentViewController:picker animated:YES completion:nil];
}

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
        _pairingStatusLbl.text = importErr ?: @"Errore lettura pairing file";
        _pairingStatusLbl.textColor = [SidelioTheme rose];
        return;
    }
    auto &vault = [SidelioBridge shared].engine.vault();
    vault.pairing_file_path = [localPath UTF8String];
    if (_loopbackHostField.text.length > 0) vault.loopback_host = [_loopbackHostField.text UTF8String];
    vault.save();
    [SidelioTheme hapticSuccess];
    _pairingStatusLbl.text = [NSString stringWithFormat:@"Pairing importato: %@", localPath.lastPathComponent];
    _pairingStatusLbl.textColor = [SidelioTheme emerald];
}

- (void)onTestLoopback {
    [self.view endEditing:YES];
    auto &vault = [SidelioBridge shared].engine.vault();
    if (_loopbackHostField.text.length > 0) {
        vault.loopback_host = [_loopbackHostField.text UTF8String];
        vault.save();
    }
    std::string host = vault.loopback_host;
    std::string pfile = vault.pairing_file_path;
    _pairingStatusLbl.text = @"Connessione al tunnel Loopback in corso...";
    _pairingStatusLbl.textColor = [SidelioTheme textSecondary];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        std::string err;
        auto pair = sidelio::PairRecord::load_file(pfile, &err);
        bool ok = false;
        sidelio::DeviceInfo info;
        if (pair) {
            sidelio::LockdownClient ld;
            if (ld.connect_network(host, *pair, 62078, &err) && ld.start_session(&err)) {
                ld.query_device_info(info, nullptr);
                ok = true;
            }
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            if (ok) {
                [SidelioTheme hapticSuccess];
                self->_pairingStatusLbl.text = [NSString stringWithFormat:@"CONNESSO: %s (iOS %s)!", info.name.c_str(), info.ios_version.c_str()];
                self->_pairingStatusLbl.textColor = [SidelioTheme emerald];
            } else {
                [SidelioTheme hapticError];
                self->_pairingStatusLbl.text = [NSString stringWithFormat:@"Tunnel non raggiungibile: %s", err.c_str()];
                self->_pairingStatusLbl.textColor = [SidelioTheme rose];
            }
        });
    });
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
    _ghostStatusLbl.text = @"Stato: ATTIVO su https://127.0.0.1:8443";
    _ghostStatusLbl.textColor = [SidelioTheme emerald];
    NSURL *caUrl = [NSURL URLWithString:@"https://127.0.0.1:8443/ca.crt"];
    if (caUrl) [[UIApplication sharedApplication] openURL:caUrl options:@{} completionHandler:nil];
}

- (void)onSaveAndPingRelay {
    [self.view endEditing:YES];
    auto &vault = [SidelioBridge shared].engine.vault();
    vault.relay_server_url = (_relayUrlField.text ?: @"").UTF8String;
    if (_loopbackHostField.text.length > 0) vault.loopback_host = [_loopbackHostField.text UTF8String];
    vault.save();
    std::string url = vault.relay_server_url;
    _relayStatusLbl.text = @"Ping in corso...";
    _relayStatusLbl.textColor = [SidelioTheme textSecondary];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        std::string info;
        bool ok = sidelio::OtaRelayServer::ping_relay(url, info);
        dispatch_async(dispatch_get_main_queue(), ^{
            if (ok) [SidelioTheme hapticSuccess]; else [SidelioTheme hapticError];
            self->_relayStatusLbl.text = [NSString stringWithFormat:@"%@: %s", ok ? @"ONLINE" : @"OFFLINE", info.c_str()];
            self->_relayStatusLbl.textColor = ok ? [SidelioTheme emerald] : [SidelioTheme rose];
        });
    });
}

@end
