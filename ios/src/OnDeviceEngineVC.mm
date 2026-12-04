#import "SidelioControllers.h"
#import "SidelioBridge.h"
#import "SidelioTheme.h"
#include "sidelio/lockdown.hpp"
#include "sidelio/ota_relay.hpp"

@implementation OnDeviceEngineVC {
    UIScrollView *_scroll;
    UIStackView *_stack;
    UITextField *_ksignServerField;
    UISwitch *_ksignLanSwitch;
    UILabel *_ksignStatusLbl;
    UITextField *_loopbackHostField;
    UILabel *_pairingStatusLbl;
    UITextField *_relayUrlField;
    UILabel *_relayStatusLbl;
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

    // Card 1: KSign / Feather Zero-Pairing Engine (DEFAULT & RECOMMENDED!)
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
        [v addArrangedSubview:[SidelioTheme makeSectionHeader:@"1. KSign Zero-Pair (Consigliato — No Pairing File!)"]];
        UILabel *d = [[UILabel alloc] init];
        d.text = @"Tecnologia KSign / Feather: server HTTP locale C++20 su 127.0.0.1 + manifest HTTPS (itms-services) + keep-alive silenzioso. Nessun pairing file, nessuna VPN, nessun profilo CA: IPA e .p12 restano 100% sul tuo iPhone!";
        d.font = [UIFont systemFontOfSize:12.5]; d.textColor = [SidelioTheme textSecondary]; d.numberOfLines = 0;

        _ksignServerField = [SidelioTheme makeTextFieldWithPlaceholder:@"https://api.palera.in/genPlist" secure:NO];
        _ksignServerField.keyboardType = UIKeyboardTypeURL;
        _ksignServerField.text = [NSString stringWithUTF8String:vault.ksign_plist_server.c_str()];

        UIStackView *lanRow = [[UIStackView alloc] init];
        lanRow.axis = UILayoutConstraintAxisHorizontal;
        lanRow.alignment = UIStackViewAlignmentCenter;
        UILabel *lanLbl = [[UILabel alloc] init];
        lanLbl.text = @"Usa IP Wi-Fi locale (en0) invece di 127.0.0.1";
        lanLbl.font = [UIFont systemFontOfSize:13];
        lanLbl.textColor = [SidelioTheme textPrimary];
        lanLbl.numberOfLines = 2;
        _ksignLanSwitch = [[UISwitch alloc] init];
        _ksignLanSwitch.on = vault.ksign_use_lan_ip;
        _ksignLanSwitch.onTintColor = [SidelioTheme accentSilver];
        _ksignLanSwitch.thumbTintColor = [SidelioTheme accentWhite];
        [lanRow addArrangedSubview:lanLbl];
        [lanRow addArrangedSubview:_ksignLanSwitch];

        _ksignStatusLbl = [[UILabel alloc] init];
        _ksignStatusLbl.font = [UIFont systemFontOfSize:12.5];
        _ksignStatusLbl.numberOfLines = 2;
        [self refreshKSignStatus];

        UIButton *startKSignBtn = [SidelioTheme makePrimaryButtonWithTitle:@"Salva & Avvia Server Locale KSign"];
        [startKSignBtn addTarget:self action:@selector(onSaveAndStartKSign) forControlEvents:UIControlEventTouchUpInside];

        [v addArrangedSubview:d];
        [v addArrangedSubview:_ksignServerField];
        [v addArrangedSubview:lanRow];
        [v addArrangedSubview:_ksignStatusLbl];
        [v addArrangedSubview:startKSignBtn];
        [_stack addArrangedSubview:card];
    }

    // Card 2: Loopback Lockdown VPN Engine (Optional — for Free 7-day Apple IDs with StosVPN)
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
        [v addArrangedSubview:[SidelioTheme makeSectionHeader:@"2. Loopback VPN (Opzionale — Apple ID 7g)"]];
        UILabel *d = [[UILabel alloc] init];
        d.text = @"Non serve con certificati Paid/KravaSign (usa KSign sopra!). Necessario solo per Apple ID gratuiti 7g via StosVPN + file .mobiledevicepairing (supporta plist XML, bplist e JSON Jitterbug/SideStore).";
        d.font = [UIFont systemFontOfSize:12.5]; d.textColor = [SidelioTheme textSecondary]; d.numberOfLines = 0;

        _loopbackHostField = [SidelioTheme makeTextFieldWithPlaceholder:@"10.7.0.1" secure:NO];
        _loopbackHostField.text = [NSString stringWithUTF8String:vault.loopback_host.c_str()];

        _pairingStatusLbl = [[UILabel alloc] init];
        _pairingStatusLbl.font = [UIFont systemFontOfSize:12.5];
        _pairingStatusLbl.text = vault.pairing_file_path.empty()
            ? @"Nessun file .mobiledevicepairing (non richiesto da KSign)"
            : [NSString stringWithFormat:@"Pairing: %@", [NSString stringWithUTF8String:vault.pairing_file_path.c_str()].lastPathComponent];
        _pairingStatusLbl.textColor = vault.pairing_file_path.empty() ? [SidelioTheme textSecondary] : [SidelioTheme emerald];
        _pairingStatusLbl.numberOfLines = 3;

        UIButton *importBtn = [SidelioTheme makeSecondaryButtonWithTitle:@"Importa .mobiledevicepairing"];
        [importBtn addTarget:self action:@selector(onImportPairing) forControlEvents:UIControlEventTouchUpInside];

        UIButton *testLoopBtn = [SidelioTheme makeSecondaryButtonWithTitle:@"Test Connessione Tunnel Loopback"];
        [testLoopBtn addTarget:self action:@selector(onTestLoopback) forControlEvents:UIControlEventTouchUpInside];

        [v addArrangedSubview:d];
        [v addArrangedSubview:_loopbackHostField]; [v addArrangedSubview:_pairingStatusLbl];
        [v addArrangedSubview:importBtn]; [v addArrangedSubview:testLoopBtn];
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

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    [self refreshKSignStatus];
}

- (void)refreshKSignStatus {
    auto &relay = [SidelioBridge shared].engine.local_relay();
    if (relay.is_running() && !relay.config().use_https) {
        _ksignStatusLbl.text = [NSString stringWithFormat:@"Stato: ATTIVO su %s (Zero-Pair pronto!)", relay.base_url().c_str()];
        _ksignStatusLbl.textColor = [SidelioTheme emerald];
    } else {
        _ksignStatusLbl.text = @"Stato: Pronto (si avvia automaticamente alla firma — nessun pairing richiesto)";
        _ksignStatusLbl.textColor = [SidelioTheme textSecondary];
    }
}

- (void)onSaveAndStartKSign {
    [self.view endEditing:YES];
    auto &eng = [SidelioBridge shared].engine;
    auto &vault = eng.vault();
    NSString *srvTxt = [_ksignServerField.text stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    vault.ksign_plist_server = (srvTxt.length > 0) ? [srvTxt UTF8String] : "https://api.palera.in/genPlist";
    vault.ksign_use_lan_ip = _ksignLanSwitch.on;
    vault.save();
    [SidelioBridge shared].onDeviceEngineMode = 0;

    sidelio::RelayServerConfig cfg;
    cfg.bind_address = vault.ksign_use_lan_ip ? "0.0.0.0" : "127.0.0.1";
    cfg.public_host = vault.ksign_use_lan_ip ? sidelio::OtaRelayServer::detect_local_lan_ip() : "127.0.0.1";
    cfg.port = 8088;
    cfg.use_https = false;
    cfg.storage_dir = vault.data_dir() + "/local_ota";

    std::string err;
    if (eng.local_relay().start(cfg, nullptr, &err)) {
        [SidelioTheme hapticSuccess];
        [self refreshKSignStatus];
    } else {
        [SidelioTheme hapticError];
        _ksignStatusLbl.text = [NSString stringWithFormat:@"Errore avvio server locale: %s", err.c_str()];
        _ksignStatusLbl.textColor = [SidelioTheme rose];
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
    std::string parseErr;
    auto parsed = sidelio::PairRecord::load_file([localPath UTF8String], &parseErr);
    if (!parsed) {
        [SidelioTheme hapticError];
        _pairingStatusLbl.text = [NSString stringWithFormat:@"File pairing non valido: %s", parseErr.c_str()];
        _pairingStatusLbl.textColor = [SidelioTheme rose];
        return;
    }
    auto &vault = [SidelioBridge shared].engine.vault();
    vault.pairing_file_path = [localPath UTF8String];
    if (_loopbackHostField.text.length > 0) vault.loopback_host = [_loopbackHostField.text UTF8String];
    vault.save();
    [SidelioTheme hapticSuccess];
    _pairingStatusLbl.text = [NSString stringWithFormat:@"Pairing valido: %@ (HostID: %s)",
                              localPath.lastPathComponent, parsed->host_id.c_str()];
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
