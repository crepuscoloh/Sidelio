#import "SidelioControllers.h"
#import "SidelioBridge.h"
#import "SidelioTheme.h"
#include "sidelio/repo_store.hpp"

@implementation SourcesVC {
    UIScrollView *_scroll;
    UIStackView *_stack;
    UIStackView *_appsStack;
    UITextField *_repoField;
    UILabel *_statusLbl;
    std::vector<sidelio::RepoAppEntry> _entries;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"Store & Repo";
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

    UIView *top = [SidelioTheme makeGlassCard];
    UIStackView *v = [[UIStackView alloc] init];
    v.axis = UILayoutConstraintAxisVertical; v.spacing = 10; v.translatesAutoresizingMaskIntoConstraints = NO;
    [top addSubview:v];
    [NSLayoutConstraint activateConstraints:@[
        [v.topAnchor constraintEqualToAnchor:top.topAnchor constant:16],
        [v.bottomAnchor constraintEqualToAnchor:top.bottomAnchor constant:-16],
        [v.leadingAnchor constraintEqualToAnchor:top.leadingAnchor constant:16],
        [v.trailingAnchor constraintEqualToAnchor:top.trailingAnchor constant:-16],
    ]];

    _repoField = [SidelioTheme makeTextFieldWithPlaceholder:@"Aggiungi URL Repo AltStore / SideStore JSON" secure:NO];
    UIButton *syncBtn = [SidelioTheme makeAuroraButtonWithTitle:@"Sincronizza Repository IPA"];
    [syncBtn addTarget:self action:@selector(onSync) forControlEvents:UIControlEventTouchUpInside];
    _statusLbl = [[UILabel alloc] init];
    _statusLbl.font = [UIFont systemFontOfSize:12.5];
    _statusLbl.textColor = [SidelioTheme cyan];

    [v addArrangedSubview:_repoField];
    [v addArrangedSubview:syncBtn];
    [v addArrangedSubview:_statusLbl];
    [_stack addArrangedSubview:top];

    _appsStack = [[UIStackView alloc] init];
    _appsStack.axis = UILayoutConstraintAxisVertical;
    _appsStack.spacing = 10;
    [_stack addArrangedSubview:_appsStack];
}

- (void)onSync {
    auto &vault = [SidelioBridge shared].engine.vault();
    if (_repoField.text.length > 0) {
        vault.add_repo_url([_repoField.text UTF8String]);
        _repoField.text = @"";
    }
    auto urls = vault.repo_urls();
    _statusLbl.text = @"Sincronizzazione fonti...";
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        std::vector<sidelio::RepoAppEntry> all;
        for (const auto &u : urls) {
            sidelio::RepoSource src;
            if (sidelio::RepoStore::fetch_source(u, src, nullptr)) {
                for (auto &a : src.apps) all.push_back(std::move(a));
            }
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            self->_entries = std::move(all);
            self->_statusLbl.text = [NSString stringWithFormat:@"Trovate %zu app nei repository!", self->_entries.size()];
            [self rebuildApps];
        });
    });
}

- (void)rebuildApps {
    for (UIView *v in _appsStack.arrangedSubviews) {
        [_appsStack removeArrangedSubview:v];
        [v removeFromSuperview];
    }
    size_t limit = std::min<size_t>(_entries.size(), 40);
    for (size_t i = 0; i < limit; ++i) {
        const auto &app = _entries[i];
        UIView *card = [SidelioTheme makeGlassCard];
        UIStackView *v = [[UIStackView alloc] init];
        v.axis = UILayoutConstraintAxisVertical; v.spacing = 6; v.translatesAutoresizingMaskIntoConstraints = NO;
        [card addSubview:v];
        [NSLayoutConstraint activateConstraints:@[
            [v.topAnchor constraintEqualToAnchor:card.topAnchor constant:12],
            [v.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-12],
            [v.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:12],
            [v.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-12],
        ]];
        UILabel *t = [[UILabel alloc] init];
        t.text = [NSString stringWithFormat:@"%s (v%s)", app.name.c_str(), app.version.c_str()];
        t.font = [UIFont systemFontOfSize:15 weight:UIFontWeightBold];
        t.textColor = [SidelioTheme textPrimary];
        UILabel *d = [[UILabel alloc] init];
        d.text = [NSString stringWithUTF8String:app.developer.c_str()];
        d.font = [UIFont systemFontOfSize:12];
        d.textColor = [SidelioTheme textSecondary];
        UIButton *dl = [SidelioTheme makeGlassButtonWithTitle:@"Scarica & Apri in Studio"];
        dl.tag = (NSInteger)i;
        [dl addTarget:self action:@selector(onDownloadApp:) forControlEvents:UIControlEventTouchUpInside];

        [v addArrangedSubview:t]; [v addArrangedSubview:d]; [v addArrangedSubview:dl];
        [_appsStack addArrangedSubview:card];
    }
}

- (void)onDownloadApp:(UIButton *)sender {
    if (sender.tag < 0 || (size_t)sender.tag >= _entries.size()) return;
    auto app = _entries[sender.tag];
    NSString *dest = [[[SidelioBridge shared] documentsDir]
        stringByAppendingPathComponent:[NSString stringWithFormat:@"%s.ipa", app.bundle_id.c_str()]];
    _statusLbl.text = [NSString stringWithFormat:@"Download di %s...", app.name.c_str()];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        std::string err;
        bool ok = sidelio::RepoStore::download_file(app.download_url, [dest UTF8String], nullptr, &err);
        dispatch_async(dispatch_get_main_queue(), ^{
            if (ok) {
                [SidelioBridge shared].activeIpaPath = dest;
                self->_statusLbl.text = [NSString stringWithFormat:@"Scaricata %s! Vai in Studio.", app.name.c_str()];
                self.tabBarController.selectedIndex = 0;
            } else {
                self->_statusLbl.text = [NSString stringWithUTF8String:err.c_str()];
            }
        });
    });
}

@end
