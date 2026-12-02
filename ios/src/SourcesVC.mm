#import "SidelioControllers.h"
#import "SidelioBridge.h"
#import "SidelioTheme.h"
#include "sidelio/repo_store.hpp"

@implementation SourcesVC {
    UIScrollView *_scroll;
    UIStackView *_stack;
    UIStackView *_appsStack;
    UITextField *_repoField;
    UITextField *_searchField;
    UIProgressView *_dlProgress;
    UILabel *_statusLbl;
    std::vector<sidelio::RepoAppEntry> _entries;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"Store & Repo";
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

    UIView *top = [SidelioTheme makeCard];
    UIStackView *v = [[UIStackView alloc] init];
    v.axis = UILayoutConstraintAxisVertical; v.spacing = 10; v.translatesAutoresizingMaskIntoConstraints = NO;
    [top addSubview:v];
    [NSLayoutConstraint activateConstraints:@[
        [v.topAnchor constraintEqualToAnchor:top.topAnchor constant:16],
        [v.bottomAnchor constraintEqualToAnchor:top.bottomAnchor constant:-16],
        [v.leadingAnchor constraintEqualToAnchor:top.leadingAnchor constant:16],
        [v.trailingAnchor constraintEqualToAnchor:top.trailingAnchor constant:-16],
    ]];

    _repoField = [SidelioTheme makeTextFieldWithPlaceholder:@"URL Repo AltStore / SideStore JSON..." secure:NO];
    UIButton *syncBtn = [SidelioTheme makePrimaryButtonWithTitle:@"Sincronizza Repository IPA"];
    [syncBtn addTarget:self action:@selector(onSync) forControlEvents:UIControlEventTouchUpInside];

    _searchField = [SidelioTheme makeTextFieldWithPlaceholder:@"Cerca app nei repository..." secure:NO];
    [_searchField addTarget:self action:@selector(rebuildApps) forControlEvents:UIControlEventEditingChanged];

    _dlProgress = [[UIProgressView alloc] initWithProgressViewStyle:UIProgressViewStyleDefault];
    _dlProgress.progressTintColor = [SidelioTheme accentWhite];
    _dlProgress.trackTintColor = [SidelioTheme cardBorder];
    _dlProgress.hidden = YES;

    _statusLbl = [[UILabel alloc] init];
    _statusLbl.font = [UIFont systemFontOfSize:12.5];
    _statusLbl.textColor = [SidelioTheme textSecondary];
    _statusLbl.text = @"Premi Sincronizza per caricare le fonti AltStore / SideStore.";
    _statusLbl.numberOfLines = 0;

    [v addArrangedSubview:_repoField];
    [v addArrangedSubview:syncBtn];
    [v addArrangedSubview:_searchField];
    [v addArrangedSubview:_dlProgress];
    [v addArrangedSubview:_statusLbl];
    [_stack addArrangedSubview:top];

    _appsStack = [[UIStackView alloc] init];
    _appsStack.axis = UILayoutConstraintAxisVertical;
    _appsStack.spacing = 10;
    [_stack addArrangedSubview:_appsStack];
}

- (void)onSync {
    [self.view endEditing:YES];
    [SidelioTheme hapticLight];
    auto &vault = [SidelioBridge shared].engine.vault();
    if (_repoField.text.length > 0) {
        vault.add_repo_url([_repoField.text UTF8String]);
        _repoField.text = @"";
    }
    auto urls = vault.repo_urls();
    _statusLbl.text = @"Sincronizzazione fonti...";
    _statusLbl.textColor = [SidelioTheme textSecondary];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        std::vector<sidelio::RepoAppEntry> all;
        for (const auto &u : urls) {
            sidelio::RepoSource src;
            if (sidelio::RepoStore::fetch_source(u, src, nullptr)) {
                for (auto &a : src.apps) all.push_back(std::move(a));
            }
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            self->_entries = all;
            [SidelioTheme hapticSuccess];
            self->_statusLbl.text = [NSString stringWithFormat:@"Trovate %zu app nei repository!", self->_entries.size()];
            self->_statusLbl.textColor = [SidelioTheme emerald];
            [self rebuildApps];
        });
    });
}

- (void)rebuildApps {
    for (UIView *v in _appsStack.arrangedSubviews) {
        [_appsStack removeArrangedSubview:v];
        [v removeFromSuperview];
    }
    NSString *query = [_searchField.text lowercaseString];
    size_t shown = 0;
    for (size_t i = 0; i < _entries.size() && shown < 50; ++i) {
        const auto &app = _entries[i];
        NSString *name = [NSString stringWithUTF8String:app.name.c_str()];
        NSString *dev = [NSString stringWithUTF8String:app.developer.c_str()];
        if (query.length > 0 &&
            [name.lowercaseString rangeOfString:query].location == NSNotFound &&
            [dev.lowercaseString rangeOfString:query].location == NSNotFound) {
            continue;
        }
        ++shown;
        UIView *card = [SidelioTheme makeCard];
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
        t.text = [NSString stringWithFormat:@"%@  •  v%s", name, app.version.c_str()];
        t.font = [UIFont systemFontOfSize:15 weight:UIFontWeightBold];
        t.textColor = [SidelioTheme textPrimary];
        UILabel *d = [[UILabel alloc] init];
        d.text = [NSString stringWithFormat:@"%@  •  %.1f MB", dev, (double)app.size_bytes / (1024.0 * 1024.0)];
        d.font = [UIFont systemFontOfSize:12];
        d.textColor = [SidelioTheme textSecondary];
        UIButton *dl = [SidelioTheme makeSecondaryButtonWithTitle:@"Scarica & Apri in Studio"];
        dl.tag = (NSInteger)i;
        [dl addTarget:self action:@selector(onDownloadApp:) forControlEvents:UIControlEventTouchUpInside];

        [v addArrangedSubview:t]; [v addArrangedSubview:d]; [v addArrangedSubview:dl];
        [_appsStack addArrangedSubview:card];
    }
}

- (void)onDownloadApp:(UIButton *)sender {
    if (sender.tag < 0 || (size_t)sender.tag >= _entries.size()) return;
    auto app = _entries[sender.tag];
    NSString *dest = [[[SidelioBridge shared] importedDir]
        stringByAppendingPathComponent:[NSString stringWithFormat:@"%s.ipa", app.bundle_id.c_str()]];
    _statusLbl.text = [NSString stringWithFormat:@"Download di %s...", app.name.c_str()];
    _statusLbl.textColor = [SidelioTheme textSecondary];
    _dlProgress.hidden = NO;
    _dlProgress.progress = 0.05f;
    [SidelioTheme hapticLight];

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        std::string err;
        bool ok = sidelio::RepoStore::download_file(
            app.download_url, [dest UTF8String],
            [self](float p, const std::string &st) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    self->_dlProgress.progress = p;
                    self->_statusLbl.text = [NSString stringWithUTF8String:st.c_str()];
                });
            }, &err);
        dispatch_async(dispatch_get_main_queue(), ^{
            self->_dlProgress.hidden = YES;
            if (ok) {
                [SidelioTheme hapticSuccess];
                [SidelioBridge shared].activeIpaPath = dest;
                self->_statusLbl.text = [NSString stringWithFormat:@"Scaricata %s! Aperta in Studio.", app.name.c_str()];
                self->_statusLbl.textColor = [SidelioTheme emerald];
                self.tabBarController.selectedIndex = 0;
            } else {
                [SidelioTheme hapticError];
                self->_statusLbl.text = [NSString stringWithUTF8String:err.c_str()];
                self->_statusLbl.textColor = [SidelioTheme rose];
            }
        });
    });
}

@end
