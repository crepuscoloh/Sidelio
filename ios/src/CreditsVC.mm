#import "SidelioControllers.h"
#import "SidelioTheme.h"
#import <QuartzCore/QuartzCore.h>
#include "sidelio/types.hpp"

@implementation CreditsVC

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"Crediti";
    [SidelioTheme applyCleanBackdropToView:self.view];

    UIScrollView *scroll = [[UIScrollView alloc] init];
    scroll.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:scroll];
    [NSLayoutConstraint activateConstraints:@[
        [scroll.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor],
        [scroll.bottomAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.bottomAnchor],
        [scroll.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [scroll.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
    ]];

    UIView *card = [SidelioTheme makeCard];
    card.layer.borderColor = [SidelioTheme borderHighlight].CGColor;
    [scroll addSubview:card];
    [NSLayoutConstraint activateConstraints:@[
        [card.topAnchor constraintEqualToAnchor:scroll.topAnchor constant:24],
        [card.bottomAnchor constraintEqualToAnchor:scroll.bottomAnchor constant:-24],
        [card.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:20],
        [card.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-20],
    ]];

    UIStackView *stack = [[UIStackView alloc] init];
    stack.axis = UILayoutConstraintAxisVertical;
    stack.alignment = UIStackViewAlignmentCenter;
    stack.spacing = 14;
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    [card addSubview:stack];
    [NSLayoutConstraint activateConstraints:@[
        [stack.topAnchor constraintEqualToAnchor:card.topAnchor constant:28],
        [stack.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-28],
        [stack.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:20],
        [stack.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-20],
    ]];

    // Clean brushed platinum circular frame for crepuscolo.png
    UIView *halo = [[UIView alloc] init];
    halo.translatesAutoresizingMaskIntoConstraints = NO;
    halo.layer.cornerRadius = 72;
    halo.layer.borderWidth = 2.5;
    halo.layer.borderColor = [SidelioTheme accentSilver].CGColor;
    halo.layer.shadowColor = [UIColor whiteColor].CGColor;
    halo.layer.shadowRadius = 18;
    halo.layer.shadowOpacity = 0.22;
    halo.layer.shadowOffset = CGSizeZero;
    [NSLayoutConstraint activateConstraints:@[
        [halo.widthAnchor constraintEqualToConstant:144],
        [halo.heightAnchor constraintEqualToConstant:144],
    ]];

    UIImageView *avatar = [[UIImageView alloc] initWithImage:[UIImage imageNamed:@"crepuscolo"]];
    avatar.translatesAutoresizingMaskIntoConstraints = NO;
    avatar.contentMode = UIViewContentModeScaleAspectFill;
    avatar.layer.cornerRadius = 68;
    avatar.clipsToBounds = YES;
    [halo addSubview:avatar];
    [NSLayoutConstraint activateConstraints:@[
        [avatar.centerXAnchor constraintEqualToAnchor:halo.centerXAnchor],
        [avatar.centerYAnchor constraintEqualToAnchor:halo.centerYAnchor],
        [avatar.widthAnchor constraintEqualToConstant:136],
        [avatar.heightAnchor constraintEqualToConstant:136],
    ]];
    [stack addArrangedSubview:halo];

    UILabel *name = [[UILabel alloc] init];
    name.text = [NSString stringWithUTF8String:sidelio::kDeveloperName];
    name.font = [UIFont systemFontOfSize:30 weight:UIFontWeightBold];
    name.textColor = [SidelioTheme textPrimary];
    [stack addArrangedSubview:name];

    UILabel *role = [SidelioTheme makeBadgeWithText:@"Creatore & Sviluppatore C++20 di Sidelio"
                                                 bg:[SidelioTheme cardElevated]
                                                 fg:[SidelioTheme accentSilver]];
    [stack addArrangedSubview:role];

    UILabel *desc = [[UILabel alloc] init];
    desc.text = @"Sidelio è una suite rivoluzionaria per il sideloading iOS scritta in C++20 nativo per Windows, Linux, macOS e On-Device iOS. "
                @"Integra firma Mach-O nativa, Apple ID gratuiti (SRP-6a + Anisette v3), certificati a pagamento come KravaSign (.p12 + .mobileprovision / .mobilecert) con verifica OCSP live, clonazione app, tweak injection e il motore Tri-Core On-Device.";
    desc.font = [UIFont systemFontOfSize:14];
    desc.textColor = [SidelioTheme textSecondary];
    desc.textAlignment = NSTextAlignmentCenter;
    desc.numberOfLines = 0;
    [stack addArrangedSubview:desc];

    UIButton *gh = [SidelioTheme makePrimaryButtonWithTitle:@"GitHub • crepuscoloh/Sidelio"];
    [gh.widthAnchor constraintEqualToConstant:250].active = YES;
    [gh addTarget:self action:@selector(onOpenGithub) forControlEvents:UIControlEventTouchUpInside];
    [stack addArrangedSubview:gh];

    UILabel *ver = [[UILabel alloc] init];
    ver.text = [NSString stringWithFormat:@"Sidelio iOS v%s • Stealth Carbon Edition", sidelio::kVersion];
    ver.font = [UIFont systemFontOfSize:12];
    ver.textColor = [SidelioTheme textMuted];
    [stack addArrangedSubview:ver];
}

- (void)onOpenGithub {
    NSURL *u = [NSURL URLWithString:[NSString stringWithUTF8String:sidelio::kRepoUrl]];
    if (u) [[UIApplication sharedApplication] openURL:u options:@{} completionHandler:nil];
}

@end
