#import "SidelioTheme.h"
#import <QuartzCore/QuartzCore.h>

@implementation SidelioTheme

+ (UIColor *)bgCanvas        { return [UIColor colorWithRed:0.027 green:0.027 blue:0.031 alpha:1.0]; } // #070708
+ (UIColor *)bgBar           { return [UIColor colorWithRed:0.047 green:0.047 blue:0.055 alpha:0.97]; } // #0C0C0E
+ (UIColor *)cardBg          { return [UIColor colorWithRed:0.078 green:0.078 blue:0.090 alpha:1.0]; } // #141417
+ (UIColor *)cardElevated    { return [UIColor colorWithRed:0.110 green:0.110 blue:0.129 alpha:1.0]; } // #1C1C21
+ (UIColor *)cardBorder      { return [UIColor colorWithRed:0.157 green:0.157 blue:0.180 alpha:1.0]; } // #28282E
+ (UIColor *)borderHighlight { return [UIColor colorWithRed:0.340 green:0.340 blue:0.380 alpha:1.0]; } // #575761
+ (UIColor *)accentWhite     { return [UIColor colorWithRed:0.957 green:0.957 blue:0.969 alpha:1.0]; } // #F4F4F7
+ (UIColor *)accentSilver    { return [UIColor colorWithRed:0.784 green:0.784 blue:0.824 alpha:1.0]; } // #C8C8D2
+ (UIColor *)emerald         { return [UIColor colorWithRed:0.204 green:0.827 blue:0.600 alpha:1.0]; } // #34D399
+ (UIColor *)rose            { return [UIColor colorWithRed:0.973 green:0.443 blue:0.443 alpha:1.0]; } // #F87171
+ (UIColor *)amber           { return [UIColor colorWithRed:0.918 green:0.702 blue:0.031 alpha:1.0]; } // #EAB308
+ (UIColor *)textPrimary     { return [UIColor colorWithRed:0.961 green:0.961 blue:0.969 alpha:1.0]; } // #F5F5F7
+ (UIColor *)textSecondary   { return [UIColor colorWithRed:0.620 green:0.620 blue:0.659 alpha:1.0]; } // #9E9EA8
+ (UIColor *)textMuted       { return [UIColor colorWithRed:0.420 green:0.420 blue:0.460 alpha:1.0]; } // #6B6B75

+ (UIView *)makeCard {
    UIView *card = [[UIView alloc] init];
    card.translatesAutoresizingMaskIntoConstraints = NO;
    card.backgroundColor = [self cardBg];
    card.layer.cornerRadius = 16.0;
    card.layer.borderWidth = 1.0;
    card.layer.borderColor = [self cardBorder].CGColor;
    card.clipsToBounds = YES;
    return card;
}

+ (UIView *)makeElevatedCard {
    UIView *card = [[UIView alloc] init];
    card.translatesAutoresizingMaskIntoConstraints = NO;
    card.backgroundColor = [self cardElevated];
    card.layer.cornerRadius = 14.0;
    card.layer.borderWidth = 1.0;
    card.layer.borderColor = [self borderHighlight].CGColor;
    card.clipsToBounds = YES;
    return card;
}

+ (UIButton *)makePrimaryButtonWithTitle:(NSString *)title {
    UIButton *btn = [UIButton buttonWithType:UIButtonTypeSystem];
    btn.translatesAutoresizingMaskIntoConstraints = NO;
    [btn setTitle:title forState:UIControlStateNormal];
    [btn setTitleColor:[self bgCanvas] forState:UIControlStateNormal];
    btn.titleLabel.font = [UIFont systemFontOfSize:15.5 weight:UIFontWeightBold];
    btn.backgroundColor = [self accentWhite];
    btn.layer.cornerRadius = 12.0;
    [btn.heightAnchor constraintEqualToConstant:46.0].active = YES;
    return btn;
}

+ (UIButton *)makeSecondaryButtonWithTitle:(NSString *)title {
    UIButton *btn = [UIButton buttonWithType:UIButtonTypeSystem];
    btn.translatesAutoresizingMaskIntoConstraints = NO;
    [btn setTitle:title forState:UIControlStateNormal];
    [btn setTitleColor:[self textPrimary] forState:UIControlStateNormal];
    btn.titleLabel.font = [UIFont systemFontOfSize:14 weight:UIFontWeightSemibold];
    btn.backgroundColor = [self cardElevated];
    btn.layer.cornerRadius = 11.0;
    btn.layer.borderWidth = 1.0;
    btn.layer.borderColor = [self cardBorder].CGColor;
    [btn.heightAnchor constraintEqualToConstant:40.0].active = YES;
    return btn;
}

+ (UITextField *)makeTextFieldWithPlaceholder:(NSString *)placeholder secure:(BOOL)secure {
    UITextField *tf = [[UITextField alloc] init];
    tf.translatesAutoresizingMaskIntoConstraints = NO;
    tf.backgroundColor = [UIColor colorWithRed:0.043 green:0.043 blue:0.051 alpha:1.0];
    tf.textColor = [self textPrimary];
    tf.tintColor = [self accentWhite];
    tf.font = [UIFont systemFontOfSize:14];
    tf.secureTextEntry = secure;
    tf.autocapitalizationType = UITextAutocapitalizationTypeNone;
    tf.autocorrectionType = UITextAutocorrectionTypeNo;
    tf.spellCheckingType = UITextSpellCheckingTypeNo;
    tf.smartQuotesType = UITextSmartQuotesTypeNo;
    tf.smartDashesType = UITextSmartDashesTypeNo;
    tf.smartInsertDeleteType = UITextSmartInsertDeleteTypeNo;
    tf.layer.cornerRadius = 10.0;
    tf.layer.borderWidth = 1.0;
    tf.layer.borderColor = [self cardBorder].CGColor;
    tf.leftView = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 12, 1)];
    tf.leftViewMode = UITextFieldViewModeAlways;
    tf.attributedPlaceholder = [[NSAttributedString alloc]
        initWithString:placeholder
            attributes:@{NSForegroundColorAttributeName: [self textMuted]}];

    if (secure) {
        UIButton *eyeBtn = [UIButton buttonWithType:UIButtonTypeSystem];
        eyeBtn.frame = CGRectMake(0, 0, 38, 36);
        eyeBtn.tintColor = [self textSecondary];
        [eyeBtn setImage:[UIImage systemImageNamed:@"eye"] forState:UIControlStateNormal];
        __weak UITextField *weakTf = tf;
        __weak UIButton *weakBtn = eyeBtn;
        [eyeBtn addAction:[UIAction actionWithHandler:^(__kindof UIAction * _Nonnull action) {
            (void)action;
            UITextField *strongTf = weakTf;
            UIButton *strongBtn = weakBtn;
            if (!strongTf || !strongBtn) return;
            NSString *existing = strongTf.text;
            strongTf.secureTextEntry = !strongTf.secureTextEntry;
            // Preserve current text cursor cleanly across secureTextEntry toggles on iOS
            strongTf.text = @"";
            strongTf.text = existing;
            NSString *iconName = strongTf.secureTextEntry ? @"eye" : @"eye.slash";
            [strongBtn setImage:[UIImage systemImageNamed:iconName] forState:UIControlStateNormal];
        }] forControlEvents:UIControlEventTouchUpInside];
        tf.rightView = eyeBtn;
        tf.rightViewMode = UITextFieldViewModeAlways;
    } else {
        tf.clearButtonMode = UITextFieldViewModeWhileEditing;
    }

    UIToolbar *bar = [[UIToolbar alloc] initWithFrame:CGRectMake(0, 0, 320, 40)];
    bar.barStyle = UIBarStyleBlack;
    UIBarButtonItem *flex = [[UIBarButtonItem alloc] initWithBarButtonSystemItem:UIBarButtonSystemItemFlexibleSpace target:nil action:nil];
    UIBarButtonItem *done = [[UIBarButtonItem alloc] initWithTitle:@"Fine" style:UIBarButtonItemStyleDone target:tf action:@selector(resignFirstResponder)];
    done.tintColor = [self accentWhite];
    bar.items = @[flex, done];
    tf.inputAccessoryView = bar;

    [tf.heightAnchor constraintEqualToConstant:40.0].active = YES;
    return tf;
}

+ (UILabel *)makeSectionHeader:(NSString *)text {
    UILabel *lbl = [[UILabel alloc] init];
    lbl.text = text;
    lbl.font = [UIFont systemFontOfSize:15 weight:UIFontWeightSemibold];
    lbl.textColor = [self textPrimary];
    return lbl;
}

+ (UILabel *)makeBadgeWithText:(NSString *)text bg:(UIColor *)bg fg:(UIColor *)fg {
    UILabel *lbl = [[UILabel alloc] init];
    lbl.translatesAutoresizingMaskIntoConstraints = NO;
    lbl.text = [NSString stringWithFormat:@"  %@  ", text];
    lbl.font = [UIFont systemFontOfSize:11 weight:UIFontWeightSemibold];
    lbl.backgroundColor = bg;
    lbl.textColor = fg;
    lbl.layer.cornerRadius = 9.0;
    lbl.clipsToBounds = YES;
    [lbl.heightAnchor constraintEqualToConstant:22.0].active = YES;
    return lbl;
}

+ (UIView *)makeDivider {
    UIView *v = [[UIView alloc] init];
    v.translatesAutoresizingMaskIntoConstraints = NO;
    v.backgroundColor = [self cardBorder];
    [v.heightAnchor constraintEqualToConstant:1.0].active = YES;
    return v;
}

+ (void)applyCleanBackdropToView:(UIView *)view {
    view.backgroundColor = [self bgCanvas];
}

+ (void)attachKeyboardDismissToView:(UIView *)view {
    UITapGestureRecognizer *tap = [[UITapGestureRecognizer alloc] initWithTarget:view action:@selector(endEditing:)];
    tap.cancelsTouchesInView = NO;
    [view addGestureRecognizer:tap];
}

+ (void)hapticLight {
    UIImpactFeedbackGenerator *g = [[UIImpactFeedbackGenerator alloc] initWithStyle:UIImpactFeedbackStyleLight];
    [g impactOccurred];
}

+ (void)hapticSuccess {
    UINotificationFeedbackGenerator *g = [[UINotificationFeedbackGenerator alloc] init];
    [g notificationOccurred:UINotificationFeedbackTypeSuccess];
}

+ (void)hapticError {
    UINotificationFeedbackGenerator *g = [[UINotificationFeedbackGenerator alloc] init];
    [g notificationOccurred:UINotificationFeedbackTypeError];
}

@end
