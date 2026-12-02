#import "SidelioTheme.h"
#import <QuartzCore/QuartzCore.h>

@implementation SidelioTheme

+ (UIColor *)bgCanvas      { return [UIColor colorWithRed:0.031 green:0.039 blue:0.071 alpha:1.0]; }
+ (UIColor *)cardBg        { return [UIColor colorWithRed:0.075 green:0.092 blue:0.165 alpha:0.90]; }
+ (UIColor *)cardBorder    { return [UIColor colorWithRed:0.270 green:0.330 blue:0.540 alpha:0.42]; }
+ (UIColor *)violet        { return [UIColor colorWithRed:0.486 green:0.361 blue:1.000 alpha:1.0]; }
+ (UIColor *)cyan          { return [UIColor colorWithRed:0.000 green:0.898 blue:1.000 alpha:1.0]; }
+ (UIColor *)emerald       { return [UIColor colorWithRed:0.133 green:0.827 blue:0.600 alpha:1.0]; }
+ (UIColor *)rose          { return [UIColor colorWithRed:0.984 green:0.443 blue:0.522 alpha:1.0]; }
+ (UIColor *)amber         { return [UIColor colorWithRed:0.984 green:0.749 blue:0.141 alpha:1.0]; }
+ (UIColor *)textPrimary   { return [UIColor colorWithRed:0.957 green:0.969 blue:1.000 alpha:1.0]; }
+ (UIColor *)textSecondary { return [UIColor colorWithRed:0.604 green:0.651 blue:0.784 alpha:1.0]; }

+ (UIView *)makeGlassCard {
    UIView *card = [[UIView alloc] init];
    card.translatesAutoresizingMaskIntoConstraints = NO;
    card.backgroundColor = [self cardBg];
    card.layer.cornerRadius = 18.0;
    card.layer.borderWidth = 1.0;
    card.layer.borderColor = [self cardBorder].CGColor;
    card.clipsToBounds = YES;
    return card;
}

+ (UIButton *)makeAuroraButtonWithTitle:(NSString *)title {
    UIButton *btn = [UIButton buttonWithType:UIButtonTypeSystem];
    btn.translatesAutoresizingMaskIntoConstraints = NO;
    [btn setTitle:title forState:UIControlStateNormal];
    [btn setTitleColor:[self bgCanvas] forState:UIControlStateNormal];
    btn.titleLabel.font = [UIFont systemFontOfSize:16 weight:UIFontWeightBold];
    btn.backgroundColor = [self violet];
    btn.layer.cornerRadius = 14.0;
    btn.layer.borderWidth = 1.0;
    btn.layer.borderColor = [[self cyan] colorWithAlphaComponent:0.55].CGColor;
    [btn.heightAnchor constraintEqualToConstant:48.0].active = YES;
    return btn;
}

+ (UIButton *)makeGlassButtonWithTitle:(NSString *)title {
    UIButton *btn = [UIButton buttonWithType:UIButtonTypeSystem];
    btn.translatesAutoresizingMaskIntoConstraints = NO;
    [btn setTitle:title forState:UIControlStateNormal];
    [btn setTitleColor:[self textPrimary] forState:UIControlStateNormal];
    btn.titleLabel.font = [UIFont systemFontOfSize:14 weight:UIFontWeightSemibold];
    btn.backgroundColor = [UIColor colorWithRed:0.13 green:0.16 blue:0.28 alpha:0.9];
    btn.layer.cornerRadius = 12.0;
    btn.layer.borderWidth = 1.0;
    btn.layer.borderColor = [self cardBorder].CGColor;
    [btn.heightAnchor constraintEqualToConstant:40.0].active = YES;
    return btn;
}

+ (UITextField *)makeTextFieldWithPlaceholder:(NSString *)placeholder secure:(BOOL)secure {
    UITextField *tf = [[UITextField alloc] init];
    tf.translatesAutoresizingMaskIntoConstraints = NO;
    tf.backgroundColor = [UIColor colorWithRed:0.047 green:0.059 blue:0.110 alpha:1.0];
    tf.textColor = [self textPrimary];
    tf.font = [UIFont systemFontOfSize:14];
    tf.secureTextEntry = secure;
    tf.autocapitalizationType = UITextAutocapitalizationTypeNone;
    tf.autocorrectionType = UITextAutocorrectionTypeNo;
    tf.layer.cornerRadius = 10.0;
    tf.layer.borderWidth = 1.0;
    tf.layer.borderColor = [self cardBorder].CGColor;
    tf.leftView = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 12, 1)];
    tf.leftViewMode = UITextFieldViewModeAlways;
    tf.attributedPlaceholder = [[NSAttributedString alloc]
        initWithString:placeholder
            attributes:@{NSForegroundColorAttributeName: [self textSecondary]}];
    [tf.heightAnchor constraintEqualToConstant:40.0].active = YES;
    return tf;
}

+ (UILabel *)makeBadgeWithText:(NSString *)text bg:(UIColor *)bg fg:(UIColor *)fg {
    UILabel *lbl = [[UILabel alloc] init];
    lbl.translatesAutoresizingMaskIntoConstraints = NO;
    lbl.text = [NSString stringWithFormat:@"  %@  ", text];
    lbl.font = [UIFont systemFontOfSize:11 weight:UIFontWeightBold];
    lbl.backgroundColor = bg;
    lbl.textColor = fg;
    lbl.layer.cornerRadius = 10.0;
    lbl.clipsToBounds = YES;
    [lbl.heightAnchor constraintEqualToConstant:22.0].active = YES;
    return lbl;
}

+ (void)applyAuroraBackdropToView:(UIView *)view {
    view.backgroundColor = [self bgCanvas];
    CAGradientLayer *grad = [CAGradientLayer layer];
    grad.frame = [UIScreen mainScreen].bounds;
    grad.colors = @[
        (id)[UIColor colorWithRed:0.11 green:0.08 blue:0.24 alpha:1.0].CGColor,
        (id)[self bgCanvas].CGColor,
        (id)[UIColor colorWithRed:0.02 green:0.13 blue:0.19 alpha:1.0].CGColor,
    ];
    grad.startPoint = CGPointMake(0.0, 0.0);
    grad.endPoint = CGPointMake(1.0, 1.0);
    [view.layer insertSublayer:grad atIndex:0];
}

@end
