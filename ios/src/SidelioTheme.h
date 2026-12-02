#import <UIKit/UIKit.h>

@interface SidelioTheme : NSObject

+ (UIColor *)bgCanvas;
+ (UIColor *)cardBg;
+ (UIColor *)cardBorder;
+ (UIColor *)violet;
+ (UIColor *)cyan;
+ (UIColor *)emerald;
+ (UIColor *)rose;
+ (UIColor *)amber;
+ (UIColor *)textPrimary;
+ (UIColor *)textSecondary;

+ (UIView *)makeGlassCard;
+ (UIButton *)makeAuroraButtonWithTitle:(NSString *)title;
+ (UIButton *)makeGlassButtonWithTitle:(NSString *)title;
+ (UITextField *)makeTextFieldWithPlaceholder:(NSString *)placeholder secure:(BOOL)secure;
+ (UILabel *)makeBadgeWithText:(NSString *)text bg:(UIColor *)bg fg:(UIColor *)fg;
+ (void)applyAuroraBackdropToView:(UIView *)view;

@end
