#import <UIKit/UIKit.h>

@interface SidelioTheme : NSObject

// Clean Stealth Black & Grey Palette
+ (UIColor *)bgCanvas;         // Pure Obsidian Black #070708
+ (UIColor *)bgBar;            // Deep Carbon #0C0C0E
+ (UIColor *)cardBg;           // Matte Graphite #141417
+ (UIColor *)cardElevated;     // Elevated Charcoal #1C1C21
+ (UIColor *)cardBorder;       // Hairline Steel #27272D
+ (UIColor *)borderHighlight;  // Brushed Titanium #52525E
+ (UIColor *)accentWhite;      // Crisp Pure White #F4F4F6
+ (UIColor *)accentSilver;     // Brushed Silver #C8C8D2
+ (UIColor *)emerald;          // Subtle Valid Green #34D399
+ (UIColor *)rose;             // Subtle Error Red #F87171
+ (UIColor *)amber;            // Subtle Warning Amber #EAB308
+ (UIColor *)textPrimary;      // #F5F5F7
+ (UIColor *)textSecondary;    // #9E9EA8
+ (UIColor *)textMuted;        // #686872

+ (UIView *)makeCard;
+ (UIView *)makeElevatedCard;
+ (UIButton *)makePrimaryButtonWithTitle:(NSString *)title;
+ (UIButton *)makeSecondaryButtonWithTitle:(NSString *)title;
+ (UITextField *)makeTextFieldWithPlaceholder:(NSString *)placeholder secure:(BOOL)secure;
+ (UILabel *)makeSectionHeader:(NSString *)text;
+ (UILabel *)makeBadgeWithText:(NSString *)text bg:(UIColor *)bg fg:(UIColor *)fg;
+ (UIView *)makeDivider;
+ (void)applyCleanBackdropToView:(UIView *)view;
+ (void)attachKeyboardDismissToView:(UIView *)view;
+ (void)hapticLight;
+ (void)hapticSuccess;
+ (void)hapticError;

@end
