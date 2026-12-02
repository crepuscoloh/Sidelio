#pragma once

#include "imgui.h"

#include <cstdint>
#include <string>

namespace sidelio::ui {

struct GlTexture {
    unsigned int id = 0;
    int width = 0;
    int height = 0;
    bool valid() const { return id != 0 && width > 0 && height > 0; }
};

struct Fonts {
    ImFont* regular = nullptr;
    ImFont* bold = nullptr;
    ImFont* title = nullptr;
    ImFont* hero = nullptr;
    ImFont* mono = nullptr;
    ImFont* small_text = nullptr;
};

namespace colors {
    // Clean Stealth Carbon (Black & Grey Monochrome) palette
    inline constexpr ImU32 kBgCanvas        = IM_COL32(7, 7, 8, 255);        // #070708 Pure Obsidian
    inline constexpr ImU32 kBgSidebar       = IM_COL32(12, 12, 14, 252);     // #0C0C0E Deep Carbon
    inline constexpr ImU32 kCardBg          = IM_COL32(19, 19, 22, 245);     // #131316 Matte Graphite
    inline constexpr ImU32 kCardBgElevated  = IM_COL32(28, 28, 33, 250);     // #1C1C21 Elevated Charcoal
    inline constexpr ImU32 kCardBorder      = IM_COL32(42, 42, 49, 210);     // #2A2A31 Hairline Steel
    inline constexpr ImU32 kCardBorderGlow  = IM_COL32(88, 88, 99, 225);     // #585863 Brushed Titanium

    // Monochrome accents (kept symbol names compatible across callers!)
    inline constexpr ImU32 kViolet          = IM_COL32(236, 236, 240, 255);  // Crisp Platinum White
    inline constexpr ImU32 kVioletSoft      = IM_COL32(46, 46, 54, 210);     // Charcoal Pill
    inline constexpr ImU32 kCyan            = IM_COL32(212, 212, 220, 255);  // Brushed Silver
    inline constexpr ImU32 kCyanSoft        = IM_COL32(255, 255, 255, 22);
    inline constexpr ImU32 kMagenta         = IM_COL32(140, 140, 152, 255);  // Slate Grey
    inline constexpr ImU32 kEmerald         = IM_COL32(52, 211, 153, 255);   // Muted Valid Green
    inline constexpr ImU32 kAmber           = IM_COL32(234, 179, 8, 255);    // Muted Warning Amber
    inline constexpr ImU32 kRose            = IM_COL32(248, 113, 113, 255);  // Muted Error Coral

    inline constexpr ImU32 kTextPrimary     = IM_COL32(245, 245, 247, 255);  // #F5F5F7
    inline constexpr ImU32 kTextSecondary   = IM_COL32(161, 161, 170, 255);  // #A1A1AA
    inline constexpr ImU32 kTextMuted       = IM_COL32(107, 107, 118, 255);  // #6B6B76

    inline const ImVec4 kVecViolet   = ImVec4(0.925f, 0.925f, 0.941f, 1.0f);
    inline const ImVec4 kVecCyan     = ImVec4(0.820f, 0.820f, 0.855f, 1.0f);
    inline const ImVec4 kVecEmerald  = ImVec4(0.204f, 0.827f, 0.600f, 1.0f);
    inline const ImVec4 kVecAmber    = ImVec4(0.918f, 0.702f, 0.031f, 1.0f);
    inline const ImVec4 kVecRose     = ImVec4(0.973f, 0.443f, 0.443f, 1.0f);
    inline const ImVec4 kVecMuted    = ImVec4(0.580f, 0.580f, 0.625f, 1.0f);
} // namespace colors

enum class NavIcon {
    Studio,
    Vault,
    Apps,
    Repos,
    OnDevice,
    Credits,
};

void apply_obsidian_aurora_theme(Fonts& out_fonts, float dpi_scale = 1.0f);

GlTexture create_texture_from_encoded(const uint8_t* data, size_t size);
GlTexture create_texture_from_rgba(const uint8_t* rgba, int width, int height);
void destroy_texture(GlTexture& tex);

void draw_aurora_background(ImDrawList* dl, ImVec2 origin, ImVec2 size, float time_sec);
void draw_nav_icon(ImDrawList* dl, NavIcon icon, ImVec2 center, float radius, ImU32 col);
bool nav_pill_button(const char* label, NavIcon icon, bool active, float width, float height = 42.0f);

void begin_glass_card(const char* id, ImVec2 size, bool glow_border = false);
void end_glass_card();

bool aurora_button(const char* label, ImVec2 size, bool enabled = true);
bool glass_button(const char* label, ImVec2 size = ImVec2(0, 34));
bool toggle_switch(const char* label, bool* value);
bool segmented_switch(const char* id, const char* left_label, const char* right_label, bool* right_selected, float width);
void status_badge(const char* text, ImU32 bg_col, ImU32 text_col);
void aurora_progress_bar(float fraction, ImVec2 size, const char* overlay_text = nullptr);
void draw_circular_aurora_avatar(const GlTexture& tex, float diameter, float time_sec, bool animate_halo = true);
void draw_rounded_image(const GlTexture& tex, ImVec2 size, float rounding);

} // namespace sidelio::ui
