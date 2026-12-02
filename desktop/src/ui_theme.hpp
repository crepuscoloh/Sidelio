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
    // Obsidian Aurora palette
    inline constexpr ImU32 kBgCanvas        = IM_COL32(8, 10, 18, 255);
    inline constexpr ImU32 kBgSidebar       = IM_COL32(12, 15, 26, 245);
    inline constexpr ImU32 kCardBg          = IM_COL32(18, 22, 38, 225);
    inline constexpr ImU32 kCardBgElevated  = IM_COL32(24, 30, 52, 235);
    inline constexpr ImU32 kCardBorder      = IM_COL32(58, 72, 118, 115);
    inline constexpr ImU32 kCardBorderGlow  = IM_COL32(124, 92, 255, 190);

    inline constexpr ImU32 kViolet          = IM_COL32(124, 92, 255, 255);
    inline constexpr ImU32 kVioletSoft      = IM_COL32(124, 92, 255, 55);
    inline constexpr ImU32 kCyan            = IM_COL32(0, 229, 255, 255);
    inline constexpr ImU32 kCyanSoft        = IM_COL32(0, 229, 255, 50);
    inline constexpr ImU32 kMagenta         = IM_COL32(255, 59, 154, 255);
    inline constexpr ImU32 kEmerald         = IM_COL32(34, 211, 153, 255);
    inline constexpr ImU32 kAmber           = IM_COL32(251, 191, 36, 255);
    inline constexpr ImU32 kRose            = IM_COL32(251, 113, 133, 255);

    inline constexpr ImU32 kTextPrimary     = IM_COL32(244, 247, 255, 255);
    inline constexpr ImU32 kTextSecondary   = IM_COL32(154, 166, 200, 255);
    inline constexpr ImU32 kTextMuted       = IM_COL32(102, 114, 148, 255);

    inline const ImVec4 kVecViolet   = ImVec4(0.486f, 0.361f, 1.000f, 1.0f);
    inline const ImVec4 kVecCyan     = ImVec4(0.000f, 0.898f, 1.000f, 1.0f);
    inline const ImVec4 kVecEmerald  = ImVec4(0.133f, 0.827f, 0.600f, 1.0f);
    inline const ImVec4 kVecAmber    = ImVec4(0.984f, 0.749f, 0.141f, 1.0f);
    inline const ImVec4 kVecRose     = ImVec4(0.984f, 0.443f, 0.522f, 1.0f);
    inline const ImVec4 kVecMuted    = ImVec4(0.560f, 0.620f, 0.780f, 1.0f);
} // namespace colors

enum class NavIcon {
    Studio,
    Vault,
    Apps,
    Repos,
    OnDevice,
    Credits,
};

// Apply Obsidian Aurora ImGui theme and load embedded Poppins + JetBrains Mono fonts
void apply_obsidian_aurora_theme(Fonts& out_fonts, float dpi_scale = 1.0f);

// OpenGL texture creation from encoded PNG/JPG bytes or raw RGBA
GlTexture create_texture_from_encoded(const uint8_t* data, size_t size);
GlTexture create_texture_from_rgba(const uint8_t* rgba, int width, int height);
void destroy_texture(GlTexture& tex);

// Animated aurora mesh background orbs
void draw_aurora_background(ImDrawList* dl, ImVec2 origin, ImVec2 size, float time_sec);

// Custom crisp vector sidebar icon
void draw_nav_icon(ImDrawList* dl, NavIcon icon, ImVec2 center, float radius, ImU32 col);

// Custom sidebar navigation pill button
bool nav_pill_button(const char* label, NavIcon icon, bool active, float width, float height = 42.0f);

// Glassmorphism card container helpers
void begin_glass_card(const char* id, ImVec2 size, bool glow_border = false);
void end_glass_card();

// Aurora gradient primary CTA button
bool aurora_button(const char* label, ImVec2 size, bool enabled = true);

// Subtle secondary glass button
bool glass_button(const char* label, ImVec2 size = ImVec2(0, 34));

// Modern smooth pill toggle switch
bool toggle_switch(const char* label, bool* value);

// Segmented 2-option pill switcher
bool segmented_switch(const char* id, const char* left_label, const char* right_label, bool* right_selected, float width);

// Status pill badge
void status_badge(const char* text, ImU32 bg_col, ImU32 text_col);

// Smooth aurora gradient progress bar
void aurora_progress_bar(float fraction, ImVec2 size, const char* overlay_text = nullptr);

// Circular-clipped OpenGL image with animated electric-violet / cyan aurora halo (for crepuscolo avatar!)
void draw_circular_aurora_avatar(const GlTexture& tex, float diameter, float time_sec, bool animate_halo = true);

// Rounded-rect OpenGL image (for App Icons & Sidelio logo)
void draw_rounded_image(const GlTexture& tex, ImVec2 size, float rounding);

} // namespace sidelio::ui
