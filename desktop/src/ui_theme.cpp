#include "ui_theme.hpp"
#include "embedded_assets.hpp"

#include "imgui_internal.h"
#include "stb_image.h"

#if defined(__APPLE__)
#define GL_SILENCE_DEPRECATION
#include <OpenGL/gl3.h>
#elif defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <GL/gl.h>
#ifndef GL_CLAMP_TO_EDGE
#define GL_CLAMP_TO_EDGE 0x812F
#endif
#else
#include <GL/gl.h>
#endif

#include <algorithm>
#include <cmath>

namespace sidelio::ui {

void apply_obsidian_aurora_theme(Fonts& out_fonts, float dpi_scale) {
    ImGuiIO& io = ImGui::GetIO();
    io.Fonts->Clear();

    ImFontConfig cfg;
    cfg.FontDataOwnedByAtlas = false;
    cfg.OversampleH = 2;
    cfg.OversampleV = 2;
    cfg.PixelSnapH = true;

    // Include Latin Extended for accented Italian characters (è, é, à, ò, ù, ì, °, •, —)
    static const ImWchar kRanges[] = {
        0x0020, 0x00FF, // Basic Latin + Latin Supplement (Italian accents!)
        0x2010, 0x2027, // Dashes, bullets
        0x2190, 0x21FF, // Arrows
        0,
    };

    float s = std::clamp(dpi_scale, 1.0f, 2.5f);
    out_fonts.regular    = io.Fonts->AddFontFromMemoryTTF(const_cast<uint8_t*>(assets::kFontRegularTtf), static_cast<int>(assets::kFontRegularTtfSize), 15.5f * s, &cfg, kRanges);
    out_fonts.bold       = io.Fonts->AddFontFromMemoryTTF(const_cast<uint8_t*>(assets::kFontBoldTtf), static_cast<int>(assets::kFontBoldTtfSize), 15.5f * s, &cfg, kRanges);
    out_fonts.title      = io.Fonts->AddFontFromMemoryTTF(const_cast<uint8_t*>(assets::kFontBoldTtf), static_cast<int>(assets::kFontBoldTtfSize), 23.0f * s, &cfg, kRanges);
    out_fonts.hero       = io.Fonts->AddFontFromMemoryTTF(const_cast<uint8_t*>(assets::kFontBoldTtf), static_cast<int>(assets::kFontBoldTtfSize), 30.0f * s, &cfg, kRanges);
    out_fonts.mono       = io.Fonts->AddFontFromMemoryTTF(const_cast<uint8_t*>(assets::kFontMonoTtf), static_cast<int>(assets::kFontMonoTtfSize), 13.5f * s, &cfg, kRanges);
    out_fonts.small_text = io.Fonts->AddFontFromMemoryTTF(const_cast<uint8_t*>(assets::kFontRegularTtf), static_cast<int>(assets::kFontRegularTtfSize), 13.0f * s, &cfg, kRanges);

    io.FontGlobalScale = 1.0f / s;
    io.FontDefault = out_fonts.regular;

    ImGuiStyle& style = ImGui::GetStyle();
    style.WindowPadding = ImVec2(18, 18);
    style.FramePadding = ImVec2(12, 8);
    style.CellPadding = ImVec2(10, 8);
    style.ItemSpacing = ImVec2(10, 9);
    style.ItemInnerSpacing = ImVec2(8, 6);
    style.ScrollbarSize = 8.0f;
    style.GrabMinSize = 10.0f;

    style.WindowBorderSize = 0.0f;
    style.ChildBorderSize = 1.0f;
    style.PopupBorderSize = 1.0f;
    style.FrameBorderSize = 1.0f;
    style.WindowRounding = 14.0f;
    style.ChildRounding = 16.0f;
    style.FrameRounding = 10.0f;
    style.PopupRounding = 14.0f;
    style.ScrollbarRounding = 8.0f;
    style.GrabRounding = 8.0f;
    style.TabRounding = 10.0f;

    ImVec4* c = style.Colors;
    c[ImGuiCol_Text]                 = ImVec4(0.957f, 0.969f, 1.000f, 1.00f);
    c[ImGuiCol_TextDisabled]         = ImVec4(0.450f, 0.495f, 0.620f, 1.00f);
    c[ImGuiCol_WindowBg]             = ImVec4(0.031f, 0.039f, 0.071f, 1.00f);
    c[ImGuiCol_ChildBg]              = ImVec4(0.071f, 0.086f, 0.149f, 0.88f);
    c[ImGuiCol_PopupBg]              = ImVec4(0.082f, 0.102f, 0.176f, 0.98f);
    c[ImGuiCol_Border]               = ImVec4(0.240f, 0.300f, 0.480f, 0.42f);
    c[ImGuiCol_BorderShadow]         = ImVec4(0.000f, 0.000f, 0.000f, 0.00f);
    c[ImGuiCol_FrameBg]              = ImVec4(0.047f, 0.059f, 0.106f, 0.95f);
    c[ImGuiCol_FrameBgHovered]       = ImVec4(0.082f, 0.102f, 0.184f, 1.00f);
    c[ImGuiCol_FrameBgActive]        = ImVec4(0.118f, 0.133f, 0.255f, 1.00f);
    c[ImGuiCol_TitleBg]              = ImVec4(0.047f, 0.059f, 0.106f, 1.00f);
    c[ImGuiCol_TitleBgActive]        = ImVec4(0.071f, 0.086f, 0.149f, 1.00f);
    c[ImGuiCol_ScrollbarBg]          = ImVec4(0.031f, 0.039f, 0.071f, 0.30f);
    c[ImGuiCol_ScrollbarGrab]        = ImVec4(0.280f, 0.330f, 0.520f, 0.55f);
    c[ImGuiCol_ScrollbarGrabHovered] = ImVec4(0.486f, 0.361f, 1.000f, 0.80f);
    c[ImGuiCol_ScrollbarGrabActive]  = ImVec4(0.000f, 0.898f, 1.000f, 0.90f);
    c[ImGuiCol_CheckMark]            = ImVec4(0.000f, 0.898f, 1.000f, 1.00f);
    c[ImGuiCol_SliderGrab]           = ImVec4(0.486f, 0.361f, 1.000f, 1.00f);
    c[ImGuiCol_SliderGrabActive]     = ImVec4(0.000f, 0.898f, 1.000f, 1.00f);
    c[ImGuiCol_Button]               = ImVec4(0.145f, 0.173f, 0.290f, 0.90f);
    c[ImGuiCol_ButtonHovered]        = ImVec4(0.220f, 0.255f, 0.420f, 1.00f);
    c[ImGuiCol_ButtonActive]         = ImVec4(0.486f, 0.361f, 1.000f, 0.90f);
    c[ImGuiCol_Header]               = ImVec4(0.486f, 0.361f, 1.000f, 0.28f);
    c[ImGuiCol_HeaderHovered]        = ImVec4(0.486f, 0.361f, 1.000f, 0.45f);
    c[ImGuiCol_HeaderActive]         = ImVec4(0.486f, 0.361f, 1.000f, 0.65f);
    c[ImGuiCol_Separator]            = ImVec4(0.240f, 0.300f, 0.480f, 0.35f);
    c[ImGuiCol_Tab]                  = ImVec4(0.078f, 0.098f, 0.176f, 1.00f);
    c[ImGuiCol_TabHovered]           = ImVec4(0.486f, 0.361f, 1.000f, 0.55f);
    c[ImGuiCol_TabSelected]          = ImVec4(0.486f, 0.361f, 1.000f, 0.85f);
    c[ImGuiCol_ModalWindowDimBg]     = ImVec4(0.020f, 0.025f, 0.050f, 0.72f);
}

GlTexture create_texture_from_rgba(const uint8_t* rgba, int width, int height) {
    GlTexture tex;
    if (!rgba || width <= 0 || height <= 0) return tex;
    GLuint id = 0;
    glGenTextures(1, &id);
    glBindTexture(GL_TEXTURE_2D, id);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
    glPixelStorei(GL_UNPACK_ALIGNMENT, 1);
    glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, width, height, 0, GL_RGBA, GL_UNSIGNED_BYTE, rgba);
    glBindTexture(GL_TEXTURE_2D, 0);
    tex.id = id;
    tex.width = width;
    tex.height = height;
    return tex;
}

GlTexture create_texture_from_encoded(const uint8_t* data, size_t size) {
    int w = 0, h = 0, ch = 0;
    unsigned char* pixels = stbi_load_from_memory(data, static_cast<int>(size), &w, &h, &ch, 4);
    if (!pixels) return {};
    GlTexture tex = create_texture_from_rgba(pixels, w, h);
    stbi_image_free(pixels);
    return tex;
}

void destroy_texture(GlTexture& tex) {
    if (tex.id != 0) {
        GLuint id = tex.id;
        glDeleteTextures(1, &id);
        tex = {};
    }
}

namespace {
void draw_radial_glow(ImDrawList* dl, ImVec2 center, float radius, ImU32 core_rgb, float max_alpha) {
    constexpr int kSegs = 64;
    int r = (core_rgb >> IM_COL32_R_SHIFT) & 0xFF;
    int g = (core_rgb >> IM_COL32_G_SHIFT) & 0xFF;
    int b = (core_rgb >> IM_COL32_B_SHIFT) & 0xFF;
    ImU32 col_center = IM_COL32(r, g, b, static_cast<int>(max_alpha * 255.0f));
    ImU32 col_mid    = IM_COL32(r, g, b, static_cast<int>(max_alpha * 0.36f * 255.0f));
    ImU32 col_edge   = IM_COL32(r, g, b, 0);

    // Smooth 2-band GPU vertex-interpolated radial gradient (zero banding!)
    const ImVec2 uv = dl->_Data->TexUvWhitePixel;
    float r_mid = radius * 0.45f;
    dl->PrimReserve(kSegs * 9, 1 + kSegs * 2);
    ImDrawIdx center_idx = static_cast<ImDrawIdx>(dl->_VtxCurrentIdx);
    dl->PrimWriteVtx(center, uv, col_center);
    for (int i = 0; i < kSegs; ++i) {
        float a = (static_cast<float>(i) / kSegs) * 6.2831853f;
        float ca = std::cos(a), sa = std::sin(a);
        dl->PrimWriteVtx(ImVec2(center.x + ca * r_mid, center.y + sa * r_mid), uv, col_mid);
        dl->PrimWriteVtx(ImVec2(center.x + ca * radius, center.y + sa * radius), uv, col_edge);
    }
    for (int i = 0; i < kSegs; ++i) {
        int next = (i + 1) % kSegs;
        ImDrawIdx m0 = static_cast<ImDrawIdx>(center_idx + 1 + i * 2);
        ImDrawIdx e0 = static_cast<ImDrawIdx>(center_idx + 2 + i * 2);
        ImDrawIdx m1 = static_cast<ImDrawIdx>(center_idx + 1 + next * 2);
        ImDrawIdx e1 = static_cast<ImDrawIdx>(center_idx + 2 + next * 2);
        dl->PrimWriteIdx(center_idx); dl->PrimWriteIdx(m0); dl->PrimWriteIdx(m1);
        dl->PrimWriteIdx(m0);         dl->PrimWriteIdx(e0); dl->PrimWriteIdx(e1);
        dl->PrimWriteIdx(m0);         dl->PrimWriteIdx(e1); dl->PrimWriteIdx(m1);
    }
}

void draw_rounded_gradient_rect(ImDrawList* dl, ImVec2 p0, ImVec2 p1, ImU32 col_left, ImU32 col_right, float rounding) {
    int alpha = (col_left >> IM_COL32_A_SHIFT) & 0xFF;
    int vtx_start = dl->VtxBuffer.Size;
    dl->AddRectFilled(p0, p1, IM_COL32(255, 255, 255, alpha), rounding);
    int vtx_end = dl->VtxBuffer.Size;
    ImGui::ShadeVertsLinearColorGradientKeepAlpha(dl, vtx_start, vtx_end, p0, ImVec2(p1.x, p0.y), col_left, col_right);
}
} // namespace

void draw_aurora_background(ImDrawList* dl, ImVec2 origin, ImVec2 size, float time_sec) {
    dl->AddRectFilled(origin, ImVec2(origin.x + size.x, origin.y + size.y), colors::kBgCanvas);

    float dx1 = std::sin(time_sec * 0.35f) * 35.0f;
    float dy1 = std::cos(time_sec * 0.25f) * 25.0f;
    float dx2 = std::cos(time_sec * 0.30f) * 40.0f;
    float dy2 = std::sin(time_sec * 0.28f) * 30.0f;

    draw_radial_glow(dl, ImVec2(origin.x + size.x * 0.26f + dx1, origin.y + size.y * 0.16f + dy1),
                     size.x * 0.42f, colors::kViolet, 0.24f);
    draw_radial_glow(dl, ImVec2(origin.x + size.x * 0.88f + dx2, origin.y + size.y * 0.84f + dy2),
                     size.x * 0.40f, colors::kCyan, 0.18f);
    draw_radial_glow(dl, ImVec2(origin.x + size.x * 0.72f - dx1, origin.y + size.y * 0.18f + dy2),
                     size.x * 0.28f, colors::kMagenta, 0.10f);
}

void draw_nav_icon(ImDrawList* dl, NavIcon icon, ImVec2 c, float r, ImU32 col) {
    const float th = 1.8f;
    switch (icon) {
        case NavIcon::Studio: {
            dl->AddQuad(ImVec2(c.x, c.y - r), ImVec2(c.x + r, c.y),
                        ImVec2(c.x, c.y + r), ImVec2(c.x - r, c.y), col, th);
            dl->AddLine(ImVec2(c.x, c.y + r * 0.45f), ImVec2(c.x, c.y - r * 0.42f), col, th);
            dl->AddLine(ImVec2(c.x - r * 0.35f, c.y - r * 0.05f), ImVec2(c.x, c.y - r * 0.45f), col, th);
            dl->AddLine(ImVec2(c.x + r * 0.35f, c.y - r * 0.05f), ImVec2(c.x, c.y - r * 0.45f), col, th);
            break;
        }
        case NavIcon::Vault: {
            ImVec2 pts[5] = {
                {c.x, c.y - r},
                {c.x + r * 0.82f, c.y - r * 0.55f},
                {c.x + r * 0.65f, c.y + r * 0.42f},
                {c.x, c.y + r},
                {c.x - r * 0.65f, c.y + r * 0.42f},
            };
            dl->AddPolyline(pts, 5, col, ImDrawFlags_Closed, th);
            dl->AddCircleFilled(ImVec2(c.x, c.y - r * 0.08f), r * 0.22f, col, 16);
            break;
        }
        case NavIcon::Apps: {
            float g = r * 0.38f;
            float sz = r * 0.55f;
            dl->AddRect(ImVec2(c.x - g - sz * 0.5f, c.y - g - sz * 0.5f), ImVec2(c.x - g + sz * 0.5f, c.y - g + sz * 0.5f), col, 2.5f, 0, th);
            dl->AddRect(ImVec2(c.x + g - sz * 0.5f, c.y - g - sz * 0.5f), ImVec2(c.x + g + sz * 0.5f, c.y - g + sz * 0.5f), col, 2.5f, 0, th);
            dl->AddRect(ImVec2(c.x - g - sz * 0.5f, c.y + g - sz * 0.5f), ImVec2(c.x - g + sz * 0.5f, c.y + g + sz * 0.5f), col, 2.5f, 0, th);
            dl->AddRectFilled(ImVec2(c.x + g - sz * 0.5f, c.y + g - sz * 0.5f), ImVec2(c.x + g + sz * 0.5f, c.y + g + sz * 0.5f), col, 2.5f);
            break;
        }
        case NavIcon::Repos: {
            dl->AddCircle(c, r * 0.9f, col, 24, th);
            dl->AddLine(ImVec2(c.x - r * 0.9f, c.y), ImVec2(c.x + r * 0.9f, c.y), col, 1.3f);
            dl->AddLine(ImVec2(c.x, c.y - r * 0.9f), ImVec2(c.x, c.y + r * 0.9f), col, 1.3f);
            break;
        }
        case NavIcon::OnDevice: {
            dl->AddRect(ImVec2(c.x - r * 0.52f, c.y - r * 0.85f), ImVec2(c.x + r * 0.52f, c.y + r * 0.85f), col, 3.0f, 0, th);
            dl->AddCircleFilled(ImVec2(c.x, c.y + r * 0.55f), 1.6f, col, 12);
            dl->AddLine(ImVec2(c.x - r * 0.22f, c.y - r * 0.55f), ImVec2(c.x + r * 0.22f, c.y - r * 0.55f), col, 1.5f);
            break;
        }
        case NavIcon::Credits: {
            ImVec2 pts[8] = {
                {c.x, c.y - r},
                {c.x + r * 0.28f, c.y - r * 0.28f},
                {c.x + r, c.y},
                {c.x + r * 0.28f, c.y + r * 0.28f},
                {c.x, c.y + r},
                {c.x - r * 0.28f, c.y + r * 0.28f},
                {c.x - r, c.y},
                {c.x - r * 0.28f, c.y - r * 0.28f},
            };
            dl->AddPolyline(pts, 8, col, ImDrawFlags_Closed, th);
            break;
        }
    }
}

bool nav_pill_button(const char* label, NavIcon icon, bool active, float width, float height) {
    ImGui::PushID(label);
    ImVec2 pos = ImGui::GetCursorScreenPos();
    ImVec2 sz(width, height);
    bool clicked = ImGui::InvisibleButton("##nav", sz);
    bool hovered = ImGui::IsItemHovered();

    ImDrawList* dl = ImGui::GetWindowDrawList();
    ImVec2 p2(pos.x + sz.x, pos.y + sz.y);

    if (active) {
        draw_rounded_gradient_rect(dl, pos, p2, IM_COL32(124, 92, 255, 76), IM_COL32(0, 229, 255, 28), 11.0f);
        dl->AddRect(pos, p2, IM_COL32(124, 92, 255, 165), 11.0f, 0, 1.2f);
        dl->AddRectFilled(ImVec2(pos.x + 2, pos.y + 8), ImVec2(pos.x + 5.5f, p2.y - 8), colors::kCyan, 2.0f);
    } else if (hovered) {
        dl->AddRectFilled(pos, p2, IM_COL32(255, 255, 255, 16), 11.0f);
    }

    ImU32 icon_col = active ? colors::kCyan : (hovered ? colors::kTextPrimary : colors::kTextSecondary);
    ImU32 text_col = active ? colors::kTextPrimary : (hovered ? colors::kTextPrimary : colors::kTextSecondary);

    draw_nav_icon(dl, icon, ImVec2(pos.x + 24.0f, pos.y + height * 0.5f), 7.5f, icon_col);

    ImVec2 tsz = ImGui::CalcTextSize(label);
    dl->AddText(ImVec2(pos.x + 44.0f, pos.y + (height - tsz.y) * 0.5f), text_col, label);

    ImGui::PopID();
    return clicked;
}

void begin_glass_card(const char* id, ImVec2 size, bool glow_border) {
    ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0.071f, 0.086f, 0.153f, 0.84f));
    ImGui::PushStyleColor(ImGuiCol_Border, glow_border
                                               ? ImVec4(0.486f, 0.361f, 1.000f, 0.72f)
                                               : ImVec4(0.240f, 0.300f, 0.480f, 0.40f));
    ImGui::PushStyleVar(ImGuiStyleVar_ChildRounding, 16.0f);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(18, 16));
    ImGui::BeginChild(id, size, ImGuiChildFlags_Borders | ImGuiChildFlags_AlwaysUseWindowPadding);
}

void end_glass_card() {
    ImGui::EndChild();
    ImGui::PopStyleVar(2);
    ImGui::PopStyleColor(2);
}

bool aurora_button(const char* label, ImVec2 size, bool enabled) {
    ImGui::PushID(label);
    ImVec2 pos = ImGui::GetCursorScreenPos();
    if (size.x <= 0.0f) size.x = ImGui::GetContentRegionAvail().x;
    if (size.y <= 0.0f) size.y = 44.0f;

    bool clicked = ImGui::InvisibleButton("##aurora_btn", size);
    bool hovered = ImGui::IsItemHovered() && enabled;
    bool active = ImGui::IsItemActive() && enabled;

    ImDrawList* dl = ImGui::GetWindowDrawList();
    ImVec2 p2(pos.x + size.x, pos.y + size.y);

    if (!enabled) {
        dl->AddRectFilled(pos, p2, IM_COL32(45, 52, 78, 160), 12.0f);
        dl->AddRect(pos, p2, IM_COL32(90, 102, 145, 90), 12.0f, 0, 1.0f);
    } else {
        if (hovered) {
            dl->AddRect(ImVec2(pos.x - 2, pos.y - 2), ImVec2(p2.x + 2, p2.y + 2),
                        IM_COL32(0, 229, 255, 95), 14.0f, 0, 2.5f);
        }
        ImU32 c_left = active ? IM_COL32(102, 74, 224, 255) : (hovered ? IM_COL32(142, 110, 255, 255) : IM_COL32(124, 92, 255, 255));
        ImU32 c_right = active ? IM_COL32(0, 194, 224, 255) : (hovered ? IM_COL32(48, 240, 255, 255) : IM_COL32(0, 214, 245, 255));
        draw_rounded_gradient_rect(dl, pos, p2, c_left, c_right, 12.0f);
        dl->AddRect(pos, p2, IM_COL32(255, 255, 255, 60), 12.0f, 0, 1.0f);
    }

    ImVec2 tsz = ImGui::CalcTextSize(label);
    ImU32 tcol = enabled ? IM_COL32(10, 14, 26, 255) : colors::kTextSecondary;
    dl->AddText(ImVec2(pos.x + (size.x - tsz.x) * 0.5f, pos.y + (size.y - tsz.y) * 0.5f), tcol, label);

    ImGui::PopID();
    return enabled && clicked;
}

bool glass_button(const char* label, ImVec2 size) {
    ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.118f, 0.145f, 0.255f, 0.85f));
    ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0.180f, 0.220f, 0.370f, 0.95f));
    ImGui::PushStyleColor(ImGuiCol_ButtonActive, ImVec4(0.486f, 0.361f, 1.000f, 0.80f));
    ImGui::PushStyleVar(ImGuiStyleVar_FrameRounding, 10.0f);
    bool res = ImGui::Button(label, size);
    ImGui::PopStyleVar();
    ImGui::PopStyleColor(3);
    return res;
}

bool toggle_switch(const char* label, bool* value) {
    ImGui::PushID(label);
    ImVec2 p = ImGui::GetCursorScreenPos();
    ImDrawList* dl = ImGui::GetWindowDrawList();

    float height = 22.0f;
    float width = 42.0f;
    float radius = height * 0.5f;

    bool clicked = ImGui::InvisibleButton("##toggle", ImVec2(width, height));
    if (clicked) *value = !(*value);
    bool hovered = ImGui::IsItemHovered();

    ImU32 bg = *value
                   ? (hovered ? IM_COL32(142, 112, 255, 255) : colors::kViolet)
                   : (hovered ? IM_COL32(55, 65, 98, 255) : IM_COL32(38, 46, 74, 255));
    dl->AddRectFilled(p, ImVec2(p.x + width, p.y + height), bg, radius);
    if (*value) {
        dl->AddRect(p, ImVec2(p.x + width, p.y + height), IM_COL32(0, 229, 255, 130), radius, 0, 1.0f);
    }

    float knob_x = *value ? (p.x + width - radius) : (p.x + radius);
    dl->AddCircleFilled(ImVec2(knob_x, p.y + radius), radius - 3.0f, IM_COL32(248, 250, 255, 255), 24);

    ImGui::SameLine(0, 10.0f);
    ImGui::AlignTextToFramePadding();
    ImGui::SetCursorPosY(ImGui::GetCursorPosY() - 2.0f);
    ImGui::TextUnformatted(label);
    ImGui::PopID();
    return clicked;
}

bool segmented_switch(const char* id, const char* left_label, const char* right_label, bool* right_selected, float width) {
    ImGui::PushID(id);
    bool changed = false;
    ImVec2 pos = ImGui::GetCursorScreenPos();
    float h = 38.0f;
    float half = width * 0.5f;
    ImDrawList* dl = ImGui::GetWindowDrawList();

    dl->AddRectFilled(pos, ImVec2(pos.x + width, pos.y + h), IM_COL32(12, 15, 26, 255), 11.0f);
    dl->AddRect(pos, ImVec2(pos.x + width, pos.y + h), colors::kCardBorder, 11.0f, 0, 1.0f);

    // Highlight active segment
    ImVec2 seg_min = *right_selected ? ImVec2(pos.x + half + 3, pos.y + 3) : ImVec2(pos.x + 3, pos.y + 3);
    ImVec2 seg_max = *right_selected ? ImVec2(pos.x + width - 3, pos.y + h - 3) : ImVec2(pos.x + half - 3, pos.y + h - 3);
    dl->AddRectFilled(seg_min, seg_max, IM_COL32(124, 92, 255, 195), 9.0f);

    if (ImGui::InvisibleButton("##seg_l", ImVec2(half, h))) {
        if (*right_selected) { *right_selected = false; changed = true; }
    }
    ImGui::SameLine(0, 0);
    if (ImGui::InvisibleButton("##seg_r", ImVec2(half, h))) {
        if (!*right_selected) { *right_selected = true; changed = true; }
    }

    ImVec2 ls = ImGui::CalcTextSize(left_label);
    ImVec2 rs = ImGui::CalcTextSize(right_label);
    dl->AddText(ImVec2(pos.x + (half - ls.x) * 0.5f, pos.y + (h - ls.y) * 0.5f),
                !*right_selected ? colors::kTextPrimary : colors::kTextSecondary, left_label);
    dl->AddText(ImVec2(pos.x + half + (half - rs.x) * 0.5f, pos.y + (h - rs.y) * 0.5f),
                *right_selected ? colors::kTextPrimary : colors::kTextSecondary, right_label);

    ImGui::PopID();
    return changed;
}

void status_badge(const char* text, ImU32 bg_col, ImU32 text_col) {
    ImVec2 tsz = ImGui::CalcTextSize(text);
    ImVec2 pad(10, 4);
    ImVec2 pos = ImGui::GetCursorScreenPos();
    ImVec2 sz(tsz.x + pad.x * 2, tsz.y + pad.y * 2);
    ImDrawList* dl = ImGui::GetWindowDrawList();
    dl->AddRectFilled(pos, ImVec2(pos.x + sz.x, pos.y + sz.y), bg_col, sz.y * 0.5f);
    dl->AddText(ImVec2(pos.x + pad.x, pos.y + pad.y), text_col, text);
    ImGui::Dummy(sz);
}

void aurora_progress_bar(float fraction, ImVec2 size, const char* overlay_text) {
    fraction = std::clamp(fraction, 0.0f, 1.0f);
    if (size.x <= 0.0f) size.x = ImGui::GetContentRegionAvail().x;
    ImVec2 pos = ImGui::GetCursorScreenPos();
    ImVec2 p2(pos.x + size.x, pos.y + size.y);
    ImDrawList* dl = ImGui::GetWindowDrawList();

    dl->AddRectFilled(pos, p2, IM_COL32(16, 20, 36, 255), size.y * 0.5f);
    if (fraction > 0.005f) {
        float fw = std::max(size.y, size.x * fraction);
        ImVec2 fp2(pos.x + fw, p2.y);
        draw_rounded_gradient_rect(dl, pos, fp2, colors::kViolet, colors::kCyan, size.y * 0.5f);
    }
    dl->AddRect(pos, p2, colors::kCardBorder, size.y * 0.5f, 0, 1.0f);
    if (overlay_text && overlay_text[0] != '\0') {
        ImVec2 tsz = ImGui::CalcTextSize(overlay_text);
        dl->AddText(ImVec2(pos.x + (size.x - tsz.x) * 0.5f, pos.y + (size.y - tsz.y) * 0.5f),
                    colors::kTextPrimary, overlay_text);
    }
    ImGui::Dummy(size);
}

void draw_circular_aurora_avatar(const GlTexture& tex, float diameter, float time_sec, bool animate_halo) {
    ImVec2 pos = ImGui::GetCursorScreenPos();
    ImDrawList* dl = ImGui::GetWindowDrawList();
    float r = diameter * 0.5f;
    ImVec2 center(pos.x + r, pos.y + r);

    // Outer ambient aurora glow
    draw_radial_glow(dl, center, r * 1.48f, colors::kViolet, 0.28f);
    draw_radial_glow(dl, ImVec2(center.x + 8, center.y + 8), r * 1.32f, colors::kCyan, 0.16f);

    // Animated rotating segmented gradient ring
    constexpr int kSegs = 64;
    float phase = animate_halo ? time_sec * 1.1f : 0.0f;
    for (int i = 0; i < kSegs; ++i) {
        float a0 = (static_cast<float>(i) / kSegs) * 6.2831853f;
        float a1 = (static_cast<float>(i + 1) / kSegs) * 6.2831853f;
        float wave = 0.5f + 0.5f * std::sin(a0 + phase);
        int red   = static_cast<int>(124 * (1.0f - wave) + 0 * wave);
        int green = static_cast<int>(92 * (1.0f - wave) + 229 * wave);
        int blue  = static_cast<int>(255);
        ImVec2 p0(center.x + std::cos(a0) * (r + 3.5f), center.y + std::sin(a0) * (r + 3.5f));
        ImVec2 p1(center.x + std::cos(a1) * (r + 3.5f), center.y + std::sin(a1) * (r + 3.5f));
        dl->AddLine(p0, p1, IM_COL32(red, green, blue, 235), 3.5f);
    }

    // Draw circularly-clipped texture using ImGui's AddImageRounded (radius = half diameter!)
    if (tex.valid()) {
        dl->AddImageRounded(
            static_cast<ImTextureID>(static_cast<uintptr_t>(tex.id)),
            pos, ImVec2(pos.x + diameter, pos.y + diameter),
            ImVec2(0, 0), ImVec2(1, 1),
            IM_COL32(255, 255, 255, 255),
            r);
    } else {
        dl->AddCircleFilled(center, r, colors::kCardBgElevated, 64);
    }

    ImGui::Dummy(ImVec2(diameter, diameter));
}

void draw_rounded_image(const GlTexture& tex, ImVec2 size, float rounding) {
    ImVec2 pos = ImGui::GetCursorScreenPos();
    ImDrawList* dl = ImGui::GetWindowDrawList();
    if (tex.valid()) {
        dl->AddImageRounded(
            static_cast<ImTextureID>(static_cast<uintptr_t>(tex.id)),
            pos, ImVec2(pos.x + size.x, pos.y + size.y),
            ImVec2(0, 0), ImVec2(1, 1),
            IM_COL32(255, 255, 255, 255),
            rounding);
    } else {
        dl->AddRectFilled(pos, ImVec2(pos.x + size.x, pos.y + size.y), colors::kCardBgElevated, rounding);
    }
    ImGui::Dummy(size);
}

} // namespace sidelio::ui
