#include "app_state.hpp"
#include "app_ui.hpp"
#include "embedded_assets.hpp"
#include "ui_theme.hpp"

#include "imgui.h"
#include "backends/imgui_impl_glfw.h"
#include "backends/imgui_impl_opengl3.h"
#include "stb_image.h"

#if defined(__APPLE__)
#define GL_SILENCE_DEPRECATION
#endif
#include <GLFW/glfw3.h>

#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#if defined(_WIN32)
#include <windows.h>
#endif

namespace {

sidelio::ui::AppState* g_state = nullptr;

void on_drop(GLFWwindow*, int count, const char** paths) {
    if (!g_state) return;
    for (int i = 0; i < count; ++i) {
        if (paths[i]) sidelio::ui::handle_dropped_file(*g_state, paths[i]);
    }
}

void save_framebuffer_ppm(const std::string& path, int w, int h) {
    std::vector<uint8_t> pixels(static_cast<size_t>(w) * static_cast<size_t>(h) * 3);
    glPixelStorei(GL_PACK_ALIGNMENT, 1);
    glReadPixels(0, 0, w, h, GL_RGB, GL_UNSIGNED_BYTE, pixels.data());
    std::ofstream ofs(path, std::ios::binary);
    ofs << "P6\n" << w << " " << h << "\n255\n";
    for (int y = h - 1; y >= 0; --y) {
        ofs.write(reinterpret_cast<const char*>(pixels.data() + static_cast<size_t>(y) * w * 3), w * 3);
    }
}

} // namespace

int main(int argc, char** argv) {
    std::string capture_dir;
    for (int i = 1; i + 1 < argc; ++i) {
        if (std::strcmp(argv[i], "--capture-screenshots") == 0) {
            capture_dir = argv[i + 1];
        }
    }

    if (!glfwInit()) {
        std::fprintf(stderr, "Failed to initialize GLFW\n");
        return 1;
    }

#if defined(__APPLE__)
    const char* glsl_version = "#version 150";
    glfwWindowHint(GLFW_CONTEXT_VERSION_MAJOR, 3);
    glfwWindowHint(GLFW_CONTEXT_VERSION_MINOR, 2);
    glfwWindowHint(GLFW_OPENGL_PROFILE, GLFW_OPENGL_CORE_PROFILE);
    glfwWindowHint(GLFW_OPENGL_FORWARD_COMPAT, GL_TRUE);
#else
    const char* glsl_version = "#version 130";
    glfwWindowHint(GLFW_CONTEXT_VERSION_MAJOR, 3);
    glfwWindowHint(GLFW_CONTEXT_VERSION_MINOR, 0);
#endif

    GLFWwindow* window = glfwCreateWindow(1260, 800, "Sidelio — iOS Sideloading Studio", nullptr, nullptr);
    if (!window) {
        glfwTerminate();
        return 1;
    }
    glfwSetWindowSizeLimits(window, 980, 660, GLFW_DONT_CARE, GLFW_DONT_CARE);
    glfwMakeContextCurrent(window);
    glfwSwapInterval(1);

    // Set window icon from embedded Sidelio icon PNG
    {
        int iw = 0, ih = 0, ich = 0;
        unsigned char* pix = stbi_load_from_memory(
            sidelio::assets::kSidelioIcon,
            static_cast<int>(sidelio::assets::kSidelioIconSize),
            &iw, &ih, &ich, 4);
        if (pix) {
            GLFWimage img{iw, ih, pix};
            glfwSetWindowIcon(window, 1, &img);
            stbi_image_free(pix);
        }
    }

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    io.IniFilename = nullptr;
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;

    float xscale = 1.0f, yscale = 1.0f;
    glfwGetWindowContentScale(window, &xscale, &yscale);

    sidelio::ui::AppState state;
    g_state = &state;
    sidelio::ui::apply_obsidian_aurora_theme(state.fonts, xscale);

    ImGui_ImplGlfw_InitForOpenGL(window, true);
    ImGui_ImplOpenGL3_Init(glsl_version);
    glfwSetDropCallback(window, on_drop);

    sidelio::ui::init_app_ui(state);

    double last_time = glfwGetTime();
    int capture_step = 0;
    const sidelio::ui::Page capture_pages[] = {
        sidelio::ui::Page::Studio,
        sidelio::ui::Page::Vault,
        sidelio::ui::Page::OnDevice,
        sidelio::ui::Page::Credits,
    };
    const char* capture_names[] = {"studio.ppm", "vault.ppm", "ondevice.ppm", "credits.ppm"};

    while (!glfwWindowShouldClose(window)) {
        glfwPollEvents();
        double now = glfwGetTime();
        float dt = static_cast<float>(now - last_time);
        last_time = now;

        if (!capture_dir.empty()) {
            if (capture_step / 3 < 4) {
                state.active_page = capture_pages[capture_step / 3];
            } else {
                break;
            }
        }

        ImGui_ImplOpenGL3_NewFrame();
        ImGui_ImplGlfw_NewFrame();
        ImGui::NewFrame();

        sidelio::ui::render_app_ui(state, dt, static_cast<float>(now));

        ImGui::Render();
        int fb_w = 0, fb_h = 0;
        glfwGetFramebufferSize(window, &fb_w, &fb_h);
        glViewport(0, 0, fb_w, fb_h);
        glClearColor(0.027f, 0.027f, 0.031f, 1.0f);
        glClear(GL_COLOR_BUFFER_BIT);
        ImGui_ImplOpenGL3_RenderDrawData(ImGui::GetDrawData());

        if (!capture_dir.empty()) {
            if (capture_step % 3 == 2) {
                std::filesystem::create_directories(capture_dir);
                save_framebuffer_ppm((std::filesystem::path(capture_dir) / capture_names[capture_step / 3]).string(), fb_w, fb_h);
            }
            ++capture_step;
        }

        glfwSwapBuffers(window);
    }

    sidelio::ui::shutdown_app_ui(state);
    g_state = nullptr;

    ImGui_ImplOpenGL3_Shutdown();
    ImGui_ImplGlfw_Shutdown();
    ImGui::DestroyContext();
    glfwDestroyWindow(window);
    glfwTerminate();
    return 0;
}

#if defined(_WIN32)
int WINAPI WinMain(HINSTANCE, HINSTANCE, LPSTR, int) {
    return main(__argc, __argv);
}
#endif
