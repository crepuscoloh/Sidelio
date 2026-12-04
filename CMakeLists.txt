cmake_minimum_required(VERSION 3.20)
project(Sidelio VERSION 1.1.3 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(SIDELIO_BUILD_DESKTOP "Build Sidelio Desktop GUI (Windows/Linux/macOS)" ON)
option(SIDELIO_BUILD_CLI "Build sidelio-cli" ON)
option(SIDELIO_BUILD_SERVER "Build sidelio-server (OTA & Zero-Trust Relay)" ON)
option(SIDELIO_BUILD_TESTS "Build core unit tests" ON)

if(APPLE)
    enable_language(OBJCXX)
endif()

if(MSVC)
    add_compile_definitions(NOMINMAX WIN32_LEAN_AND_MEAN _CRT_SECURE_NO_WARNINGS)
    add_compile_options(/utf-8 /W3)
else()
    add_compile_options(-Wall -Wextra -Wno-unused-parameter)
endif()

find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)

# ===================== miniz (ZIP/DEFLATE) =====================
add_library(miniz STATIC third_party/miniz/miniz.c)
target_include_directories(miniz PUBLIC third_party/miniz)
if(NOT MSVC)
    target_compile_options(miniz PRIVATE -Wno-all)
endif()

# ===================== sidelio_core (C++20 Engine) =====================
add_library(sidelio_core STATIC
    core/src/plist.cpp
    core/src/zip_archive.cpp
    core/src/crypto.cpp
    core/src/macho_signer.cpp
    core/src/ipa_patcher.cpp
    core/src/anisette.cpp
    core/src/apple_auth.cpp
    core/src/usbmux.cpp
    core/src/lockdown.cpp
    core/src/afc.cpp
    core/src/instproxy.cpp
    core/src/vault.cpp
    core/src/repo_store.cpp
    core/src/ota_relay.cpp
    core/src/sidelio_engine.cpp
)

target_include_directories(sidelio_core
    PUBLIC
        core/include
    PRIVATE
        third_party/httplib
        third_party/nlohmann
        third_party/stb
)

target_link_libraries(sidelio_core
    PUBLIC
        OpenSSL::SSL
        OpenSSL::Crypto
        miniz
        Threads::Threads
)

if(WIN32)
    target_link_libraries(sidelio_core PUBLIC ws2_32 crypt32)
endif()

# ===================== sidelio-cli =====================
if(SIDELIO_BUILD_CLI)
    add_executable(sidelio-cli cli/main.cpp)
    target_link_libraries(sidelio-cli PRIVATE sidelio_core)
endif()

# ===================== sidelio-server =====================
if(SIDELIO_BUILD_SERVER)
    add_executable(sidelio-server server/main.cpp)
    target_link_libraries(sidelio-server PRIVATE sidelio_core)
endif()

# ===================== Sidelio Desktop GUI =====================
if(SIDELIO_BUILD_DESKTOP)
    find_package(OpenGL REQUIRED)
    find_package(glfw3 QUIET)
    if(NOT glfw3_FOUND)
        include(FetchContent)
        set(GLFW_BUILD_DOCS OFF CACHE BOOL "" FORCE)
        set(GLFW_BUILD_TESTS OFF CACHE BOOL "" FORCE)
        set(GLFW_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
        FetchContent_Declare(
            glfw
            GIT_REPOSITORY https://github.com/glfw/glfw.git
            GIT_TAG 3.4
        )
        FetchContent_MakeAvailable(glfw)
    endif()

    add_library(imgui STATIC
        third_party/imgui/imgui.cpp
        third_party/imgui/imgui_draw.cpp
        third_party/imgui/imgui_tables.cpp
        third_party/imgui/imgui_widgets.cpp
        third_party/imgui/backends/imgui_impl_glfw.cpp
        third_party/imgui/backends/imgui_impl_opengl3.cpp
    )
    target_include_directories(imgui PUBLIC third_party/imgui third_party/imgui/backends)
    target_link_libraries(imgui PUBLIC glfw OpenGL::GL)
    if(NOT MSVC)
        target_compile_options(imgui PRIVATE -Wno-all)
    endif()

    set(DESKTOP_SOURCES
        desktop/src/main.cpp
        desktop/src/embedded_assets.cpp
        desktop/src/ui_theme.cpp
        desktop/src/app_ui.cpp
    )

    if(APPLE)
        list(APPEND DESKTOP_SOURCES desktop/src/file_dialog_mac.mm)
    else()
        list(APPEND DESKTOP_SOURCES desktop/src/file_dialog.cpp)
    endif()

    if(WIN32)
        list(APPEND DESKTOP_SOURCES desktop/platform/windows/sidelio.rc)
        add_executable(Sidelio WIN32 ${DESKTOP_SOURCES})
    else()
        add_executable(Sidelio ${DESKTOP_SOURCES})
    endif()

    target_include_directories(Sidelio PRIVATE
        desktop/src
        third_party/stb
    )
    target_link_libraries(Sidelio PRIVATE sidelio_core imgui OpenGL::GL)

    if(WIN32)
        target_link_libraries(Sidelio PRIVATE comdlg32 shell32)
    elseif(APPLE)
        target_link_libraries(Sidelio PRIVATE
            "-framework Cocoa"
            "-framework IOKit"
            "-framework CoreVideo"
            "-framework OpenGL"
        )
    endif()
endif()

# ===================== Tests =====================
if(SIDELIO_BUILD_TESTS)
    enable_testing()
    add_executable(test_core tests/test_core.cpp)
    target_include_directories(test_core PRIVATE third_party/httplib)
    target_link_libraries(test_core PRIVATE sidelio_core)
    add_test(NAME SidelioCoreTests COMMAND test_core)
endif()
