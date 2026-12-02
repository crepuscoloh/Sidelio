#pragma once

#include "app_state.hpp"

#include <string>

namespace sidelio::ui {

void init_app_ui(AppState& state);
void shutdown_app_ui(AppState& state);
void handle_dropped_file(AppState& state, const std::string& path);
void render_app_ui(AppState& state, float dt, float time_sec);

} // namespace sidelio::ui
