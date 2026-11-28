#pragma once

#include <string>
#include <vector>

namespace frameeagle {

class EagleArt {
public:
  // gaze_phase: 0 = center lock, 1 = scan right, 2 = center, 3 = scan left, 4 = blink
  // alert: false = #C6FF3D sh. electric lime eye; true = #FF453A crimson target-lock eye
  static std::vector<std::string> render_ansi_eagle(int gaze_phase, bool alert);

  // Renders HTML-safe ASCII lines (with <b> tags around the glowing iris/reticle) for Web HUD ASCII plate
  static std::string render_html_ascii_plate(int gaze_phase, bool alert);
};

} // namespace frameeagle
