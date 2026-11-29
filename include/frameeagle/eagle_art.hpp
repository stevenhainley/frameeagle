#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace frameeagle {

struct EagleEyeParams {
  double gx = 0.0;            // 3D horizontal gaze (-0.55 .. +0.55)
  double gy = 0.0;            // 3D vertical gaze (-0.40 .. +0.40)
  double blink = 0.0;         // Eyelid closure (0.0 = open, 1.0 = shut)
  double threat = 0.0;        // 0.0 = Trusted (#C6FF3D lime-gold), 1.0 = Intercepted (#FF3B30 crimson)
  double squint = 0.0;        // Raptor supraorbital focus squint (0.0 .. 1.0)
  double pupil_radius = 0.19; // Angular pupil radius in radians (~0.11 .. 0.25)
};

struct EagleCellSample {
  uint8_t fg_r = 0;
  uint8_t fg_g = 0;
  uint8_t fg_b = 0;
  uint8_t bg_r = 0;
  uint8_t bg_g = 0;
  uint8_t bg_b = 0;
  char glyph = ' ';
};

class EagleArt {
public:
  // Evaluates a single normalized cell (u, v) of the procedural 3D Raymarched Anatomical Eagle Eye.
  static EagleCellSample shade_eye_cell(double u, double v, int col, int row, const EagleEyeParams& params);

  // Renders a full-bleed 24-bit TrueColor ANSI (\x1b[38;2;R;G;B;48;2;r;g;bm) 3D Eagle Eye
  // sized dynamically to (cols x rows), compensating for ~1:2.05 terminal glyph aspect ratio.
  static std::vector<std::string> render_ansi_eagle_eye(int cols, int rows, const EagleEyeParams& params);

  // Convenience wrapper mapping discrete gaze_phase (0..4) + alert state to a crisp ANSI Eagle Eye.
  static std::vector<std::string> render_ansi_eagle(int gaze_phase, bool alert);

  // Renders HTML-safe procedural ASCII Eagle Eye plate (with <b> tags on iris/highlight) for Web HUD text mode.
  static std::string render_html_ascii_plate(int gaze_phase, bool alert);
};

} // namespace frameeagle
