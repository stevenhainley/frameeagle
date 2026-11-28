#pragma once

#include <string>

namespace frameeagle {

class TuiWatch {
public:
  // Runs live interactive ANSI radar with animated #C6FF3D Eagle Eye.
  // If single_frame == true, prints one full rendered frame to stdout and exits 0.
  static int run(const std::string& iface, bool single_frame = false);
};

} // namespace frameeagle
