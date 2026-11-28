#pragma once

#include <cstdint>
#include <string>

namespace frameeagle {

class HudServer {
public:
  // Starts a 127.0.0.1-only HTTP server serving the sh. industries dark HUD.
  static int serve(uint16_t port = 7684, bool open_browser = false);
};

} // namespace frameeagle
