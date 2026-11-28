#pragma once

#include <string_view>

namespace frameeagle {

struct HudAssets {
  static std::string_view index_html();
  static std::string_view app_css();
  static std::string_view app_js();
};

} // namespace frameeagle
