#include "frameeagle/eagle_art.hpp"

#include <sstream>

namespace frameeagle {

namespace {

// 24-bit TrueColor ANSI sequences matching sh. industries palette:
//   Bone/Feather highlight: #EAE8E1 (234, 232, 225)
//   Slate/Armor midtone:    #7D8597 (125, 133, 151)
//   Electric Lime Eye:      #C6FF3D (198, 255, 61)
//   Crimson Alert Eye:      #FF453A (255, 69, 58)
constexpr const char* kReset   = "\033[0m";
constexpr const char* kFeather = "\033[38;2;226;230;240m";
constexpr const char* kShadow  = "\033[38;2;108;118;146m";
constexpr const char* kLime    = "\033[1;38;2;198;255;61m";
constexpr const char* kCrimson = "\033[1;38;2;255;69;58m";

std::string build_eye_token(int gaze_phase, bool alert, bool ansi, const char* body_restore) {
  const char* hi = ansi ? (alert ? kCrimson : kLime) : "<b>";
  const char* lo = ansi ? body_restore : "</b>";

  if (gaze_phase == 4) {
    // Crisp cybernetic blink line
    return std::string(hi) + "====" + lo;
  }
  if (alert) {
    // Crimson target-lock reticle
    return std::string(hi) + "<(+)>" + lo;
  }
  switch (gaze_phase % 4) {
    case 1:  return std::string(hi) + "( o*)" + lo; // scan right
    case 3:  return std::string(hi) + "(*o )" + lo; // scan left
    default: return std::string(hi) + "( @ )" + lo; // center all-seeing iris
  }
}

} // namespace

std::vector<std::string> EagleArt::render_ansi_eagle(int gaze_phase, bool alert) {
  std::string eye = build_eye_token(gaze_phase, alert, true, kFeather);
  const char* rim = alert ? kCrimson : kLime;

  std::vector<std::string> lines;
  lines.reserve(18);
  lines.push_back(std::string(kShadow)  + "              .:::///+ossyyhhddmmmNNNNNmmddhyo+/:." + kReset);
  lines.push_back(std::string(kShadow)  + "          .:/osyhddmNNNNMMMMMMMMMMMMMMMMMMMMMMNNmhs/." + kReset);
  lines.push_back(std::string(kFeather) + "        ./ydmNNNMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMNdy:" + kReset);
  lines.push_back(std::string(kFeather) + "      .+hmNMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMNy." + kReset);
  lines.push_back(std::string(kFeather) + "     :dNMMMMMMMMMMMMMNmddhhhhhhhhhddmNMMMMMMMMMMMMMMMMMMm:" + kReset);
  lines.push_back(std::string(kFeather) + "    /mMMMMMMMMMMMNdhyo+//::::::::://+osyhdNMMMMMMMMMMMMMMN/" + kReset);
  lines.push_back(std::string(kFeather) + "   .dMMMMMMMMMNdy+::" + rim + "----.[ RETICLE ].----" + kFeather + ":/ydNMMMMMMMMMMMMd." + kReset);
  lines.push_back(std::string(kFeather) + "   yMMMMMMMMMNh/  " + rim + ".+/" + kFeather + "   \\\\________//   " + rim + "\\+." + kFeather + "  :dMMMMMMMMMMMMMy" + kReset);
  lines.push_back(std::string(kFeather) + "  :NMMMMMMMMMd.   " + rim + "|" + kFeather + "    ==" + eye + "==     " + rim + "|" + kFeather + "   :NMMMMMMMMMMMMN:" + kReset);
  lines.push_back(std::string(kFeather) + " .dMMMMMMMMMN/    " + rim + "'+\\" + kFeather + "   //~~~~~~~~\\\\   " + rim + "/+'" + kFeather + "   .mMMMMMMMMMMMMm." + kReset);
  lines.push_back(std::string(kFeather) + " /NMMMMMMNdh+:::::::" + rim + "----------------" + kFeather + ":::::::ohNMMMMMMMMMMMMN/" + kReset);
  lines.push_back(std::string(kFeather) + ".mMMMMMNy/..-/+osyyhddmmmmmmmmmmmmdddhyyso+/-`:yNMMMMMMMMMm." + kReset);
  lines.push_back(std::string(kFeather) + ":NMMMNd+. ./ydmNNNNNNNNNNNNNNNNNNNNNNNNMMMNdy/` :dMMMMMMMMN:" + kReset);
  lines.push_back(std::string(kFeather) + "yMMMmo` .ohNNNNmhyso+//::::::::://+osyhdmNMMMNy. .hMMMMMMMMy" + kReset);
  lines.push_back(std::string(kFeather) + "mMMh-  :dNNNd+:.                        .:+dNMMm: `sMMMMMMMm" + kReset);
  lines.push_back(std::string(kFeather) + "NMd.  .mMMmo`                              `omMMm.  oMMMMMMN" + kReset);
  lines.push_back(std::string(kShadow)  + "yh:   :MMN/    [ sh. industries // EAGLE ]   /NMm:   /dMMMMy" + kReset);
  lines.push_back(std::string(kShadow)  + "      `+o-                                    -o+`     .+o:" + kReset);
  return lines;
}

std::string EagleArt::render_html_ascii_plate(int gaze_phase, bool alert) {
  std::string eye = build_eye_token(gaze_phase, alert, false, "");
  std::ostringstream oss;
  oss << "\n"
      << "                  . . : : / / / + + + * * * # # % % @ @ % # * + : .\n"
      << "              . : / + * # % @ @ @ @ @ @ @ @ @ @ @ @ @ @ @ @ @ % # + : .\n"
      << "           . / * # @ @ @ @ @ @ @ @ @ @ @ @ @ @ @ @ @ @ @ @ @ @ @ @ @ % + .\n"
      << "         : * % @ @ @ @ @ @ @ @ @ @ @ @ @ @ @ @ @ @ @ @ @ @ @ @ @ @ @ @ @ # :\n"
      << "       . # @ @ @ @ @ @ @ @ @ % # * + + : : : : : : + + * # % @ @ @ @ @ @ @ % .\n"
      << "      / @ @ @ @ @ @ @ % # + : . .                       . . : + # % @ @ @ @ @ /\n"
      << "     * @ @ @ @ @ @ # :       . - - - [ S H . E Y E ] - - - .     : # @ @ @ @ @ *\n"
      << "    + @ @ @ @ @ % :        / +       \\\\===========//       + \\     : % @ @ @ @ +\n"
      << "   . % @ @ @ @ # .        |          == " << eye << " ==          |     . # @ @ @ @ .\n"
      << "   : @ @ @ @ @ +          \\ +        //~~~~~~~~~~~\\\\       + /       + @ @ @ @ :\n"
      << "   + @ @ @ % + : : : . .   ' - - - - - - - - - - - - - - - '   . . : + % @ @ @ +\n"
      << "  . # @ @ # :   . : / + * # % % @ @ @ @ @ @ @ @ @ @ % % # * + : .   : # @ @ @ .\n"
      << "  : % @ % :   . / # @ @ @ @ @ @ % # * + : : : + * # % @ @ @ @ % / .   : % @ @ :\n"
      << "  + @ @ +   . * @ @ @ % # + : .                       . : + # @ @ * .   + @ @ +\n"
      << "  # @ # .   / @ @ # : .                                     . : # @ /   . # @ #\n"
      << "  % @ :    : @ @ +                                               + @ :    : @ %\n"
      << "  * + .    + @ # .          [ F R A M E   E A G L E ]            . # +    . + *\n"
      << "   .       . + :            [ A L L - S E E I N G   L 2 ]          : .       .\n";
  return oss.str();
}

} // namespace frameeagle
