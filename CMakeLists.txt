cmake_minimum_required(VERSION 3.20)
project(FrameEagle VERSION 0.2.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(FRAMEEAGLE_SANITIZE "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(FRAMEEAGLE_BUILD_TESTS "Build FrameEagle unit and boundary test suite" ON)

find_package(Threads REQUIRED)
find_package(CURL REQUIRED)

# Locate libpcap across macOS SDK, Homebrew, and Linux distributions
find_path(PCAP_INCLUDE_DIR NAMES pcap/pcap.h pcap.h)
find_library(PCAP_LIBRARY NAMES pcap REQUIRED)
if(NOT PCAP_INCLUDE_DIR)
  message(FATAL_ERROR "libpcap headers not found (install libpcap-dev on Linux or Xcode CLT on macOS)")
endif()

# Locate OpenSSL (optional on macOS where Homebrew puts it in /opt/homebrew/opt/openssl@3)
if(APPLE AND NOT OPENSSL_ROOT_DIR)
  foreach(_cand "/opt/homebrew/opt/openssl@3" "/opt/homebrew/opt/openssl" "/usr/local/opt/openssl@3" "/usr/local/opt/openssl")
    if(EXISTS "${_cand}/include/openssl/ssl.h")
      set(OPENSSL_ROOT_DIR "${_cand}")
      break()
    endif()
  endforeach()
endif()
find_package(OpenSSL QUIET)

set(FRAMEEAGLE_CORE_SOURCES
  src/sha256.cpp
  src/json.cpp
  src/oui.cpp
  src/audit.cpp
  src/passport.cpp
  src/pcap_dissector.cpp
  src/pcap_generator.cpp
  src/route_guard.cpp
  src/split_truth.cpp
  src/scorer.cpp
  src/ocsf.cpp
  src/guard_link.cpp
  src/eagle_art.cpp
  src/tui_watch.cpp
  src/hud_assets.cpp
  src/hud_server.cpp
)

add_library(frameeagle_core STATIC ${FRAMEEAGLE_CORE_SOURCES})
target_include_directories(frameeagle_core PUBLIC
  ${CMAKE_CURRENT_SOURCE_DIR}/include
  ${PCAP_INCLUDE_DIR}
)
target_compile_definitions(frameeagle_core PUBLIC
  FRAMEEAGLE_VERSION="${PROJECT_VERSION}"
)

target_compile_options(frameeagle_core PUBLIC
  -Wall
  -Wextra
  -Wpedantic
  -Werror
  -Wno-missing-field-initializers
)

# GCC's -Wmaybe-uninitialized reports false positives inside std::variant at -O2+
# (seen with GCC 15 on JsonValue). Keep the warning visible, but don't fail the build on it.
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
  target_compile_options(frameeagle_core PUBLIC -Wno-error=maybe-uninitialized)
endif()

if(FRAMEEAGLE_SANITIZE)
  target_compile_options(frameeagle_core PUBLIC -fsanitize=address,undefined -fno-omit-frame-pointer -O1 -g)
  target_link_options(frameeagle_core PUBLIC -fsanitize=address,undefined -fno-omit-frame-pointer)
endif()

target_link_libraries(frameeagle_core PUBLIC
  ${PCAP_LIBRARY}
  CURL::libcurl
  Threads::Threads
)

if(OpenSSL_FOUND)
  target_compile_definitions(frameeagle_core PUBLIC FRAMEEAGLE_HAS_OPENSSL=1)
  target_link_libraries(frameeagle_core PUBLIC OpenSSL::SSL OpenSSL::Crypto)
else()
  target_compile_definitions(frameeagle_core PUBLIC FRAMEEAGLE_HAS_OPENSSL=0)
endif()

add_executable(frameeagle src/main.cpp)
target_link_libraries(frameeagle PRIVATE frameeagle_core)

if(FRAMEEAGLE_BUILD_TESTS)
  enable_testing()
  add_executable(test_frameeagle tests/test_frameeagle.cpp)
  target_link_libraries(test_frameeagle PRIVATE frameeagle_core)
  target_compile_definitions(test_frameeagle PRIVATE
    FRAMEEAGLE_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}"
  )
  add_test(NAME frameeagle_tests COMMAND test_frameeagle)
endif()

install(TARGETS frameeagle RUNTIME DESTINATION bin)
