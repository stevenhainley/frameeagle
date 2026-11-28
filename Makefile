BUILD_DIR ?= build
ASAN_DIR  ?= build-asan
JOBS      ?= $(shell sysctl -n hw.ncpu 2>/dev/null || nproc 2>/dev/null || echo 4)

.PHONY: all release sanitize test clean hud score safe-test

all: release

release:
	cmake -B $(BUILD_DIR) -DCMAKE_BUILD_TYPE=Release -DFRAMEEAGLE_SANITIZE=OFF
	cmake --build $(BUILD_DIR) -j $(JOBS)

sanitize:
	cmake -B $(ASAN_DIR) -DCMAKE_BUILD_TYPE=Debug -DFRAMEEAGLE_SANITIZE=ON
	cmake --build $(ASAN_DIR) -j $(JOBS)
	ctest --test-dir $(ASAN_DIR) --output-on-failure

test: release
	ctest --test-dir $(BUILD_DIR) --output-on-failure

score: release
	./$(BUILD_DIR)/frameeagle score

safe-test: release
	./$(BUILD_DIR)/frameeagle test

hud: release
	./$(BUILD_DIR)/frameeagle hud

clean:
	rm -rf $(BUILD_DIR) $(ASAN_DIR) dist
