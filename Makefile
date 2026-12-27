CXX      := g++
ARCH_FLAGS ?= -march=native
CXXFLAGS := -std=c++20 -O3 -Wall -Wextra -Werror $(ARCH_FLAGS) -Iinclude -pthread
SANFLAGS := -std=c++20 -O1 -g -Wall -Wextra -Werror -Iinclude -pthread
SCALAR_FLAGS := -std=c++20 -O3 -Wall -Wextra -Werror -mno-avx2 -Iinclude -pthread

BUILD_DIR := build

.PHONY: all lib test asan tsan scalar test-python bench clean

all: $(BUILD_DIR)/oxnb_kv_server $(BUILD_DIR)/liboxnb_kv.so $(BUILD_DIR)/test_kv $(BUILD_DIR)/bench_kv

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/oxnb_kv_server: src/oxnb_kv_server.cpp include/oxnb/kv/*.hpp | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) src/oxnb_kv_server.cpp -o $@

lib: $(BUILD_DIR)/liboxnb_kv.so
$(BUILD_DIR)/liboxnb_kv.so: src/c_api.cpp include/oxnb/kv/*.hpp | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -shared -fPIC src/c_api.cpp -o $@

$(BUILD_DIR)/test_kv: tests/test_kv.cpp include/oxnb/kv/*.hpp | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) tests/test_kv.cpp -o $@

$(BUILD_DIR)/bench_kv: bench/bench_kv.cpp include/oxnb/kv/*.hpp | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) bench/bench_kv.cpp -o $@

test: $(BUILD_DIR)/test_kv
	./$(BUILD_DIR)/test_kv

asan: | $(BUILD_DIR)
	$(CXX) $(SANFLAGS) -fsanitize=address,undefined tests/test_kv.cpp -o $(BUILD_DIR)/test_kv_asan
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 ./$(BUILD_DIR)/test_kv_asan
	$(CXX) $(SANFLAGS) -fsanitize=address,undefined src/oxnb_kv_server.cpp -o $(BUILD_DIR)/oxnb_kv_server_asan

tsan: | $(BUILD_DIR)
	$(CXX) $(SANFLAGS) -fsanitize=thread tests/test_kv.cpp -o $(BUILD_DIR)/test_kv_tsan
	./$(BUILD_DIR)/test_kv_tsan

scalar: | $(BUILD_DIR)
	$(CXX) $(SCALAR_FLAGS) tests/test_kv.cpp -o $(BUILD_DIR)/test_kv_scalar
	./$(BUILD_DIR)/test_kv_scalar

test-python: $(BUILD_DIR)/oxnb_kv_server $(BUILD_DIR)/liboxnb_kv.so
	python3 python/test_server_e2e.py

bench: $(BUILD_DIR)/bench_kv
	./$(BUILD_DIR)/bench_kv

clean:
	rm -rf $(BUILD_DIR)
