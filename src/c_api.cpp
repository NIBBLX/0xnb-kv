#include "oxnb/kv/engine.hpp"
#include <cstdlib>
#include <cstring>
#include <string>

using namespace oxnb::kv;

extern "C" {

void* oxnb_kv_create(uint32_t num_shards, uint64_t max_memory_bytes, const char* data_dir) {
    EngineConfig cfg;
    cfg.num_shards = num_shards == 0 ? 1 : num_shards;
    cfg.max_memory_bytes = static_cast<size_t>(max_memory_bytes);
    if (data_dir && data_dir[0] != '\0') cfg.data_dir = data_dir;
    return new Engine(std::move(cfg));
}

void oxnb_kv_destroy(void* handle) {
    delete static_cast<Engine*>(handle);
}

int oxnb_kv_set(void* handle, const char* key, size_t klen, const char* val, size_t vlen, int64_t ttl_ms) {
    if (!handle || !key) return 0;
    auto* eng = static_cast<Engine*>(handle);
    return eng->set(std::string_view(key, klen), std::string_view(val ? val : "", vlen), ttl_ms) ? 1 : 0;
}

// Writes into caller buffer if it fits; returns actual value length (>=0) if found, or -1 if missing.
int64_t oxnb_kv_get(void* handle, const char* key, size_t klen, char* out_buf, size_t out_cap) {
    if (!handle || !key) return -1;
    auto* eng = static_cast<Engine*>(handle);
    auto v = eng->get(std::string_view(key, klen));
    if (!v) return -1;
    if (out_buf && out_cap > 0) {
        size_t n = std::min(out_cap, v->size());
        std::memcpy(out_buf, v->data(), n);
    }
    return static_cast<int64_t>(v->size());
}

int oxnb_kv_del(void* handle, const char* key, size_t klen) {
    if (!handle || !key) return 0;
    return static_cast<Engine*>(handle)->del(std::string_view(key, klen)) ? 1 : 0;
}

uint64_t oxnb_kv_dbsize(void* handle) {
    if (!handle) return 0;
    return static_cast<uint64_t>(static_cast<Engine*>(handle)->dbsize());
}

uint64_t oxnb_kv_memory_bytes(void* handle) {
    if (!handle) return 0;
    return static_cast<uint64_t>(static_cast<Engine*>(handle)->memory_bytes());
}

int oxnb_kv_save(void* handle) {
    if (!handle) return 0;
    return static_cast<Engine*>(handle)->save_all() ? 1 : 0;
}

} // extern "C"
