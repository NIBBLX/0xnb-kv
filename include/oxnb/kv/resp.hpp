#pragma once

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <cstring>
#include <new>
#include <string>
#include <string_view>
#include <vector>

namespace oxnb::kv {

enum class RespParseStatus : uint8_t {
    Ok = 0,
    Incomplete = 1,
    Error = 2,
};

struct RespParser {
    static constexpr size_t kMaxBulkLen   = 64ULL * 1024ULL * 1024ULL; // 64 MiB
    static constexpr size_t kMaxArgs      = 1048576ULL;
    static constexpr size_t kMaxInlineLen = 65536ULL;

    // Parses one RESP2/inline command from [data, data + len).
    // Populates `args` with string_views pointing into `data` (zero-copy!).
    // Safe against pre-allocation OOM DoS (e.g. "*1048576\r\n") and catches bad_alloc.
    static RespParseStatus parse_one(const char* data, size_t len,
                                     std::vector<std::string_view>& args,
                                     size_t& consumed) noexcept {
        args.clear();
        consumed = 0;
        if (len == 0) return RespParseStatus::Incomplete;

        try {
            if (data[0] == '*') {
                const char* crlf = find_crlf(data, len);
                if (!crlf) return RespParseStatus::Incomplete;

                int64_t argc = 0;
                auto [p, ec] = std::from_chars(data + 1, crlf, argc);
                if (ec != std::errc{} || p != crlf || argc < 0 || static_cast<size_t>(argc) > kMaxArgs) {
                    return RespParseStatus::Error;
                }
                size_t pos = static_cast<size_t>(crlf - data) + 2;
                if (argc == 0) {
                    consumed = pos;
                    return RespParseStatus::Ok;
                }

                // Every bulk string ("$0\r\n\r\n") requires at least 5 bytes on the wire.
                // Never pre-allocate based on untrusted `argc`; bound reserve by available bytes.
                const size_t avail = len - pos;
                const size_t max_in_buf = avail / 5ULL;
                const size_t safe_reserve = std::min<size_t>(
                    static_cast<size_t>(argc),
                    std::min<size_t>(max_in_buf, 1024ULL));
                if (safe_reserve > 0) {
                    args.reserve(safe_reserve);
                }

                for (int64_t i = 0; i < argc; ++i) {
                    if (pos >= len) return RespParseStatus::Incomplete;
                    if (data[pos] != '$') return RespParseStatus::Error;
                    const char* lc = find_crlf(data + pos, len - pos);
                    if (!lc) return RespParseStatus::Incomplete;

                    int64_t blen = 0;
                    auto [bp, bec] = std::from_chars(data + pos + 1, lc, blen);
                    if (bec != std::errc{} || bp != lc || blen < 0 || static_cast<size_t>(blen) > kMaxBulkLen) {
                        return RespParseStatus::Error;
                    }
                    size_t data_start = static_cast<size_t>(lc - data) + 2;
                    if (static_cast<size_t>(blen) > len - data_start ||
                        len - data_start - static_cast<size_t>(blen) < 2) {
                        return RespParseStatus::Incomplete;
                    }
                    size_t needed = data_start + static_cast<size_t>(blen) + 2;
                    if (data[data_start + static_cast<size_t>(blen)] != '\r' ||
                        data[data_start + static_cast<size_t>(blen) + 1] != '\n') {
                        return RespParseStatus::Error;
                    }
                    args.emplace_back(data + data_start, static_cast<size_t>(blen));
                    pos = needed;
                }
                consumed = pos;
                return RespParseStatus::Ok;
            }

            // Inline command (terminated by \n or \r\n)
            const char* nl = static_cast<const char*>(std::memchr(data, '\n', len));
            if (!nl) {
                if (len > kMaxInlineLen) return RespParseStatus::Error;
                return RespParseStatus::Incomplete;
            }
            size_t line_len = static_cast<size_t>(nl - data);
            if (line_len > kMaxInlineLen) {
                return RespParseStatus::Error;
            }
            consumed = line_len + 1;
            if (line_len > 0 && data[line_len - 1] == '\r') --line_len;

            size_t i = 0;
            while (i < line_len) {
                while (i < line_len && (data[i] == ' ' || data[i] == '\t')) ++i;
                if (i >= line_len) break;
                size_t start = i;
                while (i < line_len && data[i] != ' ' && data[i] != '\t') ++i;
                if (args.size() >= kMaxArgs) return RespParseStatus::Error;
                args.emplace_back(data + start, i - start);
            }
            return RespParseStatus::Ok;
        } catch (const std::bad_alloc&) {
            args.clear();
            consumed = 0;
            return RespParseStatus::Error;
        }
    }

    // Zero-allocation append variant: appends parsed string_views to `flat_args`
    // without clearing existing entries, setting `arg_count` to the number appended.
    static RespParseStatus parse_one_append(const char* data, size_t len,
                                            std::vector<std::string_view>& flat_args,
                                            size_t& arg_count,
                                            size_t& consumed) noexcept {
        const size_t base_sz = flat_args.size();
        arg_count = 0;
        consumed = 0;
        if (len == 0) return RespParseStatus::Incomplete;

        try {
            if (data[0] == '*') {
                const char* crlf = find_crlf(data, len);
                if (!crlf) return RespParseStatus::Incomplete;

                int64_t argc = 0;
                auto [p, ec] = std::from_chars(data + 1, crlf, argc);
                if (ec != std::errc{} || p != crlf || argc < 0 || static_cast<size_t>(argc) > kMaxArgs) {
                    return RespParseStatus::Error;
                }
                size_t pos = static_cast<size_t>(crlf - data) + 2;
                if (argc == 0) {
                    consumed = pos;
                    return RespParseStatus::Ok;
                }

                for (int64_t i = 0; i < argc; ++i) {
                    if (pos >= len) { flat_args.resize(base_sz); return RespParseStatus::Incomplete; }
                    if (data[pos] != '$') { flat_args.resize(base_sz); return RespParseStatus::Error; }
                    const char* lc = find_crlf(data + pos, len - pos);
                    if (!lc) { flat_args.resize(base_sz); return RespParseStatus::Incomplete; }

                    int64_t blen = 0;
                    auto [bp, bec] = std::from_chars(data + pos + 1, lc, blen);
                    if (bec != std::errc{} || bp != lc || blen < 0 || static_cast<size_t>(blen) > kMaxBulkLen) {
                        flat_args.resize(base_sz);
                        return RespParseStatus::Error;
                    }
                    size_t data_start = static_cast<size_t>(lc - data) + 2;
                    if (static_cast<size_t>(blen) > len - data_start ||
                        len - data_start - static_cast<size_t>(blen) < 2) {
                        flat_args.resize(base_sz);
                        return RespParseStatus::Incomplete;
                    }
                    size_t needed = data_start + static_cast<size_t>(blen) + 2;
                    if (data[data_start + static_cast<size_t>(blen)] != '\r' ||
                        data[data_start + static_cast<size_t>(blen) + 1] != '\n') {
                        flat_args.resize(base_sz);
                        return RespParseStatus::Error;
                    }
                    flat_args.emplace_back(data + data_start, static_cast<size_t>(blen));
                    pos = needed;
                }
                arg_count = flat_args.size() - base_sz;
                consumed = pos;
                return RespParseStatus::Ok;
            }

            // Inline command
            const char* nl = static_cast<const char*>(std::memchr(data, '\n', len));
            if (!nl) {
                if (len > kMaxInlineLen) return RespParseStatus::Error;
                return RespParseStatus::Incomplete;
            }
            size_t line_len = static_cast<size_t>(nl - data);
            if (line_len > kMaxInlineLen) return RespParseStatus::Error;
            consumed = line_len + 1;
            if (line_len > 0 && data[line_len - 1] == '\r') --line_len;

            size_t i = 0;
            while (i < line_len) {
                while (i < line_len && (data[i] == ' ' || data[i] == '\t')) ++i;
                if (i >= line_len) break;
                size_t start = i;
                while (i < line_len && data[i] != ' ' && data[i] != '\t') ++i;
                if (flat_args.size() - base_sz >= kMaxArgs) {
                    flat_args.resize(base_sz);
                    return RespParseStatus::Error;
                }
                flat_args.emplace_back(data + start, i - start);
            }
            arg_count = flat_args.size() - base_sz;
            return RespParseStatus::Ok;
        } catch (const std::bad_alloc&) {
            flat_args.resize(base_sz);
            arg_count = 0;
            consumed = 0;
            return RespParseStatus::Error;
        }
    }

private:
    static inline const char* find_crlf(const char* p, size_t len) noexcept {
        if (len < 2) return nullptr;
        const char* cur = p;
        const char* end = p + len - 1;
        while (cur < end) {
            const char* cr = static_cast<const char*>(std::memchr(cur, '\r', static_cast<size_t>(end - cur)));
            if (!cr) return nullptr;
            if (cr[1] == '\n') return cr;
            cur = cr + 1;
        }
        return nullptr;
    }
};

struct RespWriter {
    static inline void append_simple(std::string& out, std::string_view s) {
        out.push_back('+');
        out.append(s);
        out.append("\r\n");
    }

    static inline void append_ok(std::string& out) {
        out.append("+OK\r\n");
    }

    static inline void append_pong(std::string& out) {
        out.append("+PONG\r\n");
    }

    static inline void append_error(std::string& out, std::string_view msg) {
        out.push_back('-');
        out.append(msg);
        out.append("\r\n");
    }

    static inline void append_int(std::string& out, int64_t v) {
        out.push_back(':');
        char buf[32];
        auto [p, ec] = std::to_chars(buf, buf + sizeof(buf), v);
        out.append(buf, static_cast<size_t>(p - buf));
        out.append("\r\n");
    }

    static inline void append_null_bulk(std::string& out, bool resp3 = false) {
        if (resp3) out.append("_\r\n");
        else       out.append("$-1\r\n");
    }

    static inline void append_bulk(std::string& out, std::string_view s) {
        out.push_back('$');
        char buf[32];
        auto [p, ec] = std::to_chars(buf, buf + sizeof(buf), s.size());
        out.append(buf, static_cast<size_t>(p - buf));
        out.append("\r\n");
        out.append(s);
        out.append("\r\n");
    }

    static inline void append_array_hdr(std::string& out, size_t n) {
        out.push_back('*');
        char buf[32];
        auto [p, ec] = std::to_chars(buf, buf + sizeof(buf), n);
        out.append(buf, static_cast<size_t>(p - buf));
        out.append("\r\n");
    }

    static inline void append_map_hdr(std::string& out, size_t n) {
        out.push_back('%');
        char buf[32];
        auto [p, ec] = std::to_chars(buf, buf + sizeof(buf), n);
        out.append(buf, static_cast<size_t>(p - buf));
        out.append("\r\n");
    }
};

} // namespace oxnb::kv
