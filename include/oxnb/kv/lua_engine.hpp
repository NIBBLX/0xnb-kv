#pragma once

#include "oxnb/kv/resp.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <functional>
#include <limits>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace oxnb::kv {

// ============================================================================
// 1. Clean-Room FIPS 180-4 SHA-1 (40-char lowercase hex for EVALSHA/SCRIPT)
// ============================================================================
inline std::string sha1_hex(std::string_view data) {
    uint32_t h0 = 0x67452301U;
    uint32_t h1 = 0xEFCDAB89U;
    uint32_t h2 = 0x98BADCFEU;
    uint32_t h3 = 0x10325476U;
    uint32_t h4 = 0xC3D2E1F0U;

    const uint64_t bit_len = static_cast<uint64_t>(data.size()) * 8ULL;
    const size_t total_len = ((data.size() + 9ULL + 63ULL) / 64ULL) * 64ULL;
    std::vector<uint8_t> msg(total_len, 0);
    if (!data.empty()) std::memcpy(msg.data(), data.data(), data.size());
    msg[data.size()] = 0x80U;
    for (int i = 0; i < 8; ++i) {
        msg[total_len - 1 - i] = static_cast<uint8_t>((bit_len >> (i * 8)) & 0xFFU);
    }

    auto rol = [](uint32_t v, unsigned bits) noexcept -> uint32_t {
        return (v << bits) | (v >> (32U - bits));
    };

    uint32_t w[80];
    for (size_t off = 0; off < total_len; off += 64) {
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(msg[off + i * 4]) << 24) |
                   (static_cast<uint32_t>(msg[off + i * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(msg[off + i * 4 + 2]) << 8) |
                   static_cast<uint32_t>(msg[off + i * 4 + 3]);
        }
        for (int i = 16; i < 80; ++i) {
            w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        }
        uint32_t a = h0, b = h1, c = h2, d = h3, e = h4;
        for (int i = 0; i < 80; ++i) {
            uint32_t f = 0, k = 0;
            if (i < 20)      { f = (b & c) | ((~b) & d); k = 0x5A827999U; }
            else if (i < 40) { f = b ^ c ^ d;            k = 0x6ED9EBA1U; }
            else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDCU; }
            else             { f = b ^ c ^ d;            k = 0xCA62C1D6U; }
            uint32_t temp = rol(a, 5) + f + e + k + w[i];
            e = d; d = c; c = rol(b, 30); b = a; a = temp;
        }
        h0 += a; h1 += b; h2 += c; h3 += d; h4 += e;
    }

    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(40);
    uint32_t hs[5] = {h0, h1, h2, h3, h4};
    for (uint32_t hv : hs) {
        for (int s = 28; s >= 0; s -= 4) {
            out.push_back(kHex[(hv >> s) & 0xFU]);
        }
    }
    return out;
}

// ============================================================================
// 2. 0xNB-Lua Clean-Room Hardened Sandboxed Lua Engine (Pure C++20)
//    - Zero external dependencies (no legacy C Lua 5.1)
//    - Per-VM Arena allocation (immune to cyclic GC leaks under LSan)
//    - Hard Gas Metering (1M ops), 4 MiB RAM Cap, 64 Call-Depth Cap
//    - 100% bounds-checked bit.*/string.*/cjson.* (immune to CVE-2024-31449)
// ============================================================================
namespace lua {

struct Limits {
    static constexpr uint64_t kMaxGas        = 1000000ULL;
    static constexpr size_t   kMaxMemBytes   = 4ULL * 1024ULL * 1024ULL;
    static constexpr size_t   kMaxCallDepth  = 64;
    static constexpr size_t   kMaxParseDepth = 64;
    static constexpr size_t   kMaxScriptLen  = 2ULL * 1024ULL * 1024ULL;
};

struct LuaError {
    std::string message;
};

// ---------------- AST (Immutable, Thread-Safe Cached Chunk) ----------------
enum class TokKind : uint8_t {
    Eof, Ident, Number, String,
    KwLocal, KwFunction, KwEnd, KwIf, KwThen, KwElseIf, KwElse,
    KwWhile, KwDo, KwRepeat, KwUntil, KwFor, KwIn, KwBreak, KwReturn,
    KwNil, KwTrue, KwFalse, KwAnd, KwOr, KwNot,
    Plus, Minus, Star, Slash, SlashSlash, Percent, Caret, Hash,
    Amp, Pipe, Tilde, Shl, Shr,
    Eq, EqEq, TildeEq, Lt, Le, Gt, Ge,
    Dot, DotDot, Comma, Semi, Colon,
    LParen, RParen, LBrace, RBrace, LBracket, RBracket
};

struct Token {
    TokKind kind = TokKind::Eof;
    std::string text;
    double num = 0.0;
    uint32_t line = 1;
};

struct Expr;
struct Stmt;
using ExprPtr = std::unique_ptr<Expr>;
using StmtPtr = std::unique_ptr<Stmt>;

enum class ExprKind : uint8_t {
    Nil, Bool, Num, Str, Var, Unary, Binary, Table, Index, Call, MethodCall, FuncLit
};

struct TableField {
    ExprPtr key; // nullptr => sequential array element
    ExprPtr val;
};

struct Expr {
    ExprKind kind = ExprKind::Nil;
    bool bval = false;
    double nval = 0.0;
    std::string sval; // var name, str literal, or method name
    TokKind op = TokKind::Eof;
    ExprPtr lhs;
    ExprPtr rhs;
    std::vector<ExprPtr> args;
    std::vector<TableField> fields;
    std::vector<std::string> params;
    std::vector<StmtPtr> body;
};

enum class StmtKind : uint8_t {
    LocalDecl, Assign, ExprStmt, If, While, Repeat, ForNum, ForIn, Break, Return, FuncDecl
};

struct IfBranch {
    ExprPtr cond;
    std::vector<StmtPtr> body;
};

struct Stmt {
    StmtKind kind = StmtKind::ExprStmt;
    std::vector<std::string> names;
    std::vector<ExprPtr> targets;
    std::vector<ExprPtr> values;
    ExprPtr expr;
    std::vector<IfBranch> branches;
    std::vector<StmtPtr> else_body;
    std::vector<StmtPtr> body;
    ExprPtr start_expr, stop_expr, step_expr;
    bool is_local_func = false;
    std::string func_name;
    std::vector<std::string> params;
};

struct LuaChunk {
    std::string sha1;
    std::vector<StmtPtr> stmts;
};

// ---------------- Lexer ----------------
class Lexer {
public:
    explicit Lexer(std::string_view src) : src_(src) {}

    std::vector<Token> tokenize() {
        std::vector<Token> out;
        while (pos_ < src_.size()) {
            skip_ws_and_comments();
            if (pos_ >= src_.size()) break;
            char c = src_[pos_];
            uint32_t ln = line_;

            // Numbers
            if (std::isdigit(static_cast<unsigned char>(c)) ||
                (c == '.' && pos_ + 1 < src_.size() && std::isdigit(static_cast<unsigned char>(src_[pos_ + 1])))) {
                out.push_back(read_number(ln));
                continue;
            }
            // Identifiers / Keywords
            if (std::isalpha(static_cast<unsigned char>(c)) || c == '_') {
                out.push_back(read_ident(ln));
                continue;
            }
            // Strings
            if (c == '"' || c == '\'') {
                out.push_back(read_string(ln));
                continue;
            }
            if (c == '[' && pos_ + 1 < src_.size() && src_[pos_ + 1] == '[') {
                out.push_back(read_long_string(ln));
                continue;
            }

            // 2-char operators
            if (pos_ + 1 < src_.size()) {
                char n = src_[pos_ + 1];
                if (c == '=' && n == '=') { pos_ += 2; out.push_back({TokKind::EqEq, "==", 0, ln}); continue; }
                if (c == '~' && n == '=') { pos_ += 2; out.push_back({TokKind::TildeEq, "~=", 0, ln}); continue; }
                if (c == '<' && n == '=') { pos_ += 2; out.push_back({TokKind::Le, "<=", 0, ln}); continue; }
                if (c == '>' && n == '=') { pos_ += 2; out.push_back({TokKind::Ge, ">=", 0, ln}); continue; }
                if (c == '<' && n == '<') { pos_ += 2; out.push_back({TokKind::Shl, "<<", 0, ln}); continue; }
                if (c == '>' && n == '>') { pos_ += 2; out.push_back({TokKind::Shr, ">>", 0, ln}); continue; }
                if (c == '/' && n == '/') { pos_ += 2; out.push_back({TokKind::SlashSlash, "//", 0, ln}); continue; }
                if (c == '.' && n == '.') { pos_ += 2; out.push_back({TokKind::DotDot, "..", 0, ln}); continue; }
            }

            // 1-char tokens
            ++pos_;
            switch (c) {
                case '+': out.push_back({TokKind::Plus, "+", 0, ln}); break;
                case '-': out.push_back({TokKind::Minus, "-", 0, ln}); break;
                case '*': out.push_back({TokKind::Star, "*", 0, ln}); break;
                case '/': out.push_back({TokKind::Slash, "/", 0, ln}); break;
                case '%': out.push_back({TokKind::Percent, "%", 0, ln}); break;
                case '^': out.push_back({TokKind::Caret, "^", 0, ln}); break;
                case '#': out.push_back({TokKind::Hash, "#", 0, ln}); break;
                case '&': out.push_back({TokKind::Amp, "&", 0, ln}); break;
                case '|': out.push_back({TokKind::Pipe, "|", 0, ln}); break;
                case '~': out.push_back({TokKind::Tilde, "~", 0, ln}); break;
                case '=': out.push_back({TokKind::Eq, "=", 0, ln}); break;
                case '<': out.push_back({TokKind::Lt, "<", 0, ln}); break;
                case '>': out.push_back({TokKind::Gt, ">", 0, ln}); break;
                case '.': out.push_back({TokKind::Dot, ".", 0, ln}); break;
                case ',': out.push_back({TokKind::Comma, ",", 0, ln}); break;
                case ';': out.push_back({TokKind::Semi, ";", 0, ln}); break;
                case ':': out.push_back({TokKind::Colon, ":", 0, ln}); break;
                case '(': out.push_back({TokKind::LParen, "(", 0, ln}); break;
                case ')': out.push_back({TokKind::RParen, ")", 0, ln}); break;
                case '{': out.push_back({TokKind::LBrace, "{", 0, ln}); break;
                case '}': out.push_back({TokKind::RBrace, "}", 0, ln}); break;
                case '[': out.push_back({TokKind::LBracket, "[", 0, ln}); break;
                case ']': out.push_back({TokKind::RBracket, "]", 0, ln}); break;
                default:
                    throw LuaError{"unexpected character near line " + std::to_string(ln)};
            }
        }
        out.push_back({TokKind::Eof, "", 0, line_});
        return out;
    }

private:
    std::string_view src_;
    size_t pos_ = 0;
    uint32_t line_ = 1;

    void skip_ws_and_comments() {
        while (pos_ < src_.size()) {
            char c = src_[pos_];
            if (c == ' ' || c == '\t' || c == '\r') { ++pos_; continue; }
            if (c == '\n') { ++pos_; ++line_; continue; }
            if (c == '-' && pos_ + 1 < src_.size() && src_[pos_ + 1] == '-') {
                pos_ += 2;
                if (pos_ + 1 < src_.size() && src_[pos_] == '[' && src_[pos_ + 1] == '[') {
                    pos_ += 2;
                    while (pos_ + 1 < src_.size() && !(src_[pos_] == ']' && src_[pos_ + 1] == ']')) {
                        if (src_[pos_] == '\n') ++line_;
                        ++pos_;
                    }
                    if (pos_ + 1 < src_.size()) pos_ += 2;
                } else {
                    while (pos_ < src_.size() && src_[pos_] != '\n') ++pos_;
                }
                continue;
            }
            break;
        }
    }

    Token read_number(uint32_t ln) {
        size_t start = pos_;
        if (src_[pos_] == '0' && pos_ + 1 < src_.size() && (src_[pos_ + 1] == 'x' || src_[pos_ + 1] == 'X')) {
            pos_ += 2;
            while (pos_ < src_.size() && std::isxdigit(static_cast<unsigned char>(src_[pos_]))) ++pos_;
            std::string hex(src_.substr(start + 2, pos_ - start - 2));
            if (hex.empty()) throw LuaError{"malformed hex number at line " + std::to_string(ln)};
            uint64_t uv = 0;
            auto [p, ec] = std::from_chars(hex.data(), hex.data() + hex.size(), uv, 16);
            if (ec != std::errc{} || p != hex.data() + hex.size()) {
                throw LuaError{"invalid hex number at line " + std::to_string(ln)};
            }
            return {TokKind::Number, std::string(src_.substr(start, pos_ - start)), static_cast<double>(uv), ln};
        }
        while (pos_ < src_.size() && std::isdigit(static_cast<unsigned char>(src_[pos_]))) ++pos_;
        if (pos_ < src_.size() && src_[pos_] == '.' &&
            !(pos_ + 1 < src_.size() && src_[pos_ + 1] == '.')) {
            ++pos_;
            while (pos_ < src_.size() && std::isdigit(static_cast<unsigned char>(src_[pos_]))) ++pos_;
        }
        if (pos_ < src_.size() && (src_[pos_] == 'e' || src_[pos_] == 'E')) {
            ++pos_;
            if (pos_ < src_.size() && (src_[pos_] == '+' || src_[pos_] == '-')) ++pos_;
            while (pos_ < src_.size() && std::isdigit(static_cast<unsigned char>(src_[pos_]))) ++pos_;
        }
        std::string s(src_.substr(start, pos_ - start));
        char* endp = nullptr;
        double v = std::strtod(s.c_str(), &endp);
        if (!endp || endp != s.c_str() + s.size()) {
            throw LuaError{"malformed number at line " + std::to_string(ln)};
        }
        return {TokKind::Number, std::move(s), v, ln};
    }

    Token read_ident(uint32_t ln) {
        size_t start = pos_;
        while (pos_ < src_.size() &&
               (std::isalnum(static_cast<unsigned char>(src_[pos_])) || src_[pos_] == '_')) {
            ++pos_;
        }
        std::string s(src_.substr(start, pos_ - start));
        TokKind k = TokKind::Ident;
        if (s == "local")         k = TokKind::KwLocal;
        else if (s == "function") k = TokKind::KwFunction;
        else if (s == "end")      k = TokKind::KwEnd;
        else if (s == "if")       k = TokKind::KwIf;
        else if (s == "then")     k = TokKind::KwThen;
        else if (s == "elseif")   k = TokKind::KwElseIf;
        else if (s == "else")     k = TokKind::KwElse;
        else if (s == "while")    k = TokKind::KwWhile;
        else if (s == "do")       k = TokKind::KwDo;
        else if (s == "repeat")   k = TokKind::KwRepeat;
        else if (s == "until")    k = TokKind::KwUntil;
        else if (s == "for")      k = TokKind::KwFor;
        else if (s == "in")       k = TokKind::KwIn;
        else if (s == "break")    k = TokKind::KwBreak;
        else if (s == "return")   k = TokKind::KwReturn;
        else if (s == "nil")      k = TokKind::KwNil;
        else if (s == "true")     k = TokKind::KwTrue;
        else if (s == "false")    k = TokKind::KwFalse;
        else if (s == "and")      k = TokKind::KwAnd;
        else if (s == "or")       k = TokKind::KwOr;
        else if (s == "not")      k = TokKind::KwNot;
        return {k, std::move(s), 0.0, ln};
    }

    Token read_string(uint32_t ln) {
        char q = src_[pos_++];
        std::string val;
        while (pos_ < src_.size() && src_[pos_] != q) {
            char c = src_[pos_++];
            if (c == '\n') throw LuaError{"unfinished string at line " + std::to_string(ln)};
            if (c == '\\') {
                if (pos_ >= src_.size()) throw LuaError{"unfinished escape at line " + std::to_string(ln)};
                char e = src_[pos_++];
                switch (e) {
                    case 'n':  val.push_back('\n'); break;
                    case 'r':  val.push_back('\r'); break;
                    case 't':  val.push_back('\t'); break;
                    case '\\': val.push_back('\\'); break;
                    case '"':  val.push_back('"'); break;
                    case '\'': val.push_back('\''); break;
                    case '0':  val.push_back('\0'); break;
                    default:   val.push_back(e); break;
                }
            } else {
                val.push_back(c);
            }
        }
        if (pos_ >= src_.size()) throw LuaError{"unfinished string at line " + std::to_string(ln)};
        ++pos_; // closing quote
        return {TokKind::String, std::move(val), 0.0, ln};
    }

    Token read_long_string(uint32_t ln) {
        pos_ += 2; // [[
        if (pos_ < src_.size() && src_[pos_] == '\n') { ++pos_; ++line_; }
        std::string val;
        while (pos_ + 1 < src_.size() && !(src_[pos_] == ']' && src_[pos_ + 1] == ']')) {
            if (src_[pos_] == '\n') ++line_;
            val.push_back(src_[pos_++]);
        }
        if (pos_ + 1 >= src_.size()) throw LuaError{"unfinished long string at line " + std::to_string(ln)};
        pos_ += 2; // ]]
        return {TokKind::String, std::move(val), 0.0, ln};
    }
};

// ---------------- Recursive-Descent Parser ----------------
class Parser {
public:
    explicit Parser(std::vector<Token> toks) : toks_(std::move(toks)) {}

    std::vector<StmtPtr> parse_chunk() {
        auto stmts = parse_block({TokKind::Eof});
        return stmts;
    }

private:
    std::vector<Token> toks_;
    size_t i_ = 0;
    size_t depth_ = 0;

    struct DepthGuard {
        size_t& d;
        explicit DepthGuard(size_t& ref) : d(ref) {
            if (++d > Limits::kMaxParseDepth) throw LuaError{"script syntax nesting depth exceeded"};
        }
        ~DepthGuard() { --d; }
    };

    const Token& peek(size_t off = 0) const {
        return toks_[std::min(i_ + off, toks_.size() - 1)];
    }
    const Token& next() {
        const Token& t = peek();
        if (i_ + 1 < toks_.size()) ++i_;
        return t;
    }
    bool match(TokKind k) {
        if (peek().kind == k) { next(); return true; }
        return false;
    }
    void expect(TokKind k, const char* msg) {
        if (!match(k)) {
            throw LuaError{std::string("syntax error at line ") + std::to_string(peek().line) + ": expected " + msg};
        }
    }

    bool is_stop(TokKind k, const std::vector<TokKind>& stops) const {
        for (auto s : stops) if (s == k) return true;
        return false;
    }

    std::vector<StmtPtr> parse_block(const std::vector<TokKind>& stops) {
        DepthGuard dg(depth_);
        std::vector<StmtPtr> stmts;
        while (peek().kind != TokKind::Eof && !is_stop(peek().kind, stops)) {
            while (match(TokKind::Semi)) {}
            if (peek().kind == TokKind::Eof || is_stop(peek().kind, stops)) break;
            stmts.push_back(parse_stmt());
        }
        return stmts;
    }

    StmtPtr parse_stmt() {
        DepthGuard dg(depth_);
        TokKind k = peek().kind;
        if (k == TokKind::KwLocal)    return parse_local();
        if (k == TokKind::KwFunction) return parse_func_decl(false);
        if (k == TokKind::KwIf)       return parse_if();
        if (k == TokKind::KwWhile)    return parse_while();
        if (k == TokKind::KwRepeat)   return parse_repeat();
        if (k == TokKind::KwFor)      return parse_for();
        if (k == TokKind::KwBreak)    { next(); auto s = std::make_unique<Stmt>(); s->kind = StmtKind::Break; return s; }
        if (k == TokKind::KwReturn)   return parse_return();

        // Expression statement OR assignment (possibly multi-assignment a, b = 1, 2)
        ExprPtr first = parse_suffixed_expr();
        if (peek().kind == TokKind::Eq || peek().kind == TokKind::Comma) {
            auto s = std::make_unique<Stmt>();
            s->kind = StmtKind::Assign;
            s->targets.push_back(std::move(first));
            while (match(TokKind::Comma)) {
                s->targets.push_back(parse_suffixed_expr());
            }
            expect(TokKind::Eq, "'='");
            s->values.push_back(parse_expr());
            while (match(TokKind::Comma)) {
                s->values.push_back(parse_expr());
            }
            return s;
        }
        if (first->kind != ExprKind::Call && first->kind != ExprKind::MethodCall) {
            throw LuaError{"syntax error at line " + std::to_string(peek().line) + ": unexpected expression"};
        }
        auto s = std::make_unique<Stmt>();
        s->kind = StmtKind::ExprStmt;
        s->expr = std::move(first);
        return s;
    }

    StmtPtr parse_local() {
        next(); // local
        if (peek().kind == TokKind::KwFunction) return parse_func_decl(true);
        auto s = std::make_unique<Stmt>();
        s->kind = StmtKind::LocalDecl;
        if (peek().kind != TokKind::Ident) throw LuaError{"expected variable name after local"};
        s->names.push_back(next().text);
        while (match(TokKind::Comma)) {
            if (peek().kind != TokKind::Ident) throw LuaError{"expected variable name"};
            s->names.push_back(next().text);
        }
        if (match(TokKind::Eq)) {
            s->values.push_back(parse_expr());
            while (match(TokKind::Comma)) {
                s->values.push_back(parse_expr());
            }
        }
        return s;
    }

    StmtPtr parse_func_decl(bool is_local) {
        next(); // function
        auto s = std::make_unique<Stmt>();
        s->kind = StmtKind::FuncDecl;
        s->is_local_func = is_local;
        if (peek().kind != TokKind::Ident) throw LuaError{"expected function name"};
        s->func_name = next().text;
        expect(TokKind::LParen, "'('");
        if (peek().kind != TokKind::RParen) {
            if (peek().kind != TokKind::Ident) throw LuaError{"expected parameter name"};
            s->params.push_back(next().text);
            while (match(TokKind::Comma)) {
                if (peek().kind != TokKind::Ident) throw LuaError{"expected parameter name"};
                s->params.push_back(next().text);
            }
        }
        expect(TokKind::RParen, "')'");
        s->body = parse_block({TokKind::KwEnd});
        expect(TokKind::KwEnd, "'end'");
        return s;
    }

    StmtPtr parse_if() {
        next(); // if
        auto s = std::make_unique<Stmt>();
        s->kind = StmtKind::If;
        IfBranch br;
        br.cond = parse_expr();
        expect(TokKind::KwThen, "'then'");
        br.body = parse_block({TokKind::KwElseIf, TokKind::KwElse, TokKind::KwEnd});
        s->branches.push_back(std::move(br));
        while (match(TokKind::KwElseIf)) {
            IfBranch ebr;
            ebr.cond = parse_expr();
            expect(TokKind::KwThen, "'then'");
            ebr.body = parse_block({TokKind::KwElseIf, TokKind::KwElse, TokKind::KwEnd});
            s->branches.push_back(std::move(ebr));
        }
        if (match(TokKind::KwElse)) {
            s->else_body = parse_block({TokKind::KwEnd});
        }
        expect(TokKind::KwEnd, "'end'");
        return s;
    }

    StmtPtr parse_while() {
        next(); // while
        auto s = std::make_unique<Stmt>();
        s->kind = StmtKind::While;
        s->expr = parse_expr();
        expect(TokKind::KwDo, "'do'");
        s->body = parse_block({TokKind::KwEnd});
        expect(TokKind::KwEnd, "'end'");
        return s;
    }

    StmtPtr parse_repeat() {
        next(); // repeat
        auto s = std::make_unique<Stmt>();
        s->kind = StmtKind::Repeat;
        s->body = parse_block({TokKind::KwUntil});
        expect(TokKind::KwUntil, "'until'");
        s->expr = parse_expr();
        return s;
    }

    StmtPtr parse_for() {
        next(); // for
        if (peek().kind != TokKind::Ident) throw LuaError{"expected identifier after 'for'"};
        std::string first_var = next().text;
        if (match(TokKind::Eq)) {
            auto s = std::make_unique<Stmt>();
            s->kind = StmtKind::ForNum;
            s->names.push_back(std::move(first_var));
            s->start_expr = parse_expr();
            expect(TokKind::Comma, "','");
            s->stop_expr = parse_expr();
            if (match(TokKind::Comma)) s->step_expr = parse_expr();
            expect(TokKind::KwDo, "'do'");
            s->body = parse_block({TokKind::KwEnd});
            expect(TokKind::KwEnd, "'end'");
            return s;
        }
        // Generic for: for k, v in ipairs(t) do ... end
        auto s = std::make_unique<Stmt>();
        s->kind = StmtKind::ForIn;
        s->names.push_back(std::move(first_var));
        while (match(TokKind::Comma)) {
            if (peek().kind != TokKind::Ident) throw LuaError{"expected loop variable"};
            s->names.push_back(next().text);
        }
        expect(TokKind::KwIn, "'in'");
        s->expr = parse_expr();
        expect(TokKind::KwDo, "'do'");
        s->body = parse_block({TokKind::KwEnd});
        expect(TokKind::KwEnd, "'end'");
        return s;
    }

    StmtPtr parse_return() {
        next(); // return
        auto s = std::make_unique<Stmt>();
        s->kind = StmtKind::Return;
        TokKind k = peek().kind;
        if (k != TokKind::Eof && k != TokKind::KwEnd && k != TokKind::KwElse &&
            k != TokKind::KwElseIf && k != TokKind::KwUntil && k != TokKind::Semi) {
            s->values.push_back(parse_expr());
            while (match(TokKind::Comma)) {
                s->values.push_back(parse_expr());
            }
        }
        match(TokKind::Semi);
        return s;
    }

    // Expressions with standard Lua precedence
    ExprPtr parse_expr() { DepthGuard dg(depth_); return parse_or(); }

    ExprPtr parse_or() {
        auto left = parse_and();
        while (peek().kind == TokKind::KwOr) {
            TokKind op = next().kind;
            auto right = parse_and();
            auto e = std::make_unique<Expr>();
            e->kind = ExprKind::Binary; e->op = op; e->lhs = std::move(left); e->rhs = std::move(right);
            left = std::move(e);
        }
        return left;
    }

    ExprPtr parse_and() {
        auto left = parse_cmp();
        while (peek().kind == TokKind::KwAnd) {
            TokKind op = next().kind;
            auto right = parse_cmp();
            auto e = std::make_unique<Expr>();
            e->kind = ExprKind::Binary; e->op = op; e->lhs = std::move(left); e->rhs = std::move(right);
            left = std::move(e);
        }
        return left;
    }

    ExprPtr parse_cmp() {
        auto left = parse_bitor();
        while (true) {
            TokKind k = peek().kind;
            if (k == TokKind::EqEq || k == TokKind::TildeEq || k == TokKind::Lt ||
                k == TokKind::Le || k == TokKind::Gt || k == TokKind::Ge) {
                next();
                auto right = parse_bitor();
                auto e = std::make_unique<Expr>();
                e->kind = ExprKind::Binary; e->op = k; e->lhs = std::move(left); e->rhs = std::move(right);
                left = std::move(e);
            } else break;
        }
        return left;
    }

    ExprPtr parse_bitor() {
        auto left = parse_bitxor();
        while (match(TokKind::Pipe)) {
            auto right = parse_bitxor();
            auto e = std::make_unique<Expr>();
            e->kind = ExprKind::Binary; e->op = TokKind::Pipe; e->lhs = std::move(left); e->rhs = std::move(right);
            left = std::move(e);
        }
        return left;
    }

    ExprPtr parse_bitxor() {
        auto left = parse_bitand();
        while (match(TokKind::Tilde)) {
            auto right = parse_bitand();
            auto e = std::make_unique<Expr>();
            e->kind = ExprKind::Binary; e->op = TokKind::Tilde; e->lhs = std::move(left); e->rhs = std::move(right);
            left = std::move(e);
        }
        return left;
    }

    ExprPtr parse_bitand() {
        auto left = parse_shift();
        while (match(TokKind::Amp)) {
            auto right = parse_shift();
            auto e = std::make_unique<Expr>();
            e->kind = ExprKind::Binary; e->op = TokKind::Amp; e->lhs = std::move(left); e->rhs = std::move(right);
            left = std::move(e);
        }
        return left;
    }

    ExprPtr parse_shift() {
        auto left = parse_concat();
        while (peek().kind == TokKind::Shl || peek().kind == TokKind::Shr) {
            TokKind op = next().kind;
            auto right = parse_concat();
            auto e = std::make_unique<Expr>();
            e->kind = ExprKind::Binary; e->op = op; e->lhs = std::move(left); e->rhs = std::move(right);
            left = std::move(e);
        }
        return left;
    }

    ExprPtr parse_concat() {
        auto left = parse_add();
        if (match(TokKind::DotDot)) {
            auto right = parse_concat(); // right-associative
            auto e = std::make_unique<Expr>();
            e->kind = ExprKind::Binary; e->op = TokKind::DotDot; e->lhs = std::move(left); e->rhs = std::move(right);
            return e;
        }
        return left;
    }

    ExprPtr parse_add() {
        auto left = parse_mul();
        while (peek().kind == TokKind::Plus || peek().kind == TokKind::Minus) {
            TokKind op = next().kind;
            auto right = parse_mul();
            auto e = std::make_unique<Expr>();
            e->kind = ExprKind::Binary; e->op = op; e->lhs = std::move(left); e->rhs = std::move(right);
            left = std::move(e);
        }
        return left;
    }

    ExprPtr parse_mul() {
        auto left = parse_unary();
        while (peek().kind == TokKind::Star || peek().kind == TokKind::Slash ||
               peek().kind == TokKind::SlashSlash || peek().kind == TokKind::Percent) {
            TokKind op = next().kind;
            auto right = parse_unary();
            auto e = std::make_unique<Expr>();
            e->kind = ExprKind::Binary; e->op = op; e->lhs = std::move(left); e->rhs = std::move(right);
            left = std::move(e);
        }
        return left;
    }

    ExprPtr parse_unary() {
        TokKind k = peek().kind;
        if (k == TokKind::KwNot || k == TokKind::Minus || k == TokKind::Hash || k == TokKind::Tilde) {
            next();
            auto sub = parse_unary();
            auto e = std::make_unique<Expr>();
            e->kind = ExprKind::Unary; e->op = k; e->lhs = std::move(sub);
            return e;
        }
        return parse_pow();
    }

    ExprPtr parse_pow() {
        auto left = parse_suffixed_expr();
        if (match(TokKind::Caret)) {
            auto right = parse_unary();
            auto e = std::make_unique<Expr>();
            e->kind = ExprKind::Binary; e->op = TokKind::Caret; e->lhs = std::move(left); e->rhs = std::move(right);
            return e;
        }
        return left;
    }

    ExprPtr parse_suffixed_expr() {
        auto expr = parse_primary();
        while (true) {
            if (match(TokKind::Dot)) {
                if (peek().kind != TokKind::Ident) throw LuaError{"expected field name after '.'"};
                auto idx = std::make_unique<Expr>();
                idx->kind = ExprKind::Str; idx->sval = next().text;
                auto e = std::make_unique<Expr>();
                e->kind = ExprKind::Index; e->lhs = std::move(expr); e->rhs = std::move(idx);
                expr = std::move(e);
            } else if (match(TokKind::LBracket)) {
                auto idx = parse_expr();
                expect(TokKind::RBracket, "']'");
                auto e = std::make_unique<Expr>();
                e->kind = ExprKind::Index; e->lhs = std::move(expr); e->rhs = std::move(idx);
                expr = std::move(e);
            } else if (match(TokKind::Colon)) {
                if (peek().kind != TokKind::Ident) throw LuaError{"expected method name after ':'"};
                std::string mname = next().text;
                auto e = std::make_unique<Expr>();
                e->kind = ExprKind::MethodCall; e->lhs = std::move(expr); e->sval = std::move(mname);
                e->args = parse_call_args();
                expr = std::move(e);
            } else if (peek().kind == TokKind::LParen || peek().kind == TokKind::String || peek().kind == TokKind::LBrace) {
                auto e = std::make_unique<Expr>();
                e->kind = ExprKind::Call; e->lhs = std::move(expr);
                e->args = parse_call_args();
                expr = std::move(e);
            } else {
                break;
            }
        }
        return expr;
    }

    std::vector<ExprPtr> parse_call_args() {
        std::vector<ExprPtr> args;
        if (match(TokKind::LParen)) {
            if (peek().kind != TokKind::RParen) {
                args.push_back(parse_expr());
                while (match(TokKind::Comma)) args.push_back(parse_expr());
            }
            expect(TokKind::RParen, "')'");
        } else if (peek().kind == TokKind::String) {
            auto s = std::make_unique<Expr>();
            s->kind = ExprKind::Str; s->sval = next().text;
            args.push_back(std::move(s));
        } else if (peek().kind == TokKind::LBrace) {
            args.push_back(parse_table());
        } else {
            throw LuaError{"expected function arguments"};
        }
        return args;
    }

    ExprPtr parse_primary() {
        const Token& t = peek();
        if (t.kind == TokKind::KwNil)   { next(); auto e = std::make_unique<Expr>(); e->kind = ExprKind::Nil; return e; }
        if (t.kind == TokKind::KwTrue)  { next(); auto e = std::make_unique<Expr>(); e->kind = ExprKind::Bool; e->bval = true; return e; }
        if (t.kind == TokKind::KwFalse) { next(); auto e = std::make_unique<Expr>(); e->kind = ExprKind::Bool; e->bval = false; return e; }
        if (t.kind == TokKind::Number)  { next(); auto e = std::make_unique<Expr>(); e->kind = ExprKind::Num; e->nval = t.num; return e; }
        if (t.kind == TokKind::String)  { next(); auto e = std::make_unique<Expr>(); e->kind = ExprKind::Str; e->sval = t.text; return e; }
        if (t.kind == TokKind::Ident)   { next(); auto e = std::make_unique<Expr>(); e->kind = ExprKind::Var; e->sval = t.text; return e; }
        if (t.kind == TokKind::LBrace)  return parse_table();
        if (t.kind == TokKind::KwFunction) {
            next();
            auto e = std::make_unique<Expr>();
            e->kind = ExprKind::FuncLit;
            expect(TokKind::LParen, "'('");
            if (peek().kind != TokKind::RParen) {
                if (peek().kind != TokKind::Ident) throw LuaError{"expected parameter name"};
                e->params.push_back(next().text);
                while (match(TokKind::Comma)) {
                    if (peek().kind != TokKind::Ident) throw LuaError{"expected parameter name"};
                    e->params.push_back(next().text);
                }
            }
            expect(TokKind::RParen, "')'");
            e->body = parse_block({TokKind::KwEnd});
            expect(TokKind::KwEnd, "'end'");
            return e;
        }
        if (match(TokKind::LParen)) {
            auto e = parse_expr();
            expect(TokKind::RParen, "')'");
            return e;
        }
        throw LuaError{"unexpected token '" + t.text + "' at line " + std::to_string(t.line)};
    }

    ExprPtr parse_table() {
        expect(TokKind::LBrace, "'{'");
        auto e = std::make_unique<Expr>();
        e->kind = ExprKind::Table;
        while (peek().kind != TokKind::RBrace && peek().kind != TokKind::Eof) {
            TableField f;
            if (match(TokKind::LBracket)) {
                f.key = parse_expr();
                expect(TokKind::RBracket, "']'");
                expect(TokKind::Eq, "'='");
                f.val = parse_expr();
            } else if (peek().kind == TokKind::Ident && peek(1).kind == TokKind::Eq) {
                auto k = std::make_unique<Expr>();
                k->kind = ExprKind::Str; k->sval = next().text;
                next(); // =
                f.key = std::move(k);
                f.val = parse_expr();
            } else {
                f.val = parse_expr();
            }
            e->fields.push_back(std::move(f));
            if (!match(TokKind::Comma) && !match(TokKind::Semi)) break;
        }
        expect(TokKind::RBrace, "'}'");
        return e;
    }
};

// ---------------- Runtime Values & Per-VM Leak-Free Arena ----------------
struct Table;
struct Func;

struct Val {
    enum class Kind : uint8_t { Nil, Bool, Num, Str, Table, Func } kind = Kind::Nil;
    bool bval = false;
    double nval = 0.0;
    std::string sval;
    Table* tval = nullptr;
    Func* fval = nullptr;

    static Val make_nil() { return {}; }
    static Val make_bool(bool b) { Val v; v.kind = Kind::Bool; v.bval = b; return v; }
    static Val make_num(double n) { Val v; v.kind = Kind::Num; v.nval = n; return v; }
    static Val make_str(std::string s) { Val v; v.kind = Kind::Str; v.sval = std::move(s); return v; }
    static Val make_table(Table* t) { Val v; v.kind = Kind::Table; v.tval = t; return v; }
    static Val make_func(Func* f) { Val v; v.kind = Kind::Func; v.fval = f; return v; }

    bool truthy() const noexcept {
        return !(kind == Kind::Nil || (kind == Kind::Bool && !bval));
    }
    bool equals(const Val& o) const noexcept {
        if (kind != o.kind) return false;
        switch (kind) {
            case Kind::Nil:   return true;
            case Kind::Bool:  return bval == o.bval;
            case Kind::Num:   return nval == o.nval;
            case Kind::Str:   return sval == o.sval;
            case Kind::Table: return tval == o.tval;
            case Kind::Func:  return fval == o.fval;
        }
        return false;
    }
};

struct Table {
    std::vector<Val> arr; // 1-indexed Lua array stored at arr[idx - 1]
    std::unordered_map<std::string, Val> dict;
    std::unordered_map<int64_t, Val> int_dict;

    size_t lua_len() const noexcept {
        size_t n = arr.size();
        while (n > 0 && arr[n - 1].kind == Val::Kind::Nil) --n;
        return n;
    }

    Val get(const Val& k) const {
        if (k.kind == Val::Kind::Num) {
            int64_t iv = static_cast<int64_t>(k.nval);
            if (static_cast<double>(iv) == k.nval && iv >= 1 && static_cast<size_t>(iv) <= arr.size()) {
                return arr[static_cast<size_t>(iv - 1)];
            }
            auto it = int_dict.find(iv);
            return (it != int_dict.end()) ? it->second : Val::make_nil();
        }
        if (k.kind == Val::Kind::Str) {
            auto it = dict.find(k.sval);
            return (it != dict.end()) ? it->second : Val::make_nil();
        }
        return Val::make_nil();
    }

    void set(const Val& k, Val v, size_t& mem_used) {
        if (k.kind == Val::Kind::Nil) throw LuaError{"table index is nil"};
        if (k.kind == Val::Kind::Num) {
            if (std::isnan(k.nval)) throw LuaError{"table index is NaN"};
            int64_t iv = static_cast<int64_t>(k.nval);
            if (static_cast<double>(iv) == k.nval && iv >= 1 && static_cast<size_t>(iv) <= arr.size() + 64) {
                size_t idx = static_cast<size_t>(iv - 1);
                if (idx >= arr.size()) {
                    size_t grow = (idx + 1) - arr.size();
                    mem_used += grow * sizeof(Val);
                    if (mem_used > Limits::kMaxMemBytes) throw LuaError{"script memory limit exceeded"};
                    arr.resize(idx + 1, Val::make_nil());
                }
                if (v.kind == Val::Kind::Str) mem_used += v.sval.size();
                if (mem_used > Limits::kMaxMemBytes) throw LuaError{"script memory limit exceeded"};
                arr[idx] = std::move(v);
                return;
            }
            if (v.kind == Val::Kind::Nil) { int_dict.erase(iv); return; }
            mem_used += sizeof(Val) + (v.kind == Val::Kind::Str ? v.sval.size() : 0);
            if (mem_used > Limits::kMaxMemBytes) throw LuaError{"script memory limit exceeded"};
            int_dict[iv] = std::move(v);
            return;
        }
        if (k.kind == Val::Kind::Str) {
            if (v.kind == Val::Kind::Nil) { dict.erase(k.sval); return; }
            mem_used += k.sval.size() + sizeof(Val) + (v.kind == Val::Kind::Str ? v.sval.size() : 0);
            if (mem_used > Limits::kMaxMemBytes) throw LuaError{"script memory limit exceeded"};
            dict[k.sval] = std::move(v);
            return;
        }
        throw LuaError{"unsupported table key type"};
    }
};

class VM;
using NativeFn = std::function<std::vector<Val>(VM&, const std::vector<Val>&)>;

struct Func {
    bool is_native = false;
    NativeFn native;
    const std::vector<std::string>* params = nullptr;
    const std::vector<StmtPtr>* body = nullptr;
};

using RedisCmdCallback = std::function<std::string(const std::vector<std::string>&)>;

// ---------------- Sandboxed Execution VM ----------------
class VM {
public:
    VM(RedisCmdCallback cmd_cb, bool resp3)
        : cmd_cb_(std::move(cmd_cb)), resp3_(resp3) {
        scopes_.emplace_back(); // global scope
        install_stdlib();
    }

    Val execute(const LuaChunk& chunk,
                const std::vector<std::string_view>& keys,
                const std::vector<std::string_view>& argv) {
        Table* kt = new_table();
        for (size_t i = 0; i < keys.size(); ++i) {
            kt->set(Val::make_num(static_cast<double>(i + 1)), make_str_checked(std::string(keys[i])), mem_used_);
        }
        Table* at = new_table();
        for (size_t i = 0; i < argv.size(); ++i) {
            at->set(Val::make_num(static_cast<double>(i + 1)), make_str_checked(std::string(argv[i])), mem_used_);
        }
        scopes_[0]["KEYS"] = Val::make_table(kt);
        scopes_[0]["ARGV"] = Val::make_table(at);

        bool broke = false;
        bool returned = false;
        std::vector<Val> ret_vals;
        exec_block(chunk.stmts, broke, returned, ret_vals);
        return ret_vals.empty() ? Val::make_nil() : ret_vals[0];
    }

    Table* new_table() {
        mem_used_ += sizeof(Table) + 64;
        if (mem_used_ > Limits::kMaxMemBytes) throw LuaError{"script memory limit exceeded"};
        tables_.push_back(std::make_unique<Table>());
        return tables_.back().get();
    }

    Func* new_native(NativeFn fn) {
        funcs_.push_back(std::make_unique<Func>());
        Func* f = funcs_.back().get();
        f->is_native = true;
        f->native = std::move(fn);
        return f;
    }

    Val make_str_checked(std::string s) {
        mem_used_ += s.size() + 32;
        if (mem_used_ > Limits::kMaxMemBytes) throw LuaError{"script memory limit exceeded"};
        return Val::make_str(std::move(s));
    }

    void charge_gas(uint64_t cost = 1) {
        gas_ += cost;
        if (gas_ > Limits::kMaxGas) {
            throw LuaError{"script gas limit exceeded (infinite loop protection)"};
        }
    }

    static std::string to_lua_string(const Val& v) {
        switch (v.kind) {
            case Val::Kind::Nil:   return "nil";
            case Val::Kind::Bool:  return v.bval ? "true" : "false";
            case Val::Kind::Str:   return v.sval;
            case Val::Kind::Num: {
                int64_t iv = static_cast<int64_t>(v.nval);
                if (std::isfinite(v.nval) && static_cast<double>(iv) == v.nval) {
                    return std::to_string(iv);
                }
                char buf[64];
                auto [p, ec] = std::to_chars(buf, buf + sizeof(buf), v.nval);
                (void)ec;
                return std::string(buf, static_cast<size_t>(p - buf));
            }
            case Val::Kind::Table: return "table";
            case Val::Kind::Func:  return "function";
        }
        return "nil";
    }

    static bool to_number(const Val& v, double& out) {
        if (v.kind == Val::Kind::Num) { out = v.nval; return true; }
        if (v.kind == Val::Kind::Str) {
            if (v.sval.empty()) return false;
            char* endp = nullptr;
            double d = std::strtod(v.sval.c_str(), &endp);
            if (endp && endp == v.sval.c_str() + v.sval.size() && std::isfinite(d)) {
                out = d;
                return true;
            }
        }
        return false;
    }

    // Convert Lua return value into RESP2/RESP3 wire format (exact Redis rules)
    void encode_resp(const Val& v, std::string& out, size_t depth = 0) {
        if (depth > 32) { RespWriter::append_error(out, "ERR Lua return nesting too deep"); return; }
        switch (v.kind) {
            case Val::Kind::Nil:
                RespWriter::append_null_bulk(out, resp3_);
                return;
            case Val::Kind::Bool:
                if (v.bval) RespWriter::append_int(out, 1);
                else        RespWriter::append_null_bulk(out, resp3_);
                return;
            case Val::Kind::Num:
                RespWriter::append_int(out, static_cast<int64_t>(std::trunc(v.nval)));
                return;
            case Val::Kind::Str:
                RespWriter::append_bulk(out, v.sval);
                return;
            case Val::Kind::Table: {
                auto it_err = v.tval->dict.find("err");
                if (it_err != v.tval->dict.end() && it_err->second.kind == Val::Kind::Str) {
                    RespWriter::append_error(out, it_err->second.sval);
                    return;
                }
                auto it_ok = v.tval->dict.find("ok");
                if (it_ok != v.tval->dict.end() && it_ok->second.kind == Val::Kind::Str) {
                    RespWriter::append_simple(out, it_ok->second.sval);
                    return;
                }
                size_t n = v.tval->lua_len();
                RespWriter::append_array_hdr(out, n);
                for (size_t i = 0; i < n; ++i) {
                    encode_resp(v.tval->arr[i], out, depth + 1);
                }
                return;
            }
            case Val::Kind::Func:
                RespWriter::append_null_bulk(out, resp3_);
                return;
        }
    }

    // Parse RESP reply from redis.call / redis.pcall back into Lua Val
    Val decode_resp(std::string_view wire, size_t& pos, bool& is_err, std::string& err_msg) {
        if (pos >= wire.size()) return Val::make_nil();
        char tag = wire[pos++];
        auto read_line = [&]() -> std::string_view {
            size_t eol = wire.find("\r\n", pos);
            if (eol == std::string_view::npos) { pos = wire.size(); return {}; }
            std::string_view line = wire.substr(pos, eol - pos);
            pos = eol + 2;
            return line;
        };
        if (tag == '+') {
            auto line = read_line();
            Table* t = new_table();
            t->set(Val::make_str("ok"), make_str_checked(std::string(line)), mem_used_);
            return Val::make_table(t);
        }
        if (tag == '-') {
            auto line = read_line();
            is_err = true;
            err_msg = std::string(line);
            Table* t = new_table();
            t->set(Val::make_str("err"), make_str_checked(err_msg), mem_used_);
            return Val::make_table(t);
        }
        if (tag == ':') {
            auto line = read_line();
            int64_t iv = 0;
            std::from_chars(line.data(), line.data() + line.size(), iv);
            return Val::make_num(static_cast<double>(iv));
        }
        if (tag == '_') {
            read_line();
            return Val::make_bool(false);
        }
        if (tag == '$') {
            auto line = read_line();
            int64_t blen = -1;
            std::from_chars(line.data(), line.data() + line.size(), blen);
            if (blen < 0) return Val::make_bool(false); // Redis Lua maps nil bulk -> false
            size_t ulen = static_cast<size_t>(blen);
            if (pos + ulen + 2 > wire.size()) return Val::make_bool(false);
            std::string s(wire.substr(pos, ulen));
            pos += ulen + 2;
            return make_str_checked(std::move(s));
        }
        if (tag == '*') {
            auto line = read_line();
            int64_t cnt = -1;
            std::from_chars(line.data(), line.data() + line.size(), cnt);
            if (cnt < 0) return Val::make_bool(false);
            Table* t = new_table();
            for (int64_t i = 0; i < cnt; ++i) {
                bool sub_err = false;
                std::string sub_msg;
                Val elem = decode_resp(wire, pos, sub_err, sub_msg);
                t->set(Val::make_num(static_cast<double>(i + 1)), std::move(elem), mem_used_);
            }
            return Val::make_table(t);
        }
        read_line();
        return Val::make_nil();
    }

    // Minimal clean-room JSON encoder/decoder (cjson.encode / cjson.decode)
    void json_encode_into(const Val& v, std::string& out, size_t depth = 0) {
        if (depth > 32) throw LuaError{"cjson.encode nesting depth exceeded"};
        charge_gas();
        switch (v.kind) {
            case Val::Kind::Nil:  out.append("null"); break;
            case Val::Kind::Bool: out.append(v.bval ? "true" : "false"); break;
            case Val::Kind::Num:  out.append(to_lua_string(v)); break;
            case Val::Kind::Str: {
                out.push_back('"');
                for (unsigned char c : v.sval) {
                    if (c == '"') out.append("\\\"");
                    else if (c == '\\') out.append("\\\\");
                    else if (c == '\n') out.append("\\n");
                    else if (c == '\r') out.append("\\r");
                    else if (c == '\t') out.append("\\t");
                    else out.push_back(static_cast<char>(c));
                }
                out.push_back('"');
                break;
            }
            case Val::Kind::Table: {
                if (!v.tval->dict.empty()) {
                    out.push_back('{');
                    bool first = true;
                    for (const auto& [k, val] : v.tval->dict) {
                        if (!first) out.push_back(',');
                        first = false;
                        json_encode_into(Val::make_str(k), out, depth + 1);
                        out.push_back(':');
                        json_encode_into(val, out, depth + 1);
                    }
                    out.push_back('}');
                } else {
                    out.push_back('[');
                    size_t n = v.tval->lua_len();
                    for (size_t i = 0; i < n; ++i) {
                        if (i > 0) out.push_back(',');
                        json_encode_into(v.tval->arr[i], out, depth + 1);
                    }
                    out.push_back(']');
                }
                break;
            }
            case Val::Kind::Func: out.append("null"); break;
        }
        if (out.size() > Limits::kMaxMemBytes) throw LuaError{"script memory limit exceeded"};
    }

    Val json_decode_at(std::string_view s, size_t& pos, size_t depth = 0) {
        if (depth > 32) throw LuaError{"cjson.decode nesting depth exceeded"};
        charge_gas();
        auto skip_ws = [&]() {
            while (pos < s.size() && (s[pos] == ' ' || s[pos] == '\t' || s[pos] == '\r' || s[pos] == '\n')) ++pos;
        };
        skip_ws();
        if (pos >= s.size()) throw LuaError{"cjson.decode: unexpected end of input"};
        char c = s[pos];
        if (c == 'n' && s.substr(pos, 4) == "null")  { pos += 4; return Val::make_nil(); }
        if (c == 't' && s.substr(pos, 4) == "true")  { pos += 4; return Val::make_bool(true); }
        if (c == 'f' && s.substr(pos, 5) == "false") { pos += 5; return Val::make_bool(false); }
        if (c == '"') {
            ++pos;
            std::string out;
            while (pos < s.size() && s[pos] != '"') {
                if (s[pos] == '\\' && pos + 1 < s.size()) {
                    ++pos;
                    char e = s[pos++];
                    if (e == 'n') out.push_back('\n');
                    else if (e == 'r') out.push_back('\r');
                    else if (e == 't') out.push_back('\t');
                    else out.push_back(e);
                } else {
                    out.push_back(s[pos++]);
                }
            }
            if (pos >= s.size()) throw LuaError{"cjson.decode: unterminated string"};
            ++pos;
            return make_str_checked(std::move(out));
        }
        if (c == '[') {
            ++pos;
            Table* t = new_table();
            skip_ws();
            size_t idx = 1;
            if (pos < s.size() && s[pos] == ']') { ++pos; return Val::make_table(t); }
            while (pos < s.size()) {
                t->set(Val::make_num(static_cast<double>(idx++)), json_decode_at(s, pos, depth + 1), mem_used_);
                skip_ws();
                if (pos < s.size() && s[pos] == ',') { ++pos; continue; }
                if (pos < s.size() && s[pos] == ']') { ++pos; return Val::make_table(t); }
                throw LuaError{"cjson.decode: expected ',' or ']'"};
            }
            throw LuaError{"cjson.decode: unterminated array"};
        }
        if (c == '{') {
            ++pos;
            Table* t = new_table();
            skip_ws();
            if (pos < s.size() && s[pos] == '}') { ++pos; return Val::make_table(t); }
            while (pos < s.size()) {
                Val k = json_decode_at(s, pos, depth + 1);
                if (k.kind != Val::Kind::Str) throw LuaError{"cjson.decode: object key must be string"};
                skip_ws();
                if (pos >= s.size() || s[pos] != ':') throw LuaError{"cjson.decode: expected ':'"};
                ++pos;
                Val v = json_decode_at(s, pos, depth + 1);
                t->set(k, std::move(v), mem_used_);
                skip_ws();
                if (pos < s.size() && s[pos] == ',') { ++pos; continue; }
                if (pos < s.size() && s[pos] == '}') { ++pos; return Val::make_table(t); }
                throw LuaError{"cjson.decode: expected ',' or '}'"};
            }
            throw LuaError{"cjson.decode: unterminated object"};
        }
        // Number
        size_t start = pos;
        while (pos < s.size() && (std::isdigit(static_cast<unsigned char>(s[pos])) ||
               s[pos] == '-' || s[pos] == '+' || s[pos] == '.' || s[pos] == 'e' || s[pos] == 'E')) {
            ++pos;
        }
        std::string ns(s.substr(start, pos - start));
        char* endp = nullptr;
        double d = std::strtod(ns.c_str(), &endp);
        if (ns.empty() || !endp || endp != ns.c_str() + ns.size()) {
            throw LuaError{"cjson.decode: invalid number"};
        }
        return Val::make_num(d);
    }

private:
    RedisCmdCallback cmd_cb_;
    bool resp3_ = false;
    uint64_t gas_ = 0;
    size_t mem_used_ = 0;
    size_t call_depth_ = 0;
    std::vector<std::unique_ptr<Table>> tables_;
    std::vector<std::unique_ptr<Func>> funcs_;
    std::vector<std::unordered_map<std::string, Val>> scopes_;

    Val get_var(const std::string& name) {
        for (size_t i = scopes_.size(); i-- > 0; ) {
            auto it = scopes_[i].find(name);
            if (it != scopes_[i].end()) return it->second;
        }
        return Val::make_nil();
    }

    void set_var(const std::string& name, Val v) {
        for (size_t i = scopes_.size(); i-- > 0; ) {
            auto it = scopes_[i].find(name);
            if (it != scopes_[i].end()) {
                it->second = std::move(v);
                return;
            }
        }
        scopes_[0][name] = std::move(v);
    }

    void exec_block(const std::vector<StmtPtr>& stmts, bool& broke, bool& returned, std::vector<Val>& ret_vals) {
        scopes_.emplace_back();
        struct PopScope { std::vector<std::unordered_map<std::string, Val>>& s; ~PopScope() { s.pop_back(); } } ps{scopes_};
        for (const auto& st : stmts) {
            exec_stmt(*st, broke, returned, ret_vals);
            if (broke || returned) break;
        }
    }

    void exec_stmt(const Stmt& st, bool& broke, bool& returned, std::vector<Val>& ret_vals) {
        charge_gas();
        switch (st.kind) {
            case StmtKind::LocalDecl: {
                std::vector<Val> vals = eval_expr_list(st.values);
                for (size_t i = 0; i < st.names.size(); ++i) {
                    scopes_.back()[st.names[i]] = (i < vals.size()) ? std::move(vals[i]) : Val::make_nil();
                }
                return;
            }
            case StmtKind::Assign: {
                std::vector<Val> vals = eval_expr_list(st.values);
                for (size_t i = 0; i < st.targets.size(); ++i) {
                    Val v = (i < vals.size()) ? std::move(vals[i]) : Val::make_nil();
                    const Expr& tgt = *st.targets[i];
                    if (tgt.kind == ExprKind::Var) {
                        set_var(tgt.sval, std::move(v));
                    } else if (tgt.kind == ExprKind::Index) {
                        Val obj = eval_one(*tgt.lhs);
                        Val key = eval_one(*tgt.rhs);
                        if (obj.kind != Val::Kind::Table) throw LuaError{"attempt to index a non-table value"};
                        obj.tval->set(key, std::move(v), mem_used_);
                    } else {
                        throw LuaError{"invalid assignment target"};
                    }
                }
                return;
            }
            case StmtKind::ExprStmt: {
                (void)eval_one(*st.expr);
                return;
            }
            case StmtKind::If: {
                for (const auto& br : st.branches) {
                    if (eval_one(*br.cond).truthy()) {
                        exec_block(br.body, broke, returned, ret_vals);
                        return;
                    }
                }
                if (!st.else_body.empty()) {
                    exec_block(st.else_body, broke, returned, ret_vals);
                }
                return;
            }
            case StmtKind::While: {
                while (eval_one(*st.expr).truthy()) {
                    charge_gas();
                    bool b = false;
                    exec_block(st.body, b, returned, ret_vals);
                    if (b || returned) break;
                }
                return;
            }
            case StmtKind::Repeat: {
                while (true) {
                    charge_gas();
                    scopes_.emplace_back();
                    bool b = false;
                    for (const auto& sub : st.body) {
                        exec_stmt(*sub, b, returned, ret_vals);
                        if (b || returned) break;
                    }
                    bool stop = (b || returned) ? true : eval_one(*st.expr).truthy();
                    scopes_.pop_back();
                    if (stop) break;
                }
                return;
            }
            case StmtKind::ForNum: {
                double start_v = 0, stop_v = 0, step_v = 1.0;
                if (!to_number(eval_one(*st.start_expr), start_v) ||
                    !to_number(eval_one(*st.stop_expr), stop_v)) {
                    throw LuaError{"'for' initial/limit value must be a number"};
                }
                if (st.step_expr && !to_number(eval_one(*st.step_expr), step_v)) {
                    throw LuaError{"'for' step must be a number"};
                }
                if (step_v == 0.0) throw LuaError{"'for' step is zero"};
                for (double cur = start_v; (step_v > 0 ? cur <= stop_v : cur >= stop_v); cur += step_v) {
                    charge_gas();
                    scopes_.emplace_back();
                    scopes_.back()[st.names[0]] = Val::make_num(cur);
                    bool b = false;
                    for (const auto& sub : st.body) {
                        exec_stmt(*sub, b, returned, ret_vals);
                        if (b || returned) break;
                    }
                    scopes_.pop_back();
                    if (b || returned) break;
                }
                return;
            }
            case StmtKind::ForIn: {
                // Supports ipairs(t) / pairs(t) directly
                if (st.expr->kind == ExprKind::Call && st.expr->lhs->kind == ExprKind::Var &&
                    (st.expr->lhs->sval == "ipairs" || st.expr->lhs->sval == "pairs") &&
                    !st.expr->args.empty()) {
                    bool is_ipairs = (st.expr->lhs->sval == "ipairs");
                    Val tv = eval_one(*st.expr->args[0]);
                    if (tv.kind != Val::Kind::Table) throw LuaError{"bad argument to iterator (table expected)"};
                    std::vector<std::pair<Val, Val>> items;
                    size_t alen = tv.tval->lua_len();
                    for (size_t i = 0; i < alen; ++i) {
                        if (tv.tval->arr[i].kind != Val::Kind::Nil) {
                            items.emplace_back(Val::make_num(static_cast<double>(i + 1)), tv.tval->arr[i]);
                        } else if (is_ipairs) {
                            break;
                        }
                    }
                    if (!is_ipairs) {
                        for (const auto& [k, v] : tv.tval->dict) items.emplace_back(Val::make_str(k), v);
                        for (const auto& [k, v] : tv.tval->int_dict) items.emplace_back(Val::make_num(static_cast<double>(k)), v);
                    }
                    for (const auto& [k, v] : items) {
                        charge_gas();
                        scopes_.emplace_back();
                        if (!st.names.empty()) scopes_.back()[st.names[0]] = k;
                        if (st.names.size() >= 2) scopes_.back()[st.names[1]] = v;
                        bool b = false;
                        for (const auto& sub : st.body) {
                            exec_stmt(*sub, b, returned, ret_vals);
                            if (b || returned) break;
                        }
                        scopes_.pop_back();
                        if (b || returned) break;
                    }
                    return;
                }
                throw LuaError{"generic 'for' supports ipairs(t) and pairs(t)"};
            }
            case StmtKind::Break:
                broke = true;
                return;
            case StmtKind::Return:
                ret_vals = eval_expr_list(st.values);
                returned = true;
                return;
            case StmtKind::FuncDecl: {
                funcs_.push_back(std::make_unique<Func>());
                Func* f = funcs_.back().get();
                f->is_native = false;
                f->params = &st.params;
                f->body = &st.body;
                if (st.is_local_func) scopes_.back()[st.func_name] = Val::make_func(f);
                else                  scopes_[0][st.func_name] = Val::make_func(f);
                return;
            }
        }
    }

    std::vector<Val> eval_expr_list(const std::vector<ExprPtr>& exprs) {
        std::vector<Val> out;
        for (size_t i = 0; i < exprs.size(); ++i) {
            if (i + 1 == exprs.size() && (exprs[i]->kind == ExprKind::Call || exprs[i]->kind == ExprKind::MethodCall)) {
                auto multi = eval_call(*exprs[i]);
                for (auto& mv : multi) out.push_back(std::move(mv));
            } else {
                out.push_back(eval_one(*exprs[i]));
            }
        }
        return out;
    }

    Val eval_one(const Expr& e) {
        charge_gas();
        switch (e.kind) {
            case ExprKind::Nil:  return Val::make_nil();
            case ExprKind::Bool: return Val::make_bool(e.bval);
            case ExprKind::Num:  return Val::make_num(e.nval);
            case ExprKind::Str:  return make_str_checked(e.sval);
            case ExprKind::Var:  return get_var(e.sval);
            case ExprKind::FuncLit: {
                funcs_.push_back(std::make_unique<Func>());
                Func* f = funcs_.back().get();
                f->is_native = false;
                f->params = &e.params;
                f->body = &e.body;
                return Val::make_func(f);
            }
            case ExprKind::Table: {
                Table* t = new_table();
                size_t seq = 1;
                for (const auto& f : e.fields) {
                    if (f.key) {
                        Val k = eval_one(*f.key);
                        Val v = eval_one(*f.val);
                        t->set(k, std::move(v), mem_used_);
                    } else {
                        Val v = eval_one(*f.val);
                        t->set(Val::make_num(static_cast<double>(seq++)), std::move(v), mem_used_);
                    }
                }
                return Val::make_table(t);
            }
            case ExprKind::Index: {
                Val obj = eval_one(*e.lhs);
                Val key = eval_one(*e.rhs);
                if (obj.kind != Val::Kind::Table) throw LuaError{"attempt to index a non-table value"};
                return obj.tval->get(key);
            }
            case ExprKind::Unary: {
                Val v = eval_one(*e.lhs);
                if (e.op == TokKind::KwNot) return Val::make_bool(!v.truthy());
                if (e.op == TokKind::Hash) {
                    if (v.kind == Val::Kind::Str)   return Val::make_num(static_cast<double>(v.sval.size()));
                    if (v.kind == Val::Kind::Table) return Val::make_num(static_cast<double>(v.tval->lua_len()));
                    throw LuaError{"attempt to get length of unsupported value"};
                }
                double d = 0;
                if (!to_number(v, d)) throw LuaError{"attempt to perform arithmetic on non-number"};
                if (e.op == TokKind::Minus) return Val::make_num(-d);
                if (e.op == TokKind::Tilde) return Val::make_num(static_cast<double>(~static_cast<int64_t>(d)));
                return Val::make_nil();
            }
            case ExprKind::Binary: {
                if (e.op == TokKind::KwAnd) {
                    Val l = eval_one(*e.lhs);
                    return l.truthy() ? eval_one(*e.rhs) : l;
                }
                if (e.op == TokKind::KwOr) {
                    Val l = eval_one(*e.lhs);
                    return l.truthy() ? l : eval_one(*e.rhs);
                }
                Val l = eval_one(*e.lhs);
                Val r = eval_one(*e.rhs);
                if (e.op == TokKind::EqEq)    return Val::make_bool(l.equals(r));
                if (e.op == TokKind::TildeEq) return Val::make_bool(!l.equals(r));
                if (e.op == TokKind::DotDot) {
                    if ((l.kind != Val::Kind::Str && l.kind != Val::Kind::Num) ||
                        (r.kind != Val::Kind::Str && r.kind != Val::Kind::Num)) {
                        throw LuaError{"attempt to concatenate non-string/number"};
                    }
                    std::string ls = to_lua_string(l);
                    std::string rs = to_lua_string(r);
                    if (ls.size() + rs.size() + mem_used_ > Limits::kMaxMemBytes) {
                        throw LuaError{"script memory limit exceeded"};
                    }
                    return make_str_checked(ls + rs);
                }
                if (e.op == TokKind::Lt || e.op == TokKind::Le || e.op == TokKind::Gt || e.op == TokKind::Ge) {
                    if (l.kind == Val::Kind::Str && r.kind == Val::Kind::Str) {
                        if (e.op == TokKind::Lt) return Val::make_bool(l.sval < r.sval);
                        if (e.op == TokKind::Le) return Val::make_bool(l.sval <= r.sval);
                        if (e.op == TokKind::Gt) return Val::make_bool(l.sval > r.sval);
                        return Val::make_bool(l.sval >= r.sval);
                    }
                    double a = 0, b = 0;
                    if (!to_number(l, a) || !to_number(r, b)) throw LuaError{"attempt to compare incompatible types"};
                    if (e.op == TokKind::Lt) return Val::make_bool(a < b);
                    if (e.op == TokKind::Le) return Val::make_bool(a <= b);
                    if (e.op == TokKind::Gt) return Val::make_bool(a > b);
                    return Val::make_bool(a >= b);
                }
                double a = 0, b = 0;
                if (!to_number(l, a) || !to_number(r, b)) throw LuaError{"attempt to perform arithmetic on non-number"};
                switch (e.op) {
                    case TokKind::Plus:       return Val::make_num(a + b);
                    case TokKind::Minus:      return Val::make_num(a - b);
                    case TokKind::Star:       return Val::make_num(a * b);
                    case TokKind::Slash:      return Val::make_num(b == 0.0 ? 0.0 : a / b);
                    case TokKind::SlashSlash: return Val::make_num(b == 0.0 ? 0.0 : std::floor(a / b));
                    case TokKind::Percent:    return Val::make_num(b == 0.0 ? 0.0 : a - std::floor(a / b) * b);
                    case TokKind::Caret:      return Val::make_num(std::pow(a, b));
                    case TokKind::Amp:        return Val::make_num(static_cast<double>(static_cast<int64_t>(a) & static_cast<int64_t>(b)));
                    case TokKind::Pipe:       return Val::make_num(static_cast<double>(static_cast<int64_t>(a) | static_cast<int64_t>(b)));
                    case TokKind::Tilde:      return Val::make_num(static_cast<double>(static_cast<int64_t>(a) ^ static_cast<int64_t>(b)));
                    case TokKind::Shl: {
                        int64_t sh = static_cast<int64_t>(b);
                        uint64_t ua = static_cast<uint64_t>(static_cast<int64_t>(a));
                        return Val::make_num((sh < 0 || sh >= 64) ? 0.0 : static_cast<double>(static_cast<int64_t>(ua << sh)));
                    }
                    case TokKind::Shr: {
                        int64_t sh = static_cast<int64_t>(b);
                        uint64_t ua = static_cast<uint64_t>(static_cast<int64_t>(a));
                        return Val::make_num((sh < 0 || sh >= 64) ? 0.0 : static_cast<double>(static_cast<int64_t>(ua >> sh)));
                    }
                    default: return Val::make_nil();
                }
            }
            case ExprKind::Call:
            case ExprKind::MethodCall: {
                auto multi = eval_call(e);
                return multi.empty() ? Val::make_nil() : std::move(multi[0]);
            }
        }
        return Val::make_nil();
    }

    std::vector<Val> eval_call(const Expr& e) {
        if (++call_depth_ > Limits::kMaxCallDepth) {
            --call_depth_;
            throw LuaError{"script call stack overflow"};
        }
        struct DepthPop { size_t& d; ~DepthPop() { --d; } } dp{call_depth_};

        Val callee;
        std::vector<Val> args;
        if (e.kind == ExprKind::MethodCall) {
            Val self = eval_one(*e.lhs);
            if (self.kind != Val::Kind::Table) throw LuaError{"attempt to call method on non-table"};
            callee = self.tval->get(Val::make_str(e.sval));
            args.push_back(self);
            auto rest = eval_expr_list(e.args);
            for (auto& a : rest) args.push_back(std::move(a));
        } else {
            callee = eval_one(*e.lhs);
            args = eval_expr_list(e.args);
        }

        if (callee.kind != Val::Kind::Func || !callee.fval) {
            throw LuaError{"attempt to call a non-function value"};
        }
        Func* f = callee.fval;
        if (f->is_native) {
            return f->native(*this, args);
        }
        scopes_.emplace_back();
        struct PopS { std::vector<std::unordered_map<std::string, Val>>& s; ~PopS() { s.pop_back(); } } ps{scopes_};
        for (size_t i = 0; i < f->params->size(); ++i) {
            scopes_.back()[(*f->params)[i]] = (i < args.size()) ? std::move(args[i]) : Val::make_nil();
        }
        bool broke = false, returned = false;
        std::vector<Val> ret_vals;
        for (const auto& st : *f->body) {
            exec_stmt(*st, broke, returned, ret_vals);
            if (returned || broke) break;
        }
        return ret_vals;
    }

    void install_stdlib() {
        auto& G = scopes_[0];

        // Core globals
        G["tonumber"] = Val::make_func(new_native([](VM&, const std::vector<Val>& a) -> std::vector<Val> {
            if (a.empty()) return {Val::make_nil()};
            double d = 0;
            if (to_number(a[0], d)) return {Val::make_num(d)};
            return {Val::make_nil()};
        }));
        G["tostring"] = Val::make_func(new_native([](VM& vm, const std::vector<Val>& a) -> std::vector<Val> {
            if (a.empty()) return {vm.make_str_checked("nil")};
            return {vm.make_str_checked(to_lua_string(a[0]))};
        }));
        G["type"] = Val::make_func(new_native([](VM& vm, const std::vector<Val>& a) -> std::vector<Val> {
            if (a.empty()) return {vm.make_str_checked("nil")};
            switch (a[0].kind) {
                case Val::Kind::Nil:   return {vm.make_str_checked("nil")};
                case Val::Kind::Bool:  return {vm.make_str_checked("boolean")};
                case Val::Kind::Num:   return {vm.make_str_checked("number")};
                case Val::Kind::Str:   return {vm.make_str_checked("string")};
                case Val::Kind::Table: return {vm.make_str_checked("table")};
                case Val::Kind::Func:  return {vm.make_str_checked("function")};
            }
            return {vm.make_str_checked("nil")};
        }));
        G["error"] = Val::make_func(new_native([](VM&, const std::vector<Val>& a) -> std::vector<Val> {
            throw LuaError{a.empty() ? "error" : to_lua_string(a[0])};
        }));
        G["assert"] = Val::make_func(new_native([](VM&, const std::vector<Val>& a) -> std::vector<Val> {
            if (a.empty() || !a[0].truthy()) {
                throw LuaError{(a.size() >= 2) ? to_lua_string(a[1]) : "assertion failed!"};
            }
            return a;
        }));
        G["pcall"] = Val::make_func(new_native([](VM& vm, const std::vector<Val>& a) -> std::vector<Val> {
            if (a.empty() || a[0].kind != Val::Kind::Func || !a[0].fval) {
                return {Val::make_bool(false), vm.make_str_checked("attempt to call a non-function")};
            }
            std::vector<Val> sub(a.begin() + 1, a.end());
            try {
                Func* f = a[0].fval;
                std::vector<Val> res;
                if (f->is_native) {
                    res = f->native(vm, sub);
                } else {
                    vm.scopes_.emplace_back();
                    struct PopS { std::vector<std::unordered_map<std::string, Val>>& s; ~PopS() { s.pop_back(); } } ps{vm.scopes_};
                    for (size_t i = 0; i < f->params->size(); ++i) {
                        vm.scopes_.back()[(*f->params)[i]] = (i < sub.size()) ? std::move(sub[i]) : Val::make_nil();
                    }
                    bool broke = false, returned = false;
                    for (const auto& st : *f->body) {
                        vm.exec_stmt(*st, broke, returned, res);
                        if (returned || broke) break;
                    }
                }
                std::vector<Val> out;
                out.push_back(Val::make_bool(true));
                for (auto& r : res) out.push_back(std::move(r));
                return out;
            } catch (const LuaError& ex) {
                return {Val::make_bool(false), vm.make_str_checked(ex.message)};
            }
        }));
        G["unpack"] = Val::make_func(new_native([](VM&, const std::vector<Val>& a) -> std::vector<Val> {
            if (a.empty() || a[0].kind != Val::Kind::Table) return {};
            size_t n = a[0].tval->lua_len();
            std::vector<Val> out;
            out.reserve(n);
            for (size_t i = 0; i < n; ++i) out.push_back(a[0].tval->arr[i]);
            return out;
        }));

        // redis.* bridge
        Table* redis_t = new_table();
        auto make_redis_call = [this](bool protected_call) -> Func* {
            return new_native([this, protected_call](VM& vm, const std::vector<Val>& a) -> std::vector<Val> {
                if (a.empty()) throw LuaError{"redis.call requires at least 1 argument"};
                std::vector<std::string> cmd_args;
                cmd_args.reserve(a.size());
                for (const auto& v : a) cmd_args.push_back(to_lua_string(v));
                std::string raw_reply = cmd_cb_(cmd_args);
                size_t pos = 0;
                bool is_err = false;
                std::string err_msg;
                Val decoded = vm.decode_resp(raw_reply, pos, is_err, err_msg);
                if (is_err && !protected_call) {
                    throw LuaError{err_msg};
                }
                return {std::move(decoded)};
            });
        };
        redis_t->dict["call"]  = Val::make_func(make_redis_call(false));
        redis_t->dict["pcall"] = Val::make_func(make_redis_call(true));
        redis_t->dict["error_reply"] = Val::make_func(new_native([](VM& vm, const std::vector<Val>& a) -> std::vector<Val> {
            Table* t = vm.new_table();
            t->dict["err"] = vm.make_str_checked(a.empty() ? "ERR" : to_lua_string(a[0]));
            return {Val::make_table(t)};
        }));
        redis_t->dict["status_reply"] = Val::make_func(new_native([](VM& vm, const std::vector<Val>& a) -> std::vector<Val> {
            Table* t = vm.new_table();
            t->dict["ok"] = vm.make_str_checked(a.empty() ? "OK" : to_lua_string(a[0]));
            return {Val::make_table(t)};
        }));
        redis_t->dict["sha1hex"] = Val::make_func(new_native([](VM& vm, const std::vector<Val>& a) -> std::vector<Val> {
            std::string s = a.empty() ? "" : to_lua_string(a[0]);
            return {vm.make_str_checked(sha1_hex(s))};
        }));
        G["redis"] = Val::make_table(redis_t);

        // table.*
        Table* tbl_t = new_table();
        tbl_t->dict["insert"] = Val::make_func(new_native([](VM& vm, const std::vector<Val>& a) -> std::vector<Val> {
            if (a.size() < 2 || a[0].kind != Val::Kind::Table) throw LuaError{"bad arguments to table.insert"};
            Table* t = a[0].tval;
            if (a.size() == 2) {
                t->set(Val::make_num(static_cast<double>(t->lua_len() + 1)), a[1], vm.mem_used_);
            } else {
                double pos_d = 1;
                to_number(a[1], pos_d);
                size_t idx = (pos_d < 1) ? 0 : static_cast<size_t>(pos_d - 1);
                if (idx > t->arr.size()) idx = t->arr.size();
                t->arr.insert(t->arr.begin() + static_cast<ptrdiff_t>(idx), a[2]);
            }
            return {};
        }));
        tbl_t->dict["remove"] = Val::make_func(new_native([](VM&, const std::vector<Val>& a) -> std::vector<Val> {
            if (a.empty() || a[0].kind != Val::Kind::Table) throw LuaError{"bad arguments to table.remove"};
            Table* t = a[0].tval;
            size_t n = t->lua_len();
            if (n == 0) return {Val::make_nil()};
            size_t idx = n - 1;
            if (a.size() >= 2) {
                double pos_d = static_cast<double>(n);
                to_number(a[1], pos_d);
                if (pos_d >= 1 && static_cast<size_t>(pos_d) <= n) idx = static_cast<size_t>(pos_d - 1);
            }
            Val removed = t->arr[idx];
            t->arr.erase(t->arr.begin() + static_cast<ptrdiff_t>(idx));
            return {std::move(removed)};
        }));
        tbl_t->dict["concat"] = Val::make_func(new_native([](VM& vm, const std::vector<Val>& a) -> std::vector<Val> {
            if (a.empty() || a[0].kind != Val::Kind::Table) throw LuaError{"bad argument to table.concat"};
            std::string sep = (a.size() >= 2) ? to_lua_string(a[1]) : "";
            size_t n = a[0].tval->lua_len();
            std::string res;
            for (size_t i = 0; i < n; ++i) {
                if (i > 0) res.append(sep);
                res.append(to_lua_string(a[0].tval->arr[i]));
                if (res.size() + vm.mem_used_ > Limits::kMaxMemBytes) throw LuaError{"script memory limit exceeded"};
            }
            return {vm.make_str_checked(std::move(res))};
        }));
        tbl_t->dict["unpack"] = G["unpack"];
        G["table"] = Val::make_table(tbl_t);

        // string.* (100% bounds-checked & memory-capped)
        Table* str_t = new_table();
        str_t->dict["len"] = Val::make_func(new_native([](VM&, const std::vector<Val>& a) -> std::vector<Val> {
            std::string s = a.empty() ? "" : to_lua_string(a[0]);
            return {Val::make_num(static_cast<double>(s.size()))};
        }));
        str_t->dict["sub"] = Val::make_func(new_native([](VM& vm, const std::vector<Val>& a) -> std::vector<Val> {
            if (a.size() < 2) return {vm.make_str_checked("")};
            std::string s = to_lua_string(a[0]);
            double id = 1, jd = static_cast<double>(s.size());
            to_number(a[1], id);
            if (a.size() >= 3) to_number(a[2], jd);
            int64_t len = static_cast<int64_t>(s.size());
            int64_t si = static_cast<int64_t>(id);
            int64_t sj = static_cast<int64_t>(jd);
            if (si < 0) si = len + si + 1;
            if (sj < 0) sj = len + sj + 1;
            if (si < 1) si = 1;
            if (sj > len) sj = len;
            if (si > sj || len == 0) return {vm.make_str_checked("")};
            return {vm.make_str_checked(s.substr(static_cast<size_t>(si - 1), static_cast<size_t>(sj - si + 1)))};
        }));
        str_t->dict["lower"] = Val::make_func(new_native([](VM& vm, const std::vector<Val>& a) -> std::vector<Val> {
            std::string s = a.empty() ? "" : to_lua_string(a[0]);
            for (char& ch : s) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
            return {vm.make_str_checked(std::move(s))};
        }));
        str_t->dict["upper"] = Val::make_func(new_native([](VM& vm, const std::vector<Val>& a) -> std::vector<Val> {
            std::string s = a.empty() ? "" : to_lua_string(a[0]);
            for (char& ch : s) ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
            return {vm.make_str_checked(std::move(s))};
        }));
        str_t->dict["rep"] = Val::make_func(new_native([](VM& vm, const std::vector<Val>& a) -> std::vector<Val> {
            if (a.size() < 2) return {vm.make_str_checked("")};
            std::string s = to_lua_string(a[0]);
            double nd = 0; to_number(a[1], nd);
            if (nd <= 0 || s.empty()) return {vm.make_str_checked("")};
            uint64_t n = static_cast<uint64_t>(nd);
            if (n > Limits::kMaxMemBytes || s.size() > Limits::kMaxMemBytes / std::max<uint64_t>(1, n) ||
                vm.mem_used_ + s.size() * n > Limits::kMaxMemBytes) {
                throw LuaError{"script memory limit exceeded"};
            }
            std::string out;
            out.reserve(s.size() * n);
            for (uint64_t i = 0; i < n; ++i) out.append(s);
            return {vm.make_str_checked(std::move(out))};
        }));
        str_t->dict["find"] = Val::make_func(new_native([](VM&, const std::vector<Val>& a) -> std::vector<Val> {
            if (a.size() < 2) return {Val::make_nil()};
            std::string s = to_lua_string(a[0]);
            std::string pat = to_lua_string(a[1]);
            size_t init = 0;
            if (a.size() >= 3) {
                double d = 1; to_number(a[2], d);
                if (d > 1) init = static_cast<size_t>(d - 1);
            }
            if (init > s.size()) return {Val::make_nil()};
            size_t pos = s.find(pat, init);
            if (pos == std::string::npos) return {Val::make_nil()};
            return {Val::make_num(static_cast<double>(pos + 1)), Val::make_num(static_cast<double>(pos + pat.size()))};
        }));
        G["string"] = Val::make_table(str_t);

        // math.*
        Table* math_t = new_table();
        math_t->dict["pi"]   = Val::make_num(3.14159265358979323846);
        math_t->dict["huge"] = Val::make_num(std::numeric_limits<double>::infinity());
        math_t->dict["floor"] = Val::make_func(new_native([](VM&, const std::vector<Val>& a) -> std::vector<Val> {
            double d = 0; if (!a.empty() && to_number(a[0], d)) return {Val::make_num(std::floor(d))};
            throw LuaError{"bad argument to math.floor"};
        }));
        math_t->dict["ceil"] = Val::make_func(new_native([](VM&, const std::vector<Val>& a) -> std::vector<Val> {
            double d = 0; if (!a.empty() && to_number(a[0], d)) return {Val::make_num(std::ceil(d))};
            throw LuaError{"bad argument to math.ceil"};
        }));
        math_t->dict["abs"] = Val::make_func(new_native([](VM&, const std::vector<Val>& a) -> std::vector<Val> {
            double d = 0; if (!a.empty() && to_number(a[0], d)) return {Val::make_num(std::abs(d))};
            throw LuaError{"bad argument to math.abs"};
        }));
        math_t->dict["min"] = Val::make_func(new_native([](VM&, const std::vector<Val>& a) -> std::vector<Val> {
            if (a.empty()) throw LuaError{"math.min requires >= 1 argument"};
            double m = 0; if (!to_number(a[0], m)) throw LuaError{"bad argument to math.min"};
            for (size_t i = 1; i < a.size(); ++i) {
                double d = 0; if (!to_number(a[i], d)) throw LuaError{"bad argument to math.min"};
                if (d < m) m = d;
            }
            return {Val::make_num(m)};
        }));
        math_t->dict["max"] = Val::make_func(new_native([](VM&, const std::vector<Val>& a) -> std::vector<Val> {
            if (a.empty()) throw LuaError{"math.max requires >= 1 argument"};
            double m = 0; if (!to_number(a[0], m)) throw LuaError{"bad argument to math.max"};
            for (size_t i = 1; i < a.size(); ++i) {
                double d = 0; if (!to_number(a[i], d)) throw LuaError{"bad argument to math.max"};
                if (d > m) m = d;
            }
            return {Val::make_num(m)};
        }));
        G["math"] = Val::make_table(math_t);

        // bit.* (100% bounds-checked C++20 — immune to CVE-2024-31449!)
        Table* bit_t = new_table();
        auto req_u32 = [](const Val& v) -> uint32_t {
            double d = 0;
            if (!to_number(v, d)) throw LuaError{"bit library requires numeric arguments"};
            return static_cast<uint32_t>(static_cast<int64_t>(d));
        };
        bit_t->dict["tobit"] = Val::make_func(new_native([req_u32](VM&, const std::vector<Val>& a) -> std::vector<Val> {
            if (a.empty()) throw LuaError{"bit.tobit requires 1 argument"};
            return {Val::make_num(static_cast<double>(static_cast<int32_t>(req_u32(a[0]))))};
        }));
        bit_t->dict["bnot"] = Val::make_func(new_native([req_u32](VM&, const std::vector<Val>& a) -> std::vector<Val> {
            if (a.empty()) throw LuaError{"bit.bnot requires 1 argument"};
            return {Val::make_num(static_cast<double>(static_cast<int32_t>(~req_u32(a[0]))))};
        }));
        bit_t->dict["band"] = Val::make_func(new_native([req_u32](VM&, const std::vector<Val>& a) -> std::vector<Val> {
            if (a.empty()) throw LuaError{"bit.band requires >= 1 argument"};
            uint32_t acc = req_u32(a[0]);
            for (size_t i = 1; i < a.size(); ++i) acc &= req_u32(a[i]);
            return {Val::make_num(static_cast<double>(static_cast<int32_t>(acc)))};
        }));
        bit_t->dict["bor"] = Val::make_func(new_native([req_u32](VM&, const std::vector<Val>& a) -> std::vector<Val> {
            if (a.empty()) throw LuaError{"bit.bor requires >= 1 argument"};
            uint32_t acc = req_u32(a[0]);
            for (size_t i = 1; i < a.size(); ++i) acc |= req_u32(a[i]);
            return {Val::make_num(static_cast<double>(static_cast<int32_t>(acc)))};
        }));
        bit_t->dict["bxor"] = Val::make_func(new_native([req_u32](VM&, const std::vector<Val>& a) -> std::vector<Val> {
            if (a.empty()) throw LuaError{"bit.bxor requires >= 1 argument"};
            uint32_t acc = req_u32(a[0]);
            for (size_t i = 1; i < a.size(); ++i) acc ^= req_u32(a[i]);
            return {Val::make_num(static_cast<double>(static_cast<int32_t>(acc)))};
        }));
        bit_t->dict["lshift"] = Val::make_func(new_native([req_u32](VM&, const std::vector<Val>& a) -> std::vector<Val> {
            if (a.size() < 2) throw LuaError{"bit.lshift requires 2 arguments"};
            uint32_t v = req_u32(a[0]), n = req_u32(a[1]) & 31U;
            return {Val::make_num(static_cast<double>(static_cast<int32_t>(v << n)))};
        }));
        bit_t->dict["rshift"] = Val::make_func(new_native([req_u32](VM&, const std::vector<Val>& a) -> std::vector<Val> {
            if (a.size() < 2) throw LuaError{"bit.rshift requires 2 arguments"};
            uint32_t v = req_u32(a[0]), n = req_u32(a[1]) & 31U;
            return {Val::make_num(static_cast<double>(static_cast<int32_t>(v >> n)))};
        }));
        G["bit"] = Val::make_table(bit_t);

        // cjson.*
        Table* json_t = new_table();
        json_t->dict["encode"] = Val::make_func(new_native([](VM& vm, const std::vector<Val>& a) -> std::vector<Val> {
            std::string out;
            vm.json_encode_into(a.empty() ? Val::make_nil() : a[0], out);
            return {vm.make_str_checked(std::move(out))};
        }));
        json_t->dict["decode"] = Val::make_func(new_native([](VM& vm, const std::vector<Val>& a) -> std::vector<Val> {
            if (a.empty() || a[0].kind != Val::Kind::Str) throw LuaError{"cjson.decode requires a string"};
            size_t pos = 0;
            return {vm.json_decode_at(a[0].sval, pos)};
        }));
        G["cjson"] = Val::make_table(json_t);
    }
};

// ---------------- Thread-Safe Compiled SHA-1 Script Cache ----------------
class ScriptCache {
public:
    std::shared_ptr<const LuaChunk> compile_and_cache(std::string_view script) {
        if (script.size() > Limits::kMaxScriptLen) {
            throw LuaError{"script exceeds maximum allowed size"};
        }
        std::string digest = sha1_hex(script);
        {
            std::lock_guard<std::mutex> lk(mtx_);
            auto it = cache_.find(digest);
            if (it != cache_.end()) return it->second;
        }
        Lexer lex(script);
        auto toks = lex.tokenize();
        Parser parser(std::move(toks));
        auto chunk = std::make_shared<LuaChunk>();
        chunk->sha1 = digest;
        chunk->stmts = parser.parse_chunk();

        std::lock_guard<std::mutex> lk(mtx_);
        if (cache_.size() >= kMaxCachedScripts) {
            cache_.clear(); // bounded memory against cache-flood DoS
        }
        cache_[digest] = chunk;
        return chunk;
    }

    std::shared_ptr<const LuaChunk> get(std::string_view sha1) const {
        std::string key(sha1);
        for (char& c : key) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        std::lock_guard<std::mutex> lk(mtx_);
        auto it = cache_.find(key);
        return (it != cache_.end()) ? it->second : nullptr;
    }

    bool exists(std::string_view sha1) const {
        return get(sha1) != nullptr;
    }

    void flush() {
        std::lock_guard<std::mutex> lk(mtx_);
        cache_.clear();
    }

private:
    static constexpr size_t kMaxCachedScripts = 4096;
    mutable std::mutex mtx_;
    std::unordered_map<std::string, std::shared_ptr<const LuaChunk>> cache_;
};

} // namespace lua
} // namespace oxnb::kv
