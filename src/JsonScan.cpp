// ===========================================================================
//  JsonScan.cpp
//  Taken unchanged in logic from an earlier in-house stream parser.
// ===========================================================================
#include "JsonScan.hpp"

#include <charconv>
#include <system_error>

namespace {

inline void SkipWs(const char*& p, const char* e) noexcept {
    while (p < e && (*p == ' ' || *p == '\n' || *p == '\r' || *p == '\t')) ++p;
}

inline bool SkipString(const char*& p, const char* e) noexcept {
    ++p;   // opening quote
    while (p < e) {
        if (*p == '\\') { p += 2; continue; }
        if (*p == '"') { ++p; return true; }
        ++p;
    }
    return false;
}

bool SkipValue(const char*& p, const char* e) noexcept {
    SkipWs(p, e);
    if (p >= e) return false;
    if (*p == '"') return SkipString(p, e);
    if (*p == '{' || *p == '[') {
        int depth = 0;
        while (p < e) {
            const char c = *p;
            if (c == '"') {
                if (!SkipString(p, e)) return false;
                continue;
            }
            if (c == '{' || c == '[') ++depth;
            else if (c == '}' || c == ']') {
                if (--depth == 0) { ++p; return true; }
            }
            ++p;
        }
        return false;
    }
    const char* s = p;
    while (p < e && *p != ',' && *p != '}' && *p != ']' && *p != ' ' && *p != '\n'
           && *p != '\r' && *p != '\t')
        ++p;
    return p > s;
}

inline std::string_view Trim(std::string_view v) noexcept {
    const char* p = v.data();
    const char* e = p + v.size();
    SkipWs(p, e);
    while (e > p && (e[-1] == ' ' || e[-1] == '\n' || e[-1] == '\r' || e[-1] == '\t')) --e;
    return std::string_view(p, static_cast<std::size_t>(e - p));
}

inline std::string_view Unquote(std::string_view v) noexcept {
    v = Trim(v);
    if (v.size() >= 2 && v.front() == '"' && v.back() == '"') return v.substr(1, v.size() - 2);
    return v;
}

}  // namespace

bool jscan::FindMember(std::string_view obj, std::string_view key,
                       std::string_view* value) noexcept {
    const char* p = obj.data();
    const char* e = p + obj.size();
    SkipWs(p, e);
    if (p >= e || *p != '{') return false;
    ++p;
    for (;;) {
        SkipWs(p, e);
        if (p >= e || *p == '}') return false;
        if (*p != '"') return false;
        const char* ks = p + 1;
        if (!SkipString(p, e)) return false;
        const std::string_view k(ks, static_cast<std::size_t>(p - 1 - ks));
        SkipWs(p, e);
        if (p >= e || *p != ':') return false;
        ++p;
        SkipWs(p, e);
        const char* vs = p;
        if (!SkipValue(p, e)) return false;
        if (k == key) {
            *value = std::string_view(vs, static_cast<std::size_t>(p - vs));
            return true;
        }
        SkipWs(p, e);
        if (p < e && *p == ',') { ++p; continue; }
        return false;
    }
}

bool jscan::NextMember(std::string_view obj, std::size_t* pos, std::string_view* key,
                       std::string_view* value) noexcept {
    if (*pos == std::string_view::npos) return false;
    const char* b = obj.data();
    const char* e = b + obj.size();
    const char* p;
    if (*pos == 0) {
        p = b;
        SkipWs(p, e);
        if (p >= e || *p != '{') { *pos = std::string_view::npos; return false; }
        ++p;
    } else {
        p = b + *pos;
    }
    SkipWs(p, e);
    if (p >= e || *p != '"') { *pos = std::string_view::npos; return false; }
    const char* ks = p + 1;
    if (!SkipString(p, e)) { *pos = std::string_view::npos; return false; }
    *key = std::string_view(ks, static_cast<std::size_t>(p - 1 - ks));
    SkipWs(p, e);
    if (p >= e || *p != ':') { *pos = std::string_view::npos; return false; }
    ++p;
    SkipWs(p, e);
    const char* vs = p;
    if (!SkipValue(p, e)) { *pos = std::string_view::npos; return false; }
    *value = std::string_view(vs, static_cast<std::size_t>(p - vs));
    SkipWs(p, e);
    if (p < e && *p == ',') ++p;
    else if (!(p < e && *p == '}')) { *pos = std::string_view::npos; return false; }
    // On '}' the position stays there: the next call finds no '"' and returns
    // npos, which for the caller means "end".
    *pos = static_cast<std::size_t>(p - b);
    return true;
}

bool jscan::AsString(std::string_view v, std::string_view* out) noexcept {
    v = Trim(v);
    if (v.size() < 2 || v.front() != '"' || v.back() != '"') return false;
    *out = v.substr(1, v.size() - 2);
    return true;
}

bool jscan::AsDouble(std::string_view v, double* out) noexcept {
    v = Unquote(v);
    if (v.empty() || v == "null") return false;
    const auto r = std::from_chars(v.data(), v.data() + v.size(), *out);
    return r.ec == std::errc() && r.ptr == v.data() + v.size();
}

bool jscan::AsUint64(std::string_view v, std::uint64_t* out) noexcept {
    v = Unquote(v);
    if (v.empty()) return false;
    const auto r = std::from_chars(v.data(), v.data() + v.size(), *out);
    return r.ec == std::errc() && r.ptr == v.data() + v.size();
}

bool jscan::NextElement(std::string_view arr, std::size_t* pos,
                        std::string_view* elem) noexcept {
    if (*pos == std::string_view::npos) return false;
    const char* b = arr.data();
    const char* e = b + arr.size();
    const char* p;
    if (*pos == 0) {
        p = b;
        SkipWs(p, e);
        if (p >= e || *p != '[') { *pos = std::string_view::npos; return false; }
        ++p;
    } else {
        p = b + *pos;
    }
    SkipWs(p, e);
    if (p >= e) { *pos = std::string_view::npos; return false; }
    if (*p == ']') { *pos = static_cast<std::size_t>(p - b); return false; }
    const char* s = p;
    if (!SkipValue(p, e)) { *pos = std::string_view::npos; return false; }
    *elem = std::string_view(s, static_cast<std::size_t>(p - s));
    SkipWs(p, e);
    if (p < e && *p == ',') ++p;
    else if (!(p < e && *p == ']')) { *pos = std::string_view::npos; return false; }
    *pos = static_cast<std::size_t>(p - b);
    return true;
}

