// ===========================================================================
//  JsonScan.hpp
//  Zero-allocation JSON scanning: only string_views into the frame buffer.
//  Taken from an earlier in-house stream parser; the namespace (jscan) is
//  kept for compatibility with it.
//
//  Known, intentional limits: AsString does not unescape; numbers go
//  through std::from_chars (GCC >= 11 for doubles).
// ===========================================================================
#ifndef JSON_SCAN_HPP
#define JSON_SCAN_HPP

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace jscan {
bool FindMember(std::string_view obj, std::string_view key, std::string_view* value) noexcept;
bool AsString(std::string_view v, std::string_view* out) noexcept;   // no unescape
bool AsDouble(std::string_view v, double* out) noexcept;             // "1.5" or 1.5
bool AsUint64(std::string_view v, std::uint64_t* out) noexcept;
bool NextElement(std::string_view arr, std::size_t* pos, std::string_view* elem) noexcept;
// A single pass over the members of an object: repeated FindMember calls
// would rescan the object from the start for every key.
bool NextMember(std::string_view obj, std::size_t* pos, std::string_view* key,
                std::string_view* value) noexcept;
// Walks the elements of an array: f(std::string_view elem) -> bool (false = stop).
template <class F>
bool ForEach(std::string_view arr, F&& f) noexcept {
    std::size_t pos = 0;
    std::string_view e;
    while (NextElement(arr, &pos, &e))
        if (!f(e)) return false;
    return pos != std::string_view::npos;
}
}  // namespace jscan

#endif  // JSON_SCAN_HPP
