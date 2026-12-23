#ifndef HPP_GUARD_MDNSPP_DETAIL_RECORD_BOUNDS_H
#define HPP_GUARD_MDNSPP_DETAIL_RECORD_BOUNDS_H

#include <span>
#include <cstddef>

namespace mdnspp::detail {

// Subtraction keeps the check exact for any offset and length; offset + length wraps for values near SIZE_MAX.
inline bool record_fits(std::span<const std::byte> buffer, size_t offset, size_t length) noexcept
{
    return offset <= buffer.size() && length <= buffer.size() - offset;
}

// The prefix up to the end of the record, so compression pointers stay resolvable. Call only after record_fits.
inline std::span<const std::byte>
record_extent(std::span<const std::byte> buffer, size_t offset, size_t length) noexcept
{
    return buffer.first(offset + length);
}

}

#endif
