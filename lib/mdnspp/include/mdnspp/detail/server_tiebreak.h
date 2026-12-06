#ifndef HPP_GUARD_MDNSPP_DETAIL_SERVER_TIEBREAK_H
#define HPP_GUARD_MDNSPP_DETAIL_SERVER_TIEBREAK_H

#include <vector>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <algorithm>

namespace mdnspp::detail {

// RFC 6762 §8.2.1 orders records by class, then type, then rdata bytes; the defaulted comparison follows the
// member order.
struct tiebreak_record
{
    uint16_t rclass{1};
    uint16_t rtype{0};
    std::vector<std::byte> rdata;

    friend std::strong_ordering operator<=>(const tiebreak_record &, const tiebreak_record &) = default;
};

// RFC 6762 §8.2.1 over full record sets: when one sorted set is a prefix of the other, the longer set wins.
// Returns < 0 when ours loses and > 0 when it wins; 0 means identical data, which is not a conflict.
inline int32_t compare_record_sets(std::vector<tiebreak_record> ours,
                                   std::vector<tiebreak_record> theirs)
{
    std::sort(ours.begin(), ours.end());
    std::sort(theirs.begin(), theirs.end());

    auto count = (std::min)(ours.size(), theirs.size());
    for(std::size_t i = 0; i < count; ++i)
    {
        auto cmp = ours[i] <=> theirs[i];
        if(cmp < 0) return -1;
        if(cmp > 0) return 1;
    }
    if(ours.size() < theirs.size()) return -1;
    if(ours.size() > theirs.size()) return 1;
    return 0;
}

}

#endif
