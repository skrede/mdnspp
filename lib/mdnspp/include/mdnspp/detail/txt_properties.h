#ifndef HPP_GUARD_MDNSPP_DETAIL_TXT_PROPERTIES_H
#define HPP_GUARD_MDNSPP_DETAIL_TXT_PROPERTIES_H

#include "mdnspp/records.h"
#include "mdnspp/dns_name.h"

#include <set>
#include <tuple>
#include <vector>
#include <algorithm>
#include <string_view>

namespace mdnspp::detail {

// RFC 6763 section 6.4: case is ignored when interpreting a key; folding is ASCII only, as in RFC 6762 section 16.
inline bool txt_key_precedes(std::string_view lhs, std::string_view rhs)
{
    return std::ranges::lexicographical_compare(lhs, rhs, [](char a, char b) {
        return dns_name::ascii_fold(a) < dns_name::ascii_fold(b);
    });
}

// RFC 6763 section 6.4: a client MUST silently ignore all but the first occurrence of a key.
inline std::vector<service_txt> first_occurrences(const std::vector<service_txt> &entries)
{
    std::set<std::string_view, decltype(&txt_key_precedes)> seen{&txt_key_precedes};
    std::vector<service_txt> kept;
    for (const auto &entry : entries)
        if (seen.insert(entry.key).second)
            kept.push_back(entry);
    return kept;
}

inline bool txt_precedes(const std::vector<service_txt> &lhs, const std::vector<service_txt> &rhs)
{
    return std::ranges::lexicographical_compare(lhs, rhs, [](const service_txt &a, const service_txt &b) {
        return std::tie(a.key, a.value) < std::tie(b.key, b.value);
    });
}

}

#endif
