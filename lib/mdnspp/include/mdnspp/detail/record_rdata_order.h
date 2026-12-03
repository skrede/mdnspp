#ifndef HPP_GUARD_MDNSPP_DETAIL_RECORD_RDATA_ORDER_H
#define HPP_GUARD_MDNSPP_DETAIL_RECORD_RDATA_ORDER_H

#include "mdnspp/detail/dns_enums.h"

#include "mdnspp/records.h"
#include "mdnspp/dns_name.h"

#include <tuple>
#include <compare>
#include <variant>
#include <algorithm>
#include <type_traits>

namespace mdnspp::detail {

inline const dns_name &record_owner(const mdns_record_variant &rec)
{
    return std::visit([](const auto &r) -> const dns_name & { return r.name; }, rec);
}

inline dns_class record_class(const mdns_record_variant &rec)
{
    return std::visit([](const auto &r) { return r.rclass; }, rec);
}

// Orders exactly as typed_rdata_equal compares: two records of one type are equivalent here when it holds.
inline std::weak_ordering rdata_order(const mdns_record_variant &a, const mdns_record_variant &b)
{
    return std::visit([](const auto &lhs, const auto &rhs) -> std::weak_ordering {
        using record_t = std::remove_cvref_t<decltype(lhs)>;
        if constexpr (!std::is_same_v<record_t, std::remove_cvref_t<decltype(rhs)>>)
            return std::weak_ordering::equivalent;
        else if constexpr (std::is_same_v<record_t, record_a> || std::is_same_v<record_t, record_aaaa>)
            return lhs.address_string <=> rhs.address_string;
        else if constexpr (std::is_same_v<record_t, record_ptr>)
            return lhs.ptr_name <=> rhs.ptr_name;
        else if constexpr (std::is_same_v<record_t, record_srv>)
            return std::tie(lhs.priority, lhs.weight, lhs.port, lhs.srv_name) <=>
                   std::tie(rhs.priority, rhs.weight, rhs.port, rhs.srv_name);
        else
            return std::lexicographical_compare_three_way(
                lhs.entries.begin(), lhs.entries.end(), rhs.entries.begin(), rhs.entries.end(),
                [](const service_txt &x, const service_txt &y) -> std::weak_ordering {
                    if (auto cmp = x.key <=> y.key; cmp != 0)
                        return cmp;
                    return x.value <=> y.value;
                });
    }, a, b);
}

}

#endif
