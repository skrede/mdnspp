#ifndef HPP_GUARD_MDNSPP_DETAIL_INSTANCE_DIFF_H
#define HPP_GUARD_MDNSPP_DETAIL_INSTANCE_DIFF_H

#include "mdnspp/detail/dns_enums.h"

#include "mdnspp/monitor_options.h"
#include "mdnspp/resolved_service.h"

#include <array>
#include <vector>
#include <cstddef>
#include <algorithm>
#include <functional>

namespace mdnspp::detail {

struct instance_change
{
    update_event event;
    dns_type type;

    bool operator==(const instance_change &) const = default;
};

template <typename T, typename Same>
bool lacks_any(const std::vector<T> &from, const std::vector<T> &in, Same same)
{
    return std::ranges::any_of(from, [&](const T &item) {
        return std::ranges::none_of(in, [&](const T &other) { return same(item, other); });
    });
}

inline bool srv_differs(const resolved_service &before, const resolved_service &after)
{
    return before.hostname != after.hostname || before.port != after.port || before.priority != after.priority ||
           before.weight != after.weight;
}

inline bool txt_changed(const resolved_service &before, const resolved_service &after)
{
    return before.txt_entries != after.txt_entries;
}

using change_flags = std::array<bool, 4>;

inline change_flags removed_flags(const resolved_service &before, const resolved_service &after)
{
    return {srv_differs(before, after),
            !before.txt_entries.empty() && txt_changed(before, after),
            lacks_any(before.ipv4_addresses, after.ipv4_addresses, std::equal_to<>{}),
            lacks_any(before.ipv6_addresses, after.ipv6_addresses, std::equal_to<>{})};
}

inline change_flags added_flags(const resolved_service &before, const resolved_service &after)
{
    return {srv_differs(before, after),
            !after.txt_entries.empty() && txt_changed(before, after),
            lacks_any(after.ipv4_addresses, before.ipv4_addresses, std::equal_to<>{}),
            lacks_any(after.ipv6_addresses, before.ipv6_addresses, std::equal_to<>{})};
}

inline void append_changes(std::vector<instance_change> &out, update_event event, const change_flags &flags)
{
    constexpr std::array<dns_type, 4> types{dns_type::srv, dns_type::txt, dns_type::a, dns_type::aaaa};
    for (std::size_t i = 0; i < types.size(); ++i)
        if (flags[i])
            out.push_back({event, types[i]});
}

inline std::vector<instance_change> diff_instance(const resolved_service &before, const resolved_service &after)
{
    std::vector<instance_change> changes;
    append_changes(changes, update_event::removed, removed_flags(before, after));
    append_changes(changes, update_event::added, added_flags(before, after));
    return changes;
}

}

#endif
