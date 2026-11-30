#ifndef HPP_GUARD_MDNSPP_RESOLVER_EVERY_ORDER_H
#define HPP_GUARD_MDNSPP_RESOLVER_EVERY_ORDER_H

#include "support/permutations.h"

#include "mdnspp/records.h"
#include "mdnspp/resolved_service.h"

#include <catch2/catch_test_macros.hpp>

#include <vector>
#include <cstddef>

inline bool same_service(const mdnspp::resolved_service &lhs, const mdnspp::resolved_service &rhs)
{
    return lhs.instance_name.str() == rhs.instance_name.str() && lhs.hostname.str() == rhs.hostname.str() &&
           lhs.port == rhs.port && lhs.txt_entries == rhs.txt_entries && lhs.ipv4_addresses == rhs.ipv4_addresses &&
           lhs.ipv6_addresses == rhs.ipv6_addresses && lhs.wire_ttl == rhs.wire_ttl &&
           lhs.priority == rhs.priority && lhs.weight == rhs.weight;
}

inline bool same_services(const std::vector<mdnspp::resolved_service> &lhs,
                          const std::vector<mdnspp::resolved_service> &rhs)
{
    if(lhs.size() != rhs.size())
        return false;
    for(std::size_t i = 0; i < lhs.size(); ++i)
        if(!same_service(lhs[i], rhs[i]))
            return false;
    return true;
}

inline std::vector<mdnspp::resolved_service> resolved_in_every_order(const std::vector<mdnspp::mdns_record_variant> &set,
                                                                     std::size_t orders)
{
    std::vector<mdnspp::resolved_service> first;
    std::size_t index = 0;
    mdnspp::test_support::for_each_order(set, [&](const std::vector<mdnspp::mdns_record_variant> &order) {
        auto result = mdnspp::aggregate(order);
        CAPTURE(index);
        if(index == 0)
            first = result;
        CHECK(same_services(result, first));
        ++index;
    });
    REQUIRE(index == orders);
    return first;
}

#endif
