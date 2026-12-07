#ifndef HPP_GUARD_MDNSPP_SERVER_DETAIL_SIBLING_MEMBERS_H
#define HPP_GUARD_MDNSPP_SERVER_DETAIL_SIBLING_MEMBERS_H

#include "mdnspp/dns_name.h"
#include "mdnspp/service_info.h"

#include "mdnspp/detail/sibling_records.h"

#include <string>
#include <cstdint>

inline mdnspp::dns_name name_of(const std::string &label)
{
    return mdnspp::dns_name{label + "._test._tcp.local."};
}

inline mdnspp::service_info info_hosted(const std::string &label, const std::string &host)
{
    mdnspp::service_info info;
    info.service_name = name_of(label);
    info.service_type = "_test._tcp.local.";
    info.hostname = host;
    info.port = 8080;
    return info;
}

inline mdnspp::service_info info_named(const std::string &label)
{
    return info_hosted(label, "host.local.");
}

struct pair_of_members
{
    pair_of_members()
        : registry()
        , first(registry.join(0))
        , second(registry.join(0))
    {
        publish_both("svc");
    }

    void publish_both(const std::string &label)
    {
        registry.publish(first, info_named(label));
        registry.publish(second, info_named(label));
    }

    std::string joined_name()
    {
        mdnspp::service_info late = info_named("svc");
        registry.apply_renames(registry.join(0), late);
        return late.service_name.str();
    }

    mdnspp::detail::sibling_records registry;
    uint64_t first;
    uint64_t second;
};

#endif
