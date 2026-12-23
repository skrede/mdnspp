#ifndef HPP_GUARD_MDNSPP_DETAIL_RESOLVED_SERVICE_TYPE_H
#define HPP_GUARD_MDNSPP_DETAIL_RESOLVED_SERVICE_TYPE_H

#include "mdnspp/records.h"
#include "mdnspp/network_interface.h"

#include <chrono>
#include <string>
#include <vector>
#include <cstdint>

namespace mdnspp {

struct resolved_service
{
    dns_name instance_name;
    dns_name hostname;
    uint16_t port{0};
    std::vector<service_txt> txt_entries;
    std::vector<std::string> ipv4_addresses;
    std::vector<std::string> ipv6_addresses;
    std::chrono::nanoseconds ttl_remaining{};
    uint32_t wire_ttl{0};
    network_interface source_interface{};
    uint16_t priority{0};
    uint16_t weight{0};
};

}

#endif
