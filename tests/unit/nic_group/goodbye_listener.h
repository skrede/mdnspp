#ifndef HPP_GUARD_MDNSPP_NIC_GROUP_GOODBYE_LISTENER_H
#define HPP_GUARD_MDNSPP_NIC_GROUP_GOODBYE_LISTENER_H

#include "fixture.h"
#include "sniffer.h"

#include "mdnspp/inproc/inproc_socket.h"

#include "mdnspp/policy.h"
#include "mdnspp/records.h"
#include "mdnspp/endpoint.h"

#include "mdnspp/detail/dns_frame.h"

#include <span>
#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <variant>
#include <algorithm>
#include <system_error>

struct goodbye_listener
{
    explicit goodbye_listener(mdnspp::inproc::inproc_executor<test_clock> &ex)
        : addresses()
        , socket(ex, sniffer_options(ipv4_group))
    {
        arm();
    }

    void arm()
    {
        socket.async_receive([this](std::error_code, const mdnspp::recv_metadata &, std::span<std::byte> data)
        {
            record(data);
            arm();
        });
    }

    void record(std::span<const std::byte> data)
    {
        std::vector<uint32_t> ttls;
        std::string address;
        mdnspp::detail::walk_dns_frame(data, mdnspp::endpoint{}, [&](mdnspp::mdns_record_variant rv)
        {
            if(const auto *a = std::get_if<mdnspp::record_a>(&rv))
                address = a->address_string;
            ttls.push_back(std::visit([](const auto &rec) { return rec.ttl; }, rv));
        });
        if(!ttls.empty() && std::ranges::all_of(ttls, [](uint32_t ttl) { return ttl == 0; }))
            addresses.push_back(address);
    }

    std::vector<std::string> sorted() const
    {
        std::vector<std::string> copy = addresses;
        std::ranges::sort(copy);
        return copy;
    }

    std::vector<std::string> addresses;
    mdnspp::inproc::inproc_socket<test_clock> socket;
};

#endif
