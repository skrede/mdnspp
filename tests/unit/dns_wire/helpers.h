#ifndef HPP_GUARD_MDNSPP_DNS_WIRE_HELPERS_H
#define HPP_GUARD_MDNSPP_DNS_WIRE_HELPERS_H

#include "packets.h"

#include "mdnspp/detail/dns_wire.h"

#include "mdnspp/records.h"
#include "mdnspp/endpoint.h"
#include "mdnspp/mdns_error.h"
#include "mdnspp/service_info.h"

#include "support/wire_bytes.h"

#include <catch2/catch_test_macros.hpp>

#include <span>
#include <string>
#include <vector>
#include <cstddef>
#include <variant>
#include <optional>

using mdnspp::test_support::bytes;
using mdnspp::test_support::read_u16_be;

static_assert(
    std::is_same_v<
        decltype(mdnspp::detail::read_dns_name(
            std::span<const std::byte>{},
            std::size_t{})),
        mdnspp::detail::expected<std::string, mdnspp::mdns_error>>,
    "read_dns_name must return detail::expected<std::string, mdns_error>");

inline uint16_t packet_ancount(const std::vector<std::byte> &pkt)
{
    if(pkt.size() < 8)
        return 0;
    return read_u16_be(pkt, 6);
}

inline std::vector<mdnspp::mdns_record_variant> make_large_ptr_known_answers(std::size_t count)
{
    std::vector<mdnspp::mdns_record_variant> records;
    records.reserve(count);
    for(std::size_t i = 0; i < count; ++i)
        records.push_back(make_ptr_record("_http._tcp.local.",
                                          "VeryLongServiceInstanceName" + std::to_string(i)
                                              + "ExtraLongSuffixForSizePadding._http._tcp.local."));
    return records;
}

#endif
