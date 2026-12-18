#ifndef HPP_GUARD_MDNSPP_RESOLVER_INSTANCE_QUERY_H
#define HPP_GUARD_MDNSPP_RESOLVER_INSTANCE_QUERY_H

#include "monitor/fixture.h"

#include "support/query_packets.h"

#include "mdnspp/mdns_options.h"
#include "mdnspp/monitor_options.h"

#include <catch2/catch_test_macros.hpp>

#include <cstddef>

namespace instance_query_support {

inline constexpr const char *http = "_http._tcp.local";
inline constexpr const char *instance = "Svc._http._tcp.local";
inline constexpr const char *host = "svc.local";

inline mdnspp::monitor_options with_mode(mdnspp::monitor_mode mode)
{
    mdnspp::monitor_options opts = mode_options(mode);
    opts.on_found = [](const mdnspp::resolved_service &) {};
    return opts;
}

inline mdnspp::test_support::decoded_query only_packet(monitor_fixture &f)
{
    REQUIRE(f.socket().sent_packets().size() == 1);
    return mdnspp::test_support::decode_query(f.socket().sent_packets()[0].data);
}

}

#endif
