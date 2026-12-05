#ifndef HPP_GUARD_MDNSPP_RESOLVER_BROWSE_H
#define HPP_GUARD_MDNSPP_RESOLVER_BROWSE_H

#include "support/query_packets.h"
#include "support/response_packets.h"

#include "mdnspp/dns_name.h"
#include "mdnspp/endpoint.h"
#include "mdnspp/mdns_options.h"
#include "mdnspp/query_options.h"
#include "mdnspp/socket_options.h"
#include "mdnspp/resolved_service.h"
#include "mdnspp/basic_service_discovery.h"

#include "mdnspp/testing/test_clock.h"
#include "mdnspp/testing/mock_policy.h"

#include <chrono>
#include <string>
#include <vector>
#include <cstddef>
#include <utility>
#include <system_error>

namespace browse_support {

using mdnspp::testing::test_clock;
using test_discovery = mdnspp::basic_service_discovery<mdnspp::testing::mock_policy>;

inline constexpr const char *http = "_http._tcp.local";
inline constexpr const char *instance = "Svc._http._tcp.local";
inline constexpr const char *host = "svc.local";

inline mdnspp::mdns_options pinned_delay()
{
    mdnspp::mdns_options opts;
    opts.response_delay_min = std::chrono::milliseconds{50};
    opts.response_delay_max = std::chrono::milliseconds{50};
    return opts;
}

struct browse_rig
{
    explicit browse_rig(mdnspp::query_options opts = {}, mdnspp::mdns_options mdns = pinned_delay())
        : clock_scope{}
        , ex{}
        , done{false}
        , ec{}
        , services{}
        , sd{ex, std::move(opts), mdnspp::socket_options{}, std::move(mdns)}
    {
    }

    void browse(const char *type = "_http._tcp.local.")
    {
        sd.async_browse(type, [this](std::error_code code, std::vector<mdnspp::resolved_service> found)
        {
            done = true;
            ec = code;
            services = std::move(found);
        });
    }

    void inject(std::vector<std::byte> packet)
    {
        sd.socket().inject_receive(sd.socket().default_metadata(), std::move(packet));
        ex.drain_posted();
    }

    void inject_from(const std::string &address, std::vector<std::byte> packet)
    {
        sd.socket().inject_receive(mdnspp::endpoint{address, 5353}, std::move(packet));
        ex.drain_posted();
    }

    void fire_silence()
    {
        sd.timer().fire();
        ex.drain_posted();
    }

    std::vector<mdnspp::test_support::decoded_query> sent_queries() const
    {
        std::vector<mdnspp::test_support::decoded_query> queries;
        for(const auto &packet : sd.socket().sent_packets())
            queries.push_back(mdnspp::test_support::decode_query(packet.data));
        return queries;
    }

    mdnspp::testing::scoped_test_clock clock_scope;
    mdnspp::testing::mock_executor ex;
    bool done;
    std::error_code ec;
    std::vector<mdnspp::resolved_service> services;
    test_discovery sd;
};

inline std::vector<mdnspp::dns_name> instance_names(const browse_rig &rig)
{
    std::vector<mdnspp::dns_name> names;
    for(const auto &service : rig.services)
        names.push_back(service.instance_name);
    return names;
}

}

#endif
