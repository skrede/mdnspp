#ifndef HPP_GUARD_MDNSPP_RESOLVER_INTEREST_H
#define HPP_GUARD_MDNSPP_RESOLVER_INTEREST_H

#include "monitor/fixture.h"

#include "support/query_packets.h"
#include "support/response_packets.h"

#include "mdnspp/mdns_options.h"
#include "mdnspp/monitor_options.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <vector>
#include <cstddef>
#include <cstdint>

namespace interest_support {

inline constexpr const char *http = "_http._tcp.local";
inline constexpr const char *instance = "Svc._http._tcp.local";
inline constexpr const char *host = "svc.local";

struct interest_log
{
    std::size_t found;
    loss_log lost;

    interest_log()
        : found(0)
        , lost()
    {
    }
};

inline mdnspp::monitor_options logging_options(mdnspp::monitor_mode mode, interest_log &log)
{
    mdnspp::monitor_options opts = loss_options(log.lost);
    opts.mode = mode;
    opts.on_found = [&log](const mdnspp::resolved_service &) { ++log.found; };
    return opts;
}

inline mdnspp::mdns_options fixed_delay_options()
{
    mdnspp::mdns_options opts = no_refresh_options();
    opts.response_delay_min = std::chrono::milliseconds{50};
    opts.response_delay_max = std::chrono::milliseconds{50};
    opts.initial_interval = std::chrono::seconds{100};
    return opts;
}

inline std::vector<std::byte> complete_answer(const char *name = instance, uint32_t srv_ttl = 4500)
{
    return mdnspp::test_support::response_packet({mdnspp::test_support::srv_record(name, host, 8080, srv_ttl),
                                                  mdnspp::test_support::txt_record(name, {{"k", "v"}}, 4500),
                                                  mdnspp::test_support::a_record(host, "192.0.2.5", 4500)});
}

inline void start_and_query(monitor_fixture &f, const char *name = instance)
{
    f.start();
    f.mon.query_service_instance(name);
    f.ex.drain_posted();
}

}

#endif
