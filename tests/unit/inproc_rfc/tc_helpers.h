#ifndef HPP_GUARD_MDNSPP_INPROC_RFC_TC_HELPERS_H
#define HPP_GUARD_MDNSPP_INPROC_RFC_TC_HELPERS_H

#include "helpers.h"

#include "support/tc_packets.h"

#include <span>
#include <chrono>
#include <memory>
#include <vector>
#include <cstddef>
#include <utility>

struct tc_arrival
{
    mdnspp::endpoint sender;
    std::size_t continuations;
    test_clock::duration at;
};

struct tc_log
{
    tc_log()
        : arrivals()
        , started(false)
        , first_packet()
    {
    }

    std::vector<tc_arrival> arrivals;
    bool started;
    test_clock::time_point first_packet;
};

inline mdnspp::mdns_options tc_timing_opts()
{
    mdnspp::mdns_options opts;
    opts.response_delay_min = std::chrono::milliseconds{1};
    opts.response_delay_max = std::chrono::milliseconds{1};
    opts.tc_wait_min = std::chrono::milliseconds{400};
    opts.tc_wait_max = std::chrono::milliseconds{400};
    return opts;
}

inline mdnspp::service_options record_tc_arrivals(tc_log &log)
{
    mdnspp::service_options opts;
    opts.respond_to_meta_queries = false;
    opts.on_tc_continuation = [&log](const mdnspp::endpoint &sender, std::size_t count)
    {
        log.arrivals.push_back(tc_arrival{sender, count, test_clock::now() - log.first_packet});
    };
    return opts;
}

inline std::vector<std::byte> truncated_ptr_query()
{
    mdnspp::test_support::tc_packet_spec spec;
    spec.questions = {mdnspp::test_support::tc_question{"_http._tcp.local.", mdnspp::dns_type::ptr, false}};
    return mdnspp::test_support::build_tc_packet(spec);
}

struct tc_timing_rig
{
    explicit tc_timing_rig(const mdnspp::mdns_options &mdns_opts)
        : h()
        , log()
        , injectors()
        , live(h, make_service("TcServer._http._tcp.local.", "_http._tcp.local.", "tcserver.local.", 9200),
               record_tc_arrivals(log), mdns_opts)
    {
    }

    void send(std::size_t source, const std::vector<std::byte> &packet)
    {
        if(!log.started)
        {
            log.started = true;
            log.first_packet = test_clock::now();
        }
        while(injectors.size() <= source)
            injectors.push_back(std::make_unique<inproc_socket<test_clock>>(h.executor));
        injectors[source]->send(mdns_multicast_ep(), std::span<const std::byte>(packet));
        h.executor.drain();
    }

    const mdnspp::endpoint &source(std::size_t index) const { return injectors[index]->assigned_endpoint(); }

    inproc_harness h;
    tc_log log;
    std::vector<std::unique_ptr<inproc_socket<test_clock>>> injectors;
    live_server live;
};

#endif
