#ifndef HPP_GUARD_MDNSPP_SERVER_TC_HELPERS_H
#define HPP_GUARD_MDNSPP_SERVER_TC_HELPERS_H

#include "fixture.h"

#include "support/tc_packets.h"

#include "mdnspp/testing/test_clock.h"

#include <chrono>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <string_view>
#include <initializer_list>

struct query_call
{
    mdnspp::endpoint sender;
    dns_type type;
    mdnspp::response_mode mode;
};

struct continuation_call
{
    mdnspp::endpoint sender;
    std::size_t count;
};

enum class tc_callback : uint8_t
{
    continuation,
    query
};

struct tc_calls
{
    std::vector<query_call> queries;
    std::vector<continuation_call> continuations;
    std::vector<tc_callback> order;
};

inline mdnspp::service_options recording_tc_callbacks(tc_calls &calls)
{
    mdnspp::service_options opts;
    opts.on_query = [&calls](const mdnspp::endpoint &sender, dns_type type, mdnspp::response_mode mode)
    {
        calls.queries.push_back(query_call{sender, type, mode});
        calls.order.push_back(tc_callback::query);
    };
    opts.on_tc_continuation = [&calls](const mdnspp::endpoint &sender, std::size_t count)
    {
        calls.continuations.push_back(continuation_call{sender, count});
        calls.order.push_back(tc_callback::continuation);
    };
    return opts;
}

inline mdnspp::mdns_options fixed_tc_wait()
{
    mdnspp::mdns_options opts;
    opts.tc_wait_min = std::chrono::milliseconds{400};
    opts.tc_wait_max = std::chrono::milliseconds{400};
    opts.response_delay_min = std::chrono::milliseconds{20};
    opts.response_delay_max = std::chrono::milliseconds{20};
    return opts;
}

inline mdnspp::endpoint tc_sender()
{
    return mdnspp::endpoint{"192.0.2.20", 5353};
}

inline mdnspp::test_support::tc_packet_spec asks(std::initializer_list<mdnspp::test_support::tc_question> questions)
{
    mdnspp::test_support::tc_packet_spec spec;
    spec.questions = questions;
    return spec;
}

inline mdnspp::record_srv our_srv(uint32_t ttl)
{
    const mdnspp::service_info info = make_test_info();
    mdnspp::record_srv srv;
    srv.name = info.service_name;
    srv.srv_name = info.hostname;
    srv.port = info.port;
    srv.ttl = ttl;
    srv.rclass = mdnspp::dns_class::in;
    return srv;
}

inline mdnspp::record_ptr other_ptr(std::string_view instance)
{
    mdnspp::record_ptr ptr;
    ptr.name = "_http._tcp.local.";
    ptr.ptr_name = instance;
    ptr.ttl = 4500;
    ptr.rclass = mdnspp::dns_class::in;
    return ptr;
}

struct tc_server
{
    explicit tc_server(mdnspp::service_info info = make_test_info())
        : calls{}
        , f{std::move(info), recording_tc_callbacks(calls), fixed_tc_wait()}
    {
        f.go_live();
        f.clear_sent();
    }

    void inject(const mdnspp::test_support::tc_packet_spec &spec, const mdnspp::endpoint &from = tc_sender())
    {
        f.inject(from, mdnspp::test_support::build_tc_packet(spec));
    }

    void fire_tc()
    {
        f.server.tc_timer().fire();
    }

    void fire_delay()
    {
        if(f.server.delay_timer().has_pending())
            f.server.delay_timer().fire();
    }

    const std::vector<mdnspp::testing::sent_packet> &sent()
    {
        return f.sent();
    }

    tc_calls calls;
    server_fixture f;
};

#endif
