#include "rate_limit_helpers.h"

#include "mdnspp/mdns_options.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <vector>
#include <cstdint>
#include <variant>
#include <algorithm>
#include <string_view>

using namespace mdnspp;
using namespace mdnspp::detail;
using namespace mdnspp::testing;

using namespace std::chrono_literals;

namespace {

constexpr std::string_view service_type_name = "_http._tcp.local.";
constexpr std::string_view host_name = "myhost.local.";

using ms_list = std::vector<std::chrono::milliseconds>;

struct sent_record
{
    dns_type type;
    dns_name owner;
    bool cache_flush;
    test_clock::time_point at;
};

using send_log = std::vector<sent_record>;

mdns_options fixed_delay()
{
    mdns_options mopts;
    mopts.response_delay_min = 50ms;
    mopts.response_delay_max = 50ms;
    return mopts;
}

void take(server_fixture &f, send_log &log)
{
    for(const auto &packet : responses_to(f, mdns_group()))
    {
        for(const mdns_record_variant &rv : parse_response(packet))
        {
            std::visit([&](const auto &r)
            {
                log.push_back({record_type(rv), r.name, r.cache_flush, test_clock::now()});
            }, rv);
        }
    }
    f.clear_sent();
}

void run_delays(server_fixture &f, send_log &log, test_clock::time_point until)
{
    for(int32_t i = 0; i < 8 && f.server.delay_timer().has_pending(); ++i)
    {
        if(test_clock::now() + f.server.delay_timer().last_duration() > until)
            return;
        advance(f.server.delay_timer().last_duration());
        f.server.delay_timer().fire();
        take(f, log);
    }
}

ms_list offsets(const send_log &log, std::string_view owner, dns_type type, test_clock::time_point t0)
{
    ms_list found;
    for(const sent_record &record : log)
    {
        if(record.type == type && record.owner == dns_name{owner})
            found.push_back(std::chrono::duration_cast<std::chrono::milliseconds>(record.at - t0));
    }
    return found;
}

void check_floor_and_flush(const send_log &log, test_clock::time_point t0)
{
    CHECK(offsets(log, instance_name, dns_type::srv, t0) == ms_list{0ms, 250ms});
    CHECK(offsets(log, host_name, dns_type::a, t0) == ms_list{0ms, 250ms});
    CHECK(std::ranges::all_of(log, [](const sent_record &r) { return r.type == dns_type::ptr || r.cache_flush; }));
}

test_clock::time_point answer_ptr_then_probe(server_fixture &f, send_log &log)
{
    live(f);
    ask(f, service_type_name, dns_type::ptr);
    run_delays(f, log, test_clock::now() + 1s);
    const test_clock::time_point t0 = test_clock::now();
    for(const dns_type type : {dns_type::srv, dns_type::txt, dns_type::a})
        REQUIRE(std::ranges::count(log, type, &sent_record::type) == 1);
    advance(100ms);
    f.inject(asker(), build_probe_query(make_test_info(), 120, response_mode::multicast));
    take(f, log);
    return t0;
}

}

TEST_CASE("an update joining a probe defense keeps its PTR to the one-second limit", "[server_probe_floor_scope]")
{
    server_fixture f{make_test_info(), {}, fixed_delay()};
    send_log log;
    const test_clock::time_point t0 = answer_ptr_then_probe(f, log);

    advance(50ms);
    f.update(make_test_service());
    take(f, log);
    CHECK(offsets(log, enumeration_name, dns_type::ptr, t0) == ms_list{150ms});
    CHECK(offsets(log, instance_name, dns_type::txt, t0) == ms_list{0ms, 150ms});
    run_delays(f, log, t0 + 1s);

    CHECK(offsets(log, service_type_name, dns_type::ptr, t0) == ms_list{0ms, 1000ms});
    check_floor_and_flush(log, t0);
}

TEST_CASE("a PTR answer joining a probe defense waits its second while the probed records keep the floor",
          "[server_probe_floor_scope]")
{
    server_fixture f{make_test_info(), {}, fixed_delay()};
    send_log log;
    const test_clock::time_point t0 = answer_ptr_then_probe(f, log);

    advance(50ms);
    ask(f, service_type_name, dns_type::ptr);
    take(f, log);
    REQUIRE(f.server.delay_timer().last_duration() == 50ms);
    run_delays(f, log, t0 + 1s);

    CHECK(offsets(log, instance_name, dns_type::txt, t0) == ms_list{0ms, 250ms});
    CHECK(offsets(log, service_type_name, dns_type::ptr, t0) == ms_list{0ms, 1000ms});
    check_floor_and_flush(log, t0);
}

TEST_CASE("a probe defense alone still goes out at its 250 ms floor", "[server_probe_floor_scope]")
{
    server_fixture f{make_test_info(), {}, fixed_delay()};
    send_log log;
    const test_clock::time_point t0 = answer_ptr_then_probe(f, log);

    run_delays(f, log, t0 + 1s);

    CHECK(offsets(log, instance_name, dns_type::txt, t0) == ms_list{0ms, 250ms});
    CHECK(offsets(log, service_type_name, dns_type::ptr, t0) == ms_list{0ms});
    check_floor_and_flush(log, t0);
}
