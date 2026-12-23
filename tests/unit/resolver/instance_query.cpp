#include "instance_query.h"

#include "support/response_packets.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <vector>
#include <cstddef>
#include <algorithm>

namespace {

using namespace mdnspp::test_support;
using namespace instance_query_support;
using mdnspp::dns_type;
using std::chrono::milliseconds;

mdnspp::mdns_options refresh_at_80()
{
    mdnspp::mdns_options opts;
    opts.ttl_refresh_thresholds = {0.80};
    opts.refresh_jitter_pct = 0.0;
    opts.initial_interval = milliseconds{200000};
    opts.max_interval = milliseconds{400000};
    return opts;
}

void establish_refreshing(monitor_fixture &f)
{
    f.watch_and_start({http});
    f.inject(response_packet({ptr_record(http, instance, 4500), srv_record(instance, host, 8080, 100),
                              txt_record(instance, {{"k", "v"}}, 4500), a_record(host, "192.0.2.5", 4500)}));
    f.socket().clear_sent();
}

bool lists_address(const decoded_query &query, const char *name, std::vector<std::byte> rdata)
{
    return std::ranges::any_of(query.known, [&](const sent_answer &a) {
        return a.name == mdnspp::dns_name{name} && a.type == dns_type::a && a.rdata == rdata;
    });
}

}

TEST_CASE("a TTL refresh asks SRV and TXT of the instance and A and AAAA of its SRV target", "[resolver_instance_query]")
{
    monitor_fixture f{with_mode(mdnspp::monitor_mode::ttl_refresh), refresh_at_80()};
    establish_refreshing(f);

    f.fire_after(milliseconds{80001});

    decoded_query query = only_packet(f);
    CHECK(query.questions.size() == 4);
    CHECK(asks(query, instance, dns_type::srv));
    CHECK(asks(query, instance, dns_type::txt));
    CHECK(asks(query, host, dns_type::a));
    CHECK(asks(query, host, dns_type::aaaa));
    CHECK(query.questions[0].qclass == 1);
}

TEST_CASE("a TTL refresh lists records above half their TTL as known answers", "[resolver_instance_query]")
{
    monitor_fixture f{with_mode(mdnspp::monitor_mode::ttl_refresh), refresh_at_80()};
    establish_refreshing(f);

    f.fire_after(milliseconds{80001});

    decoded_query query = only_packet(f);
    CHECK(query.answers == 2);
    CHECK(known_of(query, instance, dns_type::txt) == 1);
    CHECK(known_of(query, host, dns_type::a) == 1);
    CHECK(known_of(query, instance, dns_type::srv) == 0);
}

TEST_CASE("a record awaiting a cache flush is never a known answer", "[resolver_instance_query]")
{
    monitor_fixture f{with_mode(mdnspp::monitor_mode::ttl_refresh), refresh_at_80()};
    establish_refreshing(f);
    f.fire_after(milliseconds{79500});
    f.inject_from(second_sender(), response_packet({a_record(host, "192.0.2.6", 4500)}));
    f.socket().clear_sent();

    f.fire_after(milliseconds{600});

    decoded_query query = only_packet(f);
    CHECK(known_of(query, host, dns_type::a) == 1);
    CHECK(lists_address(query, host, bytes({192, 0, 2, 6})));
    CHECK_FALSE(lists_address(query, host, bytes({192, 0, 2, 5})));
}

TEST_CASE("query_service_instance asks SRV and TXT of the instance when no SRV is cached", "[resolver_instance_query]")
{
    monitor_fixture f{with_mode(mdnspp::monitor_mode::observe), no_refresh_options()};
    f.start();

    f.mon.query_service_instance(instance);
    f.ex.drain_posted();

    decoded_query query = only_packet(f);
    CHECK(query.questions.size() == 2);
    CHECK(asks(query, instance, dns_type::srv));
    CHECK(asks(query, instance, dns_type::txt));
    CHECK(query.answers == 0);
    CHECK_FALSE(query.truncated);
}

TEST_CASE("query_service_instance adds the target's addresses once an SRV is cached", "[resolver_instance_query]")
{
    monitor_fixture f{with_mode(mdnspp::monitor_mode::observe), no_refresh_options()};
    f.start();
    f.inject(response_packet({srv_record(instance, host, 8080, 4500), txt_record(instance, {{"k", "v"}}, 4500)}));
    f.socket().clear_sent();

    f.mon.query_service_instance(instance);
    f.ex.drain_posted();

    decoded_query query = only_packet(f);
    CHECK(query.questions.size() == 4);
    CHECK(asks(query, host, dns_type::a));
    CHECK(asks(query, host, dns_type::aaaa));
    CHECK(query.answers == 2);
    CHECK(known_of(query, instance, dns_type::srv) == 1);
    CHECK(known_of(query, instance, dns_type::txt) == 1);
}
