#include "fixture.h"

#include "support/query_packets.h"
#include "support/response_packets.h"

#include "mdnspp/detail/monitor_queries.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <variant>
#include <algorithm>
#include <string_view>
#include <initializer_list>

using namespace mdnspp::test_support;

namespace {

std::string instance_of(std::string_view label)
{
    return std::string{label} + "._http._tcp.local";
}

mdnspp::cache_entry ptr_entry(std::string_view label, uint32_t wire_ttl, int64_t remaining_s)
{
    mdnspp::cache_entry entry;
    entry.record = ptr_record("_http._tcp.local", instance_of(label), wire_ttl);
    entry.wire_ttl = wire_ttl;
    entry.ttl_remaining = std::chrono::seconds{remaining_s};
    return entry;
}

mdnspp::mdns_options capped(std::size_t cap)
{
    mdnspp::mdns_options opts = no_refresh_options();
    opts.max_known_answers = cap;
    return opts;
}

std::vector<mdnspp::dns_name> kept(const std::vector<mdnspp::cache_entry> &entries, std::size_t cap)
{
    std::vector<mdnspp::dns_name> names;
    for(const auto &record : mdnspp::detail::select_known_answers(entries, capped(cap)))
        names.push_back(std::get<mdnspp::record_ptr>(record).ptr_name);
    return names;
}

std::vector<mdnspp::dns_name> names_of(std::initializer_list<std::string_view> labels)
{
    std::vector<mdnspp::dns_name> names;
    for(std::string_view label : labels)
        names.emplace_back(instance_of(label));
    return names;
}

// "c" has the most time left but less than half its TTL, so it is never a known answer.
std::vector<mdnspp::cache_entry> five_entries()
{
    return {ptr_entry("a", 100, 60), ptr_entry("b", 100, 90), ptr_entry("c", 1000, 400), ptr_entry("d", 100, 80),
            ptr_entry("e", 100, 70)};
}

bool carries(const sent_answer &answer, const mdnspp::mdns_record_variant &record)
{
    return std::visit([&answer](const auto &r) { return answer.rdata == record_rdata(r); }, record);
}

}

TEST_CASE("select_known_answers keeps every entry above half its TTL when unlimited", "[monitor][known_answer]")
{
    CHECK(kept(five_entries(), 0) == names_of({"a", "b", "d", "e"}));
    CHECK(kept({}, 0).empty());
    CHECK(kept({}, 2).empty());
}

TEST_CASE("select_known_answers keeps the highest remaining TTLs up to the cap", "[monitor][known_answer]")
{
    CHECK(kept(five_entries(), 1) == names_of({"b"}));
    CHECK(kept(five_entries(), 2) == names_of({"b", "d"}));
    CHECK(kept(five_entries(), 3) == names_of({"b", "d", "e"}));
}

TEST_CASE("select_known_answers keeps every selected entry when the cap equals their count", "[monitor][known_answer]")
{
    auto names = kept(five_entries(), 4);
    CHECK(std::ranges::is_permutation(names, names_of({"a", "b", "d", "e"})));
}

TEST_CASE("select_known_answers keeps entries with equal remaining TTL in input order", "[monitor][known_answer]")
{
    const std::vector<mdnspp::cache_entry> entries{ptr_entry("w", 100, 80), ptr_entry("x", 100, 90),
                                                   ptr_entry("y", 100, 80), ptr_entry("z", 100, 80)};
    CHECK(kept(entries, 3) == names_of({"x", "w", "y"}));
}

TEST_CASE("a capped monitor sends the PTR known answers with the highest remaining TTL", "[monitor][known_answer]")
{
    monitor_fixture f{mode_options(mdnspp::monitor_mode::observe), capped(2)};
    f.watch_and_start({"_http._tcp.local"});
    f.inject(response_packet({ptr_record("_http._tcp.local", instance_of("i1"), 1000),
                              ptr_record("_http._tcp.local", instance_of("i2"), 5000),
                              ptr_record("_http._tcp.local", instance_of("i3"), 2000),
                              ptr_record("_http._tcp.local", instance_of("i4"), 4000),
                              ptr_record("_http._tcp.local", instance_of("i5"), 3000)}));
    f.socket().clear_sent();

    f.mon.query_service_type("_http._tcp.local");
    f.ex.drain_posted();

    REQUIRE(f.socket().sent_packets().size() == 1);
    auto query = decode_query(f.socket().sent_packets()[0].data);
    REQUIRE(query.known.size() == 2);
    CHECK(carries(query.known[0], ptr_record("_http._tcp.local", instance_of("i2"), 5000)));
    CHECK(carries(query.known[1], ptr_record("_http._tcp.local", instance_of("i4"), 4000)));
}

TEST_CASE("a capped instance question sends the SRV known answers with the highest remaining TTL",
          "[monitor][known_answer]")
{
    monitor_fixture f{mode_options(mdnspp::monitor_mode::observe), capped(2)};
    f.watch_and_start({"_http._tcp.local"});
    const auto instance = instance_of("i1");
    f.inject(response_packet({ptr_record("_http._tcp.local", instance, 4500),
                              srv_record(instance, "h1.local", 1, 100, false),
                              srv_record(instance, "h2.local", 2, 300, false),
                              srv_record(instance, "h3.local", 3, 200, false)}));
    f.socket().clear_sent();

    f.mon.query_service_instance(instance);
    f.ex.drain_posted();

    REQUIRE(f.socket().sent_packets().size() == 1);
    auto query = decode_query(f.socket().sent_packets()[0].data);
    REQUIRE(known_of(query, instance, mdnspp::dns_type::srv) == 2);
    CHECK(carries(query.known[0], srv_record(instance, "h2.local", 2, 300, false)));
    CHECK(carries(query.known[1], srv_record(instance, "h3.local", 3, 200, false)));
}
