#include "helpers.h"

#include "support/permutations.h"

#include <set>
#include <string>
#include <cstdint>
#include <utility>

using namespace mdnspp;
using namespace std::chrono_literals;

namespace {

using mdnspp::test_support::for_each_order;
using record_source = std::pair<std::string, endpoint>;

struct outcome
{
    std::set<std::string> found;
    std::set<std::string> marked;
    std::set<std::string> expired;

    bool operator==(const outcome &) const = default;
};

std::string address_of(const cache_entry &entry)
{
    return std::get<record_a>(entry.record).address_string;
}

outcome run_order(const std::vector<record_source> &aged, const std::vector<record_source> &burst)
{
    clock_guard cg;
    record_cache<clock_type> cache;
    outcome result;

    for(const auto &[address, origin] : aged)
        cache.insert(make_a_record("myhost.local.", address), origin);
    clock_type::advance(2s);
    for(const auto &[address, origin] : burst)
        cache.insert(make_a_record("myhost.local.", address, 120, dns_class::in, true), origin);

    for(const auto &entry : cache.find("myhost.local.", dns_type::a))
    {
        result.found.insert(address_of(entry));
        if(entry.ttl_remaining <= 1s)
            result.marked.insert(address_of(entry));
    }
    clock_type::advance(1s);
    for(const auto &entry : cache.erase_expired())
        result.expired.insert(address_of(entry));
    return result;
}

}

TEST_CASE("a flush gives the same outcome for every insertion order of aged records and of the new burst",
          "[record_cache][cache_flush][permute]")
{
    const std::vector<record_source> aged{{"192.0.2.1", origin_a()}, {"192.0.2.2", origin_b()}, {"192.0.2.3", origin_c()}};
    const std::vector<record_source> burst{{"192.0.2.4", origin_a()}, {"192.0.2.5", origin_b()}};
    std::vector<outcome> outcomes;

    for_each_order(aged, [&](const auto &aged_order) {
        for_each_order(burst, [&](const auto &burst_order) { outcomes.push_back(run_order(aged_order, burst_order)); });
    });

    REQUIRE(outcomes.size() == 12);
    for(const auto &each : outcomes)
        CHECK(each == outcomes[0]);
    CHECK(outcomes[0].marked == std::set<std::string>{"192.0.2.1", "192.0.2.2", "192.0.2.3"});
    CHECK(outcomes[0].expired == outcomes[0].marked);
    CHECK(outcomes[0].found.size() == 5);
}

TEST_CASE("a burst of flush records from one origin flushes the aged records of two origins and keeps every member",
          "[record_cache][cache_flush][permute]")
{
    clock_guard cg;
    int32_t calls = 0;
    record_cache<clock_type> cache(cache_options{
        .on_cache_flush = [&](const cache_entry &, std::vector<cache_entry>) { ++calls; },
    });

    cache.insert(make_a_record("myhost.local.", "192.0.2.1"), origin_a());
    cache.insert(make_a_record("myhost.local.", "192.0.2.2"), origin_b());
    clock_type::advance(2s);
    for(const char *address : {"192.0.2.3", "192.0.2.4", "192.0.2.5"})
        cache.insert(make_a_record("myhost.local.", address, 120, dns_class::in, true), origin_c());

    CHECK(calls == 1);
    clock_type::advance(1s);
    CHECK(cache.erase_expired().size() == 2);
    CHECK(cache.find("myhost.local.", dns_type::a).size() == 3);
}
