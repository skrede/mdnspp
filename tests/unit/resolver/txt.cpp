#include "cache/helpers.h"

#include "monitor/fixture.h"

#include "support/response_packets.h"

#include "mdnspp/detail/service_view.h"
#include "mdnspp/detail/record_cache_access.h"

#include <chrono>
#include <vector>
#include <optional>
#include <algorithm>

using namespace mdnspp;

namespace {

using access = mdnspp::detail::record_cache_access<clock_type>;
using entries = std::vector<service_txt>;
using records = std::vector<mdns_record_variant>;

entries derived_txt(const records &list)
{
    record_cache<clock_type> cache;
    for(const auto &rec : list)
        cache.insert(rec, test_origin());
    auto find = [&cache](const dns_name &name, dns_type type) { return access::lookup(cache, name, type); };
    auto derived = mdnspp::detail::derive_instance("_http._tcp.local.", "Svc._http._tcp.local.", find);
    return derived.service->txt_entries;
}

records with_txt(std::vector<entries> variants)
{
    records list{make_srv("Svc._http._tcp.local.", "host.local.", 80)};
    for(auto &variant : variants)
        list.push_back(make_txt("Svc._http._tcp.local.", std::move(variant)));
    return list;
}

entries derive_both_orders(std::vector<entries> variants)
{
    auto forward = derived_txt(with_txt(variants));
    std::ranges::reverse(variants);
    auto backward = derived_txt(with_txt(variants));
    CHECK(forward == backward);
    return forward;
}

}

TEST_CASE("keys inside one TXT record compare ASCII case-insensitively and the first occurrence wins",
          "[resolver_txt]")
{
    clock_guard cg;

    auto result = derived_txt(with_txt({{{"Version", "1"}, {"version", "2"}, {"VERSION", "3"}, {"other", "x"}}}));

    CHECK(result == entries{{"Version", "1"}, {"other", "x"}});
}

TEST_CASE("two cached TXT variants derive to the one first in content order, whole, in either order",
          "[resolver_txt]")
{
    clock_guard cg;

    auto result = derive_both_orders({{{"a", "9"}, {"c", "3"}}, {{"a", "1"}, {"b", "2"}}});

    CHECK(result == entries{{"a", "1"}, {"b", "2"}});
}

TEST_CASE("variants that differ after a repeated key are compared after normalization", "[resolver_txt]")
{
    clock_guard cg;

    auto result = derive_both_orders({{{"k", "1"}, {"k", "0"}, {"z", "1"}}, {{"k", "1"}, {"m", "1"}}});

    CHECK(result == entries{{"k", "1"}, {"m", "1"}});
}

TEST_CASE("a key without a value and a key with an empty value stay distinct through derivation",
          "[resolver_txt]")
{
    clock_guard cg;

    auto result = derived_txt(with_txt({{{"flag", std::nullopt}, {"empty", std::string{}}}}));

    CHECK(result == entries{{"flag", std::nullopt}, {"empty", std::string{}}});
}

TEST_CASE("a replacement TXT record with the cache-flush bit leaves only its own keys", "[resolver_txt]")
{
    using namespace mdnspp::test_support;
    monitor_fixture f{mode_options(mdnspp::monitor_mode::observe), no_refresh_options()};
    f.watch_and_start({"_http._tcp.local"});
    f.inject(response_packet({ptr_record("_http._tcp.local", "Svc._http._tcp.local", 4500),
                              srv_record("Svc._http._tcp.local", "host.local", 80, 4500),
                              txt_record("Svc._http._tcp.local", {{"a", "1"}, {"b", "2"}}, 4500),
                              a_record("host.local", "192.0.2.10", 4500)}));
    f.run_scheduler_for(std::chrono::seconds{2});

    f.inject(response_packet({txt_record("Svc._http._tcp.local", {{"a", "3"}}, 4500)}));
    f.run_scheduler_for(std::chrono::seconds{2});

    REQUIRE(f.mon.services().size() == 1);
    CHECK(f.mon.services()[0].txt_entries == entries{{"a", "3"}});
}
