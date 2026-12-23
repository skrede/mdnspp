#include "destroy_helpers.h"

#include "mdnspp/record_cache.h"

#include <catch2/catch_test_macros.hpp>

#include <memory>
#include <string>
#include <vector>
#include <cstddef>
#include <utility>

using namespace mdnspp::test_support;

namespace {

constexpr const char *type = "_http._tcp.local";
constexpr const char *alpha = "Alpha._http._tcp.local";

struct cache_calls
{
    std::size_t evicted;
    std::size_t flushed;

    cache_calls()
        : evicted(0)
        , flushed(0)
    {
    }
};

mdnspp::cache_options destroying_cache(destroyable_monitor &owner, cache_calls &calls, bool on_evict)
{
    mdnspp::cache_options opts{.max_entries = 100, .max_entries_per_origin = 2};
    auto destroy = [&owner]() { owner.mon.reset(); };
    opts.on_evicted = [&calls, destroy, on_evict](std::vector<mdnspp::cache_entry>)
    {
        ++calls.evicted;
        if(on_evict)
            destroy();
    };
    opts.on_cache_flush = [&calls, destroy, on_evict](const mdnspp::cache_entry &, std::vector<mdnspp::cache_entry>)
    {
        ++calls.flushed;
        if(!on_evict)
            destroy();
    };
    return opts;
}

std::vector<std::byte> alpha_on(const char *host, const char *address)
{
    return response_packet({srv_record(alpha, host, 8080, 4500), a_record(host, address, 4500),
                            txt_record(alpha, {}, 4500), ptr_record(type, alpha, 4500)});
}

}

TEST_CASE("an on_evicted that destroys the monitor ends the packet", "[monitor][destroy][cache]")
{
    std::vector<std::string> log;
    cache_calls calls;
    destroyable_monitor h;
    h.create(destroying_options(h, log, destroy_on::never, mdnspp::monitor_mode::observe), {},
             destroying_cache(h, calls, true));
    h.watch(type);
    h.start();

    h.inject(alpha_on("alpha.local", "192.0.2.10"));

    CHECK(calls.evicted == 1);
    CHECK(calls.flushed == 0);
    CHECK(log.empty());
    CHECK(!h.mon);
}

TEST_CASE("an on_cache_flush that destroys the monitor ends the packet", "[monitor][destroy][cache]")
{
    std::vector<std::string> log;
    cache_calls calls;
    destroyable_monitor h;
    h.create(destroying_options(h, log, destroy_on::never, mdnspp::monitor_mode::observe), {},
             destroying_cache(h, calls, false));
    h.watch(type);
    h.start();
    h.inject(response_packet({srv_record(alpha, "old.local", 8080, 4500)}));
    test_clock::advance(seconds{2});

    h.inject(response_packet({srv_record(alpha, "new.local", 9090, 4500), ptr_record(type, alpha, 4500)}));

    CHECK(calls.flushed == 1);
    CHECK(calls.evicted == 0);
    CHECK(log.empty());
    CHECK(!h.mon);
}

TEST_CASE("a record cache whose on_evicted destroys it does not call on_cache_flush", "[monitor][destroy][cache]")
{
    cache_calls calls;
    std::unique_ptr<mdnspp::record_cache<test_clock>> cache;
    mdnspp::cache_options opts{.max_entries = 100, .max_entries_per_origin = 2};
    opts.on_evicted = [&](std::vector<mdnspp::cache_entry>)
    {
        ++calls.evicted;
        cache.reset();
    };
    opts.on_cache_flush = [&](const mdnspp::cache_entry &, std::vector<mdnspp::cache_entry>) { ++calls.flushed; };
    mdnspp::testing::scoped_test_clock clock_scope;
    cache = std::make_unique<mdnspp::record_cache<test_clock>>(std::move(opts));
    const mdnspp::endpoint origin = default_sender();
    cache->insert(a_record("host.local", "192.0.2.1", 4500), origin);
    cache->insert(a_record("other.local", "192.0.2.2", 100, false), origin);
    test_clock::advance(seconds{2});

    cache->insert(a_record("host.local", "192.0.2.3", 4500), origin);

    CHECK(calls.evicted == 1);
    CHECK(calls.flushed == 0);
    CHECK(!cache);
}
