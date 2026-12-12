#include "evict_helpers.h"

#include <memory>
#include <string>
#include <variant>

using namespace mdnspp::test_support;

namespace {

using mdnspp::cache_entry;
using mdnspp::dns_type;

constexpr const char *pending = "Pending._http._tcp.local";
constexpr const char *first = "One._http._tcp.local";
constexpr const char *second = "Two._http._tcp.local";
constexpr const char *shared_host = "shared.local";

mdnspp::cache_options six_per_origin(std::vector<cache_entry> &gone)
{
    return mdnspp::cache_options{
        .on_evicted = [&gone](std::vector<cache_entry> entries) {
            gone.insert(gone.end(), entries.begin(), entries.end());
        },
        .max_entries = 100,
        .max_entries_per_origin = 6,
    };
}

std::string ptr_target(const cache_entry &entry)
{
    return std::get<mdnspp::record_ptr>(entry.record).ptr_name.str();
}

void publish_with_pending(monitor_fixture &f)
{
    f.watch_and_start({type});
    f.inject(response_packet({ptr_record(type, instance, 100), srv_record(instance, host, 8080, 4500),
                              txt_record(instance, {}, 4500), a_record(host, "192.0.2.10", 4500),
                              ptr_record(type, pending, 4500), srv_record(pending, "pending.local", 80, 4500)}));
    REQUIRE(f.mon.services().size() == 1);
}

void publish_two_on_shared_host(monitor_fixture &f)
{
    f.watch_and_start({type});
    f.inject(response_packet({ptr_record(type, first, 4500), srv_record(first, shared_host, 80, 4500),
                              ptr_record(type, second, 4500), srv_record(second, shared_host, 81, 4500),
                              a_record(shared_host, "192.0.2.20", 100)}));
    REQUIRE(f.mon.services().size() == 2);
}

void lose_first(monitor_fixture &f, evict_log &log)
{
    f.inject(response_packet({ptr_record(type, first, 0)}));
    f.run_scheduler_for(seconds{2});
    REQUIRE(log.lost.names.size() == 1);
}

void flood_with_pending_ptrs(monitor_fixture &f, std::size_t count)
{
    for(std::size_t i = 0; i < count; ++i)
        f.inject(response_packet({ptr_record(type, "Flood" + std::to_string(i) + "._http._tcp.local", 4500)}));
}

struct reentrant_probe
{
    evict_log log;
    std::vector<cache_entry> gone;
    std::unique_ptr<monitor_fixture> f;
    std::size_t inside;
    std::size_t nested;
    std::size_t reads;

    reentrant_probe()
        : log()
        , gone()
        , f()
        , inside(0)
        , nested(0)
        , reads(0)
    {
    }

    void enter()
    {
        nested += inside++;
        reads += f->mon.services().size();
    }

    mdnspp::monitor_options monitor_side()
    {
        auto opts = observing(log);
        opts.on_updated = [this](const mdnspp::resolved_service &, mdnspp::update_event, dns_type) {
            enter();
            ++log.updates;
            --inside;
        };
        return opts;
    }

    mdnspp::cache_options cache_side()
    {
        auto opts = six_per_origin(gone);
        opts.on_evicted = [this](std::vector<cache_entry>) {
            enter();
            ++log.evicted;
            --inside;
        };
        return opts;
    }

    void start()
    {
        f = std::make_unique<monitor_fixture>(monitor_side(), no_refresh_options(), cache_side());
        publish_with_pending(*f);
    }
};

}

TEST_CASE("an eviction during a receive and reconcile pass completes with callbacks that read services()",
          "[monitor][eviction][pinned]")
{
    reentrant_probe probe;
    probe.start();

    probe.f->inject(response_packet({ptr_record(type, "Third._http._tcp.local", 4500),
                                     a_record(host, "192.0.2.11", 4500)}));

    CHECK(probe.nested == 0);
    CHECK(probe.log.evicted == 2);
    CHECK(probe.log.updates == 1);
    CHECK(probe.reads == 3);
    CHECK(probe.f->mon.services()[0].ipv4_addresses.size() == 2);
}

TEST_CASE("a flood from one origin evicts a pending instance before a published one", "[monitor][eviction][pinned]")
{
    evict_log log;
    std::vector<cache_entry> gone;
    monitor_fixture f{observing(log), no_refresh_options(), six_per_origin(gone)};
    publish_with_pending(f);

    evict_the_ptr_with(f, 4500);

    REQUIRE(gone.size() == 1);
    CHECK(ptr_target(gone[0]) == std::string(pending) + ".");
    CHECK(log.updates == 1);
    CHECK(f.mon.services()[0].ipv4_addresses.size() == 2);
    CHECK(log.lost.names.empty());
}

TEST_CASE("a hostname shared by two published instances stays pinned after one is lost", "[monitor][eviction][pinned]")
{
    evict_log log;
    std::vector<cache_entry> gone;
    monitor_fixture f{observing(log), no_refresh_options(), six_per_origin(gone)};
    publish_two_on_shared_host(f);
    lose_first(f, log);

    flood_with_pending_ptrs(f, 3);

    REQUIRE(gone.size() == 1);
    CHECK(std::holds_alternative<mdnspp::record_srv>(gone[0].record));
    CHECK(f.mon.services().size() == 1);
}

TEST_CASE("a hostname no published instance uses is no longer pinned", "[monitor][eviction][pinned]")
{
    evict_log log;
    std::vector<cache_entry> gone;
    monitor_fixture f{observing(log), no_refresh_options(), six_per_origin(gone)};
    f.watch_and_start({type});
    f.inject(response_packet({ptr_record(type, first, 4500), srv_record(first, shared_host, 80, 4500),
                              a_record(shared_host, "192.0.2.20", 100)}));
    lose_first(f, log);

    flood_with_pending_ptrs(f, 5);

    REQUIRE(gone.size() == 1);
    CHECK(std::holds_alternative<mdnspp::record_a>(gone[0].record));
}

