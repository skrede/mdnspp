#include "monitor/fixture.h"

#include "support/permutations.h"
#include "support/response_packets.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>
#include <cstddef>

namespace {

using namespace mdnspp::test_support;
using records = std::vector<mdnspp::mdns_record_variant>;

constexpr const char *http = "_http._tcp.local";
constexpr const char *ftp = "_ftp._tcp.local";
constexpr const char *alpha = "Alpha._http._tcp.local";
constexpr const char *beta = "Beta._http._tcp.local";
constexpr const char *files = "Files._ftp._tcp.local";

struct event_log
{
    std::vector<mdnspp::dns_name> found;
    std::vector<mdnspp::resolved_service> services;
    std::size_t lost{0};
    std::size_t updated{0};
    std::size_t evicted{0};
};

mdnspp::monitor_options recording(event_log &log)
{
    mdnspp::monitor_options opts = mode_options(mdnspp::monitor_mode::observe);
    opts.on_found = [&log](const mdnspp::resolved_service &svc)
    {
        log.found.push_back(svc.instance_name);
        log.services.push_back(svc);
    };
    opts.on_lost = [&log](const mdnspp::resolved_service &, mdnspp::loss_reason) { ++log.lost; };
    opts.on_updated = [&log](const mdnspp::resolved_service &, mdnspp::update_event, mdnspp::dns_type) { ++log.updated; };
    return opts;
}

mdnspp::cache_options counting_eviction(event_log &log)
{
    return mdnspp::cache_options{
        .on_evicted = [&log](std::vector<mdnspp::cache_entry> gone) { log.evicted += gone.size(); },
        .max_entries = 64,
        .max_entries_per_origin = 32,
    };
}

records unrelated_records(std::size_t first, std::size_t count)
{
    records batch;
    for(std::size_t i = first; i < first + count; ++i)
    {
        std::string host = "other-" + std::to_string(i) + ".local";
        batch.push_back(a_record(host, "198.51.100." + std::to_string(i % 200), 4500));
    }
    return batch;
}

void inject_ftp_instance(monitor_fixture &f)
{
    f.inject(response_packet({ptr_record(ftp, files, 4500), srv_record(files, "files.local", 21, 4500),
                              a_record("files.local", "192.0.2.50", 4500)}));
}

}

TEST_CASE("records that arrive before their PTR resolve the instance when the PTR arrives", "[resolver_cache_all]")
{
    event_log log;
    monitor_fixture f{recording(log), no_refresh_options()};
    f.watch_and_start({http});

    f.inject(response_packet({srv_record(alpha, "alpha.local", 8080, 4500)}));
    f.inject(response_packet({txt_record(alpha, {{"k", "v"}}, 4500)}));
    f.inject(response_packet({a_record("alpha.local", "192.0.2.10", 4500)}));
    CHECK(log.found.empty());
    f.inject(response_packet({ptr_record(http, alpha, 4500)}));

    REQUIRE(log.found.size() == 1);
    CHECK(log.services[0].port == 8080);
    CHECK(log.services[0].ipv4_addresses == std::vector<std::string>{"192.0.2.10"});
    REQUIRE(log.services[0].txt_entries.size() == 1);
    CHECK(log.services[0].txt_entries[0].key == "k");
}

TEST_CASE("an address that arrives before its SRV is used when the SRV arrives", "[resolver_cache_all]")
{
    event_log log;
    monitor_fixture f{recording(log), no_refresh_options()};
    f.watch_and_start({http});

    f.inject(response_packet({ptr_record(http, alpha, 4500)}));
    f.inject(response_packet({a_record("alpha.local", "192.0.2.10", 4500)}));
    CHECK(log.found.empty());
    f.inject(response_packet({srv_record(alpha, "alpha.local", 8080, 4500)}));

    REQUIRE(log.found.size() == 1);
    CHECK(log.services[0].ipv4_addresses == std::vector<std::string>{"192.0.2.10"});
}

TEST_CASE("unrelated traffic fills the cache without touching a listed instance", "[resolver_cache_all]")
{
    event_log log;
    monitor_fixture f{recording(log), no_refresh_options(), counting_eviction(log)};
    f.watch_and_start({http});
    f.inject(response_packet({ptr_record(http, alpha, 4500), srv_record(alpha, "alpha.local", 8080, 4500),
                              a_record("alpha.local", "192.0.2.10", 4500)}));
    REQUIRE(f.mon.services().size() == 1);

    for(std::size_t first = 0; first < 100; first += 10)
        f.inject_from(second_sender(), response_packet(unrelated_records(first, 10)));

    CHECK(log.evicted > 0);
    CHECK(log.lost == 0);
    CHECK(log.updated == 0);
    REQUIRE(f.mon.services().size() == 1);
    CHECK(f.mon.services()[0].instance_name == alpha);
}

TEST_CASE("a response without answers and a PTR of an unwatched type fire nothing", "[resolver_cache_all]")
{
    event_log log;
    monitor_fixture f{recording(log), no_refresh_options()};
    f.watch_and_start({http});

    f.inject(response_packet({}));
    inject_ftp_instance(f);

    CHECK(log.found.empty());
    CHECK(f.mon.services().empty());
}

TEST_CASE("watching a type lists its cached complete instances at once", "[resolver_cache_all]")
{
    event_log log;
    monitor_fixture f{recording(log), no_refresh_options()};
    f.watch_and_start({http});
    inject_ftp_instance(f);
    REQUIRE(log.found.empty());

    f.mon.watch(ftp);
    f.ex.drain_posted();

    REQUIRE(log.found.size() == 1);
    CHECK(log.found[0] == files);
    CHECK(f.mon.services().size() == 1);
}

TEST_CASE("watching a type again after unwatch lists its cached instances again", "[resolver_cache_all]")
{
    event_log log;
    monitor_fixture f{recording(log), no_refresh_options()};
    f.watch_and_start({ftp});
    inject_ftp_instance(f);
    REQUIRE(log.found.size() == 1);

    f.mon.unwatch(ftp);
    f.ex.drain_posted();
    REQUIRE(f.mon.services().empty());
    f.mon.watch(ftp);
    f.ex.drain_posted();

    CHECK(log.found.size() == 2);
    CHECK(f.mon.services().size() == 1);
}

TEST_CASE("instances changed in one packet are reported in instance-name order for every record order",
          "[resolver_cache_all]")
{
    records set{ptr_record(http, beta, 4500), srv_record(beta, "beta.local", 81, 4500),
                a_record("beta.local", "192.0.2.2", 4500), ptr_record(http, alpha, 4500),
                srv_record(alpha, "alpha.local", 80, 4500), a_record("alpha.local", "192.0.2.1", 4500)};
    std::size_t orders = 0;

    for_each_order(set, [&](const records &order)
    {
        event_log log;
        monitor_fixture f{recording(log), no_refresh_options()};
        f.watch_and_start({http});
        f.inject(response_packet(order));
        CAPTURE(orders);
        CHECK(log.found == std::vector<mdnspp::dns_name>{mdnspp::dns_name{alpha}, mdnspp::dns_name{beta}});
        ++orders;
    });

    CHECK(orders == 720);
}
