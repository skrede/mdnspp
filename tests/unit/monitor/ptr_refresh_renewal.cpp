#include "ptr_refresh_helpers.h"

#include "monitor_detail/reconcile_rig.h"

#include "support/query_packets.h"
#include "support/response_packets.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>

using namespace mdnspp;
using namespace mdnspp::test_support;
using namespace std::chrono_literals;

TEST_CASE("ptr refresh renewal: an answered refresh resets the schedule of the instance", "[monitor][ttl_refresh]")
{
    monitor_fixture f{mode_options(monitor_mode::ttl_refresh), exact_options()};
    f.watch_and_start({http_type});
    learn(f, "web", 100);
    REQUIRE(ptr_query_times(f, http_type, 81s).size() == 1);

    learn(f, "web", 100);
    auto answered_at = test_clock::now();

    CHECK(ptr_query_times(f, http_type, 78s).empty());
    auto next = ptr_query_times(f, http_type, 3s);
    REQUIRE(next.size() == 1);
    CHECK(next[0] - answered_at == 80s);
}

TEST_CASE("ptr refresh renewal: an instance whose SRV expired and returned keeps its PTR refresh",
          "[monitor][ttl_refresh]")
{
    monitor_fixture f{mode_options(monitor_mode::ttl_refresh), exact_options()};
    f.watch_and_start({http_type});
    auto name = instance_of("web", http_type);
    auto start = test_clock::now();
    f.inject(response_packet({ptr_record(http_type, name, 4500), srv_record(name, "web.local", 8080, 100),
                              a_record("web.local", "10.0.0.7", 100)}));
    ptr_query_times(f, http_type, 101s);

    f.inject(response_packet({srv_record(name, "web.local", 8080, 4500), a_record("web.local", "10.0.0.7", 4500)}));
    auto times = ptr_query_times(f, http_type, 3600s);

    REQUIRE_FALSE(times.empty());
    CHECK(times.back() == start + 3600s);
}

TEST_CASE("ptr refresh renewal: the query lists the other PTRs of the type but not the ones it renews",
          "[monitor][ttl_refresh]")
{
    mdns_options opts = exact_options();
    opts.ka_suppression_fraction = 0.1;
    monitor_fixture f{mode_options(monitor_mode::ttl_refresh), opts};
    f.watch_and_start({http_type});
    learn(f, "due", 100);
    learn(f, "later", 1000);
    f.socket().clear_sent();

    f.fire_after(80s);

    auto query = decode_query(f.socket().sent_packets().front().data);
    CHECK(asks(query, http_type, dns_type::ptr));
    REQUIRE(known_of(query, http_type, dns_type::ptr) == 1);
    auto listed = ptr_record(http_type, instance_of("later", http_type), 1000);
    CHECK(query.known.front().rdata == record_rdata(listed));
}

TEST_CASE("ptr refresh renewal: a PTR of a watched type starts a refresh with its wire TTL", "[monitor_reconciler]")
{
    reconcile_rig rig;
    rig.watch(service_type);

    rig.receive({make_ptr_record(service_type, instance_name, 900)});

    CHECK(rig.ptr_refreshes == std::vector<std::string>{service_type + " " + instance_name + " 900"});
    CHECK(rig.ptr_forgets.empty());
}

TEST_CASE("ptr refresh renewal: a PTR of an unwatched type starts no refresh", "[monitor_reconciler]")
{
    reconcile_rig rig;
    rig.watch("_ipp._tcp.local.");

    rig.receive(full_instance());

    CHECK(rig.ptr_refreshes.empty());
}

TEST_CASE("ptr refresh renewal: a goodbye ends the refresh and an expired SRV does not", "[monitor_reconciler]")
{
    reconcile_rig rig;
    rig.watch(service_type);
    rig.receive({make_ptr_record(service_type, instance_name, 900), make_srv(instance_name, "host.local.", 8080, 2),
                 make_a_record("host.local.", "192.0.2.10")});

    rig.advance_and_sweep(2s);
    CHECK(rig.ptr_forgets.empty());

    rig.receive({make_ptr_record(service_type, instance_name, 0)});
    CHECK(rig.ptr_forgets == std::vector<std::string>{instance_name});
}
