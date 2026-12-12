#include "fixture.h"
#include "sniffer.h"

#include "mdnspp/inproc/inproc_socket.h"

#include "mdnspp/records.h"
#include "mdnspp/endpoint.h"
#include "mdnspp/basic_querier.h"
#include "mdnspp/observer_options.h"

#include "mdnspp/detail/dns_frame.h"

#include <catch2/catch_test_macros.hpp>

#include <span>
#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <variant>
#include <system_error>

using namespace mdnspp;
using namespace std::chrono_literals;

namespace {

struct srv_ttl_listener
{
    explicit srv_ttl_listener(inproc_executor<test_clock> &ex)
        : ttls()
        , socket(ex, sniffer_options(ipv4_group))
    {
        arm();
    }

    void arm()
    {
        socket.async_receive([this](std::error_code, const recv_metadata &, std::span<std::byte> data)
        {
            if(data.size() >= 3 && (std::to_integer<uint8_t>(data[2]) & 0x80u) != 0)
                collect(data);
            arm();
        });
    }

    void collect(std::span<const std::byte> data)
    {
        detail::walk_dns_frame(data, endpoint{}, [this](mdns_record_variant rv)
        {
            if(const auto *srv = std::get_if<record_srv>(&rv))
                ttls.push_back(srv->ttl);
        });
    }

    std::vector<uint32_t> ttls;
    mdnspp::inproc::inproc_socket<test_clock> socket;
};

std::vector<server_peer_options> tuned_server(int32_t &queries)
{
    std::vector<server_peer_options> opts;
    opts.push_back(server_peer_options{.info = make_service("svc._test._tcp.local.")});
    opts[0].service.srv_ttl = 77s;
    opts[0].service.announce_count = 3;
    opts[0].service.respond_to_meta_queries = false;
    opts[0].service.on_query = [&queries](const endpoint &, dns_type, response_mode) { ++queries; };
    return opts;
}

void ask(group_fixture &f, std::string name)
{
    basic_querier<inproc_test_policy> querier{f.executor};
    querier.async_query(std::move(name), dns_type::ptr, [](std::error_code, std::vector<mdns_record_variant>) {});
    f.advance_until([] { return false; }, 10ms, 30);
}

}

TEST_CASE("nic_group rejects callback-bearing per-NIC monitor options", "[nic_group]")
{
    group_fixture f;
    std::vector<monitor_options> mon_opts;
    mon_opts.push_back(monitor_options{
        .on_found = [](const resolved_service &) {},
    });

    try
    {
        monitor_group grp{f.executor, f.make_grp_opts(), std::move(mon_opts)};
        FAIL("expected std::system_error");
    }
    catch(const std::system_error &e)
    {
        REQUIRE(e.code() == std::errc::invalid_argument);
    }
}

TEST_CASE("nic_group rejects callback-bearing per-NIC observer options", "[nic_group]")
{
    group_fixture f;
    std::vector<observer_options> obs_opts;
    obs_opts.push_back(observer_options{
        .on_record = [](const endpoint &, const mdns_record_variant &) {},
    });

    try
    {
        observer_group grp{f.executor, f.make_grp_opts(), std::move(obs_opts)};
        FAIL("expected std::system_error");
    }
    catch(const std::system_error &e)
    {
        REQUIRE(e.code() == std::errc::invalid_argument);
    }
}

TEST_CASE("nic_group start is a no-op while running and stop is idempotent", "[nic_group]")
{
    group_fixture f;
    found_list found;
    monitor_group grp{f.executor, f.recording_grp_opts(found), one_monitor()};
    grp.watch("_test._tcp.local.");
    grp.start();
    grp.start();
    f.executor.drain();
    announced_service svc{f};

    REQUIRE(found.size() == 2); // one event per NIC, not four
    grp.stop();
    grp.stop();
}

TEST_CASE("nic_group restart starts with fresh caches and a monitor on every NIC", "[nic_group]")
{
    group_fixture f;
    found_list found;
    monitor_group grp{f.executor, f.recording_grp_opts(found), one_monitor()};
    f.start_watching(grp);
    {
        announced_service first{f};
        REQUIRE(sorted_interfaces(found) == std::vector<std::string>{"nic1", "nic2"});
        grp.stop();
    }

    found.clear();
    grp.start();
    f.executor.drain();
    REQUIRE(grp.services().empty());

    announced_service svc{f};
    REQUIRE(sorted_interfaces(found) == std::vector<std::string>{"nic1", "nic2"});
    const std::vector<resolved_service> services = grp.services();
    REQUIRE(services.size() == 1);
    REQUIRE(services[0].instance_name.str() == "svc._test._tcp.local.");
    grp.stop();
}

TEST_CASE("nic_group forwards every service option to the per-NIC servers", "[nic_group]")
{
    group_fixture f;
    f.nics->pop_back();
    int32_t queries = 0;
    srv_ttl_listener srv_ttls{f.executor};
    group_sniffer sniffer{f.executor, ipv4_group};
    server_group grp{f.executor, f.make_grp_opts(), tuned_server(queries)};
    grp.start();
    f.executor.drain();
    f.advance_to_live();
    f.advance(1000ms);
    f.advance(1000ms);

    CHECK(sniffer.responses == 3);
    CHECK(srv_ttls.ttls == std::vector<uint32_t>{77, 77, 77});
    ask(f, "_services._dns-sd._udp.local.");
    CHECK(sniffer.responses == 3);
    ask(f, "_test._tcp.local.");
    CHECK(queries > 0);
    CHECK(sniffer.responses == 4);
    grp.stop();
}
