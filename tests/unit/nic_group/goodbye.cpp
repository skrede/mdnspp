#include "fixture.h"
#include "sniffer.h"
#include "failing_socket.h"
#include "goodbye_listener.h"

#include "support/failure_injection.h"

#include "mdnspp/records.h"
#include "mdnspp/basic_querier.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>
#include <utility>
#include <string_view>
#include <system_error>

using namespace mdnspp;
using namespace std::chrono_literals;

namespace {

service_info make_auto_service()
{
    auto info = service_info::make("svc", "_test._tcp", 8080, {.hostname = "host"});
    REQUIRE(info.has_value());
    return std::move(*info);
}

std::vector<server_peer_options> auto_server(bool send_goodbye = true)
{
    std::vector<server_peer_options> opts;
    opts.push_back(server_peer_options{.info = make_auto_service()});
    opts.back().service.send_goodbye = send_goodbye;
    return opts;
}

struct reported_error
{
    std::string nic;
    std::error_code ec;
    std::string context;

    bool operator==(const reported_error &) const = default;
};

bool answers_ptr_query(group_fixture &f)
{
    group_sniffer sniffer{f.executor, ipv4_group};
    basic_querier<inproc_test_policy> querier{f.executor};
    querier.async_query("_test._tcp.local.", dns_type::ptr, [](std::error_code, std::vector<mdns_record_variant>) {});
    f.advance_until([&] { return sniffer.responses > 0; }, 10ms, 50);
    return sniffer.responses > 0;
}

void remove_last_nic_with_failing_sends(group_fixture &f)
{
    test_support::failure_injection guard{false, true};
    f.nics->pop_back();
    f.advance(200ms);
}

}

TEST_CASE("nic_group stop sends a goodbye for every NIC's server", "[nic_group][goodbye]")
{
    group_fixture f;
    goodbye_listener listener{f.executor};
    server_group grp{f.executor, f.make_grp_opts(), auto_server()};
    grp.start();
    f.advance_to_live();
    REQUIRE(listener.addresses.empty());

    grp.stop();
    f.advance(100ms);

    CHECK(listener.sorted() == std::vector<std::string>{"10.0.0.1", "10.0.1.1"});
}

TEST_CASE("nic_group sends the goodbye of only the removed NIC", "[nic_group][goodbye]")
{
    group_fixture f;
    goodbye_listener listener{f.executor};
    server_group grp{f.executor, f.make_grp_opts(), auto_server()};
    grp.start();
    f.executor.drain();
    f.advance_to_live();

    f.nics->pop_back();
    f.advance(200ms);

    CHECK(listener.sorted() == std::vector<std::string>{"10.0.1.1"});
    CHECK(answers_ptr_query(f));
    grp.stop();
}

TEST_CASE("nic_group sends no goodbye on stop or removal when send_goodbye is off", "[nic_group][goodbye]")
{
    group_fixture f;
    goodbye_listener listener{f.executor};
    server_group grp{f.executor, f.make_grp_opts(), auto_server(false)};
    grp.start();
    f.advance_to_live();

    f.nics->pop_back();
    f.advance(200ms);
    grp.stop();
    f.advance(100ms);

    CHECK(listener.addresses.empty());
}

TEST_CASE("nic_group reports a goodbye send failure on a removed NIC and keeps running", "[nic_group][goodbye]")
{
    group_fixture f;
    std::vector<reported_error> errors;
    basic_nic_group_options<failing_policy> opts;
    opts.monitor_opts = f.make_grp_opts().monitor_opts;
    opts.on_error = [&errors](const network_interface &nic, std::error_code ec, std::string_view context)
    {
        errors.push_back({nic.name, ec, std::string(context)});
    };
    basic_nic_group<failing_policy, basic_service_server> grp{f.executor, std::move(opts), auto_server()};
    grp.start();
    f.executor.drain();
    f.advance_to_live();
    REQUIRE(errors.empty());
    remove_last_nic_with_failing_sends(f);

    CHECK(errors == std::vector<reported_error>{
        {"nic2", std::make_error_code(std::errc::network_unreachable), "goodbye send"}});
    CHECK(answers_ptr_query(f));
    grp.stop();
}

TEST_CASE("nic_group destroyed right after stop drops the queued goodbyes without a fault", "[nic_group][goodbye]")
{
    group_fixture f;
    goodbye_listener listener{f.executor};
    {
        server_group grp{f.executor, f.make_grp_opts(), auto_server()};
        grp.start();
        f.advance_to_live();
        grp.stop();
    }

    f.advance(100ms);

    CHECK(listener.addresses.empty());
}
