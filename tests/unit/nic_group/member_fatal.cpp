#include "member_fatal.h"

#include "mdnspp/records.h"
#include "mdnspp/endpoint.h"
#include "mdnspp/basic_querier.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>
#include <cstdint>
#include <utility>
#include <algorithm>
#include <system_error>

using namespace mdnspp;
using namespace std::chrono_literals;

TEST_CASE("a NIC group removes and reports the interface whose monitor socket fails", "[nic_group][member_fatal]")
{
    group_fixture f;
    dying_scope dying;
    std::vector<reported_error> errors;
    found_list found;
    dying_monitor_group grp{f.executor, recording_options(f, errors, found), one_monitor()};
    start_group(f, grp);
    announced_service svc{f};
    REQUIRE(service_interfaces(grp) == std::vector<std::string>{"nic1", "nic2"});

    kill_nic1(f);
    CHECK(errors == nic1_receive);
    CHECK(service_interfaces(grp) == std::vector<std::string>{"nic2"});

    found.clear();
    inproc_server later{f.executor, make_service("later._test._tcp.local.")};
    later.async_start();
    f.advance_to_live();
    CHECK(found == found_list{{"nic2", "later._test._tcp.local."}});
    grp.stop();
}

TEST_CASE("a NIC group removes the interface whose server socket fails and the others keep answering",
          "[nic_group][member_fatal]")
{
    group_fixture f;
    dying_scope dying;
    std::vector<reported_error> errors;
    int32_t queries = 0;
    auto srv_opts = one_server();
    srv_opts[0].service.on_query = [&queries](const endpoint &, dns_type, response_mode) { ++queries; };
    basic_nic_group<dying_policy, basic_service_server> grp{f.executor, error_options(f, errors), std::move(srv_opts)};
    start_group(f, grp);
    f.advance_to_live();

    kill_nic1(f);
    CHECK(errors == nic1_receive);
    basic_querier<inproc_test_policy> querier{f.executor};
    querier.async_query("_test._tcp.local.", dns_type::ptr, [](std::error_code, std::vector<mdns_record_variant>) {});
    f.advance_until([&queries] { return queries > 0; }, 10ms, 25);
    CHECK(queries == 1);
    grp.stop();
}

TEST_CASE("a NIC group removes the interface whose observer socket fails", "[nic_group][member_fatal]")
{
    group_fixture f;
    dying_scope dying;
    std::vector<reported_error> errors;
    std::vector<std::string> recorded;
    auto opts = error_options(f, errors);
    opts.on_record = [&recorded](const network_interface &nic, const endpoint &, const mdns_record_variant &)
    {
        recorded.push_back(nic.name);
    };
    basic_nic_group<dying_policy, basic_observer> grp{f.executor, std::move(opts), std::vector<observer_options>(1)};
    start_group(f, grp);

    kill_nic1(f);
    CHECK(errors == nic1_receive);
    announced_service svc{f};
    CHECK_FALSE(recorded.empty());
    CHECK(std::ranges::all_of(recorded, [](const std::string &nic) { return nic == "nic2"; }));
    grp.stop();
}
