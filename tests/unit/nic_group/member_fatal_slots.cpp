#include "member_fatal.h"

#include <catch2/generators/catch_generators.hpp>
#include <catch2/catch_test_macros.hpp>

#include <memory>
#include <string>
#include <vector>

using namespace mdnspp;
using namespace std::chrono_literals;

TEST_CASE("members of one interface failing together are reported once", "[nic_group][member_fatal]")
{
    group_fixture f;
    dying_scope dying;
    std::vector<reported_error> errors;
    basic_nic_group<dying_policy, basic_service_monitor, basic_observer> grp{
        f.executor, error_options(f, errors), one_monitor(), std::vector<observer_options>(1)};
    start_group(f, grp);

    kill_nic1(f);
    CHECK(dying_socket::failures() == 2);
    CHECK(errors == nic1_receive);
    grp.stop();
}

TEST_CASE("a NIC group rebuilds a removed interface when the monitor reports it again", "[nic_group][member_fatal]")
{
    group_fixture f;
    dying_scope dying;
    std::vector<reported_error> errors;
    found_list found;
    dying_monitor_group grp{f.executor, recording_options(f, errors, found), one_monitor()};
    start_group(f, grp);
    kill_nic1(f);
    REQUIRE(errors == nic1_receive);

    dying_socket::reset();
    const network_interface nic1 = f.nics->front();
    f.nics->erase(f.nics->begin());
    f.advance(100ms);
    f.nics->push_back(nic1);
    f.advance(100ms);
    announced_service svc{f};
    CHECK(sorted_interfaces(found) == std::vector<std::string>{"nic1", "nic2"});
    grp.stop();
}

TEST_CASE("stopping or destroying a NIC group reports no member error", "[nic_group][member_fatal]")
{
    group_fixture f;
    dying_scope dying;
    std::vector<reported_error> errors;
    found_list found;
    auto grp = std::make_unique<dying_monitor_group>(f.executor, recording_options(f, errors, found), one_monitor());
    start_group(f, *grp);
    const bool member_failed = GENERATE(false, true);
    if(member_failed)
        fail_nic1_member(f);
    REQUIRE(dying_socket::failures() == (member_failed ? 1 : 0));

    if(GENERATE(false, true))
        grp->stop();
    else
        grp.reset();
    f.executor.drain();
    CHECK(errors.empty());
}
