#include "fixture.h"

#include <catch2/catch_test_macros.hpp>

#include <memory>
#include <thread>
#include <vector>
#include <cstdint>

using namespace mdnspp;

namespace {

struct factory_calls
{
    int32_t count;
    std::vector<std::thread::id> threads;

    factory_calls()
        : count(0)
        , threads()
    {
    }
};

group_options counting_opts(group_fixture &f, factory_calls &calls)
{
    auto opts = f.make_grp_opts();
    opts.socket_options_factory = [&calls](const network_interface &nic, address_family)
    {
        ++calls.count;
        calls.threads.push_back(std::this_thread::get_id());
        inproc::inproc_socket_options sock_opts;
        sock_opts.interface_index = nic.index;
        return sock_opts;
    };
    return opts;
}

}

TEST_CASE("nic_group builds no instance before the executor runs the seed", "[nic_group][start]")
{
    group_fixture f;
    factory_calls calls;
    monitor_group grp{f.executor, counting_opts(f, calls), one_monitor()};

    grp.start();
    CHECK(calls.count == 0);

    f.executor.drain();
    CHECK(calls.count == 2);
    grp.stop();
}

TEST_CASE("nic_group seeds its instances on the thread running the executor", "[nic_group][start]")
{
    group_fixture f;
    factory_calls calls;
    monitor_group grp{f.executor, counting_opts(f, calls), one_monitor()};

    grp.start();
    std::thread runner{[&f] { f.executor.drain(); }};
    const auto runner_id = runner.get_id();
    runner.join();

    REQUIRE(calls.threads.size() == 2);
    CHECK(calls.threads[0] == runner_id);
    CHECK(calls.threads[1] == runner_id);
    grp.stop();
}

TEST_CASE("nic_group stopped before the executor runs builds nothing", "[nic_group][start]")
{
    group_fixture f;
    factory_calls calls;
    monitor_group grp{f.executor, counting_opts(f, calls), one_monitor()};

    grp.start();
    grp.stop();
    f.executor.drain();

    CHECK(calls.count == 0);
}

TEST_CASE("nic_group restarted before the executor runs seeds once", "[nic_group][start]")
{
    group_fixture f;
    factory_calls calls;
    monitor_group grp{f.executor, counting_opts(f, calls), one_monitor()};

    grp.start();
    grp.stop();
    grp.start();
    f.executor.drain();

    CHECK(calls.count == 2);
    grp.stop();
}

TEST_CASE("nic_group destroyed before the executor runs the seed builds nothing", "[nic_group][start]")
{
    group_fixture f;
    factory_calls calls;
    auto grp = std::make_unique<monitor_group>(f.executor, counting_opts(f, calls), one_monitor());

    grp->start();
    grp.reset();
    f.executor.drain();

    CHECK(calls.count == 0);
}
