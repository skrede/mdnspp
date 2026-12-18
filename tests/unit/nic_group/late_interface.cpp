#include "fixture.h"

#include <catch2/catch_test_macros.hpp>

#include <vector>
#include <cstdint>
#include <algorithm>

using namespace mdnspp;

namespace {

group_options recording_factory_opts(group_fixture &f, std::vector<uint32_t> &built)
{
    auto opts = f.make_grp_opts();
    opts.socket_options_factory = [&built](const network_interface &nic, address_family)
    {
        built.push_back(nic.index);
        inproc::inproc_socket_options sock_opts;
        sock_opts.interface_index = nic.index;
        return sock_opts;
    };
    return opts;
}

std::vector<uint32_t> sorted(std::vector<uint32_t> indices)
{
    std::ranges::sort(indices);
    return indices;
}

}

TEST_CASE("nic_group serves an interface that appeared before it started, built once", "[nic_group][late_interface]")
{
    group_fixture f;
    std::vector<uint32_t> built;
    monitor_group grp{f.executor, recording_factory_opts(f, built), one_monitor()};
    f.nics->push_back(make_nic(3, "nic3", "10.0.2.1"));

    grp.start();
    f.executor.drain();

    CHECK(sorted(built) == std::vector<uint32_t>{1, 2, 3});
    grp.stop();
}

TEST_CASE("nic_group builds nothing for an interface that vanished before it started", "[nic_group][late_interface]")
{
    group_fixture f;
    std::vector<uint32_t> built;
    monitor_group grp{f.executor, recording_factory_opts(f, built), one_monitor()};
    f.nics->pop_back();

    grp.start();
    f.executor.drain();

    CHECK(built == std::vector<uint32_t>{1});
    grp.stop();
}

TEST_CASE("nic_group restarted after an interface was replaced serves only the new one", "[nic_group][late_interface]")
{
    group_fixture f;
    std::vector<uint32_t> built;
    monitor_group grp{f.executor, recording_factory_opts(f, built), one_monitor()};
    grp.start();
    f.executor.drain();
    grp.stop();
    f.nics->pop_back();
    f.nics->push_back(make_nic(3, "nic3", "10.0.2.1"));
    built.clear();

    grp.start();
    f.executor.drain();

    CHECK(sorted(built) == std::vector<uint32_t>{1, 3});
    grp.stop();
}
