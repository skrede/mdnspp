#include "fixture.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <cstdint>
#include <utility>
#include <functional>
#include <string_view>
#include <system_error>

using namespace mdnspp;
using namespace std::chrono_literals;

namespace {

enum class entry_point : uint8_t
{
    on_error,
    interface_filter,
    socket_options_factory,
};

struct reentry
{
    explicit reentry(entry_point where)
        : from(where)
        , calls(0)
        , action()
    {
    }

    void at(entry_point where)
    {
        if(where != from)
            return;
        ++calls;
        action();
    }

    entry_point from;
    int32_t calls;
    std::function<void()> action;
};

// The IPv4 group address is the wrong family for every IPv6 instance, so a dual-stack interface reports one error.
group_options reentering(group_fixture &f, reentry &probe)
{
    group_options opts = f.make_grp_opts();
    opts.interface_filter = [&probe](const network_interface &)
    {
        probe.at(entry_point::interface_filter);
        return true;
    };
    opts.socket_options_factory = [&probe](const network_interface &, address_family)
    {
        probe.at(entry_point::socket_options_factory);
        return inproc::inproc_socket_options{};
    };
    opts.on_error = [&probe](const network_interface &, std::error_code, std::string_view)
    {
        probe.at(entry_point::on_error);
    };
    return opts;
}

struct reentered_group
{
    explicit reentered_group(entry_point from)
        : f{}
        , probe{from}
        , group{f.executor, reentering(f, probe), one_monitor()}
    {
        f.nics->clear();
        f.nics->push_back(make_nic(1, "nic1", {"10.0.0.1", "fd00::1"}));
        f.nics->push_back(make_nic(2, "nic2", {"10.0.1.1", "fd00:1::1"}));
    }

    void start()
    {
        group.start();
        f.executor.drain();
    }

    void add_late_interface()
    {
        f.nics->push_back(make_nic(3, "nic3", {"10.0.2.1", "fd00:2::1"}));
        f.advance(100ms);
    }

    group_fixture f;
    reentry probe;
    monitor_group group;
};

void read_and_watch(monitor_group &group)
{
    (void)group.services();
    group.watch("_test._tcp.local.");
    group.unwatch("_test._tcp.local.");
}

}

TEST_CASE("a group callback may read and watch while interfaces are added", "[nic_group][reentry]")
{
    for(const auto from : {entry_point::on_error, entry_point::interface_filter, entry_point::socket_options_factory})
    {
        reentered_group reentered{from};
        reentered.probe.action = [&] { read_and_watch(reentered.group); };

        reentered.start();
        const int32_t initial = reentered.probe.calls;
        reentered.add_late_interface();

        CHECK(initial >= 2);
        CHECK(reentered.probe.calls > initial);
        reentered.group.stop();
    }
}

TEST_CASE("a group stopped by a callback adds no further interface", "[nic_group][reentry]")
{
    for(const auto from : {entry_point::on_error, entry_point::interface_filter, entry_point::socket_options_factory})
    {
        reentered_group reentered{from};
        reentered.probe.action = [&] { reentered.group.stop(); };

        reentered.start();
        const int32_t initial = reentered.probe.calls;
        reentered.add_late_interface();

        CHECK(initial >= 1);
        CHECK(initial <= 2);
        CHECK(reentered.probe.calls == initial);
    }
}

TEST_CASE("a group stopped by a callback for a late interface stays stopped", "[nic_group][reentry]")
{
    for(const auto from : {entry_point::on_error, entry_point::interface_filter, entry_point::socket_options_factory})
    {
        reentered_group reentered{from};
        reentered.probe.action = [] {};
        reentered.start();
        const int32_t initial = reentered.probe.calls;
        reentered.probe.action = [&] { reentered.group.stop(); };

        reentered.add_late_interface();
        const int32_t late = reentered.probe.calls;
        reentered.f.nics->push_back(make_nic(4, "nic4", {"10.0.3.1", "fd00:3::1"}));
        reentered.f.advance(200ms);

        CHECK(late > initial);
        CHECK(reentered.probe.calls == late);
    }
}
