#include "fixture.h"
#include "raw_sender.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <string>
#include <vector>
#include <cstdint>
#include <utility>
#include <functional>

using namespace mdnspp;
using namespace std::chrono_literals;

namespace {

struct stop_probe
{
    stop_probe()
        : calls(0)
        , nic_name()
        , stop()
    {
    }

    // The interface is read after the stop: it belongs to the member whose callback is running.
    void operator()(const network_interface &nic)
    {
        ++calls;
        stop();
        nic_name = nic.name;
    }

    int32_t calls;
    std::string nic_name;
    std::function<void()> stop;
};

void use_one_nic(group_fixture &f)
{
    f.nics->clear();
    f.nics->push_back(make_nic(1, "nic1", "10.0.0.1"));
}

raw_service withdrawn()
{
    raw_service svc{"10.0.0.9"};
    svc.ptr_ttl = 0s;
    return svc;
}

struct monitored_group
{
    monitored_group(group_fixture &f, group_options opts, stop_probe &probe)
        : group{f.executor, std::move(opts), one_monitor()}
        , sender{f.executor, ipv4_group}
    {
        probe.stop = [this] { group.stop(); };
        f.start_watching(group);
        sender.send(raw_service{"10.0.0.9"}, dns_type::any);
        f.executor.drain();
    }

    monitor_group group;
    group_sender sender;
};

}

TEST_CASE("an observer group stopped from on_record drops the rest of the packet", "[nic_group][stop]")
{
    group_fixture f;
    use_one_nic(f);
    stop_probe probe;
    auto opts = f.make_grp_opts();
    opts.on_record = [&](const network_interface &nic, const endpoint &, const mdns_record_variant &) { probe(nic); };
    observer_group group{f.executor, std::move(opts), std::vector<observer_options>(1)};
    probe.stop = [&] { group.stop(); };
    group.start();
    f.executor.drain();
    group_sender sender{f.executor, ipv4_group};

    sender.send(raw_service{"10.0.0.9"}, dns_type::any);
    f.executor.drain();

    CHECK(probe.calls == 1);
    CHECK(probe.nic_name == "nic1");
}

TEST_CASE("an observer group restarted from on_record observes again", "[nic_group][stop]")
{
    group_fixture f;
    use_one_nic(f);
    stop_probe probe;
    auto opts = f.make_grp_opts();
    opts.on_record = [&](const network_interface &nic, const endpoint &, const mdns_record_variant &) { probe(nic); };
    observer_group group{f.executor, std::move(opts), std::vector<observer_options>(1)};
    probe.stop = [&]
    {
        group.stop();
        group.start();
    };
    group.start();
    f.executor.drain();
    group_sender sender{f.executor, ipv4_group};

    sender.send(raw_service{"10.0.0.9"}, dns_type::any);
    f.executor.drain();
    sender.send(raw_service{"10.0.0.9"}, dns_type::any);
    f.executor.drain();

    CHECK(probe.calls == 2);
}

TEST_CASE("a monitor group may be stopped from on_found", "[nic_group][stop]")
{
    group_fixture f;
    use_one_nic(f);
    stop_probe probe;
    auto opts = f.make_grp_opts();
    opts.on_found = [&](const network_interface &nic, const resolved_service &) { probe(nic); };

    monitored_group monitored{f, std::move(opts), probe};

    CHECK(probe.calls == 1);
    CHECK(probe.nic_name == "nic1");
    CHECK(monitored.group.services().empty());
}

TEST_CASE("a monitor group may be stopped from on_updated", "[nic_group][stop]")
{
    group_fixture f;
    use_one_nic(f);
    stop_probe probe;
    auto opts = f.make_grp_opts();
    opts.on_updated = [&](const network_interface &nic, const resolved_service &, update_event, dns_type) { probe(nic); };
    monitored_group monitored{f, std::move(opts), probe};
    REQUIRE(probe.calls == 0);

    monitored.sender.send(raw_service{"10.0.0.10", "2001:db8::10"}, dns_type::any);
    f.advance_until([&] { return probe.calls > 0; }, 500ms, 6);

    CHECK(probe.calls == 1);
    CHECK(probe.nic_name == "nic1");
}

TEST_CASE("a monitor group may be stopped from on_lost", "[nic_group][stop]")
{
    group_fixture f;
    use_one_nic(f);
    stop_probe probe;
    auto opts = f.make_grp_opts();
    opts.on_lost = [&](const network_interface &nic, const resolved_service &, loss_reason) { probe(nic); };
    monitored_group monitored{f, std::move(opts), probe};
    REQUIRE(probe.calls == 0);

    monitored.sender.send(withdrawn(), dns_type::ptr);
    f.advance_until([&] { return probe.calls > 0; }, 500ms, 6);

    CHECK(probe.calls == 1);
    CHECK(probe.nic_name == "nic1");
}
