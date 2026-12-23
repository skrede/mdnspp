#include "mdnspp/inproc/inproc_test_policy.h"

#include "mdnspp/basic_nic_monitor.h"
#include "mdnspp/network_interface.h"
#include "mdnspp/nic_group_options.h"

#include "mdnspp/detail/ip_address_ops.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <memory>
#include <string>
#include <vector>
#include <cstdint>
#include <utility>
#include <string_view>
#include <system_error>

using namespace mdnspp;
using mdnspp::testing::test_clock;
using mdnspp::inproc::inproc_bus;
using mdnspp::inproc::inproc_executor;

namespace {

network_interface make_nic(uint32_t index, std::string name, std::string_view ipv4)
{
    network_interface nic;
    nic.name = std::move(name);
    nic.addresses.push_back({*detail::parse_ip_address(ipv4), 24});
    nic.index = index;
    nic.is_up = true;
    return nic;
}

struct refresh_fixture
{
    refresh_fixture()
        : clock_scope{}
        , bus{}
        , executor{bus}
        , nics{std::make_shared<std::vector<network_interface>>()}
        , added{}
        , removed{}
    {
        nics->push_back(make_nic(1, "nic1", "10.0.0.1"));
    }

    nic_monitor_options make_opts()
    {
        nic_monitor_options opts;
        opts.poll_interval = std::chrono::milliseconds{100};
        opts.enumerator = [nics = nics](std::error_code &ec)
        {
            ec.clear();
            return *nics;
        };
        return opts;
    }

    void record(basic_nic_monitor<inproc_test_policy> &mon)
    {
        mon.on_added([this](const network_interface &nic) { added.push_back(nic.name); });
        mon.on_removed([this](const network_interface &nic) { removed.push_back(nic.name); });
        executor.drain();
    }

    mdnspp::testing::scoped_test_clock clock_scope;
    inproc_bus<test_clock> bus;
    inproc_executor<test_clock> executor;
    std::shared_ptr<std::vector<network_interface>> nics;
    std::vector<std::string> added;
    std::vector<std::string> removed;
};

}

TEST_CASE("nic_monitor reports an interface added before the first start", "[nic_monitor][refresh]")
{
    refresh_fixture f;
    basic_nic_monitor<inproc_test_policy> mon{f.executor, f.make_opts()};
    f.record(mon);
    f.nics->push_back(make_nic(2, "nic2", "10.0.1.1"));

    mon.start();
    f.executor.drain();

    CHECK(f.added == std::vector<std::string>{"nic2"});
    CHECK(f.removed.empty());
    CHECK(mon.current().size() == 2);
    mon.stop();
}

TEST_CASE("nic_monitor reports the changes made between stop and restart", "[nic_monitor][refresh]")
{
    refresh_fixture f;
    basic_nic_monitor<inproc_test_policy> mon{f.executor, f.make_opts()};
    f.record(mon);
    mon.start();
    f.executor.drain();
    mon.stop();
    f.nics->assign({make_nic(3, "nic3", "10.0.2.1")});

    mon.start();
    f.executor.drain();

    CHECK(f.added == std::vector<std::string>{"nic3"});
    CHECK(f.removed == std::vector<std::string>{"nic1"});
    mon.stop();
}

TEST_CASE("nic_monitor reports nothing when the interfaces did not change", "[nic_monitor][refresh]")
{
    refresh_fixture f;
    basic_nic_monitor<inproc_test_policy> mon{f.executor, f.make_opts()};
    f.record(mon);

    mon.start();
    f.executor.drain();
    mon.stop();
    mon.start();
    f.executor.drain();

    CHECK(f.added.empty());
    CHECK(f.removed.empty());
    mon.stop();
}

TEST_CASE("nic_monitor stopped before the refresh runs reports and publishes nothing", "[nic_monitor][refresh]")
{
    refresh_fixture f;
    basic_nic_monitor<inproc_test_policy> mon{f.executor, f.make_opts()};
    f.record(mon);
    f.nics->push_back(make_nic(2, "nic2", "10.0.1.1"));

    mon.start();
    mon.stop();
    f.executor.drain();

    CHECK(f.added.empty());
    CHECK(mon.current().size() == 1);
}
