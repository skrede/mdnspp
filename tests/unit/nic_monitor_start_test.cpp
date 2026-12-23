#include "support/skip_or_fail.h"

#include "mdnspp/inproc/inproc_test_policy.h"

#include "mdnspp/basic_nic_monitor.h"
#include "mdnspp/network_interface.h"
#include "mdnspp/nic_group_options.h"

#include "mdnspp/default/default_policy.h"

#include "mdnspp/detail/ip_address_ops.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <memory>
#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <iterator>
#include <filesystem>
#include <string_view>
#include <system_error>

using namespace mdnspp;
using namespace std::chrono_literals;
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

struct polled_fixture
{
    polled_fixture()
        : clock_scope{}
        , bus{}
        , executor{bus}
        , nics{std::make_shared<std::vector<network_interface>>()}
        , enumerations{std::make_shared<int32_t>(0)}
    {
        nics->push_back(make_nic(1, "nic1", "10.0.0.1"));
    }

    nic_monitor_options make_opts()
    {
        nic_monitor_options opts;
        opts.poll_interval = 100ms;
        opts.enumerator = [nics = nics, enumerations = enumerations](std::error_code &ec)
        {
            ec.clear();
            ++*enumerations;
            return *nics;
        };
        return opts;
    }

    void advance(std::chrono::milliseconds d)
    {
        test_clock::advance(d);
        executor.drain();
    }

    mdnspp::testing::scoped_test_clock clock_scope;
    inproc_bus<test_clock> bus;
    inproc_executor<test_clock> executor;
    std::shared_ptr<std::vector<network_interface>> nics;
    std::shared_ptr<int32_t> enumerations;
};

#ifdef __linux__
std::ptrdiff_t open_descriptors()
{
    return std::distance(std::filesystem::directory_iterator{"/proc/self/fd"}, std::filesystem::directory_iterator{});
}

std::ptrdiff_t descriptors_after_first_start(basic_nic_monitor<default_policy> &mon)
{
    const auto before = open_descriptors();
    mon.start();
    const auto after = open_descriptors();
    if(after == before)
        mdnspp::test_support::skip_or_fail("the netlink backend did not open a socket");
    return after;
}
#endif

}

#ifdef __linux__
TEST_CASE("nic_monitor second start keeps one native backend open", "[nic_monitor][start]")
{
    default_context ctx;
    basic_nic_monitor<default_policy> mon{ctx};
    const auto running = descriptors_after_first_start(mon);

    mon.start();

    CHECK(open_descriptors() == running);
    mon.stop();
}

TEST_CASE("nic_monitor restarted after stop opens one fresh native backend", "[nic_monitor][start]")
{
    default_context ctx;
    basic_nic_monitor<default_policy> mon{ctx};
    const auto running = descriptors_after_first_start(mon);

    mon.stop();
    CHECK(open_descriptors() == running - 1);
    mon.start();

    CHECK(open_descriptors() == running);
    mon.stop();
}
#endif

TEST_CASE("nic_monitor second start does not double the poll", "[nic_monitor][start]")
{
    polled_fixture f;
    basic_nic_monitor<inproc_test_policy> mon{f.executor, f.make_opts()};
    const int32_t at_construction = *f.enumerations;

    mon.start();
    mon.start();
    f.advance(100ms);
    f.advance(100ms);
    f.advance(100ms);

    CHECK(*f.enumerations - at_construction == 4);
    mon.stop();
}

TEST_CASE("nic_monitor restarted after stop resumes polling and reports an added interface", "[nic_monitor][start]")
{
    polled_fixture f;
    basic_nic_monitor<inproc_test_policy> mon{f.executor, f.make_opts()};
    std::vector<std::string> added;
    mon.on_added([&added](const network_interface &nic) { added.push_back(nic.name); });

    mon.start();
    f.executor.drain();
    mon.stop();
    mon.start();
    f.executor.drain();
    f.nics->push_back(make_nic(2, "nic2", "10.0.1.1"));
    f.advance(100ms);

    CHECK(added == std::vector<std::string>{"nic2"});
    mon.stop();
}
