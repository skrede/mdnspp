#ifndef HPP_GUARD_MDNSPP_NIC_GROUP_FIXTURE_H
#define HPP_GUARD_MDNSPP_NIC_GROUP_FIXTURE_H

#include "mdnspp/inproc/inproc_test_policy.h"

#include "mdnspp/ip_address.h"
#include "mdnspp/service_info.h"
#include "mdnspp/basic_observer.h"
#include "mdnspp/basic_nic_group.h"
#include "mdnspp/monitor_options.h"
#include "mdnspp/resolved_service.h"
#include "mdnspp/network_interface.h"
#include "mdnspp/nic_group_options.h"
#include "mdnspp/basic_service_server.h"
#include "mdnspp/basic_service_monitor.h"

#include "mdnspp/detail/ip_address_ops.h"

#include <chrono>
#include <memory>
#include <string>
#include <vector>
#include <cstdint>
#include <utility>
#include <algorithm>
#include <string_view>
#include <system_error>
#include <initializer_list>

using mdnspp::testing::test_clock;
using mdnspp::inproc::inproc_bus;
using mdnspp::inproc::inproc_executor;

using inproc_server = mdnspp::basic_service_server<mdnspp::inproc_test_policy>;
using monitor_group = mdnspp::basic_nic_group<mdnspp::inproc_test_policy, mdnspp::basic_service_monitor>;
using server_group = mdnspp::basic_nic_group<mdnspp::inproc_test_policy, mdnspp::basic_service_server>;
using observer_group = mdnspp::basic_nic_group<mdnspp::inproc_test_policy, mdnspp::basic_observer>;
using group_options = mdnspp::basic_nic_group_options<mdnspp::inproc_test_policy>;
using found_list = std::vector<std::pair<std::string, std::string>>;

inline mdnspp::network_interface make_nic(uint32_t index, std::string name,
                                          std::initializer_list<std::string_view> addresses)
{
    mdnspp::network_interface nic;
    nic.name = std::move(name);
    for(std::string_view text : addresses)
    {
        const mdnspp::ip_address address = *mdnspp::detail::parse_ip_address(text);
        nic.addresses.push_back({address, uint8_t(address.family == mdnspp::address_family::ipv6 ? 64 : 24)});
    }
    nic.index = index;
    nic.is_up = true;
    return nic;
}

inline mdnspp::network_interface make_nic(uint32_t index, std::string name, std::string_view address)
{
    return make_nic(index, std::move(name), {address});
}

inline mdnspp::service_info make_service(std::string name)
{
    mdnspp::service_info info;
    info.service_name = std::move(name);
    info.service_type = "_test._tcp.local.";
    info.hostname = "host.local.";
    info.port = 8080;
    info.addresses = {mdnspp::make_ip_address("192.168.1.1")};
    return info;
}

inline std::vector<mdnspp::monitor_options> one_monitor()
{
    std::vector<mdnspp::monitor_options> opts;
    opts.push_back(mdnspp::monitor_options{});
    return opts;
}

inline std::vector<mdnspp::server_peer_options> one_server()
{
    std::vector<mdnspp::server_peer_options> opts;
    opts.push_back(mdnspp::server_peer_options{.info = make_service("svc._test._tcp.local.")});
    return opts;
}

inline std::vector<std::string> sorted_interfaces(const found_list &found)
{
    std::vector<std::string> interfaces;
    for(const auto &[nic, instance] : found)
        interfaces.push_back(nic);
    std::ranges::sort(interfaces);
    return interfaces;
}

// The enumerator seam supplies a fixed interface list, and every per-NIC socket registers on the one shared bus, so
// multicast traffic reaches every per-NIC instance like a service reachable on every interface.
struct group_fixture
{
    group_fixture()
        : clock_scope{}
        , bus{}
        , executor{bus}
        , nics{std::make_shared<std::vector<mdnspp::network_interface>>()}
    {
        nics->push_back(make_nic(1, "nic1", "10.0.0.1"));
        nics->push_back(make_nic(2, "nic2", "10.0.1.1"));
    }

    group_options make_grp_opts()
    {
        group_options opts;
        opts.monitor_opts.poll_interval = std::chrono::milliseconds{100};
        opts.monitor_opts.enumerator = [nics = nics](std::error_code &ec)
        {
            ec.clear();
            return *nics;
        };
        return opts;
    }

    group_options recording_grp_opts(found_list &found)
    {
        group_options opts = make_grp_opts();
        opts.on_found = [&found](const mdnspp::network_interface &nic, const mdnspp::resolved_service &svc)
        {
            found.emplace_back(nic.name, svc.instance_name.str());
        };
        return opts;
    }

    void advance(std::chrono::milliseconds d)
    {
        test_clock::advance(d);
        executor.drain();
    }

    template <typename Done>
    void advance_until(Done done, std::chrono::milliseconds step, int32_t max_steps)
    {
        for(int32_t i = 0; i < max_steps && !done(); ++i)
            advance(step);
    }

    // Steps a default-option server through the first-probe delay bound, two more probes, the conflict window and
    // the second announcement, then past the one-second multicast limit.
    void advance_to_live()
    {
        for(int32_t i = 0; i < 4; ++i)
            advance(std::chrono::milliseconds{250});
        advance(std::chrono::milliseconds{1000});
        advance(std::chrono::milliseconds{1000});
    }

    void start_watching(monitor_group &grp)
    {
        grp.watch("_test._tcp.local.");
        grp.start();
        executor.drain();
    }

    mdnspp::testing::scoped_test_clock clock_scope;
    inproc_bus<test_clock> bus;
    inproc_executor<test_clock> executor;
    std::shared_ptr<std::vector<mdnspp::network_interface>> nics;
};

struct announced_service
{
    explicit announced_service(group_fixture &f)
        : server{f.executor, make_service("svc._test._tcp.local.")}
    {
        server.async_start();
        f.advance_to_live();
    }

    inproc_server server;
};

#endif
