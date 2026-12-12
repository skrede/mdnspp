#ifndef HPP_GUARD_MDNSPP_NIC_GROUP_MEMBER_FATAL_H
#define HPP_GUARD_MDNSPP_NIC_GROUP_MEMBER_FATAL_H

#include "fixture.h"
#include "raw_sender.h"
#include "dying_socket.h"

#include <array>
#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <algorithm>
#include <string_view>
#include <system_error>

struct reported_error
{
    std::string nic;
    std::error_code ec;
    std::string context;

    bool operator==(const reported_error &) const = default;
};

using dying_options = mdnspp::basic_nic_group_options<dying_policy>;
using dying_monitor_group = mdnspp::basic_nic_group<dying_policy, mdnspp::basic_service_monitor>;

inline const std::error_code dead_socket = std::make_error_code(std::errc::bad_file_descriptor);
inline const std::vector<reported_error> nic1_receive{{"nic1", dead_socket, "receive"}};

inline dying_options error_options(group_fixture &f, std::vector<reported_error> &errors)
{
    dying_options opts;
    opts.monitor_opts = f.make_grp_opts().monitor_opts;
    opts.on_error = [&errors](const mdnspp::network_interface &nic, std::error_code ec, std::string_view context)
    {
        errors.push_back({nic.name, ec, std::string(context)});
    };
    return opts;
}

inline dying_options recording_options(group_fixture &f, std::vector<reported_error> &errors, found_list &found)
{
    dying_options opts = error_options(f, errors);
    opts.dedup = mdnspp::dedup_mode::per_interface;
    opts.on_found = [&found](const mdnspp::network_interface &nic, const mdnspp::resolved_service &svc)
    {
        found.emplace_back(nic.name, svc.instance_name.str());
    };
    return opts;
}

inline void wake(group_fixture &f)
{
    group_sender sender{f.executor, ipv4_group};
    const std::array<std::byte, 12> empty_query{};
    sender.socket.send(sender.destination, empty_query);
}

inline void kill_nic1(group_fixture &f)
{
    dying_socket::kill(1, dead_socket);
    wake(f);
    f.executor.drain();
}

inline void fail_nic1_member(group_fixture &f)
{
    dying_socket::kill(1, dead_socket);
    wake(f);
    for(int32_t i = 0; i < 1000 && dying_socket::failures() == 0; ++i)
        f.executor.step();
}

template <typename Group>
void start_group(group_fixture &f, Group &grp)
{
    if constexpr(requires { grp.watch("_test._tcp.local."); })
        grp.watch("_test._tcp.local.");
    grp.start();
    f.executor.drain();
}

template <typename Group>
std::vector<std::string> service_interfaces(const Group &grp)
{
    std::vector<std::string> interfaces;
    for(const auto &svc : grp.services())
        interfaces.push_back(svc.source_interface.name);
    std::ranges::sort(interfaces);
    return interfaces;
}

#endif
