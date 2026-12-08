#ifndef HPP_GUARD_MDNSPP_NIC_GROUP_RENAME_SUPPORT_H
#define HPP_GUARD_MDNSPP_NIC_GROUP_RENAME_SUPPORT_H

#include "fixture.h"
#include "sniffer.h"

#include "mdnspp/inproc/inproc_socket.h"

#include "support/service_responses.h"

#include "mdnspp/records.h"
#include "mdnspp/endpoint.h"
#include "mdnspp/observer_options.h"

#include <catch2/catch_test_macros.hpp>

#include <map>
#include <set>
#include <string>
#include <vector>
#include <cstdint>
#include <utility>
#include <variant>
#include <optional>
#include <string_view>
#include <initializer_list>

using name_set = std::set<std::string>;
using names_by_sender = std::map<std::string, name_set>;

// Counts name conflicts and answers each one with a numbered name, so the answer shows which call produced it.
struct rename_script
{
    rename_script()
        : instance_calls(0)
        , host_calls(0)
    {
    }

    std::optional<std::string> answer(const conflict_info &info)
    {
        if(info.type != conflict_type::name_conflict)
            return std::nullopt;
        if(info.owner == conflict_owner::hostname)
            return "grp-" + std::to_string(++host_calls) + ".local.";
        return "svc-" + std::to_string(++instance_calls) + "._test._tcp.local.";
    }

    std::vector<server_peer_options> servers(std::initializer_list<std::string_view> instances, std::string_view host)
    {
        std::vector<server_peer_options> opts;
        for(std::string_view instance : instances)
        {
            auto info = service_info::make(instance, "_test._tcp", 8080, {.hostname = std::string(host)});
            REQUIRE(info.has_value());
            opts.push_back(server_peer_options{.info = std::move(*info)});
            opts.back().service.on_conflict = [this](const conflict_info &conflict) { return answer(conflict); };
        }
        return opts;
    }

    int32_t instance_calls;
    int32_t host_calls;
};

// Records, per sender, the instance names announced and withdrawn and the hostnames of its address records.
struct announced_names
{
    explicit announced_names(group_fixture &f)
        : instances()
        , withdrawn()
        , hosts()
        , observer{f.executor, observer_options{.on_record = [this](const endpoint &sender,
                                                                    const mdns_record_variant &record)
                                                { note(sender.address, record); }},
                   sniffer_options(ipv4_group)}
    {
        observer.async_observe();
    }

    void note(const std::string &sender, const mdns_record_variant &record)
    {
        if(const auto *ptr = std::get_if<record_ptr>(&record); ptr && ptr->name.str() == "_test._tcp.local.")
            (ptr->ttl == 0 ? withdrawn : instances)[sender].insert(ptr->ptr_name.str());
        if(const auto *a = std::get_if<record_a>(&record))
            hosts[sender].insert(a->name.str());
    }

    static name_set all_except(const names_by_sender &by_sender, std::string_view skip)
    {
        name_set names;
        for(const auto &[sender, set] : by_sender)
            names.insert(set.begin(), set.end());
        names.erase(std::string(skip));
        return names;
    }

    static int32_t senders_with(const names_by_sender &by_sender, const std::string &name)
    {
        int32_t count = 0;
        for(const auto &[sender, set] : by_sender)
            count += set.contains(name) ? 1 : 0;
        return count;
    }

    names_by_sender instances;
    names_by_sender withdrawn;
    names_by_sender hosts;
    basic_observer<inproc_test_policy> observer;
};

// A standalone server on the group's bus that holds the contested name before the group starts.
struct standalone_owner
{
    standalone_owner(group_fixture &f, std::string instance, std::string host)
        : server{f.executor, owner_info(std::move(instance), std::move(host))}
    {
        server.async_start();
        f.advance_to_live();
    }

    static service_info owner_info(std::string instance, std::string host)
    {
        service_info info = make_service(std::move(instance));
        info.hostname = std::move(host);
        info.port = 9090;
        info.addresses = {make_ip_address("192.168.1.9")};
        return info;
    }

    inproc_server server;
};

// Sends a response claiming the contested instance name with different data, as a peer on the link would.
struct conflict_injector
{
    explicit conflict_injector(group_fixture &f)
        : socket(f.executor, sniffer_options(ipv4_group))
    {
    }

    void inject(std::string instance)
    {
        service_info info = make_service(std::move(instance));
        info.port = 9091;
        const auto packet = test_support::build_dns_response(info, dns_type::srv, service_options{});
        socket.send(endpoint{ipv4_group, 5353}, packet);
    }

    mdnspp::inproc::inproc_socket<test_clock> socket;
};

#endif
