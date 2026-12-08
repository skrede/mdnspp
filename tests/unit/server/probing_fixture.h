#ifndef HPP_GUARD_MDNSPP_SERVER_PROBING_FIXTURE_H
#define HPP_GUARD_MDNSPP_SERVER_PROBING_FIXTURE_H

#include "fixture.h"

#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <optional>
#include <string_view>

struct conflict_log
{
    conflict_log()
        : called{false}
        , owner{conflict_owner::hostname}
        , attempt{99}
        , type{conflict_type::name_conflict}
    {
    }

    bool called;
    conflict_owner owner;
    uint32_t attempt;
    conflict_type type;
};

inline service_options on_conflict_into(conflict_log &log, std::optional<std::string> rename)
{
    service_options opts;
    opts.on_conflict = [&log, rename = std::move(rename)](const conflict_info &info) -> std::optional<std::string>
    {
        log.called = true;
        log.owner = info.owner;
        log.attempt = info.attempt;
        log.type = info.type;
        return rename;
    };
    return opts;
}

inline std::vector<std::byte> hostname_conflict_response()
{
    service_info other = make_test_info();
    other.addresses = {make_ip_address("10.0.0.7")};
    return build_dns_response(other, dns_type::a, service_options{});
}

inline std::vector<std::byte> conflict_response_on(conflict_owner owner)
{
    if(owner == conflict_owner::hostname)
        return hostname_conflict_response();
    return make_conflict_response(make_test_info());
}

#endif
