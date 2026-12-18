#ifndef HPP_GUARD_MDNSPP_SERVICE_INFO_H
#define HPP_GUARD_MDNSPP_SERVICE_INFO_H

#include "mdnspp/records.h"
#include "mdnspp/ip_address.h"
#include "mdnspp/mdns_error.h"
#include "mdnspp/service_type.h"

#include "mdnspp/detail/compat.h"
#include "mdnspp/detail/service_names.h"
#include "mdnspp/detail/ip_address_ops.h"
#include "mdnspp/detail/subtype_labels.h"

#include <string>
#include <vector>
#include <cstdint>
#include <utility>
#include <optional>
#include <string_view>

namespace mdnspp {

struct service_make_options
{
    std::optional<std::string> hostname{};
    uint16_t priority{0};
    uint16_t weight{0};
    std::vector<ip_address> addresses{};
    bool advertise_addresses{true};
    std::vector<service_txt> txt_records{};
    std::vector<std::string> subtypes{};
};

enum class host_ownership : uint8_t
{
    owned,
    external,
};

struct service_info
{
    dns_name service_name; // e.g. "MyApp._http._tcp.local."
    dns_name service_type; // e.g. "_http._tcp.local."
    dns_name hostname;     // e.g. "myhost.local."
    uint16_t port{0};
    uint16_t priority{0};
    uint16_t weight{0};
    std::vector<ip_address> addresses;
    std::vector<service_txt> txt_records;
    std::vector<std::string> subtypes;
    bool auto_address{false};
    mdnspp::host_ownership host_ownership{mdnspp::host_ownership::owned};

    static expected<service_info, mdns_error>
    make(std::string_view instance, std::string_view service_type,
         uint16_t port, service_make_options opts = {});
};

namespace detail {

inline bool owns_host(const service_info &info) noexcept
{
    return info.host_ownership == host_ownership::owned;
}

inline void apply_make_options(service_info &info, service_make_options &&opts, bool hostname_given)
{
    info.priority = opts.priority;
    info.weight = opts.weight;
    info.txt_records = std::move(opts.txt_records);
    info.subtypes = std::move(opts.subtypes);
    info.host_ownership = hostname_given ? host_ownership::owned : host_ownership::external;
    if(!hostname_given || !opts.advertise_addresses)
        return;
    info.addresses = std::move(opts.addresses);
    // Auto-detection fills only the families the caller left out.
    info.auto_address = !has_family(info.addresses, address_family::ipv4)
                        || !has_family(info.addresses, address_family::ipv6);
}

}

inline expected<service_info, mdns_error>
service_info::make(std::string_view instance, std::string_view service_type,
                   uint16_t port, service_make_options opts)
{
    if(port == 0)
        return detail::unexpected(mdns_error::invalid_argument);

    const bool hostname_given = opts.hostname.has_value();
    auto names = detail::parse_service_names(instance, service_type, std::move(opts.hostname));
    if(!names.has_value())
        return detail::unexpected(names.error());
    if(!detail::valid_subtypes(opts.subtypes, names->type.str()))
        return detail::unexpected(mdns_error::invalid_name);

    service_info info;
    info.service_name = std::move(names->instance);
    info.service_type = std::move(names->type);
    info.hostname = std::move(names->host);
    info.port = port;
    detail::apply_make_options(info, std::move(opts), hostname_given);
    return info;
}

}

#endif
