#ifndef HPP_GUARD_MDNSPP_MDNS_ERROR_H
#define HPP_GUARD_MDNSPP_MDNS_ERROR_H

#include <string>
#include <cstdint>
#include <system_error>

namespace mdnspp {

enum class mdns_error : uint32_t
{
    socket_error    = 1,
    no_interfaces   = 2,
    parse_error     = 3,
    send_failed     = 4,
    receive_failed  = 5,
    timeout         = 6,
    not_implemented = 7,
    probe_conflict       = 8,
    invalid_ipv4_address = 9,
    invalid_ipv6_address = 10,
    invalid_name         = 11,
    invalid_argument     = 12,
    probe_too_large      = 13
};

namespace detail {

class mdns_category final : public std::error_category
{
public:
    const char *name() const noexcept override { return "mdns"; }

    std::string message(int ev) const override
    {
        switch(static_cast<mdns_error>(ev))
        {
        case mdns_error::socket_error: return "socket error";
        case mdns_error::no_interfaces: return "no network interfaces available";
        case mdns_error::parse_error: return "DNS parse error";
        case mdns_error::send_failed: return "send failed";
        case mdns_error::receive_failed: return "receive failed";
        case mdns_error::timeout: return "operation timed out";
        case mdns_error::not_implemented: return "not implemented";
        case mdns_error::probe_conflict: return "name conflict detected during probing";
        case mdns_error::invalid_ipv4_address: return "invalid IPv4 address";
        case mdns_error::invalid_ipv6_address: return "invalid IPv6 address";
        case mdns_error::invalid_name: return "invalid DNS name";
        case mdns_error::invalid_argument: return "invalid argument";
        case mdns_error::probe_too_large: return "proposed records do not fit in one probe packet";
        }
        return "unknown mdns error";
    }

    // Validation failures also match the generic invalid_argument condition, so callers comparing
    // ec == std::errc::invalid_argument keep matching while ec == mdns_error::... tells the cause apart.
    std::error_condition default_error_condition(int ev) const noexcept override
    {
        const auto e = static_cast<mdns_error>(ev);
        if(e == mdns_error::invalid_name || e == mdns_error::invalid_argument)
            return std::make_error_condition(std::errc::invalid_argument);
        return std::error_category::default_error_condition(ev);
    }
};

}

inline const std::error_category &mdns_error_category() noexcept
{
    static const detail::mdns_category instance;
    return instance;
}

inline std::error_code make_error_code(mdns_error e)
{
    return {static_cast<int>(e), mdns_error_category()};
}

}

template <>
struct std::is_error_code_enum<mdnspp::mdns_error> : std::true_type
{
};

#endif
