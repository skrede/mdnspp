#ifndef HPP_GUARD_MDNSPP_DETAIL_SERVER_VALIDATE_H
#define HPP_GUARD_MDNSPP_DETAIL_SERVER_VALIDATE_H

#include "mdnspp/detail/dns_query.h"
#include "mdnspp/detail/ip_address_ops.h"
#include "mdnspp/detail/subtype_labels.h"
#include "mdnspp/detail/response_packet.h"
#include "mdnspp/detail/mdns_options_validation.h"

#include "mdnspp/endpoint.h"
#include "mdnspp/ip_address.h"
#include "mdnspp/mdns_error.h"
#include "mdnspp/mdns_options.h"
#include "mdnspp/service_info.h"
#include "mdnspp/service_options.h"

#include <span>
#include <chrono>
#include <cstddef>
#include <system_error>

namespace mdnspp::detail {

// dns_name normalizes invalid presentation input to the empty name, so emptiness covers absent and invalid
// names alike; the root name is not a service name either.
inline bool invalid_service_names(const service_info &info)
{
    return info.service_name.empty()
           || info.service_type.empty()
           || info.hostname.empty()
           || !valid_subtypes(info.subtypes, info.service_type.str());
}

// The longest wait, this bound times 4 to the sixth, stays far inside the range of a 64-bit nanosecond clock.
inline constexpr std::chrono::milliseconds announce_interval_limit{std::chrono::hours(1)};

// RFC 6762 section 8.3: "The Multicast DNS responder MUST send at least two unsolicited responses, one second apart.
// To provide increased robustness against packet loss, a responder MAY send up to eight unsolicited responses"
inline bool invalid_schedule(const service_options &opts)
{
    return opts.probe_count < 1 || opts.announce_count < 2 || opts.announce_count > 8
           || opts.probe_interval <= std::chrono::milliseconds::zero()
           || opts.announce_interval < std::chrono::seconds{1} || opts.announce_interval > announce_interval_limit
           || !(opts.announce_growth_factor >= 1.0 && opts.announce_growth_factor <= 4.0)
           || opts.probe_initial_delay_max < std::chrono::milliseconds::zero()
           || opts.probe_defer_delay < std::chrono::milliseconds::zero();
}

inline bool invalid_record_ttls(const service_options &opts)
{
    return opts.ptr_ttl <= std::chrono::seconds::zero()
           || opts.srv_ttl <= std::chrono::seconds::zero()
           || opts.txt_ttl <= std::chrono::seconds::zero()
           || opts.a_ttl <= std::chrono::seconds::zero()
           || opts.aaaa_ttl <= std::chrono::seconds::zero()
           || opts.fallback_record_ttl <= std::chrono::seconds::zero()
           || opts.probe_authority_ttl <= std::chrono::seconds::zero();
}

inline std::size_t probe_payload_limit(const endpoint &group)
{
    const auto address = parse_ip_address(group.address);
    if(address && address->family == address_family::ipv4)
        return ipv4_ceiling_payload;
    return response_ceiling_payload;
}

inline bool invalid_probe_ceiling(const service_options &opts, const endpoint &group)
{
    return opts.max_probe_payload == 0 || opts.max_probe_payload > probe_payload_limit(group);
}

inline std::error_code validate_service_info(const service_info &info, std::size_t max_probe_payload)
{
    if(invalid_service_names(info))
        return std::make_error_code(std::errc::invalid_argument);
    // RFC 6762 section 8.2: "the Authority Section must contain *all* the records", so a probe is never split.
    if(probe_payload_size(info) > max_probe_payload)
        return make_error_code(mdns_error::probe_too_large);
    return {};
}

inline std::error_code probe_error(std::span<const std::byte> probe, const service_info &info,
                                   std::size_t max_probe_payload)
{
    // An unencodable name (label over 63 or name over 255 bytes) can never be announced.
    if(probe.empty())
        return std::make_error_code(std::errc::invalid_argument);
    return validate_service_info(info, max_probe_payload);
}

inline std::error_code validate_server_options(const service_info &info,
                                               const service_options &opts,
                                               const mdns_options &mdns_opts,
                                               const endpoint &group)
{
    if(invalid_service_names(info) || invalid_probe_ceiling(opts, group))
        return std::make_error_code(std::errc::invalid_argument);
    if(auto ec = validate_service_info(info, opts.max_probe_payload))
        return ec;
    if(invalid_schedule(opts)
       || invalid_record_ttls(opts)
       || mdns_opts.legacy_unicast_ttl <= std::chrono::seconds::zero())
        return std::make_error_code(std::errc::invalid_argument);
    return validate_mdns_options(mdns_opts);
}

}

#endif
