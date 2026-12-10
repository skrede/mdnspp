#ifndef HPP_GUARD_MDNSPP_DETAIL_NAME_VALIDATION_H
#define HPP_GUARD_MDNSPP_DETAIL_NAME_VALIDATION_H

#include "mdnspp/detail/dns_name_text.h"
#include "mdnspp/detail/subtype_labels.h"

#include "mdnspp/dns_name.h"
#include "mdnspp/mdns_error.h"

#include <cstddef>
#include <optional>
#include <string_view>
#include <system_error>

namespace mdnspp::detail {

inline std::error_code validate_dns_name(std::string_view name, std::size_t min_labels)
{
    auto labels = parse_presentation_labels(name);
    if(!labels || labels->size() < min_labels)
        return make_error_code(mdns_error::invalid_name);
    return {};
}

inline std::error_code validate_subtype_query(std::string_view service_type, std::string_view subtype)
{
    if(auto ec = validate_dns_name(service_type, 1))
        return ec;
    if(!valid_subtype(subtype, service_type))
        return make_error_code(mdns_error::invalid_name);
    return {};
}

// RFC 6763 section 4.3: the <Instance> portion may contain dots, which the presentation form escapes, so the
// name is split by label and not at every dot.
inline std::optional<dns_name> service_type_of(const dns_name &instance)
{
    auto labels = parse_presentation_labels(instance.str());
    if(!labels.has_value() || labels->size() < 2)
        return std::nullopt;
    labels->erase(labels->begin());
    return dns_name(make_canonical_presentation(*labels));
}

}

#endif
