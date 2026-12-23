#ifndef HPP_GUARD_MDNSPP_SERVICE_TYPE_H
#define HPP_GUARD_MDNSPP_SERVICE_TYPE_H

#include "mdnspp/mdns_error.h"

#include "mdnspp/detail/dns_name_text.h"
#include "mdnspp/detail/service_type_grammar.h"

#include <string>
#include <vector>
#include <cstddef>
#include <string_view>
#include <system_error>

namespace mdnspp {

struct service_type_info
{
    std::string service_type; // "_http._tcp.local", without a trailing dot or subtype
    std::string type_name;    // "_http"
    std::string protocol;     // "_tcp"
    std::string domain;       // "local"
    std::string subtype;      // "_printer" for "_printer._sub._http._tcp.local", else empty
};

namespace detail {

inline std::string join_labels(const std::vector<std::string> &labels, std::size_t from, std::size_t to)
{
    const std::vector<std::string> range(labels.begin() + static_cast<std::ptrdiff_t>(from),
                                         labels.begin() + static_cast<std::ptrdiff_t>(to));
    std::string text = make_canonical_presentation(range);
    text.pop_back();
    return text;
}

inline service_type_info describe_service_type(const std::vector<std::string> &labels, std::size_t first)
{
    return {join_labels(labels, first, labels.size()), labels[first], labels[first + 1],
            join_labels(labels, first + 2, labels.size()), first == 0 ? std::string{} : join_labels(labels, 0, 1)};
}

}

inline service_type_info make_service_type(std::string_view text, std::error_code &ec)
{
    ec.clear();
    const auto labels = detail::parse_presentation_labels(text);
    const std::size_t first = labels ? detail::service_label_index(*labels) : 0;
    if(!labels || !detail::valid_service_labels(*labels, first))
    {
        ec = make_error_code(mdns_error::invalid_name);
        return {};
    }
    return detail::describe_service_type(*labels, first);
}

inline service_type_info make_service_type(std::string_view text)
{
    std::error_code ec;
    service_type_info info = make_service_type(text, ec);
    if(ec)
        throw std::system_error{ec, "make_service_type"};
    return info;
}

}

#endif
