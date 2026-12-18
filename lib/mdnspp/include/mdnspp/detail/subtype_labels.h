#ifndef HPP_GUARD_MDNSPP_DETAIL_SUBTYPE_LABELS_H
#define HPP_GUARD_MDNSPP_DETAIL_SUBTYPE_LABELS_H

#include "mdnspp/detail/dns_name_text.h"

#include "mdnspp/dns_name.h"

#include <string>
#include <vector>
#include <iterator>
#include <algorithm>
#include <string_view>

namespace mdnspp::detail {

// RFC 6763 section 7.1: <Subtype>._sub.<Service>.<Domain>. The subtype is one label in presentation form, so a dot
// that belongs to it is already escaped.
inline std::string subtype_owner_name(std::string_view subtype, std::string_view service_type)
{
    std::string name{subtype};
    name += "._sub.";
    name += service_type;
    return name;
}

inline bool valid_subtype_label(std::string_view subtype)
{
    const bool rooted = subtype.ends_with('.') && !ends_in_escape(subtype.substr(0, subtype.size() - 1));
    const auto labels = parse_presentation_labels(subtype);
    return !rooted && labels.has_value() && labels->size() == 1;
}

inline bool valid_subtype(std::string_view subtype, std::string_view service_type)
{
    return valid_subtype_label(subtype)
        && parse_presentation_labels(subtype_owner_name(subtype, service_type)).has_value();
}

// RFC 6763 section 7.1: "even when using arbitrary 8-bit data for subtype strings, DNS name comparisons are still
// case-insensitive".
inline bool same_subtype(std::string_view a, std::string_view b)
{
    return dns_name{a} == dns_name{b};
}

inline bool valid_subtypes(const std::vector<std::string> &subtypes, std::string_view service_type)
{
    for(auto it = subtypes.begin(); it != subtypes.end(); ++it)
    {
        const auto same = [&it](const std::string &other) { return same_subtype(*it, other); };
        if(!valid_subtype(*it, service_type) || std::any_of(std::next(it), subtypes.end(), same))
            return false;
    }
    return true;
}

}

#endif
