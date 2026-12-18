#ifndef HPP_GUARD_MDNSPP_DETAIL_SERVICE_TYPE_GRAMMAR_H
#define HPP_GUARD_MDNSPP_DETAIL_SERVICE_TYPE_GRAMMAR_H

#include "mdnspp/detail/dns_name_text.h"

#include "mdnspp/dns_name.h"

#include <string>
#include <vector>
#include <cstddef>
#include <algorithm>
#include <string_view>

namespace mdnspp::detail {

inline bool is_ascii_letter(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

inline bool is_ascii_alnum(char c)
{
    return is_ascii_letter(c) || is_decimal_digit(c);
}

inline bool equals_ascii_nocase(std::string_view label, std::string_view lowercase)
{
    return std::ranges::equal(label, lowercase, [](char a, char b) { return dns_name::ascii_fold(a) == b; });
}

inline bool is_protocol_label(std::string_view label)
{
    return equals_ascii_nocase(label, "_tcp") || equals_ascii_nocase(label, "_udp");
}

// RFC 6763 section 7: an underscore, then a Service Name of 1 to 15 letters, digits and hyphens.
inline bool valid_service_label(std::string_view label)
{
    if(label.size() < 2 || label.size() > 16 || label.front() != '_')
        return false;
    const std::string_view name = label.substr(1);
    return is_ascii_alnum(name.front()) && is_ascii_alnum(name.back())
        && std::ranges::all_of(name, [](char c) { return is_ascii_alnum(c) || c == '-'; })
        && name.find("--") == std::string_view::npos
        && std::ranges::any_of(name, is_ascii_letter);
}

// RFC 6763 section 7.1: <Subtype>._sub.<Service>.<Domain>. Returns the index of the service label.
inline std::size_t service_label_index(const std::vector<std::string> &labels)
{
    const bool subtyped = labels.size() > 3 && equals_ascii_nocase(labels[1], "_sub");
    return subtyped ? 2 : 0;
}

inline bool valid_service_labels(const std::vector<std::string> &labels, std::size_t first)
{
    return labels.size() > first + 2 && valid_service_label(labels[first])
        && is_protocol_label(labels[first + 1]);
}

}

#endif
