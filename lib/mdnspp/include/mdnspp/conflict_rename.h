#ifndef HPP_GUARD_MDNSPP_CONFLICT_RENAME_H
#define HPP_GUARD_MDNSPP_CONFLICT_RENAME_H

#include "mdnspp/conflict_info.h"

#include "mdnspp/detail/dns_name_text.h"

#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <charconv>
#include <optional>
#include <algorithm>
#include <string_view>

namespace mdnspp::detail {

struct label_suffix
{
    std::string_view open;
    std::string_view close;
};

struct counted_label
{
    std::size_t base_size;
    uint32_t count;
};

inline label_suffix suffix_for(conflict_owner owner)
{
    return owner == conflict_owner::hostname ? label_suffix{"-", ""} : label_suffix{" (", ")"};
}

inline std::size_t trailing_digits(std::string_view text)
{
    std::size_t digits = 0;
    while(digits < text.size() && is_decimal_digit(text[text.size() - 1 - digits]))
        ++digits;
    return digits;
}

inline std::optional<counted_label> find_counter(std::string_view label, const label_suffix &suffix)
{
    if(!label.ends_with(suffix.close))
        return std::nullopt;
    const std::string_view body = label.substr(0, label.size() - suffix.close.size());
    const std::size_t digits = trailing_digits(body);
    const std::string_view head = body.substr(0, body.size() - digits);
    if(digits == 0 || digits > 9 || !head.ends_with(suffix.open))
        return std::nullopt;
    counted_label found{head.size() - suffix.open.size(), 0};
    const std::string_view number = body.substr(head.size());
    std::from_chars(number.data(), number.data() + number.size(), found.count);
    return found;
}

// The cut moves back while the first dropped byte continues a UTF-8 sequence, so no sequence is split.
inline std::size_t utf8_cut(std::string_view text, std::size_t limit)
{
    if(text.size() <= limit)
        return text.size();
    while(limit > 0 && (static_cast<uint8_t>(text[limit]) & 0xC0) == 0x80)
        --limit;
    return limit;
}

inline std::size_t label_budget(const std::vector<std::string> &labels)
{
    std::size_t others = 0;
    for(std::size_t i = 1; i < labels.size(); ++i)
        others += labels[i].size() + 1;
    return std::min<std::size_t>(63, 253 - others);
}

inline std::optional<std::string> renamed_label(std::string_view label, const label_suffix &suffix,
                                                std::size_t budget)
{
    const auto counter = find_counter(label, suffix);
    const std::string tail = std::string{suffix.open} + std::to_string(counter ? counter->count + 1 : 2)
        + std::string{suffix.close};
    if(budget < tail.size())
        return std::nullopt;
    const std::string_view base = label.substr(0, counter ? counter->base_size : label.size());
    return std::string{base.substr(0, utf8_cut(base, budget - tail.size()))} + tail;
}

}

namespace mdnspp {

// RFC 6762 section 9 step 1: append or increment " (N)" on an instance name and "-N" on a hostname.
inline std::optional<std::string> rename_on_conflict(const conflict_info &info)
{
    auto labels = detail::parse_presentation_labels(info.name);
    if(!labels.has_value() || labels->empty())
        return std::nullopt;
    auto renamed = detail::renamed_label(labels->front(), detail::suffix_for(info.owner),
                                         detail::label_budget(*labels));
    if(!renamed.has_value())
        return std::nullopt;
    labels->front() = std::move(*renamed);
    return detail::make_canonical_presentation(*labels);
}

}

#endif
