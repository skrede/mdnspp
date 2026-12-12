#ifndef HPP_GUARD_MDNSPP_DETAIL_PARSE_TXT_H
#define HPP_GUARD_MDNSPP_DETAIL_PARSE_TXT_H

#include "mdnspp/detail/compat.h"

#include "mdnspp/records.h"
#include "mdnspp/mdns_error.h"

#include <span>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace mdnspp::parse {

inline service_txt split_txt_entry(std::string_view entry_sv)
{
    service_txt kv;
    if(auto sep = entry_sv.find('='); sep != std::string_view::npos)
    {
        kv.key = std::string(entry_sv.substr(0, sep));
        kv.value = std::string(entry_sv.substr(sep + 1));
    }
    else
    {
        kv.key = std::string(entry_sv);
    }
    return kv;
}

// RFC 6763 §6.4: zero-length strings (the canonical empty TXT record is one) and strings starting with '=' (no key)
// are ignored.
inline void append_txt_entry(std::vector<service_txt> &entries, std::span<const std::byte> buffer, size_t pos,
                             uint8_t entry_len)
{
    if(entry_len == 0 || static_cast<char>(static_cast<uint8_t>(buffer[pos])) == '=')
        return;
    entries.push_back(
        split_txt_entry(std::string_view(reinterpret_cast<const char *>(buffer.data() + pos), entry_len)));
}

inline expected<std::vector<service_txt>, mdns_error>
parse_txt_entries(std::span<const std::byte> buffer, size_t pos, size_t end)
{
    if(end > buffer.size() || pos > end)
        return detail::unexpected(mdns_error::parse_error);

    std::vector<service_txt> entries;

    while(pos < end)
    {
        uint8_t entry_len = static_cast<uint8_t>(buffer[pos]);
        ++pos;

        if(entry_len > end - pos)
            return detail::unexpected(mdns_error::parse_error);

        append_txt_entry(entries, buffer, pos, entry_len);
        pos += entry_len;
    }

    return entries;
}

}

#endif
