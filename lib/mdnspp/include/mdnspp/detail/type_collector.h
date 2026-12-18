#ifndef HPP_GUARD_MDNSPP_DETAIL_TYPE_COLLECTOR_H
#define HPP_GUARD_MDNSPP_DETAIL_TYPE_COLLECTOR_H

#include "mdnspp/detail/origin_quota.h"

#include "mdnspp/records.h"
#include "mdnspp/dns_name.h"
#include "mdnspp/service_type.h"

#include <set>
#include <string>
#include <vector>
#include <cstddef>
#include <utility>
#include <variant>
#include <system_error>

namespace mdnspp::detail {

class type_collector
{
public:
    type_collector()
        : m_types()
        , m_names()
        , m_quota(collected_record_capacity, collected_origin_share)
        , m_reads(0)
    {
    }

    // Returns whether rec is a PTR record of the DNS-SD meta-query name (RFC 6763 section 9) that is listed, whether
    // now or earlier. A type dropped by a bound, not well-formed or in the subtype form is not an answer: section 9
    // defines the rdata as the two-label service name plus the domain.
    bool add(const mdns_record_variant &rec, const std::string &origin)
    {
        const auto *ptr = std::get_if<record_ptr>(&rec);
        if(ptr == nullptr || ptr->name != "_services._dns-sd._udp.local.")
            return false;
        if(listed(ptr->ptr_name))
            return true;
        if(!m_quota.admits(origin))
            return false;
        std::error_code ec;
        service_type_info type = make_service_type(ptr->ptr_name.str(), ec);
        if(ec || !type.subtype.empty())
            return false;
        m_quota.take(origin);
        m_names.insert(ptr->ptr_name);
        m_types.push_back(std::move(type));
        return true;
    }

    const std::vector<service_type_info> &types() const noexcept { return m_types; }

    std::size_t reads() const noexcept { return m_reads; }

    void clear()
    {
        m_types.clear();
        m_names.clear();
        m_quota.clear();
    }

private:
    std::vector<service_type_info> m_types;
    std::set<dns_name> m_names;
    origin_quota m_quota;
    std::size_t m_reads;

    bool listed(const dns_name &type)
    {
        ++m_reads;
        return m_names.contains(type);
    }
};

}

#endif
