#ifndef HPP_GUARD_MDNSPP_DETAIL_MONITOR_REQUESTS_H
#define HPP_GUARD_MDNSPP_DETAIL_MONITOR_REQUESTS_H

#include "mdnspp/detail/monitor_engine.h"
#include "mdnspp/detail/name_validation.h"
#include "mdnspp/detail/basic_mdns_peer_base.h"

#include "mdnspp/policy.h"
#include "mdnspp/dns_name.h"

#include <string>
#include <utility>
#include <string_view>
#include <system_error>

namespace mdnspp::detail {

template <policy_like P, typename Clock>
class monitor_requests : protected monitor_engine<P, Clock>
{
    using base = monitor_engine<P, Clock>;

public:
    void watch(std::string_view service_type, std::error_code &ec)
    {
        ec = validate_dns_name(service_type, 1);
        if(ec)
            return;
        this->post_guarded([this, svc = std::string(service_type)]() mutable
        {
            this->do_watch(std::move(svc));
        });
    }

    void watch(std::string_view service_type)
    {
        std::error_code ec;
        watch(service_type, ec);
        throw_on_error(ec);
    }

    void unwatch(std::string_view service_type, std::error_code &ec)
    {
        ec = validate_dns_name(service_type, 1);
        if(ec)
            return;
        this->post_guarded([this, svc = std::string(service_type)]() mutable
        {
            this->do_unwatch(std::move(svc));
        });
    }

    void unwatch(std::string_view service_type)
    {
        std::error_code ec;
        unwatch(service_type, ec);
        throw_on_error(ec);
    }

    void query_service_type(std::string_view service_type, std::error_code &ec)
    {
        ec = validate_dns_name(service_type, 1);
        if(ec)
            return;
        this->post_guarded([this, svc = std::string(service_type)]()
        {
            this->m_querier.send_ptr_query(svc);
        });
    }

    void query_service_type(std::string_view service_type)
    {
        std::error_code ec;
        query_service_type(service_type, ec);
        throw_on_error(ec);
    }

    void query_service_instance(std::string_view instance_name, std::error_code &ec)
    {
        ec = validate_dns_name(instance_name, 2);
        if(ec)
            return;
        this->post_guarded([this, inst = std::string(instance_name)]() mutable
        {
            this->do_query_instance(std::move(inst));
        });
    }

    void query_service_instance(std::string_view instance_name)
    {
        std::error_code ec;
        query_service_instance(instance_name, ec);
        throw_on_error(ec);
    }

protected:
    using base::base;
};

}

#endif
