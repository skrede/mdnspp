#ifndef HPP_GUARD_MDNSPP_DETAIL_DISCOVERY_OPERATION_H
#define HPP_GUARD_MDNSPP_DETAIL_DISCOVERY_OPERATION_H

#include "mdnspp/detail/compat.h"
#include "mdnspp/detail/origin_quota.h"
#include "mdnspp/detail/type_collector.h"

#include "mdnspp/records.h"
#include "mdnspp/service_type.h"
#include "mdnspp/callback_types.h"
#include "mdnspp/resolved_service.h"

#include <vector>
#include <cstdint>
#include <utility>
#include <system_error>

namespace mdnspp::detail {

class discovery_operation
{
    enum class op_kind : uint8_t
    {
        none,
        discover,
        browse,
        enumerate,
    };

public:
    using enumerate_handler = move_only_function<void(std::error_code, std::vector<service_type_info>)>;

    discovery_operation()
        : m_op(op_kind::none)
        , m_quota(collected_record_capacity, collected_origin_share)
    {
    }

    bool active() const noexcept { return m_op != op_kind::none; }

    void start_discover(discovery_completion_handler on_done)
    {
        m_op = op_kind::discover;
        if(on_done)
            m_completion_cb = std::move(on_done);
    }

    void start_browse(browse_completion_handler on_done)
    {
        m_op = op_kind::browse;
        if(on_done)
            m_browse_completion_cb = std::move(on_done);
    }

    void start_enumerate(enumerate_handler on_done)
    {
        m_op = op_kind::enumerate;
        if(on_done)
            m_enumerate_completion_cb = std::move(on_done);
    }

    void reset_collected()
    {
        m_results.clear();
        m_quota.clear();
    }

    origin_quota &quota() noexcept { return m_quota; }
    std::vector<mdns_record_variant> &results() noexcept { return m_results; }
    const std::vector<mdns_record_variant> &results() const noexcept { return m_results; }
    const std::vector<resolved_service> &services() const noexcept { return m_services; }
    type_collector &types() noexcept { return m_types; }

    // Browse aggregates even when no handler is pending, unlike take_pending.
    template <typename BrowseServices>
    void complete(std::error_code ec, BrowseServices &&browse_services)
    {
        if(auto done = take_pending(ec, browse_services); done)
            done();
        else if(m_op == op_kind::browse)
            m_services = browse_services();
    }

    template <typename BrowseServices>
    move_only_function<void()> take_pending(std::error_code ec, BrowseServices &&browse_services)
    {
        switch(m_op)
        {
        case op_kind::discover:
            return bind_pending(std::exchange(m_completion_cb, nullptr), ec, m_results);
        case op_kind::browse:
            if(!m_browse_completion_cb)
                return {};
            m_services = browse_services();
            return bind_pending(std::exchange(m_browse_completion_cb, nullptr), ec, m_services);
        case op_kind::enumerate:
            return bind_pending(std::exchange(m_enumerate_completion_cb, nullptr), ec, m_types.types());
        case op_kind::none:
            break;
        }
        return {};
    }

private:
    op_kind m_op;
    discovery_completion_handler m_completion_cb;
    enumerate_handler m_enumerate_completion_cb;
    browse_completion_handler m_browse_completion_cb;
    std::vector<mdns_record_variant> m_results;
    origin_quota m_quota;
    std::vector<resolved_service> m_services;
    type_collector m_types;

    template <typename Handler, typename Payload>
    static move_only_function<void()> bind_pending(Handler handler, std::error_code ec, Payload payload)
    {
        if(!handler)
            return {};
        return [h = std::move(handler), ec, p = std::move(payload)]() mutable { h(ec, std::move(p)); };
    }
};

}

#endif
