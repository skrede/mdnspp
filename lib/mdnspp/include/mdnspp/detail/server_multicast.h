#ifndef HPP_GUARD_MDNSPP_DETAIL_SERVER_MULTICAST_H
#define HPP_GUARD_MDNSPP_DETAIL_SERVER_MULTICAST_H

#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/dns_frame.h"
#include "mdnspp/detail/server_context.h"
#include "mdnspp/detail/server_records.h"
#include "mdnspp/detail/response_packer.h"
#include "mdnspp/detail/server_identity.h"
#include "mdnspp/detail/server_answer_plan.h"
#include "mdnspp/detail/server_known_answer.h"
#include "mdnspp/detail/server_probe_announce.h"
#include "mdnspp/detail/server_response_aggregation.h"
#include "mdnspp/detail/duplicate_answer_suppression.h"

#include "mdnspp/policy.h"
#include "mdnspp/records.h"
#include "mdnspp/endpoint.h"
#include "mdnspp/service_info.h"
#include "mdnspp/service_options.h"

#include <span>
#include <chrono>
#include <random>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <variant>
#include <string_view>
#include <system_error>

namespace mdnspp::detail {

template <policy_like P>
class server_multicast
{
    using clock_type = std::chrono::steady_clock;

public:
    explicit server_multicast(server_context<P> &ctx)
        : m_ctx(ctx)
        , m_pending()
        , m_last_multicast()
        , m_suppression()
    {
    }

    clock_type::time_point last_multicast() const noexcept { return m_last_multicast; }

    bool pending() const noexcept { return m_pending.armed; }

    void reset()
    {
        m_pending.reset();
        m_suppression.reset();
    }

    void drop_pending() { m_pending.reset(); }

    // RFC 6762 section 7.4: answers another responder multicasts during the delay window are recorded.
    void observe(const std::vector<mdns_record_variant> &records)
    {
        if(!m_pending.armed)
            return;
        for(const auto &rec : records)
        {
            uint32_t observed_ttl = std::visit([](const auto &r) { return r.ttl; }, rec);
            m_suppression.observe(rec, observed_ttl);
        }
    }

    void schedule(const answer_plan &plan)
    {
        bool was_armed = m_pending.armed;
        m_pending.merge(plan);
        if(was_armed)
            return;

        std::uniform_int_distribution<std::chrono::milliseconds::rep> dist(m_ctx.mdns_opts.response_delay_min.count(),
                                                                           m_ctx.mdns_opts.response_delay_max.count());
        m_ctx.delay_timer.expires_after(std::chrono::milliseconds(dist(m_ctx.rng)));
        m_ctx.delay_timer.async_wait([this](std::error_code ec)
        {
            if(ec || m_ctx.stopped())
                return;
            if(m_ctx.pa_state.state != server_state::live)
                return;
            fire_pending_response();
        });
    }

    void send_plan(const answer_plan &plan)
    {
        const packed_response response = build_answer_packets(m_ctx.info, plan, m_ctx.opts);
        for(const auto &packet : response.packets)
            send_stamped(packet, "response send");
        m_ctx.report_oversize(response.oversize);
    }

    void send_stamped(std::span<const std::byte> packet, std::string_view context)
    {
        m_ctx.send_to(response_mode::multicast, {}, packet, context);
        m_last_multicast = clock_type::now();
    }

    // RFC 6762 section 10.1: withdraws the records of the last announcement, which peers may still cache; nothing
    // when nothing was announced.
    void send_goodbye()
    {
        if(!m_ctx.opts.send_goodbye)
            return;
        send_withdrawal(m_ctx, m_ctx.announced, "goodbye send");
    }

private:
    server_context<P> &m_ctx;
    pending_response m_pending;
    clock_type::time_point m_last_multicast;
    duplicate_suppression_state m_suppression;

    void fire_pending_response()
    {
        auto plan = m_pending.plan;
        m_pending.reset();

        apply_duplicate_suppression(plan);
        m_suppression.reset();

        if(plan.empty())
            return;

        send_plan(plan);
    }

    std::vector<mdns_record_variant> sendable_records() const
    {
        std::vector<server_record> candidates = service_records(m_ctx.info, m_ctx.opts);
        add_enumeration_record(candidates, m_ctx.info, m_ctx.opts);
        add_subtype_records(candidates, m_ctx.info, m_ctx.opts);

        std::vector<mdns_record_variant> records;
        const packed_response all = pack_burst(candidates, {}, response_header_options{});
        for(const auto &packet : all.packets)
        {
            for(auto &rec : parse_answer_records(packet))
                records.push_back(std::move(rec));
        }
        return records;
    }

    // RFC 6762 section 7.4: a record type another responder multicast with a TTL at least ours is dropped.
    void apply_duplicate_suppression(answer_plan &plan)
    {
        if(m_suppression.empty())
            return;

        suppression_mask mask;
        for(const auto &rec : sendable_records())
        {
            uint32_t our_ttl = std::visit([](const auto &r) { return r.ttl; }, rec);
            if(m_suppression.is_suppressed(rec, our_ttl))
                mark_suppressed_record(mask, rec, m_ctx.info);
        }
        apply_suppression(plan, mask);
    }
};

}

#endif
