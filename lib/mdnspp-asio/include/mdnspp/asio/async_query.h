#ifndef HPP_GUARD_MDNSPP_ASIO_ASYNC_QUERY_H
#define HPP_GUARD_MDNSPP_ASIO_ASYNC_QUERY_H

#include "mdnspp/asio/asio_completion.h"

#include "mdnspp/basic_querier.h"

namespace mdnspp {

namespace detail {

template <policy_like P>
struct query_initiation : peer_initiation<basic_querier<P>>
{
    template <typename Handler>
    void operator()(Handler handler, std::string qname, dns_type qt, response_mode mode) const
    {
        basic_querier<P> &q = this->peer;
        bind_cancellation(asio::get_associated_cancellation_slot(handler), q.cancellation_relay());
        auto work = asio::make_work_guard(handler);
        q.async_query(std::move(qname), qt,
                      [h = std::move(handler), w = std::move(work)](std::error_code ec, std::vector<mdns_record_variant> results) mutable
                      {
                          mdnspp::dispatch_completion(std::move(h), std::move(w), ec, std::move(results));
                      },
                      mode);
    }
};

}

template <policy_like P,
    asio::completion_token_for<void(std::error_code, std::vector<mdns_record_variant>)>
    CompletionToken>
auto async_query(basic_querier<P> &q, std::string_view name, dns_type qtype,
                 CompletionToken &&token, response_mode mode = response_mode::multicast)
{
    return asio::async_initiate<
        CompletionToken,
        void(std::error_code, std::vector<mdns_record_variant>)>(
        detail::query_initiation<P>{{q}}, token, std::string(name), qtype, mode);
}

}

#endif
