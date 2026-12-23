#ifndef HPP_GUARD_MDNSPP_ASIO_ASYNC_OBSERVE_H
#define HPP_GUARD_MDNSPP_ASIO_ASYNC_OBSERVE_H

#include "mdnspp/asio/asio_completion.h"

#include "mdnspp/basic_observer.h"

namespace mdnspp {

namespace detail {

template <policy_like P>
struct observe_initiation : peer_initiation<basic_observer<P>>
{
    template <typename Handler>
    void operator()(Handler handler) const
    {
        basic_observer<P> &obs = this->peer;
        asio::cancellation_slot slot = asio::get_associated_cancellation_slot(handler);
        std::shared_ptr<stop_relay> relay = obs.cancellation_relay();
        auto work = asio::make_work_guard(handler);
        auto complete = [h = std::move(handler), w = std::move(work)](std::error_code ec) mutable
        {
            mdnspp::dispatch_completion(std::move(h), std::move(w), ec);
        };
        if(obs.async_observe(std::move(complete)))
            bind_cancellation(slot, std::move(relay));
    }
};

}

template <policy_like P, asio::completion_token_for<void(std::error_code)> CompletionToken>
auto async_observe(basic_observer<P> &obs, CompletionToken &&token)
{
    return asio::async_initiate<CompletionToken, void(std::error_code)>(
        detail::observe_initiation<P>{{obs}}, token);
}

}

#endif
