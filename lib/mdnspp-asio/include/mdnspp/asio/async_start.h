#ifndef HPP_GUARD_MDNSPP_ASIO_ASYNC_START_H
#define HPP_GUARD_MDNSPP_ASIO_ASYNC_START_H

#include "mdnspp/asio/asio_completion.h"

#include "mdnspp/mdns_error.h"
#include "mdnspp/basic_service_server.h"

#include <atomic>
#include <memory>
#include <utility>

namespace mdnspp {

namespace detail {

template <policy_like P>
struct start_initiation : peer_initiation<basic_service_server<P>>
{
    template <typename Handler>
    void operator()(Handler handler) const
    {
        basic_service_server<P> &srv = this->peer;
        asio::cancellation_slot slot = asio::get_associated_cancellation_slot(handler);
        std::shared_ptr<stop_relay> relay = srv.cancellation_relay();
        auto work = asio::make_work_guard(handler);
        auto complete = [h = std::move(handler), w = std::move(work)](std::error_code ec) mutable
        {
            mdnspp::dispatch_completion(std::move(h), std::move(w), ec);
        };
        if(srv.async_start(std::move(complete)))
            bind_cancellation(slot, std::move(relay));
    }
};

template <typename Handler, typename Work>
struct run_state
{
    Work work;
    Handler handler;
    std::atomic<bool> completed;

    run_state(Handler h, Work w)
        : work(std::move(w))
        , handler(std::move(h))
        , completed(false)
    {
    }

    void complete(std::error_code ec)
    {
        if(completed.exchange(true, std::memory_order_acq_rel))
            return;
        mdnspp::dispatch_completion(std::move(handler), std::move(work), ec);
    }

    // On the misuse paths (double start, start after stop()) on_done never fires, so the token completes here. An
    // unencodable name reports invalid_name here; the completed flag then drops the on_done that follows.
    void ready(std::error_code ec)
    {
        if(ec == std::errc::operation_in_progress
           || ec == std::errc::invalid_argument
           || ec == mdns_error::invalid_name)
            complete(ec);
    }
};

template <policy_like P>
struct run_initiation : peer_initiation<basic_service_server<P>>
{
    template <typename Handler>
    void operator()(Handler handler) const
    {
        basic_service_server<P> &srv = this->peer;
        asio::cancellation_slot slot = asio::get_associated_cancellation_slot(handler);
        std::shared_ptr<stop_relay> relay = srv.cancellation_relay();
        auto work = asio::make_work_guard(handler);
        auto state = std::make_shared<run_state<Handler, decltype(work)>>(
            std::move(handler), std::move(work));
        if(srv.async_start([state](std::error_code ec) { state->ready(ec); },
                           [state](std::error_code ec) { state->complete(ec); }))
            bind_cancellation(slot, std::move(relay));
    }
};

}

template <policy_like P, asio::completion_token_for<void(std::error_code)> CompletionToken>
auto async_start(basic_service_server<P> &srv, CompletionToken &&token)
{
    return asio::async_initiate<CompletionToken, void(std::error_code)>(
        detail::start_initiation<P>{{srv}}, token);
}

template <policy_like P, asio::completion_token_for<void(std::error_code)> CompletionToken>
auto async_run(basic_service_server<P> &srv, CompletionToken &&token)
{
    return asio::async_initiate<CompletionToken, void(std::error_code)>(
        detail::run_initiation<P>{{srv}}, token);
}

}

#endif
