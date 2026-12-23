#ifndef HPP_GUARD_MDNSPP_ENCRYPT_ADAPTER_RIG_H
#define HPP_GUARD_MDNSPP_ENCRYPT_ADAPTER_RIG_H

#include "helpers.h"

#include "asio_token/helpers.h"

#include "mdnspp/encrypt/encrypted_policy.h"

#include <memory>
#include <variant>
#include <algorithm>

using enc_asio = mdnspp::encrypt::encrypted_policy<mdnspp::asio_policy>;
using enc_server = mdnspp::basic_service_server<enc_asio>;
using enc_querier = mdnspp::basic_querier<enc_asio>;
using enc_observer = mdnspp::basic_observer<enc_asio>;
using enc_discovery = mdnspp::basic_service_discovery<enc_asio>;
using record_list = std::vector<mdnspp::mdns_record_variant>;

inline const std::string instance_name = "EncSrv._http._tcp.local.";
inline const std::string service_type = "_http._tcp.local.";

struct adapter_rig
{
    asio::io_context io;
    std::unique_ptr<enc_server> server;
    std::unique_ptr<enc_querier> querier;
    std::unique_ptr<enc_observer> observer;
    std::unique_ptr<enc_discovery> discovery;

    adapter_rig()
        : io{}, server{}, querier{}, observer{}, discovery{}
    {
    }

    template <typename Peer, typename... Args>
    void build(std::unique_ptr<Peer> &slot, Args &&...args)
    {
        construct_or_skip("encrypted peer", [&]
        {
            slot = std::make_unique<Peer>(io, std::forward<Args>(args)...);
        });
    }

    void make_server(std::byte key_fill)
    {
        build(server, make_info("EncSrv", "encsrv", 8090, "192.168.1.20"), fast_service_options(),
              make_test_opts(key_fill, 1));
    }

    template <typename Peer>
    void make_asker(std::unique_ptr<Peer> &slot, std::byte key_fill)
    {
        build(slot, silent_for(std::chrono::milliseconds{500}), make_test_opts(key_fill, 2));
    }

    template <typename Done>
    bool run_until(Done done, std::chrono::milliseconds deadline = std::chrono::seconds{5})
    {
        const auto expiry = std::chrono::steady_clock::now() + deadline;
        while(!done() && std::chrono::steady_clock::now() < expiry)
        {
            if(io.stopped())
                io.restart();
            io.run_for(std::chrono::milliseconds{5});
        }
        return done();
    }

    void start_server()
    {
        completion_probe started;
        mdnspp::async_start(*server, started.handler());
        REQUIRE(run_until([&started] { return started.fired(); }));
        REQUIRE(started.ec == std::error_code{});
    }

    record_list query_srv()
    {
        std::optional<record_list> found;
        mdnspp::async_query(*querier, instance_name, mdnspp::dns_type::srv,
                            [&found](std::error_code, record_list records) { found = std::move(records); });
        REQUIRE(run_until([&found] { return found.has_value(); }));
        return *found;
    }

    std::error_code cancel_after_running(completion_probe &completion, asio::cancellation_signal &signal)
    {
        run_until([] { return false; }, std::chrono::milliseconds{100});
        signal.emit(asio::cancellation_type::terminal);
        REQUIRE(run_until([&completion] { return completion.fired(); }));
        return completion.ec;
    }
};

inline bool has_srv(const record_list &records)
{
    return std::ranges::any_of(records, [](const mdnspp::mdns_record_variant &rec)
    {
        return std::holds_alternative<mdnspp::record_srv>(rec);
    });
}

#endif
