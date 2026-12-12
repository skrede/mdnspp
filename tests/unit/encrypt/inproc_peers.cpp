#include "helpers.h"

#include "inproc_bus/helpers.h"

#include "mdnspp/encrypt/encrypted_policy.h"

#include <catch2/catch_test_macros.hpp>

#include <system_error>

using namespace mdnspp;
using namespace std::chrono_literals;

namespace {

using enc_inproc = encrypt::encrypted_policy<inproc_test_policy>;
using enc_server = basic_service_server<enc_inproc>;
using enc_querier = basic_querier<enc_inproc>;

const std::string instance = "EncBus._http._tcp.local.";

struct encrypted_bus
{
    encrypted_bus(std::byte server_key, std::byte querier_key)
        : h{}
        , server{h.executor, make_service(instance, "_http._tcp.local.", "encbus.local.", 8095),
                 service_options{}, make_test_opts(server_key, 1)}
        , querier{h.executor, query_options{.silence_timeout = 10s}, make_test_opts(querier_key, 2)}
    {
        server.async_start();
        h.advance(service_options{}.probe_initial_delay_max);
        finish_ceremony(h);
        h.advance(past_multicast_limit);
        querier.async_query(instance, dns_type::srv, [](std::error_code, std::vector<mdns_record_variant>) {});
        h.advance(200ms);
        h.advance(200ms);
    }

    inproc_harness h;
    enc_server server;
    enc_querier querier;
};

}

TEST_CASE("An encrypted in-process querier finds an encrypted in-process server's SRV record",
          "[encrypt][inproc]")
{
    encrypted_bus bus{std::byte{0x42}, std::byte{0x42}};

    REQUIRE(holds_record<record_srv>(bus.querier.results()));
}

TEST_CASE("An encrypted in-process querier with a different key finds nothing",
          "[encrypt][inproc][wrong_key]")
{
    encrypted_bus bus{std::byte{0x42}, std::byte{0x43}};

    REQUIRE(bus.querier.results().empty());
}

TEST_CASE("An in-process socket built from plain socket options joins the bus like a default one",
          "[encrypt][inproc]")
{
    inproc_harness h;
    inproc::inproc_socket<test_clock> plain_built{h.executor, socket_options{}};
    inproc::inproc_socket<test_clock> default_built{h.executor};
    std::error_code ec;
    inproc::inproc_socket<test_clock> checked_built{h.executor, socket_options{}, ec};

    REQUIRE_FALSE(ec);
    REQUIRE_FALSE(plain_built.options().port_override.has_value());
    REQUIRE(plain_built.assigned_endpoint().port == default_built.assigned_endpoint().port);
    REQUIRE(plain_built.assigned_endpoint().address != checked_built.assigned_endpoint().address);
}
