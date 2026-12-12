#include "tc_helpers.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <string>
#include <cstdint>
#include <optional>
#include <string_view>

using namespace mdnspp;

using mdnspp::test_support::tc_question;
using mdnspp::test_support::build_tc_packet;

namespace {

const char *const renamed_instance = "Renamed._http._tcp.local.";

service_options state_options(tc_calls &calls, bool rename)
{
    auto opts = recording_tc_callbacks(calls);
    opts.on_conflict = [rename](const conflict_info &) -> std::optional<std::string>
    {
        if(rename)
            return std::string{renamed_instance};
        return std::nullopt;
    };
    return opts;
}

struct state_server
{
    state_server(tc_calls &recorder, bool rename)
        : f{make_test_info(), state_options(recorder, rename), fixed_tc_wait()}
    {
        f.go_live();
        f.clear_sent();
    }

    void ask(std::string_view name, dns_type type)
    {
        f.inject(tc_sender(), build_tc_packet(asks({tc_question{name, type, false}})));
    }

    void conflict()
    {
        f.inject(endpoint{"192.168.1.99", 5353}, make_conflict_response(test_info_on_port(9999)));
    }

    void expire()
    {
        f.server.tc_timer().fire();
        if(f.server.delay_timer().has_pending())
            f.server.delay_timer().fire();
    }

    void live_again()
    {
        advance_to_live(f.server);
        f.clear_sent();
    }

    server_fixture f;
};

service_info renamed_info()
{
    service_info info = make_test_info();
    info.service_name = renamed_instance;
    return info;
}

}

TEST_CASE("a live conflict that renames discards the pending sequence", "[service_server][tc][state]")
{
    tc_calls calls;
    state_server s{calls, true};
    s.ask("_http._tcp.local.", dns_type::ptr);
    REQUIRE(s.f.server.tc_timer().has_pending());

    s.conflict();
    CHECK_FALSE(s.f.server.tc_timer().has_pending());

    s.live_again();
    s.expire();
    CHECK(calls.queries.empty());
    CHECK(calls.continuations.empty());
    CHECK(s.f.sent().empty());
}

TEST_CASE("a service rename discards the pending sequence", "[service_server][tc][state]")
{
    tc_calls calls;
    state_server s{calls, true};
    s.ask("_http._tcp.local.", dns_type::ptr);
    REQUIRE(s.f.server.tc_timer().has_pending());

    s.f.update(renamed_info());
    CHECK_FALSE(s.f.server.tc_timer().has_pending());

    s.live_again();
    s.expire();
    CHECK(calls.queries.empty());
    CHECK(calls.continuations.empty());
    CHECK(s.f.sent().empty());
}

TEST_CASE("a live conflict without a replacement name answers nothing", "[service_server][tc][state]")
{
    tc_calls calls;
    state_server s{calls, false};
    s.ask("_http._tcp.local.", dns_type::ptr);

    s.conflict();
    CHECK_FALSE(s.f.server.tc_timer().has_pending());

    s.expire();
    CHECK(calls.queries.empty());
    CHECK(calls.continuations.empty());
    CHECK(s.f.sent().empty());
}

TEST_CASE("stop answers no pending sequence", "[service_server][tc][state]")
{
    tc_calls calls;
    state_server s{calls, true};
    s.ask("_http._tcp.local.", dns_type::ptr);

    s.f.stop();
    const std::size_t after_stop = s.f.sent().size();
    s.expire();

    CHECK_FALSE(s.f.server.tc_timer().has_pending());
    CHECK(s.f.sent().size() == after_stop);
    CHECK(calls.queries.empty());
    CHECK(calls.continuations.empty());
}

TEST_CASE("destruction with a pending sequence answers nothing", "[service_server][tc][state]")
{
    tc_calls calls;
    {
        state_server s{calls, true};
        s.ask("_http._tcp.local.", dns_type::ptr);
        REQUIRE(s.f.server.tc_timer().has_pending());
    }

    CHECK(calls.queries.empty());
    CHECK(calls.continuations.empty());
}

TEST_CASE("a non-rename update keeps the pending sequence and answers from the updated info",
          "[service_server][tc][state]")
{
    tc_calls calls;
    state_server s{calls, true};
    s.ask("MyService._http._tcp.local.", dns_type::srv);

    s.f.update(test_info_on_port(9090));
    CHECK(s.f.server.tc_timer().has_pending());

    s.f.clear_sent();
    mdnspp::testing::test_clock::advance(std::chrono::seconds{1});
    s.expire();
    CHECK(calls.queries.size() == 1);
    REQUIRE_FALSE(s.f.sent().empty());
    CHECK(contains_record_where<record_srv>(s.f.sent().back().data, [](const record_srv &srv)
    {
        return srv.port == 9090;
    }));
}
