#include "destroy_helpers.h"
#include "reconfirm_helpers.h"

#include "mdnspp/testing/mock_socket.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <string_view>
#include <system_error>

using namespace mdnspp::test_support;

namespace {

using mdnspp::testing::mock_socket;

constexpr const char *http = "_http._tcp.local";
constexpr const char *ipp = "_ipp._tcp.local";

struct failing_sends
{
    failing_sends() { mock_socket::set_fail_on_send(true); }
    ~failing_sends() { mock_socket::set_fail_on_send(false); }
};

mdnspp::monitor_options destroying_on_error(destroyable_monitor &owner, std::vector<std::string> &contexts,
                                            mdnspp::monitor_mode mode)
{
    mdnspp::monitor_options opts = mode_options(mode);
    opts.on_error = [&owner, &contexts](std::error_code, std::string_view context)
    {
        contexts.emplace_back(context);
        owner.mon.reset();
    };
    return opts;
}

mdnspp::mdns_options split_options()
{
    mdnspp::mdns_options opts = no_refresh_options();
    opts.max_query_payload = 200;
    opts.tc_continuation_delay = milliseconds{20};
    return opts;
}

std::vector<std::byte> complete_instance(const char *service_type, const char *label, const char *host,
                                         uint32_t srv_ttl)
{
    const std::string name = std::string{label} + "." + service_type;
    return response_packet({ptr_record(service_type, name, 4500), srv_record(name, host, 8080, srv_ttl),
                            txt_record(name, {}, 4500), a_record(host, "192.0.2.10", 4500)});
}

void fill_known_answers(destroyable_monitor &h)
{
    for(int32_t i = 0; i < 10; ++i)
    {
        const std::string label = "Service" + std::to_string(i);
        h.inject(make_ptr_packet("_a._tcp.local", label + "._a._tcp.local", "hosta.local", "10.0.0.1"));
    }
}

}

TEST_CASE("a failed ptr query whose on_error destroys the monitor ends the tick", "[monitor][destroy][error]")
{
    std::vector<std::string> contexts;
    destroyable_monitor h;
    h.create(destroying_on_error(h, contexts, mdnspp::monitor_mode::discover));
    h.watch(http);
    h.watch(ipp);
    h.start();
    const failing_sends fail;

    h.tick_after(seconds{1});

    CHECK(contexts == std::vector<std::string>{"query send"});
    CHECK(!h.mon);
}

TEST_CASE("a failed instance query whose on_error destroys the monitor returns without adopting",
          "[monitor][destroy][error]")
{
    std::vector<std::string> contexts;
    destroyable_monitor h;
    h.create(destroying_on_error(h, contexts, mdnspp::monitor_mode::observe));
    h.start();
    const failing_sends fail;

    h.mon->query_service_instance("Alpha._http._tcp.local");
    h.ex.drain_posted();

    CHECK(contexts == std::vector<std::string>{"query send"});
    CHECK(!h.mon);
}

TEST_CASE("a failed follow-up send whose on_error destroys the monitor ends the sweep", "[monitor][destroy][error]")
{
    std::vector<std::string> contexts;
    destroyable_monitor h;
    h.create(destroying_on_error(h, contexts, mdnspp::monitor_mode::discover), long_interval_options());
    h.watch(http);
    h.start();
    h.tick_for(seconds{1});
    h.inject(response_packet({ptr_record(http, instance_of("Alpha"), 4500)}));
    const failing_sends fail;

    h.tick_after(seconds{1});

    CHECK(contexts == std::vector<std::string>{"query send"});
    CHECK(!h.mon);
}

TEST_CASE("a failed reconfirm send whose on_error destroys the monitor ends the sweep", "[monitor][destroy][error]")
{
    std::vector<std::string> contexts;
    destroyable_monitor h;
    h.create(destroying_on_error(h, contexts, mdnspp::monitor_mode::ttl_refresh), long_interval_options());
    h.watch(http);
    h.watch(ipp);
    h.start();
    h.tick_for(seconds{1});
    h.inject(complete_instance(http, "Alpha", "alpha.local", 3));
    h.inject(complete_instance(ipp, "Beta", "beta.local", 3));
    h.tick_for(seconds{1});
    const failing_sends fail;

    h.tick_for(seconds{30});

    CHECK(contexts == std::vector<std::string>{"query send"});
    CHECK(!h.mon);
}

TEST_CASE("a failed continuation send whose on_error destroys the monitor ends the chain",
          "[monitor][destroy][error]")
{
    std::vector<std::string> contexts;
    destroyable_monitor h;
    h.create(destroying_on_error(h, contexts, mdnspp::monitor_mode::observe), split_options());
    h.watch("_a._tcp.local");
    h.start();
    fill_known_answers(h);
    h.mon->query_service_type("_a._tcp.local");
    h.ex.drain_posted();
    REQUIRE(h.mon->tc_chain_count_for_test() == 1);
    const failing_sends fail;

    h.mon->fire_tc_chains_for_test();

    CHECK(contexts == std::vector<std::string>{"query send"});
    CHECK(!h.mon);
}

TEST_CASE("a fatal receive error whose completion destroys the monitor returns cleanly", "[monitor][destroy][error]")
{
    std::vector<std::string> contexts;
    std::error_code done;
    destroyable_monitor h;
    h.create(destroying_on_error(h, contexts, mdnspp::monitor_mode::observe));
    h.watch(http);
    h.mon->async_start([&h, &done](std::error_code ec)
    {
        done = ec;
        h.mon.reset();
    });
    h.ex.drain_posted();

    h.mon->socket().inject_error(std::make_error_code(std::errc::operation_canceled));
    h.ex.drain_posted();

    CHECK(done == std::errc::operation_canceled);
    CHECK(contexts.empty());
    CHECK(!h.mon);
}
