#include "browse_follow_up.h"

#include "mdnspp/records.h"
#include "mdnspp/endpoint.h"
#include "mdnspp/query_options.h"
#include "mdnspp/socket_options.h"
#include "mdnspp/resolved_service.h"

#include "mdnspp/testing/test_clock.h"
#include "mdnspp/testing/mock_socket.h"
#include "mdnspp/testing/mock_executor.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <memory>
#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <string_view>
#include <system_error>

namespace {

using namespace mdnspp::test_support;
using namespace browse_support;

enum class destroyer
{
    on_record,
    on_error,
};

struct send_failure
{
    send_failure() { mdnspp::testing::mock_socket::set_fail_on_send(true); }

    ~send_failure() { mdnspp::testing::mock_socket::set_fail_on_send(false); }
};

struct destroy_rig
{
    explicit destroy_rig(destroyer who)
        : clock_scope{}
        , ex{}
        , records{0}
        , errors{0}
        , completions{0}
        , ec{}
        , context{}
        , services{}
        , sd{std::make_unique<test_discovery>(ex, options(who), mdnspp::socket_options{}, pinned_delay())}
    {
    }

    void discover()
    {
        sd->async_discover(http, [this](std::error_code code, std::vector<mdnspp::mdns_record_variant>)
        {
            complete(code);
        });
    }

    void browse()
    {
        sd->async_browse(http, [this](std::error_code code, std::vector<mdnspp::resolved_service> found)
        {
            services = std::move(found);
            complete(code);
        });
    }

    void deliver(std::vector<std::byte> packet)
    {
        auto queued = sd->socket().receive_completion(sd->socket().default_metadata(), std::move(packet));
        REQUIRE(queued);
        queued();
    }

    void expect_canceled()
    {
        ex.drain_posted();
        CHECK_FALSE(sd);
        CHECK(completions == 1);
        CHECK(ec == std::make_error_code(std::errc::operation_canceled));
    }

    mdnspp::testing::scoped_test_clock clock_scope;
    mdnspp::testing::mock_executor ex;
    int32_t records;
    int32_t errors;
    int32_t completions;
    std::error_code ec;
    std::string context;
    std::vector<mdnspp::resolved_service> services;
    std::unique_ptr<test_discovery> sd;

private:
    mdnspp::query_options options(destroyer who)
    {
        mdnspp::query_options opts;
        if(who == destroyer::on_record)
            opts.on_record = [this](const mdnspp::endpoint &, const mdnspp::mdns_record_variant &)
            {
                ++records;
                sd.reset();
            };
        else
            opts.on_error = [this](std::error_code, std::string_view where)
            {
                ++errors;
                context = where;
                sd.reset();
            };
        return opts;
    }

    void complete(std::error_code code)
    {
        ++completions;
        ec = code;
    }
};

std::vector<std::byte> instance_response()
{
    return response_packet({ptr_record(http, instance, 4500), srv_record(instance, host, 8080, 4500),
                            a_record(host, "192.0.2.5", 4500)});
}

void check_whole_packet_service(const std::vector<mdnspp::resolved_service> &services)
{
    REQUIRE(services.size() == 1);
    CHECK(services[0].instance_name == instance);
    CHECK(services[0].hostname == host);
    CHECK(services[0].port == 8080);
    CHECK(services[0].ipv4_addresses == std::vector<std::string>{"192.0.2.5"});
    CHECK(services[0].ipv6_addresses.empty());
    CHECK(services[0].txt_entries.empty());
}

}

TEST_CASE("an on_record that destroys a discovery reports no further record of the packet",
          "[resolver_callback_destroy]")
{
    destroy_rig rig{destroyer::on_record};
    rig.discover();

    rig.deliver(instance_response());

    CHECK(rig.records == 1);
    rig.expect_canceled();
}

TEST_CASE("an on_record that destroys a browse reports no further record yet completes with the services of the whole packet",
          "[resolver_callback_destroy]")
{
    destroy_rig rig{destroyer::on_record};
    rig.browse();

    rig.deliver(instance_response());

    CHECK(rig.records == 1);
    rig.expect_canceled();
    check_whole_packet_service(rig.services);
}

TEST_CASE("an on_error that destroys a browse ends its failed follow-up send", "[resolver_callback_destroy]")
{
    destroy_rig rig{destroyer::on_error};
    rig.browse();
    rig.sd->socket().inject_receive(rig.sd->socket().default_metadata(), ptr_only());
    rig.ex.drain_posted();
    test_clock::advance(std::chrono::milliseconds{50});
    auto queued = rig.sd->follow_up_timer_for_test().expire();
    REQUIRE(queued);
    send_failure failing;
    queued();

    CHECK(rig.errors == 1);
    CHECK(rig.context == "follow-up send");
    rig.expect_canceled();
}
