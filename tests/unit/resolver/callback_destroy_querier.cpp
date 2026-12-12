#include "querier/helpers.h"

#include "support/response_packets.h"

#include "mdnspp/records.h"
#include "mdnspp/endpoint.h"
#include "mdnspp/basic_querier.h"
#include "mdnspp/query_options.h"

#include "mdnspp/testing/mock_policy.h"
#include "mdnspp/testing/mock_socket.h"
#include "mdnspp/testing/mock_executor.h"

#include <catch2/catch_test_macros.hpp>

#include <memory>
#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <string_view>
#include <system_error>

using namespace mdnspp;
using namespace std::chrono_literals;

namespace {

using namespace mdnspp::test_support;

using test_querier = mdnspp::basic_querier<mdnspp::testing::mock_policy>;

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

struct querier_destroy_rig
{
    explicit querier_destroy_rig(destroyer who)
        : ex{}
        , records{0}
        , errors{0}
        , completions{0}
        , ec{}
        , context{}
        , q{std::make_unique<test_querier>(ex, options(who))}
    {
    }

    void query()
    {
        q->async_query("myhost.local.", mdnspp::dns_type::a,
                       [this](std::error_code code, std::vector<mdnspp::mdns_record_variant>)
                       {
                           ++completions;
                           ec = code;
                       });
    }

    void expect_canceled()
    {
        ex.drain_posted();
        CHECK_FALSE(q);
        CHECK(completions == 1);
        CHECK(ec == std::make_error_code(std::errc::operation_canceled));
    }

    mdnspp::testing::mock_executor ex;
    int32_t records;
    int32_t errors;
    int32_t completions;
    std::error_code ec;
    std::string context;
    std::unique_ptr<test_querier> q;

private:
    mdnspp::query_options options(destroyer who)
    {
        mdnspp::query_options opts{.silence_timeout = 500ms};
        if(who == destroyer::on_record)
            opts.on_record = [this](const mdnspp::endpoint &, const mdnspp::mdns_record_variant &)
            {
                ++records;
                q.reset();
            };
        else
            opts.on_error = [this](std::error_code, std::string_view where)
            {
                ++errors;
                context = where;
                q.reset();
            };
        return opts;
    }
};

std::vector<std::byte> three_addresses()
{
    return response_packet({a_record("myhost.local", "192.0.2.1", 120), a_record("myhost.local", "192.0.2.2", 120),
                            a_record("myhost.local", "192.0.2.3", 120)});
}

}

TEST_CASE("an on_record that destroys a querier reports no further record of the packet",
          "[resolver_callback_destroy]")
{
    querier_destroy_rig rig{destroyer::on_record};
    rig.query();
    auto &socket = rig.q->socket();
    auto queued = socket.receive_completion(socket.default_metadata(), three_addresses());
    REQUIRE(queued);

    queued();

    CHECK(rig.records == 1);
    rig.expect_canceled();
}

TEST_CASE("an on_error that destroys a querier ends its failed delayed query send", "[resolver_callback_destroy]")
{
    querier_destroy_rig rig{destroyer::on_error};
    rig.query();
    auto queued = rig.q->delay_timer().expire();
    REQUIRE(queued);

    send_failure failing;
    queued();

    CHECK(rig.errors == 1);
    CHECK(rig.context == "query send");
    rig.expect_canceled();
}
