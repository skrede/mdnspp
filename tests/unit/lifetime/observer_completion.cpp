#include "observer/helpers.h"

#include <catch2/catch_test_macros.hpp>

#include <memory>
#include <cstdint>
#include <system_error>

using namespace mdnspp;
using namespace mdnspp::testing;

namespace {

using test_observer = basic_observer<mock_policy>;

template <typename Options>
concept has_error_hook = requires(Options options) { options.on_error; };

struct counted_outcome
{
    counted_outcome()
        : calls{0}
        , ec{}
    {
    }

    observer_completion_handler handler()
    {
        return [this](std::error_code result)
        {
            ++calls;
            ec = result;
        };
    }

    int32_t calls;
    std::error_code ec;
};

struct observer_rig
{
    observer_rig()
        : ex{}
        , records{0}
        , obs{std::make_unique<test_observer>(ex, options())}
    {
    }

    void fail(std::errc code) { obs->socket().inject_error(std::make_error_code(code)); }

    mock_executor ex;
    uint32_t records;
    std::unique_ptr<test_observer> obs;

private:
    observer_options options()
    {
        return {.on_record = [this](const endpoint &, const mdns_record_variant &) { ++records; }};
    }
};

}

TEST_CASE("destroying an observer posts its pending completion with operation_canceled", "[lifetime][observer]")
{
    observer_rig rig;
    counted_outcome first;
    REQUIRE(rig.obs->async_observe(first.handler()));

    rig.obs.reset();
    CHECK(first.calls == 0);

    rig.ex.drain_posted();
    CHECK(first.calls == 1);
    CHECK(first.ec == std::errc::operation_canceled);
}

TEST_CASE("a rejected second observe still completes after the observer is destroyed", "[lifetime][observer]")
{
    observer_rig rig;
    counted_outcome first;
    counted_outcome second;
    CHECK(rig.obs->async_observe(first.handler()));
    CHECK_FALSE(rig.obs->async_observe(second.handler()));

    rig.obs.reset();
    rig.ex.drain_posted();

    CHECK(second.calls == 1);
    CHECK(second.ec == std::errc::operation_in_progress);
    CHECK(first.calls == 1);
    CHECK(first.ec == std::errc::operation_canceled);
}

TEST_CASE("an observe after stop is rejected and completes after destruction", "[lifetime][observer]")
{
    observer_rig rig;
    counted_outcome after_stop;
    rig.obs->stop();
    CHECK_FALSE(rig.obs->async_observe(after_stop.handler()));

    rig.obs.reset();
    rig.ex.drain_posted();

    CHECK(after_stop.calls == 1);
    CHECK(after_stop.ec == std::errc::invalid_argument);
}

TEST_CASE("observer_options carries no error hook", "[lifetime][observer]")
{
    STATIC_REQUIRE_FALSE(has_error_hook<observer_options>);
}

TEST_CASE("a fatal receive error completes the observe once with the error", "[lifetime][observer][fatal]")
{
    observer_rig rig;
    counted_outcome done;
    REQUIRE(rig.obs->async_observe(done.handler()));
    rig.fail(std::errc::bad_file_descriptor);
    rig.ex.drain_posted();

    CHECK(done.calls == 1);
    CHECK(done.ec == std::errc::bad_file_descriptor);
    CHECK_FALSE(rig.obs->socket().has_pending_receive());
}

TEST_CASE("stop and a fatal receive error complete the observe once, first one wins", "[lifetime][observer][fatal]")
{
    observer_rig rig;
    counted_outcome done;
    REQUIRE(rig.obs->async_observe(done.handler()));
    SECTION("stop first")
    {
        rig.obs->stop();
        rig.fail(std::errc::bad_file_descriptor);
        rig.ex.drain_posted();
        CHECK(done.ec == std::errc::operation_canceled);
    }
    SECTION("fatal error first")
    {
        rig.fail(std::errc::bad_file_descriptor);
        rig.obs->stop();
        rig.ex.drain_posted();
        CHECK(done.ec == std::errc::bad_file_descriptor);
    }
    CHECK(done.calls == 1);
}

TEST_CASE("a fatal receive error without a handler stops the observer and invokes nothing",
          "[lifetime][observer][fatal]")
{
    observer_rig rig;
    REQUIRE(rig.obs->async_observe());
    rig.fail(std::errc::bad_file_descriptor);
    rig.ex.drain_posted();
    rig.obs->socket().inject_receive(endpoint{}, make_a_response("myhost.local.", 192, 168, 1, 1));
    rig.ex.drain_posted();

    CHECK(rig.records == 0);
    CHECK(rig.obs->socket().queue_empty());
}
