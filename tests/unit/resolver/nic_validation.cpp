#include "nic_group/fixture.h"

#include "mdnspp/mdns_error.h"
#include "mdnspp/observer_options.h"

#include "mdnspp/detail/nic_group_watches.h"

#include <catch2/catch_test_macros.hpp>

#include <mutex>
#include <string>
#include <vector>
#include <system_error>

using namespace mdnspp;

namespace {

using dynamic_group = basic_dynamic_nic_group<inproc_test_policy>;

template <typename Call>
void require_invalid_name(Call call)
{
    try
    {
        call();
        FAIL("expected std::system_error");
    }
    catch(const std::system_error &e)
    {
        REQUIRE(e.code() == mdns_error::invalid_name);
    }
}

struct no_slots
{
    template <typename Call>
    void for_each_monitor(Call)
    {}
};

std::vector<std::string> rejected_names()
{
    return {"", ".", "a..b", std::string(64, 'a') + "._tcp.local"};
}

}

TEST_CASE("a group rejects an invalid watch name in both forms", "[resolver_nic_validation]")
{
    group_fixture f;
    monitor_group grp{f.executor, f.make_grp_opts(), one_monitor()};

    for(const auto &name : rejected_names())
    {
        std::error_code ec;
        grp.watch(name, ec);
        CHECK(ec == mdns_error::invalid_name);
        grp.unwatch(name, ec);
        CHECK(ec == mdns_error::invalid_name);
        require_invalid_name([&] { grp.watch(name); });
        require_invalid_name([&] { grp.unwatch(name); });
    }
}

TEST_CASE("a rejected group name is never stored and a valid watch still resolves", "[resolver_nic_validation]")
{
    group_fixture f;
    found_list found;
    monitor_group grp{f.executor, f.recording_grp_opts(found), one_monitor()};
    std::error_code ec;

    grp.watch("a..b", ec);
    REQUIRE(ec == mdns_error::invalid_name);
    REQUIRE_NOTHROW(grp.start());
    f.executor.drain();
    grp.watch("_test._tcp.local.", ec);
    f.executor.drain();
    announced_service svc{f};

    CHECK_FALSE(ec);
    CHECK(found.size() == 2);
    grp.stop();
}

TEST_CASE("an unwatch in another spelling removes the type from monitors built later", "[resolver_nic_validation]")
{
    group_fixture f;
    found_list found;
    monitor_group grp{f.executor, f.recording_grp_opts(found), one_monitor()};

    grp.watch("_test._tcp.local");
    grp.unwatch("_TEST._tcp.local.");
    grp.start();
    f.executor.drain();
    announced_service svc{f};

    CHECK(found.empty());
    grp.stop();
}

TEST_CASE("two spellings of one type are one replayed watch", "[resolver_nic_validation]")
{
    mdnspp::detail::nic_group_watches watches;
    no_slots slots;
    std::mutex mutex;

    CHECK_FALSE(watches.add("_test._tcp.local", slots, mutex));
    CHECK_FALSE(watches.add("_TEST._tcp.local.", slots, mutex));

    CHECK(watches.names().size() == 1);
}

TEST_CASE("a valid group watch clears the error code", "[resolver_nic_validation]")
{
    group_fixture f;
    monitor_group grp{f.executor, f.make_grp_opts(), one_monitor()};
    std::error_code ec = std::make_error_code(std::errc::io_error);

    grp.watch("_test._tcp.local.", ec);
    CHECK_FALSE(ec);
    ec = std::make_error_code(std::errc::io_error);
    grp.unwatch("_test._tcp.local.", ec);
    CHECK_FALSE(ec);
}

TEST_CASE("a dynamic group rejects an invalid name before and after start", "[resolver_nic_validation]")
{
    group_fixture f;
    dynamic_group grp{f.executor, f.make_grp_opts()};
    std::error_code ec;

    grp.watch("", ec);
    CHECK(ec == mdns_error::invalid_name);
    require_invalid_name([&] { grp.unwatch("."); });

    grp.monitor(one_monitor());
    grp.start();
    grp.watch("", ec);
    CHECK(ec == mdns_error::invalid_name);
    require_invalid_name([&] { grp.watch("a..b"); });
    grp.watch("_test._tcp.local.", ec);
    CHECK_FALSE(ec);
    grp.stop();
}
