#include "mdnspp/dns_name.h"
#include "mdnspp/conflict_rename.h"

#include "mdnspp/detail/dns_name_text.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>
#include <cstddef>
#include <optional>
#include <algorithm>
#include <string_view>

using mdnspp::conflict_info;
using mdnspp::conflict_owner;
using mdnspp::conflict_type;
using mdnspp::rename_on_conflict;

namespace {

struct rename_row
{
    conflict_owner owner;
    std::string name;
    std::string expected;
};

std::optional<std::string> renamed(conflict_owner owner, std::string_view name)
{
    return rename_on_conflict(conflict_info{name, owner, 0, conflict_type::name_conflict});
}

std::string first_label(const std::string &name)
{
    return mdnspp::detail::parse_presentation_labels(name)->front();
}

void check_parses(const std::string &name)
{
    auto parsed = mdnspp::dns_name::parse(name);
    REQUIRE(parsed.has_value());
    CHECK_FALSE(parsed->empty());
}

std::string overlong(std::string_view first, std::size_t others)
{
    std::string name{first};
    for(std::size_t used = 0; used < others; used += 63)
        name += "." + std::string(std::min<std::size_t>(62, others - used - 1), 'b');
    return name + ".";
}

}

TEST_CASE("the stock rename follows the numbering of both owners", "[conflict_rename]")
{
    const conflict_owner instance = conflict_owner::service_instance;
    const conflict_owner host = conflict_owner::hostname;
    const std::vector<rename_row> rows{
        {instance, "MyService._http._tcp.local.", "MyService (2)._http._tcp.local."},
        {instance, "MyService (2)._http._tcp.local.", "MyService (3)._http._tcp.local."},
        {instance, "MyService (9)._http._tcp.local.", "MyService (10)._http._tcp.local."},
        {instance, "MyService-2._http._tcp.local.", "MyService-2 (2)._http._tcp.local."},
        {instance, "Dr\\. Smith._http._tcp.local.", "Dr\\. Smith (2)._http._tcp.local."},
        {instance, "MyService (99999999999)._http._tcp.local.", "MyService (99999999999) (2)._http._tcp.local."},
        {host, "myhost.local.", "myhost-2.local."},
        {host, "myhost-2.local.", "myhost-3.local."},
        {host, "my-host.local.", "my-host-2.local."},
        {host, "host2.local.", "host2-2.local."},
    };
    for(const auto &row : rows)
    {
        CAPTURE(row.name);
        CHECK(renamed(row.owner, row.name) == row.expected);
        check_parses(*renamed(row.owner, row.name));
    }
}

TEST_CASE("the stock rename keeps the first label within 63 bytes", "[conflict_rename]")
{
    const std::string plain(63, 'a');
    const std::string numbered = std::string(59, 'a') + " (9)";

    CHECK(first_label(*renamed(conflict_owner::service_instance, plain + "._http._tcp.local.")) ==
          std::string(59, 'a') + " (2)");
    CHECK(first_label(*renamed(conflict_owner::service_instance, numbered + "._http._tcp.local.")) ==
          std::string(58, 'a') + " (10)");
    CHECK(first_label(*renamed(conflict_owner::hostname, plain + ".local.")) == std::string(61, 'a') + "-2");
}

TEST_CASE("the stock rename never splits a UTF-8 sequence", "[conflict_rename]")
{
    const std::string two_byte = std::string(58, 'a') + "\xC3\xA9" + "aaa";
    const std::string three_byte = std::string(57, 'a') + "\xE2\x82\xAC" + "aaa";

    const auto first = renamed(conflict_owner::service_instance, two_byte + "._http._tcp.local.");
    const auto second = renamed(conflict_owner::service_instance, three_byte + "._http._tcp.local.");

    CHECK(first_label(*first) == std::string(58, 'a') + " (2)");
    CHECK(first_label(*second) == std::string(57, 'a') + " (2)");
    check_parses(*first);
    check_parses(*second);
}

TEST_CASE("the stock rename always returns a name that parses", "[conflict_rename]")
{
    const auto room = renamed(conflict_owner::service_instance, overlong("x", 248));
    const auto none = renamed(conflict_owner::service_instance, overlong("x", 250));

    REQUIRE(room.has_value());
    check_parses(*room);
    CHECK_FALSE(none.has_value());
}

TEST_CASE("the stock rename declines a name it cannot split", "[conflict_rename]")
{
    CHECK_FALSE(renamed(conflict_owner::service_instance, "").has_value());
    CHECK_FALSE(renamed(conflict_owner::service_instance, ".").has_value());
    CHECK_FALSE(renamed(conflict_owner::hostname, "a..b.local.").has_value());
}
