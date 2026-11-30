#include "monitor/fixture.h"

#include "support/wire_bytes.h"
#include "support/response_packets.h"

#include "mdnspp/parse.h"
#include "mdnspp/records.h"

#include "mdnspp/detail/dns_frame.h"
#include "mdnspp/detail/dns_record_encode.h"

#include <catch2/catch_test_macros.hpp>

#include <span>
#include <chrono>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <variant>
#include <optional>

namespace {

using namespace mdnspp::test_support;

const char *const instance = "Svc._http._tcp.local";

std::vector<std::byte> txt_buffer(const std::vector<std::byte> &rdata)
{
    auto buffer = bytes({0x04, 'h', 'o', 's', 't', 0x00});
    buffer.insert(buffer.end(), rdata.begin(), rdata.end());
    return buffer;
}

mdnspp::record_metadata txt_meta(std::size_t length)
{
    mdnspp::record_metadata meta;
    meta.rtype = mdnspp::dns_type::txt;
    meta.record_offset = 6;
    meta.record_length = length;
    return meta;
}

std::vector<std::byte> last_string_overruns() { return bytes({0x03, 'a', '=', '1', 0x09, 'b', '=', '2'}); }

std::vector<std::byte> first_string_overruns() { return bytes({0x09, 'a', '=', '1', 0x03, 'b', '=', '2'}); }

void append_record(std::vector<std::byte> &packet, const char *owner, mdnspp::dns_type type,
                   const std::vector<std::byte> &rdata)
{
    mdnspp::detail::append_dns_rr(packet, *mdnspp::detail::encode_dns_name(mdnspp::dns_name{owner}), type, 4500, rdata);
}

std::vector<std::byte> response_with_bad_txt()
{
    std::vector<std::byte> packet;
    for(uint16_t field : {uint16_t{0}, uint16_t{0x8400}, uint16_t{0}, uint16_t{4}, uint16_t{0}, uint16_t{0}})
        mdnspp::detail::push_u16_be(packet, field);
    append_record(packet, "_http._tcp.local", mdnspp::dns_type::ptr, record_rdata(ptr_record("", instance, 1)));
    append_record(packet, instance, mdnspp::dns_type::srv, record_rdata(srv_record(instance, "host.local", 80, 1)));
    append_record(packet, instance, mdnspp::dns_type::txt, last_string_overruns());
    append_record(packet, "host.local", mdnspp::dns_type::a, record_rdata(a_record("host.local", "192.0.2.10", 1)));
    return packet;
}

}

TEST_CASE("a TXT string that runs past the record data is a parse error", "[resolver_txt_overrun]")
{
    auto last = txt_buffer(last_string_overruns());
    auto first = txt_buffer(first_string_overruns());

    for(const auto &buffer : {last, first})
    {
        auto meta = txt_meta(buffer.size() - 6);
        auto direct = mdnspp::parse::txt(std::span<const std::byte>(buffer), meta);
        auto dispatched = mdnspp::parse::record(std::span<const std::byte>(buffer), meta);

        REQUIRE_FALSE(direct.has_value());
        CHECK(direct.error() == mdnspp::mdns_error::parse_error);
        REQUIRE_FALSE(dispatched.has_value());
        CHECK(dispatched.error() == mdnspp::mdns_error::parse_error);
    }
}

TEST_CASE("a response with an overrunning TXT record still delivers its other records", "[resolver_txt_overrun]")
{
    auto packet = response_with_bad_txt();
    std::vector<mdnspp::dns_type> delivered;

    mdnspp::detail::walk_dns_frame(std::span<const std::byte>(packet), default_sender(),
        [&delivered](mdnspp::mdns_record_variant record)
        {
            delivered.push_back(std::visit([](const auto &r) { return r.rtype; }, record));
        });

    CHECK(delivered == std::vector<mdnspp::dns_type>{mdnspp::dns_type::ptr, mdnspp::dns_type::srv,
                                                      mdnspp::dns_type::a});
}

TEST_CASE("a monitor resolves an instance whose TXT record overruns, with no TXT entries", "[resolver_txt_overrun]")
{
    int32_t found = 0;
    auto opts = mode_options(mdnspp::monitor_mode::observe);
    opts.on_found = [&found](const mdnspp::resolved_service &) { ++found; };
    monitor_fixture f{std::move(opts), no_refresh_options()};
    f.watch_and_start({"_http._tcp.local"});

    f.inject(response_with_bad_txt());
    f.run_scheduler_for(std::chrono::seconds{2});

    CHECK(found == 1);
    REQUIRE(f.mon.services().size() == 1);
    CHECK(f.mon.services()[0].ipv4_addresses == std::vector<std::string>{"192.0.2.10"});
    CHECK(f.mon.services()[0].txt_entries.empty());
}

TEST_CASE("a key without '=' and a key with an empty value round-trip through the encoder and parser",
          "[resolver_txt_overrun]")
{
    std::vector<mdnspp::service_txt> entries{{"flag", std::nullopt}, {"empty", std::string{}}};
    auto buffer = txt_buffer(mdnspp::detail::encode_txt_records(entries));

    auto parsed = mdnspp::parse::txt(std::span<const std::byte>(buffer), txt_meta(buffer.size() - 6));

    REQUIRE(parsed.has_value());
    CHECK(std::get<mdnspp::record_txt>(*parsed).entries == entries);
}

TEST_CASE("strings starting with '=' and zero-length strings are ignored", "[resolver_txt_overrun]")
{
    auto buffer = txt_buffer(bytes({0x04, '=', 'a', 'b', 'c', 0x00, 0x03, 'k', '=', 'v'}));

    auto parsed = mdnspp::parse::txt(std::span<const std::byte>(buffer), txt_meta(buffer.size() - 6));

    REQUIRE(parsed.has_value());
    CHECK(std::get<mdnspp::record_txt>(*parsed).entries == std::vector<mdnspp::service_txt>{{"k", "v"}});
}

TEST_CASE("a zero-length RDATA parses to no entries", "[resolver_txt_overrun]")
{
    auto buffer = txt_buffer({});

    auto parsed = mdnspp::parse::txt(std::span<const std::byte>(buffer), txt_meta(0));

    REQUIRE(parsed.has_value());
    CHECK(std::get<mdnspp::record_txt>(*parsed).entries.empty());
}
