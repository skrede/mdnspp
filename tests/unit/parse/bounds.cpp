#include "helpers.h"

#include "mdnspp/detail/parse_txt.h"

#include <array>
#include <limits>

using namespace mdnspp;

namespace {

using parse_fn = expected<mdns_record_variant, mdns_error> (*)(std::span<const std::byte>, const record_metadata &);

constexpr std::size_t max = std::numeric_limits<std::size_t>::max();

std::array<std::size_t, 6> offsets(std::size_t size)
{
    return {0, 1, size, size + 1, max, max - 3};
}

std::array<std::size_t, 6> lengths(std::size_t size)
{
    return {0, 1, 4, 16, max, max - size};
}

void require_bounded(parse_fn parse, dns_type type)
{
    const std::vector<std::byte> buf(32, std::byte{0});
    const std::size_t size = buf.size();
    for(std::size_t offset : offsets(size))
        for(std::size_t length : lengths(size))
        {
            auto result = parse(std::span<const std::byte>(buf), record_meta(type, offset, length));
            const bool fits = offset <= size && length <= size - offset;
            if(!fits || !result)
                REQUIRE(result.error() == mdns_error::parse_error);
        }
}

}

TEST_CASE("parse::a and parse::aaaa hold for any record metadata", "[parse][bounds]")
{
    require_bounded(parse::a, dns_type::a);
    require_bounded(parse::aaaa, dns_type::aaaa);
}

TEST_CASE("parse::ptr and parse::srv hold for any record metadata", "[parse][bounds]")
{
    require_bounded(parse::ptr, dns_type::ptr);
    require_bounded(parse::srv, dns_type::srv);
}

TEST_CASE("parse::txt holds for any record metadata", "[parse][bounds]")
{
    require_bounded(parse::txt, dns_type::txt);
}

TEST_CASE("parse::record holds for any record metadata", "[parse][bounds]")
{
    for(dns_type type : {dns_type::a, dns_type::aaaa, dns_type::ptr, dns_type::srv, dns_type::txt})
        require_bounded(parse::record, type);
}

TEST_CASE("parse_txt_entries rejects an end beyond the buffer", "[parse][bounds][txt]")
{
    const auto buf = bytes({0x01, 'a'});
    const std::span<const std::byte> span(buf);
    REQUIRE(parse::parse_txt_entries(span, 0, buf.size() + 1).error() == mdns_error::parse_error);
    REQUIRE(parse::parse_txt_entries(span, max - 1, max).error() == mdns_error::parse_error);
    REQUIRE(parse::parse_txt_entries(span, 3, 2).error() == mdns_error::parse_error);
}

TEST_CASE("parse_txt_entries rejects an entry that runs past end", "[parse][bounds][txt]")
{
    const auto buf = bytes({0x05, 'a', 'b', 'c', 'd', 'e'});
    const std::span<const std::byte> span(buf);
    REQUIRE(parse::parse_txt_entries(span, 0, 3).error() == mdns_error::parse_error);
    REQUIRE(parse::parse_txt_entries(span, 0, buf.size()).has_value());
}

TEST_CASE("a fitting record still parses", "[parse][bounds]")
{
    const auto ptr_buf = bytes({0x04, 'h', 'o', 's', 't', 0x00, 0xC0, 0x00});
    auto ptr = parse::ptr(std::span<const std::byte>(ptr_buf), record_meta(dns_type::ptr, 6, 2));
    REQUIRE(ptr.has_value());
    REQUIRE(std::get<record_ptr>(*ptr).ptr_name == "host.");

    const auto srv_buf = bytes({0x00, 0x01, 0x00, 0x02, 0x00, 0x03});
    auto srv = parse::srv(std::span<const std::byte>(srv_buf), record_meta(dns_type::srv, 0, 6));
    REQUIRE(srv.error() == mdns_error::parse_error);
}
