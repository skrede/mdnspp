#include "helpers.h"

#include <string>
#include <cstddef>
#include <cstdint>
#include <system_error>

using namespace mdnspp;

namespace {

const std::error_code invalid = std::make_error_code(std::errc::invalid_argument);

std::size_t fill_from(record_cache<clock_type> &cache, std::size_t origins, std::size_t per_origin)
{
    for(std::size_t o = 0; o < origins; ++o)
    {
        for(std::size_t i = 0; i < per_origin; ++i)
        {
            auto address = "10." + std::to_string(o) + "." + std::to_string(i / 250) + "." + std::to_string(i % 250);
            cache.insert(make_a_record("host-" + address + ".local.", address, 120),
                         endpoint{.address = "192.0.2." + std::to_string(o), .port = 5353});
        }
    }
    return cache.snapshot().size();
}

}

TEST_CASE("the default caps are 4096 entries and 1024 per origin", "[record_cache][caps]")
{
    cache_options defaults;

    CHECK(defaults.max_entries == 4096);
    CHECK(defaults.max_entries_per_origin == 1024);
}

TEST_CASE("the throwing constructor rejects an invalid cap", "[record_cache][caps]")
{
    CHECK_THROWS_AS(record_cache<clock_type>(cache_options{.max_entries = 0}), std::system_error);
    CHECK_THROWS_AS(record_cache<clock_type>(cache_options{.max_entries_per_origin = 0}), std::system_error);
    CHECK_THROWS_AS(record_cache<clock_type>(cache_options{.max_entries = 10, .max_entries_per_origin = 11}),
                    std::system_error);
}

TEST_CASE("a per-origin cap equal to the total is valid", "[record_cache][caps]")
{
    std::error_code ec;
    record_cache<clock_type> cache(cache_options{.max_entries = 10, .max_entries_per_origin = 10}, ec);

    CHECK_FALSE(ec);
    CHECK_NOTHROW(record_cache<clock_type>(cache_options{.max_entries = 10, .max_entries_per_origin = 10}));
}

TEST_CASE("the error_code constructor reports each invalid cap", "[record_cache][caps]")
{
    std::error_code ec;

    record_cache<clock_type> zero_total(cache_options{.max_entries = 0}, ec);
    CHECK(ec == invalid);

    record_cache<clock_type> zero_origin(cache_options{.max_entries_per_origin = 0}, ec);
    CHECK(ec == invalid);

    record_cache<clock_type> above(cache_options{.max_entries = 10, .max_entries_per_origin = 11}, ec);
    CHECK(ec == invalid);
}

TEST_CASE("a zero total clamps to the default total", "[record_cache][caps]")
{
    clock_guard cg;
    std::error_code ec;
    record_cache<clock_type> cache(cache_options{.max_entries = 0}, ec);

    CHECK(fill_from(cache, 5, 1000) == 4096);
}

TEST_CASE("a zero per-origin cap clamps to the default per-origin cap", "[record_cache][caps]")
{
    clock_guard cg;
    std::error_code ec;
    record_cache<clock_type> cache(cache_options{.max_entries_per_origin = 0}, ec);

    CHECK(fill_from(cache, 1, 1100) == 1024);
}

TEST_CASE("a per-origin cap above the total clamps to the total", "[record_cache][caps]")
{
    clock_guard cg;
    std::error_code ec;
    record_cache<clock_type> cache(cache_options{.max_entries = 5, .max_entries_per_origin = 10}, ec);

    CHECK(ec == invalid);
    CHECK(fill_from(cache, 1, 6) == 5);
}
