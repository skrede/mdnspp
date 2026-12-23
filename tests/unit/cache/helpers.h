#ifndef HPP_GUARD_MDNSPP_CACHE_HELPERS_H
#define HPP_GUARD_MDNSPP_CACHE_HELPERS_H

#include "mdnspp/record_cache.h"

#include "mdnspp/testing/test_clock.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <vector>
#include <utility>

using clock_type = mdnspp::testing::test_clock;

namespace {

struct clock_guard
{
    clock_guard() { clock_type::reset(); }
    ~clock_guard() { clock_type::reset(); }
};

inline mdnspp::record_a make_a_record(std::string name, std::string address, uint32_t ttl = 120,
                              mdnspp::dns_class rclass = mdnspp::dns_class::in, bool cache_flush = false)
{
    return mdnspp::record_a{
        .name = std::move(name),
        .ttl = ttl,
        .rclass = rclass,
        .sender_address = "192.168.1.100",
        .cache_flush = cache_flush,
        .address_string = std::move(address),
    };
}

inline mdnspp::record_ptr make_ptr_record(std::string name, std::string ptr_name, uint32_t ttl = 120)
{
    return mdnspp::record_ptr{
        .name = std::move(name),
        .ttl = ttl,
        .rclass = mdnspp::dns_class::in,
        .sender_address = "192.168.1.100",
        .ptr_name = std::move(ptr_name),
    };
}

inline mdnspp::record_srv make_srv(std::string name, std::string target, uint16_t port, uint32_t ttl = 120,
                    uint16_t priority = 0, uint16_t weight = 0)
{
    return mdnspp::record_srv{
        .name = std::move(name),
        .ttl = ttl,
        .rclass = mdnspp::dns_class::in,
        .sender_address = "192.168.1.100",
        .port = port,
        .weight = weight,
        .priority = priority,
        .srv_name = std::move(target),
    };
}

inline mdnspp::record_txt make_txt(std::string name, std::vector<mdnspp::service_txt> entries)
{
    return mdnspp::record_txt{
        .name = std::move(name),
        .ttl = 120,
        .rclass = mdnspp::dns_class::in,
        .sender_address = "192.168.1.100",
        .entries = std::move(entries),
    };
}

inline mdnspp::record_aaaa make_aaaa(std::string name, std::string address, uint32_t ttl = 120)
{
    return mdnspp::record_aaaa{
        .name = std::move(name),
        .ttl = ttl,
        .rclass = mdnspp::dns_class::in,
        .sender_address = "192.168.1.100",
        .address_string = std::move(address),
    };
}

inline mdnspp::cache_options record_expired_into(std::vector<mdnspp::cache_entry> &out)
{
    return mdnspp::cache_options{
        .on_expired = [&out](std::vector<mdnspp::cache_entry> entries) { out = std::move(entries); },
    };
}

inline mdnspp::cache_options flag_cache_flush(bool &called)
{
    return mdnspp::cache_options{
        .on_cache_flush = [&called](const mdnspp::cache_entry &, std::vector<mdnspp::cache_entry>) { called = true; },
    };
}

inline mdnspp::endpoint origin_a()
{
    return mdnspp::endpoint{.address = "192.168.1.100", .port = 5353};
}

inline mdnspp::endpoint origin_b()
{
    return mdnspp::endpoint{.address = "192.168.1.200", .port = 5353};
}

inline mdnspp::endpoint origin_c()
{
    return mdnspp::endpoint{.address = "10.0.0.50", .port = 5353};
}

inline mdnspp::endpoint test_origin()
{
    return origin_a();
}

}

#endif
