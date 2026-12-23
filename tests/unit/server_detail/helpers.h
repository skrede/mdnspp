#ifndef HPP_GUARD_MDNSPP_SERVER_DETAIL_HELPERS_H
#define HPP_GUARD_MDNSPP_SERVER_DETAIL_HELPERS_H

#include "mdnspp/records.h"
#include "mdnspp/service_info.h"
#include "mdnspp/service_options.h"

#include "mdnspp/detail/dns_read.h"
#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/dns_write.h"
#include "mdnspp/detail/byte_order.h"
#include "mdnspp/detail/server_query_match.h"

#include <catch2/catch_test_macros.hpp>

#include <span>
#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <optional>
#include <string_view>
#include <initializer_list>

inline mdnspp::service_info make_test_info()
{
    mdnspp::service_info info;
    info.service_name = "MyApp._http._tcp.local.";
    info.service_type = "_http._tcp.local.";
    info.hostname = "myhost.local.";
    info.port = 8080;
    info.addresses = {mdnspp::make_ip_address("192.168.1.10")};
    return info;
}

inline mdnspp::service_info make_subtype_test_info()
{
    auto info = make_test_info();
    info.subtypes = {"_printer"};
    return info;
}

inline mdnspp::record_ptr make_ptr(std::string_view name, std::string_view ptr_name, uint32_t ttl = 0)
{
    mdnspp::record_ptr ptr;
    ptr.name = name;
    ptr.ttl = ttl;
    ptr.ptr_name = ptr_name;
    return ptr;
}

inline mdnspp::record_srv make_srv(std::string_view name, uint16_t port, std::string_view target, uint32_t ttl = 0)
{
    mdnspp::record_srv srv;
    srv.name = name;
    srv.ttl = ttl;
    srv.port = port;
    srv.srv_name = target;
    return srv;
}

inline mdnspp::record_a make_a(std::string_view name, std::string_view address, uint32_t ttl = 0)
{
    mdnspp::record_a a;
    a.name = name;
    a.ttl = ttl;
    a.address_string = address;
    return a;
}

inline std::vector<std::byte> wire_name(std::string_view name)
{
    return mdnspp::detail::encode_dns_name(name).value();
}

inline void push_header(std::vector<std::byte> &pkt, uint16_t qdcount, uint16_t ancount)
{
    mdnspp::detail::push_u16_be(pkt, 0x0000); // id
    mdnspp::detail::push_u16_be(pkt, 0x0000); // flags (query)
    mdnspp::detail::push_u16_be(pkt, qdcount);
    mdnspp::detail::push_u16_be(pkt, ancount);
    mdnspp::detail::push_u16_be(pkt, 0x0000); // nscount
    mdnspp::detail::push_u16_be(pkt, 0x0000); // arcount
}

inline void push_question(std::vector<std::byte> &pkt, std::string_view qname, mdnspp::dns_type qtype, bool qu_bit)
{
    auto encoded = wire_name(qname);
    pkt.insert(pkt.end(), encoded.begin(), encoded.end());
    mdnspp::detail::push_u16_be(pkt, mdnspp::detail::to_underlying(qtype));
    uint16_t qclass = 0x0001; // IN
    if(qu_bit)
        qclass |= 0x8000;
    mdnspp::detail::push_u16_be(pkt, qclass);
}

inline std::vector<std::byte> build_multi_query_packet(
    std::initializer_list<std::pair<std::string_view, mdnspp::dns_type>> questions,
    bool qu_bit = false)
{
    std::vector<std::byte> pkt;
    push_header(pkt, static_cast<uint16_t>(questions.size()), 0);
    for(const auto &[name, qtype] : questions)
        push_question(pkt, name, qtype, qu_bit);
    return pkt;
}

inline std::vector<std::byte> build_query_packet(std::string_view qname, mdnspp::dns_type qtype, bool qu_bit = false)
{
    return build_multi_query_packet({{qname, qtype}}, qu_bit);
}

inline mdnspp::detail::query_match_result match_one(std::string_view qname, mdnspp::dns_type qtype,
                                                    const mdnspp::service_info &info,
                                                    const mdnspp::service_options &opts, bool qu_bit = false)
{
    auto pkt = build_query_packet(qname, qtype, qu_bit);
    return mdnspp::detail::match_queries(std::span(pkt), info, opts);
}

inline void check_pair(const mdnspp::detail::question_match &match, mdnspp::detail::owned_name target,
                       mdnspp::dns_type qtype)
{
    CHECK(match.target == target);
    CHECK(match.qtype == qtype);
}

// RFC 6762 section 7.1 suppression matches name, type, class and rdata, so the answers carry real rdata.
struct answer_spec
{
    std::string_view name;
    mdnspp::dns_type rtype;
    uint32_t ttl;
    std::vector<std::byte> rdata;
};

inline std::vector<std::byte> srv_rdata(uint16_t priority, uint16_t weight, uint16_t port, std::string_view target)
{
    std::vector<std::byte> rdata;
    mdnspp::detail::push_u16_be(rdata, priority);
    mdnspp::detail::push_u16_be(rdata, weight);
    mdnspp::detail::push_u16_be(rdata, port);
    auto encoded = wire_name(target);
    rdata.insert(rdata.end(), encoded.begin(), encoded.end());
    return rdata;
}

inline std::vector<std::byte> a_rdata(const std::string &addr)
{
    return *mdnspp::detail::encode_ipv4(addr);
}

inline void push_answer(std::vector<std::byte> &pkt, const answer_spec &a)
{
    auto encoded_name = wire_name(a.name);
    pkt.insert(pkt.end(), encoded_name.begin(), encoded_name.end());
    mdnspp::detail::push_u16_be(pkt, mdnspp::detail::to_underlying(a.rtype));
    mdnspp::detail::push_u16_be(pkt, 0x0001); // class IN
    mdnspp::detail::push_u32_be(pkt, a.ttl);
    mdnspp::detail::push_u16_be(pkt, static_cast<uint16_t>(a.rdata.size()));
    pkt.insert(pkt.end(), a.rdata.begin(), a.rdata.end());
}

inline std::vector<std::byte> build_answer_packet(std::initializer_list<answer_spec> answers, std::size_t &offset_out)
{
    std::vector<std::byte> pkt;
    push_header(pkt, 1, static_cast<uint16_t>(answers.size()));
    push_question(pkt, "_http._tcp.local.", mdnspp::dns_type::ptr, false);
    offset_out = pkt.size();
    for(const auto &a : answers)
        push_answer(pkt, a);
    return pkt;
}

#endif
