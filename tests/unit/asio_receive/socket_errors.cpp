#include "default_conformance/receive_helpers.h"

#include "support/skip_or_fail.h"

#include "mdnspp/endpoint.h"
#include "mdnspp/socket_options.h"

#include "mdnspp/asio/asio_socket.h"

#include <asio.hpp>

#include <catch2/catch_test_macros.hpp>

#include <cstdint>
#include <system_error>

using mdnspp::asio_socket;
using mdnspp::test_support::skip_or_fail;

namespace {

mdnspp::socket_options group_options(uint16_t port)
{
    return mdnspp::socket_options{.multicast_group = mdnspp::endpoint{"224.0.0.251", port}};
}

class exclusive_holder
{
public:
    exclusive_holder()
        : m_socket(m_io, asio::ip::udp::v4())
    {
#ifdef _WIN32
        m_socket.set_option(asio::detail::socket_option::boolean<SOL_SOCKET, SO_EXCLUSIVEADDRUSE>(true));
#endif
        m_socket.bind(asio::ip::udp::endpoint(asio::ip::address_v4::any(), 0));
    }

    uint16_t port() const { return m_socket.local_endpoint().port(); }

private:
    asio::io_context m_io;
    asio::ip::udp::socket m_socket;
};

// Winsock answers a SO_REUSEADDR bind on a port held with SO_EXCLUSIVEADDRUSE with WSAEACCES:
// https://learn.microsoft.com/en-us/windows/win32/winsock/using-so-reuseaddr-and-so-exclusiveaddruse
#ifdef _WIN32
constexpr std::errc held_port_error = std::errc::permission_denied;
#else
constexpr std::errc held_port_error = std::errc::address_in_use;
#endif

void require_open(const std::error_code &ec)
{
    if(ec)
        skip_or_fail("asio_socket construction failed: " + ec.message());
}

void check_bad_descriptor(const std::error_code &ec)
{
    INFO("category " << ec.category().name() << ", value " << ec.value());
    CHECK(ec.category() == std::generic_category());
    CHECK(ec == std::errc::bad_file_descriptor);
}

}

TEST_CASE("a send after close reports bad_file_descriptor in the generic category", "[asio][socket][errors]")
{
    asio::io_context io;
    std::error_code ec;
    asio_socket socket(io, group_options(0), ec);
    require_open(ec);
    socket.close();
    socket.send(mdnspp::endpoint{"224.0.0.251", 5353}, probe_payload, ec);
    check_bad_descriptor(ec);
}

TEST_CASE("a throwing send after close throws the generic bad_file_descriptor code", "[asio][socket][errors]")
{
    asio::io_context io;
    std::error_code ec;
    asio_socket socket(io, group_options(0), ec);
    require_open(ec);
    socket.close();
    try
    {
        socket.send(mdnspp::endpoint{"224.0.0.251", 5353}, probe_payload);
        FAIL("send after close did not throw");
    }
    catch(const std::system_error &e)
    {
        check_bad_descriptor(e.code());
    }
}

TEST_CASE("a send to an IPv6 destination from an IPv4 socket reports a system category error",
          "[asio][socket][errors]")
{
    asio::io_context io;
    std::error_code ec;
    asio_socket socket(io, group_options(0), ec);
    require_open(ec);
    socket.send(mdnspp::endpoint{"::1", 5353}, probe_payload, ec);
    INFO("category " << ec.category().name() << ", value " << ec.value());
    CHECK(ec.value() != 0);
    CHECK(ec.category() == std::system_category());
}

TEST_CASE("a construction on a busy port reports the bind error in the system category", "[asio][socket][errors]")
{
    exclusive_holder holder;
    asio::io_context io;
    std::error_code ec;
    asio_socket socket(io, group_options(holder.port()), ec);
    if(!ec)
        SKIP("the platform allows a second bind on the held port");
    INFO("category " << ec.category().name() << ", value " << ec.value());
    CHECK(ec.category() == std::system_category());
    CHECK(ec == held_port_error);
}

TEST_CASE("a throwing construction on a busy port throws a system category error", "[asio][socket][errors]")
{
    exclusive_holder holder;
    asio::io_context io;
    try
    {
        asio_socket socket(io, group_options(holder.port()));
        SKIP("the platform allows a second bind on the held port");
    }
    catch(const std::system_error &e)
    {
        INFO("category " << e.code().category().name() << ", value " << e.code().value());
        CHECK(e.code().category() == std::system_category());
    }
}
