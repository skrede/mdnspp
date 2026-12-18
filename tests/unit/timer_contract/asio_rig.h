#ifndef HPP_GUARD_MDNSPP_TIMER_CONTRACT_ASIO_RIG_H
#define HPP_GUARD_MDNSPP_TIMER_CONTRACT_ASIO_RIG_H

#include "mdnspp/asio/asio_timer.h"

#include <memory>

namespace timer_contract {

struct asio_rig
{
    asio_rig()
        : io()
        , timer(std::make_unique<mdnspp::asio_timer>(io))
    {
    }

    void drain()
    {
        io.restart();
        io.poll();
    }

    void fire()
    {
        io.restart();
        io.run();
    }

    asio::io_context io;
    std::unique_ptr<mdnspp::asio_timer> timer;
};

}

#endif
