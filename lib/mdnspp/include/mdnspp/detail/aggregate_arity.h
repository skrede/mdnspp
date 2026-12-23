#ifndef HPP_GUARD_MDNSPP_DETAIL_AGGREGATE_ARITY_H
#define HPP_GUARD_MDNSPP_DETAIL_AGGREGATE_ARITY_H

#include <cstddef>
#include <utility>

namespace mdnspp::detail {

struct arity_probe_value
{
    template <typename U>
    constexpr operator U() const noexcept;
};

template <typename T, std::size_t... Is>
constexpr bool accepts_initializers(std::index_sequence<Is...>)
{
    return requires { T{((void)Is, arity_probe_value{})...}; };
}

template <typename T, std::size_t N>
constexpr std::size_t count_initializers()
{
    if constexpr(accepts_initializers<T>(std::make_index_sequence<N + 1>{}))
        return count_initializers<T, N + 1>();
    else
        return N;
}

// Counts the aggregate initializers T accepts by brace-initializing it from a value that converts to any type.
template <typename T>
constexpr std::size_t aggregate_arity()
{
    return count_initializers<T, 0>();
}

}

#endif
