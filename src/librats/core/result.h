#pragma once

/**
 * @file result.h
 * @brief librats reports failures with libdegitx's error model.
 *
 * A call that can fail returns `Status` (nothing on success) or `Result<T>` (a T on
 * success), each carrying a `degitx::Error` on failure: a portable category
 * (`Errc`) to branch on, an optional native code (errno, Win32) and context text
 * for logs — `error.message()`. librats defines no error type of its own and throws
 * nothing; see libdegitx's ADR 0001 for the model, `degitx/core/result.hpp` for the
 * API (it mirrors `std::expected`).
 *
 * What is not an error stays out of it: `send()` returning whether the peer still
 * has room is backpressure, a lookup that finds nothing is `std::optional`, a
 * predicate is `bool`.
 *
 * The names are re-exported here so librats code and its users spell them
 * `librats::Status` alongside every other librats type; they are libdegitx's types,
 * not copies, and mix freely with code that spells them `degitx::`.
 */

#include <degitx/core/error.hpp>
#include <degitx/core/result.hpp>

namespace librats {

using degitx::Errc;
using degitx::Error;
using degitx::Result;
using degitx::Status;

} // namespace librats
