#pragma once

// GoogleTest assertions for librats::Status and Result<T>. On failure they print
// the error's message ("listening on TCP 0.0.0.0:1: permission denied (…)"),
// where ASSERT_TRUE(status) could only say "Actual: false". The expression is
// evaluated once.
//
//     ASSERT_OK(node.start());
//     EXPECT_OK(files->cancel(peer, id));

#include "librats/core/result.h"

#include <gtest/gtest.h>

namespace librats::test {

template <class T>
::testing::AssertionResult is_ok(const Result<T>& result) {
    if (result) {
        return ::testing::AssertionSuccess();
    }
    return ::testing::AssertionFailure() << result.error().message();
}

} // namespace librats::test

#define ASSERT_OK(expr) ASSERT_TRUE(::librats::test::is_ok(expr))
#define EXPECT_OK(expr) EXPECT_TRUE(::librats::test::is_ok(expr))
