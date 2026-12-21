// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "ShellEscapedPath.h"

#include <cerrno>
#include <gtest/gtest.h>
#include <type_traits>

using Kompli::MakeShellEscapedPath;
using Kompli::ShellEscapedPath;

static_assert(!std::is_default_constructible<ShellEscapedPath>::value, "A path must be validated before construction");
static_assert(!std::is_constructible<ShellEscapedPath, std::string>::value, "Raw strings must go through the factory");

TEST(ShellEscapedPathTest, PreservesLiteralPaths)
{
    for (const std::string path : {"/usr/bin/tool-1.0", "./-relative", "dir/file+name_2", "hostname"})
    {
        const auto result = MakeShellEscapedPath(path);
        ASSERT_TRUE(result.HasValue()) << path;
        EXPECT_EQ(result->Path(), path);
    }
}

TEST(ShellEscapedPathTest, RejectsShellSyntaxAndNonliteralPaths)
{
    const std::string invalid[] = {"", "-option", "/path/name with space", "/path/*", "/path/?", "/path/[a]", "/path/{a,b}", "~/name", "name;next",
        "name|next", "name&next", "name<file", "name>file", "/path/$var", "/path/`name`", "name(part)", "name='value'", "name\"part", "name\\part",
        "#name", "name!part", "name\tpart", "name\npart", "name\rpart", std::string("name\0part", 9), "/path/\xc3\xa9"};
    for (const auto& path : invalid)
    {
        SCOPED_TRACE(::testing::PrintToString(path));
        const auto result = MakeShellEscapedPath(path);
        ASSERT_FALSE(result.HasValue());
        EXPECT_EQ(result.Error().code, EINVAL);
    }
}
