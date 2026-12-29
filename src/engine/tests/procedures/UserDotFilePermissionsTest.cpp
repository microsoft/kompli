// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "MockContext.h"

#include <UserDotFilePermissions.h>
#include <fstream>
#include <gtest/gtest.h>
#include <unistd.h>

TEST(LocalUserDotFilesTest, LocalInteractiveHomesUseSpecificMasksAndPrimaryGroup)
{
    using Kompli::Result;
    using Kompli::Status;
    MockContext context;
    Kompli::IndicatorsTree indicators;
    indicators.Push("LocalUserDotFiles");
    const auto home = context.GetFilesystemScannerRoot();
    const auto netrc = home + "/.netrc";
    const auto regular = home + "/.example";
    std::ofstream(netrc) << "example";
    std::ofstream(regular) << "example";
    ASSERT_EQ(0, chmod(netrc.c_str(), 0600));
    ASSERT_EQ(0, chmod(regular.c_str(), 0644));
    context.SetSpecialFilePath("/etc/shells", context.MakeTempfile("/bin/sh\n/usr/bin/nologin\n"));
    auto account = [&](const std::string& shell, gid_t gid) {
        context.SetSpecialFilePath("/etc/passwd",
            context.MakeTempfile("test:x:" + std::to_string(geteuid()) + ":" + std::to_string(gid) + "::" + home + ":" + shell + "\n"));
    };
    account("/bin/sh", getegid());
    EXPECT_CALL(context, ExecuteCommand("findmnt -knr -o FSTYPE,TARGET")).WillRepeatedly(testing::Return(Result<std::string>("ext4 /\n")));
    auto check = [&](Status expected) {
        const auto status = Kompli::AuditLocalUserDotFiles(indicators, context);
        ASSERT_TRUE(status.HasValue());
        EXPECT_EQ(expected, status.Value());
    };
    check(Status::Compliant);
    ASSERT_EQ(0, chmod(netrc.c_str(), 0644));
    check(Status::NonCompliant);
    ASSERT_EQ(0, chmod(netrc.c_str(), 0600));
    account("/bin/sh", 60002);
    check(Status::NonCompliant);
    account("/bin/sh", getegid());
    std::ofstream(home + "/.forward") << "example";
    check(Status::NonCompliant);
    account("/usr/bin/nologin", getegid());
    check(Status::Compliant);
    account("/bin/sh", getegid());
    EXPECT_CALL(context, ExecuteCommand("findmnt -knr -o FSTYPE,TARGET")).WillOnce(testing::Return(Result<std::string>("ext4 /\nnfs4 " + home + "\n")));
    check(Status::Compliant);
    EXPECT_CALL(context, ExecuteCommand("findmnt -knr -o FSTYPE,TARGET")).WillOnce(testing::Return(Result<std::string>(Kompli::Error(EIO))));
    const auto failed = Kompli::AuditLocalUserDotFiles(indicators, context);
    ASSERT_FALSE(failed.HasValue());
    EXPECT_EQ(EIO, failed.Error().code);
}
