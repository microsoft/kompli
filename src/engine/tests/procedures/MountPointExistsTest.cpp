// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "Evaluator.h"
#include "MockContext.h"

#include <MountPointExists.h>
#include <gtest/gtest.h>
#include <sstream>
#include <string>

using Kompli::AuditMountPointExists;
using Kompli::Error;
using Kompli::IndicatorsTree;
using Kompli::MountPointExistsParams;
using Kompli::Result;
using Kompli::Status;
using ::testing::Return;

class EnsureMountPointExistsTest : public ::testing::Test
{
protected:
    MockContext mContext;
    IndicatorsTree indicators;
    const std::string findmntOutput =
        "/                                                               /dev/sdc                                                                  "
        "ext4          rw,relatime,discard,errors=remount-ro,data=ordered\n"
        "/init                                                           rootfs[/init]                                                             "
        "rootfs        ro,size=16418640k,nr_inodes=4104660\n"
        "/dev                                                            none                                                                      "
        "devtmpfs      rw,nosuid,relatime,size=16418640k,nr_inodes=4104660,mode=755\n"
        "/sys                                                            sysfs                                                                     "
        "sysfs         rw,nosuid,nodev,noexec,noatime\n"
        "/proc                                                           proc                                                                      "
        "proc          rw,nosuid,nodev,noexec,noatime\n"
        "/dev/pts                                                        devpts                                                                    "
        "devpts        rw,nosuid,noexec,noatime,gid=5,mode=620,ptmxmode=000\n"
        "/run                                                            none                                                                      "
        "tmpfs         rw,nosuid,nodev,mode=755\n"
        "/run/lock                                                       none                                                                      "
        "tmpfs         rw,nosuid,nodev,noexec,noatime\n"
        "/run/shm                                                        none                                                                      "
        "tmpfs         rw,nosuid,nodev,noatime\n"
        "/dev/shm                                                        none                                                                      "
        "tmpfs         rw,nosuid,nodev,noatime\n"
        "/run/user                                                       none                                                                      "
        "tmpfs         rw,nosuid,nodev,noexec,noatime,mode=755\n"
        "/proc/sys/fs/binfmt_misc                                        binfmt_misc                                                               "
        "binfmt_misc   rw,relatime\n";

    void SetUp() override
    {
        indicators.Push("EnsureMountPointExists");
    }
};

TEST_F(EnsureMountPointExistsTest, AuditMountPointExists)
{
    EXPECT_CALL(mContext, ExecuteCommand("findmnt -knl")).WillOnce(Return(Result<std::string>(findmntOutput)));

    MountPointExistsParams params;
    params.mountPoint = "/dev/shm";

    auto result = AuditMountPointExists(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::Compliant);
}

TEST_F(EnsureMountPointExistsTest, AuditMountPointDoesNotExist)
{
    EXPECT_CALL(mContext, ExecuteCommand("findmnt -knl")).WillOnce(Return(Result<std::string>(findmntOutput)));

    MountPointExistsParams params;
    params.mountPoint = "/tmp";

    auto result = AuditMountPointExists(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::NonCompliant);
}

TEST_F(EnsureMountPointExistsTest, AuditFindmntCommandFails)
{
    EXPECT_CALL(mContext, ExecuteCommand("findmnt -knl")).WillOnce(Return(Result<std::string>(Error("Failed to execute findmnt command", -1))));

    MountPointExistsParams params;
    params.mountPoint = "/mnt/data";

    auto result = AuditMountPointExists(params, indicators, mContext);
    ASSERT_FALSE(result.HasValue());
    ASSERT_NE(result.Error().message.find("Failed to execute findmnt command"), std::string::npos);
}

TEST_F(EnsureMountPointExistsTest, StorageRequirementAppliesOnlyToTheExactMount)
{
    const std::string output = "/srv xfs\n/srv/ephemeral tmpfs\n/srv/cache ramfs\n/srv/bind ext4\n";
    EXPECT_CALL(mContext, ExecuteCommand("findmnt -knr -o TARGET,FSTYPE")).WillRepeatedly(Return(Result<std::string>(output)));
    MountPointExistsParams params;
    params.requirePersistent = true;
    for (const auto* path : {"/srv/ephemeral", "/srv/cache", "/srv/child"})
    {
        params.mountPoint = path;
        auto result = AuditMountPointExists(params, indicators, mContext);
        ASSERT_TRUE(result.HasValue());
        EXPECT_EQ(Status::NonCompliant, result.Value()) << path;
    }
    params.mountPoint = "/srv/bind";
    auto result = AuditMountPointExists(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    EXPECT_EQ(Status::Compliant, result.Value());
    params.requirePersistent = false;
    params.mountPoint = "/srv/cache";
    result = AuditMountPointExists(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    EXPECT_EQ(Status::Compliant, result.Value());
}

TEST_F(EnsureMountPointExistsTest, MissingStorageEvidenceCannotPass)
{
    MountPointExistsParams params;
    params.mountPoint = "/srv/example";
    params.requirePersistent = true;
    EXPECT_CALL(mContext, ExecuteCommand("findmnt -knr -o TARGET,FSTYPE"))
        .WillOnce(Return(Result<std::string>("/srv/example\n")))
        .WillOnce(Return(Result<std::string>(Error("not found", 127))));
    auto result = AuditMountPointExists(params, indicators, mContext);
    ASSERT_FALSE(result.HasValue());
    EXPECT_EQ(EBADMSG, result.Error().code);
    result = AuditMountPointExists(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    EXPECT_EQ(Status::NonCompliant, result.Value());
}
