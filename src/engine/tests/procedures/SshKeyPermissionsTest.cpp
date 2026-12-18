// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

// Clean minimal test file begins
#include "Evaluator.h"
#include "MockContext.h"

#include <SshKeyPermissions.h>
#include <fstream>
#include <gtest/gtest.h>
#include <map>
#include <sstream>
#include <sys/stat.h>

using Kompli::AuditSshKeyPermissions;
using Kompli::IndicatorsTree;
using Kompli::RemediateSshKeyPermissions;
using Kompli::SshKeyPermissionsParams;
using Kompli::SshKeyType;
using Kompli::Status;

static const char kPublicKeySample[] = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyMaterial user@example\n";
static const char kPrivateKeyHeader[] = "-----BEGIN OPENSSH PRIVATE KEY-----\n";

class EnsureSshKeyPermsTest : public ::testing::Test
{
protected:
    MockContext mContext;
    IndicatorsTree mIndicators;
    std::string mSshDir;
    void SetUp() override
    {
        if (0 != getuid())
        {
            GTEST_SKIP() << "This test suite requires root privileges or fakeroot";
        }

        mIndicators.Push("EnsureSshKeyPerms");
        mSshDir = mContext.GetFilesystemScannerRoot() + std::string("/etc/ssh");
        ::mkdir((mContext.GetFilesystemScannerRoot() + std::string("/etc")).c_str(), 0755);
        ::mkdir(mSshDir.c_str(), 0755);
        mContext.SetSpecialFilePath("/etc/ssh", mSshDir);
        using ::testing::Invoke;
        // Generic default: return file contents if exists, else empty string.
        ON_CALL(mContext, GetFileContents(::testing::_)).WillByDefault(Invoke([&](const std::string& path) -> Kompli::Result<std::string> {
            std::string physical = path;
            if (physical.rfind("/etc/ssh/", 0) == 0)
            {
                physical = mSshDir + physical.substr(std::string("/etc/ssh").size());
            }
            std::ifstream in(physical);
            if (!in.good())
            {
                return std::string();
            }
            std::ostringstream ss;
            ss << in.rdbuf();
            return ss.str();
        }));
    }
};

TEST_F(EnsureSshKeyPermsTest, EffectiveHostKeysPreserveCaseAndRepeatedSelections)
{
    const auto selected = mSshDir + "/Selected";
    const auto ignored = mSshDir + "/ignored";
    std::ofstream(selected) << "synthetic";
    std::ofstream(ignored) << "not a key";
    ASSERT_EQ(0, chmod(ignored.c_str(), 0666));
    ASSERT_EQ(0, chmod(selected.c_str(), 0600));
    const std::string config = "hostkey " + ignored + "\nhostkey " + selected + "\n";
    EXPECT_CALL(mContext, ExecuteCommand("sshd -T -C user=root,host=localhost,addr=127.0.0.1")).WillRepeatedly(testing::Return(Kompli::Result<std::string>(config)));
    EXPECT_CALL(mContext, ExecuteCommand("ssh-keygen -lf \"" + ignored + "\" >/dev/null 2>&1")).WillRepeatedly(testing::Return(Kompli::Result<std::string>(Kompli::Error(1))));
    EXPECT_CALL(mContext, ExecuteCommand("ssh-keygen -lf \"" + selected + "\" >/dev/null 2>&1"))
        .WillRepeatedly(testing::Return(Kompli::Result<std::string>("")));
    EXPECT_CALL(mContext, GetFileContents("/etc/os-release")).WillRepeatedly(testing::Return(Kompli::Result<std::string>("ID_LIKE=fedora\n")));
    mContext.SetSpecialFilePath("/etc/group", mContext.MakeTempfile("ssh_keys:x:75:\n"));
    auto check = [&](Status expected) {
        const auto result = Kompli::AuditSshHostPrivateKeyPermissions(mIndicators, mContext);
        ASSERT_TRUE(result.HasValue());
        EXPECT_EQ(expected, result.Value());
    };
    check(Status::Compliant);
    ASSERT_EQ(0, chmod(selected.c_str(), 0640));
    check(Status::NonCompliant);
    ASSERT_EQ(0, chown(selected.c_str(), 0, 75));
    check(Status::Compliant);
    ASSERT_EQ(0, chown(selected.c_str(), 0, 76));
    check(Status::NonCompliant);
    EXPECT_CALL(mContext, ExecuteCommand("ssh-keygen -lf \"" + selected + "\" >/dev/null 2>&1")).WillOnce(testing::Return(Kompli::Result<std::string>(Kompli::Error(EIO))));
    const auto failed = Kompli::AuditSshHostPrivateKeyPermissions(mIndicators, mContext);
    ASSERT_FALSE(failed.HasValue());
    EXPECT_EQ(EIO, failed.Error().code);
}

TEST_F(EnsureSshKeyPermsTest, MissingDaemonAndInvalidConfigAreNotEmptyKeyLists)
{
    using Kompli::Result;
    EXPECT_CALL(mContext, ExecuteCommand("sshd -T -C user=root,host=localhost,addr=127.0.0.1"))
        .WillOnce(testing::Return(Result<std::string>(Kompli::Error(127))))
        .WillOnce(testing::Return(Result<std::string>(Kompli::Error("Bad configuration", 255))))
        .WillOnce(testing::Return(Result<std::string>(Kompli::Error("Missing privilege separation directory", 255))))
        .WillOnce(testing::Return(Result<std::string>("port 22\n")));
    EXPECT_CALL(mContext, GetFileContents("/etc/os-release")).WillOnce(testing::Return(Result<std::string>("ID=example")));
    for (auto expected : {Status::NonCompliant, Status::NonCompliant, Status::NonCompliant, Status::Compliant})
    {
        auto result = Kompli::AuditSshHostPrivateKeyPermissions(mIndicators, mContext);
        ASSERT_TRUE(result.HasValue());
        EXPECT_EQ(expected, result.Value());
    }
}

TEST_F(EnsureSshKeyPermsTest, PublicKeyCompliant)
{
    std::string keyPath = mSshDir + "/id_ed25519.pub";
    {
        std::ofstream f(keyPath);
        f << kPublicKeySample;
    }
    EXPECT_CALL(mContext, GetFileContents(keyPath)).WillOnce(::testing::Return(Kompli::Result<std::string>(kPublicKeySample)));
    chmod(keyPath.c_str(), (0644 & ~0133));
    SshKeyPermissionsParams params;
    params.type = SshKeyType::Public;

    auto result = AuditSshKeyPermissions(params, mIndicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::Compliant);
}

TEST_F(EnsureSshKeyPermsTest, PublicKeyNonCompliantBitMask)
{
    std::string keyPath = mSshDir + "/id_test.pub";
    {
        std::ofstream f(keyPath);
        f << kPublicKeySample;
    }
    EXPECT_CALL(mContext, GetFileContents(keyPath)).WillOnce(::testing::Return(Kompli::Result<std::string>(kPublicKeySample)));
    chmod(keyPath.c_str(), 0644 | 0020); // forbidden group write bit
    SshKeyPermissionsParams params;
    params.type = SshKeyType::Public;
    auto result = AuditSshKeyPermissions(params, mIndicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::NonCompliant);
}

TEST_F(EnsureSshKeyPermsTest, PrivateKeyCompliant)
{
    std::string keyPath = mSshDir + "/id_ed25519";
    {
        std::ofstream f(keyPath);
        f << kPrivateKeyHeader << "...payload...\n";
    }
    EXPECT_CALL(mContext, GetFileContents(keyPath)).WillOnce(::testing::Return(Kompli::Result<std::string>(std::string(kPrivateKeyHeader) + "...payload...\n")));
    chmod(keyPath.c_str(), 0600);
    SshKeyPermissionsParams params;
    params.type = SshKeyType::Private;
    auto result = AuditSshKeyPermissions(params, mIndicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::Compliant);
}

TEST_F(EnsureSshKeyPermsTest, PrivateKeyRemediation)
{
    std::string keyPath = mSshDir + "/id_ed25519";
    {
        std::ofstream f(keyPath);
        f << kPrivateKeyHeader << "...payload...\n";
    }
    EXPECT_CALL(mContext, GetFileContents(keyPath)).WillRepeatedly(::testing::Return(Kompli::Result<std::string>(std::string(kPrivateKeyHeader) + "...payload...\n")));
    chmod(keyPath.c_str(), 0777); // bad perms
    SshKeyPermissionsParams params;
    params.type = SshKeyType::Private;
    auto remediate = RemediateSshKeyPermissions(params, mIndicators, mContext);
    ASSERT_TRUE(remediate.HasValue());
    ASSERT_EQ(remediate.Value(), Status::Compliant);
    struct stat st;
    ASSERT_EQ(0, stat(keyPath.c_str(), &st));
    ASSERT_EQ(0u, (st.st_mode & 0137));
    auto post = AuditSshKeyPermissions(params, mIndicators, mContext);
    ASSERT_TRUE(post.HasValue());
    ASSERT_EQ(post.Value(), Status::Compliant);
}

TEST_F(EnsureSshKeyPermsTest, RemediationNoKeys)
{
    SshKeyPermissionsParams params;
    params.type = SshKeyType::Public;
    auto result = RemediateSshKeyPermissions(params, mIndicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::Compliant);
}
