// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "Evaluator.h"
#include "MockContext.h"

#include <LogFilePermissions.h>
#include <dirent.h>
#include <fstream>
#include <grp.h>
#include <gtest/gtest.h>
#include <linux/limits.h>
#include <pwd.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

using Kompli::AuditLogFilePermissions;
using Kompli::Error;
using Kompli::IndicatorsTree;
using Kompli::LogFilePermissionsParams;
using Kompli::RemediateLogFilePermissions;
using Kompli::Result;
using Kompli::Status;

TEST(LogfileLowAccessTest, AuditAndRemediationDistinguishGenericAndSensitiveLogs)
{
    MockContext context;
    IndicatorsTree indicators;
    indicators.Push("LogFilePermissions");
    const auto directory = context.GetTempdirPath() + "/logs";
    ASSERT_EQ(0, mkdir(directory.c_str(), 0700));
    const auto ordinary = directory + "/dnf.log";
    const auto sensitive = directory + "/syslog.port";
    std::ofstream(ordinary) << "ordinary";
    std::ofstream(sensitive) << "sensitive";
    ASSERT_EQ(0, chmod(ordinary.c_str(), 0644));
    ASSERT_EQ(0, chmod(sensitive.c_str(), 0600));
    EXPECT_CALL(context, GetFileContents("/etc/login.defs")).WillRepeatedly(testing::Return("UID_MIN " + std::to_string(geteuid() + 1) + "\n"));
    context.SetSpecialFilePath("/etc/group", context.MakeTempfile("service:x:" + std::to_string(getegid()) + ":\n"));
    context.SetSpecialFilePath("/etc/passwd", context.MakeTempfile(""));
    LogFilePermissionsParams params;
    params.path = directory;
    params.lowAccess = true;
    ASSERT_EQ(Status::Compliant, AuditLogFilePermissions(params, indicators, context).Value());
    ASSERT_EQ(0, chmod(sensitive.c_str(), 0644));
    ASSERT_EQ(Status::NonCompliant, AuditLogFilePermissions(params, indicators, context).Value());
    ASSERT_EQ(0, chmod(ordinary.c_str(), 0666));
    const auto outside = context.MakeTempfile("not a logfile");
    ASSERT_EQ(0, chmod(outside.c_str(), 0666));
    ASSERT_EQ(0, symlink(outside.c_str(), (directory + "/linked").c_str()));
    ASSERT_EQ(Status::Compliant, RemediateLogFilePermissions(params, indicators, context).Value());
    ASSERT_EQ(Status::Compliant, AuditLogFilePermissions(params, indicators, context).Value());
    struct stat metadata
    {
    };
    ASSERT_EQ(0, stat(ordinary.c_str(), &metadata));
    EXPECT_EQ(0644U, metadata.st_mode & 0777U);
    ASSERT_EQ(0, stat(sensitive.c_str(), &metadata));
    EXPECT_EQ(0640U, metadata.st_mode & 0777U);
    ASSERT_EQ(0, stat(outside.c_str(), &metadata));
    EXPECT_EQ(0666U, metadata.st_mode & 0777U);
    ASSERT_EQ(0, chmod(sensitive.c_str(), 0600));
    ASSERT_EQ(Status::Compliant, RemediateLogFilePermissions(params, indicators, context).Value());
    ASSERT_EQ(0, stat(sensitive.c_str(), &metadata));
    EXPECT_EQ(0600U, metadata.st_mode & 0777U);
}

class EnsureLogfileAccessTest : public ::testing::Test
{
protected:
    std::string testDir;
    MockContext mContext;
    IndicatorsTree indicators;
    Kompli::NestedListFormatter mFormatter;

    void SetUp() override
    {
        if (0 != getuid())
        {
            GTEST_SKIP() << "This test suite requires root privileges or fakeroot";
        }
        SetLoggingLevel(LoggingLevelDebug);
        // Create necessary groups/users for testing
        system("groupadd bin >/dev/null");
        system("useradd -g bin bin >/dev/null");
        system("groupadd adm >/dev/null");
        system("groupadd utmp >/dev/null");
        system("useradd -g adm syslog >/dev/null");
        system("groupadd systemd-journal >/dev/null");

        // A daemon/service account: no valid interactive login shell.
        system("groupadd logdaemon >/dev/null 2>&1");
        system("useradd -M -g logdaemon -s /usr/sbin/nologin logdaemon >/dev/null 2>&1");

        // A regular interactive account: has a valid login shell.
        system("groupadd loguser >/dev/null 2>&1");
        system("useradd -M -g loguser -s /bin/bash loguser >/dev/null 2>&1");

        testDir = mContext.GetTempdirPath() + "/log-file-permissions";
        ASSERT_EQ(0, mkdir(testDir.c_str(), 0700));
        indicators.Push("EnsureLogfileAccess");
    }

    void CreateLogFile(const std::string& filename, const std::string& owner, const std::string& group, mode_t permissions)
    {
        std::string filePath = testDir + "/" + filename;
        std::ofstream file(filePath);
        file << "test log content\n";
        file.close();

        struct passwd* pwd = getpwnam(owner.c_str());
        uid_t ownerId = (pwd != nullptr) ? pwd->pw_uid : 0; // Default to root if user not found

        struct group* grp = getgrnam(group.c_str());
        gid_t groupId = (grp != nullptr) ? grp->gr_gid : 0; // Default to root if group not found

        ASSERT_EQ(chmod(filePath.c_str(), permissions), 0);
        ASSERT_EQ(chown(filePath.c_str(), ownerId, groupId), 0);
    }

    void CreateSubdir(const std::string& dirname)
    {
        std::string dirPath = testDir + "/" + dirname;
        ASSERT_EQ(mkdir(dirPath.c_str(), 0755), 0);
    }

    void CreateSymlink(const std::string& linkname, const std::string& target)
    {
        std::string linkPath = testDir + "/" + linkname;
        ASSERT_EQ(symlink(target.c_str(), linkPath.c_str()), 0);
    }

    void VerifyFilePermissions(const std::string& filename, uid_t expectedOwner, gid_t expectedGroup, mode_t expectedPerms)
    {
        std::string filePath = testDir + "/" + filename;
        struct stat statInfo;
        ASSERT_EQ(stat(filePath.c_str(), &statInfo), 0);
        EXPECT_EQ(statInfo.st_uid, expectedOwner);
        EXPECT_EQ(statInfo.st_gid, expectedGroup);
        EXPECT_EQ(statInfo.st_mode & 0777, expectedPerms);
    }
};

// Test audit with missing directory
TEST_F(EnsureLogfileAccessTest, VersionedPackageLogsAndRotationsUseDistinctMasks)
{
    CreateSubdir("zypp");
    CreateLogFile("zypp/updates", "root", "adm", 0644);
    CreateLogFile("dnf7.history.2", "root", "adm", 0644);
    CreateLogFile("wtmp-previous", "root", "utmp", 0664);
    CreateLogFile("archive.journal~", "root", "systemd-journal", 0640);
    CreateLogFile("ordinary", "logdaemon", "logdaemon", 0640);
    CreateSymlink("cycle", testDir);
    LogFilePermissionsParams params;
    params.path = testDir;
    params.configurationVersion = "4";
    auto check = [&](Status expected) {
        const auto result = AuditLogFilePermissions(params, indicators, mContext);
        ASSERT_TRUE(result.HasValue());
        EXPECT_EQ(expected, result.Value());
    };
    check(Status::Compliant);
    ASSERT_EQ(0, chmod((testDir + "/dnf7.history.2").c_str(), 0664));
    check(Status::NonCompliant);
    EXPECT_FALSE(RemediateLogFilePermissions(params, indicators, mContext).HasValue());
    ASSERT_EQ(0, chmod((testDir + "/dnf7.history.2").c_str(), 0644));
    const auto outside = mContext.MakeTempfile("sample");
    ASSERT_EQ(0, chmod(outside.c_str(), 0644));
    CreateSymlink("secure.2", outside);
    check(Status::NonCompliant);
    params.lowAccess = true;
    EXPECT_FALSE(AuditLogFilePermissions(params, indicators, mContext).HasValue());
}

TEST_F(EnsureLogfileAccessTest, AuditMissingDirectory)
{
    LogFilePermissionsParams params;
    params.path = "/nonexistent/log/directory";

    auto result = AuditLogFilePermissions(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::Compliant); // Missing directory should be compliant
}

// Test audit with default path (using test directory)
TEST_F(EnsureLogfileAccessTest, AuditEmptyDirectory)
{
    LogFilePermissionsParams params;
    params.path = testDir;

    auto result = AuditLogFilePermissions(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::Compliant);
}

// Test audit with correct mask for various log file patterns
TEST_F(EnsureLogfileAccessTest, AuditCorrectPermissions)
{
    // Create files with correct mask according to patterns
    CreateLogFile("syslog", "syslog", "adm", 0640);   // syslog user, adm group, 640
    CreateLogFile("auth.log", "syslog", "adm", 0640); // matches *auth* pattern
    CreateLogFile("secure", "syslog", "adm", 0640);   // matches *secure* pattern
    CreateLogFile("messages", "syslog", "adm", 0640); // matches *message* pattern
    CreateLogFile("test.log", "syslog", "adm", 0640); // matches *.log pattern (default)
    CreateLogFile("wtmp", "root", "utmp", 0664);      // matches wtmp pattern
    CreateLogFile("lastlog", "root", "utmp", 0664);   // matches lastlog pattern

    LogFilePermissionsParams params;
    params.path = testDir;

    auto result = AuditLogFilePermissions(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::Compliant);
}

// Test audit with incorrect mask
TEST_F(EnsureLogfileAccessTest, AuditIncorrectPermissions)
{
    // Create file with wrong mask
    CreateLogFile("auth.log", "bin", "bin", 0777); // Wrong owner, group, and mask

    LogFilePermissionsParams params;
    params.path = testDir;

    auto result = AuditLogFilePermissions(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::NonCompliant);
}

// Test audit with mixed correct and incorrect mask
TEST_F(EnsureLogfileAccessTest, AuditMixedPermissions)
{
    // Create some files with correct mask
    CreateLogFile("syslog", "syslog", "adm", 0640);
    CreateLogFile("messages", "syslog", "adm", 0640);

    // Create some files with incorrect mask
    CreateLogFile("auth.log", "bin", "bin", 0777);
    CreateLogFile("secure", "bin", "bin", 0666);

    LogFilePermissionsParams params;
    params.path = testDir;

    auto result = AuditLogFilePermissions(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::NonCompliant);
}

// Test audit ignores directories
TEST_F(EnsureLogfileAccessTest, AuditIgnoresDirectories)
{
    CreateSubdir("subdir");
    CreateLogFile("syslog", "syslog", "adm", 0640);

    LogFilePermissionsParams params;
    params.path = testDir;

    auto result = AuditLogFilePermissions(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::Compliant);
}

// Test audit ignores symbolic links
TEST_F(EnsureLogfileAccessTest, AuditIgnoresSymlinks)
{
    CreateLogFile("real.log", "syslog", "adm", 0640);
    CreateSymlink("link.log", "real.log");

    LogFilePermissionsParams params;
    params.path = testDir;

    auto result = AuditLogFilePermissions(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::Compliant);
}

// Test pattern matching for specific log file types
TEST_F(EnsureLogfileAccessTest, AuditPatternMatching)
{
    // Test various patterns
    CreateLogFile("secure", "syslog", "adm", 0640);                    // Should match *secure* pattern
    CreateLogFile("secure.1", "syslog", "adm", 0640);                  // Should match *secure* pattern
    CreateLogFile("auth.log", "syslog", "adm", 0640);                  // Should match *auth* pattern
    CreateLogFile("something.log", "syslog", "adm", 0640);             // Should match *.log pattern
    CreateLogFile("journal.journal", "root", "systemd-journal", 0640); // Should match *.journal pattern
    CreateLogFile("random_file", "syslog", "adm", 0640);               // Should match default pattern

    LogFilePermissionsParams params;
    params.path = testDir;

    auto result = AuditLogFilePermissions(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::Compliant);
}

// Test recursive directory traversal
TEST_F(EnsureLogfileAccessTest, AuditRecursiveDirectories)
{
    CreateSubdir("apache2");
    CreateLogFile("apache2/access.log", "syslog", "adm", 0640);
    CreateLogFile("apache2/error.log", "syslog", "adm", 0640);

    CreateSubdir("mail");
    CreateLogFile("mail/mail.log", "syslog", "adm", 0640);

    LogFilePermissionsParams params;
    params.path = testDir;

    auto result = AuditLogFilePermissions(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::Compliant);
}

// Test remediation of incorrect mask
TEST_F(EnsureLogfileAccessTest, RemediateIncorrectPermissions)
{
    // Create file with wrong mask
    CreateLogFile("auth.log", "bin", "bin", 0777);

    LogFilePermissionsParams params;
    params.path = testDir;

    auto result = RemediateLogFilePermissions(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::Compliant);

    // Verify the file now has correct mask (auth.log should be root|syslog:root|adm:640)
    std::string filePath = testDir + "/auth.log";
    struct stat statInfo;
    ASSERT_EQ(stat(filePath.c_str(), &statInfo), 0);

    // Check that mask is now 640
    EXPECT_EQ(statInfo.st_mode & 0777, 0640u);
    // Owner should be root(0) or syslog(101)
    EXPECT_TRUE(statInfo.st_uid == 0 || statInfo.st_uid == 101);
    // Group should be root(0) or adm(4)
    EXPECT_TRUE(statInfo.st_gid == 0 || statInfo.st_gid == 4);
}

// Test remediation with missing directory
TEST_F(EnsureLogfileAccessTest, RemediateMissingDirectory)
{
    LogFilePermissionsParams params;
    params.path = "/nonexistent/log/directory";

    auto result = RemediateLogFilePermissions(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::Compliant); // Missing directory should be compliant
}

// Test remediation with already correct mask
TEST_F(EnsureLogfileAccessTest, RemediateAlreadyCorrect)
{
    CreateLogFile("syslog", "syslog", "adm", 0640);

    LogFilePermissionsParams params;
    params.path = testDir;

    auto result = RemediateLogFilePermissions(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::Compliant);

    // Verify mask haven't changed
    struct passwd* pwd = getpwnam("syslog");
    uid_t syslogUid = (pwd != nullptr) ? pwd->pw_uid : 0;
    struct group* grp = getgrnam("adm");
    gid_t admGid = (grp != nullptr) ? grp->gr_gid : 0;
    VerifyFilePermissions("syslog", syslogUid, admGid, 0640);
}

// Test remediation of multiple files
TEST_F(EnsureLogfileAccessTest, RemediateMultipleFiles)
{
    // Create files with various wrong mask
    CreateLogFile("auth.log", "bin", "bin", 0777);
    CreateLogFile("secure", "bin", "bin", 0666);
    CreateLogFile("syslog", "bin", "bin", 0644);
    CreateLogFile("test.log", "bin", "bin", 0755);

    LogFilePermissionsParams params;
    params.path = testDir;

    auto result = RemediateLogFilePermissions(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::Compliant);

    // Verify all files now have appropriate mask
    std::vector<std::string> files = {"auth.log", "secure", "syslog", "test.log"};
    for (const auto& file : files)
    {
        std::string filePath = testDir + "/" + file;
        struct stat statInfo;
        ASSERT_EQ(stat(filePath.c_str(), &statInfo), 0);
        EXPECT_EQ(statInfo.st_mode & 0777, 0640u);
    }
}

// Test remediation preserves files that should be ignored
TEST_F(EnsureLogfileAccessTest, RemediateIgnoresSpecialFiles)
{
    CreateSubdir("subdir");
    CreateSymlink("link.log", mContext.GetTempdirPath() + "/missing-target");
    CreateLogFile("regular.log", "bin", "bin", 0777); // This should be fixed

    LogFilePermissionsParams params;
    params.path = testDir;

    auto result = RemediateLogFilePermissions(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::Compliant);

    // Verify regular.log was fixed to valid owner/group combination
    std::string filePath = testDir + "/regular.log";
    struct stat statInfo;
    ASSERT_EQ(stat(filePath.c_str(), &statInfo), 0);
    // Owner should be root(0) or syslog(101)
    EXPECT_TRUE(statInfo.st_uid == 0 || statInfo.st_uid == 101);
    // Group should be root(0) or adm(4)
    EXPECT_TRUE(statInfo.st_gid == 0 || statInfo.st_gid == 4);
    // Mask should be 640
    EXPECT_EQ(statInfo.st_mode & 0777, 0640u);

    // Verify symlink and directory are unchanged
    std::string linkPath = testDir + "/link.log";
    std::string dirPath = testDir + "/subdir";
    struct stat linkStat, dirStat;
    ASSERT_EQ(lstat(linkPath.c_str(), &linkStat), 0);
    ASSERT_EQ(stat(dirPath.c_str(), &dirStat), 0);
    EXPECT_TRUE(S_ISLNK(linkStat.st_mode));
    EXPECT_TRUE(S_ISDIR(dirStat.st_mode));
}

// Test default path behavior
TEST_F(EnsureLogfileAccessTest, DefaultPath)
{
    LogFilePermissionsParams params; // No path specified, should use /var/log

    // Since we can't create files in /var/log in tests, this should just not crash
    auto auditResult = AuditLogFilePermissions(params, indicators, mContext);
    ASSERT_TRUE(auditResult.HasValue()); // Should handle missing /var/log gracefully

    auto remediateResult = RemediateLogFilePermissions(params, indicators, mContext);
    ASSERT_TRUE(remediateResult.HasValue()); // Should handle missing /var/log gracefully
}

// Test specific pattern edge cases
TEST_F(EnsureLogfileAccessTest, SpecificPatternEdgeCases)
{
    // Test case sensitivity (fnmatch with FNM_CASEFOLD should be case-insensitive)
    CreateLogFile("AUTH.LOG", "syslog", "adm", 0640);
    CreateLogFile("SECURE", "syslog", "adm", 0640);
    CreateLogFile("TEST.LOG", "syslog", "adm", 0640);

    LogFilePermissionsParams params;
    params.path = testDir;

    auto result = AuditLogFilePermissions(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::Compliant);
}

// Test wtmp/btmp special mask
TEST_F(EnsureLogfileAccessTest, SpecialSystemLogFiles)
{
    CreateLogFile("wtmp", "root", "utmp", 0664);    // root:utmp:664
    CreateLogFile("btmp", "root", "utmp", 0664);    // root:utmp:664
    CreateLogFile("lastlog", "root", "utmp", 0664); // root:root|utmp:664
    CreateLogFile("faillog", "root", "adm", 0640);  // root:adm:640 (uses default pattern)

    LogFilePermissionsParams params;
    params.path = testDir;

    auto result = AuditLogFilePermissions(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::Compliant);
}

TEST_F(EnsureLogfileAccessTest, AptLogFilesMayBeWorldReadable)
{
    std::string aptDir = testDir + "/apt";
    ASSERT_EQ(mkdir(aptDir.c_str(), 0755), 0);
    CreateLogFile("apt/history.log", "root", "adm", 0644);
    CreateLogFile("apt/eipp.log.xz", "root", "root", 0644);

    mContext.SetSpecialFilePath("/var/log", testDir);

    LogFilePermissionsParams params;
    params.path = testDir;

    auto result = AuditLogFilePermissions(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::Compliant);
}

// A file matching no known pattern that is owned by a daemon/service account (one without a valid
// login shell) only needs an acceptable permission mask; its owner/group are not constrained.
TEST_F(EnsureLogfileAccessTest, AuditDaemonOwnedFileWithNonDefaultOwnershipIsCompliant)
{
    if (getpwnam("logdaemon") == nullptr)
    {
        GTEST_SKIP() << "requires the 'logdaemon' service account to be created";
    }

    // Constrain the set of valid login shells so that /usr/sbin/nologin is not one of them.
    mContext.SetSpecialFilePath("/etc/shells", mContext.MakeTempfile("/bin/sh\n/bin/bash\n"));

    // Default-pattern file owned by a daemon account with a mask-compliant mode (0640 & 0137 == 0).
    CreateLogFile("customservice.log", "logdaemon", "logdaemon", 0640);

    LogFilePermissionsParams params;
    params.path = testDir;

    auto result = AuditLogFilePermissions(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::Compliant);
}

// A root-owned file matching no known pattern is likewise only checked against the mask, regardless
// of its group (root is treated as a daemon/service account).
TEST_F(EnsureLogfileAccessTest, AuditRootOwnedFileWithNonDefaultGroupIsCompliant)
{
    mContext.SetSpecialFilePath("/etc/shells", mContext.MakeTempfile("/bin/sh\n/bin/bash\n"));

    // Group is neither root nor adm, but ownership is not enforced for daemon-owned files.
    CreateLogFile("customservice.log", "root", "bin", 0640);

    LogFilePermissionsParams params;
    params.path = testDir;

    auto result = AuditLogFilePermissions(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::Compliant);
}

// A daemon-owned default-pattern file must still satisfy the permission mask.
TEST_F(EnsureLogfileAccessTest, AuditDaemonOwnedFileWithBadMaskIsNonCompliant)
{
    if (getpwnam("logdaemon") == nullptr)
    {
        GTEST_SKIP() << "requires the 'logdaemon' service account to be created";
    }

    mContext.SetSpecialFilePath("/etc/shells", mContext.MakeTempfile("/bin/sh\n/bin/bash\n"));

    // 0644 & 0137 != 0 (world-readable), so the mask check fails even though the owner is a daemon.
    CreateLogFile("customservice.log", "logdaemon", "logdaemon", 0644);

    LogFilePermissionsParams params;
    params.path = testDir;

    auto result = AuditLogFilePermissions(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::NonCompliant);
}

// A file matching no known pattern owned by a regular interactive account must satisfy the default
// ownership (root|syslog : root|adm) even when the permission mask is acceptable.
TEST_F(EnsureLogfileAccessTest, AuditInteractiveUserOwnedFileEnforcesOwnership)
{
    if (getpwnam("loguser") == nullptr)
    {
        GTEST_SKIP() << "requires the 'loguser' interactive account to be created";
    }

    // /bin/bash is a valid login shell, so 'loguser' is not treated as a daemon account.
    mContext.SetSpecialFilePath("/etc/shells", mContext.MakeTempfile("/bin/sh\n/bin/bash\n"));

    // Mask 0640 is fine, but loguser:loguser is not an allowed default owner/group.
    CreateLogFile("customservice.log", "loguser", "loguser", 0640);

    LogFilePermissionsParams params;
    params.path = testDir;

    auto result = AuditLogFilePermissions(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::NonCompliant);
}
