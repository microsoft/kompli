// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "Evaluator.h"
#include "MockContext.h"

#include <NoWorldWritableFiles.h>
#include <fstream>
#include <gtest/gtest.h>
#include <sys/stat.h>
#include <unistd.h>

using Kompli::AuditNoWorldWritableFiles;
using Kompli::IndicatorsTree;
using Kompli::Result;
using Kompli::Status;

class EnsureNoWritablesTest : public ::testing::Test
{
protected:
    MockContext mContext;
    IndicatorsTree indicators;
    std::string rootDir;

    void SetUp() override
    {
        indicators.Push("EnsureNoWritables");
        rootDir = mContext.GetFilesystemScannerRoot();
    }
};

TEST_F(EnsureNoWritablesTest, PhysicalSnapshotDistinguishesAnOrdinaryTemporaryDirectoryFromAMount)
{
    const auto dir = rootDir + "/tmp";
    ASSERT_EQ(0, mkdir(dir.c_str(), 0700));
    const auto bad = dir + "/with spaces";
    std::ofstream(bad) << "test";
    ASSERT_EQ(0, chmod(bad.c_str(), 0666));
    const auto sticky = rootDir + "/sticky";
    ASSERT_EQ(0, mkdir(sticky.c_str(), 0700));
    ASSERT_EQ(0, chmod(sticky.c_str(), 01777));
    EXPECT_CALL(mContext, ExecuteCommand("findmnt -Dkerno FSTYPE,TARGET"))
        .WillOnce(testing::Return(Result<std::string>("ext4 /\n")))
        .WillOnce(testing::Return(Result<std::string>("ext4 /\nnfs4 " + dir + "\n")))
        .WillOnce(testing::Return(Result<std::string>("invalid")));
    const auto included = Kompli::AuditLocalWorldWritableFiles(indicators, mContext);
    ASSERT_TRUE(included.HasValue());
    EXPECT_EQ(Status::NonCompliant, included.Value());
    const auto excluded = Kompli::AuditLocalWorldWritableFiles(indicators, mContext);
    ASSERT_TRUE(excluded.HasValue());
    EXPECT_EQ(Status::Compliant, excluded.Value());
    EXPECT_FALSE(Kompli::AuditLocalWorldWritableFiles(indicators, mContext).HasValue());
}

TEST_F(EnsureNoWritablesTest, LocalScanExcludesStorageChildrenButNotNonStickyDirectories)
{
    const auto storage = rootDir + "/containerd";
    const auto subdirectory = storage + "/unsafe";
    ASSERT_EQ(0, mkdir(storage.c_str(), 0700));
    ASSERT_EQ(0, mkdir(subdirectory.c_str(), 0700));
    ASSERT_EQ(0, chmod(subdirectory.c_str(), 0777));
    const auto visible = rootDir + "/containerdata";
    ASSERT_EQ(0, mkdir(visible.c_str(), 0700));
    ASSERT_EQ(0, chmod(visible.c_str(), 0777));
    EXPECT_CALL(mContext, ExecuteCommand("findmnt -Dkerno FSTYPE,TARGET"))
        .WillOnce(testing::Return(Result<std::string>("ext4 /\ncifs " + visible + "\n")))
        .WillOnce(testing::Return(Result<std::string>("ext4 /\n")));
    auto result = Kompli::AuditLocalWorldWritableFiles(indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    EXPECT_EQ(Status::Compliant, result.Value());
    result = Kompli::AuditLocalWorldWritableFiles(indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    EXPECT_EQ(Status::NonCompliant, result.Value());
}

TEST_F(EnsureNoWritablesTest, IncompleteSnapshotNeverProvesLocalCompliance)
{
    const auto now = ::time(nullptr);
    std::ofstream(mContext.GetTempdirPath() + "/fsscanner-cache") << "# FilesystemScanCache-V1 " << now << " " << now << "\n"
                                                                  << rootDir << "/valid 1 1 33188 1 0 0 1 1 1\n"
                                                                  << rootDir << "/incomplete 1 1\n";
    EXPECT_CALL(mContext, ExecuteCommand(testing::_)).Times(0);
    const auto result = Kompli::AuditLocalWorldWritableFiles(indicators, mContext);
    ASSERT_FALSE(result.HasValue());
    EXPECT_EQ(EIO, result.Error().code);
}

TEST_F(EnsureNoWritablesTest, WorldWritableFileNonCompliant)
{
    std::string badFile = rootDir + "/badfile";
    {
        std::ofstream ofs(badFile);
        ofs << "data";
    }
    ASSERT_EQ(::chmod(badFile.c_str(), 0666), 0);
    // Prime scanner after artifact creation
    (void)mContext.GetFilesystemScanner().GetFullFilesystem();

    auto result = AuditNoWorldWritableFiles(indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::NonCompliant);
}

TEST_F(EnsureNoWritablesTest, WorldWritableDirWithoutStickyNonCompliant)
{
    std::string badDir = rootDir + "/badnosticky";
    ASSERT_EQ(::mkdir(badDir.c_str(), 0777), 0);
    // Some umasks strip bits; enforce world-writable without sticky explicitly
    ASSERT_EQ(::chmod(badDir.c_str(), 0777), 0);

    struct stat st;
    ASSERT_EQ(::lstat(badDir.c_str(), &st), 0);
    ASSERT_TRUE(S_ISDIR(st.st_mode));
    ASSERT_TRUE((st.st_mode & S_IWOTH) != 0);
    ASSERT_FALSE((st.st_mode & S_ISVTX));

    // Prime scanner after artifact creation
    auto full = mContext.GetFilesystemScanner().GetFullFilesystem();
    ASSERT_TRUE(full);
    bool found = full.Value()->entries.find(badDir) != full.Value()->entries.end();
    ASSERT_TRUE(found) << "Directory not found in scanner entries";

    auto result = AuditNoWorldWritableFiles(indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::NonCompliant);
}

TEST_F(EnsureNoWritablesTest, CompliantWhenNoViolations)
{
    std::string stickyDir = rootDir + "/goodsticky";
    ASSERT_EQ(::mkdir(stickyDir.c_str(), 01777), 0);
    std::string okFile = rootDir + "/okfile";
    {
        std::ofstream ofs(okFile);
        ofs << "ok";
    }
    ASSERT_EQ(::chmod(okFile.c_str(), 0644), 0);
    // Prime scanner after creating objects
    (void)mContext.GetFilesystemScanner().GetFullFilesystem();

    auto result = AuditNoWorldWritableFiles(indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::Compliant);
}
