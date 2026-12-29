// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "CommonUtils.h"
#include "DirTools.h"
#include "Evaluator.h"
#include "MockContext.h"

#include <KernelModule.h>
#include <dirent.h>
#include <fstream>
#include <gtest/gtest.h>
#include <string>
#include <unistd.h>
#include <vector>

using Kompli::AuditKernelModuleUnavailable;
using Kompli::Error;
using Kompli::IndicatorsTree;
using Kompli::KernelModuleUnavailableParams;
using Kompli::RemediateKernelModuleUnavailable;
using Kompli::Result;
using Kompli::Status;

// Test module directory layouts now created in a temporary directory using MockContext::SetSpecialFilePath
// find* outputs removed due to refactor away from executing find command.

static const char procModulesPath[] = "/proc/modules";
static const char managedConfigPath[] = "/etc/modprobe.d/60-kompli-disabled-modules.conf";
static const char procModulesPositiveOutput[] =
    "usb_storage 110592 0 - Live 0xffffffffc135d000\n"
    "curve25519_x86_64 36864 1 usb-storage, Live 0xffffffffc12f7000\n"
    "libcurve25519_generic 49152 2 usb-storage,curve25519_x86_64, Live 0xffffffffc12e6000\n";
static const char procModulesNegativeOutput[] =
    "rotah 110592 0 - Live 0xffffffffc135d000\n"
    "curve25519_x86_64 36864 1 rotah, Live 0xffffffffc12f7000\n"
    "libcurve25519_generic 49152 2 rotah,curve25519_x86_64, Live 0xffffffffc12e6000\n";

static const char modprobeCommand[] = "modprobe";
static const char modprobeNothingOutput[] =
    "black"
    "list"
    " neofb\nalias net_pf_3 off\n";
static const char modprobeBlocklistOutput[] =
    "black"
    "list"
    " usb_storage\nalias net_pf_3 off\n";
static const char modprobeAliasOutput[] =
    "black"
    "list"
    " neofb\ninstall usb-storage /usr/bin/true\n";
static const char modprobeBlockedOutput[] =
    "black"
    "list"
    " usb_storage\ninstall usb-storage /usr/bin/true\n";
static const char modprobeBlockedOverlayOutput[] =
    "black"
    "list"
    " usb-storage_overlay\ninstall usb_storage_overlay /usr/bin/true\n";

static Result<std::string> ReadTestFile(const std::string& path)
{
    std::ifstream input(path);
    if (!input.is_open())
    {
        return Error("Failed to read test file", errno);
    }
    return std::string(std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>());
}

class EnsureKernelModuleTest : public ::testing::Test
{
protected:
    MockContext mContext;
    IndicatorsTree indicators;

    void SetUp() override
    {
        indicators.Push("EnsureKernelModule");
    }

    void TearDown() override
    {
    }
};

// TODO(kkanas) remove
// Helper to create a fake /lib/modules tree
static std::string CreateModulesTree(MockContext& ctx, const std::vector<std::string>& files, const std::string& kernelVersion = "5.15.test",
    const std::string& runningRelease = "5.15.test")
{
    std::string root = ctx.GetTempdirPath() + "/modulesRoot";
    if (::mkdir(root.c_str(), 0755) != 0)
    {
        ADD_FAILURE() << "Failed to create root dir: " << strerror(errno);
        return "";
    }
    std::string versionDir = root + "/" + kernelVersion;
    if (::mkdir(versionDir.c_str(), 0755) != 0)
    {
        ADD_FAILURE() << "Failed to create version dir: " << strerror(errno);
        return "";
    }
    std::string kernelDir = versionDir + "/kernel";
    if (::mkdir(kernelDir.c_str(), 0755) != 0)
    {
        ADD_FAILURE() << "Failed to create kernel dir: " << strerror(errno);
        return "";
    }
    for (const auto& f : files)
    {
        std::string full = kernelDir + "/" + f;
        std::ofstream ofs(full);
        ofs << "placeholder";
        ofs.close();
    }
    ctx.SetSpecialFilePath("/lib/modules", root);

    // Expose the running kernel release so IsModuleAvailableInRunningKernel can determine
    // whether the module lives in the running kernel's module directory.
    ctx.SetRunningKernelRelease(runningRelease);
    return root;
}

TEST_F(EnsureKernelModuleTest, FailedLsmodExecution)
{
    CreateModulesTree(mContext, {"usb-storage.ko", "nbd.ko"});

    // Set up the expectation for the proc modules read to fail
    EXPECT_CALL(mContext, GetFileContents(::testing::StrEq(procModulesPath)))
        .WillRepeatedly(::testing::Return(Result<std::string>(Error("Failed to read /proc/modules", -1))));

    // Set up the expectation for the modprobe command
    EXPECT_CALL(mContext, ExecuteCommand(::testing::HasSubstr(modprobeCommand))).WillRepeatedly(::testing::Return(Result<std::string>(modprobeNothingOutput)));

    KernelModuleUnavailableParams params;
    params.moduleName = "usb-storage";

    auto result = AuditKernelModuleUnavailable(params, indicators, mContext);
    ASSERT_FALSE(result.HasValue());
    ASSERT_EQ(result.Error().message, "Failed to read /proc/modules");
}

TEST_F(EnsureKernelModuleTest, InstalledModuleChecksTheSelectedClassAcrossKernelTrees)
{
    const auto vendor = mContext.GetTempdirPath() + "/vendor";
    const auto directory = vendor + "/older/updates/net/example/bus";
    mContext.SetSpecialFilePath("/lib/modules", mContext.GetTempdirPath() + "/empty");
    mContext.SetSpecialFilePath("/usr/lib/modules", vendor);
    ASSERT_TRUE(Kompli::MkdirRecursive(directory));
    Kompli::InstalledKernelModuleUnavailableParams params{"example-bus", "net", "demo_bus"};
    EXPECT_CALL(mContext, GetFileContents(procModulesPath)).Times(0);
    EXPECT_CALL(mContext, ExecuteCommand(::testing::_)).Times(0);
    auto status = Kompli::AuditInstalledKernelModuleUnavailable(params, indicators, mContext);
    ASSERT_TRUE(status.HasValue());
    EXPECT_EQ(Status::Compliant, status.Value());
    ASSERT_TRUE(std::ofstream(directory + "/device.ko").good());
    params.moduleType = "fs";
    status = Kompli::AuditInstalledKernelModuleUnavailable(params, indicators, mContext);
    ASSERT_TRUE(status.HasValue());
    EXPECT_EQ(Status::Compliant, status.Value());
    params.moduleType = "net";
    EXPECT_CALL(mContext, GetFileContents(procModulesPath))
        .WillOnce(::testing::Return(Result<std::string>("demo_bus 14 0\n")))
        .WillRepeatedly(::testing::Return(Result<std::string>("demo_bus_extra 14 0\n")));
    EXPECT_CALL(mContext, ExecuteCommand("modprobe --showconfig"))
        .WillOnce(::testing::Return(Result<std::string>("black"
                                                        "list demo_bus\n")))
        .WillOnce(::testing::Return(Result<std::string>("install demo-bus /bin/true\n")))
        .WillOnce(::testing::Return(Result<std::string>("black"
                                                        "list demo_bus\ninstall demo-bus /bin/trueish\n")))
        .WillOnce(::testing::Return(Result<std::string>("black"
                                                        "list demo_bus\ninstall demo-bus /usr/bin/false\n")));
    for (const auto expected : {Status::NonCompliant, Status::NonCompliant, Status::NonCompliant, Status::NonCompliant, Status::Compliant})
    {
        status = Kompli::AuditInstalledKernelModuleUnavailable(params, indicators, mContext);
        ASSERT_TRUE(status.HasValue());
        EXPECT_EQ(expected, status.Value());
    }
}

TEST_F(EnsureKernelModuleTest, RejectsNonComponentModuleInputs)
{
    Kompli::InstalledKernelModuleUnavailableParams params{"../test", "drivers", "test"};
    const auto status = Kompli::AuditInstalledKernelModuleUnavailable(params, indicators, mContext);
    ASSERT_FALSE(status.HasValue());
    EXPECT_EQ(EINVAL, status.Error().code);
    params.lookupName = "example";
    params.moduleType = "unknown";
    EXPECT_FALSE(Kompli::AuditInstalledKernelModuleUnavailable(params, indicators, mContext).HasValue());
}

TEST_F(EnsureKernelModuleTest, FailedModprobeExecution)
{
    CreateModulesTree(mContext, {"usb-storage.ko"});

    // Set up the expectation for the /proc/modules read to succeed
    EXPECT_CALL(mContext, GetFileContents(::testing::StrEq(procModulesPath))).WillRepeatedly(::testing::Return(Result<std::string>(procModulesNegativeOutput)));

    // Set up the expectation for the modprobe command to fail
    EXPECT_CALL(mContext, ExecuteCommand(::testing::HasSubstr(modprobeCommand)))
        .WillRepeatedly(::testing::Return(Result<std::string>(Error("Failed to execute modprobe", -1))));

    KernelModuleUnavailableParams params;
    params.moduleName = "usb-storage";

    auto result = AuditKernelModuleUnavailable(params, indicators, mContext);
    ASSERT_FALSE(result.HasValue());
    ASSERT_EQ(result.Error().message, "Failed to execute modprobe --showconfig: Failed to execute modprobe");
}

TEST_F(EnsureKernelModuleTest, RemediateCreatesManagedConfiguration)
{
    CreateModulesTree(mContext, {"usb-storage.ko"});
    const std::string configPath = mContext.GetTempdirPath() + "/managed-modules.conf";
    mContext.SetSpecialFilePath(managedConfigPath, configPath);
    EXPECT_CALL(mContext, GetFileContents(::testing::StrEq(procModulesPath))).WillRepeatedly(::testing::Return(Result<std::string>(procModulesNegativeOutput)));
    EXPECT_CALL(mContext, ExecuteCommand(::testing::HasSubstr(modprobeCommand))).WillRepeatedly(::testing::Invoke([configPath](const std::string&) {
        auto contents = ReadTestFile(configPath);
        return contents.HasValue() ? contents : Result<std::string>(modprobeNothingOutput);
    }));

    KernelModuleUnavailableParams params;
    params.moduleName = "usb-storage";

    auto result = RemediateKernelModuleUnavailable(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    EXPECT_EQ(result.Value(), Status::Compliant);
    auto contents = ReadTestFile(configPath);
    ASSERT_TRUE(contents.HasValue());
    EXPECT_NE(contents.Value().find("blacklist usb-storage\n"), std::string::npos);
    EXPECT_NE(contents.Value().find("install usb-storage /bin/false\n"), std::string::npos);
}

TEST_F(EnsureKernelModuleTest, RemediatePreservesExistingManagedConfiguration)
{
    CreateModulesTree(mContext, {"usb-storage.ko"});
    const std::string configPath = mContext.MakeTempfile("# existing setting\n");
    mContext.SetSpecialFilePath(managedConfigPath, configPath);
    EXPECT_CALL(mContext, GetFileContents(::testing::StrEq(procModulesPath))).WillRepeatedly(::testing::Return(Result<std::string>(procModulesNegativeOutput)));
    EXPECT_CALL(mContext, GetFileContents(::testing::StrEq(configPath))).WillOnce(::testing::Invoke([](const std::string& path) {
        return ReadTestFile(path);
    }));
    EXPECT_CALL(mContext, ExecuteCommand(::testing::HasSubstr(modprobeCommand))).WillRepeatedly(::testing::Invoke([configPath](const std::string&) {
        auto contents = ReadTestFile(configPath);
        return contents.HasValue() ? contents : Result<std::string>(modprobeNothingOutput);
    }));

    KernelModuleUnavailableParams params;
    params.moduleName = "usb-storage";

    auto result = RemediateKernelModuleUnavailable(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    EXPECT_EQ(result.Value(), Status::Compliant);
    auto contents = ReadTestFile(configPath);
    ASSERT_TRUE(contents.HasValue());
    EXPECT_EQ(contents.Value().find("# existing setting\n"), 0);
}

TEST_F(EnsureKernelModuleTest, RemediatePreservesPrefixModuleBlock)
{
    CreateModulesTree(mContext, {"hfs.ko"});
    const std::string hfsplusBlock =
        "# BEGIN KOMPLI DISABLE hfsplus\n"
        "blacklist hfsplus\n"
        "install hfsplus /bin/false\n"
        "# END KOMPLI DISABLE hfsplus\n";
    const std::string configPath = mContext.MakeTempfile(hfsplusBlock);
    mContext.SetSpecialFilePath(managedConfigPath, configPath);
    EXPECT_CALL(mContext, GetFileContents(::testing::StrEq(procModulesPath))).WillRepeatedly(::testing::Return(Result<std::string>(procModulesNegativeOutput)));
    EXPECT_CALL(mContext, GetFileContents(::testing::StrEq(configPath))).WillOnce(::testing::Invoke([](const std::string& path) {
        return ReadTestFile(path);
    }));
    EXPECT_CALL(mContext, ExecuteCommand(::testing::HasSubstr(modprobeCommand))).WillRepeatedly(::testing::Invoke([configPath](const std::string&) {
        auto contents = ReadTestFile(configPath);
        return contents.HasValue() ? contents : Result<std::string>(modprobeNothingOutput);
    }));

    KernelModuleUnavailableParams params;
    params.moduleName = "hfs";

    auto result = RemediateKernelModuleUnavailable(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    EXPECT_EQ(result.Value(), Status::Compliant);
    auto contents = ReadTestFile(configPath);
    ASSERT_TRUE(contents.HasValue());
    EXPECT_EQ(contents.Value().find(hfsplusBlock), 0);
    EXPECT_NE(contents.Value().find("blacklist hfs\n"), std::string::npos);
}

TEST_F(EnsureKernelModuleTest, RemediateRefusesToUnloadActiveModule)
{
    CreateModulesTree(mContext, {"usb-storage.ko"});
    const std::string configPath = mContext.GetTempdirPath() + "/managed-modules.conf";
    mContext.SetSpecialFilePath(managedConfigPath, configPath);
    EXPECT_CALL(mContext, GetFileContents(::testing::StrEq(procModulesPath))).WillRepeatedly(::testing::Return(Result<std::string>(procModulesPositiveOutput)));
    EXPECT_CALL(mContext, ExecuteCommand(::testing::_)).Times(0);

    KernelModuleUnavailableParams params;
    params.moduleName = "usb-storage";

    auto result = RemediateKernelModuleUnavailable(params, indicators, mContext);
    ASSERT_FALSE(result.HasValue());
    EXPECT_EQ(result.Error().code, ENOTSUP);
    EXPECT_NE(access(configPath.c_str(), F_OK), 0);
}

TEST_F(EnsureKernelModuleTest, RemediateRejectsSymlinkedManagedConfiguration)
{
    CreateModulesTree(mContext, {"usb-storage.ko"});
    const std::string targetPath = mContext.MakeTempfile("# target\n");
    const std::string configPath = mContext.GetTempdirPath() + "/managed-modules.conf";
    ASSERT_EQ(symlink(targetPath.c_str(), configPath.c_str()), 0);
    mContext.SetSpecialFilePath(managedConfigPath, configPath);
    EXPECT_CALL(mContext, GetFileContents(::testing::StrEq(procModulesPath))).WillRepeatedly(::testing::Return(Result<std::string>(procModulesNegativeOutput)));
    EXPECT_CALL(mContext, GetFileContents(::testing::StrEq(configPath))).WillOnce(::testing::Invoke([](const std::string& path) {
        return ReadTestFile(path);
    }));
    EXPECT_CALL(mContext, ExecuteCommand(::testing::HasSubstr(modprobeCommand))).WillRepeatedly(::testing::Return(Result<std::string>(modprobeNothingOutput)));

    KernelModuleUnavailableParams params;
    params.moduleName = "usb-storage";

    auto result = RemediateKernelModuleUnavailable(params, indicators, mContext);
    ASSERT_FALSE(result.HasValue());
    EXPECT_EQ(result.Error().code, EINVAL);
    auto contents = ReadTestFile(targetPath);
    ASSERT_TRUE(contents.HasValue());
    EXPECT_EQ(contents.Value(), "# target\n");
}

TEST_F(EnsureKernelModuleTest, RemediateRollsBackExistingConfiguration)
{
    CreateModulesTree(mContext, {"usb-storage.ko"});
    const std::string original = "# existing setting\n";
    const std::string configPath = mContext.MakeTempfile(original);
    mContext.SetSpecialFilePath(managedConfigPath, configPath);
    EXPECT_CALL(mContext, GetFileContents(::testing::StrEq(procModulesPath))).WillRepeatedly(::testing::Return(Result<std::string>(procModulesNegativeOutput)));
    EXPECT_CALL(mContext, GetFileContents(::testing::StrEq(configPath))).WillOnce(::testing::Invoke([](const std::string& path) {
        return ReadTestFile(path);
    }));
    EXPECT_CALL(mContext, ExecuteCommand(::testing::HasSubstr(modprobeCommand))).WillRepeatedly(::testing::Return(Result<std::string>(modprobeNothingOutput)));

    KernelModuleUnavailableParams params;
    params.moduleName = "usb-storage";

    auto result = RemediateKernelModuleUnavailable(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    EXPECT_EQ(result.Value(), Status::NonCompliant);
    auto contents = ReadTestFile(configPath);
    ASSERT_TRUE(contents.HasValue());
    EXPECT_EQ(contents.Value(), original);
}

TEST_F(EnsureKernelModuleTest, RemediateRollsBackCreatedConfiguration)
{
    CreateModulesTree(mContext, {"usb-storage.ko"});
    const std::string configPath = mContext.GetTempdirPath() + "/managed-modules.conf";
    mContext.SetSpecialFilePath(managedConfigPath, configPath);
    EXPECT_CALL(mContext, GetFileContents(::testing::StrEq(procModulesPath))).WillRepeatedly(::testing::Return(Result<std::string>(procModulesNegativeOutput)));
    EXPECT_CALL(mContext, ExecuteCommand(::testing::HasSubstr(modprobeCommand))).WillRepeatedly(::testing::Return(Result<std::string>(modprobeNothingOutput)));

    KernelModuleUnavailableParams params;
    params.moduleName = "usb-storage";

    auto result = RemediateKernelModuleUnavailable(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    EXPECT_EQ(result.Value(), Status::NonCompliant);
    EXPECT_NE(access(configPath.c_str(), F_OK), 0);
}

TEST_F(EnsureKernelModuleTest, RemediateRejectsInvalidModuleName)
{
    KernelModuleUnavailableParams params;
    params.moduleName = "../usb-storage";

    auto result = RemediateKernelModuleUnavailable(params, indicators, mContext);
    ASSERT_FALSE(result.HasValue());
    EXPECT_EQ(result.Error().code, EINVAL);
}

TEST_F(EnsureKernelModuleTest, ModuleNotFoundInFilesystem)
{
    CreateModulesTree(mContext, {"usbserial.ko", "nbd.ko"});

    // Set up the expectation for the proc modules read
    EXPECT_CALL(mContext, GetFileContents(::testing::StrEq(procModulesPath))).WillRepeatedly(::testing::Return(Result<std::string>(procModulesPositiveOutput)));

    // Set up the expectation for the modprobe command
    EXPECT_CALL(mContext, ExecuteCommand(::testing::HasSubstr(modprobeCommand))).WillRepeatedly(::testing::Return(Result<std::string>(modprobeNothingOutput)));

    KernelModuleUnavailableParams params;
    params.moduleName = "usb-storage";

    auto result = AuditKernelModuleUnavailable(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::Compliant);
}

TEST_F(EnsureKernelModuleTest, ModuleFoundInProcModules)
{
    CreateModulesTree(mContext, {"usb-storage.ko"});

    // Set up the expectation for the proc modules read showing the module is loaded
    EXPECT_CALL(mContext, GetFileContents(::testing::StrEq(procModulesPath))).WillRepeatedly(::testing::Return(Result<std::string>(procModulesPositiveOutput)));

    // Set up the expectation for the modprobe command
    EXPECT_CALL(mContext, ExecuteCommand(::testing::HasSubstr(modprobeCommand))).WillRepeatedly(::testing::Return(Result<std::string>(modprobeNothingOutput)));

    KernelModuleUnavailableParams params;
    params.moduleName = "usb-storage";

    auto result = AuditKernelModuleUnavailable(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::NonCompliant);
}

TEST_F(EnsureKernelModuleTest, NoAlias)
{
    CreateModulesTree(mContext, {"usb-storage.ko"});

    // Set up the expectation for the proc modules read
    EXPECT_CALL(mContext, GetFileContents(::testing::StrEq(procModulesPath))).WillRepeatedly(::testing::Return(Result<std::string>(procModulesPositiveOutput)));

    // Set up the expectation for the modprobe command with blocklist output
    EXPECT_CALL(mContext, ExecuteCommand(::testing::HasSubstr(modprobeCommand))).WillRepeatedly(::testing::Return(Result<std::string>(modprobeBlocklistOutput)));

    KernelModuleUnavailableParams params;
    params.moduleName = "usb-storage";

    auto result = AuditKernelModuleUnavailable(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::NonCompliant);
}

TEST_F(EnsureKernelModuleTest, NoBlocklist)
{
    CreateModulesTree(mContext, {"usb-storage.ko"});

    // Set up the expectation for the proc modules read
    EXPECT_CALL(mContext, GetFileContents(::testing::StrEq(procModulesPath))).WillRepeatedly(::testing::Return(Result<std::string>(procModulesNegativeOutput)));

    // Set up the expectation for the modprobe command with alias output
    EXPECT_CALL(mContext, ExecuteCommand(::testing::HasSubstr(modprobeCommand))).WillRepeatedly(::testing::Return(Result<std::string>(modprobeAliasOutput)));

    KernelModuleUnavailableParams params;
    params.moduleName = "usb-storage";

    auto result = AuditKernelModuleUnavailable(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::NonCompliant);
}

TEST_F(EnsureKernelModuleTest, ModuleBlocked)
{
    CreateModulesTree(mContext, {"usb-storage.ko"});

    // Set up the expectation for the proc modules read
    EXPECT_CALL(mContext, GetFileContents(::testing::StrEq(procModulesPath))).WillRepeatedly(::testing::Return(Result<std::string>(procModulesNegativeOutput)));

    // Set up the expectation for the modprobe command with blocked output
    EXPECT_CALL(mContext, ExecuteCommand(::testing::HasSubstr(modprobeCommand))).WillRepeatedly(::testing::Return(Result<std::string>(modprobeBlockedOutput)));

    KernelModuleUnavailableParams params;
    params.moduleName = "usb-storage";

    auto result = AuditKernelModuleUnavailable(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::Compliant);
}

TEST_F(EnsureKernelModuleTest, OverlayedModuleNotBlocked)
{
    CreateModulesTree(mContext, {"usb-storage_overlay.ko"});

    // Set up the expectation for the proc modules read
    EXPECT_CALL(mContext, GetFileContents(::testing::StrEq(procModulesPath))).WillRepeatedly(::testing::Return(Result<std::string>(procModulesNegativeOutput)));

    // Set up the expectation for the modprobe command with blocked output
    EXPECT_CALL(mContext, ExecuteCommand(::testing::HasSubstr(modprobeCommand))).WillRepeatedly(::testing::Return(Result<std::string>(modprobeBlockedOutput)));

    KernelModuleUnavailableParams params;
    params.moduleName = "usb-storage";

    auto result = AuditKernelModuleUnavailable(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::NonCompliant);
}

TEST_F(EnsureKernelModuleTest, OverlayedModuleBlocked)
{
    CreateModulesTree(mContext, {"usb-storage_overlay.ko"});

    // Set up the expectation for the proc modules read
    EXPECT_CALL(mContext, GetFileContents(::testing::StrEq(procModulesPath))).WillRepeatedly(::testing::Return(Result<std::string>(procModulesNegativeOutput)));

    // Set up the expectation for the modprobe command with blocked overlay output
    EXPECT_CALL(mContext, ExecuteCommand(::testing::HasSubstr(modprobeCommand))).WillRepeatedly(::testing::Return(Result<std::string>(modprobeBlockedOverlayOutput)));

    KernelModuleUnavailableParams params;
    params.moduleName = "usb-storage";

    auto result = AuditKernelModuleUnavailable(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::Compliant);
}

TEST_F(EnsureKernelModuleTest, DashModuleNameMatchesUnderscoreFilename)
{
    // Filesystem has underscore filename, module name uses dashes
    CreateModulesTree(mContext, {"firewire_core.ko"});

    EXPECT_CALL(mContext, GetFileContents(::testing::StrEq(procModulesPath))).WillRepeatedly(::testing::Return(Result<std::string>(procModulesNegativeOutput)));
    EXPECT_CALL(mContext, ExecuteCommand(::testing::HasSubstr(modprobeCommand))).WillRepeatedly(::testing::Return(Result<std::string>(modprobeNothingOutput)));

    KernelModuleUnavailableParams params;
    params.moduleName = "firewire-core";

    auto result = AuditKernelModuleUnavailable(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    // Module found in filesystem => NonCompliant (not blocked by modprobe)
    ASSERT_EQ(result.Value(), Status::NonCompliant);
}

TEST_F(EnsureKernelModuleTest, DashModuleNameNoMatchWhenFilenameIsDifferent)
{
    // Filesystem has a different module, dash name should not match
    CreateModulesTree(mContext, {"usb_storage.ko"});

    EXPECT_CALL(mContext, GetFileContents(::testing::StrEq(procModulesPath))).WillRepeatedly(::testing::Return(Result<std::string>(procModulesNegativeOutput)));
    EXPECT_CALL(mContext, ExecuteCommand(::testing::HasSubstr(modprobeCommand))).WillRepeatedly(::testing::Return(Result<std::string>(modprobeNothingOutput)));

    KernelModuleUnavailableParams params;
    params.moduleName = "firewire-core";

    auto result = AuditKernelModuleUnavailable(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    // Module not found in filesystem => Compliant
    ASSERT_EQ(result.Value(), Status::Compliant);
}

TEST_F(EnsureKernelModuleTest, DashOverlayModuleMatchesUnderscoreFilename)
{
    // Overlay module stored with underscores should be found when searching with dashes
    CreateModulesTree(mContext, {"firewire_core_overlay.ko"});

    EXPECT_CALL(mContext, GetFileContents(::testing::StrEq(procModulesPath))).WillRepeatedly(::testing::Return(Result<std::string>(procModulesNegativeOutput)));
    EXPECT_CALL(mContext, ExecuteCommand(::testing::HasSubstr(modprobeCommand))).WillRepeatedly(::testing::Return(Result<std::string>(modprobeNothingOutput)));

    KernelModuleUnavailableParams params;
    params.moduleName = "firewire-core";

    auto result = AuditKernelModuleUnavailable(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    // Overlay module found => NonCompliant (not blocked)
    ASSERT_EQ(result.Value(), Status::NonCompliant);
}

TEST_F(EnsureKernelModuleTest, UnderscoreModuleNameStillMatchesUnderscoreFilename)
{
    // When module name already uses underscores, it should still match
    CreateModulesTree(mContext, {"usb_storage.ko"});

    EXPECT_CALL(mContext, GetFileContents(::testing::StrEq(procModulesPath))).WillRepeatedly(::testing::Return(Result<std::string>(procModulesNegativeOutput)));
    EXPECT_CALL(mContext, ExecuteCommand(::testing::HasSubstr(modprobeCommand))).WillRepeatedly(::testing::Return(Result<std::string>(modprobeNothingOutput)));

    KernelModuleUnavailableParams params;
    params.moduleName = "usb-storage";

    auto result = AuditKernelModuleUnavailable(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::NonCompliant);
}

TEST_F(EnsureKernelModuleTest, UnderscoreNameMatchesDashFilename)
{
    CreateModulesTree(mContext, {"firewire-core.ko.xz"});
    EXPECT_CALL(mContext, GetFileContents(::testing::StrEq(procModulesPath))).WillRepeatedly(::testing::Return(Result<std::string>(procModulesNegativeOutput)));
    EXPECT_CALL(mContext, ExecuteCommand(::testing::HasSubstr(modprobeCommand))).WillRepeatedly(::testing::Return(Result<std::string>(modprobeNothingOutput)));
    KernelModuleUnavailableParams params;
    params.moduleName = "firewire_core";
    auto result = AuditKernelModuleUnavailable(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    EXPECT_EQ(result.Value(), Status::NonCompliant);
}

TEST_F(EnsureKernelModuleTest, UnderscoreNameRequiresMaskForRunningDashModule)
{
    CreateModulesTree(mContext, {"firewire-core.ko.xz"});
    EXPECT_CALL(mContext, GetFileContents(::testing::StrEq(procModulesPath))).WillRepeatedly(::testing::Return(Result<std::string>(procModulesNegativeOutput)));
    const std::string blocked =
        "black"
        "list firewire-core\n";
    EXPECT_CALL(mContext, ExecuteCommand(::testing::HasSubstr(modprobeCommand)))
        .WillOnce(::testing::Return(Result<std::string>(blocked)))
        .WillOnce(::testing::Return(Result<std::string>(blocked + "install firewire-core /bin/false\n")));
    KernelModuleUnavailableParams params;
    params.moduleName = "firewire_core";
    auto result = AuditKernelModuleUnavailable(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    EXPECT_EQ(result.Value(), Status::NonCompliant);
    result = AuditKernelModuleUnavailable(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    EXPECT_EQ(result.Value(), Status::Compliant);
}

TEST_F(EnsureKernelModuleTest, ExactDashFilenameStillMatches)
{
    // When the .ko file itself uses dashes (unusual but possible), exact match still works
    CreateModulesTree(mContext, {"firewire-core.ko"});

    EXPECT_CALL(mContext, GetFileContents(::testing::StrEq(procModulesPath))).WillRepeatedly(::testing::Return(Result<std::string>(procModulesNegativeOutput)));
    EXPECT_CALL(mContext, ExecuteCommand(::testing::HasSubstr(modprobeCommand))).WillRepeatedly(::testing::Return(Result<std::string>(modprobeNothingOutput)));

    KernelModuleUnavailableParams params;
    params.moduleName = "firewire-core";

    auto result = AuditKernelModuleUnavailable(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::NonCompliant);
}

TEST_F(EnsureKernelModuleTest, ModuleOnlyInNonRunningKernelNeedsOnlyBlocklist)
{
    // Module exists in an installed kernel that is NOT the running one. Per CIS, only
    // deny-listing is required in that case; the install/mask line must not be required.
    CreateModulesTree(mContext, {"usb-storage.ko"}, "5.15.test", "6.99.running");

    EXPECT_CALL(mContext, GetFileContents(::testing::StrEq(procModulesPath))).WillRepeatedly(::testing::Return(Result<std::string>(procModulesNegativeOutput)));
    // Deny-listed but no install/mask line present.
    EXPECT_CALL(mContext, ExecuteCommand(::testing::HasSubstr(modprobeCommand))).WillRepeatedly(::testing::Return(Result<std::string>(modprobeBlocklistOutput)));

    KernelModuleUnavailableParams params;
    params.moduleName = "usb-storage";

    auto result = AuditKernelModuleUnavailable(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::Compliant);
}
