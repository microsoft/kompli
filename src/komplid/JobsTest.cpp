// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.
#include "Jobs.hpp"
#include <filesystem>
#include <gtest/gtest.h>
#include <sys/stat.h>

namespace komplid
{
namespace
{
namespace fs = std::filesystem;
class JobsTest : public testing::Test
{
protected:
    fs::path dir = fs::temp_directory_path() / ("jobs-test-" + NewUuid());
    std::mutex mutex;
    std::unique_ptr<Catalog> catalog;
    std::string plan;

    void SetUp() override
    {
        ASSERT_EQ(0, mkdir(dir.c_str(), 0700));
        catalog.reset(new Catalog(dir / "state", dir / "static", 8 * 1024 * 1024));
        const auto definition = R"({"apiVersion":"v1","kind":"BenchmarkDefinition","metadata":{"name":"example",
          "labels":{"framework":"cis","distribution":"ubuntu","distributionVersion":"24.04"},
          "annotations":{"benchmarkVersion":"1"}},"spec":{"version":"1.0.0","rules":[{"ruleName":"Example",
          "title":"One","id":"a","ruleId":"first","tags":[],"metadata":{},"payload":{"audit":{},"remediate":{},"parameters":{}}}]}})";
        auto b = catalog->BenchmarkPut(definition).at("uuid").get<std::string>();
        plan = catalog->PlanPut(catalog->PlanDefault(b).dump(), "admin").at("uuid");
    }

    void TearDown() override { fs::remove_all(dir); }
    Json Wait(Jobs& jobs, const std::string& id, const char* state)
    {
        auto until = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        do {
            auto j = jobs.Get(id);
            if (j["state"] == state)
                return j;
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        } while (std::chrono::steady_clock::now() < until);
        throw std::runtime_error(jobs.Get(id).dump());
    }
};

TEST_F(JobsTest, QueuedSnapshotSurvivesRestartButRunningJobIsNeverReplayed)
{
    const auto executable = (dir / "worker").string();
    AtomicWrite(executable, "#!/bin/sh\nexec /bin/sleep 30\n");
    ASSERT_EQ(0, chmod(executable.c_str(), 0700));
    std::string first, second;
    auto allowed = [](const std::string& id){ return id == "executor"; };
    {
        Jobs jobs(*catalog, mutex, allowed, 1, 8192, 60, executable);
        first = jobs.Execute(plan, "executor").at("uuid");
        Wait(jobs, first, "RUNNING");
        second = jobs.Execute(plan, "executor").at("uuid");
        EXPECT_EQ("QUEUED", jobs.Get(second)["state"]);
        EXPECT_THROW(jobs.Execute(plan, "executor"), std::system_error);
    }
    // Simulate the durable record left by an unclean shutdown.
    auto record = dir / "state/jobs" / first / "job.json";
    auto j = Json::parse(ReadFile(record, 65536));
    j["state"] = "RUNNING";
    AtomicWrite(record, j.dump());
    AtomicWrite(executable, "#!/bin/sh\nprintf '%s\\n' '{\"status\":\"NonCompliant\"}'\n");
    ASSERT_EQ(0, chmod(executable.c_str(), 0700));
    Jobs restarted(*catalog, mutex, allowed, 1, 8192, 60, executable);
    EXPECT_EQ("INTERRUPTED", restarted.Get(first)["state"]);
    EXPECT_EQ("NonCompliant", Wait(restarted, second, "SUCCEEDED")["report"]["status"]);
}

TEST_F(JobsTest, RevocationAndOversizedReportAreFailuresNotComplianceFindings)
{
    const auto executable = (dir / "worker").string();
    AtomicWrite(executable, "#!/bin/sh\nprintf '%1024s' a\n");
    ASSERT_EQ(0, chmod(executable.c_str(), 0700));
    Jobs jobs(*catalog, mutex, [](const auto& principal){ return principal == "executor"; }, 2, 512, 10, executable);
    auto revoked = jobs.Execute(plan, "revoked").at("uuid").get<std::string>();
    auto denied = Wait(jobs, revoked, "FAILED");
    EXPECT_FALSE(denied.contains("startedAt"));
    auto allowed = jobs.Execute(plan, "executor").at("uuid").get<std::string>();
    auto failed = Wait(jobs, allowed, "FAILED");
    EXPECT_TRUE(failed.contains("startedAt"));
    EXPECT_FALSE(failed.contains("report"));
}
}
}
