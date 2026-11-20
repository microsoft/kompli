// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.
#include "Catalog.hpp"

#include <gtest/gtest.h>
#include <filesystem>
#include <sys/stat.h>

namespace komplid
{
namespace
{
namespace fs = std::filesystem;
const std::string definition = R"({
 "apiVersion":"v1","kind":"BenchmarkDefinition",
 "metadata":{"name":"example","labels":{"framework":"cis","distribution":"ubuntu","distributionVersion":"22.04"},
             "annotations":{"benchmarkVersion":"v2.3.4"}},
 "spec":{"version":"1.0.0","rules":[
  {"ruleName":"Example","title":"One","id":"a","ruleId":"first","tags":[],"metadata":{},
   "payload":{"audit":{},"remediate":{},"parameters":{"point":"/srv"}},
   "parameterMetadata":{"point":{"type":"string","default":"/srv"}}},
  {"ruleName":"Example","title":"Two","id":"b","ruleId":"second","tags":[],"metadata":{},
   "payload":{"audit":{},"remediate":{},"parameters":{}}}
 ]}})";

class CatalogTest : public testing::Test
{
protected:
    fs::path base = fs::temp_directory_path() / ("catalog-test-" + NewUuid());
    fs::path dynamic = base / "dynamic";
    fs::path packaged = base / "static";
    static constexpr uint64_t quota = 1 << 20;
    void SetUp() override { ASSERT_EQ(0, ::mkdir(base.c_str(), 0700)); }
    void TearDown() override { fs::remove_all(base); }
};

TEST_F(CatalogTest, ImmutablePlanSurvivesRestartAndSnapshotRename)
{
    Catalog c(dynamic, packaged, quota);
    auto uuid = c.BenchmarkPut(definition).at("uuid").get<std::string>();
    auto doc = c.PlanDefault(uuid);
    auto& rules = doc["benchmarks"][0]["rules"];
    ASSERT_EQ("/srv", rules["a"]["parameters"]["point"]);
    rules.erase("b");
    auto planId = c.PlanPut(doc.dump(), "admin").at("uuid").get<std::string>();
    Catalog reopened(dynamic, packaged, quota);
    ASSERT_EQ(doc, reopened.PlanList().at(0).at("plan"));
    EXPECT_EQ(Sha256(definition), reopened.BenchmarkList().at(0).at("sha256"));

    fs::path stage = dynamic / "job.tmp";
    fs::create_directory(stage);
    auto snapshot = reopened.Snapshot(planId, stage);
    EXPECT_EQ(1, snapshot["totalRules"]);
    EXPECT_EQ(1, snapshot["skippedRules"]);
    fs::rename(stage, dynamic / "job");
    auto offline = Json::parse(ReadFile(dynamic / "job/plan.json", quota));
    auto file = offline.at("benchmarks").at(0).at("file").get<std::string>();
    EXPECT_EQ((dynamic / "job" / (uuid + ".json")).string(), file);
    EXPECT_EQ(definition, ReadFile(file, quota));
}

TEST_F(CatalogTest, StaticActivationRejectsAValidReplacement)
{
    std::string uuid = NewUuid();
    auto dir = packaged / "benchmarks" / uuid;
    fs::create_directories(dir / "revisions");
    auto activate = [&](const std::string& bytes) {
        std::string hash = Sha256(bytes);
        AtomicWrite(dir / "revisions" / (hash + ".json"), bytes);
        AtomicWrite(dir / "current.json", Json{{"uuid", uuid}, {"sha256", hash}}.dump());
    };
    activate(definition);
    Catalog catalog(dynamic, packaged, quota);
    activate(definition + "\n");
    EXPECT_THROW(catalog.PlanDefault(uuid), std::system_error);
    EXPECT_THROW(Catalog(dynamic, packaged, quota), std::system_error);
}

TEST_F(CatalogTest, QuotaFailureDoesNotPublishOrPartiallyCopySnapshot)
{
    Catalog catalog(dynamic, packaged, quota);
    auto uuid = catalog.BenchmarkPut(definition)["uuid"].get<std::string>();
    auto id = catalog.PlanPut(catalog.PlanDefault(uuid).dump(), "admin")["uuid"].get<std::string>();
    uint64_t used = 0;
    for (auto& entry : fs::recursive_directory_iterator(dynamic))
        if (entry.is_regular_file()) used += entry.file_size();
    Catalog limited(dynamic, packaged, used + definition.size());
    fs::path stage = dynamic / "job.tmp";
    fs::create_directory(stage);
    EXPECT_THROW(limited.BenchmarkPut(definition), std::system_error);
    EXPECT_THROW(limited.Snapshot(id, stage), std::system_error);
    EXPECT_TRUE(fs::is_empty(stage));
    EXPECT_EQ(1u, limited.BenchmarkList().size());
}

TEST_F(CatalogTest, RejectsAlteredRevisionAndLinkSubstitution)
{
    Catalog c(dynamic, packaged, quota);
    auto uuid = c.BenchmarkPut(definition)["uuid"].get<std::string>();
    auto revision = dynamic / "benchmarks" / uuid / "revisions" / (Sha256(definition) + ".json");
    AtomicWrite(revision, definition + " ");
    EXPECT_THROW(Catalog(dynamic, packaged, quota), std::system_error);
    fs::remove(revision);
    auto side = base / "other.json";
    AtomicWrite(side, definition);
    fs::create_symlink(side, revision);
    EXPECT_THROW(c.BenchmarkList(), std::system_error);
    fs::remove(revision);
    fs::create_hard_link(side, revision);
    EXPECT_THROW(c.BenchmarkList(), std::system_error);
}
} // namespace
} // namespace komplid
