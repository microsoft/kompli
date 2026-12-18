// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#include <BenchmarkFormatter.hpp>
#include <BenchmarkInfo.h>
#include <DistributionInfo.h>
#include <Evaluator.h>
#include <Resource.hpp>
#include <gtest/gtest.h>
#include <map>
#include <parson.h>
#include <regex>
#include <string>

using Kompli::Action;
using Kompli::Architecture;
using Kompli::DistributionInfo;
using Kompli::LinuxDistribution;
using Kompli::Status;
using Kompli::BenchmarkFormatters::BenchmarkFormatter;
using Kompli::BenchmarkFormatters::SkippedRules;
using Kompli::BenchmarkIO::Resource;

namespace
{
// Minimal DistributionInfo suitable for unit tests.
DistributionInfo TestDistribution()
{
    return DistributionInfo{};
}

Resource MakeResource(const std::string& id, const std::string& resourceID, const std::string& ruleName)
{
    Resource r;
    r.benchmarkInfo.framework = "cis";
    r.benchmarkInfo.distribution = LinuxDistribution::Ubuntu;
    r.benchmarkInfo.version = "22.04";
    r.benchmarkInfo.benchmarkVersion = "v2.0.0";
    r.resourceID = resourceID;
    r.ruleName = ruleName;
    r.id = id;
    r.ruleId = "rule-" + id;
    return r;
}

// Owns a parsed JSON document and exposes the root object.
struct ParsedJson
{
    JSON_Value* value = nullptr;
    JSON_Object* object = nullptr;

    explicit ParsedJson(const std::string& text)
        : value(json_parse_string(text.c_str()))
    {
        if (value != nullptr)
        {
            object = json_value_get_object(value);
        }
    }
    ~ParsedJson()
    {
        if (value != nullptr)
        {
            json_value_free(value);
        }
    }
    ParsedJson(const ParsedJson&) = delete;
    ParsedJson& operator=(const ParsedJson&) = delete;
    ParsedJson(ParsedJson&& other) noexcept
        : value(other.value),
          object(other.object)
    {
        other.value = nullptr;
        other.object = nullptr;
    }
    ParsedJson& operator=(ParsedJson&& other) noexcept
    {
        if (this == &other)
        {
            return *this;
        }

        if (value != nullptr)
        {
            json_value_free(value);
        }
        value = other.value;
        object = other.object;
        other.value = nullptr;
        other.object = nullptr;
        return *this;
    }
};
} // namespace

TEST(BenchmarkFormatterTest, EnvelopeContainsRequiredTopLevelFields)
{
    auto formatterResult = BenchmarkFormatter::Begin(TestDistribution());
    ASSERT_TRUE(formatterResult.HasValue());
    auto& formatter = formatterResult.Value();
    auto result = std::move(formatter).Finish(Status::Compliant);
    ASSERT_TRUE(result.HasValue()) << result.Error().message;

    ParsedJson doc(result.Value());
    ASSERT_NE(doc.object, nullptr) << "output is not valid JSON: " << result.Value();

    EXPECT_NE(json_object_get_string(doc.object, "timestamp"), nullptr);
    // Validate timestamp is ISO 8601 UTC: YYYY-MM-DDTHH:MM:SSZ
    {
        const char* ts = json_object_get_string(doc.object, "timestamp");
        ASSERT_NE(ts, nullptr);
        EXPECT_TRUE(std::regex_match(ts, std::regex(R"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z)"))) << "timestamp not ISO 8601 UTC: " << ts;
    }
    // `action` is per-rule now (a single `run` can mix audit/remediate across
    // rules), not a top-level field - see AddEntryEmitsPerRuleAction below.
    EXPECT_EQ(json_object_has_value(doc.object, "action"), 0) << "action must not be a top-level field";
    EXPECT_EQ(json_value_get_type(json_object_get_value(doc.object, "host")), JSONObject);
    EXPECT_EQ(json_value_get_type(json_object_get_value(doc.object, "rules")), JSONArray);
    EXPECT_STREQ(json_object_get_string(doc.object, "status"), "Compliant");
    // durationMs is a number added by Finish.
    EXPECT_EQ(json_value_get_type(json_object_get_value(doc.object, "durationMs")), JSONNumber);
    EXPECT_GE(json_object_get_number(doc.object, "durationMs"), 0.0);
    // These were removed from the output.
    EXPECT_EQ(json_object_has_value(doc.object, "osconfigVersion"), 0);
    EXPECT_EQ(json_object_has_value(doc.object, "module"), 0);
}

TEST(BenchmarkFormatterTest, AddEntryEmitsPerRuleAction)
{
    auto formatterResult = BenchmarkFormatter::Begin(TestDistribution());
    ASSERT_TRUE(formatterResult.HasValue());
    auto& formatter = formatterResult.Value();
    ASSERT_FALSE(formatter.AddEntry(MakeResource("1.1", "1.1 Audit rule", "AuditRule"), Status::Compliant, "[]", {}, Action::Audit).HasValue());
    ASSERT_FALSE(formatter.AddEntry(MakeResource("1.2", "1.2 Remediate rule", "RemediateRule"), Status::NonCompliant, "[]", {}, Action::Remediate).HasValue());
    auto result = std::move(formatter).Finish(Status::NonCompliant);
    ASSERT_TRUE(result.HasValue()) << result.Error().message;

    ParsedJson doc(result.Value());
    ASSERT_NE(doc.object, nullptr);
    JSON_Array* rules = json_object_get_array(doc.object, "rules");
    ASSERT_EQ(json_array_get_count(rules), 2u);
    EXPECT_STREQ(json_object_get_string(json_array_get_object(rules, 0), "action"), "Audit");
    EXPECT_STREQ(json_object_get_string(json_array_get_object(rules, 1), "action"), "Remediation");
}

TEST(BenchmarkFormatterTest, HostBlockHasNoExtraFields)
{
    // host has additionalProperties:false in the schema — verify only the three
    // declared fields are present.
    auto formatterResult = BenchmarkFormatter::Begin(TestDistribution());
    ASSERT_TRUE(formatterResult.HasValue());
    auto& formatter = formatterResult.Value();
    auto result = std::move(formatter).Finish(Status::Compliant);
    ASSERT_TRUE(result.HasValue());

    ParsedJson doc(result.Value());
    ASSERT_NE(doc.object, nullptr);
    JSON_Object* host = json_object_get_object(doc.object, "host");
    ASSERT_NE(host, nullptr);
    EXPECT_EQ(json_object_get_count(host), 3u) << "host must have exactly arch, distribution, distributionVersion";
    EXPECT_NE(json_object_get_string(host, "arch"), nullptr);
    EXPECT_NE(json_object_get_string(host, "distribution"), nullptr);
    EXPECT_NE(json_object_get_string(host, "distributionVersion"), nullptr);
}

TEST(BenchmarkFormatterTest, NotApplicableOverallStatusIsLabelled)
{
    auto formatterResult = BenchmarkFormatter::Begin(TestDistribution());
    ASSERT_TRUE(formatterResult.HasValue());
    auto& formatter = formatterResult.Value();
    auto result = std::move(formatter).Finish(Status::NotApplicable);
    ASSERT_TRUE(result.HasValue());

    ParsedJson doc(result.Value());
    ASSERT_NE(doc.object, nullptr);
    EXPECT_STREQ(json_object_get_string(doc.object, "status"), "NotApplicable");
}

TEST(BenchmarkFormatterTest, HostBlockIsPopulatedFromDistributionInfo)
{
    DistributionInfo distInfo;
    distInfo.distribution = LinuxDistribution::Ubuntu;
    distInfo.architecture = Architecture::x86_64;
    distInfo.version = "22.04";
    auto formatterResult = BenchmarkFormatter::Begin(distInfo);
    ASSERT_TRUE(formatterResult.HasValue());
    auto& formatter = formatterResult.Value();
    auto result = std::move(formatter).Finish(Status::Compliant);
    ASSERT_TRUE(result.HasValue());

    ParsedJson doc(result.Value());
    ASSERT_NE(doc.object, nullptr);
    JSON_Object* host = json_object_get_object(doc.object, "host");
    ASSERT_NE(host, nullptr) << "host block missing";
    EXPECT_STREQ(json_object_get_string(host, "arch"), "x86_64");
    EXPECT_STREQ(json_object_get_string(host, "distribution"), "ubuntu");
    EXPECT_STREQ(json_object_get_string(host, "distributionVersion"), "22.04");
}

TEST(BenchmarkFormatterTest, AddEntryEmitsTitleIdRuleIdRuleNameStatus)
{
    auto formatterResult = BenchmarkFormatter::Begin(TestDistribution());
    ASSERT_TRUE(formatterResult.HasValue());
    auto& formatter = formatterResult.Value();
    auto entry = MakeResource("1.1.1", "1.1.1 Ensure something", "EnsureSomething");
    ASSERT_FALSE(formatter.AddEntry(entry, Status::Compliant, "[]", {}, Action::Audit).HasValue());
    auto result = std::move(formatter).Finish(Status::Compliant);
    ASSERT_TRUE(result.HasValue()) << result.Error().message;

    ParsedJson doc(result.Value());
    ASSERT_NE(doc.object, nullptr);
    JSON_Array* rules = json_object_get_array(doc.object, "rules");
    ASSERT_NE(rules, nullptr);
    ASSERT_EQ(json_array_get_count(rules), 1u);
    JSON_Object* rule = json_array_get_object(rules, 0);
    JSON_Object* benchmark = json_object_get_object(rule, "benchmark");
    ASSERT_NE(benchmark, nullptr);
    EXPECT_STREQ(json_object_get_string(benchmark, "framework"), "cis");
    EXPECT_STREQ(json_object_get_string(benchmark, "distribution"), "ubuntu");
    EXPECT_STREQ(json_object_get_string(benchmark, "distributionVersion"), "22.04");
    EXPECT_STREQ(json_object_get_string(benchmark, "benchmarkVersion"), "v2.0.0");
    ASSERT_NE(rule, nullptr);

    EXPECT_STREQ(json_object_get_string(rule, "title"), "1.1.1 Ensure something");
    EXPECT_STREQ(json_object_get_string(rule, "id"), "1.1.1");
    EXPECT_STREQ(json_object_get_string(rule, "ruleId"), "rule-1.1.1");
    EXPECT_STREQ(json_object_get_string(rule, "ruleName"), "EnsureSomething");
    EXPECT_STREQ(json_object_get_string(rule, "status"), "Compliant");
    EXPECT_EQ(json_value_get_type(json_object_get_value(rule, "indicators")), JSONArray);
    EXPECT_EQ(json_value_get_type(json_object_get_value(rule, "parameters")), JSONObject);
    // The legacy alias must be gone.
    EXPECT_EQ(json_object_has_value(rule, "resourceID"), 0) << "resourceID must be renamed to title";
}

TEST(BenchmarkFormatterTest, EqualTitlesAndEngineNamesRemainSeparateResults)
{
    auto formatterResult = BenchmarkFormatter::Begin(TestDistribution());
    ASSERT_TRUE(formatterResult.HasValue());
    auto& formatter = formatterResult.Value();
    ASSERT_FALSE(formatter.AddEntry(MakeResource("SV-1", "Same title", "SameTitle"), Status::Compliant, "[]", {}, Action::Audit).HasValue());
    ASSERT_FALSE(formatter.AddEntry(MakeResource("SV-2", "Same title", "SameTitle"), Status::NonCompliant, "[]", {}, Action::Audit).HasValue());
    auto result = std::move(formatter).Finish(Status::NonCompliant);
    ASSERT_TRUE(result.HasValue()) << result.Error().message;
    ParsedJson doc(result.Value());
    ASSERT_NE(doc.object, nullptr);
    JSON_Array* rules = json_object_get_array(doc.object, "rules");
    ASSERT_NE(rules, nullptr);
    ASSERT_EQ(json_array_get_count(rules), 2u);
    EXPECT_STREQ(json_object_get_string(json_array_get_object(rules, 0), "id"), "SV-1");
    EXPECT_STREQ(json_object_get_string(json_array_get_object(rules, 1), "id"), "SV-2");
    EXPECT_STREQ(json_object_get_string(json_array_get_object(rules, 0), "title"), "Same title");
    EXPECT_STREQ(json_object_get_string(json_array_get_object(rules, 1), "title"), "Same title");
    EXPECT_STREQ(json_object_get_string(json_array_get_object(rules, 0), "status"), "Compliant");
    EXPECT_STREQ(json_object_get_string(json_array_get_object(rules, 1), "status"), "NonCompliant");
}

TEST(BenchmarkFormatterTest, AddEntryEmitsTagsAndMetadata)
{
    auto formatterResult = BenchmarkFormatter::Begin(TestDistribution());
    ASSERT_TRUE(formatterResult.HasValue());
    auto& formatter = formatterResult.Value();
    auto entry = MakeResource("1.1.1", "1.1.1 Ensure something", "EnsureSomething");
    entry.tags = {"level:l1", "severity:critical"};
    entry.metadata.description = "desc";
    entry.metadata.rationale = "rat";
    entry.metadata.fixtext = "fix";
    entry.metadata.severity = "critical";
    entry.metadata.references = "ref";
    entry.metadata.additional["owner"] = "team";
    ASSERT_FALSE(formatter.AddEntry(entry, Status::Compliant, "[]", {}, Action::Audit).HasValue());
    auto result = std::move(formatter).Finish(Status::Compliant);
    ASSERT_TRUE(result.HasValue()) << result.Error().message;

    ParsedJson doc(result.Value());
    ASSERT_NE(doc.object, nullptr);
    JSON_Object* rule = json_array_get_object(json_object_get_array(doc.object, "rules"), 0);
    ASSERT_NE(rule, nullptr);

    JSON_Array* tags = json_object_get_array(rule, "tags");
    ASSERT_NE(tags, nullptr);
    ASSERT_EQ(json_array_get_count(tags), 2u);
    EXPECT_STREQ(json_array_get_string(tags, 0), "level:l1");
    EXPECT_STREQ(json_array_get_string(tags, 1), "severity:critical");

    JSON_Object* metadata = json_object_get_object(rule, "metadata");
    ASSERT_NE(metadata, nullptr);
    EXPECT_STREQ(json_object_get_string(metadata, "description"), "desc");
    EXPECT_STREQ(json_object_get_string(metadata, "rationale"), "rat");
    EXPECT_STREQ(json_object_get_string(metadata, "fixtext"), "fix");
    EXPECT_STREQ(json_object_get_string(metadata, "severity"), "critical");
    EXPECT_STREQ(json_object_get_string(metadata, "references"), "ref");
    EXPECT_STREQ(json_object_get_string(metadata, "owner"), "team");
}

TEST(BenchmarkFormatterTest, AddEntryPreservesAbsentAndEmptyMetadata)
{
    auto formatterResult = BenchmarkFormatter::Begin(TestDistribution());
    ASSERT_TRUE(formatterResult.HasValue());
    auto& formatter = formatterResult.Value();
    auto entry = MakeResource("1.1.1", "1.1.1 Rule", "Rule");
    entry.metadata.references = "";
    ASSERT_FALSE(formatter.AddEntry(entry, Status::Compliant, "[]", {}, Action::Audit).HasValue());
    auto result = std::move(formatter).Finish(Status::Compliant);
    ASSERT_TRUE(result.HasValue()) << result.Error().message;
    ParsedJson doc(result.Value());
    ASSERT_NE(doc.object, nullptr);
    JSON_Object* rule = json_array_get_object(json_object_get_array(doc.object, "rules"), 0);
    ASSERT_NE(rule, nullptr);
    JSON_Object* metadata = json_object_get_object(rule, "metadata");
    ASSERT_NE(metadata, nullptr);
    EXPECT_STREQ(json_object_get_string(metadata, "references"), "");
    EXPECT_EQ(json_object_has_value(metadata, "severity"), 0);
}

TEST(BenchmarkFormatterTest, IndicatorsPayloadIsEmbeddedVerbatim)
{
    auto formatterResult = BenchmarkFormatter::Begin(TestDistribution());
    ASSERT_TRUE(formatterResult.HasValue());
    auto& formatter = formatterResult.Value();
    auto entry = MakeResource("2.3", "2.3 Rule", "Rule");
    const std::string indicators = R"([{"message":"checked /etc/passwd","status":"Compliant"}])";
    ASSERT_FALSE(formatter.AddEntry(entry, Status::Compliant, indicators, {}, Action::Audit).HasValue());
    auto result = std::move(formatter).Finish(Status::Compliant);
    ASSERT_TRUE(result.HasValue());

    ParsedJson doc(result.Value());
    ASSERT_NE(doc.object, nullptr);
    JSON_Array* rules = json_object_get_array(doc.object, "rules");
    ASSERT_EQ(json_array_get_count(rules), 1u);
    JSON_Object* rule = json_array_get_object(rules, 0);
    JSON_Array* ind = json_object_get_array(rule, "indicators");
    ASSERT_NE(ind, nullptr);
    ASSERT_EQ(json_array_get_count(ind), 1u);
    JSON_Object* first = json_array_get_object(ind, 0);
    EXPECT_STREQ(json_object_get_string(first, "message"), "checked /etc/passwd");
    EXPECT_STREQ(json_object_get_string(first, "status"), "Compliant");
}

TEST(BenchmarkFormatterTest, NonCompliantEntryIsLabelled)
{
    auto formatterResult = BenchmarkFormatter::Begin(TestDistribution());
    ASSERT_TRUE(formatterResult.HasValue());
    auto& formatter = formatterResult.Value();
    auto entry = MakeResource("3.1", "3.1 Rule", "Rule");
    ASSERT_FALSE(formatter.AddEntry(entry, Status::NonCompliant, "[]", {}, Action::Audit).HasValue());
    auto result = std::move(formatter).Finish(Status::NonCompliant);
    ASSERT_TRUE(result.HasValue());

    ParsedJson doc(result.Value());
    JSON_Array* rules = json_object_get_array(doc.object, "rules");
    JSON_Object* rule = json_array_get_object(rules, 0);
    EXPECT_STREQ(json_object_get_string(rule, "status"), "NonCompliant");
}

TEST(BenchmarkFormatterTest, NotApplicableEntryIsLabelled)
{
    auto formatterResult = BenchmarkFormatter::Begin(TestDistribution());
    ASSERT_TRUE(formatterResult.HasValue());
    auto& formatter = formatterResult.Value();
    auto entry = MakeResource("4.1", "4.1 Rule", "Rule");
    ASSERT_FALSE(formatter.AddEntry(entry, Status::NotApplicable, "[]", {}, Action::Audit).HasValue());
    auto result = std::move(formatter).Finish(Status::Compliant);
    ASSERT_TRUE(result.HasValue());

    ParsedJson doc(result.Value());
    JSON_Array* rules = json_object_get_array(doc.object, "rules");
    JSON_Object* rule = json_array_get_object(rules, 0);
    EXPECT_STREQ(json_object_get_string(rule, "status"), "NotApplicable");
}

TEST(BenchmarkFormatterTest, SkippedEntryIsLabelledAndCarriesNoAction)
{
    auto formatterResult = BenchmarkFormatter::Begin(TestDistribution());
    ASSERT_TRUE(formatterResult.HasValue());
    auto& formatter = formatterResult.Value();
    auto entry = MakeResource("5.1", "5.1 Rule", "Rule");
    entry.tags = {"level:l1"};
    ASSERT_FALSE(formatter.AddSkippedEntry(entry, {}).HasValue());
    auto result = std::move(formatter).Finish(Status::Compliant);
    ASSERT_TRUE(result.HasValue()) << result.Error().message;

    ParsedJson doc(result.Value());
    ASSERT_NE(doc.object, nullptr);
    JSON_Array* rules = json_object_get_array(doc.object, "rules");
    ASSERT_EQ(json_array_get_count(rules), 1u);
    JSON_Object* rule = json_array_get_object(rules, 0);
    ASSERT_NE(rule, nullptr);

    EXPECT_STREQ(json_object_get_string(rule, "id"), "5.1");
    EXPECT_STREQ(json_object_get_string(rule, "status"), "Skipped");
    // No action applies - the rule was never executed.
    EXPECT_EQ(json_object_has_value(rule, "action"), 0) << "a Skipped entry must not carry an action";
    EXPECT_EQ(json_value_get_type(json_object_get_value(rule, "indicators")), JSONArray);
    EXPECT_EQ(json_array_get_count(json_object_get_array(rule, "indicators")), 0u);
    EXPECT_EQ(json_value_get_type(json_object_get_value(rule, "parameters")), JSONObject);
    JSON_Array* tags = json_object_get_array(rule, "tags");
    ASSERT_NE(tags, nullptr);
    ASSERT_EQ(json_array_get_count(tags), 1u);
    EXPECT_STREQ(json_array_get_string(tags, 0), "level:l1");
}

TEST(BenchmarkFormatterTest, OmitSkippedRulesKeepsExecutedEntriesIncludingNotApplicable)
{
    auto formatterResult = BenchmarkFormatter::Begin(TestDistribution(), SkippedRules::Omit);
    ASSERT_TRUE(formatterResult.HasValue());
    auto& formatter = formatterResult.Value();
    ASSERT_FALSE(formatter.AddEntry(MakeResource("1.1", "1.1 First", "First"), Status::NonCompliant, "[]", {}, Action::Audit).HasValue());
    ASSERT_FALSE(formatter.AddSkippedEntry(MakeResource("1.2", "1.2 Skipped", "Skipped"), {}).HasValue());
    ASSERT_FALSE(formatter.AddEntry(MakeResource("1.3", "1.3 Third", "Third"), Status::NotApplicable, "[]", {}, Action::Audit).HasValue());
    auto result = std::move(formatter).Finish(Status::NonCompliant);
    ASSERT_TRUE(result.HasValue());

    ParsedJson doc(result.Value());
    ASSERT_NE(doc.object, nullptr);
    EXPECT_STREQ(json_object_get_string(doc.object, "status"), "NonCompliant");
    JSON_Array* rules = json_object_get_array(doc.object, "rules");
    ASSERT_EQ(json_array_get_count(rules), 2u);
    JSON_Object* first = json_array_get_object(rules, 0);
    EXPECT_STREQ(json_object_get_string(first, "id"), "1.1");
    EXPECT_STREQ(json_object_get_string(first, "status"), "NonCompliant");
    JSON_Object* second = json_array_get_object(rules, 1);
    EXPECT_STREQ(json_object_get_string(second, "id"), "1.3");
    EXPECT_STREQ(json_object_get_string(second, "status"), "NotApplicable");
}

TEST(BenchmarkFormatterTest, MultipleEntriesArePreservedInOrder)
{
    auto formatterResult = BenchmarkFormatter::Begin(TestDistribution());
    ASSERT_TRUE(formatterResult.HasValue());
    auto& formatter = formatterResult.Value();
    ASSERT_FALSE(formatter.AddEntry(MakeResource("1.1", "1.1 First", "First"), Status::Compliant, "[]", {}, Action::Audit).HasValue());
    ASSERT_FALSE(formatter.AddEntry(MakeResource("1.2", "1.2 Second", "Second"), Status::NonCompliant, "[]", {}, Action::Audit).HasValue());
    auto result = std::move(formatter).Finish(Status::NonCompliant);
    ASSERT_TRUE(result.HasValue());

    ParsedJson doc(result.Value());
    ASSERT_NE(doc.object, nullptr);
    JSON_Array* rules = json_object_get_array(doc.object, "rules");
    ASSERT_EQ(json_array_get_count(rules), 2u);
    EXPECT_STREQ(json_object_get_string(json_array_get_object(rules, 0), "id"), "1.1");
    EXPECT_STREQ(json_object_get_string(json_array_get_object(rules, 1), "id"), "1.2");
}

TEST(BenchmarkFormatterTest, AddEntryRejectsNonArrayPayload)
{
    auto formatterResult = BenchmarkFormatter::Begin(TestDistribution());
    ASSERT_TRUE(formatterResult.HasValue());
    auto& formatter = formatterResult.Value();
    auto entry = MakeResource("1.1", "1.1 Rule", "Rule");
    // A JSON object (not an array) must be rejected.
    EXPECT_TRUE(formatter.AddEntry(entry, Status::Compliant, "{}", {}, Action::Audit).HasValue());
}

TEST(BenchmarkFormatterTest, AddEntryRejectsMalformedPayload)
{
    auto formatterResult = BenchmarkFormatter::Begin(TestDistribution());
    ASSERT_TRUE(formatterResult.HasValue());
    auto& formatter = formatterResult.Value();
    auto entry = MakeResource("1.1", "1.1 Rule", "Rule");
    EXPECT_TRUE(formatter.AddEntry(entry, Status::Compliant, "not json", {}, Action::Audit).HasValue());
}

TEST(BenchmarkFormatterTest, EffectiveParametersAreEmitted)
{
    auto formatterResult = BenchmarkFormatter::Begin(TestDistribution());
    ASSERT_TRUE(formatterResult.HasValue());
    auto& formatter = formatterResult.Value();
    auto entry = MakeResource("1.1", "1.1 Rule", "Rule");
    const std::map<std::string, std::string> params{{"mask", "0600"}, {"owner", "root"}};
    ASSERT_FALSE(formatter.AddEntry(entry, Status::Compliant, "[]", params, Action::Audit).HasValue());
    auto result = std::move(formatter).Finish(Status::Compliant);
    ASSERT_TRUE(result.HasValue());

    ParsedJson doc(result.Value());
    ASSERT_NE(doc.object, nullptr);
    JSON_Array* rules = json_object_get_array(doc.object, "rules");
    JSON_Object* rule = json_array_get_object(rules, 0);
    JSON_Object* p = json_object_get_object(rule, "parameters");
    ASSERT_NE(p, nullptr);
    EXPECT_STREQ(json_object_get_string(p, "mask"), "0600");
    EXPECT_STREQ(json_object_get_string(p, "owner"), "root");
}
