// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.
#pragma once

#include <nlohmann/json.hpp>

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>

namespace komplid
{
using Json = nlohmann::json;

void AtomicWrite(const std::string& path, const std::string& bytes);
std::string ReadFile(const std::string& path, std::size_t limit);
std::string NewUuid();
std::string Sha256(const std::string& bytes);
bool IsUuid(const std::string& uuid);
void SyncDir(const std::string& path);

// The caller owns the store lock and serializes catalog and job publication.
class Catalog
{
public:
    Catalog(std::string dynamicRoot, std::string staticRoot, uint64_t quota);
    const std::string& Root() const { return dynamicRoot_; }
    Json BenchmarkPut(const std::string& bytes);
    Json BenchmarkList() const;
    Json BenchmarkUpdate(const std::string& uuid, const std::string& bytes);
    Json PlanDefault(const std::string& uuid) const;
    Json PlanPut(const std::string& bytes, const std::string& principal);
    Json PlanList() const;
    Json Snapshot(const std::string& planUuid, const std::string& jobStagingDir) const;
    void CheckSpace(uint64_t additionalBytes) const;

private:
    struct Revision;
    struct Resolution;
    Revision Load(const std::string& uuid) const;
    Json ReadPlan(const std::string& uuid) const;
    Resolution Resolve(const Json& document, const std::string& finalDir) const;

    std::string dynamicRoot_;
    std::string staticRoot_;
    uint64_t quota_;
    // UUID -> (package-owned, accepted hash)
    std::map<std::string, std::pair<bool, std::string>> benchmarks_;
    std::map<std::string, std::string> planHashes_;
};
} // namespace komplid
