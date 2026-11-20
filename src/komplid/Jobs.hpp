// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.
#pragma once

#include "Catalog.hpp"
#include <atomic>
#include <condition_variable>
#include <functional>
#include <map>
#include <mutex>
#include <thread>

namespace komplid
{
class Jobs
{
public:
    Jobs(Catalog&, std::mutex&, std::function<bool(const std::string&)>, size_t queueDepth,
        size_t reportBytes, unsigned timeoutSeconds);
    Jobs(Catalog&, std::mutex&, std::function<bool(const std::string&)>, size_t queueDepth,
        size_t reportBytes, unsigned timeoutSeconds, std::string workerExecutable);
    ~Jobs();
    Json Execute(const std::string& planUuid, const std::string& principal);
    Json Get(const std::string& uuid);

private:
    Catalog& catalog;
    std::mutex& mutex;
    const std::function<bool(const std::string&)> canExecute;
    const size_t queueDepth, reportBytes;
    const unsigned timeoutSeconds;
    const std::string root, workerExecutable;
    uint64_t sequence = 0;
    std::map<uint64_t, std::string> queued;
    std::condition_variable changed;
    std::atomic<bool> stopping{false};
    std::exception_ptr storageError;
    std::thread worker;
    int executionLock = -1;

    void Recover();
    void Loop();
    Json Load(const std::string& uuid) const;
    void Save(const Json& job);
    void VerifySnapshot(const Json& job) const;
    std::string Run(const std::string& dir);
};
}
