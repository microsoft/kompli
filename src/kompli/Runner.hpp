// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#ifndef KOMPLI_RUNNER_HPP
#define KOMPLI_RUNNER_HPP

#include "Plan.hpp"

#include <chrono>
#include <functional>
#include <ostream>

namespace Kompli
{
namespace Cli
{
struct RunSettings
{
    Optional<std::string> logFile;
    bool continueOnError = false;
    bool verbose = false;
    bool debug = false;
    bool telemetryEnabled = false;
#ifdef BUILD_TELEMETRY
    std::chrono::system_clock::time_point createdAt = std::chrono::system_clock::now();
    std::chrono::steady_clock::time_point beginAt = std::chrono::steady_clock::now();
#endif
};

struct RuleProgress
{
    size_t finishedRules = 0;
    size_t skippedRules = 0;
    std::string currentId;
    std::string currentFile;
};

// A checkpoint failure stops the run before the next rule can execute.
using ProgressCallback = std::function<Optional<Error>(const RuleProgress&)>;

int RunPlan(const Plan& plan, const RunSettings& settings, std::ostream& output, const ProgressCallback& checkpoint = {});
} // namespace Cli
} // namespace Kompli
#endif
