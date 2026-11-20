// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.
#include "Catalog.hpp"
#include "Runner.hpp"
#include <fcntl.h>
#include <iostream>
#include <sys/stat.h>

int main(int argc, char** argv)
{
    using namespace ComplianceEngine;
    using namespace ComplianceEngine::Kompli;
    if (argc != 2 || fcntl(3, F_SETFD, FD_CLOEXEC) < 0)
    {
        std::cerr << "komplid-worker requires a job directory and execution lock\n";
        return 1;
    }
    umask(0077);
    const std::string dir(argv[1]);
    auto plan = ParsePlanFile(dir + "/plan.json", nullptr);
    if (!plan.HasValue())
    {
        std::cerr << plan.Error().message << '\n';
        return 1;
    }
    auto checkpoint = [&](const RuleProgress& progress) -> Optional<Error> {
        try
        {
            komplid::AtomicWrite(dir + "/progress.json", komplid::Json({
                {"finishedRules", progress.finishedRules}, {"skippedRules", progress.skippedRules},
                {"currentFile", progress.currentFile}, {"currentId", progress.currentId}}).dump());
            return {};
        }
        catch (const std::system_error& error) { return Error(error.what(), error.code().value()); }
    };
    return RunPlan(plan.Value(), RunSettings{}, std::cout, checkpoint);
}
