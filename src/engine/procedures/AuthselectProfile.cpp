// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <AuthselectProfile.h>
#include <StringTools.h>
#include <sstream>

namespace Kompli
{
Result<Status> AuditAuthselectProfile(IndicatorsTree& indicators, ContextInterface& context)
{
    const auto selection = context.ExecuteCommand("authselect current");
    if (!selection.HasValue())
    {
        return indicators.NonCompliant("Cannot query the selected authselect profile");
    }
    std::istringstream lines(selection.Value());
    std::string line;
    while (std::getline(lines, line))
    {
        if (line.compare(0, 11, "Profile ID:") == 0)
        {
            if (TrimWhiteSpaces(line.substr(11)).empty())
            {
                break;
            }
            if (!context.ExecuteCommand("authselect check").HasValue())
            {
                return indicators.NonCompliant("The selected authselect profile failed its consistency check");
            }
            return indicators.Compliant("The selected authselect profile is consistent");
        }
    }
    return indicators.NonCompliant("No active authselect profile ID");
}
} // namespace Kompli
