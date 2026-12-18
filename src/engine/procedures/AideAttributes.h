#ifndef KOMPLI_PROCEDURES_AIDE_ATTRIBUTES_H
#define KOMPLI_PROCEDURES_AIDE_ATTRIBUTES_H

#include <Evaluator.h>

namespace Kompli
{
struct AideAttributesParams
{
    /// AIDE configuration file used to resolve effective selection rules
    std::string configPath;

    /// File whose canonical path is queried in the AIDE configuration
    std::string filename;

    /// Plus-separated attribute names that must all be enabled for the file
    std::string attributes;
};

Result<Status> AuditAideAttributes(const AideAttributesParams& params, IndicatorsTree& indicators, ContextInterface& context);
Result<Status> RemediateAideAttributes(const AideAttributesParams& params, IndicatorsTree& indicators, ContextInterface& context);

struct AideReportDestinationParams
{
    /// Required URL scheme including its trailing colon
    /// pattern: ^[A-Za-z][A-Za-z0-9+.-]*:$
    std::string scheme;
};

Result<Status> AuditAideReportDestination(const AideReportDestinationParams& params, IndicatorsTree& indicators, ContextInterface& context);
} // namespace Kompli

#endif
