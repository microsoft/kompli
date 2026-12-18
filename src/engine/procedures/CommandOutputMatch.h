// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#ifndef KOMPLI_PROCEDURES_COMMAND_OUTPUT_MATCH_H
#define KOMPLI_PROCEDURES_COMMAND_OUTPUT_MATCH_H

#include <Evaluator.h>

namespace Kompli
{
enum class RegexType
{
    /// Perl regex (default)
    /// label: P
    Perl,

    /// Extended regex
    /// label: E
    Extended,

    /// Perl regex inverted
    /// label: Pv
    PerlInverted,

    /// Extended regex inverted
    /// label: Ev
    ExtendedInverted,
};

struct CommandOutputMatchParams
{
    /// Command to be executed
    std::string command;

    /// Awk transformation in the middle, optional
    Optional<std::string> awk;

    /// Regex to be matched
    std::string pattern;

    /// Type of regex, P for Perl (default) or E for Extended
    Optional<RegexType> type = RegexType::Perl;

    /// Require a successful boot-entry query and no matching output line
    Optional<bool> noneMatches;
};

Result<Status> AuditCommandOutputMatch(const CommandOutputMatchParams& params, IndicatorsTree& indicators, ContextInterface& context);

struct ProcessDomainReportParams
{
    /// Exact process security domain to count without reporting process details
    /// pattern: ^[A-Za-z0-9_]+$
    std::string domain;
};

Result<Status> AuditProcessDomainReport(const ProcessDomainReportParams& params, IndicatorsTree& indicators, ContextInterface& context);
} // namespace Kompli
#endif // KOMPLI_PROCEDURES_COMMAND_OUTPUT_MATCH_H
