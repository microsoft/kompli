// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <AlgorithmList.h>
#include <StringTools.h>
#include <algorithm>
#include <cerrno>
#include <sstream>

namespace Kompli
{
namespace
{
bool IsIdentifier(const std::string& token)
{
    static const char characters[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-_.+@";
    if (token.empty() || token.size() > 128 || token.find_first_not_of(characters) != std::string::npos)
        return false;
    const auto lower = ToLower(token);
    return lower != "unknown" && lower != "auto" && lower != "default" && lower != "defaults";
}
} // namespace

Result<AlgorithmList> AlgorithmList::Make(const std::string& operation, const std::string& values)
{
    Operation op;
    if (operation == "all_in")
        op = Operation::AllIn;
    else if (operation == "any_in")
        op = Operation::AnyIn;
    else if (operation == "none_in")
        op = Operation::NoneIn;
    else
        return Error("Expected all_in, any_in or none_in for algorithm comparison", EINVAL);

    if (values.empty() || values.back() == ',')
        return Error("Empty algorithm in comparison list", EINVAL);
    AlgorithmList comparison(op);
    std::istringstream stream(values);
    std::string token;
    while (std::getline(stream, token, ','))
    {
        if (!IsIdentifier(token))
            return Error("Invalid algorithm identifier in comparison list", EINVAL);
        comparison.mValues.insert(ToLower(token));
    }
    return comparison;
}

Status AlgorithmList::Check(const std::vector<std::string>& tokens, const std::string& source, IndicatorsTree& indicators) const
{
    if (tokens.empty() || !std::all_of(tokens.begin(), tokens.end(), IsIdentifier))
        return indicators.NonCompliant(source + ": missing or unresolved algorithm evidence");

    for (const auto& token : tokens)
    {
        const bool found = mValues.count(ToLower(token)) != 0;
        if (mOperation == Operation::AllIn && !found)
            return indicators.NonCompliant(source + ": " + token + " is outside the reviewed list");
        if (mOperation == Operation::NoneIn && found)
            return indicators.NonCompliant(source + ": " + token + " is present");
        if (mOperation == Operation::AnyIn && found)
            return indicators.Compliant(source + ": " + token + " is present");
    }
    if (mOperation == Operation::AnyIn)
        return indicators.NonCompliant(source + ": none of the required algorithms is present");
    return indicators.Compliant(source + ": checked " + std::to_string(tokens.size()) + " algorithm(s)");
}
} // namespace Kompli
