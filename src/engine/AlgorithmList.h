// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#ifndef KOMPLI_ALGORITHM_LIST_H
#define KOMPLI_ALGORITHM_LIST_H

#include <Indicators.h>
#include <Result.h>
#include <set>
#include <string>
#include <vector>

namespace Kompli
{
// Compare whole protocol identifiers. Which identifiers belong in a policy is up to the definition.
class AlgorithmList
{
public:
    static Result<AlgorithmList> Make(const std::string& operation, const std::string& values);
    Status Check(const std::vector<std::string>& tokens, const std::string& source, IndicatorsTree& indicators) const;

private:
    enum class Operation
    {
        AllIn,
        AnyIn,
        NoneIn
    };

    explicit AlgorithmList(Operation operation)
        : mOperation(operation)
    {
    }
    Operation mOperation;
    std::set<std::string> mValues;
};
} // namespace Kompli

#endif // KOMPLI_ALGORITHM_LIST_H
