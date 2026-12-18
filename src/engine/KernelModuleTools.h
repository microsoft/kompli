// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#ifndef KERNELMODULETOOLS_H
#define KERNELMODULETOOLS_H

#include "ContextInterface.h"
#include "Indicators.h"
#include "Result.h"

#include <string>

namespace Kompli
{

Result<bool> SearchFilesystemForModuleName(std::string& moduleName, ContextInterface& context);
Result<bool> HasInstalledModuleDirectory(const std::string& type, const std::string& name, ContextInterface& context);
Result<bool> IsKernelModuleLoaded(std::string moduleName, ContextInterface& context);
Result<bool> IsModuleAvailableInRunningKernel(const std::string& moduleName, ContextInterface& context);
Result<Status> IsKernelModuleBlocked(std::string moduleName, bool requireMask, IndicatorsTree& indicators, ContextInterface& context, bool exactCommand = false);

} // namespace Kompli

#endif // KERNELMODULETOOLS_H
