// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#ifndef KOMPLI_PROCEDURES_KERNEL_MODULE_H
#define KOMPLI_PROCEDURES_KERNEL_MODULE_H

#include <Evaluator.h>

namespace Kompli
{
struct KernelModuleUnavailableParams
{
    /// Name of the kernel module
    std::string moduleName;
};

Result<Status> AuditKernelModuleUnavailable(const KernelModuleUnavailableParams& params, IndicatorsTree& indicators, ContextInterface& context);
Result<Status> RemediateKernelModuleUnavailable(const KernelModuleUnavailableParams& params, IndicatorsTree& indicators, ContextInterface& context);

struct InstalledKernelModuleUnavailableParams
{
    /// Directory name in the installed kernel trees
    std::string lookupName;

    /// Module class directory
    /// pattern: ^(fs|net|drivers)$
    std::string moduleType;

    /// Module identifier used by the kernel and modprobe
    std::string moduleName;
};

Result<Status> AuditInstalledKernelModuleUnavailable(const InstalledKernelModuleUnavailableParams& params, IndicatorsTree& indicators, ContextInterface& context);
} // namespace Kompli
#endif // KOMPLI_PROCEDURES_KERNEL_MODULE_H
