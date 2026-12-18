// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <CommonUtils.h>
#include <FileExists.h>

namespace Kompli
{
Result<Status> AuditFileExists(const FileExistsParams& params, IndicatorsTree& indicators, ContextInterface& context)
{
    const auto log = context.GetLogHandle();
    struct stat statbuf;
    const bool physical = params.fileType.HasValue() && params.fileType.Value() == FileExistsType::RegularNoFollow;
    if (0 != (physical ? lstat(params.filename.c_str(), &statbuf) : stat(params.filename.c_str(), &statbuf)))
    {
        const int status = errno;
        if (ENOENT == status)
        {
            OsConfigLogDebug(log, "File '%s' does not exist", params.filename.c_str());
            return indicators.NonCompliant("File '" + params.filename + "' does not exist");
        }

        OsConfigLogError(log, "Stat error %s (%d)", strerror(status), status);
        return Error("Stat error '" + std::string(strerror(status)) + "'", status);
    }

    if (params.fileType.HasValue() && !S_ISREG(statbuf.st_mode))
    {
        return indicators.NonCompliant("Not a regular file: " + params.filename);
    }
    return indicators.Compliant("File '" + params.filename + "' exists");
}
} // namespace Kompli
