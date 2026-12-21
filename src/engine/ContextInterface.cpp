// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "ContextInterface.h"

#include <cerrno>
#include <fcntl.h>
#include <unistd.h>

namespace Kompli
{
// Provide a definition for the virtual destructor
ContextInterface::~ContextInterface() = default;

Result<std::string> ContextInterface::ExecuteCommand(const ShellEscapedPath& executable, const std::vector<std::string>& arguments) const
{
    if (executable.Path().empty())
    {
        return Error("Cannot execute a moved-from path", EINVAL);
    }

    std::string command = "exec '" + executable.Path() + "'";
    for (const auto& argument : arguments)
    {
        if (argument.find('\0') != std::string::npos)
        {
            return Error("Command arguments cannot contain NUL bytes", EINVAL);
        }

        command += " '";
        for (const char ch : argument)
        {
            if (ch == '\'')
            {
                command += "'\\''";
            }
            else
            {
                command += ch;
            }
        }
        command += '\'';
    }
    return ExecuteShellCommand(command);
}

int ContextInterface::OpenExistingFile(const char* path, int flags) const
{
    if (0 != (flags & ~(O_PATH | O_CLOEXEC | O_NOFOLLOW)))
    {
        errno = EINVAL;
        return -1;
    }
    return ::open(path, flags);
}

int ContextInterface::StatFileDescriptor(int descriptor, struct stat* metadata) const
{
    return ::fstat(descriptor, metadata);
}

ssize_t ContextInterface::ReadFileDescriptor(int descriptor, void* buffer, std::size_t size) const
{
    return ::read(descriptor, buffer, size);
}

int ContextInterface::CloseFileDescriptor(int descriptor) const
{
    return ::close(descriptor);
}
} // namespace Kompli
