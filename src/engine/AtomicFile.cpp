// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "AtomicFile.h"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace Kompli
{
namespace
{
Error FileError(const std::string& operation, const std::string& path, int status)
{
    return Error(operation + " '" + path + "': " + strerror(status), status);
}

Result<bool> WriteContents(int fd, const std::string& path, const std::string& contents)
{
    size_t written = 0;
    while (written < contents.size())
    {
        const ssize_t result = write(fd, contents.data() + written, contents.size() - written);
        if (result < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            return FileError("Failed to write replacement for", path, errno);
        }
        if (result == 0)
        {
            return FileError("Failed to write replacement for", path, EIO);
        }
        written += static_cast<size_t>(result);
    }
    return true;
}

Result<bool> FileContentsMatch(int fd, const std::string& path, const std::string& expected)
{
    char buffer[4096];
    size_t offset = 0;
    while (offset < expected.size())
    {
        const size_t requested = std::min(sizeof(buffer), expected.size() - offset);
        const ssize_t count = pread(fd, buffer, requested, static_cast<off_t>(offset));
        if (count < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            return FileError("Failed to verify contents for", path, errno);
        }
        if (count == 0 || expected.compare(offset, static_cast<size_t>(count), buffer, static_cast<size_t>(count)) != 0)
        {
            return false;
        }
        offset += static_cast<size_t>(count);
    }

    char extra;
    ssize_t count;
    do
    {
        count = pread(fd, &extra, 1, static_cast<off_t>(offset));
    } while (count < 0 && errno == EINTR);
    if (count < 0)
    {
        return FileError("Failed to verify contents for", path, errno);
    }
    return count == 0;
}

class OwnedFd
{
public:
    explicit OwnedFd(int fd) noexcept
        : mFd(fd)
    {
    }
    OwnedFd(OwnedFd&& other) noexcept
        : mFd(other.mFd)
    {
        other.mFd = -1;
    }
    ~OwnedFd()
    {
        Close();
    }

    int Get() const
    {
        return mFd;
    }
    int Close() noexcept
    {
        const int fd = mFd;
        mFd = -1;
        return fd < 0 ? 0 : close(fd);
    }
    void Swap(OwnedFd& other) noexcept
    {
        std::swap(mFd, other.mFd);
    }

private:
    int mFd;
};

struct ResolvedPath
{
    OwnedFd parent;
    std::string name;
};

Result<ResolvedPath> ResolveParentNoFollow(const std::string& path)
{
    if (path.empty() || path.front() != '/')
    {
        return Error("Atomic file operations require an absolute path", EINVAL);
    }

    const size_t lastSlash = path.find_last_of('/');
    const std::string name = path.substr(lastSlash + 1);
    if (name.empty() || name == "." || name == "..")
    {
        return Error("Invalid atomic file path '" + path + "'", EINVAL);
    }

    OwnedFd parent(open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (parent.Get() < 0)
    {
        return FileError("Failed to open parent directory for", path, errno);
    }

    size_t position = 1;
    while (position < lastSlash)
    {
        while (position < lastSlash && path[position] == '/')
        {
            position++;
        }
        if (position >= lastSlash)
        {
            break;
        }

        const size_t separator = path.find('/', position);
        const size_t end = separator == std::string::npos || separator > lastSlash ? lastSlash : separator;
        const std::string component = path.substr(position, end - position);
        if (component == "..")
        {
            return Error("Refusing parent directory traversal in '" + path + "'", EINVAL);
        }
        if (component != ".")
        {
            OwnedFd next(openat(parent.Get(), component.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
            if (next.Get() < 0)
            {
                return FileError("Failed to resolve parent directory for", path, errno);
            }
            parent.Swap(next);
        }
        position = end + 1;
    }

    return ResolvedPath{std::move(parent), name};
}

struct TemporaryFile
{
    TemporaryFile(int parent, int fd, std::string&& filename) noexcept
        : descriptor(fd),
          name(std::move(filename)),
          directory(parent)
    {
    }
    TemporaryFile(TemporaryFile&& other) noexcept
        : descriptor(std::move(other.descriptor)),
          name(std::move(other.name)),
          directory(other.directory)
    {
        other.directory = -1;
    }
    ~TemporaryFile()
    {
        if (directory >= 0)
            unlinkat(directory, name.c_str(), 0);
    }
    void Renamed() noexcept
    {
        directory = -1;
    }

    OwnedFd descriptor;
    std::string name;

private:
    int directory;
};

Result<TemporaryFile> CreateTemporaryFile(int parent, const std::string& path)
{
    static std::atomic<unsigned long> sequence(0);
    for (size_t attempt = 0; attempt < 100; attempt++)
    {
        std::string name = ".kompli." + std::to_string(getpid()) + "." + std::to_string(sequence.fetch_add(1));
        const int descriptor = openat(parent, name.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, S_IRUSR | S_IWUSR);
        if (descriptor >= 0)
        {
            return TemporaryFile(parent, descriptor, std::move(name));
        }
        if (errno != EEXIST)
        {
            return FileError("Failed to create temporary file for", path, errno);
        }
    }
    return Error("Failed to create a unique temporary file for '" + path + "'", EEXIST);
}

Result<bool> CopyExtendedAttributes(int source, int target, const std::string& path)
{
    ssize_t listSize = 0;
    do
    {
        listSize = flistxattr(source, nullptr, 0);
    } while (listSize < 0 && errno == EINTR);
    if (listSize < 0)
    {
        if (errno == ENOTSUP)
        {
            return true;
        }
        return FileError("Failed to list extended attributes for", path, errno);
    }
    if (listSize == 0)
    {
        return true;
    }

    std::vector<char> names(static_cast<size_t>(listSize));
    ssize_t actualSize = 0;
    do
    {
        actualSize = flistxattr(source, names.data(), names.size());
    } while (actualSize < 0 && errno == EINTR);
    if (actualSize < 0)
    {
        return FileError("Failed to read extended attribute names for", path, errno);
    }

    size_t position = 0;
    while (position < static_cast<size_t>(actualSize))
    {
        const size_t remaining = static_cast<size_t>(actualSize) - position;
        const size_t length = strnlen(names.data() + position, remaining);
        if (length == remaining)
        {
            return Error("Invalid extended attribute list for '" + path + "'", EIO);
        }
        const char* name = names.data() + position;

        ssize_t valueSize = 0;
        do
        {
            valueSize = fgetxattr(source, name, nullptr, 0);
        } while (valueSize < 0 && errno == EINTR);
        if (valueSize < 0)
        {
            return FileError("Failed to inspect extended attribute '" + std::string(name) + "' for", path, errno);
        }

        std::vector<char> value(static_cast<size_t>(valueSize));
        if (valueSize > 0)
        {
            ssize_t readSize = 0;
            do
            {
                readSize = fgetxattr(source, name, value.data(), value.size());
            } while (readSize < 0 && errno == EINTR);
            if (readSize < 0)
            {
                return FileError("Failed to read extended attribute '" + std::string(name) + "' for", path, errno);
            }
            if (readSize != valueSize)
            {
                return Error("Extended attribute '" + std::string(name) + "' changed while replacing '" + path + "'", EAGAIN);
            }
        }

        if (fsetxattr(target, name, valueSize == 0 ? nullptr : value.data(), static_cast<size_t>(valueSize), 0) != 0)
        {
            return FileError("Failed to preserve extended attribute '" + std::string(name) + "' for", path, errno);
        }
        position += length + 1;
    }
    return true;
}
} // namespace

Result<AtomicFileSnapshot> ReadAtomicFileSnapshot(const std::string& path, size_t maxBytes)
{
    auto resolved = ResolveParentNoFollow(path);
    if (!resolved.HasValue())
        return resolved.Error();
    OwnedFd file(openat(resolved->parent.Get(), resolved->name.c_str(), O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC));
    if (file.Get() < 0)
        return FileError("Failed to open", path, errno);
    AtomicFileSnapshot snapshot{};
    if (fstat(file.Get(), &snapshot.metadata) != 0)
        return FileError("Failed to inspect", path, errno);
    if (!S_ISREG(snapshot.metadata.st_mode) || snapshot.metadata.st_nlink != 1)
        return Error("Expected a regular, non-hardlinked file: " + path, EINVAL);
    char buffer[8192];
    for (;;)
    {
        const auto count = read(file.Get(), buffer, sizeof(buffer));
        if (count == 0)
            return snapshot;
        if (count > 0)
        {
            if (static_cast<size_t>(count) > maxBytes - snapshot.contents.size())
                return Error("File exceeds snapshot limit: " + path, EFBIG);
            snapshot.contents.append(buffer, static_cast<size_t>(count));
        }
        else if (errno != EINTR)
            return FileError("Failed to read", path, errno);
    }
}

Result<bool> CreateFileContentsAtomic(const std::string& path, const std::string& contents, mode_t mode, struct stat* created)
{
    auto resolved = ResolveParentNoFollow(path);
    if (!resolved.HasValue())
    {
        return resolved.Error();
    }
    const int parent = resolved->parent.Get();
    const std::string& name = resolved.Value().name;

    struct stat existing;
    if (fstatat(parent, name.c_str(), &existing, AT_SYMLINK_NOFOLLOW) == 0)
    {
        return Error("Refusing to replace existing file '" + path + "'", EEXIST);
    }
    if (errno != ENOENT)
    {
        return FileError("Failed to inspect", path, errno);
    }

    auto temporaryResult = CreateTemporaryFile(parent, path);
    if (!temporaryResult.HasValue())
    {
        return temporaryResult.Error();
    }
    const int temporary = temporaryResult->descriptor.Get();
    const std::string& temporaryName = temporaryResult.Value().name;

    if (fchmod(temporary, mode & 07777) != 0)
    {
        return FileError("Failed to set permissions for", path, errno);
    }
    auto writeResult = WriteContents(temporary, path, contents);
    if (!writeResult.HasValue())
    {
        return writeResult.Error();
    }
    if (fsync(temporary) != 0)
    {
        return FileError("Failed to flush replacement for", path, errno);
    }
    if (temporaryResult->descriptor.Close() != 0)
    {
        return FileError("Failed to close replacement for", path, errno);
    }

    struct stat createdMetadata;
    if (fstatat(parent, temporaryName.c_str(), &createdMetadata, AT_SYMLINK_NOFOLLOW) != 0)
    {
        return FileError("Failed to inspect temporary file for", path, errno);
    }

    if (fstatat(parent, name.c_str(), &existing, AT_SYMLINK_NOFOLLOW) == 0)
    {
        return Error("File appeared before creation '" + path + "'", EEXIST);
    }
    if (errno != ENOENT)
    {
        return FileError("Failed to re-inspect", path, errno);
    }
    if (linkat(parent, temporaryName.c_str(), parent, name.c_str(), 0) != 0)
    {
        return FileError("Failed to create", path, errno);
    }
    if (created != nullptr)
    {
        *created = createdMetadata;
    }
    return true;
}

Result<bool> RemoveFileIfUnchanged(const std::string& path, const struct stat& expectedMetadata, const std::string& expectedContents)
{
    auto resolved = ResolveParentNoFollow(path);
    if (!resolved.HasValue())
        return resolved.Error();
    const int parent = resolved->parent.Get();
    const char* name = resolved.Value().name.c_str();
    struct stat current;
    auto expected = [&]() {
        return S_ISREG(current.st_mode) && current.st_nlink == 1 && current.st_dev == expectedMetadata.st_dev && current.st_ino == expectedMetadata.st_ino;
    };
    if (fstatat(parent, name, &current, AT_SYMLINK_NOFOLLOW) != 0 || !expected())
        return Error("managed configuration changed before rollback", EAGAIN);
    OwnedFd file(openat(parent, name, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC));
    if (file.Get() < 0)
        return FileError("Failed to open", path, errno);
    if (fstat(file.Get(), &current) != 0 || !expected())
    {
        return Error("managed configuration changed before rollback", EAGAIN);
    }
    auto matches = FileContentsMatch(file.Get(), path, expectedContents);
    if (!matches.HasValue())
        return matches.Error();
    if (!matches.Value() || fstatat(parent, name, &current, AT_SYMLINK_NOFOLLOW) != 0 || !expected())
        return Error("managed configuration changed before rollback", EAGAIN);
    if (unlinkat(parent, name, 0) != 0)
        return FileError("Failed to remove", path, errno);
    return true;
}

static Result<bool> ReplaceFileContentsAtomicImpl(const std::string& path, const std::string& contents, struct stat* replaced,
    const struct stat* expectedMetadata, const std::string* expectedContents)
{
    auto resolved = ResolveParentNoFollow(path);
    if (!resolved.HasValue())
    {
        return resolved.Error();
    }
    const int parent = resolved->parent.Get();
    const std::string& name = resolved.Value().name;

    struct stat original;
    if (fstatat(parent, name.c_str(), &original, AT_SYMLINK_NOFOLLOW) != 0)
    {
        return FileError("Failed to inspect", path, errno);
    }
    if (!S_ISREG(original.st_mode))
    {
        return Error("Refusing to replace non-regular file '" + path + "'", EINVAL);
    }
    if (original.st_nlink != 1)
    {
        return Error("Refusing to replace multiply-linked file '" + path + "'", EMLINK);
    }
    if (expectedMetadata != nullptr && (original.st_dev != expectedMetadata->st_dev || original.st_ino != expectedMetadata->st_ino))
    {
        return Error("File changed before replacement '" + path + "'", EAGAIN);
    }

    OwnedFd sourceFd(openat(parent, name.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
    const int source = sourceFd.Get();
    if (source < 0)
    {
        return FileError("Failed to open", path, errno);
    }

    struct stat opened;
    if (fstat(source, &opened) != 0)
    {
        return FileError("Failed to inspect opened file", path, errno);
    }
    if (opened.st_dev != original.st_dev || opened.st_ino != original.st_ino ||
        (expectedMetadata != nullptr && (opened.st_dev != expectedMetadata->st_dev || opened.st_ino != expectedMetadata->st_ino)))
    {
        return Error("File changed while opening '" + path + "'", EAGAIN);
    }
    if (expectedContents != nullptr)
    {
        auto matches = FileContentsMatch(source, path, *expectedContents);
        if (!matches.HasValue() || !matches.Value())
        {
            return matches.HasValue() ? Error("File contents changed before replacement '" + path + "'", EAGAIN) : matches.Error();
        }
    }

    auto temporaryResult = CreateTemporaryFile(parent, path);
    if (!temporaryResult.HasValue())
    {
        return temporaryResult.Error();
    }
    const int temporary = temporaryResult->descriptor.Get();
    const std::string& temporaryName = temporaryResult.Value().name;

    auto writeResult = WriteContents(temporary, path, contents);
    if (!writeResult.HasValue())
    {
        return writeResult.Error();
    }
    if (fchown(temporary, original.st_uid, original.st_gid) != 0)
    {
        return FileError("Failed to preserve ownership for", path, errno);
    }
    if (fchmod(temporary, original.st_mode & 07777) != 0)
    {
        return FileError("Failed to preserve permissions for", path, errno);
    }

    auto attributes = CopyExtendedAttributes(source, temporary, path);
    if (!attributes.HasValue())
    {
        return attributes.Error();
    }
    if (fsync(temporary) != 0)
    {
        return FileError("Failed to flush replacement for", path, errno);
    }
    if (temporaryResult->descriptor.Close() != 0)
    {
        return FileError("Failed to close replacement for", path, errno);
    }

    struct stat replacementMetadata;
    if (fstatat(parent, temporaryName.c_str(), &replacementMetadata, AT_SYMLINK_NOFOLLOW) != 0)
    {
        return FileError("Failed to inspect replacement for", path, errno);
    }

    struct stat current;
    if (fstatat(parent, name.c_str(), &current, AT_SYMLINK_NOFOLLOW) != 0)
    {
        return FileError("Failed to re-inspect", path, errno);
    }
    if (current.st_dev != original.st_dev || current.st_ino != original.st_ino)
    {
        return Error("File changed before replacement '" + path + "'", EAGAIN);
    }
    if (expectedContents != nullptr)
    {
        auto matches = FileContentsMatch(source, path, *expectedContents);
        if (!matches.HasValue() || !matches.Value())
        {
            return matches.HasValue() ? Error("File contents changed before replacement '" + path + "'", EAGAIN) : matches.Error();
        }
    }
    if (sourceFd.Close() != 0)
    {
        return FileError("Failed to close source for", path, errno);
    }
    if (renameat(parent, temporaryName.c_str(), parent, name.c_str()) != 0)
    {
        return FileError("Failed to replace", path, errno);
    }
    temporaryResult->Renamed();
    if (replaced != nullptr)
    {
        *replaced = replacementMetadata;
    }
    return true;
}
Result<bool> ReplaceFileContentsAtomic(const std::string& path, const std::string& contents, struct stat* replaced)
{
    return ReplaceFileContentsAtomicImpl(path, contents, replaced, nullptr, nullptr);
}

Result<bool> ReplaceFileContentsAtomicIfUnchanged(const std::string& path, const std::string& contents, const struct stat& expectedMetadata,
    const std::string& expectedContents, struct stat* replaced)
{
    return ReplaceFileContentsAtomicImpl(path, contents, replaced, &expectedMetadata, &expectedContents);
}
} // namespace Kompli
