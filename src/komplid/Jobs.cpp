// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.
#include "Jobs.hpp"
#include <version.h>
#include <algorithm>
#include <array>
#include <chrono>
#include <csignal>
#include <ctime>
#include <filesystem>
#include <fcntl.h>
#include <limits>
#include <poll.h>
#include <spawn.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

namespace komplid
{
namespace
{
namespace fs = std::filesystem;
constexpr size_t documentLimit = 8 * 1024 * 1024;
constexpr size_t jobLimit = 3 * documentLimit;

[[noreturn]] void Fail(int code, const char* message)
{
    throw std::system_error(code, std::generic_category(), message);
}

void Check(int rc, const char* message)
{
    if (rc != 0)
        Fail(rc, message);
}

std::string Now()
{
    std::time_t now = std::time(nullptr);
    std::tm tm{};
    char text[32];
    if (!gmtime_r(&now, &tm) || !std::strftime(text, sizeof(text), "%FT%TZ", &tm))
        Fail(EIO, "clock unavailable");
    return text;
}

struct Fd
{
    int fd;
    explicit Fd(int value) : fd(value) {}
    Fd(const Fd&) = delete;
    ~Fd() { if (fd >= 0) close(fd); }
};

struct SpawnActions
{
    posix_spawn_file_actions_t actions;
    SpawnActions() { Check(posix_spawn_file_actions_init(&actions), "spawn actions"); }
    ~SpawnActions() { posix_spawn_file_actions_destroy(&actions); }
};

struct SpawnAttributes
{
    posix_spawnattr_t attrs;
    SpawnAttributes() { Check(posix_spawnattr_init(&attrs), "spawn attributes"); }
    ~SpawnAttributes() { posix_spawnattr_destroy(&attrs); }
};

// Keep the PID reserved until the group has been cleaned up, including on exceptions.
struct Child
{
    pid_t pid;
    ~Child()
    {
        kill(-pid, SIGKILL);
        while (waitpid(pid, nullptr, 0) < 0 && errno == EINTR) {}
    }
};

void PrivateDirectory(const std::string& path, bool create)
{
    if (create && mkdir(path.c_str(), 0700) == 0)
        SyncDir(fs::path(path).parent_path().string());
    else if (create && errno != EEXIST)
        Fail(errno, "create job directory");
    struct stat st{};
    if (lstat(path.c_str(), &st) < 0)
        Fail(errno, "inspect job directory");
    if (!S_ISDIR(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 0077))
        Fail(EACCES, "unsafe job directory");
}
}

Jobs::Jobs(Catalog& c, std::mutex& m, std::function<bool(const std::string&)> allowed,
    size_t depth, size_t bytes, unsigned timeout)
    : Jobs(c, m, std::move(allowed), depth, bytes, timeout, KOMPLI_WORKER_PATH)
{
}

Jobs::Jobs(Catalog& c, std::mutex& m, std::function<bool(const std::string&)> allowed,
    size_t depth, size_t bytes, unsigned timeout, std::string executable)
    : catalog(c), mutex(m), canExecute(std::move(allowed)), queueDepth(depth), reportBytes(bytes),
      timeoutSeconds(timeout), root(c.Root() + "/jobs"), workerExecutable(std::move(executable))
{
    if (!depth || !bytes || !timeout)
        Fail(EINVAL, "positive job limits required");
    PrivateDirectory(root, true);
    Fd lock(open((root + "/.execution.lock").c_str(), O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_RDWR, 0600));
    if (lock.fd < 0 || flock(lock.fd, LOCK_EX | LOCK_NB) < 0)
        Fail(errno, "previous daemon or execution worker still owns the job store");
    Recover();
    executionLock = lock.fd;
    worker = std::thread(&Jobs::Loop, this);
    lock.fd = -1;
}

Jobs::~Jobs()
{
    {
        std::lock_guard<std::mutex> guard(mutex);
        stopping = true;
    }
    changed.notify_one();
    worker.join();
    close(executionLock);
}

Json Jobs::Load(const std::string& uuid) const
{
    if (!IsUuid(uuid))
        Fail(EINVAL, "invalid result UUID");
    auto j = Json::parse(ReadFile(root + "/" + uuid + "/job.json", jobLimit));
    if (j.at("uuid") != uuid || !IsUuid(j.at("planUuid").get<std::string>()))
        Fail(EBADMSG, "inconsistent job identity");
    return j;
}

void Jobs::Save(const Json& job)
{
    auto bytes = job.dump();
    if (bytes.size() > jobLimit)
        Fail(EFBIG, "job metadata exceeds limit");
    AtomicWrite(root + "/" + job.at("uuid").get<std::string>() + "/job.json", bytes);
}

void Jobs::VerifySnapshot(const Json& job) const
{
    const auto dir = root + "/" + job.at("uuid").get<std::string>();
    auto plan = Json::parse(ReadFile(dir + "/plan.json", documentLimit));
    const auto& blocks = plan.at("benchmarks");
    const auto& revisions = job.at("benchmarks");
    if (blocks.size() != revisions.size() || blocks.empty())
        Fail(EBADMSG, "incomplete job snapshot");
    for (size_t i = 0; i < revisions.size(); ++i)
    {
        auto id = revisions.at(i).at("uuid").get<std::string>();
        const auto path = dir + "/" + id + ".json";
        if (!IsUuid(id) || blocks.at(i).at("file") != path ||
            Sha256(ReadFile(path, documentLimit)) != revisions.at(i).at("sha256"))
            Fail(EBADMSG, "job snapshot revision mismatch");
    }
    if (Sha256(ReadFile(dir + "/plan.json", documentLimit)) != job.at("planSha256"))
        Fail(EBADMSG, "job snapshot plan mismatch");
}

void Jobs::Recover()
{
    for (const auto& entry : fs::directory_iterator(root))
    {
        auto id = entry.path().filename().string();
        if (id == ".execution.lock")
            continue;
        if (id.size() == 40 && id.substr(36) == ".tmp" && IsUuid(id.substr(0, 36)))
        {
            PrivateDirectory(entry.path(), false);
            fs::remove_all(entry.path()); // Admission never committed.
            continue;
        }
        PrivateDirectory(entry.path(), false);
        auto job = Load(id);
        VerifySnapshot(job);
        uint64_t seq = job.at("sequence");
        sequence = std::max(sequence, seq);
        const auto state = job.at("state").get<std::string>();
        if (state == "QUEUED")
        {
            if (!queued.emplace(seq, id).second)
                Fail(EBADMSG, "duplicate queued job sequence");
        }
        else if (state == "RUNNING")
        {
            job["state"] = "INTERRUPTED";
            job["error"] = "daemon stopped during execution; host changes may already have occurred";
            job["completedAt"] = Now();
            Save(job);
        }
        else if (state == "SUCCEEDED")
        {
            if (Sha256(ReadFile(entry.path().string() + "/result.json", reportBytes)) != job.at("reportSha256"))
                Fail(EBADMSG, "invalid result digest");
        }
        else if (state != "FAILED" && state != "INTERRUPTED")
            Fail(EBADMSG, "unknown persisted job state");
    }
}

Json Jobs::Execute(const std::string& planUuid, const std::string& principal)
{
    std::lock_guard<std::mutex> guard(mutex);
    if (storageError)
        std::rethrow_exception(storageError);
    if (stopping)
        Fail(ESHUTDOWN, "daemon stopping");
    if (queued.size() >= queueDepth || sequence == std::numeric_limits<uint64_t>::max())
        Fail(ENOSPC, "execution queue full");
    auto id = NewUuid();
    const auto dir = root + "/" + id, staging = dir + ".tmp";
    if (mkdir(staging.c_str(), 0700) < 0)
        Fail(errno, "create execution staging directory");
    try
    {
        auto j = catalog.Snapshot(planUuid, staging);
        j["planSha256"] = Sha256(ReadFile(staging + "/plan.json", documentLimit));
        j["uuid"] = id;
        j["planUuid"] = planUuid;
        j["sequence"] = ++sequence;
        j["submittedBy"] = principal;
        j["daemonVersion"] = KOMPLI_VERSION;
        j["engineVersion"] = KOMPLI_VERSION;
        j["submittedAt"] = Now();
        j["state"] = "QUEUED";
        j["progress"] = {{"totalRules", j.at("totalRules")}, {"finishedRules", 0}, {"skippedRules", j.at("skippedRules")}};
        auto bytes = j.dump();
        if (bytes.size() > jobLimit - 1024)
            Fail(EFBIG, "execution snapshot too large");
        catalog.CheckSpace(bytes.size() + 1024);
        AtomicWrite(staging + "/job.json", bytes);
        SyncDir(staging);
        fs::rename(staging, dir);
        try
        {
            SyncDir(root);
            queued.emplace(sequence, id);
        }
        catch (...)
        {
            storageError = std::current_exception();
            throw;
        }
    }
    catch (...)
    {
        fs::remove_all(staging);
        throw;
    }
    changed.notify_one();
    return {{"uuid", id}};
}

Json Jobs::Get(const std::string& uuid)
{
    std::lock_guard<std::mutex> guard(mutex);
    auto j = Load(uuid);
    const auto dir = root + "/" + uuid;
    if (fs::exists(dir + "/progress.json"))
    {
        auto p = Json::parse(ReadFile(dir + "/progress.json", documentLimit));
        j["progress"]["finishedRules"] = p.at("finishedRules");
        if (p.contains("currentFile") && !p.at("currentFile").get<std::string>().empty())
            j["progress"]["currentRule"] = {{"benchmarkUuid", fs::path(p.at("currentFile").get<std::string>()).stem().string()},
                {"id", p.at("currentId")}};
    }
    if (j.at("state") == "SUCCEEDED")
    {
        const auto bytes = ReadFile(dir + "/result.json", reportBytes);
        if (Sha256(bytes) != j.at("reportSha256"))
            Fail(EBADMSG, "invalid result digest");
        j["report"] = Json::parse(bytes);
    }
    else if (storageError && (j.at("state") == "RUNNING" || j.at("state") == "QUEUED"))
        std::rethrow_exception(storageError);
    return j;
}

void Jobs::Loop()
{
    std::unique_lock<std::mutex> lock(mutex);
    try
    {
        while (true)
        {
            changed.wait(lock, [&]{ return stopping || !queued.empty(); });
            if (stopping || storageError)
                return;
            auto it = queued.begin();
            const auto id = it->second;
            queued.erase(it);
            auto j = Load(id);
            const auto dir = root + "/" + id;
            try
            {
                if (!canExecute(j.at("submittedBy")))
                    Fail(EACCES, "executor permission revoked");
                VerifySnapshot(j);
                j["state"] = "RUNNING";
                j["startedAt"] = Now();
                Save(j);
                lock.unlock();
                auto result = Run(dir);
                lock.lock();
                catalog.CheckSpace(result.size() + 1024);
                AtomicWrite(dir + "/result.json", result);
                j["reportSha256"] = Sha256(result);
                j["state"] = "SUCCEEDED";
            }
            catch (const std::exception& e)
            {
                if (!lock.owns_lock())
                    lock.lock();
                j["state"] = stopping ? "INTERRUPTED" : "FAILED";
                j["error"] = e.what();
            }
            j["completedAt"] = Now();
            Save(j);
        }
    }
    catch (...)
    {
        if (!lock.owns_lock())
            lock.lock();
        storageError = std::current_exception();
    }
}

std::string Jobs::Run(const std::string& dir)
{
    int pipeEnds[2];
    if (pipe2(pipeEnds, O_CLOEXEC) < 0)
        Fail(errno, "create worker output pipe");
    Fd input(pipeEnds[0]), output(pipeEnds[1]);
    if (fcntl(input.fd, F_SETFL, O_NONBLOCK) < 0)
        Fail(errno, "configure worker pipe");
    SpawnActions actions;
    Check(posix_spawn_file_actions_adddup2(&actions.actions, output.fd, STDOUT_FILENO), "redirect report");
    Check(posix_spawn_file_actions_addopen(&actions.actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0), "worker stdin");
    Check(posix_spawn_file_actions_adddup2(&actions.actions, executionLock, 3), "inherit execution lock");
    Check(posix_spawn_file_actions_addclosefrom_np(&actions.actions, 4), "close unrelated worker descriptors");
    SpawnAttributes attrs;
    sigset_t empty;
    sigemptyset(&empty);
    Check(posix_spawnattr_setsigmask(&attrs.attrs, &empty), "worker signal mask");
    Check(posix_spawnattr_setpgroup(&attrs.attrs, 0), "worker process group");
    Check(posix_spawnattr_setflags(&attrs.attrs, POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_SETSIGMASK), "worker attributes");
    char envPath[] = "PATH=/usr/sbin:/usr/bin:/sbin:/bin", locale[] = "LC_ALL=C";
    char* args[] = {const_cast<char*>(workerExecutable.c_str()), const_cast<char*>(dir.c_str()), nullptr};
    char* env[] = {envPath, locale, nullptr};
    pid_t pid;
    Check(posix_spawn(&pid, workerExecutable.c_str(), &actions.actions, &attrs.attrs, args, env), "start execution worker");
    Child child{pid};
    close(output.fd);
    output.fd = -1;
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(timeoutSeconds);
    std::string bytes;
    std::array<char, 65536> buf;
    while (true)
    {
        if (stopping)
            Fail(ECANCELED, "execution interrupted; host may have changed");
        if (std::chrono::steady_clock::now() >= deadline)
            Fail(ETIMEDOUT, "worker timed out; host may have changed");
        auto n = read(input.fd, buf.data(), buf.size());
        if (n > 0)
        {
            if (static_cast<size_t>(n) > reportBytes - bytes.size())
                Fail(EFBIG, "worker report exceeds configured limit");
            bytes.append(buf.data(), n);
            continue;
        }
        if (n < 0 && errno != EAGAIN && errno != EINTR)
            Fail(errno, "read worker report");
        siginfo_t info{};
        if (waitid(P_PID, pid, &info, WEXITED | WNOHANG | WNOWAIT) < 0 && errno != EINTR)
            Fail(errno, "inspect execution worker");
        if (info.si_pid == pid)
        {
            if (info.si_code != CLD_EXITED || info.si_status != 0)
                Fail(EIO, "execution worker failed; inspect daemon log and last progress");
            // Read until EOF; the worker may have finished writing after our last EAGAIN.
            if (n == 0)
                break;
        }
        pollfd poller{input.fd, POLLIN, 0};
        if (poll(&poller, 1, 100) < 0 && errno != EINTR)
            Fail(errno, "poll execution worker");
    }
    if (!Json::accept(bytes))
        Fail(EBADMSG, "worker returned malformed JSON");
    return bytes;
}
}
