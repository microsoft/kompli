// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.
#include "Catalog.hpp"

#include <BenchmarkDefinition.hpp>
#include <Plan.hpp>
#include <openssl/rand.h>
#include <openssl/sha.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <ctime>
#include <filesystem>
#include <set>
#include <system_error>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace komplid
{
namespace fs = std::filesystem;
namespace K = ComplianceEngine::Kompli;
using Document = ComplianceEngine::BenchmarkDefinition::BenchmarkDocument;

namespace
{
constexpr std::size_t MaxInput = 8 * 1024 * 1024;
constexpr std::size_t MaxRecord = MaxInput + 65536;

[[noreturn]] void Fail(int code, const std::string& context)
{
    throw std::system_error(code, std::generic_category(), context);
}

class Fd
{
public:
    explicit Fd(int fd, const fs::path& path) : fd_(fd)
    {
        if (fd < 0) Fail(errno, path);
    }
    ~Fd() { if (fd_ >= 0) ::close(fd_); }
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    operator int() const { return fd_; }
    void Close()
    {
        int fd = fd_;
        fd_ = -1;
        if (::close(fd) < 0) Fail(errno, "close");
    }
private:
    int fd_;
};

fs::path Absolute(const fs::path& path)
{
    if (path.empty() || path.native().find('\0') != std::string::npos ||
        std::find(path.begin(), path.end(), "..") != path.end()) Fail(EINVAL, "invalid catalog path");
    fs::path result = fs::absolute(path).lexically_normal();
    return result.filename().empty() && result.has_parent_path() ? result.parent_path() : result;
}

bool Trusted(const struct stat& st)
{
    return st.st_uid == 0 || st.st_uid == geteuid();
}

// Each verified parent protects the next lookup. A root-owned sticky
// directory is safe as an ancestor of an owned directory, not as the store.
void CheckDir(const fs::path& dir, bool allowStickyLeaf = false)
{
    const auto path = Absolute(dir);
    fs::path prefix;
    for (const auto& part : path)
    {
        prefix /= part;
        struct stat st{};
        if (::lstat(prefix.c_str(), &st) < 0) Fail(errno, prefix);
        const bool stickyAncestor = st.st_uid == 0 && (st.st_mode & S_ISVTX) && (prefix != path || allowStickyLeaf);
        if (!S_ISDIR(st.st_mode) || !Trusted(st) || ((st.st_mode & 0022) && !stickyAncestor))
            Fail(EBADMSG, "untrusted directory " + prefix.string());
    }
}

void CheckFile(const struct stat& st, const fs::path& path)
{
    if (!S_ISREG(st.st_mode) || st.st_nlink != 1 || !Trusted(st) || (st.st_mode & 0022))
        Fail(EBADMSG, "untrusted file " + path.string());
}

bool Exists(const fs::path& path)
{
    struct stat st{};
    if (::lstat(path.c_str(), &st) == 0) return true;
    if (errno == ENOENT) return false;
    Fail(errno, path);
}

void MakeDir(const fs::path& path)
{
    CheckDir(path.parent_path(), true);
    if (::mkdir(path.c_str(), 0700) == 0) SyncDir(path.parent_path());
    else if (errno != EEXIST) Fail(errno, path);
    CheckDir(path);
}

void Flush(int fd, const fs::path& path)
{
    while (::fsync(fd) < 0)
        if (errno != EINTR) Fail(errno, path);
}

bool LowerHex(char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); }

std::string Hex(const unsigned char* data, std::size_t n)
{
    const char digits[] = "0123456789abcdef";
    std::string result;
    result.reserve(n * 2);
    for (std::size_t i = 0; i < n; ++i)
    {
        result += digits[data[i] >> 4];
        result += digits[data[i] & 15];
    }
    return result;
}

} // namespace

std::string Sha256(const std::string& bytes)
{
    unsigned char hash[SHA256_DIGEST_LENGTH];
    if (!SHA256(reinterpret_cast<const unsigned char*>(bytes.data()), bytes.size(), hash)) Fail(EIO, "SHA256");
    return Hex(hash, sizeof(hash));
}

namespace
{
bool IsHash(const std::string& text)
{
    return text.size() == 64 && std::all_of(text.begin(), text.end(), LowerHex);
}

void Bound(std::size_t size, std::size_t limit = MaxInput)
{
    if (size > limit) Fail(EFBIG, "JSON exceeds size limit");
}

// Do not normalize duplicate keys, embedded NULs, or a malformed UTF-8
// upload into a different document before passing it on to the shared parser.
Json Parse(const std::string& bytes, int code)
{
    std::vector<std::set<std::string>> keys;
    auto callback = [&](int depth, Json::parse_event_t event, Json& value) {
        if (depth > 256) Fail(code, "excessive JSON depth");
        if (event == Json::parse_event_t::object_start) keys.emplace_back();
        if (event == Json::parse_event_t::object_end) keys.pop_back();
        if (value.is_string() && value.get_ref<const std::string&>().find('\0') != std::string::npos)
            Fail(code, "embedded NUL in JSON");
        if (event == Json::parse_event_t::key && !keys.back().insert(value.get<std::string>()).second)
            Fail(code, "duplicate JSON key");
        return true;
    };
    if (bytes.find('\0') != std::string::npos) Fail(code, "NUL in JSON");
    try { return Json::parse(bytes, callback); }
    catch (const Json::exception&) { Fail(code, "invalid JSON document"); }
}

Document Definition(const std::string& bytes, int code)
{
    Bound(bytes.size());
    Parse(bytes, code);
    auto parsed = ComplianceEngine::BenchmarkDefinition::ParseString(bytes, nullptr);
    if (!parsed) Fail(code, parsed.Error().message);
    return std::move(parsed).Value();
}

std::string Field(const Json& object, const char* key, int code)
{
    auto it = object.find(key);
    if (it == object.end() || !it->is_string() || it->get_ref<const std::string&>().empty())
        Fail(code, std::string("missing or invalid ") + key);
    return it->get<std::string>();
}

std::string ActiveHash(const fs::path& dir, const std::string& uuid)
{
    Json current = Parse(ReadFile(dir / "current.json", MaxInput), EBADMSG);
    auto hash = Field(current, "sha256", EBADMSG);
    if (Field(current, "uuid", EBADMSG) != uuid || !IsHash(hash)) Fail(EBADMSG, "invalid current record: " + uuid);
    return hash;
}

// Convert a missing referenced object or invalid persisted content into a
// storage error, not a client lookup or input error.
template <typename F> auto FromStore(const std::string& context, F read)
{
    try { return read(); }
    catch (const std::system_error& e)
    {
        switch (e.code().value())
        {
            case ENOENT: case EINVAL: case EFBIG: case ENOTDIR: case ELOOP:
                Fail(EBADMSG, context + ": " + e.what());
            default: throw;
        }
    }
}

bool IsStagingName(const std::string& name)
{
    return name.size() == 40 && name.compare(36, 4, ".tmp") == 0 && IsUuid(name.substr(0, 36));
}

std::string Now()
{
    std::time_t now = std::time(nullptr);
    std::tm utc{};
    char text[32]{};
    if (now == -1 || !gmtime_r(&now, &utc) || !std::strftime(text, sizeof(text), "%Y-%m-%dT%H:%M:%SZ", &utc))
        Fail(EIO, "cannot get creation time");
    return text;
}
} // namespace

bool IsUuid(const std::string& uuid)
{
    if (uuid.size() != 36) return false;
    for (std::size_t i = 0; i < uuid.size(); ++i)
    {
        bool dash = i == 8 || i == 13 || i == 18 || i == 23;
        if (dash ? uuid[i] != '-' : !LowerHex(uuid[i])) return false;
    }
    return true;
}

std::string NewUuid()
{
    std::array<unsigned char, 16> bits{};
    if (RAND_bytes(bits.data(), bits.size()) != 1) Fail(EIO, "UUID generation");
    bits[6] = (bits[6] & 15) | 0x40;
    bits[8] = (bits[8] & 63) | 0x80;
    auto text = Hex(bits.data(), bits.size());
    text.insert(8, "-").insert(13, "-").insert(18, "-").insert(23, "-");
    return text;
}

void SyncDir(const std::string& path)
{
    CheckDir(path, true);
    Fd fd(::open(path.c_str(), O_DIRECTORY | O_RDONLY | O_CLOEXEC | O_NOFOLLOW), path);
    Flush(fd, path);
}

std::string ReadFile(const std::string& name, std::size_t limit)
{
    auto path = Absolute(name);
    CheckDir(path.parent_path());
    struct stat st{};
    if (::lstat(path.c_str(), &st) < 0) Fail(errno, path);
    CheckFile(st, path);
    Fd fd(::open(path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW), path);
    if (::fstat(fd, &st) < 0) Fail(errno, path);
    CheckFile(st, path);
    if (st.st_size < 0 || static_cast<uint64_t>(st.st_size) > limit) Fail(EFBIG, path);
    std::string bytes;
    bytes.reserve(static_cast<std::size_t>(st.st_size));
    char buffer[32768];
    for (;;)
    {
        auto n = ::read(fd, buffer, sizeof(buffer));
        if (n == 0) break;
        if (n < 0)
        {
            if (errno == EINTR) continue;
            Fail(errno, path);
        }
        if (static_cast<std::size_t>(n) > limit - bytes.size()) Fail(EFBIG, path);
        bytes.append(buffer, static_cast<std::size_t>(n));
    }
    return bytes;
}

void AtomicWrite(const std::string& name, const std::string& bytes)
{
    auto path = Absolute(name);
    auto parent = path.parent_path();
    CheckDir(parent);
    struct stat st{};
    if (::lstat(path.c_str(), &st) == 0) CheckFile(st, path);
    else if (errno != ENOENT) Fail(errno, path);
    auto tmp = parent / (NewUuid() + ".tmp");
    Fd fd(::open(tmp.c_str(), O_WRONLY | O_CLOEXEC | O_NOFOLLOW | O_CREAT | O_EXCL, 0600), tmp);
    try
    {
        for (std::size_t pos = 0; pos < bytes.size();)
        {
            auto n = ::write(fd, bytes.data() + pos, bytes.size() - pos);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) Fail(n == 0 ? EIO : errno, tmp);
            pos += static_cast<std::size_t>(n);
        }
        Flush(fd, tmp);
        fd.Close();
        if (::rename(tmp.c_str(), path.c_str()) < 0) Fail(errno, path);
        SyncDir(parent);
    }
    catch (...) { ::unlink(tmp.c_str()); throw; }
}

struct Catalog::Revision
{
    std::string bytes;
    Document doc;
    Json summary;
};

struct Catalog::Resolution
{
    Json offline;
    Json stored;
    Json benchmarks = Json::array();
    std::vector<std::pair<std::string, std::string>> files;
    uint64_t selected = 0;
    uint64_t skipped = 0;
};

Catalog::Revision Catalog::Load(const std::string& uuid) const
{
    if (!IsUuid(uuid)) Fail(EINVAL, "invalid benchmark UUID");
    auto it = benchmarks_.find(uuid);
    if (it == benchmarks_.end()) Fail(ENOENT, uuid);
    const bool isStatic = it->second.first;
    const auto& hash = it->second.second;
    auto dir = fs::path(isStatic ? staticRoot_ : dynamicRoot_) / "benchmarks" / uuid;
    return FromStore(uuid, [&]() {
        if (ActiveHash(dir, uuid) != hash) Fail(EBADMSG, "active revision changed: " + uuid);
        auto bytes = ReadFile(dir / "revisions" / (hash + ".json"), MaxInput);
        if (Sha256(bytes) != hash) Fail(EBADMSG, "revision digest mismatch: " + uuid);
        auto doc = Definition(bytes, EBADMSG);
        Json summary = {{"uuid", uuid}, {"sha256", hash}, {"source", isStatic ? "static" : "dynamic"},
            {"name", doc.name}, {"version", ContentVersionToString(doc.version)}, {"benchmarkVersion", doc.benchmarkInfo.benchmarkVersion}};
        return Revision{std::move(bytes), std::move(doc), std::move(summary)};
    });
}

Catalog::Catalog(std::string dynamicRoot, std::string staticRoot, uint64_t quota)
    : dynamicRoot_(Absolute(dynamicRoot)), staticRoot_(Absolute(staticRoot)), quota_(quota)
{
    auto dynamic = fs::path(dynamicRoot_);
    auto packaged = fs::path(staticRoot_);
    if (dynamic == packaged || dynamic == "/" || packaged == "/" ||
        dynamicRoot_.find(staticRoot_ + "/") == 0 || staticRoot_.find(dynamicRoot_ + "/") == 0)
        Fail(EINVAL, "overlapping catalog roots");
    MakeDir(dynamic);
    const auto activation = dynamic / "static-activation.json";
    const auto pending = dynamic / "static-activation.pending";
    bool hadPins = Exists(activation);
    bool initializing = Exists(pending);
    if (hadPins && (initializing || !Exists(dynamic / "benchmarks") || !Exists(dynamic / "plans")))
        Fail(EBADMSG, "incomplete catalog layout");
    if (!hadPins && !initializing && (Exists(dynamic / "benchmarks") || Exists(dynamic / "plans")))
        Fail(EBADMSG, "missing static activation record");
    Json pins = hadPins || initializing ? FromStore(activation, [&] {
        return Parse(ReadFile(initializing ? pending : activation, MaxInput), EBADMSG);
    }) : Json::object();
    if (!pins.is_object()) Fail(EBADMSG, "invalid static activation record");
    Json observed = Json::object();
    auto scan = [&](const fs::path& root, bool isStatic) {
        auto base = root / "benchmarks";
        CheckDir(base);
        for (const auto& entry : fs::directory_iterator(base))
        {
            auto uuid = entry.path().filename().string();
            if (!isStatic && IsStagingName(uuid)) continue;
            if (!IsUuid(uuid)) Fail(EBADMSG, "invalid benchmark directory: " + uuid);
            auto hash = FromStore(uuid, [&] { return ActiveHash(entry.path(), uuid); });
            if (!benchmarks_.emplace(uuid, std::make_pair(isStatic, hash)).second) Fail(EBADMSG, "benchmark UUID collision: " + uuid);
            Load(uuid);
            if (isStatic) observed[uuid] = hash;
        }
    };
    CheckDir(packaged.parent_path(), true);
    if (Exists(packaged))
    {
        CheckDir(packaged);
        if (Exists(packaged / "benchmarks")) scan(packaged, true);
    }
    for (auto it = pins.begin(); it != pins.end(); ++it)
        if (!observed.contains(it.key()) || observed[it.key()] != it.value()) Fail(EBADMSG, "static activation drift: " + it.key());
    if (Exists(dynamic / "benchmarks")) scan(dynamic, false);
    if (Exists(dynamic / "plans"))
    {
        CheckDir(dynamic / "plans");
        for (const auto& entry : fs::directory_iterator(dynamic / "plans"))
        {
            auto name = entry.path().filename().string();
            if (IsStagingName(name)) continue;
            auto uuid = entry.path().stem().string();
            if (!IsUuid(uuid) || name != uuid + ".json") Fail(EBADMSG, "invalid plan filename: " + name);
            FromStore(uuid, [&] {
                planHashes_[uuid] = Sha256(ReadFile(entry.path(), MaxRecord));
                Resolve(ReadPlan(uuid).at("plan"), "");
            });
        }
    }
    if ((!hadPins && !initializing) || pins != observed)
    {
        auto bytes = observed.dump();
        Bound(bytes.size());
        CheckSpace(bytes.size());
        AtomicWrite(hadPins ? activation : pending, bytes);
    }
    if (!hadPins)
    {
        // The pending record makes initialization resumable without treating
        // missing directories in an already committed catalog as empty ones.
        MakeDir(dynamic / "benchmarks");
        MakeDir(dynamic / "plans");
        if (::rename(pending.c_str(), activation.c_str()) < 0) Fail(errno, activation);
        SyncDir(dynamic);
    }
}

void Catalog::CheckSpace(uint64_t additionalBytes) const
{
    CheckDir(dynamicRoot_);
    uint64_t remaining = quota_;
    for (const auto& entry : fs::recursive_directory_iterator(dynamicRoot_))
    {
        struct stat st{};
        if (::lstat(entry.path().c_str(), &st) < 0) Fail(errno, entry.path());
        if (S_ISDIR(st.st_mode)) continue;
        if (st.st_size < 0 || static_cast<uint64_t>(st.st_size) > remaining) Fail(ENOSPC, "catalog quota");
        remaining -= static_cast<uint64_t>(st.st_size);
    }
    if (additionalBytes > remaining) Fail(ENOSPC, "catalog quota");
}

Json Catalog::BenchmarkPut(const std::string& bytes)
{
    Definition(bytes, EINVAL);
    auto uuid = NewUuid();
    auto hash = Sha256(bytes);
    auto current = Json{{"uuid", uuid}, {"sha256", hash}}.dump();
    CheckSpace(bytes.size() + current.size());
    auto parent = fs::path(dynamicRoot_) / "benchmarks";
    CheckDir(parent);
    auto dir = parent / uuid;
    if (benchmarks_.count(uuid) || Exists(dir)) Fail(EEXIST, uuid);
    auto stage = parent / (uuid + ".tmp");
    if (::mkdir(stage.c_str(), 0700) < 0) Fail(errno, stage);
    try
    {
        MakeDir(stage / "revisions");
        AtomicWrite(stage / "revisions" / (hash + ".json"), bytes);
        AtomicWrite(stage / "current.json", current);
        if (::rename(stage.c_str(), dir.c_str()) < 0) Fail(errno, dir);
        SyncDir(parent);
    }
    catch (...)
    {
        std::error_code ec;
        fs::remove_all(stage, ec);
        throw;
    }
    benchmarks_.emplace(uuid, std::make_pair(false, hash));
    return {{"uuid", uuid}};
}

Json Catalog::BenchmarkList() const
{
    Json list = Json::array();
    for (const auto& item : benchmarks_) list.push_back(Load(item.first).summary);
    return list;
}

Json Catalog::BenchmarkUpdate(const std::string& uuid, const std::string&)
{
    Load(uuid);
    Fail(ENOTSUP, "benchmark updates require a compatibility policy");
}

Json Catalog::PlanDefault(const std::string& uuid) const
{
    auto revision = Load(uuid);
    auto version = ContentVersionToString(revision.doc.version);
    Json rules = Json::object();
    for (const auto& resource : revision.doc.resources)
    {
        Json parameters = Json::object();
        for (const auto& [name, meta] : resource.parameterMetadata) parameters[name] = meta.defaultValue;
        rules[resource.id] = {{"mode", "audit"}, {"parameters", std::move(parameters)}};
    }
    Json block = {{"uuid", uuid}, {"name", revision.doc.name}, {"version", version},
        {"versionConstraint", "^" + version}, {"rules", std::move(rules)}};
    return {{"apiVersion", "v1"}, {"kind", "ExecutionPlan"}, {"benchmarks", Json::array({std::move(block)})}};
}

Catalog::Resolution Catalog::Resolve(const Json& document, const std::string& finalDir) const
{
    if (Field(document, "apiVersion", EINVAL) != "v1" || Field(document, "kind", EINVAL) != "ExecutionPlan" ||
        !document.contains("benchmarks") || !document.at("benchmarks").is_array()) Fail(EINVAL, "invalid execution plan envelope");
    Resolution result;
    result.stored = document;
    result.offline = {{"benchmarks", document.at("benchmarks")}};
    auto& blocks = result.offline["benchmarks"];
    std::vector<Document> docs;
    std::vector<std::pair<std::string, ComplianceEngine::BenchmarkInfo>> identities;
    std::set<std::string> uuids;
    for (auto& block : blocks)
    {
        auto uuid = Field(block, "uuid", EINVAL);
        if (block.contains("file") || !uuids.insert(uuid).second) Fail(EINVAL, "file reference or duplicate UUID in daemon plan");
        auto rev = Load(uuid);
        block.erase("uuid");
        auto filename = uuid + ".json";
        block["file"] = finalDir.empty() ? uuid : (fs::path(finalDir) / filename).string();
        if (!finalDir.empty()) result.files.emplace_back(filename, std::move(rev.bytes));
        identities.emplace_back(uuid, rev.doc.benchmarkInfo);
        result.benchmarks.push_back({{"uuid", uuid}, {"version", rev.summary["version"]}, {"sha256", rev.summary["sha256"]}});
        docs.emplace_back(std::move(rev.doc));
    }
    auto duplicates = K::CheckUniqueBenchmarkIdentities(identities);
    if (duplicates.HasValue()) Fail(EINVAL, duplicates.Value().message);
    auto validate = [&] {
        auto bytes = result.offline.dump();
        Bound(bytes.size());
        auto plan = K::ParsePlanString(bytes, nullptr);
        if (!plan) Fail(plan.Error().code == EFBIG ? EFBIG : EINVAL, plan.Error().message);
        auto error = K::ValidatePlanContent(plan.Value(), docs);
        if (error.HasValue()) Fail(error.Value().code > 0 ? error.Value().code : EINVAL, error.Value().message);
    };
    validate();
    bool changed = false;
    for (std::size_t i = 0; i < blocks.size(); ++i)
    {
        auto& rules = blocks[i]["rules"];
        result.selected += rules.size();
        result.skipped += docs[i].resources.size() - rules.size();
        for (const auto& resource : docs[i].resources)
        {
            auto selected = rules.find(resource.id);
            if (selected == rules.end()) continue;
            if (!finalDir.empty() && selected->at("mode") == "enforce") Fail(ENOTSUP, "enforce is not supported");
            for (const auto& [name, meta] : resource.parameterMetadata)
            {
                auto& params = (*selected)["parameters"];
                if (!params.contains(name))
                {
                    params[name] = meta.defaultValue;
                    result.stored["benchmarks"][i]["rules"][resource.id]["parameters"][name] = meta.defaultValue;
                    changed = true;
                }
            }
        }
    }
    if (changed) validate();
    return result;
}

Json Catalog::ReadPlan(const std::string& uuid) const
{
    if (!IsUuid(uuid)) Fail(EINVAL, "invalid plan UUID");
    auto it = planHashes_.find(uuid);
    if (it == planHashes_.end()) Fail(ENOENT, uuid);
    return FromStore(uuid, [&] {
        auto bytes = ReadFile(fs::path(dynamicRoot_) / "plans" / (uuid + ".json"), MaxRecord);
        if (Sha256(bytes) != it->second) Fail(EBADMSG, "plan changed: " + uuid);
        Json record = Parse(bytes, EBADMSG);
        auto digest = Field(record, "recordSha256", EBADMSG);
        record.erase("recordSha256");
        if (Sha256(record.dump()) != digest) Fail(EBADMSG, "plan record digest mismatch: " + uuid);
        if (Field(record, "uuid", EBADMSG) != uuid || !record.contains("plan") || !record["plan"].is_object())
            Fail(EBADMSG, "invalid plan record: " + uuid);
        Field(record, "createdAt", EBADMSG);
        Field(record, "createdBy", EBADMSG);
        return record;
    });
}

Json Catalog::PlanPut(const std::string& bytes, const std::string& principal)
{
    Bound(bytes.size());
    if (principal.empty() || principal.find('\0') != std::string::npos) Fail(EINVAL, "invalid principal");
    auto resolved = Resolve(Parse(bytes, EINVAL), "");
    Bound(resolved.stored.dump().size());
    auto uuid = NewUuid();
    auto path = fs::path(dynamicRoot_) / "plans" / (uuid + ".json");
    if (planHashes_.count(uuid) || Exists(path)) Fail(EEXIST, uuid);
    Json record = {{"uuid", uuid}, {"createdBy", principal}, {"createdAt", Now()}, {"plan", std::move(resolved.stored)}};
    std::string content;
    try
    {
        record["recordSha256"] = Sha256(record.dump());
        content = record.dump();
    }
    catch (const Json::exception&) { Fail(EINVAL, "invalid plan principal"); }
    Bound(content.size(), MaxRecord);
    CheckSpace(content.size());
    AtomicWrite(path, content);
    planHashes_.emplace(uuid, Sha256(content));
    return {{"uuid", uuid}};
}

Json Catalog::PlanList() const
{
    Json list = Json::array();
    for (const auto& item : planHashes_) list.push_back(ReadPlan(item.first));
    return list;
}

Json Catalog::Snapshot(const std::string& planUuid, const std::string& jobStagingDir) const
{
    auto stage = Absolute(jobStagingDir);
    if (stage.string().find(dynamicRoot_ + "/") != 0 || stage.extension() != ".tmp" || stage.stem().empty())
        Fail(EINVAL, "snapshot requires a staging directory within the store");
    CheckDir(stage);
    auto finalDir = stage;
    finalDir.replace_extension("");
    Json plan = ReadPlan(planUuid)["plan"];
    auto resolved = Resolve(plan, finalDir);
    resolved.files.emplace_back("plan.json", resolved.offline.dump());
    uint64_t required = 0;
    for (const auto& [name, contents] : resolved.files)
    {
        if (Exists(stage / name)) Fail(EEXIST, stage / name);
        if (contents.size() > UINT64_MAX - required) Fail(ENOSPC, "snapshot too large");
        required += contents.size();
    }
    CheckSpace(required);
    for (const auto& [name, contents] : resolved.files) AtomicWrite(stage / name, contents);
    return {{"benchmarks", std::move(resolved.benchmarks)}, {"totalRules", resolved.selected}, {"skippedRules", resolved.skipped}, {"plan", std::move(plan)}};
}
} // namespace komplid
