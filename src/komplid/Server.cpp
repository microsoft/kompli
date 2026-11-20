// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.
#include "Catalog.hpp"
#include "Jobs.hpp"
#include "kompli.grpc.pb.h"

#include <grpcpp/grpcpp.h>
#include <grpcpp/server_posix.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <climits>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

#if !defined(__linux__) || !defined(GPR_SUPPORT_CHANNELS_FROM_FD)
#error "komplid requires Linux peer credentials and gRPC POSIX channel-from-fd support"
#endif

namespace
{
namespace api = kompli::v1;
namespace fs = std::filesystem;
using komplid::Json;
using Code = grpc::StatusCode;
using namespace std::string_literals;
constexpr size_t DocumentLimit = 8 * 1024 * 1024;
constexpr int ReceiveLimit = DocumentLimit + 1024;
constexpr char Runtime[] = "/run/kompli";
constexpr char Reader[] = "reader", Executor[] = "executor", Admin[] = "benchmark-administrator";

void Require(bool ok, const char* message)
{
    if (!ok) throw std::runtime_error(message);
}
void Check(int rc, const char* operation)
{
    if (rc < 0) throw std::system_error(errno, std::generic_category(), operation);
}
struct Fd
{
    int n;
    explicit Fd(int fd) : n(fd) { Check(fd, "open descriptor"); }
    Fd(const Fd&) = delete;
    Fd(Fd&& other) noexcept : n(other.n) { other.n = -1; }
    ~Fd() { if (n >= 0) close(n); }
};

fs::path Path(const std::string& value)
{
    fs::path p(value);
    Require(value.find('\0') == value.npos && p.is_absolute() && p.has_filename() &&
        p.lexically_normal().string() == value, "expected canonical absolute file path");
    return p;
}

void TrustedDirectory(const fs::path& path)
{
    fs::path prefix;
    for (const auto& part : path)
    {
        prefix /= part;
        struct stat st{};
        Check(lstat(prefix.c_str(), &st), "inspect directory");
        Require(S_ISDIR(st.st_mode) && st.st_uid == 0 && !(st.st_mode & 0022), "unsafe directory");
    }
}

std::string TrustedFile(const std::string& path, bool secret = false)
{
    TrustedDirectory(Path(path).parent_path());
    Fd fd(open(path.c_str(), O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC));
    struct stat st{};
    Check(fstat(fd.n, &st), "inspect configuration file");
    Require(S_ISREG(st.st_mode) && st.st_uid == 0 && st.st_nlink == 1 &&
        !(st.st_mode & (secret ? 0077 : 0022)), "unsafe configuration file");
    constexpr size_t limit = 1024 * 1024;
    Require(st.st_size > 0 && static_cast<uint64_t>(st.st_size) <= limit, "invalid configuration file size");
    std::string bytes;
    char buffer[8192];
    for (;;)
    {
        auto count = read(fd.n, buffer, sizeof(buffer));
        if (count < 0 && errno == EINTR) continue;
        Check(static_cast<int>(count), "read configuration file");
        if (!count) break;
        Require(bytes.size() + count <= limit, "configuration file exceeds size limit");
        bytes.append(buffer, count);
    }
    Require(bytes.find('\0') == bytes.npos, "unexpected NUL in configuration file");
    return bytes;
}

void Keys(const Json& j, std::initializer_list<const char*> names)
{
    Require(j.is_object() && j.size() == names.size(), "unknown or missing configuration setting");
    for (auto name : names) Require(j.contains(name), "missing configuration setting");
}
std::string Text(const Json& j)
{
    auto value = j.get<std::string>();
    Require(!value.empty() && value.find('\0') == value.npos, "empty or invalid configuration string");
    return value;
}
uint64_t Number(const Json& j, uint64_t min, uint64_t max)
{
    Require(j.is_number_unsigned(), "expected unsigned configuration integer");
    auto n = j.get<uint64_t>();
    Require(n >= min && n <= max, "configuration integer out of range");
    return n;
}

bool Uri(const std::string& s)
{
    auto colon = s.find(':');
    auto letter = [](char c){ return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'); };
    if (colon == s.npos || colon == 0 || colon + 1 == s.size() || !letter(s.front())) return false;
    for (size_t i = 0; i < s.size(); ++i)
    {
        if (s[i] < '!' || s[i] > '~') return false;
        if (i < colon && !letter(s[i]) && !(s[i] >= '0' && s[i] <= '9') &&
            s[i] != '+' && s[i] != '-' && s[i] != '.') return false;
    }
    return true;
}

void TcpAddress(const std::string& address)
{
    auto sep = address.rfind(':');
    Require(sep != address.npos && sep > 0, "expected numeric IP:port");
    auto host = address.substr(0, sep);
    auto port = address.substr(sep + 1);
    int number = 0;
    auto parsed = std::from_chars(port.data(), port.data() + port.size(), number);
    Require(parsed.ec == std::errc{} && parsed.ptr == port.data() + port.size() && number > 0 &&
        number <= 65535, "invalid TCP port");
    in_addr a4{};
    in6_addr a6{};
    Require(inet_pton(AF_INET, host.c_str(), &a4) == 1 || (host.front() == '[' && host.back() == ']' &&
        inet_pton(AF_INET6, host.substr(1, host.size() - 2).c_str(), &a6) == 1), "expected numeric TCP IP");
}

struct UnixEndpoint { std::string path; gid_t gid; mode_t mode; };
struct TcpEndpoint { std::string address; std::shared_ptr<grpc::ServerCredentials> credentials; };
struct Config
{
    std::map<std::string, std::set<std::string>> grants;
    std::vector<UnixEndpoint> local;
    std::vector<TcpEndpoint> remote;
    size_t queue, report;
    uint64_t quota;
    unsigned timeout;
    bool Allows(const std::string& id, const char* permission) const
    {
        auto it = grants.find(id);
        return it != grants.end() && it->second.count(permission);
    }
};

Config ReadConfig()
{
    Config cfg{};
    using Event = Json::parse_event_t;
    std::vector<std::set<std::string>> keys;
    auto uniqueKeys = [&](int depth, Event event, Json& value) {
        Require(depth < 32, "configuration nesting too deep");
        if (event == Event::object_start) keys.emplace_back();
        if (event == Event::key) Require(keys.back().insert(value.get<std::string>()).second, "duplicate setting");
        if (event == Event::object_end) keys.pop_back();
        return true;
    };
    auto j = Json::parse(TrustedFile("/etc/kompli/komplid.conf"), uniqueKeys);
    Keys(j, {"configVersion", "listeners", "authorization", "limits"});
    Number(j.at("configVersion"), 1, 1);
    const auto& limits = j.at("limits");
    Keys(limits, {"queueDepth", "reportBytes", "workerTimeoutSeconds", "storageQuotaBytes"});
    cfg.queue = Number(limits.at("queueDepth"), 1, SIZE_MAX);
    cfg.report = Number(limits.at("reportBytes"), 1, INT_MAX - 2 * DocumentLimit);
    cfg.timeout = Number(limits.at("workerTimeoutSeconds"), 1, UINT_MAX);
    cfg.quota = Number(limits.at("storageQuotaBytes"), 1, UINT64_MAX);
    const auto& auth = j.at("authorization");
    Keys(auth, {"localPrincipals", "certificatePrincipals"});
    for (bool local : {true, false})
    {
        const auto& entries = auth.at(local ? "localPrincipals" : "certificatePrincipals");
        Require(entries.is_array(), "principals must be an array");
        for (const auto& entry : entries)
        {
            Keys(entry, {local ? "uid" : "uriSan", "permissions"});
            std::string id;
            if (local) id = "uid:" + std::to_string(Number(entry.at("uid"), 0, static_cast<uid_t>(-1) - 1));
            else
            {
                auto uri = Text(entry.at("uriSan"));
                Require(Uri(uri), "invalid certificate URI SAN");
                id = "uri:" + uri;
            }
            auto [it, inserted] = cfg.grants.try_emplace(id);
            Require(inserted && entry.at("permissions").is_array(), "duplicate principal or invalid permission list");
            for (const auto& p : entry.at("permissions"))
            {
                auto name = Text(p);
                Require((name == Reader || name == Executor || name == Admin) && it->second.insert(name).second,
                    "invalid or duplicate permission");
            }
        }
    }
    std::set<std::string> endpoints;
    Require(j.at("listeners").is_array() && !j.at("listeners").empty(), "listeners required");
    for (const auto& ep : j.at("listeners"))
    {
        if (ep.at("type") == "unix")
        {
            Keys(ep, {"type", "path", "mode", "group"});
            auto path = Text(ep.at("path"));
            TrustedDirectory(Path(path).parent_path());
            Require(path.size() < sizeof(sockaddr_un::sun_path) && endpoints.insert(path).second,
                "invalid or duplicate socket path");
            auto mode = Text(ep.at("mode"));
            Require(mode == "0600" || mode == "0660", "local mode must be 0600 or 0660");
            auto group = getgrnam(Text(ep.at("group")).c_str());
            Require(group != nullptr, "unknown socket group");
            cfg.local.push_back({path, group->gr_gid, static_cast<mode_t>(mode == "0600" ? 0600 : 0660)});
        }
        else
        {
            Keys(ep, {"type", "address", "tls"});
            Require(ep.at("type") == "tcp", "unknown listener type");
            auto address = Text(ep.at("address"));
            TcpAddress(address);
            Require(endpoints.insert(address).second, "duplicate TCP listener");
            auto& tls = ep.at("tls");
            Keys(tls, {"certificateFile", "privateKeyFile", "clientCaFile"});
            grpc::SslServerCredentialsOptions options(GRPC_SSL_REQUEST_AND_REQUIRE_CLIENT_CERTIFICATE_AND_VERIFY);
            options.pem_root_certs = TrustedFile(Text(tls.at("clientCaFile")));
            options.pem_key_cert_pairs.push_back({TrustedFile(Text(tls.at("privateKeyFile")), true),
                TrustedFile(Text(tls.at("certificateFile")))});
            cfg.remote.push_back({address, grpc::SslServerCredentials(options)});
            Require(cfg.remote.back().credentials != nullptr, "invalid TLS credentials");
        }
    }
    return cfg;
}

// The gRPC SAN string property erases GeneralName's type. Read the verified
// leaf certificate instead; a DNS SAN or CN must never match a URI grant.
std::string CertificateId(const grpc::ServerContext& ctx)
{
    const auto auth = ctx.auth_context();
    if (!auth || !auth->IsPeerAuthenticated()) return {};
    auto pem = auth->FindPropertyValues(GRPC_X509_PEM_CERT_PROPERTY_NAME);
    if (pem.size() != 1 || pem[0].size() > INT_MAX) return {};
    std::unique_ptr<BIO, decltype(&BIO_free)> bio(
        BIO_new_mem_buf(pem[0].data(), static_cast<int>(pem[0].size())), BIO_free);
    if (!bio) return {};
    std::unique_ptr<X509, decltype(&X509_free)> cert(
        PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr), X509_free);
    if (!cert) return {};
    std::unique_ptr<GENERAL_NAMES, decltype(&GENERAL_NAMES_free)> sans(
        static_cast<GENERAL_NAMES*>(X509_get_ext_d2i(cert.get(), NID_subject_alt_name, nullptr, nullptr)),
        GENERAL_NAMES_free);
    if (!sans) return {};
    std::string principal;
    for (int i = 0; i < sk_GENERAL_NAME_num(sans.get()); ++i)
    {
        auto name = sk_GENERAL_NAME_value(sans.get(), i);
        if (name->type != GEN_URI) continue;
        auto value = name->d.uniformResourceIdentifier;
        if (!principal.empty() || !value || ASN1_STRING_length(value) <= 0) return {};
        std::string uri(reinterpret_cast<const char*>(ASN1_STRING_get0_data(value)), ASN1_STRING_length(value));
        if (!Uri(uri)) return {};
        principal = "uri:" + uri;
    }
    return principal;
}

grpc::Status StatusFor(int error)
{
    switch (error)
    {
        case EINVAL: return {Code::INVALID_ARGUMENT, "invalid request"};
        case ENOENT: return {Code::NOT_FOUND, "object not found"};
        case ENOTSUP: return {Code::FAILED_PRECONDITION, "operation precondition not satisfied"};
        case EEXIST: return {Code::ALREADY_EXISTS, "object already exists"};
        case EFBIG: case ENOSPC: case EDQUOT: return {Code::RESOURCE_EXHAUSTED, "configured limit exceeded"};
        case ESHUTDOWN: case EBUSY: return {Code::UNAVAILABLE, "service unavailable"};
        case EBADMSG: return {Code::DATA_LOSS, "invalid stored record"};
        default: return {Code::INTERNAL, "internal service failure"};
    }
}
void CheckDocument(const std::string& bytes)
{
    if (bytes.size() > DocumentLimit) throw std::system_error(EFBIG, std::generic_category());
}

void Summary(const Json& j, api::BenchmarkSummary* b)
{
    b->set_uuid(j.at("uuid").get<std::string>());
    b->set_name(j.value("name", ""s));
    b->set_version(j.at("version").get<std::string>());
    b->set_benchmark_version(j.value("benchmarkVersion", ""s));
    b->set_sha256(j.at("sha256").get<std::string>());
    b->set_source(j.value("source", ""s));
}
void Rule(const Json& j, api::RuleRef* r)
{
    r->set_benchmark_uuid(j.at("benchmarkUuid").get<std::string>());
    r->set_id(j.at("id").get<std::string>());
}
void Result(const Json& j, api::ExecutionResult* r)
{
    api::State state{};
    if (!api::State_Parse(j.at("state").get<std::string>(), &state) || state == api::STATE_UNSPECIFIED)
        throw std::system_error(EBADMSG, std::generic_category());
    r->set_state(state);
    r->set_uuid(j.at("uuid").get<std::string>());
    r->set_plan_uuid(j.at("planUuid").get<std::string>());
    r->set_plan_json(j.at("plan").dump());
    r->set_principal(j.at("submittedBy").get<std::string>());
    r->set_submitted_at(j.at("submittedAt").get<std::string>());
    r->set_started_at(j.value("startedAt", ""s));
    r->set_finished_at(j.value("completedAt", ""s));
    r->set_daemon_version(j.value("daemonVersion", ""s));
    r->set_engine_version(j.value("engineVersion", ""s));
    for (const auto& b : j.at("benchmarks")) Summary(b, r->add_benchmarks());
    const auto& p = j.at("progress");
    auto progress = r->mutable_progress();
    progress->set_total_rules(p.at("totalRules").get<uint64_t>());
    progress->set_finished_rules(p.at("finishedRules").get<uint64_t>());
    progress->set_skipped_rules(p.at("skippedRules").get<uint64_t>());
    if (p.contains("currentRule")) Rule(p.at("currentRule"), progress->mutable_current_rule());
    if (state == api::SUCCEEDED) r->set_report_json(j.at("report").dump());
    if (state == api::FAILED || state == api::INTERRUPTED)
    {
        const auto& e = j.at("error");
        auto error = r->mutable_error();
        if (e.is_object())
        {
            error->set_category(e.at("category").get<std::string>());
            error->set_message(e.at("message").get<std::string>());
            if (e.contains("failedRule")) Rule(e.at("failedRule"), error->mutable_failed_rule());
        }
        else
        {
            error->set_category(state == api::FAILED ? "execution_failed" : "execution_interrupted");
            error->set_message(e.get<std::string>());
        }
        if (j.contains("incompleteEvidence")) r->set_incomplete_evidence_json(j.at("incompleteEvidence").dump());
    }
}

class Service final : public api::Kompli::Service
{
    const Config& cfg;
    const std::string boundUid; // Empty only on the separate, exclusively mTLS server.
    komplid::Catalog& catalog;
    std::mutex& mutex;
    komplid::Jobs& jobs;

    template<class F>
    grpc::Status Call(grpc::ServerContext* ctx, const char* permission, F operation)
    {
        try
        {
            const auto principal = boundUid.empty() ? CertificateId(*ctx) : boundUid;
            if (principal.empty()) return {Code::UNAUTHENTICATED, "verified caller identity required"};
            if (!cfg.Allows(principal, permission)) return {Code::PERMISSION_DENIED, "permission not granted"};
            operation(principal);
            return grpc::Status::OK;
        }
        catch (const std::system_error& e) { return StatusFor(e.code().value()); }
        catch (const Json::exception&) { return StatusFor(EBADMSG); }
        catch (const std::bad_alloc&) { return StatusFor(ENOSPC); }
        catch (...) { return StatusFor(EIO); }
    }
    template<class F> Json Store(F operation)
    {
        std::lock_guard<std::mutex> guard(mutex);
        return operation();
    }
public:
    Service(const Config& c, std::string uid, komplid::Catalog& s, std::mutex& m, komplid::Jobs& q)
        : cfg(c), boundUid(std::move(uid)), catalog(s), mutex(m), jobs(q) {}

    grpc::Status BenchmarkPut(grpc::ServerContext* ctx, const api::BenchmarkPutRequest* req,
        api::BenchmarkPutResponse* res) override
    {
        return Call(ctx, Admin, [&](const std::string&) {
            CheckDocument(req->benchmark_json());
            res->set_uuid(Store([&] { return catalog.BenchmarkPut(req->benchmark_json()); }).at("uuid").get<std::string>());
        });
    }
    grpc::Status BenchmarkUpdate(grpc::ServerContext* ctx, const api::BenchmarkUpdateRequest* req,
        api::BenchmarkUpdateResponse* res) override
    {
        return Call(ctx, Admin, [&](const std::string&) {
            CheckDocument(req->benchmark_json());
            Summary(Store([&] { return catalog.BenchmarkUpdate(req->uuid(), req->benchmark_json()); }), res->mutable_benchmark());
        });
    }
    grpc::Status BenchmarkList(grpc::ServerContext* ctx, const api::BenchmarkListRequest*,
        api::BenchmarkListResponse* res) override
    {
        return Call(ctx, Reader, [&](const std::string&) {
            for (const auto& j : Store([&] { return catalog.BenchmarkList(); })) Summary(j, res->add_benchmarks());
        });
    }
    grpc::Status PlanGetDefault(grpc::ServerContext* ctx, const api::PlanGetDefaultRequest* req,
        api::PlanGetDefaultResponse* res) override
    {
        return Call(ctx, Reader, [&](const std::string&) {
            res->set_plan_json(Store([&] { return catalog.PlanDefault(req->benchmark_uuid()); }).dump());
        });
    }
    grpc::Status PlanPut(grpc::ServerContext* ctx, const api::PlanPutRequest* req, api::PlanPutResponse* res) override
    {
        return Call(ctx, Admin, [&](const std::string& principal) {
            CheckDocument(req->plan_json());
            res->set_uuid(Store([&] { return catalog.PlanPut(req->plan_json(), principal); }).at("uuid").get<std::string>());
        });
    }
    grpc::Status PlanList(grpc::ServerContext* ctx, const api::PlanListRequest*, api::PlanListResponse* res) override
    {
        return Call(ctx, Reader, [&](const std::string&) {
            for (const auto& j : Store([&] { return catalog.PlanList(); }))
            {
                auto p = res->add_plans();
                p->set_uuid(j.at("uuid").get<std::string>());
                p->set_plan_json(j.at("plan").dump());
                p->set_created_by(j.at("createdBy").get<std::string>());
                p->set_created_at(j.at("createdAt").get<std::string>());
            }
        });
    }
    grpc::Status PlanExecute(grpc::ServerContext* ctx, const api::PlanExecuteRequest* req,
        api::PlanExecuteResponse* res) override
    {
        return Call(ctx, Executor, [&](const std::string& principal) {
            res->set_result_uuid(jobs.Execute(req->plan_uuid(), principal).at("uuid").get<std::string>());
        });
    }
    grpc::Status ResultGet(grpc::ServerContext* ctx, const api::ResultGetRequest* req, api::ResultGetResponse* res) override
    {
        return Call(ctx, Reader, [&](const std::string&) { Result(jobs.Get(req->result_uuid()), res->mutable_result()); });
    }
};

struct RpcServer
{
    Service service;
    std::unique_ptr<grpc::Server> server;

    RpcServer(const Config& cfg, const std::string& id, komplid::Catalog& catalog,
        std::mutex& mutex, komplid::Jobs& jobs) : service(cfg, id, catalog, mutex, jobs)
    {
        grpc::ServerBuilder builder;
        builder.SetMaxReceiveMessageSize(ReceiveLimit);
        builder.SetMaxSendMessageSize(static_cast<int>(cfg.report + 2 * DocumentLimit));
        builder.AddChannelArgument("grpc.so_reuseport", 0);
        builder.RegisterService(&service);
        std::vector<int> ports(cfg.remote.size());
        if (id.empty())
            for (size_t i = 0; i < cfg.remote.size(); ++i)
                builder.AddListeningPort(cfg.remote[i].address, cfg.remote[i].credentials, &ports[i]);
        server = builder.BuildAndStart();
        Require(server != nullptr && (!id.empty() ||
            std::all_of(ports.begin(), ports.end(), [](int port) { return port > 0; })), "gRPC startup failed");
    }
    ~RpcServer()
    {
        server->Shutdown(std::chrono::system_clock::now());
        server->Wait();
    }
};

class Socket
{
    const UnixEndpoint& ep;
    Fd fd;
    struct stat identity{};
public:
    explicit Socket(const UnixEndpoint& endpoint) : ep(endpoint),
        fd(socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0))
    {
        // The singleton lock is held, and the entire parent chain is trusted.
        // Only replace an old daemon socket, never an arbitrary file or link.
        struct stat old{};
        if (lstat(ep.path.c_str(), &old) == 0)
        {
            Require(S_ISSOCK(old.st_mode) && old.st_uid == 0 && old.st_nlink == 1, "unsafe existing socket path");
            Check(unlink(ep.path.c_str()), "remove stale socket");
        }
        else if (errno != ENOENT) Check(-1, "inspect existing socket");
        sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        std::memcpy(addr.sun_path, ep.path.c_str(), ep.path.size() + 1);
        Check(bind(fd.n, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)), "bind local socket");
        try
        {
            Check(lstat(ep.path.c_str(), &identity), "inspect bound socket");
            Check(chown(ep.path.c_str(), 0, ep.gid), "set socket group");
            Check(chmod(ep.path.c_str(), ep.mode), "set socket mode");
            Check(listen(fd.n, SOMAXCONN), "listen on local socket");
        }
        catch (...) { unlink(ep.path.c_str()); throw; }
    }
    ~Socket()
    {
        struct stat st{};
        if (!lstat(ep.path.c_str(), &st) && st.st_dev == identity.st_dev && st.st_ino == identity.st_ino)
            unlink(ep.path.c_str());
    }
    int Get() const { return fd.n; }
};

volatile sig_atomic_t stopping = 0;
void Stop(int) { stopping = 1; }

int Run()
{
    Require(geteuid() == 0, "root service required");
    umask(0077);
    struct sigaction action{};
    sigemptyset(&action.sa_mask);
    action.sa_handler = Stop;
    Check(sigaction(SIGTERM, &action, nullptr), "set termination handler");
    Check(sigaction(SIGINT, &action, nullptr), "set interrupt handler");
    TrustedDirectory("/run");
    if (mkdir(Runtime, 0755) == 0) Check(chmod(Runtime, 0755), "set runtime directory permissions");
    else if (errno != EEXIST) Check(-1, "create runtime directory");
    TrustedDirectory(Runtime);
    Fd lock(open("/run/kompli/komplid.lock", O_RDWR | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600));
    struct stat st{};
    Check(fstat(lock.n, &st), "inspect singleton lock");
    Require(S_ISREG(st.st_mode) && st.st_uid == 0 && !(st.st_mode & 0077) && st.st_nlink == 1, "unsafe singleton lock");
    Check(flock(lock.n, LOCK_EX | LOCK_NB), "acquire singleton lock");

    auto cfg = ReadConfig();
    std::vector<std::unique_ptr<Socket>> sockets;
    std::vector<pollfd> pollset;
    for (const auto& ep : cfg.local)
    {
        sockets.push_back(std::make_unique<Socket>(ep));
        pollset.push_back({sockets.back()->Get(), POLLIN, 0});
    }
    komplid::Catalog catalog("/var/lib/kompli", "/usr/share/kompli", cfg.quota);
    std::mutex mutex;
    komplid::Jobs jobs(catalog, mutex, [&](const std::string& id) { return cfg.Allows(id, Executor); },
        cfg.queue, cfg.report, cfg.timeout);
    std::unique_ptr<RpcServer> tcp;
    if (!cfg.remote.empty()) tcp = std::make_unique<RpcServer>(cfg, "", catalog, mutex, jobs);
    std::map<std::string, std::unique_ptr<RpcServer>> byUid;
    for (const auto& ep : cfg.local) std::cerr << "komplid listening on unix:" << ep.path << '\n';
    for (const auto& ep : cfg.remote) std::cerr << "komplid listening on mTLS " << ep.address << '\n';
    while (!stopping)
    {
        auto rc = poll(pollset.data(), pollset.size(), 250);
        if (rc < 0 && errno == EINTR) continue;
        Check(rc, "poll listeners");
        for (auto& s : pollset)
        {
            Require(!(s.revents & (POLLERR | POLLHUP | POLLNVAL)), "local listener failure");
            if (!(s.revents & POLLIN)) continue;
            int raw = accept4(s.fd, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
            if (raw < 0 && (errno == EAGAIN || errno == EINTR || errno == ECONNABORTED)) continue;
            Fd client(raw);
            struct ucred peer{};
            socklen_t len = sizeof(peer);
            if (getsockopt(client.n, SOL_SOCKET, SO_PEERCRED, &peer, &len) != 0 ||
                len != sizeof(peer) || peer.uid == static_cast<uid_t>(-1)) continue;
            auto id = "uid:" + std::to_string(peer.uid);
            if (!cfg.grants.count(id)) continue; // Bound server count by configured principals.
            auto& target = byUid[id];
            if (!target) target = std::make_unique<RpcServer>(cfg, id, catalog, mutex, jobs);
            // This gRPC POSIX API transfers ownership of this exact connected
            // descriptor. No listening port, metadata or peer-address lookup.
            grpc::AddInsecureChannelFromFd(target->server.get(), client.n);
            client.n = -1;
        }
    }
    return 0;
}
} // namespace

int main(int argc, char**)
{
    try
    {
        Require(argc == 1, "usage: komplid");
        return Run();
    }
    catch (const Json::exception&)
    {
        std::cerr << "komplid: malformed configuration or stored record\n";
    }
    catch (const std::exception& e) { std::cerr << "komplid: " << e.what() << '\n'; }
    return 1;
}
