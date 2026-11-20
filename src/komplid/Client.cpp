// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.
#include "kompli.grpc.pb.h"
#include <grpcpp/create_channel_posix.h>
#include <grpcpp/grpcpp.h>
#include <nlohmann/json.hpp>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <chrono>
#include <cstring>
#include <fstream>
#include <iostream>
#include <map>
#include <stdexcept>

namespace
{
namespace api = kompli::v1;
using Json = nlohmann::json;
const char* usage =
    "kompli daemon [--endpoint ADDRESS] [--ca FILE --cert FILE --key FILE] [--deadline SECONDS]\n"
    "  benchmark put FILE | benchmark list | benchmark update UUID FILE\n"
    "  plan default BENCHMARK_UUID | plan put FILE | plan list | plan execute PLAN_UUID\n"
    "  result get RESULT_UUID [--report]\n";

std::string Read(const std::string& path, size_t limit)
{
    std::ifstream in(path, std::ios::binary);
    if (!in)
        throw std::runtime_error("cannot open " + path);
    std::string data;
    char buf[16384];
    while (in.read(buf, sizeof(buf)) || in.gcount())
    {
        if (static_cast<size_t>(in.gcount()) > limit - data.size())
            throw std::runtime_error("file exceeds size limit: " + path);
        data.append(buf, in.gcount());
    }
    if (in.bad())
        throw std::runtime_error("error reading " + path);
    return data;
}

std::shared_ptr<grpc::Channel> Connect(const std::string& endpoint, const std::map<std::string,std::string>& options)
{
    grpc::ChannelArguments args;
    args.SetMaxReceiveMessageSize(256 * 1024 * 1024);
    args.SetMaxSendMessageSize(9 * 1024 * 1024);
    args.SetInt("grpc.enable_retries", 0);
    if (endpoint.compare(0, 7, "unix://") == 0)
    {
        if (options.count("--cert") || options.count("--ca") || options.count("--key"))
            throw std::invalid_argument("TLS options do not apply to peer-authenticated Unix sockets");
        sockaddr_un address{};
        const auto path = endpoint.substr(7);
        if (path.empty() || path.front() != '/' || path.size() >= sizeof(address.sun_path))
            throw std::invalid_argument("expected an absolute Unix socket path");
        address.sun_family = AF_UNIX;
        std::memcpy(address.sun_path, path.c_str(), path.size() + 1);
        int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if (fd < 0)
            throw std::system_error(errno, std::generic_category(), "create Unix socket");
        if (connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) < 0)
        {
            int e = errno;
            close(fd);
            throw std::system_error(e, std::generic_category(), "connect to " + path);
        }
        ucred peer{};
        socklen_t len = sizeof(peer);
        if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &len) != 0 || len != sizeof(peer) || peer.uid != 0)
        {
            close(fd);
            throw std::runtime_error("server is not a verified root Unix socket peer");
        }
        return grpc::CreateCustomInsecureChannelFromFd("localhost", fd, args);
    }
    if (!options.count("--ca") || !options.count("--cert") || !options.count("--key"))
        throw std::invalid_argument("network endpoints require --ca, --cert and --key");
    grpc::SslCredentialsOptions creds;
    creds.pem_root_certs = Read(options.at("--ca"), 1024 * 1024);
    creds.pem_cert_chain = Read(options.at("--cert"), 1024 * 1024);
    creds.pem_private_key = Read(options.at("--key"), 1024 * 1024);
    if (creds.pem_root_certs.empty() || creds.pem_cert_chain.empty() || creds.pem_private_key.empty())
        throw std::invalid_argument("empty TLS credential");
    return grpc::CreateCustomChannel(endpoint, grpc::SslCredentials(creds), args);
}

void Check(const grpc::Status& status)
{
    if (!status.ok())
        throw std::runtime_error("RPC " + std::to_string(status.error_code()) + ": " + status.error_message());
}

Json Summary(const api::BenchmarkSummary& s)
{
    return {{"uuid",s.uuid()}, {"name",s.name()}, {"version",s.version()}, {"benchmarkVersion",s.benchmark_version()},
        {"sha256",s.sha256()}, {"source",s.source()}};
}

Json Rule(const api::RuleRef& r)
{
    return {{"benchmarkUuid", r.benchmark_uuid()}, {"id", r.id()}};
}

Json Result(const api::ExecutionResult& r)
{
    const auto& p = r.progress();
    Json j = {{"uuid",r.uuid()}, {"planUuid",r.plan_uuid()}, {"state",api::State_Name(r.state())},
        {"submittedAt",r.submitted_at()}, {"submittedBy",r.principal()}, {"benchmarks",Json::array()},
        {"progress",{{"totalRules",p.total_rules()}, {"finishedRules",p.finished_rules()}, {"skippedRules",p.skipped_rules()}}}};
    if (p.has_current_rule()) j["progress"]["currentRule"] = Rule(p.current_rule());
    for (const auto& b : r.benchmarks()) j["benchmarks"].push_back(Summary(b));
    if (!r.started_at().empty()) j["startedAt"] = r.started_at();
    if (!r.finished_at().empty()) j["completedAt"] = r.finished_at();
    if (!r.daemon_version().empty()) j["daemonVersion"] = r.daemon_version();
    if (!r.engine_version().empty()) j["engineVersion"] = r.engine_version();
    if (!r.report_json().empty()) j["report"] = Json::parse(r.report_json());
    if (!r.plan_json().empty()) j["plan"] = Json::parse(r.plan_json());
    if (!r.incomplete_evidence_json().empty()) j["incompleteEvidence"] = Json::parse(r.incomplete_evidence_json());
    if (r.has_error())
    {
        j["error"] = {{"category", r.error().category()}, {"message", r.error().message()}};
        if (r.error().has_failed_rule()) j["error"]["failedRule"] = Rule(r.error().failed_rule());
    }
    return j;
}
}

int RunDaemonClient(int argc, char** argv)
{
    try
    {
        std::map<std::string,std::string> options;
        int i = 2;
        while (i < argc && std::string(argv[i]).compare(0, 2, "--") == 0)
        {
            std::string k(argv[i++]);
            if (k == "--help") { std::cout << usage; return 0; }
            if ((k != "--ca" && k != "--cert" && k != "--key" && k != "--endpoint" && k != "--deadline") ||
                i == argc || !options.emplace(k,argv[i++]).second)
                throw std::invalid_argument(usage);
        }
        if (argc-i < 2)
            throw std::invalid_argument(usage);
        auto cmd = std::string(argv[i]) + " " + argv[i+1];
        i += 2;
        int count = argc-i;
        auto deadline = options.count("--deadline") ? options.at("--deadline") : "30";
        if (deadline.empty() || deadline.find_first_not_of("0123456789") != std::string::npos ||
            deadline.size() > 9 || std::stoul(deadline) == 0)
            throw std::invalid_argument("invalid deadline in seconds");
        auto stub = api::Kompli::NewStub(Connect(options.count("--endpoint") ? options.at("--endpoint") :
            "unix:///run/kompli/komplid.sock", options));
        grpc::ClientContext ctx;
        ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(std::stoul(deadline)));
        constexpr size_t limit = 8 * 1024 * 1024;
        if (cmd == "benchmark put" && count == 1)
        {
            api::BenchmarkPutRequest req; api::BenchmarkPutResponse res;
            req.set_benchmark_json(Read(argv[i], limit));
            Check(stub->BenchmarkPut(&ctx, req, &res)); std::cout << res.uuid();
        }
        else if (cmd == "benchmark list" && count == 0)
        {
            api::BenchmarkListResponse res;
            Check(stub->BenchmarkList(&ctx, {}, &res));
            Json records = Json::array();
            for (const auto& b : res.benchmarks()) records.push_back(Summary(b));
            std::cout << records.dump();
        }
        else if (cmd == "benchmark update" && count == 2)
        {
            api::BenchmarkUpdateRequest req; api::BenchmarkUpdateResponse res;
            req.set_uuid(argv[i]); req.set_benchmark_json(Read(argv[i+1], limit));
            Check(stub->BenchmarkUpdate(&ctx, req, &res)); std::cout << Summary(res.benchmark()).dump();
        }
        else if (cmd == "plan default" && count == 1)
        {
            api::PlanGetDefaultRequest req; api::PlanGetDefaultResponse res; req.set_benchmark_uuid(argv[i]);
            Check(stub->PlanGetDefault(&ctx, req, &res)); std::cout << res.plan_json();
        }
        else if (cmd == "plan put" && count == 1)
        {
            api::PlanPutRequest req; api::PlanPutResponse res; req.set_plan_json(Read(argv[i], limit));
            Check(stub->PlanPut(&ctx, req, &res)); std::cout << res.uuid();
        }
        else if (cmd == "plan list" && count == 0)
        {
            api::PlanListResponse res; Check(stub->PlanList(&ctx, {}, &res));
            Json records = Json::array();
            for (const auto& p : res.plans())
                records.push_back({{"uuid",p.uuid()}, {"plan",Json::parse(p.plan_json())},
                    {"createdAt",p.created_at()}, {"createdBy",p.created_by()}});
            std::cout << records.dump();
        }
        else if (cmd == "plan execute" && count == 1)
        {
            api::PlanExecuteRequest req; api::PlanExecuteResponse res; req.set_plan_uuid(argv[i]);
            Check(stub->PlanExecute(&ctx, req, &res)); std::cout << res.result_uuid();
        }
        else if (cmd == "result get" && (count == 1 || (count == 2 && std::string(argv[i+1]) == "--report")))
        {
            api::ResultGetRequest req; api::ResultGetResponse res; req.set_result_uuid(argv[i]);
            Check(stub->ResultGet(&ctx, req, &res));
            const auto& r = res.result();
            if (count == 2)
            {
                if (r.state() != api::SUCCEEDED || r.report_json().empty())
                    throw std::runtime_error("no completed report; job state is " + api::State_Name(r.state()));
                std::cout << r.report_json();
            }
            else std::cout << Result(r).dump();
            if (r.state() == api::FAILED || r.state() == api::INTERRUPTED)
            { std::cout << '\n'; return 1; }
        }
        else throw std::invalid_argument(usage);
        std::cout << '\n';
        return 0;
    }
    catch (const std::exception& e)
    {
        std::cerr << "kompli daemon: " << e.what() << '\n';
        return 1;
    }
}
