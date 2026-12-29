// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <AideSchedule.h>
#include <FileTreeWalk.h>
#include <StringTools.h>
#include <cerrno>
#include <regex>
#include <sstream>
#include <sys/stat.h>

namespace Kompli
{
namespace
{
bool RunsAide(std::string command)
{
    command = TrimWhiteSpaces(StripComment(command));
    std::istringstream args(command.substr(0, command.find_first_of(";&|")));
    std::string file;
    args >> file;
    if (file == "exec")
    {
        args >> file;
    }
    if (file.substr(file.rfind('/') + 1) != "aide")
    {
        return false;
    }
    std::string arg;
    while (args >> arg)
    {
        if (arg == "--check" || arg == "--update")
        {
            return true;
        }
    }
    return false;
}

bool HasJob(const std::string& contents, bool system, bool script)
{
    std::istringstream lines(contents);
    std::string line;
    while (std::getline(lines, line))
    {
        line = TrimWhiteSpaces(StripComment(line));
        if (line.empty())
        {
            continue;
        }
        if (!script)
        {
            std::istringstream fields(line);
            std::string field;
            const int count = (line.front() == '@' ? 1 : 5) + (system ? 1 : 0);
            for (int i = 0; i < count; ++i)
            {
                fields >> field;
            }
            if (!std::getline(fields, line))
            {
                continue;
            }
        }
        if (RunsAide(line))
        {
            return true;
        }
    }
    return false;
}

Result<bool> ScheduledByCron(ContextInterface& context)
{
    const auto user = context.ExecuteCommand("crontab -u root -l");
    if (user.HasValue() && HasJob(user.Value(), false, false))
    {
        return true;
    }
    if (!user.HasValue() && user.Error().code != 1 && user.Error().code != 127 && user.Error().code != ENOENT)
    {
        return Error("Cannot inspect root crontab", user.Error().code);
    }
    const auto system = context.GetFileContents("/etc/crontab");
    if (system.HasValue() && HasJob(system.Value(), true, false))
    {
        return true;
    }
    if (!system.HasValue() && system.Error().code != ENOENT)
    {
        return Error("Cannot inspect system crontab", system.Error().code);
    }
    for (const std::string directory : {"/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly"})
    {
        bool found = false;
        const auto walked = FileTreeWalk(
            context.GetSpecialFilePath(directory),
            [&](const std::string& root, const std::string& name, const struct stat& info) -> Result<Status> {
                if (!found && S_ISREG(info.st_mode))
                {
                    const auto file = context.GetFileContents(root + "/" + name);
                    if (!file.HasValue())
                    {
                        return Error("Cannot inspect cron job", file.Error().code);
                    }
                    found = HasJob(file.Value(), true, directory != "/etc/cron.d");
                }
                return Status::Compliant;
            },
            BreakOnNonCompliant::False, context);
        if (!walked.HasValue())
        {
            return walked.Error();
        }
        if (found)
        {
            return true;
        }
    }
    return false;
}

Result<bool> TimerRunsAide(const std::string& timer, ContextInterface& context)
{
    static const std::regex timerName(R"([A-Za-z0-9_][A-Za-z0-9_:.@-]*\.timer)");
    static const std::regex serviceName(R"([A-Za-z0-9_][A-Za-z0-9_:.@-]*\.service)");
    if (!std::regex_match(timer, timerName))
    {
        return Error("Invalid systemd timer name", EBADMSG);
    }
    const auto state = context.ExecuteCommand("systemctl show -p UnitFileState -p ActiveState -p Unit " + timer);
    if (!state.HasValue())
    {
        return Error("Cannot read systemd timer state", state.Error().code);
    }
    std::istringstream properties(state.Value());
    std::string line;
    std::string service;
    bool scheduled = false;
    while (std::getline(properties, line))
    {
        if (line == "UnitFileState=enabled" || line == "ActiveState=active")
        {
            scheduled = true;
        }
        if (line.compare(0, 5, "Unit=") == 0)
        {
            service = line.substr(5);
        }
    }
    if (!scheduled)
    {
        return false;
    }
    if (service.empty())
    {
        service = timer.substr(0, timer.size() - 6) + ".service";
    }
    if (!std::regex_match(service, serviceName))
    {
        return Error("Invalid service selected by systemd timer", EBADMSG);
    }
    const auto start = context.ExecuteCommand("systemctl show -p ExecStart --value " + service);
    if (!start.HasValue())
    {
        return Error("Cannot read timer service executable", start.Error().code);
    }
    std::istringstream commands(start.Value());
    while (std::getline(commands, line))
    {
        const auto args = line.find("argv[]=");
        if (args != std::string::npos && RunsAide(line.substr(args + 7)))
        {
            return true;
        }
    }
    return false;
}
} // namespace

Result<Status> AuditAideSchedule(IndicatorsTree& indicators, ContextInterface& context)
{
    const auto cron = ScheduledByCron(context);
    if (cron.HasValue() && cron.Value())
    {
        return indicators.Compliant("AIDE is scheduled by cron");
    }
    const auto timers = context.ExecuteCommand("systemctl list-unit-files --type=timer --no-legend");
    Optional<Error> error;
    if (!cron.HasValue())
    {
        error = cron.Error();
    }
    if (timers.HasValue())
    {
        std::istringstream lines(timers.Value());
        std::string line;
        while (std::getline(lines, line))
        {
            std::istringstream fields(line);
            std::string timer;
            if (!(fields >> timer))
            {
                continue;
            }
            const auto job = TimerRunsAide(timer, context);
            if (!job.HasValue())
            {
                error = job.Error();
            }
            else if (job.Value())
            {
                return indicators.Compliant("AIDE is scheduled by " + timer);
            }
        }
    }
    else if (timers.Error().code != 127 && timers.Error().code != ENOENT)
    {
        return Error("Cannot list systemd timers", timers.Error().code);
    }
    if (error.HasValue())
    {
        return error.Value();
    }
    return indicators.NonCompliant("No scheduled AIDE check or update found");
}
} // namespace Kompli
