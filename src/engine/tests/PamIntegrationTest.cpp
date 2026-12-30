#include "TemporaryDirectory.h"

#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <fstream>
#include <gtest/gtest.h>
#include <memory>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace
{
class PamIntegrationTest : public testing::Test
{
protected:
    Kompli::Result<Kompli::TemporaryDirectory> temporary = Kompli::TemporaryDirectory::Make("kompli-pam");
    std::string pamDirectory;

    void SetUp() override
    {
        ASSERT_TRUE(temporary.HasValue()) << temporary.Error().message;
        pamDirectory = temporary->Path() + "/pam.d";
        ASSERT_EQ(0, mkdir(pamDirectory.c_str(), 0700));
    }
};
} // namespace
TEST_F(PamIntegrationTest, RealPamDispatchChecksSuccessFailureLockoutAndHistoryControlFlow)
{
    // Use real libpam dispatch with permit/deny as deterministic module outcome
    // surrogates. No authentication account, password or host PAM file is changed.
    auto library = std::unique_ptr<void, int (*)(void*)>(dlopen("libpam.so.0", RTLD_NOW), dlclose);
    if (!library)
    {
        GTEST_SKIP() << "libpam is not installed";
    }
    using Start = int (*)(const char*, const char*, const void*, const char*, void**);
    using Operation = int (*)(void*, int);
    using End = int (*)(void*, int);
    const auto start = reinterpret_cast<Start>(dlsym(library.get(), "pam_start_confdir"));
    const auto authenticate = reinterpret_cast<Operation>(dlsym(library.get(), "pam_authenticate"));
    const auto password = reinterpret_cast<Operation>(dlsym(library.get(), "pam_chauthtok"));
    const auto account = reinterpret_cast<Operation>(dlsym(library.get(), "pam_acct_mgmt"));
    const auto end = reinterpret_cast<End>(dlsym(library.get(), "pam_end"));
    if (!start || !authenticate || !password || !account || !end)
    {
        GTEST_SKIP() << "libpam does not support isolated pam_start_confdir";
    }
    struct Conversation
    {
        int (*callback)(int, const void**, void***, void*);
        void* data;
    } conversation = {[](int, const void**, void***, void*) { return 19; }, nullptr};
    for (const auto& outcomes : std::vector<std::vector<bool>>{{true, true, true}, {true, false, false}, {false, true, false}, {false, false, false}})
    {
        std::ofstream(pamDirectory + "/kompli-validation") << "auth required pam_" << (outcomes[0] ? "permit" : "deny")
                                                           << ".so\n"
                                                              "auth sufficient pam_"
                                                           << (outcomes[1] ? "permit" : "deny")
                                                           << ".so\n"
                                                              "auth required pam_deny.so\n"
                                                              "auth required pam_deny.so\n"
                                                              "account required pam_permit.so\n";
        void* handle = nullptr;
        ASSERT_EQ(0, start("kompli-validation", "kompli-nonexistent-fixture", &conversation, pamDirectory.c_str(), &handle));
        const auto result = authenticate(handle, 0);
        EXPECT_EQ(outcomes[2], result == 0);
        if (result == 0)
        {
            EXPECT_EQ(0, account(handle, 0));
        }
        EXPECT_EQ(0, end(handle, result));
    }
    for (const auto& policy : {"pwquality", "pwhistory"})
    {
        for (const auto allowed : {true, false})
        {
            std::ofstream(pamDirectory + "/kompli-validation")
                << "password " << (std::string(policy) == "pwquality" ? "requisite" : "required") << " pam_" << (allowed ? "permit" : "deny")
                << ".so\n"
                   "password sufficient pam_permit.so\n"
                   "password required pam_deny.so\n";
            void* handle = nullptr;
            ASSERT_EQ(0, start("kompli-validation", "kompli-nonexistent-fixture", &conversation, pamDirectory.c_str(), &handle));
            const auto result = password(handle, 0);
            EXPECT_EQ(allowed, result == 0) << policy;
            EXPECT_EQ(0, end(handle, result));
        }
    }
}

TEST_F(PamIntegrationTest, RealFaillockThresholdAndSuccessfulAccountReset)
{
    if (geteuid() != 0)
    {
        GTEST_SKIP() << "Isolated root-account faillock test requires root";
    }
    auto library = std::unique_ptr<void, int (*)(void*)>(dlopen("libpam.so.0", RTLD_NOW), dlclose);
    if (!library)
    {
        GTEST_SKIP() << "libpam is not installed";
    }
    using Start = int (*)(const char*, const char*, const void*, const char*, void**);
    using Operation = int (*)(void*, int);
    const auto start = reinterpret_cast<Start>(dlsym(library.get(), "pam_start_confdir"));
    const auto authenticate = reinterpret_cast<Operation>(dlsym(library.get(), "pam_authenticate"));
    const auto account = reinterpret_cast<Operation>(dlsym(library.get(), "pam_acct_mgmt"));
    const auto end = reinterpret_cast<Operation>(dlsym(library.get(), "pam_end"));
    if (!start || !authenticate || !account || !end)
    {
        GTEST_SKIP() << "libpam does not support isolated PAM dispatch";
    }
    const char* moduleDirectories[] = {"/lib/security/", "/lib64/security/", "/lib/x86_64-linux-gnu/security/", "/usr/lib/security/",
        "/usr/lib64/security/", "/usr/lib/x86_64-linux-gnu/security/"};
    bool hasFaillock = false;
    for (const auto* directory : moduleDirectories)
    {
        if (access((std::string(directory) + "pam_faillock.so").c_str(), R_OK) == 0)
        {
            hasFaillock = true;
            break;
        }
    }
    if (!hasFaillock)
    {
        GTEST_SKIP() << "System pam_faillock module is unavailable";
    }
    const auto tally = temporary->Path() + "/isolated-tally";
    ASSERT_EQ(0, mkdir(tally.c_str(), 0700));
    const auto settings = temporary->Path() + "/faillock.conf";
    std::ofstream(settings) << "deny = 3\nunlock_time = 0\neven_deny_root\nroot_unlock_time = 0\ndir = " + tally + "\n";
    struct Conversation
    {
        int (*callback)(int, const void**, void***, void*);
        void* data;
    } conversation = {[](int, const void**, void***, void*) { return 19; }, nullptr};
    const auto attempt = [&](bool correct) {
        std::ofstream(pamDirectory + "/kompli-real-faillock") << "auth requisite pam_faillock.so preauth conf=" + settings +
                                                                     "\n"
                                                                     "auth [success=2 default=ignore] pam_" +
                                                                     std::string(correct ? "permit" : "deny") +
                                                                     ".so\n"
                                                                     "auth required pam_faillock.so authfail conf=" +
                                                                     settings +
                                                                     "\n"
                                                                     "auth requisite pam_deny.so\n"
                                                                     "auth required pam_permit.so\n"
                                                                     "account required pam_permit.so\n"
                                                                     "account required pam_faillock.so conf=" +
                                                                     settings + "\n";
        void* handle = nullptr;
        EXPECT_EQ(0, start("kompli-real-faillock", "root", &conversation, pamDirectory.c_str(), &handle));
        if (!handle)
        {
            return false;
        }
        const auto result = authenticate(handle, 0);
        if (result == 0)
        {
            EXPECT_EQ(0, account(handle, 0));
        }
        EXPECT_EQ(0, end(handle, result));
        return result == 0;
    };
    for (int round = 0; round < 2; ++round)
    {
        EXPECT_FALSE(attempt(false));
        EXPECT_FALSE(attempt(false));
        EXPECT_TRUE(attempt(true));
    }
    EXPECT_FALSE(attempt(false));
    EXPECT_FALSE(attempt(false));
    EXPECT_FALSE(attempt(false));
    EXPECT_FALSE(attempt(true));
}

TEST_F(PamIntegrationTest, RealHistoryAndWeakQualityInIsolatedFilesystem)
{
    if (geteuid() != 0)
    {
        GTEST_SKIP() << "Isolated synthetic passwd/shadow tests require chroot privilege";
    }
    auto library = std::unique_ptr<void, int (*)(void*)>(dlopen("libpam.so.0", RTLD_NOW | RTLD_GLOBAL), dlclose);
    if (!library)
    {
        GTEST_SKIP() << "libpam is not installed";
    }
    using Start = int (*)(const char*, const char*, const void*, const char*, void**);
    using Operation = int (*)(void*, int);
    const auto start = reinterpret_cast<Start>(dlsym(library.get(), "pam_start_confdir"));
    const auto password = reinterpret_cast<Operation>(dlsym(library.get(), "pam_chauthtok"));
    const auto end = reinterpret_cast<Operation>(dlsym(library.get(), "pam_end"));
    if (!start || !password || !end)
    {
        GTEST_SKIP() << "libpam does not support isolated password dispatch";
    }
    auto cryptLibrary = std::unique_ptr<void, int (*)(void*)>(dlopen("libcrypt.so.1", RTLD_NOW | RTLD_GLOBAL), dlclose);
    if (!cryptLibrary)
    {
        GTEST_SKIP() << "libcrypt is not installed";
    }
    using Crypt = char* (*)(const char*, const char*);
    const auto crypt = reinterpret_cast<Crypt>(dlsym(cryptLibrary.get(), "crypt"));
    if (!crypt)
    {
        GTEST_SKIP() << "libcrypt does not provide crypt";
    }
    const std::string oldHash = crypt("HistoryOld_A91!_unique", "$6$kompliunit$");
    const auto fixture = temporary->Path() + "/synthetic-system";
    ASSERT_EQ(0, mkdir(fixture.c_str(), 0700));
    ASSERT_EQ(0, mkdir((fixture + "/etc").c_str(), 0755));
    ASSERT_EQ(0, mkdir((fixture + "/etc/security").c_str(), 0700));
    ASSERT_EQ(0, mkdir((fixture + "/pam").c_str(), 0755));
    std::ofstream(fixture + "/etc/passwd") << "root:x:0:0:synthetic:/root:/bin/sh\n";
    std::ofstream(fixture + "/etc/shadow") << "root:" << oldHash << ":20000:0:99999:7:::\n";
    std::ofstream(fixture + "/etc/nsswitch.conf") << "passwd: files\nshadow: files\n";
    std::string hashes;
    for (int index = 0; index < 25; ++index)
    {
        const auto token = "StoredPast_" + std::to_string(index) + "_A9!unique";
        hashes += (hashes.empty() ? "" : ",") + std::string(crypt(token.c_str(), "$6$kompliunit$"));
    }
    std::ofstream(fixture + "/etc/security/opasswd") << "root:0:25:" << hashes << "\n";
    ASSERT_EQ(0, chmod((fixture + "/etc/shadow").c_str(), 0600));
    ASSERT_EQ(0, chmod((fixture + "/etc/security/opasswd").c_str(), 0600));
    const auto source = temporary->Path() + "/token.c";
    std::ofstream(source) << "extern int pam_set_item(void *, int, const void *);\n"
                             "int pam_sm_chauthtok(void *p, int flags, int argc, const char **argv) {\n"
                             " return (flags & 0x2000) && argc == 1 ? pam_set_item(p, 6, argv[0]) : 0; }\n";
    const auto compiled = fixture + "/token.so";
    const auto command = "cc -x c -shared -fPIC '" + source + "' -o '" + compiled + "'";
    ASSERT_EQ(0, system(command.c_str()));
    const auto copy = [&](const std::string& sourcePath, const std::string& name) {
        std::ifstream input(sourcePath, std::ios::binary);
        std::ofstream output(fixture + "/" + name, std::ios::binary);
        output << input.rdbuf();
        return input.good() && output.good();
    };
    std::string modules = "/lib/x86_64-linux-gnu/security";
    if (access((modules + "/pam_pwhistory.so").c_str(), R_OK) != 0)
    {
        GTEST_SKIP() << "System pwhistory module is unavailable";
    }
    auto history = std::unique_ptr<void, int (*)(void*)>(dlopen((modules + "/pam_pwhistory.so").c_str(), RTLD_NOW | RTLD_GLOBAL), dlclose);
    ASSERT_NE(nullptr, history.get());
    ASSERT_TRUE(copy(modules + "/pam_pwhistory.so", "history.so"));
    ASSERT_TRUE(copy(modules + "/pam_permit.so", "permit.so"));
    const char* extracted = getenv("KOMPLI_PAM_TEST_LIBRARIES");
    std::unique_ptr<void, int (*)(void*)> crack(nullptr, dlclose);
    std::unique_ptr<void, int (*)(void*)> qualityLibrary(nullptr, dlclose);
    if (extracted)
    {
        const std::string path = extracted;
        crack.reset(dlopen((path + "/libcrack.so.2").c_str(), RTLD_NOW | RTLD_GLOBAL));
        qualityLibrary.reset(dlopen((path + "/libpwquality.so.1").c_str(), RTLD_NOW | RTLD_GLOBAL));
        ASSERT_NE(nullptr, crack.get()) << dlerror();
        ASSERT_NE(nullptr, qualityLibrary.get()) << dlerror();
        ASSERT_TRUE(copy(path + "/security/pam_pwquality.so", "quality.so"));
    }
    for (const auto& scenario : std::vector<std::pair<std::string, bool>>{
             {"history-old", false}, {"history-retained", false}, {"history-new", true}, {"quality-weak", false}, {"quality-strong", true}})
    {
        const bool quality = scenario.first.find("quality-") == 0;
        if (quality && !extracted)
        {
            continue;
        }
        const auto token = scenario.first == "history-old" ?
                               "HistoryOld_A91!_unique" :
                               (scenario.first == "history-retained" ? "StoredPast_5_A9!unique" :
                                                                       (scenario.first == "quality-weak" ? "ShortA9!pass" : "DifferentNew_b7$Pass"));
        std::ofstream(fixture + "/pam/kompli-password")
            << "password required /token.so " + std::string(token) + "\npassword required /" +
                   (quality ? std::string("quality.so minlen=14 dictcheck=0 enforce_for_root use_authtok retry=1") :
                              std::string("history.so remember=24 use_authtok enforce_for_root retry=1")) +
                   "\npassword required /permit.so\n";
        const auto child = fork();
        ASSERT_GE(child, 0);
        if (child == 0)
        {
            if (chroot(fixture.c_str()) != 0 || chdir("/") != 0)
            {
                _exit(40);
            }
            struct Conversation
            {
                int (*callback)(int, const void**, void***, void*);
                void* data;
            } conversation = {[](int count, const void** messages, void*** responses, void* data) {
                                  struct Message
                                  {
                                      int style;
                                      const char* text;
                                  };
                                  struct Response
                                  {
                                      char* text;
                                      int code;
                                  };
                                  auto reply = static_cast<Response*>(calloc(static_cast<size_t>(count), sizeof(Response)));
                                  if (!reply)
                                      return 5;
                                  for (int index = 0; index < count; ++index)
                                  {
                                      if (static_cast<const Message*>(messages[index])->style == 1)
                                      {
                                          reply[index].text = strdup(static_cast<const char*>(data));
                                      }
                                  }
                                  *responses = reinterpret_cast<void**>(reply);
                                  return 0;
                              },
                const_cast<char*>(token)};
            void* handle = nullptr;
            if (start("kompli-password", "root", &conversation, "/pam", &handle) != 0)
            {
                _exit(41);
            }
            const auto result = password(handle, 0);
            end(handle, result);
            _exit((result == 0) == scenario.second ? 0 : 100 + result);
        }
        int status = 0;
        ASSERT_EQ(child, waitpid(child, &status, 0));
        EXPECT_TRUE(WIFEXITED(status));
        EXPECT_EQ(0, WEXITSTATUS(status)) << scenario.first;
    }
    std::ifstream saved(fixture + "/etc/security/opasswd");
    std::string firstLine;
    ASSERT_TRUE(std::getline(saved, firstLine));
    EXPECT_EQ(0U, firstLine.find("root:0:24:"));
    if (!extracted)
        GTEST_SKIP() << "History was exercised; pwquality needs KOMPLI_PAM_TEST_LIBRARIES or extracted test dependencies";
}
