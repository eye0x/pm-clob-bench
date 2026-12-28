// secrets_selftest.cpp - secrets from the environment and from a file (secrets.hpp).
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>

#include "secrets.hpp"

namespace {

int g_fail = 0;
void Check(bool c, const std::string& what) {
    if (!c) {
        ++g_fail;
        std::printf("FAIL: %s\n", what.c_str());
    }
}
void Section(const char* name, int f0) { std::printf("[%-14s] %s\n", name, g_fail == f0 ? "ok" : "ERRORS"); }
bool Contains(const std::string& s, const char* sub) { return s.find(sub) != std::string::npos; }

std::string Dir() {
    char t[] = "/tmp/pm_secrets_XXXXXX";
    const char* d = ::mkdtemp(t);
    return d ? d : "/tmp";
}
void WriteFile(const std::string& p, const std::string& body, mode_t mode) {
    std::ofstream(p) << body;
    ::chmod(p.c_str(), mode);
}

// Child re-executed with PM_API_SECRET in its INITIAL environment: after
// LoadSecrets the value must no longer appear in /proc/self/environ.
int ChildEnvironCheck() {
    pm::Secrets s;
    std::string err;
    if (!pm::LoadSecrets("", &s, &err) || s.api_secret != "secret-value-XYZ") return 3;
    std::ifstream f("/proc/self/environ", std::ios::binary);
    const std::string env((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    if (env.find("secret-value-XYZ") != std::string::npos) return 4;
    return std::getenv(pm::kEnvApiSecret) == nullptr ? 0 : 5;
}

void TestEnv() {
    const int f0 = g_fail;
    ::setenv(pm::kEnvPrivateKey, "0xabc", 1);
    ::setenv(pm::kEnvApiKey, "k-1", 1);
    ::setenv(pm::kEnvApiSecret, "s-1", 1);
    ::setenv(pm::kEnvApiPassphrase, "p-1", 1);
    pm::Secrets s;
    std::string err;
    Check(pm::LoadSecrets("", &s, &err) && s.private_key == "0xabc" && s.api_key == "k-1" && s.api_secret == "s-1" &&
              s.api_passphrase == "p-1" && s.api_complete() && std::strcmp(s.src_api, "env") == 0 &&
              std::strcmp(s.src_private_key, "env") == 0,
          "environment read");
    Check(std::getenv(pm::kEnvPrivateKey) == nullptr && std::getenv(pm::kEnvApiSecret) == nullptr,
          "variables removed from the environment after reading");
    pm::Secrets e;
    Check(pm::LoadSecrets("", &e, &err) && e.private_key.empty() && !e.api_complete() && e.src_api[0] == '\0',
          "empty environment: no secret, no error");
    pm::WipeSecrets(&s);
    Check(s.private_key.empty() && s.api_secret.empty(), "WipeSecrets");

    // /proc/self/environ: child with the variable in its initial environment.
    const pid_t pid = ::fork();
    if (pid == 0) {
        char a0[] = "pm_secrets_selftest", a1[] = "--child";
        char* argv[] = {a0, a1, nullptr};
        char e0[] = "PM_API_SECRET=secret-value-XYZ";
        char* envp[] = {e0, nullptr};
        ::execve("/proc/self/exe", argv, envp);
        std::_Exit(9);
    }
    int st = 0;
    ::waitpid(pid, &st, 0);
    Check(WIFEXITED(st) && WEXITSTATUS(st) == 0,
          "/proc/PID/environ no longer shows the value (child: " + std::to_string(WEXITSTATUS(st)) + ")");
    Section("environment", f0);
}

void TestFile() {
    const int f0 = g_fail;
    const std::string d = Dir();
    const std::string p = d + "/creds";
    WriteFile(p,
              "# credentials\n\nPM_PRIVATE_KEY = 0xdef\napiKey=k-2\nsecret=s-2\r\nPM_API_PASSPHRASE=p-2\n", 0600);
    ::setenv(pm::kEnvApiKey, "k-env", 1);
    pm::Secrets s;
    std::string err;
    Check(pm::LoadSecrets(p, &s, &err) && s.private_key == "0xdef" && s.api_key == "k-2" && s.api_secret == "s-2" &&
              s.api_passphrase == "p-2" && std::strcmp(s.src_api, "file") == 0 &&
              std::strcmp(s.src_private_key, "file") == 0,
          "600 file: read, comments and apiKey/secret/passphrase aliases, the file wins over the environment: " + err);
    Check(std::getenv(pm::kEnvApiKey) == nullptr, "environment cleared also with the file");
    ::chmod(p.c_str(), 0400);
    pm::Secrets s4;
    Check(pm::LoadSecrets(p, &s4, &err), "400 file accepted");

    WriteFile(d + "/bad", "PM_API_KEY=k\nthis line is wrong\n", 0600);
    pm::Secrets b;
    Check(!pm::LoadSecrets(d + "/bad", &b, &err) && Contains(err, "line 2") && b.api_key.empty(),
          "malformed line: error with the line number, no partial values");
    WriteFile(d + "/unk", "PM_API_KEYY=k\n", 0600);
    Check(!pm::LoadSecrets(d + "/unk", &b, &err) && Contains(err, "unknown name"), "unknown name rejected");
    Check(!pm::LoadSecrets(d + "/missing", &b, &err), "missing file rejected");
    Section("file", f0);
}

void TestPerms() {
    const int f0 = g_fail;
    const std::string d = Dir();
    WriteFile(d + "/open", "PM_API_KEY=k\n", 0644);
    std::string err;
    pm::Secrets s;
    Check(!pm::LoadSecrets(d + "/open", &s, &err) && Contains(err, "644") && Contains(err, "chmod 600") &&
              s.api_key.empty(),
          "mode 644 rejected: " + err);
    WriteFile(d + "/grp", "PM_API_KEY=k\n", 0640);
    Check(!pm::SecretsFileOk(d + "/grp", &err), "mode 640 rejected");
    WriteFile(d + "/real", "PM_API_KEY=k\n", 0600);
    Check(::symlink((d + "/real").c_str(), (d + "/link").c_str()) == 0, "test symlink created");
    Check(!pm::SecretsFileOk(d + "/link", &err) && Contains(err, "symlink"), "symlink rejected: " + err);
    Check(!pm::SecretsFileOk(d, &err) && Contains(err, "regular"), "directory rejected");
    Section("permissions", f0);
}

void TestArgv() {
    const int f0 = g_fail;
    Check(pm::IsSecretArgvFlag("--key") && pm::IsSecretArgvFlag("--api-key") && pm::IsSecretArgvFlag("--secret") &&
              pm::IsSecretArgvFlag("--passphrase") && !pm::IsSecretArgvFlag("--secrets-file") &&
              !pm::IsSecretArgvFlag("--host"),
          "argv secret options recognized");
    const std::string m = pm::SecretArgvError("--secret");
    Check(Contains(m, "PM_API_SECRET") && Contains(m, "/proc/PID/cmdline") && Contains(m, "--secrets-file"),
          "message: variable to use and reason");
    Section("argv", f0);
}

}  // namespace

int main(int argc, char** argv) {
    if (argc > 1 && std::strcmp(argv[1], "--child") == 0) return ChildEnvironCheck();
    TestEnv();
    TestFile();
    TestPerms();
    TestArgv();
    if (g_fail != 0) {
        std::printf("FAIL: %d checks failed\n", g_fail);
        return 1;
    }
    std::printf("ALL OK\n");
    return 0;
}
