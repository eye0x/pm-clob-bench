// secrets.cpp - see secrets.hpp.
#include "secrets.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace pm {
namespace {

void WipeMem(void* p, std::size_t n) noexcept {
    volatile unsigned char* b = static_cast<volatile unsigned char*>(p);
    for (std::size_t i = 0; i < n; ++i) b[i] = 0;
}

// Reads NAME from the environment into *dst (if present and non-empty), then
// zeroes the value in memory and removes the variable.
void TakeEnv(const char* name, std::string* dst, bool* found) {
    char* v = std::getenv(name);
    if (v == nullptr) return;
    const std::size_t n = std::strlen(v);
    if (n > 0) {
        dst->assign(v, n);
        *found = true;
    }
    WipeMem(v, n);
    ::unsetenv(name);
}

std::string_view Trim(std::string_view s) noexcept {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r')) s.remove_suffix(1);
    return s;
}

}  // namespace

void WipeSecret(std::string* s) noexcept {
    if (!s->empty()) WipeMem(s->data(), s->size());
    s->clear();
}

void WipeSecrets(Secrets* s) noexcept {
    WipeSecret(&s->private_key);
    WipeSecret(&s->api_key);
    WipeSecret(&s->api_secret);
    WipeSecret(&s->api_passphrase);
}

bool SecretsFileOk(const std::string& path, std::string* err) {
    const int fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        *err = "secrets file " + path + ": " + (errno == ELOOP ? "symlinks are not allowed" : std::strerror(errno));
        return false;
    }
    struct stat st {};
    const bool got = ::fstat(fd, &st) == 0;
    ::close(fd);
    if (!got || !S_ISREG(st.st_mode)) {
        *err = "secrets file " + path + ": not a regular file";
        return false;
    }
    if (st.st_uid != ::geteuid()) {
        *err = "secrets file " + path + ": not owned by the current user";
        return false;
    }
    if ((st.st_mode & 077) != 0) {
        char m[8];
        std::snprintf(m, sizeof m, "%03o", static_cast<unsigned>(st.st_mode & 0777));
        *err = "secrets file " + path + ": permissions " + m + ", group/other must have none (chmod 600 " + path + ")";
        return false;
    }
    return true;
}

bool LoadSecrets(const std::string& path, Secrets* out, std::string* err) {
    bool pk = false, k = false, s = false, p = false;
    TakeEnv(kEnvPrivateKey, &out->private_key, &pk);
    TakeEnv(kEnvApiKey, &out->api_key, &k);
    TakeEnv(kEnvApiSecret, &out->api_secret, &s);
    TakeEnv(kEnvApiPassphrase, &out->api_passphrase, &p);
    if (pk) out->src_private_key = "env";
    if (k || s || p) out->src_api = "env";
    if (path.empty()) return true;

    if (!SecretsFileOk(path, err)) return false;
    const int fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        *err = "secrets file " + path + ": " + std::strerror(errno);
        return false;
    }
    std::string buf;
    char tmp[512];
    for (;;) {
        const ssize_t n = ::read(fd, tmp, sizeof tmp);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        buf.append(tmp, static_cast<std::size_t>(n));
        if (buf.size() > 64 * 1024) break;
    }
    WipeMem(tmp, sizeof tmp);
    ::close(fd);
    if (buf.size() > 64 * 1024) {
        WipeSecret(&buf);
        *err = "secrets file " + path + ": larger than 64 KiB";
        return false;
    }
    bool ok = true;
    std::size_t line_no = 0, pos = 0;
    while (ok && pos <= buf.size()) {
        std::size_t nl = buf.find('\n', pos);
        if (nl == std::string::npos) nl = buf.size();
        const std::string_view line = Trim(std::string_view(buf).substr(pos, nl - pos));
        pos = nl + 1;
        ++line_no;
        if (line.empty() || line.front() == '#') continue;
        const std::size_t eq = line.find('=');
        if (eq == std::string_view::npos) {
            *err = "secrets file " + path + ": line " + std::to_string(line_no) + " is not NAME=value";
            ok = false;
            break;
        }
        const std::string_view name = Trim(line.substr(0, eq)), val = Trim(line.substr(eq + 1));
        std::string* dst = nullptr;
        if (name == kEnvPrivateKey) dst = &out->private_key;
        else if (name == kEnvApiKey || name == "apiKey") dst = &out->api_key;
        else if (name == kEnvApiSecret || name == "secret") dst = &out->api_secret;
        else if (name == kEnvApiPassphrase || name == "passphrase") dst = &out->api_passphrase;
        if (dst == nullptr) {
            *err = "secrets file " + path + ": line " + std::to_string(line_no) + ": unknown name '" +
                   std::string(name.substr(0, 40)) + "'";
            ok = false;
            break;
        }
        WipeSecret(dst);
        dst->assign(val.data(), val.size());
        if (dst == &out->private_key) out->src_private_key = "file";
        else out->src_api = "file";
        if (pos > buf.size()) break;
    }
    WipeSecret(&buf);
    if (!ok) WipeSecrets(out);
    return ok;
}

bool IsSecretArgvFlag(std::string_view flag) noexcept {
    return flag == "--key" || flag == "--api-key" || flag == "--secret" || flag == "--passphrase";
}

std::string SecretArgvError(std::string_view flag) {
    const char* var = flag == "--key"       ? kEnvPrivateKey
                      : flag == "--api-key" ? kEnvApiKey
                      : flag == "--secret"  ? kEnvApiSecret
                                            : kEnvApiPassphrase;
    return std::string(flag) + " is no longer accepted: argv is world-readable in /proc/PID/cmdline. Set " + var +
           " in the environment or use --secrets-file PATH (chmod 600)";
}

const char* SecretsUsage() noexcept {
    return "  secrets (never on the command line):\n"
           "    env PM_PRIVATE_KEY, PM_API_KEY, PM_API_SECRET, PM_API_PASSPHRASE\n"
           "    --secrets-file PATH   NAME=value lines (same names, or apiKey/secret/passphrase\n"
           "                          as returned by the CLOB when creating an API key);\n"
           "                          mode 600/400, owned by you; values in the file\n"
           "                          override the environment\n";
}

}  // namespace pm
