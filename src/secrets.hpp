// secrets.hpp - secrets kept out of argv.
//
// argv is readable by any user in /proc/PID/cmdline: the private key and
// the L2 credentials come ONLY from environment variables or from a file.
//
//   PM_PRIVATE_KEY      EOA private key (hex, with or without 0x)
//   PM_API_KEY          L2 credentials
//   PM_API_SECRET
//   PM_API_PASSPHRASE
//
// File (--secrets-file PATH): NAME=value lines with the same names; also
// accepts apiKey= / secret= / passphrase=, empty lines and "#" comments. It
// must be a regular file owned by the process owner, with no group or other
// permissions (600 or 400), otherwise it is refused. The file wins over the
// environment, name by name.
//
// After reading, the environment values are overwritten in memory (including
// the block shown by /proc/PID/environ) and removed with unsetenv: they do not
// reach child processes. /proc/PID/environ is readable only by the owner and
// root anyway, unlike cmdline.
//
// No message contains a value: only variable names and paths.
#pragma once

#include <string>
#include <string_view>

namespace pm {

inline constexpr char kEnvPrivateKey[] = "PM_PRIVATE_KEY";
inline constexpr char kEnvApiKey[] = "PM_API_KEY";
inline constexpr char kEnvApiSecret[] = "PM_API_SECRET";
inline constexpr char kEnvApiPassphrase[] = "PM_API_PASSPHRASE";

struct Secrets {
    std::string private_key, api_key, api_secret, api_passphrase;
    // Where each value came from (for the log: "env", "file" or "").
    const char* src_private_key{""};
    const char* src_api{""};
    bool api_complete() const noexcept {
        return !api_key.empty() && !api_secret.empty() && !api_passphrase.empty();
    }
};

// Environment + optional file (empty path = environment only). false with
// *err on an unreadable file, loose permissions or a malformed line. Always
// clears the environment, even on error.
bool LoadSecrets(const std::string& path, Secrets* out, std::string* err);

// Regular file, owned by the process owner, no group/other permission bits.
// Opened with O_NOFOLLOW: a symlink is refused.
bool SecretsFileOk(const std::string& path, std::string* err);

// Options that used to carry secrets in argv (--key --api-key --secret
// --passphrase): now refused with SecretArgvError().
bool IsSecretArgvFlag(std::string_view flag) noexcept;
std::string SecretArgvError(std::string_view flag);

// Zeroing the compiler cannot optimize away.
void WipeSecret(std::string* s) noexcept;
void WipeSecrets(Secrets* s) noexcept;

// Usage text shared by the CLIs.
const char* SecretsUsage() noexcept;

}  // namespace pm
