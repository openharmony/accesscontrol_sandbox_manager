/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "sandbox_manager.h"
#include "sandbox_aids.h"
#include "sandbox_error.h"
#include "sandbox_log.h"
#ifdef CONFIG_SHELL_SANDBOX
#include "sandbox_monitor.h"
#endif
#include "sandbox_utils.h"

#include <algorithm>
#include <cctype>
#include <ctime>
#include <cstring>
#include <map>
#include <fstream>
#include <sched.h>
#include <sstream>
#include <iostream>
#include <random>
#include <utility>
#include <grp.h>
#include <filesystem>
#include <sys/mount.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <sys/prctl.h>
#include <sys/capability.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/ioctl.h>
#include <linux/securebits.h>
#include <linux/capability.h>
#include <linux/seccomp.h>
#include <linux/filter.h>
#include <linux/audit.h>
#ifdef WITH_SECCOMP
#include "seccomp_policy.h"
#endif
#include <selinux/context.h>
#include <selinux/selinux.h>
#include <access_token.h>
#include <unistd.h>
#include <fcntl.h>
#include <cerrno>
#include <cstdlib>
#include <climits>

#include "securec.h"
#include "token_setproc.h"
#include "accesstoken_kit.h"
#ifdef CONFIG_SHELL_SANDBOX
#include "tokenid_kit.h"
#endif
#include "permission_list_state.h"
#include "access_token.h"
#include "ipc_skeleton.h"

using namespace OHOS::Security::AccessToken;

extern "C" {
extern char **environ;
}

namespace OHOS {
namespace AccessControl {
namespace SANDBOX {

// Number of capability data structures (CAP_NUM = 2 for _LINUX_CAPABILITY_VERSION_3)
constexpr int CAP_NUM = 2;

// Sandbox base directory
constexpr const char *SANDBOX_BASE_DIR = "/mnt/sandbox/claw";

// Minimum UID allowed by seccomp filter (20000000 = 20 million).
// Any attempt to setuid/setreuid/setresuid/setfsuid to a UID below this
// value will be blocked by the seccomp filter, returning EACCES.
constexpr unsigned int UID_MIN_LIMIT = 20000000;

constexpr int DEC_GID = 3076;

// Marker added to the final child process environment after sanitization.
// It is only used to identify that the process was launched by claw_sandbox.
constexpr const char *CLAW_SANDBOX_ENV_KEY = "CLAW_SANDBOX";
constexpr const char *CLAW_SANDBOX_ENV_VALUE = "1";
// Environment variables preset for the child process.

struct EnvVar {
    std::string_view key;
    std::string_view value;
};

constexpr const char *MONITOR_SOCKET_PATH_ENV_KEY = "SANDBOX_SOCKET_PATH";

#ifdef CONFIG_SHELL_SANDBOX
constexpr const char *MONITOR_SOCKET_ALLOWED_DIRS[] = {
    "/data/storage/el1/base",
    "/data/storage/el2/base"
};
#endif // CONFIG_SHELL_SANDBOX

// Note: All environment variable keys defined here MUST be in UPPERCASE.
constexpr std::string_view DELETE_ENV_VARS[] = {
    "PATH",
    "OHOS_SOCKET_hdcd",
    "TMP",
    "SANDBOX_SOCKET_PATH"
};

// Note: All environment variable keys defined here MUST be in UPPERCASE.
// This avoids redundant case conversions during subsequent traversals and lookups.
constexpr EnvVar PRESET_ENV_VARS[] = {
#ifdef CONFIG_SHELL_SANDBOX
    {"HOME", "/storage/Users/currentUser"},
    {"SHELL", "/bin/sh"},
    {"TMPDIR", "/storage/Users/currentUser"},
    {"HAP_DEBUGGABLE", "false"},
    {"HNP_PRIVATE_HOME", "/data/app"},
    {"HNP_PUBLIC_HOME", "/data/service/hnp"},
    {"PATH", "/usr/local/bin:/data/app/bin:/data/service/hnp/bin:/usr/bin:"
             "/bin:/system/bin:/system/bin/cli_tool/executable:/vendor/bin"}
#else
    {"PATH", "/usr/local/bin:/usr/bin:"
             "/bin:/system/bin:/system/bin/cli_tool/executable:/vendor/bin"}
#endif
};

#ifdef CONFIG_SHELL_SANDBOX
// DEC deny path entries: paths to deny when the app lacks the corresponding permission
struct DecDenyPathEntry {
    const char *permission;
    const char *path;
};
static const DecDenyPathEntry DEC_DENY_PATH_MAP[] = {
    {"ohos.permission.READ_WRITE_DOWNLOAD_DIRECTORY", "/storage/Users/currentUser/Download"},
    {"ohos.permission.READ_WRITE_DESKTOP_DIRECTORY", "/storage/Users/currentUser/Desktop"},
    {"ohos.permission.READ_WRITE_DOCUMENTS_DIRECTORY", "/storage/Users/currentUser/Documents"},
};

#endif


static std::string TrimEnvKey(const std::string &rawKey)
{
    size_t begin = 0;
    while (begin < rawKey.size() && std::isspace(static_cast<unsigned char>(rawKey[begin])) != 0) {
        begin++;
    }
    size_t end = rawKey.size();
    while (end > begin && std::isspace(static_cast<unsigned char>(rawKey[end - 1])) != 0) {
        end--;
    }
    return rawKey.substr(begin, end - begin);
}

static std::string ToUpperAscii(const std::string &value)
{
    std::string upper = value;
    std::transform(upper.begin(), upper.end(), upper.begin(), [](unsigned char ch) {
        return static_cast<char>(std::toupper(ch));
    });
    return upper;
}

static bool IsPortableEnvVarKey(const std::string &key)
{
    if (key.empty() || !(std::isalpha(static_cast<unsigned char>(key[0])) != 0 || key[0] == '_')) {
        return false;
    }
    for (char ch : key) {
        if (!(std::isalnum(static_cast<unsigned char>(ch)) != 0 || ch == '_')) {
            return false;
        }
    }
    return true;
}

static bool IsWindowsCompatOverrideEnvVarKey(const std::string &key)
{
    if (key.empty() || !(std::isalpha(static_cast<unsigned char>(key[0])) != 0 || key[0] == '_')) {
        return false;
    }
    for (char ch : key) {
        if (!(std::isalnum(static_cast<unsigned char>(ch)) != 0 || ch == '_' || ch == '(' || ch == ')')) {
            return false;
        }
    }
    return true;
}

static bool ContainsEnvKey(const std::vector<std::string> &keys, const std::string &upperKey)
{
    for (const auto &key : keys) {
        if (upperKey == key) {
            return true;
        }
    }
    return false;
}

static bool HasEnvPrefix(const std::vector<std::string> &prefixes, const std::string &upperKey)
{
    for (const auto &prefix : prefixes) {
        if (upperKey.compare(0, prefix.size(), prefix) == 0) {
            return true;
        }
    }
    return false;
}

static bool NormalizeHostOverrideEnvVarKey(const std::string &rawKey, std::string &normalizedKey)
{
    normalizedKey = TrimEnvKey(rawKey);
    if (normalizedKey.empty()) {
        return false;
    }
    return IsPortableEnvVarKey(normalizedKey) || IsWindowsCompatOverrideEnvVarKey(normalizedKey);
}

static std::string AppendEnvPathValue(const std::string &baseValue, const std::string &appendValue)
{
    if (baseValue.empty()) {
        return appendValue;
    }
    if (appendValue.empty()) {
        return baseValue;
    }
    return baseValue + ":" + appendValue;
}

// BPF instruction count for architecture check (load arch, jump aarch64, kill other, load nr)
constexpr size_t ARCH_CHECK_BPF_CNT = 4;

// BPF instructions per syscall entry (JUMP + RET)
constexpr size_t BPF_PER_SYSCALL = 2;

// BPF instructions per uid-range-checked syscall entry (1 argument):
//   JUMP(nr match) + LD(args[0]) + JUMP(>= limit) + RET(KILL)
constexpr size_t BPF_PER_UID_SYSCALL_1ARG = 4;

// BPF instructions per uid-range-checked syscall entry (2 arguments: setreuid):
//   JUMP(nr match) + [LD(args[i]) + JUMP(>= limit) + RET(KILL)] * 2
constexpr size_t BPF_PER_UID_SYSCALL_2ARG = 7;

// BPF instructions per uid-range-checked syscall entry (3 arguments: setresuid):
//   JUMP(nr match) + [LD(args[i]) + JUMP(>= limit) + RET(KILL)] * 3
constexpr size_t BPF_PER_UID_SYSCALL_3ARG = 10;

// BPF jump offset when syscall number does NOT match a uid-range-checked syscall.
// This skips all remaining instructions for that syscall (total insns - 1 for the JEQ itself).
constexpr uint8_t BPF_JEQ_SKIP_1ARG = BPF_PER_UID_SYSCALL_1ARG - 1;  // 3
constexpr uint8_t BPF_JEQ_SKIP_2ARG = BPF_PER_UID_SYSCALL_2ARG - 1;  // 6
constexpr uint8_t BPF_JEQ_SKIP_3ARG = BPF_PER_UID_SYSCALL_3ARG - 1;  // 9

SandboxManager::SandboxManager() {}

SandboxManager::~SandboxManager()
{
    Cleanup();
}

/*
 * Take the monitor's UDS path out of the caller-supplied environment, so it
 * never reaches ApplyEnvironment and thus never the sandboxed child.
 *
 * A missing or empty value means the caller opted out and is not an error;
 */
int SandboxManager::ExtractMonitorSocketPath()
{
    if (config_.type != "shell") {
        return SANDBOX_SUCCESS;
    }

    monitorSocketPath_.clear();
    size_t found = 0;

    for (auto it = config_.env.begin(); it != config_.env.end();) {
        if (ToUpperAscii(TrimEnvKey(it->first)) != MONITOR_SOCKET_PATH_ENV_KEY) {
            ++it;
            continue;
        }
        if (++found > 1) {
            std::cerr << "Error: Config field 'env' sets " << MONITOR_SOCKET_PATH_ENV_KEY <<
                         " more than once" << std::endl;
            SANDBOX_LOGE("Config field 'env' sets %{public}s more than once",
                MONITOR_SOCKET_PATH_ENV_KEY);
            return SANDBOX_ERR_CONFIG_INVALID;
        }
        monitorSocketPath_ = it->second;
        it = config_.env.erase(it);
    }

    if (monitorSocketPath_.empty()) {
        SANDBOX_LOGI("No %{public}s in the caller environment; the sandbox will start without "
            "a monitor channel", MONITOR_SOCKET_PATH_ENV_KEY);
        return SANDBOX_SUCCESS;
    }

    SANDBOX_LOGI("Monitor socket path taken from %{public}s, length %{public}zu",
        MONITOR_SOCKET_PATH_ENV_KEY, monitorSocketPath_.size());
    return SANDBOX_SUCCESS;
}

#ifdef CONFIG_SHELL_SANDBOX

static std::string JoinMonitorSocketAllowedDirs()
{
    std::string joined;
    for (const char *dir : MONITOR_SOCKET_ALLOWED_DIRS) {
        if (!joined.empty()) {
            joined += ", ";
        }
        joined += dir;
    }
    return joined;
}

// Which allowed directories exist in the namespace we are in now.
static std::string JoinVisibleMonitorSocketAllowedDirs()
{
    std::string joined;
    for (const char *dir : MONITOR_SOCKET_ALLOWED_DIRS) {
        if (GetRealPath(dir).empty()) {
            continue;
        }
        if (!joined.empty()) {
            joined += ", ";
        }
        joined += dir;
    }
    return joined;
}

bool SandboxManager::IsMonitorSocketPathAllowed() const
{
    for (const char *dir : MONITOR_SOCKET_ALLOWED_DIRS) {
        if (IsPathUnder(monitorSocketPath_, dir)) {
            return true;
        }
    }
    return false;
}

int SandboxManager::ConnectMonitorSocket()
{
    if (monitorSocketPath_.empty()) {
        SANDBOX_LOGI("ConnectMonitorSocket: pid=%{public}d no %{public}s configured, "
            "starting the sandbox without a monitor channel", getpid(), MONITOR_SOCKET_PATH_ENV_KEY);
        return SANDBOX_SUCCESS;
    }

    // IsPathUnder canonicalises both sides, so an unresolvable path reads as "not
    // allowed". Resolve it first; the visible-directory list is what points at a
    // missing mount.
    if (GetRealPath(monitorSocketPath_).empty()) {
        const int reason = errno;
        const std::string visible = JoinVisibleMonitorSocketAllowedDirs();
        std::cerr << "Error: cannot access " << MONITOR_SOCKET_PATH_ENV_KEY << " " <<
                     monitorSocketPath_ << ": " << strerror(reason) <<
                     ". Allowed directories mounted here: " <<
                     (visible.empty() ? "(none)" : visible) << std::endl;
        SANDBOX_LOGE("ConnectMonitorSocket: cannot access %{public}s: %{public}s; allowed "
            "directories mounted here: %{public}s", monitorSocketPath_.c_str(), strerror(reason),
            visible.empty() ? "(none)" : visible.c_str());
        return SANDBOX_ERR_PATH_INVALID;
    }

    if (!IsMonitorSocketPathAllowed()) {
        const std::string allowedDirs = JoinMonitorSocketAllowedDirs();
        std::cerr << "Error: " << MONITOR_SOCKET_PATH_ENV_KEY << " must be under one of: " <<
                     allowedDirs << std::endl;
        SANDBOX_LOGE("ConnectMonitorSocket: pid=%{public}d rejected %{public}s, the allowed "
            "directories are %{public}s", getpid(), monitorSocketPath_.c_str(), allowedDirs.c_str());
        return SANDBOX_ERR_PATH_INVALID;
    }

    int ret = SandboxMonitor::ConnectToApp(monitorSocketPath_, monitorSocketFd_);
    if (ret != SANDBOX_SUCCESS) {
        std::cerr << "Error: Failed to connect monitor socket " << monitorSocketPath_ <<
                     ", ret " << ret << std::endl;
        SANDBOX_LOGE("ConnectMonitorSocket: pid=%{public}d failed to connect %{public}s, ret=%{public}d",
            getpid(), monitorSocketPath_.c_str(), ret);
        return ret;
    }

    SANDBOX_LOGI("ConnectMonitorSocket: pid=%{public}d connected monitor socket fd=%{public}d",
        getpid(), monitorSocketFd_);
    return SANDBOX_SUCCESS;
}

#endif // CONFIG_SHELL_SANDBOX

int SandboxManager::Initialize(SandboxConfig config, const CmdInfo &cmdInfo)
{
    config_ = std::move(config);
    cmdInfo_ = cmdInfo;
    // Derive currentUserId from uid (not parsed from JSON config)
    config_.currentUserId = std::to_string(config_.uid / UID_BASE);

    int ret = ExtractMonitorSocketPath();
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }

    initialized_ = true;
    config_.nsFlags |= config_.type == "cli" ? CLONE_NEWNET : 0;
#ifndef CONFIG_SHELL_SANDBOX
    config_.nsFlags |= CLONE_NEWNET;
#endif
    return SANDBOX_SUCCESS;
}

static int RemoveSandboxDirTree(const std::string &sandboxPath)
{
    struct stat st;
    if (lstat(sandboxPath.c_str(), &st) != 0) {
        if (errno == ENOENT) {
            std::cerr << "Error: Sandbox directory does not exist: " << sandboxPath << std::endl;
            SANDBOX_LOGE("Sandbox directory does not exist: %{public}s", sandboxPath.c_str());
            return SANDBOX_ERR_PATH_INVALID;
        }
        std::cerr << "Error: Failed to stat sandbox directory " << sandboxPath <<
                  ": " << strerror(errno) << std::endl;
        SANDBOX_LOGE("Failed to stat sandbox directory %{public}s: %{public}s",
            sandboxPath.c_str(), strerror(errno));
        return SANDBOX_ERR_GENERIC;
    }

    if (!S_ISDIR(st.st_mode)) {
        std::cerr << "Error: Sandbox path is not a directory: " << sandboxPath << std::endl;
        SANDBOX_LOGE("Sandbox path is not a directory: %{public}s", sandboxPath.c_str());
        return SANDBOX_ERR_PATH_INVALID;
    }

    // Unlink all symlinks under the sandbox directory before remove_all.
    std::error_code ec;
    for (std::filesystem::recursive_directory_iterator it(sandboxPath,
             std::filesystem::directory_options::skip_permission_denied, ec), end;
         !ec && it != end; it.increment(ec)) {
        if (it->is_symlink(ec) && !ec) {
            unlink(it->path().c_str());
        }
    }
    std::filesystem::remove_all(sandboxPath, ec);
    if (ec) {
        std::cerr << "Error: remove_all " << sandboxPath << " failed: " << ec.message() << std::endl;
        SANDBOX_LOGE("remove_all %{public}s failed: %{public}s", sandboxPath.c_str(), ec.message().c_str());
        return SANDBOX_ERR_GENERIC;
    }

    SANDBOX_LOGD("Deleted sandbox directory %{public}s", sandboxPath.c_str());
    return SANDBOX_SUCCESS;
}

int SandboxManager::DeleteSandboxDir()
{
    if (!initialized_) {
        std::cerr << "Error: SandboxManager not initialized" << std::endl;
        SANDBOX_LOGE("SandboxManager not initialized");
        return SANDBOX_ERR_GENERIC;
    }

    int ret = ValidateConfig();
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }

    if (config_.name.empty()) {
        std::cerr << "Error: sandbox name is empty" << std::endl;
        SANDBOX_LOGE("sandbox name is empty");
        return SANDBOX_ERR_BAD_PARAMETERS;
    }

    ret = EnterCallerSandbox();
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }

    std::string sandboxPath = std::string(SANDBOX_BASE_DIR) + "/" + config_.name;
    return RemoveSandboxDirTree(sandboxPath);
}

int SandboxManager::Execute()
{
    if (!initialized_) {
        std::cerr << "Error: SandboxManager not initialized" << std::endl;
        SANDBOX_LOGE("SandboxManager not initialized");
        return SANDBOX_ERR_GENERIC;
    }

    // Steps 1-5: Validate, load template, set selinux MCS, generate token, enter caller sandbox
    int ret = ExecuteEarlySteps();
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }

    // Steps 6-11: Create root, unshare, mount, pivot_root (with cleanup on failure)
    ret = ExecuteMountSteps();
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }

    // Steps 12-22: Set token → uid/gid → DEC → workdir → env → seccomp → caps → marks → exec
    return ExecuteLateSteps();
}

/**
 * @brief Execute steps 1-5: validate config, load template, set selinux MCS,
 *        generate token, and enter the caller's sandbox namespace.
 *        These steps do NOT require cleanup on failure.
 */
int SandboxManager::ExecuteEarlySteps()
{
    int ret = ValidateConfig();
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }

    ret = LoadTemplate();
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }

#ifdef MCS_ENABLE
    // Step 3: Set SELinux MCS level for the current process (before GenerateTokenId,
    //         because setcon() must happen before token/uid changes)
    ret = SetSelinuxMCS();
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }
#endif

#ifdef CONFIG_SHELL_SANDBOX
    // Keep appuid == euid == 0 before token generation.
    ret = SetAppUidTo(0);
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }
#endif

    ret = GenerateTokenId();
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }

    ret = EnterCallerSandbox();
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }
    return SANDBOX_SUCCESS;
}

/**
 * @brief Execute steps 5-10: build the mount plan, create the root, unshare
 *        namespaces, apply the plan, and pivot_root. These steps require
 *        cleanup on failure.
 */
int SandboxManager::ExecuteMountSteps()
{
    using MountStep = int (SandboxManager::*)();
    static const MountStep steps[] = {
        &SandboxManager::SetGroups,
        // Collect and validate the whole view before anything is created, so an
        // invalid entry fails the launch without leaving directories behind.
        &SandboxManager::PrepareMountPlan,
        &SandboxManager::CreateNewRoot,
        &SandboxManager::UnshareNamespaces,
        &SandboxManager::MountNewRoot,
        &SandboxManager::ExecuteMountPlan,
        // Links are not part of the plan: their sources only exist once the
        // binds are attached, so they are validated and created afterwards.
        &SandboxManager::CreateTemplateSymlinks,
        &SandboxManager::PivotRoot,

        // Create a new process group (must be done BEFORE SetSeccomp & Fork,
        // because seccomp blocks setpgid/setsid to prevent process group escape,
        // and the child process must inherit the new process group to avoid being adopted by init)
        &SandboxManager::SetProcessGroup,

#ifdef CONFIG_SHELL_SANDBOX
        // Deliver the daemon-side DEC/AgentLock policy (daemon init → policy
        // config get → add policy) in the parent, right before the fork. The fd
        // (O_CLOEXEC) is held in decFd_ across the fork; the parent keeps its copy
        // open, and the child closes its inherited copy and reopens its own for
        // the executer-init in DeliverExecuterInit.
        &SandboxManager::DeliverDaemonSidePolicies,
#endif

#ifdef CONFIG_SHELL_SANDBOX
        // Last thing that may still fail the launch: the monitor socket must be
        // connected before the fork, otherwise there is already a child running
        // by the time the connection is refused.
        &SandboxManager::ConnectMonitorSocket,
#endif

        &SandboxManager::ForkAfterUnshare,
        &SandboxManager::MountProcFs,
    };

    for (auto step : steps) {
        int ret = (this->*step)();
        if (ret != SANDBOX_SUCCESS) {
            return ret;
        }
    }

    return SANDBOX_SUCCESS;
}

/**
 * @brief Execute steps 12-22: set access token, ainfo, uid/gid, DEC pre-deny,
 *        DEC policies, workdir, environment, seccomp filter, drop capabilities,
 *        and execute command.
 *        These steps do NOT require cleanup on failure.
 */
int SandboxManager::ExecuteLateSteps()
{
    using LateStep = int (SandboxManager::*)();
    static const LateStep steps[] = {
        &SandboxManager::SetAccessToken,
        &SandboxManager::SetXpmOwnerId,
        &SandboxManager::SetAinfo,
#ifdef CONFIG_SHELL_SANDBOX
        // Fetch tool credentials at uid=0 stage (PC shell only)
        &SandboxManager::FetchToolCredentials,
#endif
        &SandboxManager::SetUidGid,
#ifdef CONFIG_SHELL_SANDBOX
        // Pre-deny DEC for paths without permission (before DEC authorization).
        &SandboxManager::PreDecDenyPaths,
        // Apply DEC policies after UID/GID and supplementary groups are set.
        &SandboxManager::ApplyDecPolicies,
#endif
        // Prepare optional workdir before installing seccomp, because seccomp may block chdir.
        &SandboxManager::PrepareWorkdir,
        // Apply optional environment after UID/GID switch so exec inherits the final environment.
        &SandboxManager::ApplyEnvironment,
#ifdef CONFIG_SHELL_SANDBOX
        // Inject tool credentials into the environment (PC shell only)
        &SandboxManager::SetToolCredentials,
#endif
        // Set Seccomp (always applied to block setpgid/setsid for process group protection).
        &SandboxManager::SetSeccomp,
#ifdef CONFIG_SHELL_SANDBOX
        // Deliver network + File/Process operation control policy (executer-init).
        &SandboxManager::DeliverExecuterInit,
#endif
        // Drop capabilities after seccomp; capset() is not blocked in block mode
        // and is expected to be allowlisted in whitelist mode.
        &SandboxManager::DropCapabilities,
#ifdef CONFIG_SHELL_SANDBOX
        // Mark root path as sandbox path type (for kernel sandbox isolation).
        &SandboxManager::SetSandboxPathMark,
        // Set encaps proc flag (custom sandbox marker for kernel).
        &SandboxManager::SetEncapsProcFlag,
#endif
    };

    for (auto step : steps) {
        int ret = (this->*step)();
        if (ret != SANDBOX_SUCCESS) {
            return ret;
        }
    }

    // Step 23: Execute the command (replaces the current process on success).
    return ExecuteCommand();
}

int SandboxManager::SetXpmOwnerId()
{
    if (config_.type != "shell") {
        // only shell need to set xpm owner id
        return SANDBOX_SUCCESS;
    }

    std::string ownerId = config_.appIdentifier;
    if (ownerId.empty()) {
        std::cerr << "Error: appIdentifier is empty" << std::endl;
        SANDBOX_LOGE("Error: appIdentifier is empty");
        return SANDBOX_ERR_BAD_PARAMETERS;
    }

    int fd = open(DEV_XPM_PATH, O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        std::cerr << "Error: open " << DEV_XPM_PATH << " failed, err: " << strerror(errno) << std::endl;
        SANDBOX_LOGE("Open %{public}s failed, err: %{public}s", DEV_XPM_PATH, strerror(errno));
        return SANDBOX_ERR_SET_XPM_FAILED;
    }

    SANDBOX_FDSAN_MARK(fd, SANDBOX_FDSAN_SITE_XPM_DEVICE);

    XpmRegionInfo info = {};
    info.idType = PROCESS_OWNERID_APP;
    size_t copyLen = std::min(ownerId.size(), static_cast<size_t>(MAX_OWNERID_LEN - 1));
    int ret = memcpy_s(info.ownerid, MAX_OWNERID_LEN, ownerId.c_str(), copyLen);
    if (ret != 0) {
        std::cerr << "Error: failed to copy ownerid to XpmRegionInfo" << std::endl;
        SANDBOX_LOGE("Error: failed to copy ownerid to XpmRegionInfo");
        SANDBOX_FDSAN_CLOSE(fd, SANDBOX_FDSAN_SITE_XPM_DEVICE);
        return SANDBOX_ERR_SET_XPM_FAILED;
    }

    ret = ioctl(fd, SET_XPM_OWNERID_CMD, &info);
    if (ret < 0) {
        std::cerr << "Error: set xpm owner id failed, err: " << strerror(errno) << std::endl;
        SANDBOX_LOGE("Set xpm owner id failed, err: %{public}s", strerror(errno));
        ret = SANDBOX_ERR_SET_XPM_FAILED;
    } else {
        SANDBOX_LOGD("Set xpm owner id success");
    }
    SANDBOX_FDSAN_CLOSE(fd, SANDBOX_FDSAN_SITE_XPM_DEVICE);
    return ret;
}

int SandboxManager::ValidateBasicParams()
{
    if (config_.callerPid <= 0) {
        std::cerr << "Error: Invalid callerPid: " << config_.callerPid << std::endl;
        SANDBOX_LOGE("Invalid callerPid: %{public}d", config_.callerPid);
        return SANDBOX_ERR_BAD_PARAMETERS;
    }
    if (config_.uid < UID_BASE || config_.gid < UID_BASE) {
        std::cerr << "Error: Invalid uid/gid: " << config_.uid << "/" << config_.gid << std::endl;
        SANDBOX_LOGE("Invalid uid/gid: %{public}u/%{public}u",
            config_.uid, config_.gid);
        return SANDBOX_ERR_BAD_PARAMETERS;
    }
    if (config_.callerTokenId == 0) {
        std::cerr << "Error: Invalid callerTokenId: " << config_.callerTokenId << std::endl;
        SANDBOX_LOGE("Invalid callerTokenId: %{public}llu",
            (unsigned long long)config_.callerTokenId);
        return SANDBOX_ERR_BAD_PARAMETERS;
    }
    return SANDBOX_SUCCESS;
}

int SandboxManager::ValidateTokenType()
{
    AccessTokenID accessTokenId = static_cast<AccessTokenID>(
        config_.callerTokenId & TOKEN_ID_LOWMASK);
    ATokenTypeEnum tokenType = AccessTokenKit::GetTokenTypeFlag(accessTokenId);
    if (tokenType != TOKEN_HAP) {
        std::cerr << "Error: callerTokenId type is not TOKEN_HAP, type=" <<
                  static_cast<int>(tokenType) << std::endl;
        SANDBOX_LOGE("callerTokenId type is not TOKEN_HAP, type=%{public}d",
            static_cast<int>(tokenType));
        return SANDBOX_ERR_BAD_PARAMETERS;
    }
    return SANDBOX_SUCCESS;
}

int SandboxManager::ValidateConfig()
{
    int ret = ValidateBasicParams();
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }
    ret = ValidateTokenType();
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }

    return SANDBOX_SUCCESS;
}

int SandboxManager::LoadTemplate()
{
    const char *templatePath = "/etc/sandbox/claw_sandbox_template_cli.json";

    if (config_.type == "shell") {
        templatePath = "/etc/sandbox/claw_sandbox_template_shell.json";
    }

    return LoadJsonConfig(templatePath);
}

static bool IsDirectoryExist(const std::string &path)
{
    struct stat st;
    if (stat(path.c_str(), &st) != 0) {
        return false;
    }
    return S_ISDIR(st.st_mode);
}

bool SandboxManager::IsPermissionGranted(const std::string &permissionName) const
{
    AccessTokenID tokenId = static_cast<AccessTokenID>(config_.callerTokenId & TOKEN_ID_LOWMASK);
    SANDBOX_LOGD("[DEBUG INFO] DEC debug permission check, permission=%{public}s, callerTokenId=%{public}u, "
        "targetTokenIdEx=%{public}llu",
        permissionName.c_str(), tokenId, static_cast<unsigned long long>(config_.tokenIdEx.tokenIDEx));
    if (tokenId == 0) {
        SANDBOX_LOGW("Skip DEC permission check for %{public}s: empty tokenId", permissionName.c_str());
        return false;
    }

    int32_t ret = AccessTokenKit::VerifyAccessToken(tokenId, permissionName);
    if (ret == PermissionState::PERMISSION_GRANTED) {
        SANDBOX_LOGD("[DEBUG INFO] DEC debug permission granted, permission=%{public}s", permissionName.c_str());
        return true;
    }
    SANDBOX_LOGD("Permission %{public}s is not granted for token %{public}u", permissionName.c_str(), tokenId);
    return false;
}

std::vector<int> SandboxManager::CollectGrantedPermissionGids() const
{
    std::vector<int> permissionGids;
    for (const auto &permissionItem : templateConfig_.permissions) {
        const std::string &permissionName = permissionItem.first;
        const PermissionConfig &permissionConfig = permissionItem.second;
        if (!permissionConfig.sandboxSwitch || !IsPermissionGranted(permissionName)) {
            continue;
        }
        for (int gid : permissionConfig.gids) {
            if (gid < 0) {
                SANDBOX_LOGW("Skip negative permission gid %{public}d for %{public}s",
                    gid, permissionName.c_str());
                continue;
            }
            if (std::find(permissionGids.begin(), permissionGids.end(), gid) != permissionGids.end()) {
                continue;
            }
            permissionGids.emplace_back(gid);
        }
    }
    SANDBOX_LOGD("Collected granted permission gids, count=%{public}zu", permissionGids.size());
    return permissionGids;
}

#ifdef CONFIG_SHELL_SANDBOX
int SandboxManager::CollectPermissionDecPaths(const PermissionConfig &config,
                                              std::vector<std::string> &decPaths) const
{
    for (const auto &decPath : config.decPaths) {
        std::string normalizedDecPath = NormalizeDecPath(decPath);
        if (normalizedDecPath.empty() ||
            std::find(decPaths.begin(), decPaths.end(), normalizedDecPath) != decPaths.end()) {
            continue;
        }
        if (decPaths.size() >= DEC_MAX_POLICY_NUM) {
            SANDBOX_LOGW("DEC policy path count exceeds %{public}zu", DEC_MAX_POLICY_NUM);
            return -1;
        }
        decPaths.emplace_back(normalizedDecPath);
    }
    return 0;
}

std::vector<std::string> SandboxManager::CollectDecPolicyPaths() const
{
    std::vector<std::string> decPaths;
    SANDBOX_LOGD("[DEBUG INFO] DEC debug collect begin, permissionCount=%{public}zu",
        templateConfig_.permissions.size());
    for (const auto &permissionItem : templateConfig_.permissions) {
        const PermissionConfig &permissionConfig = permissionItem.second;
        if (!permissionConfig.sandboxSwitch || !IsPermissionGranted(permissionItem.first)) {
            continue;
        }
        if (CollectPermissionDecPaths(permissionConfig, decPaths) != 0) {
            break;
        }
    }
    SANDBOX_LOGD("[DEBUG INFO] DEC debug collect end, pathCount=%{public}zu", decPaths.size());
    return decPaths;
}

std::string SandboxManager::NormalizeDecPath(const std::string &decPath) const
{
    std::string normalizedPath = decPath;
    std::string userPrefix = "/storage/Users/" + config_.currentUserId + "/";
    constexpr const char *CURRENT_USER_PREFIX = "/storage/Users/currentUser/";
    if (normalizedPath.compare(0, userPrefix.size(), userPrefix) == 0) {
        normalizedPath.replace(0, userPrefix.size(), CURRENT_USER_PREFIX);
    }
    return normalizedPath;
}

int SandboxManager::SetDecPolicyBatch(int fd, const std::vector<std::string> &paths,
                                      uint64_t tokenId, uint64_t timestamp, size_t start, size_t count)
{
    if (count == 0 || count > DEC_KERNEL_BATCH_SIZE ||
        start > paths.size() || count > paths.size() - start) {
        SANDBOX_LOGW("Invalid DEC policy batch, start=%{public}zu, count=%{public}zu, total=%{public}zu",
            start, count, paths.size());
        return SANDBOX_ERR_BAD_PARAMETERS;
    }

    DecPolicyInfo batchInfo = {};
    batchInfo.tokenId = tokenId;
    batchInfo.timestamp = timestamp;
    batchInfo.pathNum = static_cast<uint32_t>(count);
    batchInfo.userId = 0;
    batchInfo.flag = false;

    SANDBOX_LOGD("[DEBUG INFO] DEC debug batch prepare, start=%{public}zu, count=%{public}zu, "
        "callerTokenId=%{public}llu",
        start, count, static_cast<unsigned long long>(tokenId));
    for (size_t i = 0; i < count; i++) {
        const std::string &path = paths[start + i];
        batchInfo.path[i].path = const_cast<char *>(path.c_str());
        batchInfo.path[i].pathLen = static_cast<uint32_t>(path.size());
        batchInfo.path[i].mode = DEC_SANDBOX_MODE_READ | DEC_SANDBOX_MODE_WRITE;
        batchInfo.path[i].flag = false;
        SANDBOX_LOGD("[DEBUG INFO] DEC policy path=%{public}s, mode=rw", path.c_str());
    }

    SANDBOX_LOGD("[DEBUG INFO] DEC debug ioctl begin, start=%{public}zu, count=%{public}zu", start, count);
    int ret = ioctl(fd, SET_DEC_POLICY_CMD, &batchInfo);
    if (ret < 0) {
        SANDBOX_LOGW("SET_DEC_POLICY_CMD failed, start=%{public}zu, count=%{public}zu, errno=%{public}d",
            start, count, errno);
    } else {
        SANDBOX_LOGD("[DEBUG INFO] DEC debug ioctl success, start=%{public}zu, count=%{public}zu, ret=%{public}d",
            start, count, ret);
    }
    return ret;
}

void SandboxManager::CollectDenyPaths(DecPolicyInfo& decPolicyInfo)
{
    decPolicyInfo.pathNum = 0;
    uint32_t count = sizeof(DEC_DENY_PATH_MAP) / sizeof(DEC_DENY_PATH_MAP[0]);
    for (uint32_t i = 0, j = 0; i < count; i++) {
        if (IsPermissionGranted(DEC_DENY_PATH_MAP[i].permission)) {
            continue;
        }
        if (j >= DEC_KERNEL_BATCH_SIZE) {
            SANDBOX_LOGW("PreDecDenyPaths: deny paths exceed batch size %{public}u", DEC_KERNEL_BATCH_SIZE);
            break;
        }
        DecPathInfo pathInfo = {};
        pathInfo.path = DEC_DENY_PATH_MAP[i].path;
        pathInfo.pathLen = static_cast<uint32_t>(strlen(pathInfo.path));
        // Use DEC_MODE_DENY_INHERIT to mark this as a deny rule.
        // The kernel distinguishes deny vs grant by this mode flag,
        // so it must be sent via SET_DEC_POLICY_CMD (not DENY_DEC_POLICY_CMD).
        pathInfo.mode = DEC_MODE_DENY_INHERIT;
        decPolicyInfo.path[j++] = pathInfo;
        decPolicyInfo.pathNum++;
    }
}

bool SandboxManager::FillPolicyMetadata(DecPolicyInfo& decPolicyInfo)
{
    struct timespec ts = {};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        std::cerr << "Error: clock_gettime failed: " << strerror(errno) << std::endl;
        SANDBOX_LOGE("FillPolicyMetadata: clock_gettime failed, errno=%{public}s", strerror(errno));
        return false;
    }

    decPolicyInfo.tokenId = (config_.type == "shell") ? config_.callerTokenId : config_.tokenIdEx.tokenIDEx;
    decPolicyInfo.timestamp = static_cast<uint64_t>(ts.tv_sec) * SEC_TO_NSEC +
                              static_cast<uint64_t>(ts.tv_nsec);
    return true;
}

int SandboxManager::SendDecPolicyIoctl(const DecPolicyInfo& decPolicyInfo)
{
    int fd = open(DEC_DEVICE_PATH, O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        std::cerr << "Error: open " << DEC_DEVICE_PATH << " failed, ret: " << strerror(errno) << std::endl;
        SANDBOX_LOGE("PreDecDenyPaths: open %{public}s failed, errno=%{public}s", DEC_DEVICE_PATH, strerror(errno));
        return SANDBOX_ERR_SET_DEC_FAILED;
    }

    SANDBOX_FDSAN_MARK(fd, SANDBOX_FDSAN_SITE_DEC_SET);

    // NOTE: deny rules are sent via SET_DEC_POLICY_CMD (same as grant rules),
    // with DEC_MODE_DENY_INHERIT mode to distinguish them. This matches
    // appspawn's SetDecDenyWithDir behavior.
    int ret = ioctl(fd, SET_DEC_POLICY_CMD, &decPolicyInfo);
    if (ret < 0) {
        std::cerr << "Error: SET_DEC_POLICY_CMD failed, ret: " << strerror(errno) << std::endl;
        SANDBOX_LOGE("PreDecDenyPaths: SET_DEC_POLICY_CMD failed, errno=%{public}s", strerror(errno));
        ret = SANDBOX_ERR_SET_DEC_FAILED;
    } else {
        SANDBOX_LOGD("PreDecDenyPaths: denied %{public}u paths", decPolicyInfo.pathNum);
    }

    SANDBOX_FDSAN_CLOSE(fd, SANDBOX_FDSAN_SITE_DEC_SET);
    return ret;
}

int SandboxManager::PreDecDenyPaths()
{
    if (config_.type != "shell") {
        return SANDBOX_SUCCESS;
    }

    DecPolicyInfo decPolicyInfo = {};
    CollectDenyPaths(decPolicyInfo);

    if (decPolicyInfo.pathNum == 0) {
        SANDBOX_LOGD("PreDecDenyPaths: no paths to deny (all permissions granted)");
        return SANDBOX_SUCCESS;
    }

    if (!FillPolicyMetadata(decPolicyInfo)) {
        return SANDBOX_ERR_SET_DEC_FAILED;
    }

    return SendDecPolicyIoctl(decPolicyInfo);
}

int SandboxManager::DispatchDecBatches(const std::vector<std::string>& decPaths, uint64_t tokenId, uint64_t timestamp)
{
    int fd = open(DEC_DEVICE_PATH, O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        std::cerr << "Error: open " << DEC_DEVICE_PATH << " failed: " << strerror(errno) << std::endl;
        SANDBOX_LOGE("DispatchDecBatches: Open %{public}s failed, errno=%{public}s", DEC_DEVICE_PATH, strerror(errno));
        return SANDBOX_ERR_SET_DEC_FAILED;
    }
    SANDBOX_FDSAN_MARK(fd, SANDBOX_FDSAN_SITE_DEC_BATCH);
    SANDBOX_LOGD("[DEBUG INFO] DEC debug device opened, path=%{public}s, fd=%{public}d", DEC_DEVICE_PATH, fd);

    size_t failedBatches = 0;
    size_t totalBatches = 0;

    for (size_t start = 0; start < decPaths.size(); start += DEC_KERNEL_BATCH_SIZE) {
        size_t count = std::min(decPaths.size() - start, static_cast<size_t>(DEC_KERNEL_BATCH_SIZE));
        totalBatches++;
        SANDBOX_LOGD("[DEBUG INFO] DEC apply batch %{public}zu, start=%{public}zu, count=%{public}zu",
                     totalBatches - 1, start, count);
        if (SetDecPolicyBatch(fd, decPaths, tokenId, timestamp, start, count) != 0) {
            failedBatches++;
        }
    }

    SANDBOX_FDSAN_CLOSE(fd, SANDBOX_FDSAN_SITE_DEC_BATCH);

    if (failedBatches > 0) {
        std::cerr << "Error: DEC apply batch failed, pathCount=" << decPaths.size() << std::endl;
        SANDBOX_LOGE("Applied DEC policies with failures, pathCount=%{public}zu, failedBatches=%{public}zu/%{public}zu",
                     decPaths.size(), failedBatches, totalBatches);
        return SANDBOX_ERR_SET_DEC_FAILED;
    }

    SANDBOX_LOGD("DispatchDecBatches: Successfully applied %{public}zu paths", decPaths.size());
    return SANDBOX_SUCCESS;
}

int SandboxManager::ApplyDecPolicies()
{
    if (config_.type != "shell") {
        return SANDBOX_SUCCESS;
    }

    std::vector<std::string> decPaths = CollectDecPolicyPaths();
    if (decPaths.empty()) {
        SANDBOX_LOGD("ApplyDecPolicies: No DEC paths to apply");
        return SANDBOX_SUCCESS;
    }

    uint64_t tokenId = config_.callerTokenId;

    struct timespec ts = {};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        std::cerr << "Error: clock_gettime failed: " << strerror(errno) << std::endl;
        SANDBOX_LOGE("ApplyDecPolicies: clock_gettime failed: %{public}s", strerror(errno));
        return SANDBOX_ERR_SET_DEC_FAILED;
    }
    uint64_t timestamp = static_cast<uint64_t>(ts.tv_sec) * SEC_TO_NSEC + static_cast<uint64_t>(ts.tv_nsec);

    SANDBOX_LOGD("[DEBUG INFO] DEC apply begin, pathCount=%{public}zu", decPaths.size());

    return DispatchDecBatches(decPaths, tokenId, timestamp);
}
#endif

int SandboxManager::GenerateTokenId()
{
    if (config_.type == "shell") {
        return SANDBOX_SUCCESS;
    }
    CliInitInfo initInfo = {
        .hostTokenId = config_.callerTokenId,
        .challenge = config_.challenge,
        .cliInfo = {
            .cliName = config_.cliName,
            .subCliName = config_.subCliName
        }
    };
    AccessTokenIDEx tokenIdEx;
    std::vector<PermissionWithValue> kernelPermList;

    int ret = AccessTokenKit::InitCliToken(initInfo, tokenIdEx, kernelPermList);
    if (ret != 0) {
        std::cerr << "Error: InitCliToken failed: " << ret << std::endl;
        SANDBOX_LOGE("InitCliToken failed: %{public}d", ret);
        return SANDBOX_ERR_GEN_TOKENID_FAILED;
    }

    config_.tokenIdEx = tokenIdEx;
    config_.kernelPermList = kernelPermList;
    return SANDBOX_SUCCESS;
}

#ifdef CONFIG_SHELL_SANDBOX
int SandboxManager::SetParentHapTokenId(uint64_t tokenId)
{
    auto atmTokenId = TokenIdKit::AddCliBinaryInvokerTokenFlag(tokenId);
    int fd = open(DEV_ACCESS_TOKEN_PATH, O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        std::cerr << "Error: open " << DEV_ACCESS_TOKEN_PATH << " failed, ret: " << strerror(errno) << std::endl;
        SANDBOX_LOGE("open %{public}s error, ret: %{public}s", DEV_ACCESS_TOKEN_PATH, strerror(errno));
        return SANDBOX_ERR_SET_PTOKENID_FAILED;
    }

    SANDBOX_FDSAN_MARK(fd, SANDBOX_FDSAN_SITE_ACCESS_TOKEN);

    int32_t ret = ioctl(fd, ACCESS_TOKENID_SET_HAP_PTOKENID, &atmTokenId);
    if (ret < 0) {
        std::cerr << "Error: ioctl ACCESS_TOKENID_SET_HAP_PTOKENID failed: " << strerror(errno) << std::endl;
        SANDBOX_LOGE("ioctl ACCESS_TOKENID_SET_HAP_PTOKENID failed: %{public}s", strerror(errno));
        ret = SANDBOX_ERR_SET_PTOKENID_FAILED;
    }
    SANDBOX_FDSAN_CLOSE(fd, SANDBOX_FDSAN_SITE_ACCESS_TOKEN);
    return ret;
}
#endif

int SandboxManager::SetAccessToken()
{
    uint64_t callerId = config_.type == "shell" ? config_.callerTokenId : config_.tokenIdEx.tokenIDEx;
    int ret = SetSelfTokenID(callerId);
    if (ret != 0) {
        std::cerr << "Error: SetSelfTokenID failed: " << ret << std::endl;
        SANDBOX_LOGE("SetSelfTokenID failed: %{public}d", ret);
        return SANDBOX_ERR_SET_TOKENID_FAILED;
    }

#ifdef CONFIG_SHELL_SANDBOX
    if (config_.type == "shell") {
        return SetParentHapTokenId(callerId);
    }
#endif
    return SANDBOX_SUCCESS;
}

int SandboxManager::SetAinfo()
{
    if (config_.type != "shell") {
        // only shell needs an AIDS identity label
        return SANDBOX_SUCCESS;
    }

    AidsClient aids;
    // Same pair the DEC daemon context is built from, so when both interfaces
    // are used they name the sandbox identically. DEC runs for every type; this
    // one does not, so cli sandboxes are known to DEC but carry no AIDS label.
    int ret = aids.SetLabel(config_.uid / UID_BASE, config_.appIdentifierU64,
        static_cast<uint32_t>(config_.callerPid));
    if (ret != 0) {
        std::cerr << "Error: SetAinfo failed: " << ret << std::endl;
        SANDBOX_LOGE("SetAinfo failed: %{public}d", ret);
        return SANDBOX_ERR_SET_AINFO_FAILED;
    }
    return SANDBOX_SUCCESS;
}

#ifdef MCS_ENABLE
static int ApplyMcsLevelFromPid(pid_t targetPid, context_t con)
{
    char *targetContext = nullptr;
    if (getpidcon(targetPid, &targetContext) < 0) {
        SANDBOX_LOGE("SetSelinuxMCS: getpidcon failed, pid=%{public}d, ret=%{public}s",
                     targetPid, strerror(errno));
        return SANDBOX_ERR_SET_SELINUX_FAILED;
    }

    context_t targetCon = context_new(targetContext);
    freecon(targetContext);
    targetContext = nullptr;
    if (targetCon == nullptr) {
        SANDBOX_LOGE("SetSelinuxMCS: context_new for target failed, pid=%{public}d", targetPid);
        return SANDBOX_ERR_SET_SELINUX_FAILED;
    }

    const char *targetRange = context_range_get(targetCon);
    if (targetRange == nullptr) {
        SANDBOX_LOGE("SetSelinuxMCS: context_range_get failed, pid=%{public}d", targetPid);
        context_free(targetCon);
        return SANDBOX_ERR_SET_SELINUX_FAILED;
    }

    int ret = context_range_set(con, targetRange);
    if (ret != 0) {
        SANDBOX_LOGE("SetSelinuxMCS: context_range_set failed, range=%{public}s", targetRange);
        context_free(targetCon);
        return SANDBOX_ERR_SET_SELINUX_FAILED;
    }

    context_free(targetCon);
    return SANDBOX_SUCCESS;
}

static int SetSelinuxContext(pid_t targetPid)
{
    // Get the current SELinux context
    char *curContext = nullptr;
    if (getcon(&curContext) < 0) {
        SANDBOX_LOGE("SetSelinuxMCS: getcon failed, errno=%{public}d", errno);
        return SANDBOX_ERR_SET_SELINUX_FAILED;
    }

    // Create a new context_t from the current context string
    context_t con = context_new(curContext);
    freecon(curContext);
    curContext = nullptr;
    if (con == nullptr) {
        SANDBOX_LOGE("SetSelinuxMCS: context_new failed");
        return SANDBOX_ERR_SET_SELINUX_FAILED;
    }

    int ret = ApplyMcsLevelFromPid(targetPid, con);
    if (ret != SANDBOX_SUCCESS) {
        context_free(con);
        return ret;
    }

    // Get the resulting context string
    const char *newContext = context_str(con);
    if (newContext == nullptr) {
        SANDBOX_LOGE("SetSelinuxMCS: context_str returned null");
        context_free(con);
        return SANDBOX_ERR_SET_SELINUX_FAILED;
    }

    // Validate the context against the SELinux policy
    if (security_check_context(newContext) < 0) {
        SANDBOX_LOGE("SetSelinuxMCS: security_check_context failed for %{public}s",
                     newContext);
        context_free(con);
        return SANDBOX_ERR_SET_SELINUX_FAILED;
    }

    // Apply the new SELinux context
    if (setcon(newContext) < 0) {
        SANDBOX_LOGE("SetSelinuxMCS: setcon failed for %{public}s, errno=%{public}d",
                     newContext, errno);
        context_free(con);
        return SANDBOX_ERR_SET_SELINUX_FAILED;
    }

    SANDBOX_LOGD("SetSelinuxMCS: context set to %{public}s", newContext);
    context_free(con);
    return SANDBOX_SUCCESS;
}

int SandboxManager::SetSelinuxMCS()
{
    // Check if SELinux is enabled; if not, skip context setting
    if (is_selinux_enabled() < 1) {
        SANDBOX_LOGW("SELinux is not enabled, skipping SetSelinuxMCS");
        return SANDBOX_SUCCESS;
    }

    return SetSelinuxContext(config_.callerPid);
}
#endif

int SandboxManager::SetGroups()
{
    std::vector<gid_t> gids = {static_cast<gid_t>(config_.gid)};

    if (config_.type == "shell") {
        gid_t decGid = static_cast<gid_t>(DEC_GID);
        if (std::find(gids.begin(), gids.end(), decGid) == gids.end()) {
            gids.emplace_back(decGid);
        }
    }

    for (int permissionGid : CollectGrantedPermissionGids()) {
        gid_t gid = static_cast<gid_t>(permissionGid);
        if (std::find(gids.begin(), gids.end(), gid) != gids.end()) {
            continue;
        }
        gids.emplace_back(gid);
    }
    SANDBOX_LOGD("Set supplementary groups, count=%{public}zu", gids.size());
    if (setgroups(gids.size(), gids.data()) == -1) {
        std::cerr << "Error: setgroups failed: " << strerror(errno) << std::endl;
        SANDBOX_LOGE("setgroups failed: %{public}s", strerror(errno));
        return SANDBOX_ERR_NS_FAILED;
    }
    return SANDBOX_SUCCESS;
}

int SandboxManager::SetUidGid()
{
    // Attempt to set SECBIT_KEEP_CAPS before changing UID/GID.
    // This prevents the kernel from dropping effective capabilities when
    // the real/effective/saved UID changes via setresuid().
    //
    // PR_SET_SECUREBITS requires CAP_SETPCAP. If the process lacks this
    // capability (e.g., running in a user namespace without CAP_SETPCAP),
    // the call will fail with EPERM. In that case, log a warning and
    // continue — setresuid() will clear effective capabilities, but
    // DropCapabilities() (Step 19) will still zero out permitted and
    // inheritable sets via capset().
#ifdef __LINUX__
    if (prctl(PR_SET_SECUREBITS,
              SECBIT_KEEP_CAPS | SECBIT_KEEP_CAPS_LOCKED,
              0, 0, 0) < 0) {
        std::cerr << "Error: PR_SET_SECUREBITS (KEEP_CAPS) failed: " << strerror(errno) << std::endl;
        SANDBOX_LOGE("PR_SET_SECUREBITS (KEEP_CAPS) failed: %{public}s", strerror(errno));
        return SANDBOX_ERR_SET_PRCTL_FAILED;
    }
#endif

    if (setresgid(config_.gid, config_.gid, config_.gid) != 0) {
        std::cerr << "Error: setresgid failed: " << strerror(errno) << std::endl;
        SANDBOX_LOGE("setresgid failed: %{public}s", strerror(errno));
        return SANDBOX_ERR_SET_UGID_FAILED;
    }

#ifdef CONFIG_SHELL_SANDBOX
    int appUidRet = SetAppUidTo(config_.uid);
    if (appUidRet != SANDBOX_SUCCESS) {
        return appUidRet;
    }
#endif

    if (setresuid(config_.uid, config_.uid, config_.uid) != 0) {
        std::cerr << "Error: setresuid failed: " << strerror(errno) << std::endl;
        SANDBOX_LOGE("setresuid failed: %{public}s", strerror(errno));
        return SANDBOX_ERR_SET_UGID_FAILED;
    }

    return SANDBOX_SUCCESS;
}

// Syscall name to number mapping table (built at compile time via lambda)
static const std::map<std::string, int> SYSCALL_MAP = []() {
    std::map<std::string, int> m;
    m["execve"] = __NR_execve;
    m["execveat"] = __NR_execveat;
    m["clone"] = __NR_clone;
    m["clone3"] = __NR_clone3;
    m["waitid"] = __NR_waitid;
    m["kill"] = __NR_kill;
    m["socket"] = __NR_socket;
    m["connect"] = __NR_connect;
    m["bind"] = __NR_bind;
    m["listen"] = __NR_listen;
    m["accept4"] = __NR_accept4;
    m["unlinkat"] = __NR_unlinkat;
    m["renameat2"] = __NR_renameat2;
    m["mkdirat"] = __NR_mkdirat;
    m["fchmodat"] = __NR_fchmodat;
    m["fchownat"] = __NR_fchownat;
    m["utimensat"] = __NR_utimensat;
    m["fallocate"] = __NR_fallocate;
    m["prctl"] = __NR_prctl;
#ifdef __NR_fork
    m["fork"] = __NR_fork;
#endif
#ifdef __NR_vfork
    m["vfork"] = __NR_vfork;
#endif
#ifdef __NR_tkill
    m["tkill"] = __NR_tkill;
#endif
#ifdef __NR_accept
    m["accept"] = __NR_accept;
#endif
#ifdef __NR_sendto
    m["sendto"] = __NR_sendto;
#endif
#ifdef __NR_recvfrom
    m["recvfrom"] = __NR_recvfrom;
#endif
#ifdef __NR_sendmsg
    m["sendmsg"] = __NR_sendmsg;
#endif
#ifdef __NR_recvmsg
    m["recvmsg"] = __NR_recvmsg;
#endif
#ifdef __NR_getsockopt
    m["getsockopt"] = __NR_getsockopt;
#endif
#ifdef __NR_setsockopt
    m["setsockopt"] = __NR_setsockopt;
#endif
#ifdef __NR_symlinkat
    m["symlinkat"] = __NR_symlinkat;
#endif
#ifdef __NR_linkat
    m["linkat"] = __NR_linkat;
#endif
#ifdef __NR_renameat
    m["renameat"] = __NR_renameat;
#endif
#ifdef __NR_mknodat
    m["mknodat"] = __NR_mknodat;
#endif
#ifdef __NR_chmod
    m["chmod"] = __NR_chmod;
#endif
#ifdef __NR_chown
    m["chown"] = __NR_chown;
#endif
#ifdef __NR_truncate
    m["truncate"] = __NR_truncate;
#endif
#ifdef __NR_ftruncate
    m["ftruncate"] = __NR_ftruncate;
#endif
#ifdef __NR_getcwd
    m["getcwd"] = __NR_getcwd;
#endif
#ifdef __NR_chdir
    m["chdir"] = __NR_chdir;
#endif
#ifdef __NR_fchdir
    m["fchdir"] = __NR_fchdir;
#endif
#ifdef __NR_open
    m["open"] = __NR_open;
#endif
#ifdef __NR_statfs
    m["statfs"] = __NR_statfs;
#endif
#ifdef __NR_fstatfs
    m["fstatfs"] = __NR_fstatfs;
#endif
#ifdef __NR_getcpu
    m["getcpu"] = __NR_getcpu;
#endif
#ifdef __NR_sched_yield
    m["sched_yield"] = __NR_sched_yield;
#endif
#ifdef __NR_mlock
    m["mlock"] = __NR_mlock;
#endif
#ifdef __NR_munlock
    m["munlock"] = __NR_munlock;
#endif
#ifdef __NR_personality
    m["personality"] = __NR_personality;
#endif
#ifdef __NR_arch_prctl
    m["arch_prctl"] = __NR_arch_prctl;
#endif
#ifdef __NR_wait4
    m["wait4"] = __NR_wait4;
#endif
#ifdef __NR_setuid
    m["setuid"] = __NR_setuid;
#endif
#ifdef __NR_setreuid
    m["setreuid"] = __NR_setreuid;
#endif
#ifdef __NR_setresuid
    m["setresuid"] = __NR_setresuid;
#endif
#ifdef __NR_setfsuid
    m["setfsuid"] = __NR_setfsuid;
#endif
    return m;
}();

static int ResolveSyscallName(const std::string &name)
{
    auto it = SYSCALL_MAP.find(name);
    if (it != SYSCALL_MAP.end()) {
        return it->second;
    }
    return -1;
}

static void AppendAllowFilter(std::vector<struct sock_filter> &filter,
                              size_t &idx, int nr)
{
    filter[idx++] = BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1);
    filter[idx++] = BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
}

__attribute__((unused)) static void AppendKillFilter(std::vector<struct sock_filter> &filter,
                                                     size_t &idx, int nr)
{
    filter[idx++] = BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1);
    filter[idx++] = BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL);
}

/**
 * @brief Append a BPF rule that checks whether the first argument (args[0])
 *        of a single-argument uid-related syscall (setuid, setfsuid) is
 *        >= UID_MIN_LIMIT.
 *
 * If uid >= UID_MIN_LIMIT, the syscall is allowed (skip the RET instruction).
 * If uid < UID_MIN_LIMIT, the process is killed with SIGKILL (SECCOMP_RET_KILL).
 *
 * This prevents sandboxed processes from switching to a UID below 20000000
 * (20 million), which is the minimum UID for application processes.
 *
 * BPF instruction layout (BPF_PER_UID_SYSCALL_1ARG = 4 insns):
 *   1. BPF_JUMP(JEQ, nr) - check if syscall number matches
 *   2. BPF_STMT(LD, args[0]) - load the first argument (uid)
 *   3. BPF_JUMP(JGE, UID_MIN_LIMIT, jt=1, jf=0) - if >= limit, skip KILL
 *   4. BPF_STMT(RET, KILL) - kill if uid < limit
 */
static void AppendUidRangeFilter(std::vector<struct sock_filter> &filter,
                                 size_t &idx, int nr)
{
    // Check if syscall number matches
    filter[idx++] = BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0,
                             BPF_JEQ_SKIP_1ARG);
    // Load args[0] (the uid value being set)
    filter[idx++] = BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                             offsetof(struct seccomp_data, args[0]));
    // If args[0] >= UID_MIN_LIMIT, skip the next instruction (allow).
    // If args[0] < UID_MIN_LIMIT, fall through to KILL.
    filter[idx++] = BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K,
                             UID_MIN_LIMIT, 1, 0);
    // args[0] < UID_MIN_LIMIT: kill with SIGKILL
    filter[idx++] = BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL);
}

/**
 * @brief Append a BPF rule that checks BOTH arguments of the setreuid syscall
 *        (ruid=args[0], euid=args[1]) against UID_MIN_LIMIT.
 *
 * setreuid has two arguments: ruid (real UID) and euid (effective UID).
 * BOTH must be >= UID_MIN_LIMIT for the syscall to be allowed.
 * If either argument is < UID_MIN_LIMIT, the process is killed with SIGKILL.
 *
 * BPF instruction layout (BPF_PER_UID_SYSCALL_2ARG = 7 insns):
 *   1. BPF_JUMP(JEQ, nr) - check if this is setreuid
 *   2. BPF_STMT(LD, args[0]) - load ruid
 *   3. BPF_JUMP(JGE, UID_MIN_LIMIT, jt=1, jf=0) - if ruid >= limit, check euid
 *   4. BPF_STMT(RET, KILL) - ruid < limit: kill
 *   5. BPF_STMT(LD, args[1]) - load euid
 *   6. BPF_JUMP(JGE, UID_MIN_LIMIT, jt=1, jf=0) - if euid >= limit, allow
 *   7. BPF_STMT(RET, KILL) - euid < limit: kill
 */
static void AppendSetreuidRangeFilter(std::vector<struct sock_filter> &filter,
                                      size_t &idx, int nr)
{
    // Check if syscall number matches setreuid
    filter[idx++] = BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0,
                             BPF_JEQ_SKIP_2ARG);
    // Load args[0] (ruid)
    filter[idx++] = BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                             offsetof(struct seccomp_data, args[0]));
    // If ruid >= UID_MIN_LIMIT, continue to check euid (skip 1 insn).
    // If ruid < UID_MIN_LIMIT, fall through to KILL.
    filter[idx++] = BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K,
                             UID_MIN_LIMIT, 1, 0);
    // ruid < UID_MIN_LIMIT: kill with SIGKILL
    filter[idx++] = BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL);
    // Load args[1] (euid)
    filter[idx++] = BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                             offsetof(struct seccomp_data, args[1]));
    // If euid >= UID_MIN_LIMIT, skip the next instruction (allow).
    // If euid < UID_MIN_LIMIT, fall through to KILL.
    filter[idx++] = BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K,
                             UID_MIN_LIMIT, 1, 0);
    // euid < UID_MIN_LIMIT: kill with SIGKILL
    filter[idx++] = BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL);
}

/**
 * @brief Append a BPF rule that checks ALL THREE arguments of the setresuid
 *        syscall (ruid=args[0], euid=args[1], suid=args[2]) against UID_MIN_LIMIT.
 *
 * setresuid has three arguments: ruid (real UID), euid (effective UID),
 * and suid (saved UID). ALL THREE must be >= UID_MIN_LIMIT for the syscall
 * to be allowed. If any argument is < UID_MIN_LIMIT, the process is killed
 * with SIGKILL.
 *
 * BPF instruction layout (BPF_PER_UID_SYSCALL_3ARG = 10 insns):
 *   1. BPF_JUMP(JEQ, nr) - check if this is setresuid
 *   2. BPF_STMT(LD, args[0]) - load ruid
 *   3. BPF_JUMP(JGE, UID_MIN_LIMIT, jt=1, jf=0) - if ruid >= limit, check euid
 *   4. BPF_STMT(RET, KILL) - ruid < limit: kill
 *   5. BPF_STMT(LD, args[1]) - load euid
 *   6. BPF_JUMP(JGE, UID_MIN_LIMIT, jt=1, jf=0) - if euid >= limit, check suid
 *   7. BPF_STMT(RET, KILL) - euid < limit: kill
 *   8. BPF_STMT(LD, args[2]) - load suid
 *   9. BPF_JUMP(JGE, UID_MIN_LIMIT, jt=1, jf=0) - if suid >= limit, allow
 *  10. BPF_STMT(RET, KILL) - suid < limit: kill
 */
static void AppendSetresuidRangeFilter(std::vector<struct sock_filter> &filter,
                                       size_t &idx, int nr)
{
    // Check if syscall number matches setresuid
    filter[idx++] = BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0,
                             BPF_JEQ_SKIP_3ARG);
    // Load args[0] (ruid)
    filter[idx++] = BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                             offsetof(struct seccomp_data, args[0]));
    // If ruid >= UID_MIN_LIMIT, continue to check euid (skip 1 insn).
    // If ruid < UID_MIN_LIMIT, fall through to KILL.
    filter[idx++] = BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K,
                             UID_MIN_LIMIT, 1, 0);
    // ruid < UID_MIN_LIMIT: kill with SIGKILL
    filter[idx++] = BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL);
    // Load args[1] (euid)
    filter[idx++] = BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                             offsetof(struct seccomp_data, args[1]));
    // If euid >= UID_MIN_LIMIT, continue to check suid (skip 1 insn).
    // If euid < UID_MIN_LIMIT, fall through to KILL.
    filter[idx++] = BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K,
                             UID_MIN_LIMIT, 1, 0);
    // euid < UID_MIN_LIMIT: kill with SIGKILL
    filter[idx++] = BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL);
    // Load args[2] (suid)
    filter[idx++] = BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                             offsetof(struct seccomp_data, args[2]));
    // If suid >= UID_MIN_LIMIT, skip the next instruction (allow).
    // If suid < UID_MIN_LIMIT, fall through to KILL.
    filter[idx++] = BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K,
                             UID_MIN_LIMIT, 1, 0);
    // suid < UID_MIN_LIMIT: kill with SIGKILL
    filter[idx++] = BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL);
}

static void AppendArchCheck(std::vector<struct sock_filter> &filter, size_t &idx)
{
    // Load architecture field
    filter[idx++] = BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                             offsetof(struct seccomp_data, arch));
    // Allow AUDIT_ARCH_AARCH64 (ARM64)
    filter[idx++] = BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
                             AUDIT_ARCH_AARCH64, 1, 0);
    // Kill on unsupported architecture
    filter[idx++] = BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL);
    // Load syscall number
    filter[idx++] = BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                             offsetof(struct seccomp_data, nr));
}

static void AppendAllowList(std::vector<struct sock_filter> &filter, size_t &idx,
                            const std::vector<std::string> &allowList)
{
    for (const auto &name : allowList) {
        int nr = ResolveSyscallName(name);
        if (nr < 0) {
            SANDBOX_LOGW("Unknown syscall in seccompAllowList: %{public}s",
                         name.c_str());
            continue;
        }
        AppendAllowFilter(filter, idx, nr);
    }
}

static void AppendUidRangeSyscalls(std::vector<struct sock_filter> &filter,
                                   size_t &idx)
{
    // UID-related syscalls that must be restricted:
    // the first argument (uid) must be >= UID_MIN_LIMIT (20000000).
    // This prevents sandboxed processes from switching to a system UID.
    static const std::vector<int> uidRangeSyscalls = {
#ifdef __NR_setuid
        __NR_setuid,
#endif
#ifdef __NR_setreuid
        __NR_setreuid,
#endif
#ifdef __NR_setresuid
        __NR_setresuid,
#endif
#ifdef __NR_setfsuid
        __NR_setfsuid,
#endif
    };

    // Different syscalls have different argument counts:
    //   setuid(uid):      1 arg  (args[0])
    //   setreuid(ruid, euid): 2 args (args[0], args[1]) - BOTH must be >= limit
    //   setresuid(ruid, euid, suid): 3 args (args[0], args[1], args[2]) - ALL must be >= limit
    //   setfsuid(uid):    1 arg  (args[0])
    //
    // Each argument check uses BPF_JGE (jump if greater than or equal):
    //   jt=1: if uid >= UID_MIN_LIMIT, skip the BLOCK instruction (allow)
    //   jf=0: if uid < UID_MIN_LIMIT, fall through to BLOCK
    for (int nr : uidRangeSyscalls) {
#ifdef __NR_setreuid
        if (nr == __NR_setreuid) {
            AppendSetreuidRangeFilter(filter, idx, nr);
            continue;
        }
#endif
#ifdef __NR_setresuid
        if (nr == __NR_setresuid) {
            AppendSetresuidRangeFilter(filter, idx, nr);
            continue;
        }
#endif
        // setuid, setfsuid (single-argument syscalls)
        AppendUidRangeFilter(filter, idx, nr);
    }
}

int SandboxManager::BuildSeccompFilter(struct sock_fprog &prog)
{
    // Determine default action:
    // - If allow list is non-empty: default KILL (whitelist mode, only listed syscalls allowed)
    // - If allow list is empty: default ALLOW (only blocked syscalls denied)
    bool hasAllowList = !templateConfig_.seccompAllowList.empty();
    unsigned int defaultAction = hasAllowList ? SECCOMP_RET_KILL : SECCOMP_RET_ALLOW;

    // Calculate total BPF instructions:
    // ARCH_CHECK_BPF_CNT for arch check (aarch64) + allowList * BPF_PER_SYSCALL
    // + blockedSyscalls * BPF_PER_SYSCALL
    // + uid range syscalls (1-arg: 4, 2-arg: 7, 3-arg: 10)
    // + 1 for default action
    //
    // uidRangeSyscalls layout:
    //   setuid:     BPF_PER_UID_SYSCALL_1ARG (4 insns)
    //   setreuid:   BPF_PER_UID_SYSCALL_2ARG (7 insns)
    //   setresuid:  BPF_PER_UID_SYSCALL_3ARG (10 insns)
    //   setfsuid:   BPF_PER_UID_SYSCALL_1ARG (4 insns)
    size_t totalLen = ARCH_CHECK_BPF_CNT
                      + templateConfig_.seccompAllowList.size() * BPF_PER_SYSCALL
                      + BPF_PER_UID_SYSCALL_1ARG  // setuid
                      + BPF_PER_UID_SYSCALL_2ARG  // setreuid
                      + BPF_PER_UID_SYSCALL_3ARG  // setresuid
                      + BPF_PER_UID_SYSCALL_1ARG  // setfsuid
                      + 1;
    seccompFilter_.resize(totalLen);
    size_t idx = 0;

    // Step 1: Architecture check (must be AARCH64)
    AppendArchCheck(seccompFilter_, idx);

    // Step 2: Apply allow list from template config (seccompAllowList)
    AppendAllowList(seccompFilter_, idx, templateConfig_.seccompAllowList);

    // Step 3: Apply UID range check for setuid/setreuid/setresuid/setfsuid
    AppendUidRangeSyscalls(seccompFilter_, idx);

    // Step 4: Default action
    seccompFilter_[idx++] = BPF_STMT(BPF_RET | BPF_K, defaultAction);

    prog.len = static_cast<unsigned short>(idx);
    prog.filter = seccompFilter_.data();
    return SANDBOX_SUCCESS;
}

static int SetNoNewPrivs(void)
{
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) {
        std::cerr << "Error: PR_SET_NO_NEW_PRIVS failed: " << strerror(errno) << std::endl;
        SANDBOX_LOGE("PR_SET_NO_NEW_PRIVS failed: %{public}s", strerror(errno));
        return SANDBOX_ERR_SET_SECCOMP_FAILED;
    }
    return SANDBOX_SUCCESS;
}

#ifdef WITH_SECCOMP
static int SetAppSeccompPolicy(void)
{
    const bool pcMode = IsPcMode(false);
    const char *applied = nullptr;

    if (!pcMode && SetSeccompPolicyWithName(APP, APP_NAME)) {
        applied = APP_NAME;
    } else if (SetSeccompPolicyWithName(APP, APP_CUSTOM)) {
        applied = APP_CUSTOM;
    }

    if (applied == nullptr) {
        const char *tried = pcMode ? APP_CUSTOM : APP_NAME " or " APP_CUSTOM;
        std::cerr << "Error: SetSeccompPolicyWithName failed for filter: " << tried << std::endl;
        SANDBOX_LOGE("SetSeccompPolicyWithName failed for filter: %{public}s", tried);
        return SANDBOX_ERR_SET_SECCOMP_FAILED;
    }

    SANDBOX_LOGD("APP-level seccomp policy set: %{public}s (pcMode=%{public}d)",
        applied, static_cast<int>(pcMode));
    return SANDBOX_SUCCESS;
}
#endif

int SandboxManager::InstallCustomSeccompFilter()
{
    struct sock_fprog prog;
    int buildRet = BuildSeccompFilter(prog);
    if (buildRet != SANDBOX_SUCCESS) {
        return buildRet;
    }
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) < 0) {
        std::cerr << "Error: PR_SET_SECCOMP failed: " << strerror(errno) << std::endl;
        SANDBOX_LOGE("PR_SET_SECCOMP failed: %{public}s", strerror(errno));
        return SANDBOX_ERR_SET_SECCOMP_FAILED;
    }
    SANDBOX_LOGD("Custom seccomp filter installed (allow list + blocked syscalls)");
    return SANDBOX_SUCCESS;
}

int SandboxManager::SetSeccomp()
{
    // Apply seccomp filters in the correct order:
    // 1. PR_SET_NO_NEW_PRIVS (required before any seccomp filter)
    // 2. Custom seccomp filter (blocked syscalls: setpgid/setsid, optional whitelist)
    // 3. SetSeccompPolicyWithName (APP-level filter, if WITH_SECCOMP defined)
    //
    // The custom filter MUST be installed BEFORE SetSeccompPolicyWithName,
    // because the APP-level filter (SetSeccompPolicyWithName) is a strict
    // whitelist that does NOT allow prctl. If the APP filter is installed
    // first, the subsequent prctl(PR_SET_SECCOMP, ...) for the custom filter
    // would be blocked, causing SIGSYS (signal 31).
    //
    // The custom filter explicitly allows prctl (see BuildSeccompFilter),
    // so SetSeccompPolicyWithName's internal prctl(PR_SET_SECCOMP, ...)
    // will pass through the custom filter successfully.
    int ret = SetNoNewPrivs();
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }
    ret = InstallCustomSeccompFilter();
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }
#ifdef WITH_SECCOMP
    ret = SetAppSeccompPolicy();
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }
#endif
    return SANDBOX_SUCCESS;
}

int SandboxManager::DropCapabilities()
{
    // Attempt to set SECBIT_NO_SETUID_FIXUP to prevent setuid/setgid bits
    // on executables from affecting the process's capability sets after execve.
    // This requires CAP_SETPCAP. If unavailable (e.g., after setresuid without
    // SECBIT_KEEP_CAPS), log a warning and continue.
    //
    // Note: SECBIT_KEEP_CAPS was already attempted in SetUidGid() (Step 14).
    // If it succeeded, effective capabilities were preserved across setresuid.
    // If it failed, effective capabilities were cleared, but permitted and
    // inheritable sets remain and will be zeroed by capset() below.
#ifdef __LINUX__
    if (prctl(PR_SET_SECUREBITS,
              SECBIT_KEEP_CAPS | SECBIT_NO_SETUID_FIXUP |
              SECBIT_KEEP_CAPS_LOCKED | SECBIT_NO_SETUID_FIXUP_LOCKED,
              0, 0, 0) < 0) {
        std::cerr << "Error: PR_SET_SECUREBITS failed: " << strerror(errno) << std::endl;
        SANDBOX_LOGE("PR_SET_SECUREBITS failed: %{public}s", strerror(errno));
        return SANDBOX_ERR_SET_PRCTL_FAILED;
    }
#endif

    struct __user_cap_header_struct capHeader;
    capHeader.version = _LINUX_CAPABILITY_VERSION_3;
    capHeader.pid = 0;
    struct __user_cap_data_struct caps[CAP_NUM];

    caps[0].effective = 0;
    caps[0].permitted = 0;
    caps[0].inheritable = 0;
    caps[1].effective = 0;
    caps[1].permitted = 0;
    caps[1].inheritable = 0;

    if (capset(&capHeader, caps) != 0) {
        std::cerr << "Error: capset failed: " << strerror(errno) << std::endl;
        SANDBOX_LOGE("capset failed: %{public}s", strerror(errno));
        return SANDBOX_ERR_SET_CAP_FAILED;
    }

    SANDBOX_LOGD("All capabilities dropped via capset");
    return SANDBOX_SUCCESS;
}

bool SandboxManager::NeedsStartGate() const
{
#ifdef CONFIG_SHELL_SANDBOX
    // Only a shell sandbox is ever watched, so only a shell sandbox has anything
    // to wait for. Keep this in step with the first check in RunMonitorForChild.
    return config_.type == "shell";
#else
    return false;
#endif
}

/*
 * A socketpair rather than a pipe, for one reason: MSG_NOSIGNAL. If the child is
 * gone by the time the parent releases the gate, a pipe write raises SIGPIPE and
 * takes the parent down with it, losing the child's exit status; a socket write
 * just returns EPIPE. The close-means-EOF half of the handshake works the same
 * on both.
 */
int SandboxManager::CreateStartGate()
{
    int fds[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds) < 0) {
        std::cerr << "Error: start gate socketpair failed: " << strerror(errno) << std::endl;
        SANDBOX_LOGE("ForkAfterUnshare: start gate socketpair failed: %{public}s", strerror(errno));
        return SANDBOX_ERR_GENERIC;
    }
    // Claimed at the one place the pair is opened. Both ends cross the fork, and
    // the tag is per process and per fd number, so the parent and the child each
    // close their own copy under this same code without interfering.
    startGateReadFd_ = fds[0];
    SANDBOX_FDSAN_MARK(startGateReadFd_, SANDBOX_FDSAN_SITE_START_GATE_READ);
    startGateWriteFd_ = fds[1];
    SANDBOX_FDSAN_MARK(startGateWriteFd_, SANDBOX_FDSAN_SITE_START_GATE_WRITE);
    return SANDBOX_SUCCESS;
}

void SandboxManager::ReleaseStartGate()
{
    if (startGateWriteFd_ < 0) {
        return;
    }
    const char token = 1;
    ssize_t written;
    do {
        written = send(startGateWriteFd_, &token, sizeof(token), MSG_NOSIGNAL);
    } while (written < 0 && errno == EINTR);
    if (written != static_cast<ssize_t>(sizeof(token))) {
        // The child then reads EOF from the close below and exits, which is the
        // same answer a failed monitor gets. Nothing is left running unwatched.
        SANDBOX_LOGE("ForkAfterUnshare: could not release the start gate: %{public}s", strerror(errno));
    }
    SANDBOX_FDSAN_CLOSE(startGateWriteFd_, SANDBOX_FDSAN_SITE_START_GATE_WRITE);
    startGateWriteFd_ = -1;
}

void SandboxManager::CloseStartGate()
{
    if (startGateWriteFd_ < 0) {
        return;
    }
    SANDBOX_FDSAN_CLOSE(startGateWriteFd_, SANDBOX_FDSAN_SITE_START_GATE_WRITE);
    startGateWriteFd_ = -1;
}

void SandboxManager::WaitForStartGate()
{
    char token = 0;
    ssize_t got;
    do {
        got = read(startGateReadFd_, &token, sizeof(token));
    } while (got < 0 && errno == EINTR);

    // Child side of the fork, closing its own copy of what CreateStartGate
    // claimed: the tag is per process, so this is the same code the parent uses.
    SANDBOX_FDSAN_CLOSE(startGateReadFd_, SANDBOX_FDSAN_SITE_START_GATE_READ);
    startGateReadFd_ = -1;

    if (got == static_cast<ssize_t>(sizeof(token))) {
        return;
    }

    if (got == 0) {
        SANDBOX_LOGE("ForkAfterUnshare: child pid=%{public}d not released, the monitor could not "
                     "start; refusing to run the command unwatched", getpid());
    } else {
        SANDBOX_LOGE("ForkAfterUnshare: child pid=%{public}d start gate read failed: %{public}s",
                     getpid(), strerror(errno));
    }
    // Straight out: the late steps and the exec must not happen, and Cleanup is
    // the parent's job.
    _exit(EXIT_MONITOR_UNAVAILABLE);
}

static int WaitForChildExit(pid_t childPid)
{
    int status = 0;
    pid_t waitRet;
    do {
        waitRet = waitpid(childPid, &status, 0);
    } while (waitRet < 0 && errno == EINTR);

    if (waitRet < 0) {
        SANDBOX_LOGE("waitpid failed for child pid=%{public}d: %{public}s", childPid, strerror(errno));
        return SANDBOX_ERR_CHILD_WAIT_FAILED;
    }
    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    if (WIFSIGNALED(status)) {
        return SIGNAL_EXIT_BASE + WTERMSIG(status);
    }
    SANDBOX_LOGE("Unexpected child state for pid=%{public}d", childPid);
    return SANDBOX_ERR_CHILD_WAIT_FAILED;
}

#ifdef CONFIG_SHELL_SANDBOX
int SandboxManager::RunMonitorForChild(pid_t pid)
{
    if (config_.type != "shell") {
        // NeedsStartGate() said so too, so there is no gate holding the child.
        return -1;
    }

    SANDBOX_LOGI("ForkAfterUnshare: parent pid=%{public}d starting monitor for child pid=%{public}d",
        getpid(), pid);

    // Ownership of both fds moves to the monitor here; the members are cleared
    // so that nothing else can close them.
    MonitorConfig config = {
        .childPid = pid,
        .socketPath = monitorSocketPath_,
        .socketFd = monitorSocketFd_,
        .deviceFd = decFd_
    };
    monitorSocketFd_ = -1;
    decFd_ = -1;

    // Scoped so the destructor closes the fds: the caller ends in _exit().
    SandboxMonitor monitor(std::move(config));

    int ret = monitor.Init();
    if (ret != SANDBOX_SUCCESS) {
        /*
         * Fail closed. The gate is dropped rather than released, so the child
         * exits at it without running the command. Falling back to waitpid here
         * would leave a sandbox that believes it is watched and is not: the
         * kernel still enforces deny and allow, but every ASK would hang on a
         * reply nobody is left to send.
         */
        SANDBOX_LOGE("SandboxMonitor could not start, ret=%{public}d; the sandboxed command "
            "will not be run", ret);
        CloseStartGate();
        return ret;
    }

    // Watching is in place; the command may start.
    ReleaseStartGate();

    ret = monitor.Run();
    if (ret < 0) {
        SANDBOX_LOGW("SandboxMonitor stopped, fall back to waitpid, ret=%{public}d", ret);
    }
    return ret;
}
#else
int SandboxManager::RunMonitorForChild(pid_t)
{
    // Off PC nothing is ever watched, and NeedsStartGate() builds no gate.
    return -1;
}
#endif // CONFIG_SHELL_SANDBOX

/*
 * Everything the parent does after the fork, and the code it should leave with.
 *
 * Split from ParentAfterFork so the waiting and the fd handover can be tested at
 * all: its caller ends in _exit, which no unit test survives - and which also
 * discards coverage counters, so anything left inside it stays invisible to the
 * gate even when a test does drive it through a fork.
 */
int SandboxManager::ParentAfterForkExitCode(pid_t pid)
{
    // The child owns the read end from here on.
    if (startGateReadFd_ >= 0) {
        SANDBOX_FDSAN_CLOSE(startGateReadFd_, SANDBOX_FDSAN_SITE_START_GATE_READ);
        startGateReadFd_ = -1;
    }

    int exitCode = RunMonitorForChild(pid);

    /*
     * Every path above already decided the child's fate; this only covers one
     * that forgot to, and it decides the safe way. It has to come before the
     * wait: a gate nobody ever opens would otherwise deadlock the two of us.
     */
    CloseStartGate();

    if (exitCode < 0) {
        SANDBOX_LOGI("ForkAfterUnshare: parent pid=%{public}d waiting for child pid=%{public}d",
            getpid(), pid);
        exitCode = WaitForChildExit(pid);
    }

    // No-op when the monitor took ownership; it closed the fd on the way out.
    if (decFd_ >= 0) {
        SANDBOX_FDSAN_CLOSE(decFd_, SANDBOX_FDSAN_SITE_DEC_PREFORK);
        decFd_ = -1;
    }

    Cleanup();
    return exitCode;
}

void SandboxManager::ParentAfterFork(pid_t pid)
{
    _exit(ParentAfterForkExitCode(pid));
}

int SandboxManager::ChildAfterFork()
{
    /*
     * First, and before the read below: while the child holds a write end of
     * its own, the pipe still has a writer, and dropping the parent's end would
     * never surface as EOF. The child would wait on itself.
     */
    if (startGateWriteFd_ >= 0) {
        SANDBOX_FDSAN_CLOSE(startGateWriteFd_, SANDBOX_FDSAN_SITE_START_GATE_WRITE);
        startGateWriteFd_ = -1;
    }

    if (monitorSocketFd_ >= 0) {
        SANDBOX_FDSAN_CLOSE(monitorSocketFd_, SANDBOX_FDSAN_SITE_MONITOR_SOCKET);
        SANDBOX_LOGI("ForkAfterUnshare: child pid=%{public}d closed inherited monitor socket fd=%{public}d",
                     getpid(), monitorSocketFd_);
        monitorSocketFd_ = -1;
    }

    if (decFd_ >= 0) {
        SANDBOX_FDSAN_CLOSE(decFd_, SANDBOX_FDSAN_SITE_DEC_PREFORK);
        SANDBOX_LOGI("ForkAfterUnshare: child pid=%{public}d closed inherited dec fd=%{public}d, "
                     "will reopen its own fd in DeliverExecuterInit", getpid(), decFd_);
        decFd_ = -1;
    }

    // Nothing below this line runs until the parent has a monitor. Asked the
    // same way the parent decided, so the two cannot disagree about whether
    // there is a gate to wait at.
    if (NeedsStartGate()) {
        WaitForStartGate();
    }

    SANDBOX_LOGI("ForkAfterUnshare: child pid=%{public}d continues sandbox setup", getpid());
    return SANDBOX_SUCCESS;
}

bool SandboxManager::NeedsForkAfterUnshare() const
{
    // Only cli can skip it, and only when the caller asked for no pid
    // namespace. Anything else forks, which is the more isolated answer.
    return config_.type != "cli" || (config_.nsFlags & CLONE_NEWPID) != 0;
}

int SandboxManager::ForkAfterUnshare()
{
    if (!NeedsForkAfterUnshare()) {
        // Execs in place, so the caller sees the program's own exit status
        // rather than one the parent mirrored back.
        SANDBOX_LOGD("ForkAfterUnshare: pid=%{public}d no pid namespace requested, running the "
                     "command in place", getpid());
        return SANDBOX_SUCCESS;
    }

    // Before the fork, so both sides inherit an end of it. A sandbox nobody is
    // going to watch gets none: there would be no one to open it.
    if (NeedsStartGate()) {
        int gateRet = CreateStartGate();
        if (gateRet != SANDBOX_SUCCESS) {
            return gateRet;
        }
    }

    pid_t pid = fork();
    if (pid < 0) {
        std::cerr << "Error: fork failed after unshare: " << strerror(errno) << std::endl;
        SANDBOX_LOGE("fork failed after unshare: %{public}s", strerror(errno));
        if (decFd_ >= 0) {
            SANDBOX_FDSAN_CLOSE(decFd_, SANDBOX_FDSAN_SITE_DEC_PREFORK);
            decFd_ = -1;
        }
        if (monitorSocketFd_ >= 0) {
            SANDBOX_FDSAN_CLOSE(monitorSocketFd_, SANDBOX_FDSAN_SITE_MONITOR_SOCKET);
            monitorSocketFd_ = -1;
        }
        CloseStartGate();
        if (startGateReadFd_ >= 0) {
            SANDBOX_FDSAN_CLOSE(startGateReadFd_, SANDBOX_FDSAN_SITE_START_GATE_READ);
            startGateReadFd_ = -1;
        }
        return SANDBOX_ERR_GENERIC;
    }

    if (pid > 0) {
        ParentAfterFork(pid);
    }

    return ChildAfterFork();
}

int SandboxManager::SetProcessGroup()
{
    // Create a new process group so that the caller can clean up all descendant
    // processes via the process group ID.
    // This MUST be called BEFORE SetSeccomp(), because seccomp blocks
    // setpgid/setsid to prevent descendant processes from escaping the group.
    if (setpgid(0, 0) < 0) {
        std::cerr << "Error: setpgid(0, 0) failed: " << strerror(errno) << std::endl;
        SANDBOX_LOGE("setpgid(0, 0) failed: %{public}s", strerror(errno));
        return SANDBOX_ERR_GENERIC;
    }

    SANDBOX_LOGD("Created process group: %{public}d", getpgid(0));
    return SANDBOX_SUCCESS;
}

int SandboxManager::PrepareWorkdir()
{
    if (config_.workdir.empty()) {
        SANDBOX_LOGD("No workdir configured, skip workdir switch");
        return SANDBOX_SUCCESS;
    }

    SANDBOX_LOGD("Preparing workdir: %{public}s", config_.workdir.c_str());
    if (!IsDirectoryExist(config_.workdir)) {
        std::cerr << "Error: workdir does not exist or is not directory: " <<
                  config_.workdir << std::endl;
        SANDBOX_LOGE("workdir does not exist or is not directory: %{public}s", config_.workdir.c_str());
        return SANDBOX_ERR_PATH_INVALID;
    }
    if (access(config_.workdir.c_str(), R_OK | W_OK) < 0) {
        std::cerr << "Error: workdir is not readable/writable: " << config_.workdir << std::endl;
        SANDBOX_LOGE("workdir is not readable/writable: %{public}s", config_.workdir.c_str());
        return SANDBOX_ERR_PATH_INVALID;
    }
    if (chdir(config_.workdir.c_str()) < 0) {
        std::cerr << "Error: chdir " << config_.workdir << " failed: " <<
                  strerror(errno) << std::endl;
        SANDBOX_LOGE("chdir %{public}s failed: %{public}s",
            config_.workdir.c_str(), strerror(errno));
        return SANDBOX_ERR_CHDIR_FAILED;
    }

    SANDBOX_LOGD("Switched workdir to %{public}s", config_.workdir.c_str());
    return SANDBOX_SUCCESS;
}

bool SandboxManager::IsAllowedInheritedOverrideOnlyEnvKey(const std::string &upperKey) const
{
    return ContainsEnvKey(templateConfig_.envPolicy.allowedInheritedOverrideOnlyKeys, upperKey);
}

bool SandboxManager::IsDangerousHostEnvVarName(const std::string &key) const
{
    std::string upperKey = ToUpperAscii(TrimEnvKey(key));
    if (upperKey.empty()) {
        return false;
    }
    if (ContainsEnvKey(templateConfig_.envPolicy.blockedEverywhereKeys, upperKey)) {
        return true;
    }
    return HasEnvPrefix(templateConfig_.envPolicy.blockedPrefixes, upperKey);
}

bool SandboxManager::IsDangerousHostInheritedEnvVarName(const std::string &key) const
{
    std::string upperKey = ToUpperAscii(TrimEnvKey(key));
    if (upperKey.empty()) {
        return false;
    }
    if (IsDangerousHostEnvVarName(upperKey)) {
        return true;
    }
    if (IsAllowedInheritedOverrideOnlyEnvKey(upperKey)) {
        return false;
    }
    return ContainsEnvKey(templateConfig_.envPolicy.blockedOverrideOnlyKeys, upperKey);
}

bool SandboxManager::IsDangerousHostEnvOverrideVarName(const std::string &key) const
{
    std::string upperKey = ToUpperAscii(TrimEnvKey(key));
    if (upperKey.empty()) {
        return false;
    }
    if (ContainsEnvKey(templateConfig_.envPolicy.blockedOverrideOnlyKeys, upperKey)) {
        return true;
    }
    return HasEnvPrefix(templateConfig_.envPolicy.blockedOverridePrefixes, upperKey);
}

static int ApplySanitizedEnv(const std::map<std::string, std::string> &sanitizedEnv)
{
    if (clearenv() != 0) {
        std::cerr << "Error: clearenv failed: " << strerror(errno) << std::endl;
        SANDBOX_LOGE("clearenv failed: %{public}s", strerror(errno));
        return SANDBOX_ERR_GENERIC;
    }
    for (const auto &item : sanitizedEnv) {
        if (setenv(item.first.c_str(), item.second.c_str(), 1) != 0) {
            std::cerr << "Error: setenv " << item.first << " failed: " <<
                      strerror(errno) << std::endl;
            SANDBOX_LOGE("setenv %{public}s failed: %{public}s",
                item.first.c_str(), strerror(errno));
            return SANDBOX_ERR_GENERIC;
        }
    }
    SANDBOX_LOGD("Applied sanitized environment successfully, count=%{public}zu", sanitizedEnv.size());
    return SANDBOX_SUCCESS;
}

void SandboxManager::SanitizeInheritedEnv(std::map<std::string, std::string> &sanitizedEnv,
                                          size_t &inheritedAccepted, size_t &inheritedRejected)
{
    for (char **env = environ; env != nullptr && *env != nullptr; env++) {
        std::string entry = *env;
        size_t sep = entry.find('=');
        if (sep == std::string::npos) {
            continue;
        }
        std::string key = TrimEnvKey(entry.substr(0, sep));
        if (key.empty()) {
            continue;
        }
        if (IsDangerousHostInheritedEnvVarName(key)) {
            inheritedRejected++;
            SANDBOX_LOGD("[DEBUG INFO] Env debug inherited rejected, key=%{public}s", key.c_str());
            continue;
        }
        sanitizedEnv[key] = entry.substr(sep + 1);
        inheritedAccepted++;
        SANDBOX_LOGD("[DEBUG INFO] Env debug inherited accepted, key=%{public}s, valueLen=%{public}zu",
            key.c_str(), entry.size() - sep - 1);
    }
}

void SandboxManager::SanitizeOverrideEnv(std::map<std::string, std::string> &sanitizedEnv,
                                         size_t &overrideAccepted, size_t &overrideRejectedBlocked,
                                         size_t &overrideRejectedInvalid)
{
    for (const auto& blockedKey : DELETE_ENV_VARS) {
        sanitizedEnv.erase(std::string(blockedKey));
    }

    for (const auto& [key, value] : PRESET_ENV_VARS) {
        if (key == "PATH") {
            auto currentPath = sanitizedEnv.find("PATH");
            std::string base = (currentPath != sanitizedEnv.end()) ? currentPath->second : "";
            sanitizedEnv["PATH"] = AppendEnvPathValue(base, std::string(value));
        } else {
            sanitizedEnv[std::string(key)] = std::string(value);
        }
    }
#ifdef CONFIG_SHELL_SANDBOX
    sanitizedEnv["USER"] = config_.currentUserId;
#endif

    for (const auto &item : config_.env) {
        std::string normalizedKey;
        if (!NormalizeHostOverrideEnvVarKey(item.first, normalizedKey)) {
            overrideRejectedInvalid++;
            SANDBOX_LOGD("[DEBUG INFO] Env debug override rejected invalid, rawKey=%{public}s", item.first.c_str());
            continue;
        }
        std::string upperKey = ToUpperAscii(normalizedKey);
        if (upperKey == "PATH") {
            auto currentPath = sanitizedEnv.find("PATH");
            bool hasCurrentPath = currentPath != sanitizedEnv.end();
            size_t currentPathLen = hasCurrentPath ? currentPath->second.size() : 0;
            std::string mergedPath = AppendEnvPathValue(item.second, hasCurrentPath ? currentPath->second : "");
            sanitizedEnv["PATH"] = mergedPath;
            overrideAccepted++;
            SANDBOX_LOGD("[DEBUG INFO] Env debug path append accepted, configuredLen=%{public}zu, "
                "currentExists=%{public}d, currentLen=%{public}zu, finalLen=%{public}zu",
                item.second.size(), hasCurrentPath ? 1 : 0, currentPathLen, mergedPath.size());
            continue;
        }
        if (IsDangerousHostEnvVarName(upperKey) || IsDangerousHostEnvOverrideVarName(upperKey)) {
            overrideRejectedBlocked++;
            SANDBOX_LOGD("[DEBUG INFO] Env debug override rejected blocked, key=%{public}s", normalizedKey.c_str());
            continue;
        }
        sanitizedEnv[normalizedKey] = item.second;
        overrideAccepted++;
        SANDBOX_LOGD("[DEBUG INFO] Env debug override accepted, key=%{public}s, valueLen=%{public}zu",
            normalizedKey.c_str(), item.second.size());
    }
}

int SandboxManager::ApplyEnvironment()
{
    SANDBOX_LOGD("[DEBUG INFO] Env debug apply begin, count=%{public}zu, uid=%{public}u, gid=%{public}u",
        config_.env.size(), config_.uid, config_.gid);

    std::map<std::string, std::string> sanitizedEnv;
    size_t inheritedAccepted = 0;
    size_t inheritedRejected = 0;
    SanitizeInheritedEnv(sanitizedEnv, inheritedAccepted, inheritedRejected);

    size_t overrideAccepted = 0;
    size_t overrideRejectedBlocked = 0;
    size_t overrideRejectedInvalid = 0;
    SanitizeOverrideEnv(sanitizedEnv, overrideAccepted, overrideRejectedBlocked, overrideRejectedInvalid);

    sanitizedEnv[CLAW_SANDBOX_ENV_KEY] = CLAW_SANDBOX_ENV_VALUE;

    SANDBOX_LOGD("[DEBUG INFO] Env debug sanitize summary, inheritedAccepted=%{public}zu, "
        "inheritedRejected=%{public}zu, overrideAccepted=%{public}zu, "
        "overrideRejectedBlocked=%{public}zu, overrideRejectedInvalid=%{public}zu, "
        "finalCount=%{public}zu",
        inheritedAccepted, inheritedRejected, overrideAccepted, overrideRejectedBlocked,
        overrideRejectedInvalid, sanitizedEnv.size());

    return ApplySanitizedEnv(sanitizedEnv);
}

#ifdef CONFIG_SHELL_SANDBOX
/*
 * Mark the sandbox root with SEC_SANDBOX_PATH_TYPE. The caller owns fd and
 * closes it on failure. Returns the ioctl result, or SANDBOX_ERR_SET_DEC_FAILED.
 */
static int MarkSandboxRootPath(int fd)
{
    MarkPathInfo pathInfo = {};
    pathInfo.path = "/";
    pathInfo.flags = SEC_SANDBOX_PATH_TYPE;
    pathInfo.recursive = MARK_ENABLE_RECURSIVE;
    int ret = ioctl(fd, ADD_PATH_MARK_CMD, &pathInfo);
    if (ret < 0) {
        std::cerr << "Error: ADD_PATH_MARK_CMD (sandbox) failed, errno=" << strerror(errno) << std::endl;
        SANDBOX_LOGE("SetSandboxPathMark: ADD_PATH_MARK_CMD (sandbox) failed, errno=%{public}s", strerror(errno));
        return SANDBOX_ERR_SET_DEC_FAILED;
    }
    SANDBOX_LOGD("SetSandboxPathMark: marked / dir with SEC_SANDBOX_PATH_TYPE");
    return ret;
}

/*
 * Mark the per-user UGC directory with SEC_UGC_PATH_TYPE. The caller owns fd.
 * Returns the ioctl result; a path that is not its own mount point is not an
 * error.
 */
static int MarkUgcPath(int fd)
{
    MarkPathInfo ugcInfo = {};
    ugcInfo.path = "/storage/Users/currentUser";
    ugcInfo.flags = SEC_UGC_PATH_TYPE;
    ugcInfo.recursive = 0;
    // Only a policy mount attached at this path makes it worth marking; a plain
    // directory with the same name would mark whatever else lives there.
    if (!SandboxManager::IsMountPoint(ugcInfo.path)) {
        SANDBOX_LOGD("SetSandboxPathMark: %{public}s is not a mount point, ugc mark skipped",
            ugcInfo.path);
        return SANDBOX_SUCCESS;
    }

    int ret = ioctl(fd, ADD_PATH_MARK_CMD, &ugcInfo);
    if (ret < 0) {
        std::cerr << "Error: ADD_PATH_MARK_CMD (ugc) failed, errno=" << strerror(errno) << std::endl;
        SANDBOX_LOGE("SetSandboxPathMark: ADD_PATH_MARK_CMD (ugc) failed, errno=%{public}s", strerror(errno));
        return SANDBOX_ERR_SET_DEC_FAILED;
    }
    SANDBOX_LOGD("SetSandboxPathMark: marked User dir with SEC_UGC_PATH_TYPE");
    return ret;
}

int SandboxManager::SetSandboxPathMark()
{
    if (config_.type != "shell") {
        return SANDBOX_SUCCESS;
    }

    if (!IsPermissionGranted("ohos.permission.CUSTOM_SANDBOX")) {
        SANDBOX_LOGD("SetSandboxPathMark: skip (CUSTOM_SANDBOX not granted)");
        return SANDBOX_SUCCESS;
    }

    int fd = open(DEC_DEVICE_PATH, O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        std::cerr << "SetSandboxPathMark: open " << DEC_DEVICE_PATH << " failed, errno="
            << strerror(errno) << std::endl;
        SANDBOX_LOGE("SetSandboxPathMark: open %{public}s failed, errno=%{public}s",
            DEC_DEVICE_PATH, strerror(errno));
        return SANDBOX_ERR_SET_DEC_FAILED;
    }

    SANDBOX_FDSAN_MARK(fd, SANDBOX_FDSAN_SITE_DEC_PATH_MARK);

    int ret = MarkSandboxRootPath(fd);
    if (ret < 0) {
        SANDBOX_FDSAN_CLOSE(fd, SANDBOX_FDSAN_SITE_DEC_PATH_MARK);
        return ret;
    }

    ret = MarkUgcPath(fd);

    SANDBOX_FDSAN_CLOSE(fd, SANDBOX_FDSAN_SITE_DEC_PATH_MARK);
    return ret;
}

int SandboxManager::SetEncapsProcFlag()
{
    if (config_.type != "shell") {
        return SANDBOX_SUCCESS;
    }

    if (!IsPermissionGranted("ohos.permission.CUSTOM_SANDBOX")) {
        SANDBOX_LOGD("SetEncapsProcFlag: skip (CUSTOM_SANDBOX not granted)");
        return SANDBOX_SUCCESS;
    }

    int fd = open(ENCAPS_DEVICE_PATH, O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        std::cerr << "SetEncapsProcFlag: open " << ENCAPS_DEVICE_PATH << " failed, ret="
            << strerror(errno) << std::endl;
        SANDBOX_LOGE("SetEncapsProcFlag: open %{public}s failed, errno=%{public}s",
            ENCAPS_DEVICE_PATH, strerror(errno));
        return SANDBOX_ERR_SET_ENCAPS_FAILED;
    }

    SANDBOX_FDSAN_MARK(fd, SANDBOX_FDSAN_SITE_ENCAPS);

    uint32_t procFlag = CUSTOM_SANDBOX_PROCESS_TYPE;
    int ret = ioctl(fd, SET_ENCAPS_PROC_FLAG_CMD, &procFlag);
    if (ret < 0) {
        std::cerr << "Error: SET_ENCAPS_PROC_FLAG_CMD failed, ret: " << strerror(errno) << std::endl;
        SANDBOX_LOGE("SetEncapsProcFlag: SET_ENCAPS_PROC_FLAG_CMD failed, ret: %{public}s", strerror(errno));
        ret = SANDBOX_ERR_SET_ENCAPS_FAILED;
    } else {
        SANDBOX_LOGD("SetEncapsProcFlag: success");
    }

    SANDBOX_FDSAN_CLOSE(fd, SANDBOX_FDSAN_SITE_ENCAPS);
    return ret;
}
#endif

/*
 * Open the executable and vet the fd, so the file that was checked is the file
 * that gets executed.
 *
 * Resolving the path twice - once to check the label, once by execvp - could
 * land on two different files, and execvp searches PATH where realpath does not.
 * One fd removes both the mismatch and the swap window. PATH is deliberately not
 * searched: an fd already names an inode.
 *
 * Returns a close-on-exec fd, or -1.
 */
int SandboxManager::OpenAllowedExecutable(const char *path)
{
    if (path == nullptr) {
        return -1;
    }

    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        std::cerr << "Error: cannot open '" << path << "': " << strerror(errno) <<
                     " (PATH is not searched, pass a full path)" << std::endl;
        SANDBOX_LOGE("Cannot open executable %{public}s: %{public}s", path, strerror(errno));
        return -1;
    }
    SANDBOX_FDSAN_MARK(fd, SANDBOX_FDSAN_SITE_EXEC_TARGET);

    char *con = nullptr;
    if (fgetfilecon(fd, &con) == -1) {
        std::cerr << "Error: fgetfilecon failed." << std::endl;
        SANDBOX_LOGE("fgetfilecon failed for %{public}s: %{public}s", path, strerror(errno));
        SANDBOX_FDSAN_CLOSE(fd, SANDBOX_FDSAN_SITE_EXEC_TARGET);
        return -1;
    }

    context_t ctx = context_new(con);
    if (ctx == nullptr) {
        freecon(con);
        SANDBOX_FDSAN_CLOSE(fd, SANDBOX_FDSAN_SITE_EXEC_TARGET);
        return -1;
    }

    // Only a match allows. An unlabelled file and a template that declares no
    // types both fail to match, which is the fail-closed answer for each.
    const std::vector<std::string> &allowed = templateConfig_.execSelinuxTypes;
    const char *type = context_type_get(ctx);
    bool isAllowed = type != nullptr &&
        std::find(allowed.begin(), allowed.end(), type) != allowed.end();
    if (!isAllowed) {
        const char *shown = (type != nullptr) ? type : "(none)";
        std::cerr << "Error: Sandbox Blocked: SELinux type '" << shown <<
                     "' is not allowed." << std::endl;
        SANDBOX_LOGE("Sandbox Blocked: SELinux type '%{public}s' is not allowed", shown);
    }

    context_free(ctx);
    freecon(con);

    if (!isAllowed) {
        SANDBOX_FDSAN_CLOSE(fd, SANDBOX_FDSAN_SITE_EXEC_TARGET);
        return -1;
    }

    return fd;
}

int SandboxManager::ExecuteCommand()
{
    // Build the argv array
    std::vector<char*> argv;
    for (auto& arg : cmdInfo_.argv) {
        argv.push_back(const_cast<char*>(arg.c_str()));
    }
    argv.push_back(nullptr);

    int execFd = OpenAllowedExecutable(argv[0]);
    if (execFd < 0) {
        return SANDBOX_ERR_CMD_INVALID;
    }

    // Execute the target command -- on success, the current process is replaced.
    // environ is what ApplyEnvironment left behind: clearenv plus setenv, so
    // nothing the caller did not ask for survives into the target.
    SANDBOX_LOGI("Executing command: %{public}s", argv[0]);
    fexecve(execFd, argv.data(), environ);

    // Only reached if exec fails
    int execErrno = errno;
    SANDBOX_FDSAN_CLOSE(execFd, SANDBOX_FDSAN_SITE_EXEC_TARGET);
    std::cerr << "Error: fexecve(" << argv[0] << ") failed: " << strerror(execErrno) << std::endl;
    SANDBOX_LOGE("fexecve(%{public}s) failed: %{public}s", argv[0], strerror(execErrno));
    return SANDBOX_ERR_CMD_INVALID;
}
} // namespace SANDBOX
} // namespace AccessControl
} // namespace OHOS
