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

#ifndef CLAW_SANDBOX_SANDBOX_MANAGER_H
#define CLAW_SANDBOX_SANDBOX_MANAGER_H

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>
#include <map>
#include <memory>
#include <set>
#include <utility>
#include <linux/filter.h>
#include "cJSON.h"
#include "sandbox_cmd_parser.h"
#include "sandbox_device_ioctl.h"
#include "sandbox_error.h"
#include "sandbox_resources.h"

namespace OHOS {
namespace AccessControl {
namespace SANDBOX {

// Offsets a sandbox user id (config_.uid / UID_BASE). Shared between the
// op-control delivery chain (sandbox_op_control_deliver.cpp) and the remaining
// DEC ioctl code in sandbox_manager.cpp; the ioctl vocabulary itself lives in
// sandbox_device_ioctl.h.
constexpr int UID_BASE = 200000;

// Where per-session sandbox roots and their liveness locks live.
constexpr const char *SANDBOX_BASE_DIR = "/mnt/sandbox/claw";

// Low 32-bit mask for extracting AccessTokenID from AccessTokenIDEx.
constexpr uint64_t TOKEN_ID_LOWMASK = 0xFFFFFFFF;

/**
 * @brief Sandbox manager, responsible for executing the 15-step sandbox creation workflow
 *
 * All methods return SANDBOX_SUCCESS (0) on success, or the corresponding error code on failure.
 */
class SandboxManager {
public:
    SandboxManager();
    ~SandboxManager();

    /**
     * @brief Initialize the sandbox manager
     * @param config Sandbox configuration
     * @param cmdInfo Command info
     * @return SANDBOX_SUCCESS on successful initialization
     */
    int Initialize(const SandboxConfig config, const CmdInfo &cmdInfo);

    /**
     * @brief Execute the sandbox workflow
     * @return SANDBOX_SUCCESS on success (current process replaced by execvp),
     *         error code on failure (e.g. SANDBOX_ERR_NS_FAILED, SANDBOX_ERR_MOUNT_FAILED, etc.)
     */
    int Execute();

private:
    // Template configuration items (defined before use)
    struct MountEntry {
        std::string source;
        std::string target;
        std::vector<std::string> mountFlags;  // e.g. ["bind", "rec", "rdonly", "slave"]
        bool checkExists = false;
    };

    struct SymLinkEntry {
        std::string source;
        std::string target;
    };

    // Per-permission configuration
    struct PermissionConfig {
        bool sandboxSwitch = false;              // sandbox-switch: "ON"/"OFF"
        std::vector<int> gids;                   // gids array
        std::vector<std::string> decPaths;       // decryption paths (dec-paths)
    };

    struct EnvPolicy {
        std::vector<std::string> blockedEverywhereKeys;
        std::vector<std::string> blockedOverrideOnlyKeys;
        std::vector<std::string> allowedInheritedOverrideOnlyKeys;
        std::vector<std::string> blockedPrefixes;
        std::vector<std::string> blockedOverridePrefixes;
    };

    struct TemplateConfig {
        std::vector<std::string> execSelinuxTypes;
        std::vector<MountEntry> systemMounts;
        std::vector<SymLinkEntry> symLinks;
        std::vector<MountEntry> appMounts;
        std::vector<std::string> seccompAllowList;
        EnvPolicy envPolicy;
        std::map<std::string, PermissionConfig> permissions;  // permission name -> config
    };

    // Where a plan entry came from: the template's system or app list, or policy.
    enum class MountOrigin : uint8_t {
        SYSTEM = 0,
        APP = 1,
        POLICY = 2,
    };

    /*
     * One entry of the mount plan. Template and policy binds share the list so
     * invalid entries fail before anything is created; symbol links come after,
     * when their sources exist in the view. target is an absolute path in the
     * sandbox view; a "/" target binds onto the root itself and sorts first.
     */
    struct MountOp {
        MountOrigin origin = MountOrigin::SYSTEM;
        // Host source path.
        std::string source;
        // Absolute path in the sandbox view, resolved under the sandbox root.
        // "/" addresses the sandbox root itself.
        std::string target;
        // Template bind flags, validated before execution. Empty for policy.
        std::vector<std::string> mountFlags;
        SandboxConfig::PolicyMountMode mode = SandboxConfig::PolicyMountMode::NONE;
        // A missing source is skipped instead of failing the launch.
        bool checkExists = false;
        // Stable order within one source list.
        size_t seq = 0;
    };

    // Expose individual steps for testing (not intended for public use)
    int ExecuteEarlySteps();
    int ExecuteMountSteps();
    int ExecuteLateSteps();

    // 15-step workflow (all return int error codes)
    int ValidateConfig();
    int ValidateBasicParams();
    int ValidateTokenType();
    int LoadTemplate();
    int GenerateTokenId();
    int EnterCallerSandbox();
    /*
     * Build and validate the whole plan before any session root touches disk;
     * execution is one ordered pass over it after MountNewRoot.
     */
    int PrepareMountPlan();
    /*
     * Name first, root second: PrepareSandboxName validates an explicit id
     * before anything touches disk; a missing one is drawn in CreateSessionRoot,
     * under the sweep-then-lock protocol described in sandbox_mount.cpp.
     */
    int PrepareSandboxName();
    int CreateSessionRoot();
    /*
     * Join the cgroups before the fork (memberships are inherited) and before
     * the namespaces and mount work, so that cost counts against the limits;
     * pivot_root later hides cgroupfs. An unapplied limit fails the launch.
     */
    int ApplyResourceCgroup();
    int UnshareNamespaces();
    int MountNewRoot();
    // Debug dump of the plan, kept out of the execution path.
    void DumpMountPlan() const;
    int ExecuteMountPlan();
    /*
     * Create the template symbol links after every bind. The links are not part
     * of the plan and are validated here, because a link source is only present
     * in the view once the mounts it lives behind have been attached.
     */
    int CreateTemplateSymlinks();
    int PivotRoot();
#ifdef CONFIG_SHELL_SANDBOX
    void CollectDenyPaths(DecPolicyInfo& decPolicyInfo);
    bool FillPolicyMetadata(DecPolicyInfo& decPolicyInfo);
    int SendDecPolicyIoctl(const DecPolicyInfo& decPolicyInfo);
    int DispatchDecBatches(const std::vector<std::string>& decPaths, uint64_t tokenId, uint64_t timestamp);
    int ApplyDecPolicies();
    int PreDecDenyPaths();
#endif
    int ForkAfterUnshare();
    // The two sides of ForkAfterUnshare. ParentAfterFork never returns; the code
    // it would leave with is ParentAfterForkExitCode's, which is where the work
    // actually happens and the only half a test can reach.
    int ParentAfterForkExitCode(pid_t pid);
    void ParentAfterFork(pid_t pid);
    int ChildAfterFork();

    /*
     * The start gate: a socketpair the child blocks on straight after the fork,
     * so that no sandboxed program begins running before the parent knows
     * whether it can watch it.
     *
     * ConnectMonitorSocket is the last step that can fail the launch before the
     * fork; everything that can still go wrong afterwards - SandboxMonitor::Init
     * - happens with a child already running. The gate closes that window
     * without a signal: the parent either releases it or drops it, and the child
     * sees a byte or an EOF.
     *
     * NeedsStartGate is the same condition RunMonitorForChild uses to decide
     * whether to build a monitor. Both sides of the fork ask it rather than
     * inspecting the fds, so they cannot disagree about whether a gate exists: a
     * cli sandbox has no monitor to wait for and is never held up by one.
     */
    bool NeedsStartGate() const;
    int CreateStartGate();
    // Parent, monitor ready: let the child through.
    void ReleaseStartGate();
    // Parent, monitor wanted but unavailable: drop the write end so the child's
    // read returns EOF. Also the no-op that covers an already released gate.
    void CloseStartGate();
    // Child, only when NeedsStartGate(): block until released, or
    // _exit(EXIT_MONITOR_UNAVAILABLE) on EOF.
    void WaitForStartGate();
    // Child exit code, or negative when this sandbox has no monitor or the
    // monitor never took over - both mean the caller falls back to waitpid.
    int RunMonitorForChild(pid_t pid);
#ifdef CONFIG_SHELL_SANDBOX
    int OpenDecDeviceBeforeFork();
#endif
    int MountProcFs();
    int SetAccessToken();
#ifdef CONFIG_SHELL_SANDBOX
    int SetParentHapTokenId(uint64_t tokenId);
#endif
    int SetAinfo();
    int SetXpmOwnerId();
#ifdef MCS_ENABLE
    int SetSelinuxMCS();
#endif
    int SetUidGid();
    int SetGroups();
    int SetProcessGroup();
    int SetSeccomp();
    int DropCapabilities();
    int PrepareWorkdir();
    int ApplyEnvironment();
#ifdef CONFIG_SHELL_SANDBOX
    int SetAppUidTo(uint32_t uid);
    int FetchToolCredentials();
    int SetToolCredentials();
    int DeliverDaemonSidePolicies();
    int DeliverExecuterInit();
    int SetEncapsProcFlag();
    int SetSandboxPathMark();
#endif
    // Open the executable and vet its SELinux type, returning the fd so that the
    // file checked is the file executed. Returns -1 when it must not run.
    int OpenAllowedExecutable(const char *path);
    int ParseExecSelinuxTypesJson(cJSON *root);
    int ExecuteCommand();

    // Helper methods
    // Where system, app and policy mounts are attached: the sandbox root
    // created by CreateSessionRoot, which is also the pivot_root target.
    const std::string &GetMountRootPath() const;
    int MountDir(const std::string &source, const std::string &target,
                 const std::vector<std::string> &mountFlags);
    int CreateDir(const std::string &path);
    void Cleanup();
    // Delete a sandbox root and everything under it; only paths inside the
    // sandbox base directory are accepted.
    int RemoveSandboxDirTree(const std::string &sandboxPath);
    bool IsOwnedSandboxRoot(const std::string &path);
    // Delete a session's root tree and then its lock: the lock only goes once the
    // tree is gone, so a pair that could not be removed stays sweepable. A tree
    // that is already gone counts as removed. Empty lockPath skips the lock.
    int RemoveSessionPair(const std::string &rootPath, const std::string &lockPath);
    int LoadJsonConfig(const std::string &jsonPath);

    // Mount plan helpers (sandbox_mount.cpp).
    int BuildMountPlan();
    int AppendTemplateBindOps(MountOrigin origin, const std::vector<MountEntry> &entries);
    void AppendPolicyBindOps();
    // Exact-target override: a policy mount replaces the template bind with the
    // same target, so only the policy op is executed. Nested targets are not
    // overrides; the sort orders them parent first.
    void ApplyPolicyOverrides(const std::set<std::string> &policyTargets);
    // Parents before children, so a policy bind above a template bind attaches
    // first. Same-depth targets are never ancestors, so seq alone breaks ties.
    static void SortMountPlan(std::vector<MountOp> &ops);
    // Host path the op mounts onto: the sandbox root for "/", otherwise the
    // root joined with the view target.
    std::string GetMountTargetPath(const MountOp &op) const;
    // Template and policy binds share one implementation: open the source,
    // prepare the target, bind, then apply the mode and propagation flags to
    // the mount just created.
    int ExecuteBindOp(const MountOp &op);
    // Steps of ExecuteBindOp.
    static unsigned long BindOpFlags(const MountOp &op, bool sourceIsDirectory);
    static int AttachBind(const MountOp &op, const std::string &mountTarget,
                          int srcFd, const std::string &procTargetPath,
                          unsigned long allFlags);
    static int AttachBindAtTarget(const MountOp &op, const std::string &root,
                                  const std::string &mountTarget, int srcFd,
                                  bool sourceIsDirectory, unsigned long allFlags);
    static int ApplyBindMode(const MountOp &op, const std::string &root,
                             const std::string &mountTarget, bool sourceIsDirectory,
                             unsigned long allFlags);
    static int ApplyBindPropagation(const std::string &mountTarget, unsigned long propFlags);
    int CreateSymlink(const SymLinkEntry &entry);
    // Steps of CreateSymlink: validate, decide whether to create, then write.
    static int ValidateSymLinkEntry(const SymLinkEntry &entry);
    static int CheckSymLinkPreconditions(const SymLinkEntry &entry,
                                         const std::string &linkPath,
                                         const std::string &viewSource, bool &proceed);
    static int CreateSymLinkNode(const SymLinkEntry &entry, const std::string &linkPath);
    int ValidateTemplateBindOps() const;
    int ValidatePolicyBindOps(std::set<std::string> &policyTargets) const;
public:
    std::vector<int> CollectGrantedPermissionGids() const;
    std::vector<std::string> CollectDecPolicyPaths() const;
    int CollectPermissionDecPaths(const PermissionConfig &config, std::vector<std::string> &decPaths) const;
    bool IsPermissionGranted(const std::string &permissionName) const;
    int SetDecPolicyBatch(int fd, const std::vector<std::string> &paths,
                          uint64_t tokenId, uint64_t timestamp, size_t start, size_t count);

    // LoadJsonConfig sub-helpers (each under 50 lines)
    int ParseSystemMountsJson(cJSON *root);
    int ParseSymLinkJson(cJSON *root);
    int ParseAppMountsJson(cJSON *root);
    int ParseEnvPolicyJson(cJSON *root);
    int ParseSeccompJson(cJSON *root);
    int ParsePermissionJson(cJSON *root);
    int ParsePermissionSectionJson(cJSON *perm);
    int ParsePermissionObjectJson(cJSON *perm);
    int ParsePermissionArrayJson(cJSON *perm);
    void ParsePermissionSwitch(cJSON *obj, PermissionConfig &pc);
    void ParsePermissionSwitch(cJSON *obj, PermissionConfig &pc, bool defaultSwitch);
    void ParsePermissionGids(cJSON *obj, PermissionConfig &pc);
    void ParsePermissionDecPaths(cJSON *obj, PermissionConfig &pc);
    int LoadDefaultConfig();
    static void ParseMountEntry(cJSON *entry, MountEntry &me);
    static void ParseSymLinkEntry(cJSON *entry, SymLinkEntry &me);

    // ParsePermissionJson sub-helpers (extracted to reduce nesting depth)
    int ParseSinglePermissionItem(cJSON *permItem);
    int ParseSinglePermissionArrayItem(cJSON *permItem);
    int ParseSinglePermissionConfig(cJSON *obj, const std::string &permName);
    int ParseSinglePermissionConfig(cJSON *obj, const std::string &permName, bool defaultSwitch);

    // Environment policy helpers
    bool IsAllowedInheritedOverrideOnlyEnvKey(const std::string &upperKey) const;
    bool IsDangerousHostEnvVarName(const std::string &key) const;
    bool IsDangerousHostInheritedEnvVarName(const std::string &key) const;
    bool IsDangerousHostEnvOverrideVarName(const std::string &key) const;

    // ApplyEnvironment sub-helpers
    void SanitizeInheritedEnv(std::map<std::string, std::string> &sanitizedEnv,
                              size_t &inheritedAccepted, size_t &inheritedRejected);
    void SanitizeOverrideEnv(std::map<std::string, std::string> &sanitizedEnv,
                             size_t &overrideAccepted, size_t &overrideRejectedBlocked,
                             size_t &overrideRejectedInvalid);

    // Seccomp sub-helpers
    int BuildSeccompFilter(struct sock_fprog &prog);
    int InstallCustomSeccompFilter();

    // CreateSessionRoot sub-helpers
    // Open <name>.lock and take the session's write lock into sessionLockFd_.
    // The same lock covers the create-time check and the steady state, so the
    // name has one owner from before mkdir until the process exits.
    // lockFileExisted says whether the file predates this launch, which makes a
    // leftover root safe to reclaim. A lock that cannot be taken fails the
    // launch: every root this manager creates is tracked by a lock.
    int AcquireSessionLock(const std::string &name, bool &lockFileExisted);
    // Reclaim a root left by a dead session. On false the lock stays paired
    // with the surviving root (an old lock is kept, one this launch created is
    // dropped) and reason says why it was kept.
    bool ReclaimStaleSessionRoot(const std::string &name, const std::string &sandboxPath,
                                 const std::string &lockPath, bool lockFileExisted,
                                 const char *&reason);
    // Outcome of resolving a root that already exists under a locked name.
    enum class StaleRootAction {
        RECLAIMED,  // the old root is gone; the launch may use the name
        RETRY,      // live leftover; only a generated name draws another
        FAIL        // explicit name: report SANDBOX_ERR_PATH_EXISTS
    };
    // Resolve an existing root for a name whose write lock this launch holds.
    StaleRootAction HandleExistingSessionRoot(const std::string &name, const std::string &sandboxPath,
                                              const std::string &lockPath, bool lockFileExisted,
                                              bool explicitName);
    // mkdir the root; the session lock taken by AcquireSessionLock is kept for
    // the whole session. On failure the lock is dropped together with the
    // failed root.
    int EstablishSessionRoot(const std::string &name, const std::string &sandboxPath,
                             const std::string &lockPath);
    // Remove session cgroups whose root is already gone, then roots whose lock
    // nobody holds (each with its cgroup). Runs before this launch takes a
    // name, so it never has to exclude a session of its own.
    void SweepStaleSessions();
    // Remove a dead session's root and lock while probeFd keeps the name taken.
    // True when the session was removed.
    bool RetireDeadSession(const std::string &subPath, const std::string &lockPath, int &probeFd);
    // Lock file that goes with a sandbox name. Cleanup removes it together with
    // the root it protects; the session's own fd is only released on exit.
    std::string GetSessionLockPath(const std::string &name);
    // Remove the per-session cgroups recorded by ApplyResourceCgroup in both
    // hierarchies. A member cannot remove its own cgroup, so the manager moves
    // back to the hierarchy root first; empty parents are left to RemoveOrphans.
    void RemoveSessionCgroup();
    // Remove the cgroup leaf of one session. <user>/<bundle> is required: a
    // sandbox root is only visible in this launch's own mount view, so it can
    // only judge sessions of its own bundle. Returns false when a live process
    // still keeps that cgroup non-empty.
    bool RemoveStaleSessionCgroupAt(const std::string &userId, const std::string &bundleName,
                                    const std::string &name);

    /**
     * @brief Convert string mount flag array to unsigned long bitmask
     * @param mountFlags String array, e.g. ["bind", "rec", "rdonly", "slave"]
     * @return Combined mount flags bitmask
     */
    static unsigned long ConvertMountFlags(const std::vector<std::string> &mountFlags);

    /**
     * @brief Whether path is the mount point of its own mount, not just an
     *        ordinary directory. Read from /proc/self/mountinfo.
     */
    static bool IsMountPoint(const std::string &path);

    std::string NormalizeDecPath(const std::string &decPath) const;

    // Move the "SANDBOX_SOCKET_PATH" entry out of config_.env into monitorSocketPath_,
    int ExtractMonitorSocketPath();

#ifdef CONFIG_SHELL_SANDBOX
    // Connect to the app's monitor socket before the fork, so that a bad path or
    // a refused connection still fails the sandbox launch. A caller that passed
    // no path at all opted out and is not an error.
    int ConnectMonitorSocket();
    bool IsMonitorSocketPathAllowed() const;
#endif

    SandboxConfig config_;
    CmdInfo cmdInfo_;
    TemplateConfig templateConfig_;
    // Sandbox root: every bind attaches under it and pivot_root enters it.
    // Set by CreateSessionRoot; after a successful pivot it is "/".
    std::string newRootPath_;
    // Built and validated by PrepareMountPlan; consumed by ExecuteMountPlan.
    std::vector<MountOp> mountPlan_;
    std::vector<std::string> mountTargets_;
    std::vector<struct sock_filter> seccompFilter_;  // Persists filter data for PR_SET_SECCOMP
    // UDS path the calling app listens on, taken from the "SANDBOX_SOCKET_PATH" policy
    // env entry in Initialize. Empty when the caller supplied none, which leaves
    // SandboxMonitor unable to forward DEC events.
    std::string monitorSocketPath_;
    /*
     * Connected monitor socket, opened before the fork by ConnectMonitorSocket
     * and handed to SandboxMonitor in the parent. -1 when the caller passed no
     * path, and always -1 off PC where nothing ever connects.
     */
    int monitorSocketFd_ = -1;
    // Parent's daemon-initialized /dev/dec fd, opened with O_CLOEXEC by
    // DeliverDaemonSidePolicies and held across the fork. Ownership passes to
    // SandboxMonitor, which closes it; the monitor never reopens an
    // uninitialized fallback fd. The child closes its own inherited copy in
    // ForkAfterUnshare and reopens its own in DeliverExecuterInit.
    int decFd_ = -1;
    // Start gate ends: the child keeps the read end, the parent the write end,
    // and each closes the other's copy right after the fork. Both stay -1 for a
    // sandbox that NeedsStartGate() says needs none.
    int startGateReadFd_ = -1;
    int startGateWriteFd_ = -1;
    /*
     * Liveness lock on <name>.lock, not O_CLOEXEC and never closed while live:
     * the kernel drops the record lock when the holder exits. No RAII wrapper -
     * every close goes through SANDBOX_FDSAN_CLOSE and is followed by setting
     * this to -1, because a stale value here would close an unrelated
     * descriptor. -1 only between a failed reclaim and the end of that launch.
     */
    int sessionLockFd_ = -1;
    // Cgroup placement state (hierarchy roots and recorded session paths),
    // exposed so the unit tests can point the roots at temporary directories.
    SandboxResources resources_;
    // Session roots and their locks. Also overridable by the unit tests, which
    // must not touch real sessions.
    std::string sandboxBaseDir_ = SANDBOX_BASE_DIR;
    bool initialized_ = false;
    bool pivotRootDone_ = false;
#ifdef CONFIG_SHELL_SANDBOX
    // Tool credentials fetched from SAF. first is the environment variable
    // name, second is its value.
    std::vector<std::pair<std::string, std::string>> toolCredentials_;
#endif
};

} // namespace SANDBOX
} // namespace AccessControl
} // namespace OHOS

#endif // CLAW_SANDBOX_SANDBOX_MANAGER_H
