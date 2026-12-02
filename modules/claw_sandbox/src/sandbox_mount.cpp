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

/*
 * Sandbox mount namespace: enter the caller's namespace, create the sandbox
 * root, and build the view. The view is described once as a mount plan and
 * executed in one ordered pass; template symbol links come after the binds,
 * because their sources only exist once the view is attached.
 */

#include "sandbox_manager.h"
#include "sandbox_error.h"
#include "sandbox_log.h"
#include "sandbox_utils.h"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <climits>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <memory>
#include <random>
#include <set>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include <dirent.h>
#include <fcntl.h>
#include <grp.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "securec.h"
#include "accesstoken_kit.h"
#include "permission_list_state.h"
#include "access_token.h"
#include "ipc_skeleton.h"

namespace OHOS {
namespace AccessControl {
namespace SANDBOX {

// Read proc group
constexpr const char *READ_PROC_GROUP = "readproc";

// Maximum retry count for generating sandbox name
constexpr int MAX_TRY_CNT = 3;

// Sandbox directory mode
constexpr mode_t DIR_MODE = 0711;

// The random field of a generated name is six decimal digits.
constexpr uint32_t RANDOM_NAME_MODULUS = 1000000;

// Namespace path buffer size
constexpr size_t NS_PATH_BUF_SIZE = 256;

// /proc/<pid>/status read chunk size
constexpr size_t PROC_STATUS_READ_CHUNK = 1024;

/*
 * ============================== Mount plan ==============================
 *
 * Template and policy binds are collected into one plan, validated and sorted
 * before anything is created, then applied in one ordered pass.
 */

namespace {

constexpr mode_t BIND_TARGET_FILE_MODE = 0600;

constexpr unsigned long PROPAGATION_MASK = MS_SLAVE | MS_SHARED | MS_PRIVATE | MS_UNBINDABLE;

/*
 * A remount rewrites the whole flag set; dropping any of these widens access.
 * Atime flags are left out: a readonly mount never updates atime.
 */
constexpr unsigned long BIND_REMOUNT_KEEP_FLAGS = MS_NOSUID | MS_NODEV | MS_NOEXEC;

// Flag names accepted in templates and in mountinfo's option field.
const std::map<std::string, unsigned long> MOUNT_FLAGS_MAP = {
    {"rec", MS_REC}, {"MS_REC", MS_REC},
    {"bind", MS_BIND}, {"MS_BIND", MS_BIND},
    {"move", MS_MOVE}, {"MS_MOVE", MS_MOVE},
    {"slave", MS_SLAVE}, {"MS_SLAVE", MS_SLAVE},
    {"rdonly", MS_RDONLY}, {"MS_RDONLY", MS_RDONLY},
    {"ro", MS_RDONLY},
    {"shared", MS_SHARED}, {"MS_SHARED", MS_SHARED},
    {"unbindable", MS_UNBINDABLE}, {"MS_UNBINDABLE", MS_UNBINDABLE},
    {"remount", MS_REMOUNT}, {"MS_REMOUNT", MS_REMOUNT},
    {"nosuid", MS_NOSUID}, {"MS_NOSUID", MS_NOSUID},
    {"nodev", MS_NODEV}, {"MS_NODEV", MS_NODEV},
    {"noexec", MS_NOEXEC}, {"MS_NOEXEC", MS_NOEXEC},
    {"noatime", MS_NOATIME}, {"MS_NOATIME", MS_NOATIME},
    {"lazytime", MS_LAZYTIME}, {"MS_LAZYTIME", MS_LAZYTIME},
    {"private", MS_PRIVATE}, {"MS_PRIVATE", MS_PRIVATE},
};

struct MountInfoEntry {
    std::string mountPoint;
    unsigned long flags = 0;
};

bool HasOnlyKnownMountFlags(const std::vector<std::string> &mountFlags)
{
    for (const auto &flag : mountFlags) {
        if (MOUNT_FLAGS_MAP.find(flag) == MOUNT_FLAGS_MAP.end()) {
            return false;
        }
    }
    return true;
}

std::string NormalizeRootPath(const std::string &root)
{
    std::string result = root;
    while (result.size() > 1 && result.back() == '/') {
        result.pop_back();
    }
    return result;
}

/*
 * View paths are absolute, so joining is concatenation. The root is normalised
 * here to keep the output canonical; the view path is left alone because
 * rejecting a malformed one is validation's job.
 */
std::string JoinViewPath(const std::string &root, const std::string &viewPath)
{
    const std::string normalizedRoot = NormalizeRootPath(root);
    if (normalizedRoot == "/") {
        return viewPath;
    }
    return normalizedRoot + viewPath;
}

/*
 * The sixth mountinfo field lists per-mount options with the same names the
 * template parser accepts; superblock options after "-" are not remount's.
 */
unsigned long MountOptionsToFlags(const std::string &options)
{
    unsigned long flags = 0;
    std::istringstream iss(options);
    std::string option;
    while (std::getline(iss, option, ',')) {
        auto it = MOUNT_FLAGS_MAP.find(option);
        if (it != MOUNT_FLAGS_MAP.end()) {
            flags |= it->second;
        }
    }
    return flags;
}

int ReadMountInfo(std::vector<MountInfoEntry> &entries)
{
    std::ifstream mountInfo("/proc/self/mountinfo");
    if (!mountInfo.is_open()) {
        std::cerr << "Error: Failed to open /proc/self/mountinfo: " << strerror(errno) << std::endl;
        SANDBOX_LOGE("Failed to open /proc/self/mountinfo: %{public}s", strerror(errno));
        return SANDBOX_ERR_PATH_INVALID;
    }

    std::string line;
    while (std::getline(mountInfo, line)) {
        std::istringstream iss(line);
        std::string id;
        std::string parent;
        std::string majorMinor;
        std::string root;
        std::string mountPoint;
        std::string options;
        if (!(iss >> id >> parent >> majorMinor >> root >> mountPoint >> options)) {
            continue;
        }
        MountInfoEntry entry;
        entry.mountPoint = DecodeOctalEscapes(mountPoint);
        entry.flags = MountOptionsToFlags(options);
        entries.push_back(std::move(entry));
    }
    return SANDBOX_SUCCESS;
}

int GetMountFlags(const std::string &path, unsigned long &flags)
{
    std::vector<MountInfoEntry> entries;
    int ret = ReadMountInfo(entries);
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }

    size_t bestLen = 0;
    bool found = false;
    for (const auto &entry : entries) {
        if (IsPathUnder(path, entry.mountPoint) && entry.mountPoint.size() >= bestLen) {
            bestLen = entry.mountPoint.size();
            flags = entry.flags;
            found = true;
        }
    }

    if (!found) {
        std::cerr << "Error: Failed to find mount point for " << path << std::endl;
        SANDBOX_LOGE("Failed to find mount point for %{public}s", path.c_str());
        return SANDBOX_ERR_PATH_INVALID;
    }
    return SANDBOX_SUCCESS;
}

const char *PolicyMountModeName(SandboxConfig::PolicyMountMode mode)
{
    switch (mode) {
        case SandboxConfig::PolicyMountMode::RO:
            return "ro";
        case SandboxConfig::PolicyMountMode::NONE:
            return "none";
        default:
            return "unknown";
    }
}

int SplitBindTarget(const std::string &target, std::vector<std::string> &components)
{
    if (!IsCanonicalAbsolutePath(target) || target == "/") {
        std::cerr << "Error: Invalid bind mount target: " << target << std::endl;
        SANDBOX_LOGE("Invalid bind mount target: %{public}s", target.c_str());
        return SANDBOX_ERR_PATH_INVALID;
    }

    size_t start = 1;
    while (start < target.size()) {
        size_t end = target.find('/', start);
        if (end == std::string::npos) {
            end = target.size();
        }
        components.push_back(target.substr(start, end - start));
        start = end + 1;
    }
    if (components.empty()) {
        return SANDBOX_ERR_PATH_INVALID;
    }
    return SANDBOX_SUCCESS;
}

/*
 * Number of path components. "/" is the root and must sort before every other
 * target; counting the single slash it contains would put it on the same level
 * as "/data".
 */
size_t TargetDepth(const std::string &target)
{
    return target == "/" ? 0 :
        static_cast<size_t>(std::count(target.begin(), target.end(), '/'));
}

int OpenBindRoot(const std::string &root, int &rootFd)
{
    rootFd = open(root.c_str(), O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (rootFd < 0) {
        std::cerr << "Error: Failed to open sandbox root " << root << ": " << strerror(errno) << std::endl;
        SANDBOX_LOGE("Failed to open sandbox root %{public}s: %{public}s", root.c_str(), strerror(errno));
        return SANDBOX_ERR_PATH_INVALID;
    }
    SANDBOX_FDSAN_MARK(rootFd, SANDBOX_FDSAN_SITE_POLICY_TARGET);
    return SANDBOX_SUCCESS;
}

/*
 * Walk (and create) every component but the last, relative to the pinned
 * sandbox root. No component may be a symlink. On success dirFd is the parent
 * directory of the leaf, which is copied to leaf.
 */
int OpenBindParent(const std::string &root, const std::string &target, int &dirFd, std::string &leaf)
{
    std::vector<std::string> components;
    int ret = SplitBindTarget(target, components);
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }

    ret = OpenBindRoot(NormalizeRootPath(root), dirFd);
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }

    for (size_t i = 0; i + 1 < components.size(); ++i) {
        const std::string &component = components[i];
        int nextFd = openat(dirFd, component.c_str(),
                            O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (nextFd < 0 && errno == ENOENT) {
            if (mkdirat(dirFd, component.c_str(), DIR_MODE) < 0 && errno != EEXIST) {
                std::cerr << "Error: Failed to create bind mount parent " << component <<
                             ": " << strerror(errno) << std::endl;
                SANDBOX_LOGE("Failed to create bind mount parent %{public}s: %{public}s",
                    component.c_str(), strerror(errno));
                SANDBOX_FDSAN_CLOSE(dirFd, SANDBOX_FDSAN_SITE_POLICY_TARGET);
                return SANDBOX_ERR_PATH_CREATE_FAILED;
            }
            nextFd = openat(dirFd, component.c_str(),
                            O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        }
        if (nextFd < 0) {
            std::cerr << "Error: Bind mount target component " << component <<
                         " is not a real directory: " << strerror(errno) << std::endl;
            SANDBOX_LOGE("Bind mount target component %{public}s is not a real directory: %{public}s",
                component.c_str(), strerror(errno));
            SANDBOX_FDSAN_CLOSE(dirFd, SANDBOX_FDSAN_SITE_POLICY_TARGET);
            return SANDBOX_ERR_PATH_INVALID;
        }
        SANDBOX_FDSAN_MARK(nextFd, SANDBOX_FDSAN_SITE_POLICY_TARGET);
        SANDBOX_FDSAN_CLOSE(dirFd, SANDBOX_FDSAN_SITE_POLICY_TARGET);
        dirFd = nextFd;
    }

    leaf = components.back();
    return SANDBOX_SUCCESS;
}

int PrepareBindDirectoryTarget(int dirFd, const std::string &leaf, int &targetFd)
{
    targetFd = -1;
    if (mkdirat(dirFd, leaf.c_str(), DIR_MODE) < 0 && errno != EEXIST) {
        std::cerr << "Error: Failed to create bind mount directory " << leaf <<
                     ": " << strerror(errno) << std::endl;
        SANDBOX_LOGE("Failed to create bind mount directory %{public}s: %{public}s",
            leaf.c_str(), strerror(errno));
        return SANDBOX_ERR_PATH_CREATE_FAILED;
    }
    targetFd = openat(dirFd, leaf.c_str(),
                      O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (targetFd < 0) {
        std::cerr << "Error: Failed to open bind mount directory " << leaf <<
                     ": " << strerror(errno) << std::endl;
        SANDBOX_LOGE("Failed to open bind mount directory %{public}s: %{public}s",
            leaf.c_str(), strerror(errno));
        return SANDBOX_ERR_PATH_INVALID;
    }
    SANDBOX_FDSAN_MARK(targetFd, SANDBOX_FDSAN_SITE_POLICY_TARGET);
    return SANDBOX_SUCCESS;
}

/*
 * A non-directory target is mounted as-is. A symlink leaf is refused because
 * mount() would follow it and land elsewhere; a directory leaf is refused
 * because it does not match the source.
 */
int ValidateNonDirectoryBindTarget(int targetFd, const std::string &leaf)
{
    struct stat st;
    if (fstat(targetFd, &st) != 0) {
        std::cerr << "Error: Failed to stat bind mount target " << leaf <<
                     ": " << strerror(errno) << std::endl;
        SANDBOX_LOGE("Failed to stat bind mount target %{public}s: %{public}s",
            leaf.c_str(), strerror(errno));
        return SANDBOX_ERR_PATH_INVALID;
    }
    if (S_ISLNK(st.st_mode)) {
        std::cerr << "Error: Bind mount target " << leaf << " is a symlink" << std::endl;
        SANDBOX_LOGE("Bind mount target %{public}s is a symlink", leaf.c_str());
        return SANDBOX_ERR_PATH_INVALID;
    }
    if (S_ISDIR(st.st_mode)) {
        std::cerr << "Error: Bind mount target " << leaf <<
                     " is a directory but the source is not" << std::endl;
        SANDBOX_LOGE("Bind mount target %{public}s is a directory but the source is not",
            leaf.c_str());
        return SANDBOX_ERR_PATH_INVALID;
    }
    return SANDBOX_SUCCESS;
}

/*
 * Any non-directory inode can be bind mounted. A missing target is created as
 * a regular file for the mount to cover.
 */
int PrepareBindNonDirectoryTarget(int dirFd, const std::string &leaf, int &targetFd)
{
    targetFd = openat(dirFd, leaf.c_str(), O_PATH | O_NOFOLLOW | O_CLOEXEC);
    if (targetFd < 0 && errno == ENOENT) {
        int createFd = openat(dirFd, leaf.c_str(),
                              O_CREAT | O_WRONLY | O_CLOEXEC | O_NOFOLLOW,
                              BIND_TARGET_FILE_MODE);
        if (createFd < 0 && errno != EEXIST) {
            std::cerr << "Error: Failed to create bind mount file " << leaf <<
                         ": " << strerror(errno) << std::endl;
            SANDBOX_LOGE("Failed to create bind mount file %{public}s: %{public}s",
                leaf.c_str(), strerror(errno));
            return SANDBOX_ERR_PATH_CREATE_FAILED;
        }
        if (createFd >= 0) {
            SANDBOX_FDSAN_MARK(createFd, SANDBOX_FDSAN_SITE_POLICY_TARGET);
            SANDBOX_FDSAN_CLOSE(createFd, SANDBOX_FDSAN_SITE_POLICY_TARGET);
        }
        targetFd = openat(dirFd, leaf.c_str(), O_PATH | O_NOFOLLOW | O_CLOEXEC);
    }
    if (targetFd < 0) {
        std::cerr << "Error: Failed to open bind mount target " << leaf <<
                     ": " << strerror(errno) << std::endl;
        SANDBOX_LOGE("Failed to open bind mount target %{public}s: %{public}s",
            leaf.c_str(), strerror(errno));
        return SANDBOX_ERR_PATH_INVALID;
    }
    SANDBOX_FDSAN_MARK(targetFd, SANDBOX_FDSAN_SITE_POLICY_TARGET);

    int ret = ValidateNonDirectoryBindTarget(targetFd, leaf);
    if (ret != SANDBOX_SUCCESS) {
        SANDBOX_FDSAN_CLOSE(targetFd, SANDBOX_FDSAN_SITE_POLICY_TARGET);
        targetFd = -1;
        return ret;
    }
    return SANDBOX_SUCCESS;
}

/*
 * Create or validate one target without resolving a symlink: walk from a
 * pinned parent and return an O_PATH fd so mount() can target
 * /proc/self/fd/<leaf>. Reopen the target before remounting - the fd names the
 * mount that existed when it was opened, not the one just attached.
 */
int OpenBindTarget(const std::string &root, const std::string &target,
                   bool isDirectory, int &targetFd, std::string &procTargetPath)
{
    int dirFd = -1;
    std::string leaf;
    int ret = OpenBindParent(root, target, dirFd, leaf);
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }

    ret = isDirectory ? PrepareBindDirectoryTarget(dirFd, leaf, targetFd) :
                        PrepareBindNonDirectoryTarget(dirFd, leaf, targetFd);
    SANDBOX_FDSAN_CLOSE(dirFd, SANDBOX_FDSAN_SITE_POLICY_TARGET);
    if (ret != SANDBOX_SUCCESS) {
        std::cerr << "Error: Failed to prepare bind mount target " << target <<
                     ", ret=" << ret << std::endl;
        SANDBOX_LOGE("Failed to prepare bind mount target %{public}s, ret=%{public}d",
            target.c_str(), ret);
        return ret;
    }

    procTargetPath = "/proc/self/fd/" + std::to_string(targetFd);
    return SANDBOX_SUCCESS;
}

/*
 * A "/" target names the sandbox root itself rather than a path below it. The
 * root is created by CreateSessionRoot and is never walked component by component:
 * a bind aimed at "/" lands directly on it.
 */
int OpenMountTarget(const std::string &root, const std::string &target, bool isDirectory,
                    int &targetFd, std::string &procTargetPath)
{
    if (target != "/") {
        return OpenBindTarget(root, target, isDirectory, targetFd, procTargetPath);
    }
    if (!isDirectory) {
        std::cerr << "Error: Bind target / requires a directory source" << std::endl;
        SANDBOX_LOGE("Bind target / requires a directory source");
        return SANDBOX_ERR_PATH_INVALID;
    }
    targetFd = open(NormalizeRootPath(root).c_str(),
                    O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (targetFd < 0) {
        std::cerr << "Error: Failed to open sandbox root " << root <<
                     ": " << strerror(errno) << std::endl;
        SANDBOX_LOGE("Failed to open sandbox root %{public}s: %{public}s",
            root.c_str(), strerror(errno));
        return SANDBOX_ERR_PATH_INVALID;
    }
    SANDBOX_FDSAN_MARK(targetFd, SANDBOX_FDSAN_SITE_POLICY_TARGET);
    procTargetPath = "/proc/self/fd/" + std::to_string(targetFd);
    return SANDBOX_SUCCESS;
}

/*
 * Pin the source inode with O_PATH. Symlinks are followed, as mount() does;
 * every inode type is bindable and only directories are recursed into. A
 * failure only leaves a hilog line here; the caller knows whether a missing
 * source is benign (checkExists) or fatal and logs to the user accordingly.
 */
int OpenBindSource(const std::string &source, bool &isDirectory)
{
    int fd = open(source.c_str(), O_PATH | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    SANDBOX_FDSAN_MARK(fd, SANDBOX_FDSAN_SITE_MOUNT_SRC);

    struct stat st;
    if (fstat(fd, &st) != 0) {
        SANDBOX_LOGE("fstat failed for %{public}s: %{public}s", source.c_str(), strerror(errno));
        SANDBOX_FDSAN_CLOSE(fd, SANDBOX_FDSAN_SITE_MOUNT_SRC);
        return -1;
    }
    isDirectory = S_ISDIR(st.st_mode);
    return fd;
}

// Remount the bind just attached readonly, keeping nosuid/nodev/noexec.
int RemountBindReadOnly(const std::string &mountTarget,
                        const std::string &procTargetPath, bool isDirectory)
{
    unsigned long mountedFlags = 0;
    int ret = GetMountFlags(mountTarget, mountedFlags);
    if (ret == SANDBOX_SUCCESS) {
        unsigned long remountFlags = MS_BIND | MS_REMOUNT | MS_RDONLY |
            (isDirectory ? MS_REC : 0) | (mountedFlags & BIND_REMOUNT_KEEP_FLAGS);
        if (mount(nullptr, procTargetPath.c_str(), nullptr, remountFlags, nullptr) == 0) {
            SANDBOX_LOGD("Remounted bind path %{public}s as readonly", mountTarget.c_str());
            return SANDBOX_SUCCESS;
        }
        std::cerr << "Error: Failed to remount bind path " << mountTarget <<
                     " as readonly: " << strerror(errno) << std::endl;
        SANDBOX_LOGE("Failed to remount bind path %{public}s as readonly: %{public}s",
            mountTarget.c_str(), strerror(errno));
        ret = SANDBOX_ERR_MOUNT_FAILED;
    }
    umount2(mountTarget.c_str(), MNT_DETACH);
    return ret;
}

} // namespace

unsigned long SandboxManager::ConvertMountFlags(const std::vector<std::string> &mountFlags)
{
    unsigned long result = 0;
    for (const auto &flag : mountFlags) {
        auto it = MOUNT_FLAGS_MAP.find(flag);
        if (it != MOUNT_FLAGS_MAP.end()) {
            result |= it->second;
        } else {
            SANDBOX_LOGW("Unknown mount flag: %{public}s", flag.c_str());
        }
    }
    return result;
}

// A mount point entry is the only thing that separates an attached mount from
// an ordinary directory that happens to have the same name.
bool SandboxManager::IsMountPoint(const std::string &path)
{
    std::vector<MountInfoEntry> entries;
    if (ReadMountInfo(entries) != SANDBOX_SUCCESS) {
        return false;
    }
    for (const auto &entry : entries) {
        if (entry.mountPoint == path) {
            return true;
        }
    }
    return false;
}

int SandboxManager::PrepareMountPlan()
{
    int ret = BuildMountPlan();
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }
    ret = ValidateTemplateBindOps();
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }
    std::set<std::string> policyTargets;
    ret = ValidatePolicyBindOps(policyTargets);
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }
    ApplyPolicyOverrides(policyTargets);
    SortMountPlan(mountPlan_);

    SANDBOX_LOGD("Mount plan ready: binds=%{public}zu", mountPlan_.size());
    return SANDBOX_SUCCESS;
}

int SandboxManager::BuildMountPlan()
{
    mountPlan_.clear();

    int ret = AppendTemplateBindOps(MountOrigin::SYSTEM, templateConfig_.systemMounts);
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }
    ret = AppendTemplateBindOps(MountOrigin::APP, templateConfig_.appMounts);
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }
    AppendPolicyBindOps();
    return SANDBOX_SUCCESS;
}

int SandboxManager::AppendTemplateBindOps(MountOrigin origin,
                                          const std::vector<MountEntry> &entries)
{
    for (const auto &entry : entries) {
        if (origin == MountOrigin::SYSTEM &&
            entry.source == "/proc" && (config_.nsFlags & CLONE_NEWPID) != 0) {
            // Always mount procfs via mount -t proc, never bind-mount the
            // outer /proc: it would expose the full process list.
            SANDBOX_LOGD("Template bind %{public}s -> %{public}s skipped: "
                "PID namespace mounts procfs instead",
                entry.source.c_str(), entry.target.c_str());
            continue;
        }

        // Every remaining entry is collected; a "/" target is an ordinary op
        // that binds onto the sandbox root itself and sorts first.
        MountOp op;
        op.origin = origin;
        op.source = entry.source;
        op.target = entry.target;
        op.mountFlags = entry.mountFlags;
        // System entries have always been best-effort: a missing source is
        // absent from the view rather than fatal.
        op.checkExists = origin == MountOrigin::SYSTEM || entry.checkExists;
        op.seq = mountPlan_.size();
        mountPlan_.push_back(std::move(op));
    }
    return SANDBOX_SUCCESS;
}

void SandboxManager::AppendPolicyBindOps()
{
    for (const auto &policyMount : config_.policy.mounts) {
        if (policyMount.source == "/proc" ||
            policyMount.source.compare(0, sizeof("/proc/") - 1, "/proc/") == 0) {
            SANDBOX_LOGD("Policy mount %{public}s skipped: /proc is platform-provided",
                policyMount.source.c_str());
            continue;
        }
        MountOp op;
        op.origin = MountOrigin::POLICY;
        // A policy mount uses one path as both source and target.
        op.source = policyMount.source;
        op.target = policyMount.source;
        op.mode = policyMount.mode;
        op.seq = mountPlan_.size();
        mountPlan_.push_back(std::move(op));
    }
}

/*
 * A policy mount replaces a template bind at the same target - only one can be
 * the mount there. Ancestor or descendant targets are not overrides; the sort
 * orders them parent first.
 */
void SandboxManager::ApplyPolicyOverrides(const std::set<std::string> &policyTargets)
{
    if (policyTargets.empty()) {
        return;
    }

    auto removedBegin = std::remove_if(mountPlan_.begin(), mountPlan_.end(),
        [&policyTargets](const MountOp &op) {
            if (op.origin == MountOrigin::POLICY || policyTargets.count(op.target) == 0) {
                return false;
            }
            SANDBOX_LOGD("Policy mount %{public}s overrides template bind %{public}s",
                op.target.c_str(), op.source.c_str());
            return true;
        });
    mountPlan_.erase(removedBegin, mountPlan_.end());
}

int SandboxManager::ValidateTemplateBindOps() const
{
    for (const auto &op : mountPlan_) {
        if (op.origin == MountOrigin::POLICY) {
            continue;
        }
        if (!IsCanonicalAbsolutePath(op.target)) {
            std::cerr << "Error: Invalid template mount target: " << op.target << std::endl;
            SANDBOX_LOGE("Invalid template mount target: %{public}s", op.target.c_str());
            return SANDBOX_ERR_TEMPLATE_INVALID;
        }
        if (!IsCanonicalAbsolutePath(op.source)) {
            std::cerr << "Error: Invalid template mount source: " << op.source << std::endl;
            SANDBOX_LOGE("Invalid template mount source: %{public}s", op.source.c_str());
            return SANDBOX_ERR_TEMPLATE_INVALID;
        }
        if (!HasOnlyKnownMountFlags(op.mountFlags)) {
            std::cerr << "Error: Unknown mount flag in template entry " << op.target << std::endl;
            SANDBOX_LOGE("Unknown mount flag in template entry %{public}s", op.target.c_str());
            return SANDBOX_ERR_TEMPLATE_INVALID;
        }
        const unsigned long flags = ConvertMountFlags(op.mountFlags);
        if ((flags & MS_BIND) == 0 || (flags & (MS_MOVE | MS_REMOUNT)) != 0) {
            std::cerr << "Error: Template mount " << op.target <<
                         " must be a bind mount" << std::endl;
            SANDBOX_LOGE("Template mount %{public}s must be a bind mount", op.target.c_str());
            return SANDBOX_ERR_TEMPLATE_INVALID;
        }
    }
    return SANDBOX_SUCCESS;
}

/*
 * Policy targets are checked for their own legality only. Nesting either way
 * is fine because the sort mounts the parent first; exact targets are
 * overrides, not nesting. Symbol links are not compared - they are created
 * after the binds, and writing through a bind is accepted. policyTargets is
 * filled here so ApplyPolicyOverrides does not scan the plan again.
 */
int SandboxManager::ValidatePolicyBindOps(std::set<std::string> &policyTargets) const
{
    for (const auto &op : mountPlan_) {
        if (op.origin != MountOrigin::POLICY) {
            continue;
        }
        // "/" is legal: the policy source is also "/", so the bind carries the
        // whole filesystem to the sandbox root and the mode applies to that
        // mount.
        if (!IsCanonicalAbsolutePath(op.target)) {
            std::cerr << "Error: Invalid policy mount target: " << op.target << std::endl;
            SANDBOX_LOGE("Invalid policy mount target: %{public}s", op.target.c_str());
            return SANDBOX_ERR_PATH_INVALID;
        }
        if (!policyTargets.insert(op.target).second) {
            std::cerr << "Error: Duplicate policy mount target: " << op.target << std::endl;
            SANDBOX_LOGE("Duplicate policy mount target: %{public}s", op.target.c_str());
            return SANDBOX_ERR_CONFIG_INVALID;
        }
    }
    return SANDBOX_SUCCESS;
}

void SandboxManager::SortMountPlan(std::vector<MountOp> &ops)
{
    std::stable_sort(ops.begin(), ops.end(),
        [](const MountOp &lhs, const MountOp &rhs) {
            /*
             * Parents before children: a parent must attach first or it would
             * cover its children. Same-depth targets are never ancestors, so
             * seq just keeps the order deterministic.
             */
            const auto lhsDepth = TargetDepth(lhs.target);
            const auto rhsDepth = TargetDepth(rhs.target);
            if (lhsDepth != rhsDepth) {
                return lhsDepth < rhsDepth;
            }
            return lhs.seq < rhs.seq;
        });
}

std::string SandboxManager::GetMountTargetPath(const MountOp &op) const
{
    const std::string &root = GetMountRootPath();
    if (root.empty()) {
        return op.target;
    }
    // The root itself, not the root plus a trailing slash: mountinfo compares
    // the mount point by name, and cleanup unmounts by this path.
    if (op.target == "/") {
        return NormalizeRootPath(root);
    }
    return JoinViewPath(root, op.target);
}

void SandboxManager::DumpMountPlan() const
{
    SANDBOX_LOGD("Executing mount plan under %{public}s: %{public}zu bind(s)",
        GetMountRootPath().c_str(), mountPlan_.size());
    for (size_t i = 0; i < mountPlan_.size(); ++i) {
        const MountOp &op = mountPlan_[i];
        std::string flags;
        for (const auto &flag : op.mountFlags) {
            flags += flags.empty() ? "" : ",";
            flags += flag;
        }
        const char *originName = "unknown";
        switch (op.origin) {
            case MountOrigin::SYSTEM:
                originName = "system";
                break;
            case MountOrigin::APP:
                originName = "app";
                break;
            case MountOrigin::POLICY:
                originName = "policy";
                break;
            default:
                break;
        }
        SANDBOX_LOGD("Mount plan[%{public}zu]: %{public}s bind %{public}s -> %{public}s "
            "flags=[%{public}s] mode=%{public}s", i, originName,
            op.source.c_str(), op.target.c_str(), flags.c_str(), PolicyMountModeName(op.mode));
    }
}

int SandboxManager::ExecuteMountPlan()
{
    if (mountPlan_.empty()) {
        return SANDBOX_SUCCESS;
    }

    DumpMountPlan();

    for (const auto &op : mountPlan_) {
        int ret = ExecuteBindOp(op);
        if (ret != SANDBOX_SUCCESS) {
            std::cerr << "Error: Mount plan failed on " << op.source << " -> " << op.target <<
                         ", ret=" << ret << std::endl;
            SANDBOX_LOGE("Mount plan failed on %{public}s -> %{public}s, ret=%{public}d",
                op.source.c_str(), op.target.c_str(), ret);
            return ret;
        }
    }
    SANDBOX_LOGD("Mount plan executed: %{public}zu bind(s)", mountPlan_.size());
    return SANDBOX_SUCCESS;
}

/*
 * A policy bind always recurses into a directory source and carries no
 * template flags; a template bind keeps whatever the entry declared.
 */
unsigned long SandboxManager::BindOpFlags(const MountOp &op, bool sourceIsDirectory)
{
    if (op.origin == MountOrigin::POLICY) {
        return MS_BIND | (sourceIsDirectory ? MS_REC : 0);
    }
    return ConvertMountFlags(op.mountFlags);
}

/*
 * Attach the bind itself, naming both sides through their pinned fds so
 * neither can be swapped between validation and the mount.
 */
int SandboxManager::AttachBind(const MountOp &op, const std::string &mountTarget,
                               int srcFd, const std::string &procTargetPath,
                               unsigned long allFlags)
{
    const std::string procSourcePath = "/proc/self/fd/" + std::to_string(srcFd);
    if (mount(procSourcePath.c_str(), procTargetPath.c_str(), nullptr,
              allFlags & ~PROPAGATION_MASK, nullptr) < 0) {
        std::cerr << "Error: Failed to bind " << op.source << " -> " << mountTarget <<
                     ": " << strerror(errno) << std::endl;
        SANDBOX_LOGE("Failed to bind %{public}s -> %{public}s: %{public}s",
            op.source.c_str(), mountTarget.c_str(), strerror(errno));
        return SANDBOX_ERR_MOUNT_FAILED;
    }
    return SANDBOX_SUCCESS;
}

/*
 * Open the target and attach the bind there. The target fd is only good for
 * the mount call, so it is closed right after.
 */
int SandboxManager::AttachBindAtTarget(const MountOp &op, const std::string &root,
                                       const std::string &mountTarget, int srcFd,
                                       bool sourceIsDirectory, unsigned long allFlags)
{
    int targetFd = -1;
    std::string procTargetPath;
    int ret = OpenMountTarget(root, op.target, sourceIsDirectory, targetFd, procTargetPath);
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }
    ret = AttachBind(op, mountTarget, srcFd, procTargetPath, allFlags);
    SANDBOX_FDSAN_CLOSE(targetFd, SANDBOX_FDSAN_SITE_POLICY_TARGET);
    return ret;
}

/*
 * Force the bind readonly when the template's rdonly flag or a policy ro asks
 * for it. "rw" and "none" change nothing here: the bind already carries the
 * source's mode. The fd used for the bind names the mount that existed when it
 * was opened, so the target is opened again now that the bind is attached.
 */
int SandboxManager::ApplyBindMode(const MountOp &op, const std::string &root,
                                  const std::string &mountTarget, bool sourceIsDirectory,
                                  unsigned long allFlags)
{
    const bool templateWantsReadOnly = (allFlags & MS_RDONLY) != 0;
    const bool policyForcesReadOnly = op.origin == MountOrigin::POLICY &&
        op.mode == SandboxConfig::PolicyMountMode::RO;
    if (!templateWantsReadOnly && !policyForcesReadOnly) {
        return SANDBOX_SUCCESS;
    }

    int targetFd = -1;
    std::string procTargetPath;
    int ret = OpenMountTarget(root, op.target, sourceIsDirectory, targetFd, procTargetPath);
    if (ret != SANDBOX_SUCCESS) {
        umount2(mountTarget.c_str(), MNT_DETACH);
        return ret;
    }
    ret = RemountBindReadOnly(mountTarget, procTargetPath, sourceIsDirectory);
    SANDBOX_FDSAN_CLOSE(targetFd, SANDBOX_FDSAN_SITE_POLICY_TARGET);
    return ret;
}

int SandboxManager::ApplyBindPropagation(const std::string &mountTarget, unsigned long propFlags)
{
    if (propFlags == 0) {
        return SANDBOX_SUCCESS;
    }
    if (mount(nullptr, mountTarget.c_str(), nullptr, propFlags, nullptr) < 0) {
        std::cerr << "Error: Failed to set propagation on " << mountTarget <<
                     ": " << strerror(errno) << std::endl;
        SANDBOX_LOGE("Failed to set propagation on %{public}s: %{public}s",
            mountTarget.c_str(), strerror(errno));
        umount2(mountTarget.c_str(), MNT_DETACH);
        return SANDBOX_ERR_MOUNT_FAILED;
    }
    return SANDBOX_SUCCESS;
}

int SandboxManager::ExecuteBindOp(const MountOp &op)
{
    const std::string root = GetMountRootPath();
    if (root.empty()) {
        std::cerr << "Error: Refusing to bind " << op.target << " without a sandbox root" << std::endl;
        SANDBOX_LOGE("Refusing to bind %{public}s without a sandbox root", op.target.c_str());
        return SANDBOX_ERR_PATH_INVALID;
    }
    const std::string mountTarget = GetMountTargetPath(op);

    bool sourceIsDirectory = false;
    int srcFd = OpenBindSource(op.source, sourceIsDirectory);
    if (srcFd < 0) {
        if (op.checkExists && errno == ENOENT) {
            SANDBOX_LOGD("Bind source %{public}s is absent, skipping", op.source.c_str());
            return SANDBOX_SUCCESS;
        }
        std::cerr << "Error: Failed to open bind source " << op.source <<
                     ": " << strerror(errno) << std::endl;
        SANDBOX_LOGE("Failed to open bind source %{public}s: %{public}s",
            op.source.c_str(), strerror(errno));
        return op.origin == MountOrigin::POLICY ? SANDBOX_ERR_PATH_INVALID :
                                                  SANDBOX_ERR_MOUNT_FAILED;
    }

    const unsigned long allFlags = BindOpFlags(op, sourceIsDirectory);
    int ret = AttachBindAtTarget(op, root, mountTarget, srcFd, sourceIsDirectory, allFlags);
    if (ret != SANDBOX_SUCCESS) {
        SANDBOX_FDSAN_CLOSE(srcFd, SANDBOX_FDSAN_SITE_MOUNT_SRC);
        return ret;
    }

    ret = ApplyBindMode(op, root, mountTarget, sourceIsDirectory, allFlags);
    if (ret != SANDBOX_SUCCESS) {
        SANDBOX_FDSAN_CLOSE(srcFd, SANDBOX_FDSAN_SITE_MOUNT_SRC);
        return ret;
    }

    ret = ApplyBindPropagation(mountTarget, allFlags & PROPAGATION_MASK);
    SANDBOX_FDSAN_CLOSE(srcFd, SANDBOX_FDSAN_SITE_MOUNT_SRC);
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }

    mountTargets_.push_back(mountTarget);
    SANDBOX_LOGD("Bind mounted source=%{public}s, target=%{public}s, origin=%{public}d, mode=%{public}s",
        op.source.c_str(), mountTarget.c_str(), static_cast<int>(op.origin),
        PolicyMountModeName(op.mode));
    return SANDBOX_SUCCESS;
}

/*
 * ============================ Symbol links ============================
 *
 * Created after the binds: a link's source only exists in the view once the
 * mounts it lives behind are attached.
 */

int SandboxManager::CreateTemplateSymlinks()
{
    if (templateConfig_.symLinks.empty()) {
        return SANDBOX_SUCCESS;
    }

    SANDBOX_LOGD("Creating %{public}zu template symbol link(s) under %{public}s",
        templateConfig_.symLinks.size(), GetMountRootPath().c_str());
    for (const auto &entry : templateConfig_.symLinks) {
        int ret = CreateSymlink(entry);
        if (ret != SANDBOX_SUCCESS) {
            SANDBOX_LOGE("Template symbol link failed on %{public}s -> %{public}s, ret=%{public}d",
                entry.target.c_str(), entry.source.c_str(), ret);
            return ret;
        }
    }
    return SANDBOX_SUCCESS;
}

int SandboxManager::ValidateSymLinkEntry(const SymLinkEntry &entry)
{
    if (!IsCanonicalAbsolutePath(entry.target) || entry.target == "/") {
        std::cerr << "Error: Invalid template symbol-link target: " << entry.target << std::endl;
        SANDBOX_LOGE("Invalid template symbol-link target: %{public}s", entry.target.c_str());
        return SANDBOX_ERR_TEMPLATE_INVALID;
    }
    if (!IsCanonicalAbsolutePath(entry.source)) {
        std::cerr << "Error: Invalid template symbol-link source: " << entry.source << std::endl;
        SANDBOX_LOGE("Invalid template symbol-link source: %{public}s", entry.source.c_str());
        return SANDBOX_ERR_TEMPLATE_INVALID;
    }
    return SANDBOX_SUCCESS;
}

/*
 * Whatever already occupies the link path wins: a node carried in by the "/"
 * bind, a mount attached by the plan, or an earlier link. The source only
 * matters when the link would actually be created; then a missing one fails
 * the launch because the template link and the mounts it depends on disagree.
 */
int SandboxManager::CheckSymLinkPreconditions(const SymLinkEntry &entry,
                                              const std::string &linkPath,
                                              const std::string &viewSource, bool &proceed)
{
    proceed = false;
    struct stat st = {};
    if (lstat(linkPath.c_str(), &st) == 0) {
        SANDBOX_LOGD("Symlink target %{public}s already exists, skipping", linkPath.c_str());
        return SANDBOX_SUCCESS;
    }
    // Any other lstat failure is left to symlink(), which resolves the same
    // path and reports the same errno.
    if (access(viewSource.c_str(), F_OK) != 0) {
        std::cerr << "Error: Symlink source " << entry.source << " is missing from the sandbox view ("
                  << viewSource << "): " << strerror(errno) << std::endl;
        SANDBOX_LOGE("Symlink source %{public}s is missing from the sandbox view (%{public}s): "
            "%{public}s", entry.source.c_str(), viewSource.c_str(), strerror(errno));
        return SANDBOX_ERR_SYMLINK_FAILED;
    }
    proceed = true;
    return SANDBOX_SUCCESS;
}

int SandboxManager::CreateSymLinkNode(const SymLinkEntry &entry, const std::string &linkPath)
{
    if (symlink(entry.source.c_str(), linkPath.c_str()) < 0) {
        if (errno == EEXIST) {
            SANDBOX_LOGD("Symlink target %{public}s appeared concurrently, skipping",
                linkPath.c_str());
            return SANDBOX_SUCCESS;
        }
        std::cerr << "Error: Failed to symlink " << linkPath << " -> " << entry.source <<
                  ": " << strerror(errno) << std::endl;
        SANDBOX_LOGE("Failed to symlink %{public}s -> %{public}s: %{public}s",
            linkPath.c_str(), entry.source.c_str(), strerror(errno));
        return SANDBOX_ERR_SYMLINK_FAILED;
    }
    SANDBOX_LOGD("Symlinked %{public}s -> %{public}s", linkPath.c_str(), entry.source.c_str());
    return SANDBOX_SUCCESS;
}

int SandboxManager::CreateSymlink(const SymLinkEntry &entry)
{
    /*
     * Validated here, after the binds, because a link only makes sense against
     * the view they produced. Source is the link's content, target its path.
     */
    int ret = ValidateSymLinkEntry(entry);
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }

    const std::string &root = GetMountRootPath();
    const std::string linkPath = JoinViewPath(root, entry.target);
    const std::string viewSource = JoinViewPath(root, entry.source);
    SANDBOX_LOGD("Executing symlink %{public}s -> %{public}s under %{public}s",
        linkPath.c_str(), entry.source.c_str(), root.c_str());

    bool proceed = false;
    ret = CheckSymLinkPreconditions(entry, linkPath, viewSource, proceed);
    if (ret != SANDBOX_SUCCESS || !proceed) {
        return ret;
    }
    return CreateSymLinkNode(entry, linkPath);
}

/*
 * =========================== Caller entry ===========================
 *
 * Join the caller's mount namespace before the sandbox view is built.
 */

/**
 * @brief Open /proc/<pid> directory and verify its uid/gid match the expected
 *        values. This prevents TOCTOU races where the PID is reused by a
 *        different process after the original caller exits.
 *
 * @param pid Process ID to open
 * @param expectedUid Expected UID of the process directory
 * @param expectedGid Expected GID of the process directory
 * @param[out] procFd Output file descriptor for the opened proc directory
 * @return SANDBOX_SUCCESS on success, SANDBOX_ERR_NS_FAILED on failure
 */
static int OpenCallerProcDir(pid_t pid, uid_t expectedUid, gid_t expectedGid,
                             int &procFd)
{
    char procPath[NS_PATH_BUF_SIZE] = {0};
    int ret = snprintf_s(procPath, sizeof(procPath), sizeof(procPath) - 1,
                         "/proc/%d", pid);
    if (ret < 0) {
        std::cerr << "Error: snprintf_s failed for proc path" << std::endl;
        SANDBOX_LOGE("snprintf_s failed for proc path");
        return SANDBOX_ERR_NS_FAILED;
    }

    procFd = open(procPath, O_RDONLY | O_DIRECTORY);
    if (procFd < 0) {
        std::cerr << "Error: Failed to open " << procPath << ": " <<
                  strerror(errno) << std::endl;
        SANDBOX_LOGE("Failed to open %{public}s: %{public}s",
            procPath, strerror(errno));
        return SANDBOX_ERR_NS_FAILED;
    }
    SANDBOX_FDSAN_MARK(procFd, SANDBOX_FDSAN_SITE_PROC_DIR);

    struct stat procStat;
    if (fstat(procFd, &procStat) != 0) {
        std::cerr << "Error: fstat failed for " << procPath << ": " <<
                  strerror(errno) << std::endl;
        SANDBOX_LOGE("fstat failed for %{public}s: %{public}s",
            procPath, strerror(errno));
        SANDBOX_FDSAN_CLOSE(procFd, SANDBOX_FDSAN_SITE_PROC_DIR);
        procFd = -1;
        return SANDBOX_ERR_NS_FAILED;
    }

    if (procStat.st_uid != expectedUid || procStat.st_gid != expectedGid) {
        std::cerr << "Error: PID " << pid <<
                  " uid/gid mismatch: expected " <<
                  expectedUid << "/" << expectedGid <<
                  ", got " << procStat.st_uid << "/" << procStat.st_gid <<
                  " (PID may have been reused)" << std::endl;
        SANDBOX_LOGE("PID %{public}d uid/gid mismatch: expected "
            "%{public}u/%{public}u, got %{public}u/%{public}u",
            pid, expectedUid, expectedGid,
            procStat.st_uid, procStat.st_gid);
        SANDBOX_FDSAN_CLOSE(procFd, SANDBOX_FDSAN_SITE_PROC_DIR);
        procFd = -1;
        return SANDBOX_ERR_NS_FAILED;
    }

    return SANDBOX_SUCCESS;
}

/**
 * @brief Set the supplementary group list to the "readproc" group GID.
 *        This is required to read /proc/<pid> entries for the caller process.
 * @return SANDBOX_SUCCESS on success, SANDBOX_ERR_NS_FAILED on failure
 */
static int SetReadProcGroup(void)
{
    struct group *grp = getgrnam(READ_PROC_GROUP);
    if (grp == nullptr) {
        std::cerr << "Error: Cannot find readproc group" << std::endl;
        SANDBOX_LOGE("Error: Cannot find readproc group");
        return SANDBOX_ERR_NS_FAILED;
    }

    std::vector<gid_t> gids = {grp->gr_gid};
    if (setgroups(gids.size(), gids.data()) == -1) {
        std::cerr << "Error: setgroups failed: " << strerror(errno) << std::endl;
        SANDBOX_LOGE("setgroups failed: %{public}s", strerror(errno));
        return SANDBOX_ERR_NS_FAILED;
    }
    return SANDBOX_SUCCESS;
}

// Read through the verified procFd so a reused pid cannot supply the groups.
static int ReadCallerGroups(int procFd, pid_t callerPid, std::vector<gid_t> &groups)
{
    int fd = openat(procFd, "status", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        std::cerr << "Error: Failed to open status for pid " <<
                  callerPid << ": " << strerror(errno) << std::endl;
        SANDBOX_LOGE("Failed to open status for pid %{public}d: %{public}s",
            callerPid, strerror(errno));
        return SANDBOX_ERR_NS_FAILED;
    }
    SANDBOX_FDSAN_MARK(fd, SANDBOX_FDSAN_SITE_PROC_STATUS);

    std::string status;
    char buf[PROC_STATUS_READ_CHUNK];
    ssize_t n = 0;
    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        status.append(buf, static_cast<size_t>(n));
    }
    int readErrno = errno;
    SANDBOX_FDSAN_CLOSE(fd, SANDBOX_FDSAN_SITE_PROC_STATUS);
    if (n < 0) {
        std::cerr << "Error: Failed to read status for pid " <<
                  callerPid << ": " << strerror(readErrno) << std::endl;
        SANDBOX_LOGE("Failed to read status for pid %{public}d: %{public}s",
            callerPid, strerror(readErrno));
        return SANDBOX_ERR_NS_FAILED;
    }

    if (!ParseStatusGroups(status, groups)) {
        std::cerr << "Error: Invalid Groups in status for pid " << callerPid << std::endl;
        SANDBOX_LOGE("Invalid Groups in status for pid %{public}d", callerPid);
        return SANDBOX_ERR_NS_FAILED;
    }
    SANDBOX_LOGD("Read caller groups, pid=%{public}d, count=%{public}zu", callerPid, groups.size());
    return SANDBOX_SUCCESS;
}

static int OpenCallerMountNamespace(pid_t callerPid, uid_t uid, gid_t gid, int &nsFd,
                                    std::vector<gid_t> &callerGroups)
{
    int procFd = -1;
    int ret = OpenCallerProcDir(callerPid, uid, gid, procFd);
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }

    nsFd = openat(procFd, "ns/mnt", O_RDONLY);
    if (nsFd < 0) {
        std::cerr << "Error: Failed to open ns/mnt for pid " <<
                  callerPid << ": " << strerror(errno) << std::endl;
        SANDBOX_LOGE("Failed to open ns/mnt for pid %{public}d: %{public}s",
            callerPid, strerror(errno));
        SANDBOX_FDSAN_CLOSE(procFd, SANDBOX_FDSAN_SITE_PROC_DIR);
        return SANDBOX_ERR_NS_FAILED;
    }
    SANDBOX_FDSAN_MARK(nsFd, SANDBOX_FDSAN_SITE_NS_MNT);

    ret = ReadCallerGroups(procFd, callerPid, callerGroups);
    SANDBOX_FDSAN_CLOSE(procFd, SANDBOX_FDSAN_SITE_PROC_DIR);
    if (ret != SANDBOX_SUCCESS) {
        SANDBOX_FDSAN_CLOSE(nsFd, SANDBOX_FDSAN_SITE_NS_MNT);
        nsFd = -1;
        return ret;
    }
    return SANDBOX_SUCCESS;
}

static int ReadNamespaceId(pid_t callerPid, char *nsTarget, size_t nsTargetSize)
{
    char nsPath[NS_PATH_BUF_SIZE] = {0};
    int ret = snprintf_s(nsPath, sizeof(nsPath), sizeof(nsPath) - 1,
                         "/proc/%d/ns/mnt", callerPid);
    if (ret < 0) {
        std::cerr << "Error: snprintf_s failed for ns path" << std::endl;
        SANDBOX_LOGE("snprintf_s failed for ns path");
        return SANDBOX_ERR_NS_FAILED;
    }
    ssize_t nsTargetLen = readlink(nsPath, nsTarget, nsTargetSize - 1);
    if (nsTargetLen < 0) {
        std::cerr << "Error: readlink " << nsPath << " failed: " << strerror(errno) << std::endl;
        SANDBOX_LOGE("readlink %{public}s failed: %{public}s",
            nsPath, strerror(errno));
        return SANDBOX_ERR_NS_FAILED;
    }
    nsTarget[nsTargetLen] = '\0';
    return SANDBOX_SUCCESS;
}

static int VerifyNamespaceChanged(pid_t callerPid, const char *nsTarget)
{
    char nsSelf[NS_PATH_BUF_SIZE] = {0};
    ssize_t nsSelfLen = readlink("/proc/self/ns/mnt", nsSelf, sizeof(nsSelf) - 1);
    if (nsSelfLen < 0) {
        std::cerr << "Error: readlink /proc/self/ns/mnt failed: " << strerror(errno) << std::endl;
        SANDBOX_LOGE("readlink /proc/self/ns/mnt failed: %{public}s", strerror(errno));
        return SANDBOX_ERR_NS_FAILED;
    }
    nsSelf[nsSelfLen] = '\0';

    if (strcmp(nsTarget, nsSelf) != 0) {
        std::cerr << "Error: setns namespace mismatch for pid " << callerPid <<
                  ": expected " << nsTarget << ", got " << nsSelf << std::endl;
        SANDBOX_LOGE("setns namespace mismatch for pid %{public}d: expected %{public}s, got %{public}s",
            callerPid, nsTarget, nsSelf);
        return SANDBOX_ERR_NS_FAILED;
    }
    return SANDBOX_SUCCESS;
}

int SandboxManager::EnterCallerSandbox()
{
    int ret = SetReadProcGroup();
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }

    pid_t callerPid = config_.callerPid;
    uid_t uid = static_cast<uid_t>(config_.uid);
    gid_t gid = static_cast<gid_t>(config_.gid);

    int nsFd = -1;
    ret = OpenCallerMountNamespace(callerPid, uid, gid, nsFd, callerGroups_);
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }

    char nsTarget[NS_PATH_BUF_SIZE] = {0};
    ret = ReadNamespaceId(callerPid, nsTarget, sizeof(nsTarget));
    if (ret != SANDBOX_SUCCESS) {
        SANDBOX_FDSAN_CLOSE(nsFd, SANDBOX_FDSAN_SITE_NS_MNT);
        return ret;
    }

    if (setns(nsFd, 0) < 0) {
        std::cerr << "Error: setns failed for pid " << callerPid <<
                  ": " << strerror(errno) << std::endl;
        SANDBOX_LOGE("setns failed for pid %{public}d: %{public}s",
            callerPid, strerror(errno));
        SANDBOX_FDSAN_CLOSE(nsFd, SANDBOX_FDSAN_SITE_NS_MNT);
        return SANDBOX_ERR_NS_FAILED;
    }
    SANDBOX_FDSAN_CLOSE(nsFd, SANDBOX_FDSAN_SITE_NS_MNT);

    ret = VerifyNamespaceChanged(callerPid, nsTarget);
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }

    SANDBOX_LOGD("Entered caller sandbox (pid=%{public}d)", callerPid);
    return SANDBOX_SUCCESS;
}

/*
 * ======================== Session lifecycle ========================
 *
 * A session is a name, a root and a lock. The monitor holds the lock for the
 * whole session; sweep uses it plus cgroup emptiness to decide a session is
 * dead.
 *
 * "<name>" and "<name>.lock" are a pair: a root without its lock is invisible
 * to every sweep and to every later launch, so it is never reclaimed. Each
 * branch below therefore either creates both or keeps both.
 *
 * SweepStaleSessions, per entry under the base directory:
 *
 *   #   lock file  probe                 cgroup  action  outcome
 *   S1  -          not a directory       -       skip    stray .lock, leaks
 *   S2  absent     -                     -       skip    foreign or legacy, leaks
 *   S3  present    held by a session     -       skip    live session
 *   S4  present    other error           -       skip    probe failed, assume alive
 *   S5  present    WRLCK, inode differs  -       skip    retired by a peer
 *   S6  present    free                  busy    skip    "still has cgroup members"
 *   S7  present    free                  empty   retire  delete, unlink
 *
 * After a name is drawn, for this launch's own <name>:
 *
 *   #    lock                     root     branch                   outcome
 *   C1   created here, now WRLCK  absent   mkdir                    pair created
 *   C2   created here, now WRLCK  present  no evidence of death     lock dropped, root leaks
 *   C3   pre-existing, now WRLCK  absent   mkdir                    orphan lock adopted
 *   C4   pre-existing, now WRLCK  present  cgroup still busy        lock kept, retry later
 *   C5   pre-existing, now WRLCK  present  cgroup empty, tree gone  name reused, lock reused
 *   C6   pre-existing, now WRLCK  present  tree removal failed      lock kept, retry later
 *   C7   held by another session  any      not consulted            SESSION_ALREADY_ACTIVE
 *   C8   open or lock error       any      not consulted            PATH_CREATE_FAILED
 *
 * A lock is never optional: a session whose lock cannot be taken fails the
 * launch (C8), so every root created here starts with its lock. The one branch
 * that can still strand a root is C2, and it does so by choice - the pair was
 * complete at that moment. Everything else creates the pair or keeps it for the
 * next sweep.
 */

static std::string GenerateSandboxName(void)
{
    // <label>_<time>_<random>: readable, unique, and accepted by IsValidSessionName.
    uint32_t randomValue = 0;
    // GRND_NONBLOCK so a missing entropy source cannot block the launch.
    if (getrandom(&randomValue, sizeof(randomValue), GRND_NONBLOCK) !=
        static_cast<ssize_t>(sizeof(randomValue))) {
        // Sandbox security must not be compromised; fail hard instead.
        return "";
    }
    const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    return "auto" + std::to_string(getpid()) + "_" + std::to_string(now) + "_" +
        std::to_string(randomValue % RANDOM_NAME_MODULUS);
}

static int CreateDirRecursive(const std::string &path, mode_t mode)
{
    if (path.empty()) {
        std::cerr << "Error: CreateDirRecursive called with empty path" << std::endl;
        SANDBOX_LOGE("CreateDirRecursive called with empty path");
        return SANDBOX_ERR_PATH_INVALID;
    }

    // Use std::string to build subpaths safely instead of raw char buffer + memcpy_s
    std::string::size_type pos = 0;
    while ((pos = path.find('/', pos + 1)) != std::string::npos) {
        std::string subPath = path.substr(0, pos);
        if (subPath.empty()) {
            continue;
        }
        if (mkdir(subPath.c_str(), mode) == -1 && errno != EEXIST) {
            std::cerr << "Error: mkdir " << subPath << " failed: " << strerror(errno) << std::endl;
            SANDBOX_LOGE("mkdir %{public}s failed: %{public}s", subPath.c_str(), strerror(errno));
            return SANDBOX_ERR_PATH_CREATE_FAILED;
        }
    }
    if (mkdir(path.c_str(), mode) == -1 && errno != EEXIST) {
        std::cerr << "Error: mkdir " << path << " failed: " << strerror(errno) << std::endl;
        SANDBOX_LOGE("mkdir %{public}s failed: %{public}s", path.c_str(), strerror(errno));
        return SANDBOX_ERR_PATH_CREATE_FAILED;
    }
    return SANDBOX_SUCCESS;
}

/*
 * Session liveness files: <base>/<id> paired with <base>/<id>.lock. A live
 * session holds a write lock; a sweeper that can take one of its own knows the
 * monitor is gone. Root and lock live and die together (Session lifecycle).
 */
static constexpr mode_t SESSION_LOCK_MODE = 0644;
static constexpr const char *SESSION_LOCK_SUFFIX = ".lock";
// Each retry reopens the current inode after a peer retired the old one.
static constexpr int SESSION_LOCK_RETRY_CNT = 3;

std::string SandboxManager::GetSessionLockPath(const std::string &name)
{
    return sandboxBaseDir_ + "/" + name + SESSION_LOCK_SUFFIX;
}

/*
 * O_NOFOLLOW and the regular-file check keep locks off symlinks, devices and
 * FIFOs. No RAII wrapper: the fd must outlive the open() scope for the whole
 * session, and is closed explicitly on both sides - the child's inherited copy
 * in ChildAfterFork, the owner's in ~SandboxManager. It is tagged here with the
 * caller's site, so every close in that chain can assert the owner.
 */
static int OpenSessionLockFile(const std::string &lockPath, bool create, uint64_t site)
{
    int flags = O_RDWR | O_NOFOLLOW;
    if (create) {
        flags |= O_CREAT;
    }
    int fd = open(lockPath.c_str(), flags, SESSION_LOCK_MODE);
    if (fd < 0) {
        return -1;
    }
    SANDBOX_FDSAN_MARK(fd, site);
    struct stat st;
    if (fstat(fd, &st) != 0) {
        int savedErrno = errno;
        SANDBOX_FDSAN_CLOSE(fd, site);
        errno = savedErrno;
        return -1;
    }
    if (!S_ISREG(st.st_mode)) {
        SANDBOX_FDSAN_CLOSE(fd, site);
        errno = EINVAL;
        return -1;
    }
    return fd;
}

// F_SETLK on the whole file. Probe with WRLCK: it conflicts with a session's
// lock whatever type that lock is, so the probe never depends on the steady
// state being read or write.
static bool TryFileLock(int fd, short type)
{
    struct flock lock = {};
    lock.l_type = type;
    lock.l_whence = SEEK_SET;
    lock.l_start = 0;
    lock.l_len = 0;
    return fcntl(fd, F_SETLK, &lock) == 0;
}

// Owner of a conflicting lock, for logging only. Call it after a failed
// TryFileLock, and ask for a write lock for the same reason probes do.
static pid_t GetFileLockOwner(int fd)
{
    struct flock probe = {};
    probe.l_type = F_WRLCK;
    probe.l_whence = SEEK_SET;
    probe.l_start = 0;
    probe.l_len = 0;
    if (fcntl(fd, F_GETLK, &probe) != 0 || probe.l_type == F_UNLCK) {
        return -1;
    }
    return probe.l_pid;
}

/*
 * Undo a lock taken for a launch that will not happen: unlink first, while the
 * lock still protects the name, then close. fd < 0 means this launch owns no
 * file to remove.
 */
static void DropSessionLock(int fd, const std::string &lockPath)
{
    if (fd < 0) {
        return;
    }
    SANDBOX_LOGD("dropping session lock %{public}s", lockPath.c_str());
    if (!lockPath.empty() && unlink(lockPath.c_str()) != 0 && errno != ENOENT) {
        SANDBOX_LOGW("failed to remove session lock %{public}s: %{public}s",
            lockPath.c_str(), strerror(errno));
    }
    SANDBOX_FDSAN_CLOSE(fd, SANDBOX_FDSAN_SITE_SESSION_LOCK);
}

int SandboxManager::PrepareSandboxName()
{
    // An explicit name is the caller's session id and must be a legal directory
    // name. An empty name is generated inside the create retry loop.
    if (config_.name.empty()) {
        return SANDBOX_SUCCESS;
    }
    if (!IsValidSessionName(config_.name)) {
        std::cerr << "Error: invalid sandbox name: " << config_.name << std::endl;
        SANDBOX_LOGE("invalid sandbox name: %{public}s", config_.name.c_str());
        return SANDBOX_ERR_BAD_PARAMETERS;
    }
    return SANDBOX_SUCCESS;
}

/*
 * Take the session lock for a name. WRITE makes both the "root absent -> create"
 * check and the steady state exclusive, so the name has exactly one owner from
 * before mkdir until the process exits. A held lock (EAGAIN/EACCES) means a live
 * session owns the name; any other failure, including a filesystem that cannot
 * honour the lock, refuses the launch rather than running untracked.
 */
int SandboxManager::AcquireSessionLock(const std::string &name, bool &lockFileExisted)
{
    lockFileExisted = false;

    const std::string lockPath = GetSessionLockPath(name);
    for (int attempt = 0; attempt < SESSION_LOCK_RETRY_CNT; ++attempt) {
        SANDBOX_LOGD("session lock %{public}s: attempt %{public}d",
            lockPath.c_str(), attempt + 1);
        lockFileExisted = access(lockPath.c_str(), F_OK) == 0;
        int fd = OpenSessionLockFile(lockPath, true, SANDBOX_FDSAN_SITE_SESSION_LOCK);
        if (fd < 0) {
            std::cerr << "Error: open session lock " << lockPath <<
                " failed: " << strerror(errno) << std::endl;
            SANDBOX_LOGE("open session lock %{public}s failed: %{public}s",
                lockPath.c_str(), strerror(errno));
            return SANDBOX_ERR_PATH_CREATE_FAILED;
        }

        if (!TryFileLock(fd, F_WRLCK)) {
            const int lockErrno = errno;
            /*
             * A conflicting lock reports EAGAIN, or EACCES per POSIX: both mean
             * another session owns the name, not a permission problem. The owner
             * has to be read before close, so the log keeps the pid.
             */
            if (lockErrno == EAGAIN || lockErrno == EACCES) {
                SANDBOX_LOGW("session %{public}s is active (lock held by pid %{public}d): %{public}s",
                    name.c_str(), static_cast<int>(GetFileLockOwner(fd)), strerror(lockErrno));
                SANDBOX_FDSAN_CLOSE(fd, SANDBOX_FDSAN_SITE_SESSION_LOCK);
                return SANDBOX_ERR_SESSION_ALREADY_ACTIVE;
            }
            // ENOLCK/EINVAL land here on purpose: a session that cannot be
            // tracked cannot be reclaimed, so refuse it instead of paying for a
            // root nobody will ever sweep.
            std::cerr << "Error: lock session " << lockPath << " failed: " <<
                strerror(lockErrno) << std::endl;
            SANDBOX_LOGE("lock session %{public}s failed: %{public}s",
                lockPath.c_str(), strerror(lockErrno));
            SANDBOX_FDSAN_CLOSE(fd, SANDBOX_FDSAN_SITE_SESSION_LOCK);
            return SANDBOX_ERR_PATH_CREATE_FAILED;
        }
        if (!IsFdSameFileAsPath(fd, lockPath)) {
            // The old inode was retired while we locked it; lock the new one.
            SANDBOX_LOGD("session lock %{public}s was retired while locking, retrying",
                lockPath.c_str());
            SANDBOX_FDSAN_CLOSE(fd, SANDBOX_FDSAN_SITE_SESSION_LOCK);
            continue;
        }
        SANDBOX_LOGD("session lock %{public}s acquired (fd=%{public}d)", lockPath.c_str(), fd);
        sessionLockFd_ = fd;
        return SANDBOX_SUCCESS;
    }

    std::cerr << "Error: session lock " << lockPath << " keeps being replaced" << std::endl;
    SANDBOX_LOGE("session lock %{public}s keeps being replaced", lockPath.c_str());
    return SANDBOX_ERR_PATH_CREATE_FAILED;
}

bool SandboxManager::ReclaimStaleSessionRoot(const std::string &name, const std::string &sandboxPath,
                                             const std::string &lockPath, bool lockFileExisted,
                                             const char *&reason)
{
    reason = "no earlier lock file, cannot prove it is dead";
    bool reclaimed = false;
    if (lockFileExisted) {
        /*
         * Reclaim on hard evidence only: the lock file predates this launch and
         * the write lock we hold proves its session is gone. A lock this launch
         * created proves nothing about an older root, which is left alone. The
         * cgroup leaf is this launch's own <user>/<bundle>, the only scope a root
         * in its own mount view can speak for.
         */
        if (!RemoveStaleSessionCgroupAt(config_.currentUserId, config_.bundleName, name)) {
            reason = "session cgroup still has members";
        } else if (RemoveSandboxDirTree(sandboxPath) == SANDBOX_SUCCESS ||
                   access(sandboxPath.c_str(), F_OK) != 0) {
            // Gone already counts as reclaimed.
            reclaimed = true;
        } else {
            reason = "stale root could not be removed";
        }
    }
    if (reclaimed) {
        return true;
    }
    // A pre-existing lock stays with its root for the next sweep; one this
    // launch created must not outlive the failed attempt.
    if (lockFileExisted) {
        SANDBOX_FDSAN_CLOSE(sessionLockFd_, SANDBOX_FDSAN_SITE_SESSION_LOCK);
    } else {
        DropSessionLock(sessionLockFd_, lockPath);
    }
    sessionLockFd_ = -1;
    return false;
}

SandboxManager::StaleRootAction SandboxManager::HandleExistingSessionRoot(const std::string &name,
    const std::string &sandboxPath, const std::string &lockPath, bool lockFileExisted, bool explicitName)
{
    const char *keepReason = nullptr;
    if (ReclaimStaleSessionRoot(name, sandboxPath, lockPath, lockFileExisted, keepReason)) {
        SANDBOX_LOGD("reclaimed stale session root %{public}s", sandboxPath.c_str());
        return StaleRootAction::RECLAIMED;
    }
    if (!explicitName) {
        SANDBOX_LOGD("session root %{public}s is still in use (%{public}s), drawing another name",
            sandboxPath.c_str(), keepReason);
        return StaleRootAction::RETRY;
    }
    std::cerr << "Error: sandbox directory already exists: " << sandboxPath
              << " (" << keepReason << ")" << std::endl;
    SANDBOX_LOGE("sandbox directory already exists: %{public}s (%{public}s)",
        sandboxPath.c_str(), keepReason);
    return StaleRootAction::FAIL;
}

int SandboxManager::EstablishSessionRoot(const std::string &name, const std::string &sandboxPath,
                                         const std::string &lockPath)
{
    if (mkdir(sandboxPath.c_str(), DIR_MODE) != 0) {
        const int mkdirErrno = errno;
        DropSessionLock(sessionLockFd_, lockPath);
        sessionLockFd_ = -1;
        std::cerr << "Error: mkdir " << sandboxPath << " failed: " << strerror(mkdirErrno) << std::endl;
        SANDBOX_LOGE("mkdir %{public}s failed: %{public}s",
            sandboxPath.c_str(), strerror(mkdirErrno));
        return SANDBOX_ERR_PATH_CREATE_FAILED;
    }
    // The root is the view root: binds attach under it and pivot_root enters it.
    config_.name = name;
    newRootPath_ = sandboxPath;
    SANDBOX_LOGD("Created new root at %{public}s", sandboxPath.c_str());
    return SANDBOX_SUCCESS;
}

int SandboxManager::CreateSessionRoot()
{
    const bool explicitName = !config_.name.empty();

    // The base directory has to exist before the first lock file can.
    int ret = CreateDirRecursive(sandboxBaseDir_, DIR_MODE);
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }
    SANDBOX_LOGD("session base ready at %{public}s", sandboxBaseDir_.c_str());

    /*
     * Reclaim dead sessions first: nothing of this launch exists yet, so a stale
     * same-name pair cannot be mistaken for ours. It must also precede this
     * launch's own locks - a per-process record lock would probe as free.
     */
    SweepStaleSessions();

    for (int tryCnt = 0; tryCnt < MAX_TRY_CNT; ++tryCnt) {
        const std::string name = explicitName ? config_.name : GenerateSandboxName();
        if (name.empty()) {
            std::cerr << "Error: Failed to generate secure random sandbox name" << std::endl;
            SANDBOX_LOGE("Failed to generate secure random sandbox name");
            return SANDBOX_ERR_SANDBOX_PATH_EXHAUSTED;
        }
        SANDBOX_LOGD("session attempt %{public}d: name=%{public}s", tryCnt + 1, name.c_str());
        const std::string sandboxPath = sandboxBaseDir_ + "/" + name;
        const std::string lockPath = GetSessionLockPath(name);

        bool lockFileExisted = false;
        ret = AcquireSessionLock(name, lockFileExisted);
        if (ret == SANDBOX_ERR_SESSION_ALREADY_ACTIVE) {
            if (!explicitName) {
                // The random name is taken; draw another one.
                continue;
            }
            std::cerr << "Error: sandbox session " << name << " is already active" << std::endl;
            return ret;
        }
        if (ret != SANDBOX_SUCCESS) {
            return ret;
        }

        // CreateDirRecursive swallows EEXIST, so check the root explicitly; the
        // write lock makes this check-and-create exclusive.
        if (access(sandboxPath.c_str(), F_OK) == 0) {
            switch (HandleExistingSessionRoot(name, sandboxPath, lockPath, lockFileExisted,
                explicitName)) {
                case StaleRootAction::RECLAIMED:
                    break;
                case StaleRootAction::RETRY:
                    continue;
                case StaleRootAction::FAIL:
                    return SANDBOX_ERR_PATH_EXISTS;
            }
        }

        return EstablishSessionRoot(name, sandboxPath, lockPath);
    }

    std::cerr << "Error: Exhausted all retries for sandbox path creation" << std::endl;
    SANDBOX_LOGE("Exhausted all retries for sandbox path creation");
    return SANDBOX_ERR_SANDBOX_PATH_EXHAUSTED;
}

/*
 * Take the sweep's write lock on a session lock file. True only when the file is
 * still the one linked at lockPath and nobody holds it; a live session or an
 * unreadable lock leaves probeFd closed and returns false.
 */
static bool ProbeDeadSession(const std::string &subPath, const std::string &lockPath, int &probeFd)
{
    probeFd = -1;
    int fd = OpenSessionLockFile(lockPath, false, SANDBOX_FDSAN_SITE_SESSION_PROBE);
    if (fd < 0) {
        SANDBOX_LOGW("sweep: open %{public}s failed: %{public}s",
            lockPath.c_str(), strerror(errno));
        return false;
    }
    // WRLCK is the only probe that conflicts with a live session's lock, and it
    // does so whatever type the session holds.
    if (!TryFileLock(fd, F_WRLCK)) {
        const int probeErrno = errno;
        if (probeErrno == EAGAIN || probeErrno == EACCES) {
            SANDBOX_LOGD("sweep: %{public}s is alive (lock held by pid %{public}d)",
                subPath.c_str(), static_cast<int>(GetFileLockOwner(fd)));
        } else {
            // Any other errno: the lock cannot be inspected, so the session is
            // assumed alive. Removing it here would be deleting on ignorance.
            SANDBOX_LOGW("sweep: cannot probe %{public}s: %{public}s",
                lockPath.c_str(), strerror(probeErrno));
        }
        SANDBOX_FDSAN_CLOSE(fd, SANDBOX_FDSAN_SITE_SESSION_PROBE);
        return false;
    }
    if (!IsFdSameFileAsPath(fd, lockPath)) {
        // Retired between our open and our lock; there is nothing left here.
        SANDBOX_FDSAN_CLOSE(fd, SANDBOX_FDSAN_SITE_SESSION_PROBE);
        return false;
    }
    probeFd = fd;
    return true;
}

bool SandboxManager::RetireDeadSession(const std::string &subPath, const std::string &lockPath,
                                       int &probeFd)
{
    // The probe lock is held until the pair is gone: releasing it first would let a
    // same-name launch create a root here, which the delete would then remove.
    const int ret = RemoveSessionPair(subPath, lockPath);
    SANDBOX_FDSAN_CLOSE(probeFd, SANDBOX_FDSAN_SITE_SESSION_PROBE);
    probeFd = -1;
    return ret == SANDBOX_SUCCESS;
}

void SandboxManager::SweepStaleSessions()
{
    /*
     * Cgroups are kernel-wide and need their own pass: after pivot_root the
     * parent skips Cleanup by path, and the sandboxed command never runs one.
     * Every live session still has its root, which is what tells it apart from
     * a cgroup whose session is gone.
     */
    // Only this session's own <user>/<bundle> is inspected: the roots below
    // sandboxBaseDir_ live in this launch's mount view, so they can only speak
    // for sessions of the same bundle.
    if (!resources_.RemoveOrphans(sandboxBaseDir_, config_.currentUserId, config_.bundleName)) {
        SANDBOX_LOGW("sweep: some orphan session cgroups could not be removed");
    }

    DIR *dir = opendir(sandboxBaseDir_.c_str());
    if (dir == nullptr) {
        SANDBOX_LOGW("sweep: open %{public}s failed: %{public}s",
            sandboxBaseDir_.c_str(), strerror(errno));
        return;
    }

    int removedCnt = 0;
    struct dirent *entry = nullptr;
    while ((entry = readdir(dir)) != nullptr) {
        const std::string entryName = entry->d_name;
        const std::string subPath = sandboxBaseDir_ + "/" + entryName;
        if (entryName == "." || entryName == ".." || !IsDirectoryEntry(dirfd(dir), entry)) {
            // A lock without its root is a launch inside its create window or a
            // leftover; neither is safe to remove from here.
            continue;
        }
        const std::string lockPath = subPath + SESSION_LOCK_SUFFIX;
        if (access(lockPath.c_str(), F_OK) != 0) {
            // No lock means no evidence the session is gone: a live session
            // whose lock file was lost looks exactly like this. This protocol
            // never leaves such a root behind, so it is foreign and left alone.
            SANDBOX_LOGD("sweep: skip %{public}s, no session lock", subPath.c_str());
            continue;
        }

        int probeFd = -1;
        if (!ProbeDeadSession(subPath, lockPath, probeFd)) {
            continue;
        }
        // A non-empty cgroup is the second liveness signal: the sandbox may
        // outlive a killed monitor.
        if (!RemoveStaleSessionCgroupAt(config_.currentUserId, config_.bundleName, entryName)) {
            SANDBOX_LOGW("sweep: %{public}s still has cgroup members, skipped", subPath.c_str());
            SANDBOX_FDSAN_CLOSE(probeFd, SANDBOX_FDSAN_SITE_SESSION_PROBE);
            continue;
        }
        if (RetireDeadSession(subPath, lockPath, probeFd)) {
            ++removedCnt;
            SANDBOX_LOGI("sweep: removed stale sandbox %{public}s", subPath.c_str());
        }
    }
    closedir(dir);
    SANDBOX_LOGD("sweep: %{public}s done, removed %{public}d stale session(s)",
        sandboxBaseDir_.c_str(), removedCnt);
}

/*
 * ==================== Sandbox root and namespace ====================
 *
 * Enter the mount namespace and make the session root the pivot point.
 */

const std::string &SandboxManager::GetMountRootPath() const
{
    return newRootPath_;
}

int SandboxManager::UnshareNamespaces()
{
    if (unshare(static_cast<int>(config_.nsFlags)) < 0) {
        std::cerr << "Error: unshare(0x" << std::hex << config_.nsFlags << std::dec <<
                  ") failed: " << strerror(errno) << std::endl;
        SANDBOX_LOGE("unshare(0x%{public}x) failed: %{public}s",
            config_.nsFlags, strerror(errno));
        return SANDBOX_ERR_NS_FAILED;
    }

    SANDBOX_LOGD("Unshared namespaces successfully");
    return SANDBOX_SUCCESS;
}

int SandboxManager::MountNewRoot()
{
    /*
     * pivot_root needs the sandbox root to be a mount point. A plan "/" bind
     * stacks on top.
     */
    if (mount(newRootPath_.c_str(), newRootPath_.c_str(),
              nullptr, MS_BIND | MS_REC, nullptr) < 0) {
        std::cerr << "Error: mount --bind new root failed: " << strerror(errno) << std::endl;
        SANDBOX_LOGE("mount --bind new root failed: %{public}s", strerror(errno));
        return SANDBOX_ERR_MOUNT_FAILED;
    }
    mountTargets_.push_back(newRootPath_);

    return SANDBOX_SUCCESS;
}

int SandboxManager::MountProcFs()
{
    if ((config_.nsFlags & CLONE_NEWPID) == 0) {
        return SANDBOX_SUCCESS;
    }

    /*
     * With a PID namespace the plan drops the template's /proc bind, so create
     * the mount point here. Runs after pivot_root, where "/proc" is the view
     * path.
     */
    int ret = CreateDir("/proc");
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }
    if (mount("proc", "/proc", "proc", MS_NOSUID | MS_NOEXEC | MS_NODEV, nullptr) < 0) {
        std::cerr << "Error: mount procfs failed: " << strerror(errno) << std::endl;
        SANDBOX_LOGE("mount procfs failed: %{public}s", strerror(errno));
        return SANDBOX_ERR_MOUNT_FAILED;
    }
    SANDBOX_LOGD("Mounted procfs on /proc for pid namespace");
    return SANDBOX_SUCCESS;
}

int SandboxManager::PivotRoot()
{
    /*
     * "." is both new root and put_old, so no put_old directory is needed - a
     * plan "/" bind would cover one. The kernel stacks the old root on this
     * mount point; the umount below detaches it lazily and leaves the view.
     */
    if (chdir(newRootPath_.c_str()) < 0) {
        std::cerr << "Error: chdir new root failed: " << strerror(errno) << std::endl;
        SANDBOX_LOGE("chdir new root failed: %{public}s", strerror(errno));
        return SANDBOX_ERR_CHDIR_FAILED;
    }
    if (syscall(SYS_pivot_root, ".", ".") < 0) {
        std::cerr << "Error: pivot_root failed: " << strerror(errno) << std::endl;
        SANDBOX_LOGE("pivot_root failed: %{public}s", strerror(errno));
        return SANDBOX_ERR_NS_FAILED;
    }
    /*
     * The process root is the new root from here on, so the pre-pivot path no
     * longer names the same directory: cleanup must not run by path.
     */
    pivotRootDone_ = true;
    if (umount2(".", MNT_DETACH) < 0) {
        std::cerr << "Error: umount old root failed: " << strerror(errno) << std::endl;
        SANDBOX_LOGE("umount old root failed: %{public}s", strerror(errno));
        return SANDBOX_ERR_MOUNT_FAILED;
    }
    if (chdir("/") < 0) {
        std::cerr << "Error: chdir / after pivot_root failed: " << strerror(errno) << std::endl;
        SANDBOX_LOGE("chdir / after pivot_root failed: %{public}s", strerror(errno));
        return SANDBOX_ERR_CHDIR_FAILED;
    }
    // From here on the sandbox root is "/".
    newRootPath_ = "/";
    SANDBOX_LOGD("pivot_root completed");
    return SANDBOX_SUCCESS;
}

/*
 * ========================== Path helpers ==========================
 */

int SandboxManager::MountDir(const std::string &source, const std::string &target,
                             const std::vector<std::string> &mountFlags)
{
    int ret = CreateDir(target);
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }

    unsigned long allFlags = ConvertMountFlags(mountFlags);
    unsigned long bindFlags = allFlags & ~PROPAGATION_MASK;
    unsigned long propFlags = allFlags & PROPAGATION_MASK;

    if (mount(source.c_str(), target.c_str(), nullptr, bindFlags, nullptr) < 0) {
        std::cerr << "Error: mount " << source << " -> " << target <<
                  " failed: " << strerror(errno) << std::endl;
        SANDBOX_LOGE("mount %{public}s -> %{public}s failed: %{public}s",
            source.c_str(), target.c_str(), strerror(errno));
        return SANDBOX_ERR_MOUNT_FAILED;
    }

    if (propFlags != 0) {
        if (mount(nullptr, target.c_str(), nullptr, propFlags, nullptr) < 0) {
            std::cerr << "Error: Failed to set propagation on " << target <<
                      ": " << strerror(errno) << std::endl;
            SANDBOX_LOGE("Failed to set propagation on %{public}s: %{public}s",
                target.c_str(), strerror(errno));
            // The bind above exists but is not recorded yet: detach it so a
            // failed call cannot leave an untracked mount behind.
            umount2(target.c_str(), MNT_DETACH);
            return SANDBOX_ERR_MOUNT_FAILED;
        }
    }

    mountTargets_.push_back(target);
    return SANDBOX_SUCCESS;
}

static int MkdirIfNotExist(const std::string &dirPath)
{
    if (mkdir(dirPath.c_str(), DIR_MODE) < 0) {
        if (errno == EEXIST) {
            return SANDBOX_SUCCESS;
        }
        std::cerr << "Error: mkdir " << dirPath << " failed: " << strerror(errno) << std::endl;
        SANDBOX_LOGE("mkdir %{public}s failed: %{public}s",
            dirPath.c_str(), strerror(errno));
        return SANDBOX_ERR_PATH_CREATE_FAILED;
    }
    return SANDBOX_SUCCESS;
}

int SandboxManager::CreateDir(const std::string &path)
{
    size_t pos = 0;
    while ((pos = path.find_first_of('/', pos + 1)) != std::string::npos) {
        std::string subPath = path.substr(0, pos);
        if (subPath.empty()) {
            continue;
        }
        int ret = MkdirIfNotExist(subPath);
        if (ret != SANDBOX_SUCCESS) {
            return ret;
        }
    }
    return MkdirIfNotExist(path);
}

/*
 * ==================== Session cleanup ====================
 */

// Only delete a directory this manager created; remove_all on a wrong path
// would delete host data.
bool SandboxManager::IsOwnedSandboxRoot(const std::string &path)
{
    /*
     * remove_all runs as root, and "<base>/../.." passes a plain prefix check,
     * so reject any path needing resolution first. A canonical path needs none,
     * making the comparison below sufficient; symlinks are not followed.
     */
    if (!IsCanonicalAbsolutePath(path)) {
        return false;
    }
    // The injected base may carry a trailing slash; compare on the normalised
    // form so its derived paths still match.
    std::string base = sandboxBaseDir_;
    while (base.size() > 1 && base.back() == '/') {
        base.pop_back();
    }
    const std::string prefix = base + "/";
    return path.size() > prefix.size() && path.compare(0, prefix.size(), prefix) == 0;
}

int SandboxManager::RemoveSandboxDirTree(const std::string &sandboxPath)
{
    // Every caller inherits the ownership check; a wrong path would delete host data.
    if (!IsOwnedSandboxRoot(sandboxPath)) {
        std::cerr << "Error: Refusing to delete non-sandbox path: " << sandboxPath << std::endl;
        SANDBOX_LOGE("Refusing to delete non-sandbox path: %{public}s", sandboxPath.c_str());
        return SANDBOX_ERR_PATH_INVALID;
    }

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

    SANDBOX_LOGD("removing sandbox tree %{public}s", sandboxPath.c_str());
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

// Delete a session's root tree and then its lock; the lock only goes once the tree
// is gone, so a pair that could not be removed stays sweepable.
int SandboxManager::RemoveSessionPair(const std::string &rootPath, const std::string &lockPath)
{
    if (access(rootPath.c_str(), F_OK) == 0 && RemoveSandboxDirTree(rootPath) != SANDBOX_SUCCESS) {
        SANDBOX_LOGW("failed to remove %{public}s, keeping its lock file for the next sweep",
            rootPath.c_str());
        return SANDBOX_ERR_GENERIC;
    }
    if (!lockPath.empty() && unlink(lockPath.c_str()) != 0 && errno != ENOENT) {
        SANDBOX_LOGW("failed to remove lock file %{public}s: %{public}s",
            lockPath.c_str(), strerror(errno));
    }
    return SANDBOX_SUCCESS;
}

void SandboxManager::Cleanup()
{
    if (pivotRootDone_) {
        /*
         * The view is not the host any more: the session root and its lock can
         * no longer be named by path, and the kernel drops the namespace when
         * the process exits. Cgroups outlive the namespace, so they are left to
         * the next sweep together with the root.
         */
        SANDBOX_LOGD("Cleanup: pivot_root was performed, session root and cgroups left to the sweep");
        return;
    }

    SANDBOX_LOGD("Cleanup: root=%{public}s mounts=%{public}zu",
        newRootPath_.c_str(), mountTargets_.size());
    // Remove cgroups before the root: afterwards the recorded paths are gone.
    RemoveSessionCgroup();

    // Unmount mount targets in reverse creation order
    bool unmountedAll = true;
    for (auto it = mountTargets_.rbegin(); it != mountTargets_.rend(); ++it) {
        if (umount2(it->c_str(), MNT_DETACH) < 0) {
            unmountedAll = false;
            SANDBOX_LOGW("umount %{public}s failed: %{public}s",
                it->c_str(), strerror(errno));
        }
    }
    mountTargets_.clear();

    // remove_all may only run once every mount is gone: descending into a
    // still-mounted host tree would delete host data.
    if (!newRootPath_.empty() && unmountedAll && IsOwnedSandboxRoot(newRootPath_)) {
        // The root and its lock are a pair: the lock goes with the root and is
        // kept while the root survives.
        const std::string lockPath = config_.name.empty() ? "" : GetSessionLockPath(config_.name);
        if (RemoveSessionPair(newRootPath_, lockPath) != SANDBOX_SUCCESS) {
            SANDBOX_LOGW("Cleanup: kept the lock file of %{public}s for the next sweep",
                newRootPath_.c_str());
        } else {
            SANDBOX_LOGD("Cleanup: removed %{public}s and its lock", newRootPath_.c_str());
        }
    } else if (!newRootPath_.empty() && unmountedAll) {
        SANDBOX_LOGW("Cleanup: %{public}s is not a sandbox root, not removing",
            newRootPath_.c_str());
    }

    newRootPath_.clear();
}

} // namespace SANDBOX
} // namespace AccessControl
} // namespace OHOS