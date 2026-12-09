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
 * Cgroup placement and reclamation for the session. Separate from the mount
 * view: it only needs the sandbox config and the recorded session paths.
 */

#include "sandbox_resources.h"
#include "sandbox_manager.h"

#include "sandbox_cmd_parser.h"
#include "sandbox_error.h"
#include "sandbox_log.h"
#include "sandbox_utils.h"

#include <cerrno>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace OHOS {
namespace AccessControl {
namespace SANDBOX {

/*
 * ==================== Placement ====================
 *
 * Only the nodes and knobs this module writes are shown. cgroupfs also exposes
 * counters per node (memory.current, memory.stat, pids.current, ...); those are
 * read-only for us and are not part of the layout below.
 *
 *   /dev/memcg/                 subtree_control = "+memory"
 *   └── cli_sandbox/            subtree_control = "+memory"
 *       └── <user>/             subtree_control = "+memory"
 *           └── <bundle>/       subtree_control = "+memory"
 *               └── <name>/     memory.high, memory.max, cgroup.procs
 *
 *   /dev/pids/                  subtree_control = "+pids"
 *   └── cli_sandbox/            subtree_control = "+pids"
 *       └── <user>/             subtree_control = "+pids"
 *           └── <bundle>/       subtree_control = "+pids"
 *               └── <name>/     pids.max, cgroup.procs
 *
 * Every level above the leaf is enabled so the next one exposes its controller
 * files at all; only the leaf carries a limit and the processes. Both leaves are
 * always created: a configured limit is written verbatim, an absent one is
 * written as "max", so every session is visible to the sweep either way.
 *
 * Timing, in the order the launch runs:
 *   Apply         after CreateSessionRoot, before UnshareNamespaces: the host
 *                 view is still reachable, and the fork that follows inherits
 *                 the membership, so one cgroup.procs write covers both.
 *   Remove        Cleanup, before the root is deleted. A member cannot rmdir its
 *                 own cgroup, so it rejoins the hierarchy root first.
 *   RemoveStale   sweep, when the name is known: only an empty cgroup goes away,
 *                 which is what makes "rmdir failed" a liveness signal.
 *   RemoveOrphans sweep, when no name is known: a cgroup whose sandbox root is
 *                 already gone has no owner left.
 *
 * cli_sandbox itself belongs to init, which creates it at boot as root:root 0700
 * (etc/claw_sandbox.cfg); this module only builds the directories below it. A
 * session tree that cannot be built without a limit does not fail the launch.
 */

// Modes and buffer size used for the plain files and directories the unit tests
// create in place of cgroupfs; cgroupfs itself ignores them.
static constexpr mode_t CGROUP_FILE_MODE = 0644;
static constexpr mode_t CGROUP_DIR_MODE = 0755;


// Write text plus a newline to a cgroup knob. O_CREAT only matters for the unit
// tests' plain directories; cgroupfs does not allow creating new files anyway.
static bool WriteCgroupValue(const std::string &path, const std::string &value)
{
    int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC | O_NOFOLLOW, CGROUP_FILE_MODE);
    if (fd < 0) {
        SANDBOX_LOGW("open %{public}s failed: %{public}s", path.c_str(), strerror(errno));
        return false;
    }
    SANDBOX_FDSAN_MARK(fd, SANDBOX_FDSAN_SITE_CGROUP_KNOB);
    const std::string text = value + "\n";
    ssize_t written = 0;
    do {
        written = write(fd, text.c_str(), text.size());
    } while (written < 0 && errno == EINTR);
    const int writeErrno = errno;
    SANDBOX_FDSAN_CLOSE(fd, SANDBOX_FDSAN_SITE_CGROUP_KNOB);
    if (written != static_cast<ssize_t>(text.size())) {
        SANDBOX_LOGW("write %{public}s failed: %{public}s", path.c_str(), strerror(writeErrno));
        return false;
    }
    return true;
}

static bool MakeCgroupDir(const std::string &path)
{
    if (mkdir(path.c_str(), CGROUP_DIR_MODE) == 0 || errno == EEXIST) {
        return true;
    }
    // A name above NAME_MAX (255) lands here; say so instead of leaving "File name
    // too long" to be read as a cgroup or permission problem.
    if (errno == ENAMETOOLONG) {
        SANDBOX_LOGE("mkdir %{public}s failed: a path component exceeds NAME_MAX (255)",
            path.c_str());
        return false;
    }
    SANDBOX_LOGE("mkdir %{public}s failed: %{public}s", path.c_str(), strerror(errno));
    return false;
}

// The manager joins the cgroup itself; the forked command inherits it.
static bool JoinCgroup(const std::string &dir)
{
    return WriteCgroupValue(dir + "/cgroup.procs", std::to_string(getpid()));
}

// Enable a controller on every ancestor so the leaf exposes its files. Both
// hierarchies use <dir>/subtree_control and the +<name> form.
static bool EnableControllers(const std::string &dir, const char *controllers)
{
    SANDBOX_LOGD("enabling %{public}s under %{public}s", controllers, dir.c_str());
    return WriteCgroupValue(dir + "/subtree_control", controllers);
}

// Memory and pids are separate hierarchies; both are handled the same way.
int SandboxResources::Apply(const SandboxConfig &config)
{
    int ret = ApplyMemory(config);
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }
    return ApplyPids(config);
}

// Build the per-session cgroup under cli_sandbox. With no limit the knobs get
// "max" - visible to the sweep, not restricted by it.
int SandboxResources::ApplyMemory(const SandboxConfig &config)
{
    const bool hasLimit = config.memoryLimit != CGROUP_LIMIT_MAX;
    SANDBOX_LOGD("memory accounting: limit=%{public}s root=%{public}s",
        config.memoryLimit.c_str(), memcgRoot_.c_str());
    if (access(memcgRoot_.c_str(), F_OK) != 0) {
        if (hasLimit) {
            SANDBOX_LOGE("memoryLimit set but memcg is unavailable at %{public}s",
                memcgRoot_.c_str());
            return SANDBOX_ERR_RESOURCE_LIMIT_FAILED;
        }
        SANDBOX_LOGW("memcg unavailable at %{public}s, memory accounting skipped",
            memcgRoot_.c_str());
        return SANDBOX_SUCCESS;
    }
    if (!hasLimit && (config.bundleName.empty() || config.name.empty())) {
        // A limit would fail the launch instead; only without one can a
        // missing identity be tolerated.
        SANDBOX_LOGW("memory: no limit and no bundleName/name, session accounting skipped");
        return SANDBOX_SUCCESS;
    }
    const int ret = ApplyMemorySession(config, config.memoryLimit);
    if (ret == SANDBOX_SUCCESS || hasLimit) {
        // A limit that cannot be applied fails the launch; without one this is
        // accounting only.
        return ret;
    }
    SANDBOX_LOGW("memory: session cgroup unavailable, session accounting skipped");
    return SANDBOX_SUCCESS;
}

// A per-session cgroup: a dedicated tree under cli_sandbox. limit is either the
// configured value or "max"; anything that cannot be applied fails the call and
// the caller decides whether that fails the launch.
int SandboxResources::ApplyMemorySession(const SandboxConfig &config, const std::string &limit)
{
    if (config.bundleName.empty()) {
        SANDBOX_LOGE("bundleName is required to place the sandbox in a memcg");
        return SANDBOX_ERR_RESOURCE_LIMIT_FAILED;
    }
    if (config.name.empty()) {
        SANDBOX_LOGE("sandbox name is required for a per-session cgroup");
        return SANDBOX_ERR_RESOURCE_LIMIT_FAILED;
    }
    const std::string root = memcgRoot_ + "/cli_sandbox";
    // cli_sandbox comes from init, so a failure here means the tree is missing
    // rather than needing a mkdir; say so instead of building it silently.
    if (!EnableControllers(memcgRoot_, "+memory") || !EnableControllers(root, "+memory")) {
        SANDBOX_LOGE("memcg tree under %{public}s is not usable", root.c_str());
        return SANDBOX_ERR_RESOURCE_LIMIT_FAILED;
    }
    const std::string userCgroup = root + "/" + config.currentUserId;
    const std::string bundleCgroup = userCgroup + "/" + config.bundleName;
    const std::string sessionCgroup = bundleCgroup + "/" + config.name;
    SANDBOX_LOGD("memory: session cgroup %{public}s, limit=%{public}s",
        sessionCgroup.c_str(), limit.c_str());
    // Recorded before the directories exist so Remove also removes whatever a
    // half-finished chain left behind.
    sessionMemCgroupPath_ = sessionCgroup;
    if (!MakeCgroupDir(userCgroup) || !EnableControllers(userCgroup, "+memory") ||
        !MakeCgroupDir(bundleCgroup) || !EnableControllers(bundleCgroup, "+memory") ||
        !MakeCgroupDir(sessionCgroup)) {
        return SANDBOX_ERR_RESOURCE_LIMIT_FAILED;
    }
    // No early throttling yet: high mirrors max, kept as a separate write so a
    // later build can lower high without touching the hard limit.
    if (!WriteCgroupValue(sessionCgroup + "/memory.high", limit) ||
        !WriteCgroupValue(sessionCgroup + "/memory.max", limit)) {
        return SANDBOX_ERR_RESOURCE_LIMIT_FAILED;
    }
    if (!JoinCgroup(sessionCgroup)) {
        std::cerr << "Error: join sandbox cgroup " << sessionCgroup << " failed" << std::endl;
        return SANDBOX_ERR_RESOURCE_LIMIT_FAILED;
    }
    SANDBOX_LOGI("sandbox memory placed in cgroup %{public}s", sessionCgroup.c_str());
    return SANDBOX_SUCCESS;
}

// Same as memory, for the pids hierarchy.
int SandboxResources::ApplyPids(const SandboxConfig &config)
{
    const bool hasLimit = config.pidLimit != CGROUP_LIMIT_MAX;
    SANDBOX_LOGD("pid accounting: limit=%{public}s root=%{public}s",
        config.pidLimit.c_str(), pidsRoot_.c_str());
    if (access(pidsRoot_.c_str(), F_OK) != 0) {
        if (hasLimit) {
            SANDBOX_LOGE("pidLimit set but the pids hierarchy is unavailable at %{public}s",
                pidsRoot_.c_str());
            return SANDBOX_ERR_RESOURCE_LIMIT_FAILED;
        }
        SANDBOX_LOGW("pids hierarchy unavailable at %{public}s, pid accounting skipped",
            pidsRoot_.c_str());
        return SANDBOX_SUCCESS;
    }
    if (!hasLimit && (config.bundleName.empty() || config.name.empty())) {
        SANDBOX_LOGW("pids: no limit and no bundleName/name, session accounting skipped");
        return SANDBOX_SUCCESS;
    }
    const int ret = ApplyPidsSession(config, config.pidLimit);
    if (ret == SANDBOX_SUCCESS || hasLimit) {
        return ret;
    }
    SANDBOX_LOGW("pids: session cgroup unavailable, session accounting skipped");
    return SANDBOX_SUCCESS;
}

// A per-session pids cgroup; limit is the configured value or "max".
int SandboxResources::ApplyPidsSession(const SandboxConfig &config, const std::string &limit)
{
    if (config.bundleName.empty()) {
        SANDBOX_LOGE("bundleName is required to place the sandbox in a pids cgroup");
        return SANDBOX_ERR_RESOURCE_LIMIT_FAILED;
    }
    if (config.name.empty()) {
        SANDBOX_LOGE("sandbox name is required for a per-session pids cgroup");
        return SANDBOX_ERR_RESOURCE_LIMIT_FAILED;
    }
    const std::string root = pidsRoot_ + "/cli_sandbox";
    if (!EnableControllers(pidsRoot_, "+pids") || !EnableControllers(root, "+pids")) {
        SANDBOX_LOGE("failed to prepare pids hierarchy under %{public}s", root.c_str());
        return SANDBOX_ERR_RESOURCE_LIMIT_FAILED;
    }
    const std::string userCgroup = root + "/" + config.currentUserId;
    const std::string bundleCgroup = userCgroup + "/" + config.bundleName;
    const std::string sessionCgroup = bundleCgroup + "/" + config.name;
    SANDBOX_LOGD("pids: session cgroup %{public}s, limit=%{public}s",
        sessionCgroup.c_str(), limit.c_str());
    // Recorded before the directories exist so Remove also removes whatever a
    // half-finished chain left behind.
    sessionPidsCgroupPath_ = sessionCgroup;
    if (!MakeCgroupDir(userCgroup) || !EnableControllers(userCgroup, "+pids") ||
        !MakeCgroupDir(bundleCgroup) || !EnableControllers(bundleCgroup, "+pids") ||
        !MakeCgroupDir(sessionCgroup)) {
        return SANDBOX_ERR_RESOURCE_LIMIT_FAILED;
    }
    /*
     * Written verbatim. The supervising parent stays a member of this cgroup,
     * so the effective task budget is one lower than the requested value; the
     * caller accounts for that rather than getting a hidden adjustment here.
     */
    if (!WriteCgroupValue(sessionCgroup + "/pids.max", limit)) {
        return SANDBOX_ERR_RESOURCE_LIMIT_FAILED;
    }
    if (!JoinCgroup(sessionCgroup)) {
        std::cerr << "Error: join sandbox pids cgroup " << sessionCgroup << " failed" << std::endl;
        return SANDBOX_ERR_RESOURCE_LIMIT_FAILED;
    }
    SANDBOX_LOGI("sandbox pids placed in cgroup %{public}s", sessionCgroup.c_str());
    return SANDBOX_SUCCESS;
}

/*
 * ==================== Reclamation ====================
 *
 * Two questions, two kinds of evidence:
 *   dead      a name whose lock nobody holds          -> RemoveStaleAt
 *   orphaned  a sandbox root that is already gone     -> RemoveOrphans
 * Remove() answers neither: it reclaims the cgroups this launch recorded itself,
 * before its own root goes away. All three end in RemoveSessionLeaf.
 */

// ---- leaf removal, shared by everything below ----

// Remove one session's cgroup leaf; a missing leaf counts as removed. Empty
// parents are left to RemoveOrphans, which walks them every sweep.
static bool RemoveSessionLeaf(const std::string &sessionCgroupPath)
{
    if (rmdir(sessionCgroupPath.c_str()) != 0) {
        if (errno == ENOENT) {
            return true;
        }
        SANDBOX_LOGW("remove stale cgroup %{public}s failed: %{public}s",
            sessionCgroupPath.c_str(), strerror(errno));
        return false;
    }
    SANDBOX_LOGD("removed session cgroup %{public}s", sessionCgroupPath.c_str());
    return true;
}

// ---- the session this launch created ----

// Leave one hierarchy's session cgroup, then remove its leaf.
static void RemoveSessionFromTree(const std::string &treeRoot, std::string &sessionCgroupPath)
{
    if (sessionCgroupPath.empty()) {
        return;
    }
    SANDBOX_LOGD("removing session cgroup %{public}s", sessionCgroupPath.c_str());
    if (!JoinCgroup(treeRoot)) {
        SANDBOX_LOGW("failed to leave cgroup %{public}s before removal", sessionCgroupPath.c_str());
    }
    RemoveSessionLeaf(sessionCgroupPath);
    sessionCgroupPath.clear();
}

void SandboxResources::Remove()
{
    RemoveSessionFromTree(memcgRoot_, sessionMemCgroupPath_);
    RemoveSessionFromTree(pidsRoot_, sessionPidsCgroupPath_);
}

// ---- a session the sweep proved dead ----

// One known <user>/<bundle>/<name> leaf, addressed without walking the trees.
static bool RemoveStaleSessionAt(const std::string &treeRoot, const std::string &userId,
                                 const std::string &bundleName, const std::string &name)
{
    return RemoveSessionLeaf(treeRoot + "/cli_sandbox/" + userId + "/" + bundleName + "/" + name);
}

// Remove the leaf on both hierarchies. Only this bundle is addressed: a root in
// this launch's mount view says nothing about another bundle.
bool SandboxResources::RemoveStaleAt(const std::string &userId, const std::string &bundleName,
                                     const std::string &name)
{
    if (userId.empty() || bundleName.empty() || name.empty()) {
        // A session cgroup cannot exist without an identity, so nothing is stale.
        return true;
    }
    const bool memoryEmpty = RemoveStaleSessionAt(memcgRoot_, userId, bundleName, name);
    const bool pidsEmpty = RemoveStaleSessionAt(pidsRoot_, userId, bundleName, name);
    return memoryEmpty && pidsEmpty;
}

// ---- session cgroups whose sandbox root is already gone ----

/*
 * Direct subdirectories of path, "." and ".." skipped and pseudo-files excluded.
 * A missing directory is an empty but complete listing; one that exists and
 * cannot be read is incomplete, and callers must treat it as "may contain
 * anything", never as "empty".
 */
struct Subdirs {
    std::vector<std::string> names;
    bool complete = false;
};

static Subdirs ReadSubdirs(const std::string &path)
{
    Subdirs out;
    DIR *dir = opendir(path.c_str());
    if (dir == nullptr) {
        if (errno == ENOENT) {
            // Absent counts as empty, and the answer is known.
            out.complete = true;
        } else {
            SANDBOX_LOGW("cannot scan %{public}s: %{public}s", path.c_str(), strerror(errno));
        }
        return out;
    }
    out.complete = true;
    struct dirent *entry = nullptr;
    while ((entry = readdir(dir)) != nullptr) {
        if (std::strcmp(entry->d_name, ".") == 0 || std::strcmp(entry->d_name, "..") == 0 ||
            !IsDirectoryEntry(dirfd(dir), entry)) {
            continue;
        }
        out.names.emplace_back(entry->d_name);
    }
    closedir(dir);
    return out;
}

// Remove the session cgroups of one bundle whose sandbox root is gone.
static void RemoveOrphanSessionsInBundle(const std::string &baseDir, const std::string &bundlePath,
                                         const std::vector<std::string> &sessions, bool &clean)
{
    for (const auto &name : sessions) {
        const std::string sandboxRoot = baseDir + "/" + name;
        if (access(sandboxRoot.c_str(), F_OK) == 0) {
            // A live session, or a dead one whose root the sweep pass still
            // owns: either way not ours to remove.
            continue;
        }
        if (errno != ENOENT) {
            SANDBOX_LOGW("cannot check %{public}s: %{public}s",
                sandboxRoot.c_str(), strerror(errno));
            clean = false;
            continue;
        }
        const std::string sessionCgroupPath = bundlePath + "/" + name;
        if (rmdir(sessionCgroupPath.c_str()) == 0) {
            SANDBOX_LOGD("reclaimed orphan session cgroup %{public}s", sessionCgroupPath.c_str());
        } else if (errno != ENOENT) {
            // Members that outlived the session keep it non-empty.
            SANDBOX_LOGW("remove orphan session cgroup %{public}s failed: %{public}s",
                sessionCgroupPath.c_str(), strerror(errno));
            clean = false;
        }
    }
}

// Remove one <user>/<bundle>'s cgroups whose sandbox root is gone. Other bundles
// are not inspected: a root in this launch's mount view speaks only for them.
static bool RemoveOrphanSessionsInTree(const std::string &treeRoot, const std::string &baseDir,
                                       const std::string &userId, const std::string &bundleName)
{
    const std::string userPath = treeRoot + "/cli_sandbox/" + userId;
    const std::string bundlePath = userPath + "/" + bundleName;
    const Subdirs sessions = ReadSubdirs(bundlePath);
    if (!sessions.complete) {
        // Present but unreadable: cannot prove any of them is an orphan.
        return false;
    }
    bool clean = true;
    RemoveOrphanSessionsInBundle(baseDir, bundlePath, sessions.names, clean);
    return clean;
}

bool SandboxResources::RemoveOrphans(const std::string &baseDir, const std::string &userId,
                                     const std::string &bundleName)
{
    if (userId.empty() || bundleName.empty()) {
        // No identity, so no session of ours can exist in the trees either.
        return true;
    }
    // Both hierarchies are scanned independently; every session owns a leaf in
    // each of them, so both have to be checked.
    const bool memoryClean = RemoveOrphanSessionsInTree(memcgRoot_, baseDir, userId, bundleName);
    const bool pidsClean = RemoveOrphanSessionsInTree(pidsRoot_, baseDir, userId, bundleName);
    return memoryClean && pidsClean;
}

/*
 * ================ SandboxManager steps ================
 */

int SandboxManager::ApplyResourceCgroup()
{
    return resources_.Apply(config_);
}

void SandboxManager::RemoveSessionCgroup()
{
    resources_.Remove();
}

bool SandboxManager::RemoveStaleSessionCgroupAt(const std::string &userId,
                                                const std::string &bundleName,
                                                const std::string &name)
{
    return resources_.RemoveStaleAt(userId, bundleName, name);
}

} // namespace SANDBOX
} // namespace AccessControl
} // namespace OHOS
