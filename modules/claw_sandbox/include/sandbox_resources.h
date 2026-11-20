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

#ifndef CLAW_SANDBOX_RESOURCES_H
#define CLAW_SANDBOX_RESOURCES_H

#include <string>

namespace OHOS {
namespace AccessControl {
namespace SANDBOX {

struct SandboxConfig;

// Mount point of the memory cgroup hierarchy.
constexpr const char *MEMCG_ROOT = "/dev/memcg";

// Mount point of the pids cgroup hierarchy. Memory and pids are separate
// hierarchies on this platform, each with its own cli_sandbox tree.
constexpr const char *PIDS_ROOT = "/dev/pids";

/*
 * Joins the sandbox to its cgroup hierarchies before the fork and reclaims the
 * session cgroups afterwards. Memory and pids are independent hierarchies, both
 * rooted at a cli_sandbox directory that init creates at boot; this class builds
 * and joins one cgroup per session, whose knobs carry the configured limit or
 * "max" when none was given.
 */
class SandboxResources {
public:
    // Join both hierarchies. A configured limit that cannot be applied fails
    // the launch instead of being dropped.
    int Apply(const SandboxConfig &config);

    // Leave and remove the session cgroups recorded by Apply. Empty parents are
    // left to RemoveOrphans. Safe when Apply was never called.
    void Remove();

    // Remove one leaf whose <user>/<bundle> is known: four rmdir calls instead of
    // a walk of both trees. Only that bundle is inspected, because the sandbox
    // root the caller judges liveness by lives in its own mount view and says
    // nothing about another bundle. False when the leaf is still non-empty or
    // cannot be removed; an incomplete identity counts as nothing to remove.
    bool RemoveStaleAt(const std::string &userId, const std::string &bundleName,
                       const std::string &name);

    // Remove the session cgroups of this <user>/<bundle> whose sandbox root is
    // gone. A root is created before its cgroups and removed only after they are
    // reclaimed, so a cgroup without its root has no owner. False when such a
    // cgroup still has members or cannot be inspected.
    bool RemoveOrphans(const std::string &baseDir, const std::string &userId,
                       const std::string &bundleName);

    // Exposed for the unit tests, which point the roots at temp dirs.
    std::string memcgRoot_ = MEMCG_ROOT;
    std::string pidsRoot_ = PIDS_ROOT;
    // Session leaf of each hierarchy, recorded once the tree exists.
    std::string sessionMemCgroupPath_;
    std::string sessionPidsCgroupPath_;

private:
    // Build the per-session cgroup. Knobs are written as "max" when no limit was
    // configured, so every session has a cgroup the sweep can judge; a failure to
    // build it fails the launch only when a limit was asked for.
    int ApplyMemory(const SandboxConfig &config);
    int ApplyPids(const SandboxConfig &config);
    // Build the per-session tree with the given limit ("max" or a configured
    // value). Any failure is returned; the caller decides what it means.
    int ApplyMemorySession(const SandboxConfig &config, const std::string &limit);
    int ApplyPidsSession(const SandboxConfig &config, const std::string &limit);
};

} // namespace SANDBOX
} // namespace AccessControl
} // namespace OHOS
#endif // CLAW_SANDBOX_RESOURCES_H
