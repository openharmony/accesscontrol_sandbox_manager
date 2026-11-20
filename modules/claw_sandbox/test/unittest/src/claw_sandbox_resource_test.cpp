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

#include "claw_sandbox_mount_test.h"
#include "lifecycle_mock_state.h"
#include "sandbox_error.h"

#include <cerrno>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <unistd.h>
#include <vector>

#define private public
#include "sandbox_manager.h"
#undef private

/*
 * Last on purpose: sandbox_log.h #undefs LOG_TAG and LOG_DOMAIN and redefines
 * them, so anything included after it that defines its own takes over.
 */
#include "sandbox_log.h"

using namespace testing::ext;

namespace OHOS {
namespace AccessControl {
namespace SANDBOX {

namespace {
// Paths and pseudo-files RemoveOrphanSessionCgroups001 works on.
struct OrphanCgroupTree {
    std::string memOrphan;
    std::string pidsOrphan;
    std::string memLive;
    std::string pidsLive;
    std::string memBusy;
    std::string pidsBusy;
    std::string memForeign;
    std::string pidsForeign;
    std::vector<std::string> pseudoFiles;
};

bool CreateOrphanCgroupTree(const std::string &memcgRoot, const std::string &pidsRoot,
                            const std::string &baseDir, OrphanCgroupTree &tree)
{
    tree.memOrphan = memcgRoot + "/cli_sandbox/100/com.a/orphan";
    tree.pidsOrphan = pidsRoot + "/cli_sandbox/100/com.a/orphan";
    tree.memLive = memcgRoot + "/cli_sandbox/100/com.a/live";
    tree.pidsLive = pidsRoot + "/cli_sandbox/100/com.a/live";
    tree.memBusy = memcgRoot + "/cli_sandbox/100/com.a/busy";
    tree.pidsBusy = pidsRoot + "/cli_sandbox/100/com.a/busy";
    // Another bundle's leaf: never touched by this launch's sweep.
    tree.memForeign = memcgRoot + "/cli_sandbox/100/com.b/orphan";
    tree.pidsForeign = pidsRoot + "/cli_sandbox/100/com.b/orphan";
    // Pseudo-files inside the bundle dir must not be taken for session cgroups.
    tree.pseudoFiles = {
        memcgRoot + "/cli_sandbox/subtree_control",
        memcgRoot + "/cli_sandbox/100/com.a/cgroup.procs",
        memcgRoot + "/cli_sandbox/100/com.a/subtree_control",
        pidsRoot + "/cli_sandbox/subtree_control",
        pidsRoot + "/cli_sandbox/100/com.a/cgroup.procs",
    };
    std::error_code ec;
    for (const auto &path : {tree.memOrphan, tree.pidsOrphan, tree.memLive, tree.pidsLive,
                             tree.memBusy, tree.pidsBusy, tree.memForeign, tree.pidsForeign,
                             baseDir + "/live"}) {
        std::filesystem::create_directories(path, ec);
        if (ec) {
            return false;
        }
    }
    for (const auto &path : {tree.memBusy + "/keep", tree.pidsBusy + "/keep"}) {
        std::ofstream marker(path);
        if (!marker.is_open()) {
            return false;
        }
    }
    for (const auto &path : tree.pseudoFiles) {
        std::ofstream file(path);
        if (!file.is_open()) {
            return false;
        }
    }
    return true;
}
} // namespace

// Identity shared by the two halves of ApplyResourceCgroup003.
static void SetResourceTestConfig(SandboxManager &manager)
{
    manager.config_.currentUserId = "100";
    manager.config_.bundleName = "com.example";
    manager.config_.name = "abc123";
}

// The identity the private cgroup tests name their leaf with.
void BindResourceIdentity(SandboxManager &manager, const std::string &memcgRoot,
                          const std::string &pidsRoot)
{
    manager.resources_.memcgRoot_ = memcgRoot;
    manager.resources_.pidsRoot_ = pidsRoot;
    manager.config_.currentUserId = "100";
    manager.config_.bundleName = "com.example";
    manager.config_.name = "abc123";
    manager.config_.uid = TEST_UID;
    manager.config_.callerPid = TEST_APP_CALLER_PID;
}

/**
 * @tc.name: ApplyResourceCgroup001
 * @tc.desc: Without a name no session cgroup is built, and the launch still succeeds
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, ApplyResourceCgroup001, TestSize.Level0)
{
    const std::string memcgRoot = MakeTempRoot("memcg_noname");
    const std::string pidsRoot = MakeTempRoot("pids_noname");
    ASSERT_FALSE(memcgRoot.empty());
    ASSERT_FALSE(pidsRoot.empty());
    std::error_code ec;
    ASSERT_TRUE(std::filesystem::create_directories(memcgRoot + "/cli_sandbox", ec));
    ASSERT_TRUE(std::filesystem::create_directories(pidsRoot + "/cli_sandbox", ec));

    SandboxManager manager;
    manager.resources_.memcgRoot_ = memcgRoot;
    manager.resources_.pidsRoot_ = pidsRoot;
    manager.config_.currentUserId = "100";
    manager.config_.bundleName = "com.example";
    manager.config_.uid = TEST_UID;
    manager.config_.callerPid = TEST_APP_CALLER_PID;

    EXPECT_EQ(SANDBOX_SUCCESS, manager.ApplyResourceCgroup());
    EXPECT_TRUE(manager.resources_.sessionMemCgroupPath_.empty());
    EXPECT_TRUE(manager.resources_.sessionPidsCgroupPath_.empty());

    std::filesystem::remove_all(memcgRoot, ec);
    std::filesystem::remove_all(pidsRoot, ec);
}

/**
 * @tc.name: ApplyResourceCgroup002
 * @tc.desc: Limits create a per-session cgroup with the requested knobs
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, ApplyResourceCgroup002, TestSize.Level0)
{
    const std::string memcgRoot = MakeTempRoot("memcg_limits");
    const std::string pidsRoot = MakeTempRoot("pids_limits");
    ASSERT_FALSE(memcgRoot.empty());
    ASSERT_FALSE(pidsRoot.empty());
    // cli_sandbox comes from init on device; the test has to provide it.
    std::error_code ec;
    ASSERT_TRUE(std::filesystem::create_directories(memcgRoot + "/cli_sandbox", ec));
    ASSERT_TRUE(std::filesystem::create_directories(pidsRoot + "/cli_sandbox", ec));
    const std::string expectedLeaf = memcgRoot + "/cli_sandbox/100/com.example/abc123";
    const std::string expectedPidsLeaf = pidsRoot + "/cli_sandbox/100/com.example/abc123";
    {
        SandboxManager manager;
        manager.resources_.memcgRoot_ = memcgRoot;
        manager.resources_.pidsRoot_ = pidsRoot;
        manager.config_.currentUserId = "100";
        manager.config_.bundleName = "com.example";
        manager.config_.uid = TEST_UID;
        manager.config_.name = "abc123";
        manager.config_.memoryLimit = "1048576";
        manager.config_.pidLimit = "8";

        ASSERT_EQ(SANDBOX_SUCCESS, manager.ApplyResourceCgroup());
        EXPECT_EQ(expectedLeaf, manager.resources_.sessionMemCgroupPath_);
        EXPECT_EQ(expectedPidsLeaf, manager.resources_.sessionPidsCgroupPath_);
        EXPECT_EQ("1048576\n", ReadTextFile(expectedLeaf + "/memory.high"));
        EXPECT_EQ("1048576\n", ReadTextFile(expectedLeaf + "/memory.max"));
        EXPECT_EQ("8\n", ReadTextFile(expectedPidsLeaf + "/pids.max"));
        // pids belongs to its own hierarchy, not to the memory one.
        EXPECT_FALSE(std::filesystem::exists(expectedLeaf + "/pids.max"));
        EXPECT_EQ("+memory\n", ReadTextFile(memcgRoot + "/subtree_control"));
        EXPECT_EQ("+pids\n", ReadTextFile(pidsRoot + "/subtree_control"));
        EXPECT_EQ(std::to_string(getpid()) + "\n", ReadTextFile(expectedLeaf + "/cgroup.procs"));
        EXPECT_EQ(std::to_string(getpid()) + "\n", ReadTextFile(expectedPidsLeaf + "/cgroup.procs"));
    }

    std::filesystem::remove_all(memcgRoot, ec);
    std::filesystem::remove_all(pidsRoot, ec);
}

/**
 * @tc.name: ApplyResourceCgroup003
 * @tc.desc: A memory limit only: pids still gets a cgroup, written as "max"
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, ApplyResourceCgroup003, TestSize.Level0)
{
    std::error_code ec;
    const std::string memcgRoot = MakeTempRoot("memcg_only");
    const std::string pidsRoot = MakeTempRoot("pids_only");
    ASSERT_FALSE(memcgRoot.empty());
    ASSERT_FALSE(pidsRoot.empty());
    ASSERT_TRUE(std::filesystem::create_directories(memcgRoot + "/cli_sandbox", ec));
    ASSERT_TRUE(std::filesystem::create_directories(pidsRoot + "/cli_sandbox", ec));
    const std::string memoryLeaf = memcgRoot + "/cli_sandbox/100/com.example/abc123";
    const std::string pidsLeaf = pidsRoot + "/cli_sandbox/100/com.example/abc123";

    SandboxManager manager;
    manager.resources_.memcgRoot_ = memcgRoot;
    manager.resources_.pidsRoot_ = pidsRoot;
    SetResourceTestConfig(manager);
    manager.config_.memoryLimit = "1048576";

    ASSERT_EQ(SANDBOX_SUCCESS, manager.ApplyResourceCgroup());
    EXPECT_EQ(memoryLeaf, manager.resources_.sessionMemCgroupPath_);
    EXPECT_EQ(pidsLeaf, manager.resources_.sessionPidsCgroupPath_);
    EXPECT_EQ("1048576\n", ReadTextFile(memoryLeaf + "/memory.max"));
    EXPECT_EQ("max\n", ReadTextFile(pidsLeaf + "/pids.max"));
    EXPECT_EQ(std::to_string(getpid()) + "\n", ReadTextFile(pidsLeaf + "/cgroup.procs"));

    std::filesystem::remove_all(memcgRoot, ec);
    std::filesystem::remove_all(pidsRoot, ec);
}

/**
 * @tc.name: ApplyResourceCgroup004
 * @tc.desc: A missing hierarchy is skipped without a limit; limits and a
 *           missing bundleName fail instead
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, ApplyResourceCgroup004, TestSize.Level0)
{
    // Neither hierarchy present: no limits is fine, a configured limit is not.
    SandboxManager absent;
    absent.resources_.memcgRoot_ = "/nonexistent_claw_memcg";
    absent.resources_.pidsRoot_ = "/nonexistent_claw_pids";
    absent.config_.bundleName = "com.example";
    EXPECT_EQ(SANDBOX_SUCCESS, absent.ApplyResourceCgroup());
    EXPECT_TRUE(absent.resources_.sessionMemCgroupPath_.empty());
    EXPECT_TRUE(absent.resources_.sessionPidsCgroupPath_.empty());

    SandboxManager absentMemory;
    absentMemory.resources_.memcgRoot_ = "/nonexistent_claw_memcg";
    absentMemory.resources_.pidsRoot_ = "/nonexistent_claw_pids";
    absentMemory.config_.bundleName = "com.example";
    absentMemory.config_.memoryLimit = "8";
    EXPECT_EQ(SANDBOX_ERR_RESOURCE_LIMIT_FAILED, absentMemory.ApplyResourceCgroup());

    SandboxManager absentPids;
    absentPids.resources_.memcgRoot_ = "/nonexistent_claw_memcg";
    absentPids.resources_.pidsRoot_ = "/nonexistent_claw_pids";
    absentPids.config_.bundleName = "com.example";
    absentPids.config_.pidLimit = "8";
    EXPECT_EQ(SANDBOX_ERR_RESOURCE_LIMIT_FAILED, absentPids.ApplyResourceCgroup());

    // A hierarchy that exists cannot place the sandbox without a bundleName.
    const std::string memcgRoot = MakeTempRoot("memcg_no_bundle");
    ASSERT_FALSE(memcgRoot.empty());
    SandboxManager noMemoryBundle;
    noMemoryBundle.resources_.memcgRoot_ = memcgRoot;
    noMemoryBundle.resources_.pidsRoot_ = "/nonexistent_claw_pids";
    noMemoryBundle.config_.memoryLimit = "1";
    EXPECT_EQ(SANDBOX_ERR_RESOURCE_LIMIT_FAILED, noMemoryBundle.ApplyResourceCgroup());

    const std::string pidsRoot = MakeTempRoot("pids_no_bundle");
    ASSERT_FALSE(pidsRoot.empty());
    SandboxManager noPidsBundle;
    noPidsBundle.resources_.memcgRoot_ = "/nonexistent_claw_memcg";
    noPidsBundle.resources_.pidsRoot_ = pidsRoot;
    noPidsBundle.config_.pidLimit = "1";
    EXPECT_EQ(SANDBOX_ERR_RESOURCE_LIMIT_FAILED, noPidsBundle.ApplyResourceCgroup());

    std::error_code ec;
    std::filesystem::remove_all(memcgRoot, ec);
    std::filesystem::remove_all(pidsRoot, ec);
}

/**
 * @tc.name: ApplyResourceCgroup006
 * @tc.desc: A limit without a session name fails in both hierarchies
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, ApplyResourceCgroup006, TestSize.Level0)
{
    const std::string memcgRoot = MakeTempRoot("memcg_no_name");
    const std::string pidsRoot = MakeTempRoot("pids_no_name");
    ASSERT_FALSE(memcgRoot.empty());
    ASSERT_FALSE(pidsRoot.empty());

    SandboxManager memory;
    BindResourceIdentity(memory, memcgRoot, pidsRoot);
    memory.config_.name.clear();
    memory.config_.memoryLimit = "1";
    EXPECT_EQ(SANDBOX_ERR_RESOURCE_LIMIT_FAILED, memory.ApplyResourceCgroup());

    SandboxManager pids;
    BindResourceIdentity(pids, memcgRoot, pidsRoot);
    pids.config_.name.clear();
    pids.config_.pidLimit = "1";
    EXPECT_EQ(SANDBOX_ERR_RESOURCE_LIMIT_FAILED, pids.ApplyResourceCgroup());

    std::error_code ec;
    std::filesystem::remove_all(memcgRoot, ec);
    std::filesystem::remove_all(pidsRoot, ec);
}

/**
 * @tc.name: ApplyResourceCgroup007
 * @tc.desc: A limit that cannot be written or joined fails the launch
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, ApplyResourceCgroup007, TestSize.Level0)
{
    std::error_code ec;
    const std::string noPids = "/nonexistent_claw_pids";

    // The limit knob cannot be written.
    {
        const std::string root = MakeTempRoot("memcg_write_fail");
        ASSERT_FALSE(root.empty());
        const std::string session = root + "/cli_sandbox/100/com.example/abc123";
        ASSERT_TRUE(std::filesystem::create_directories(session + "/memory.high", ec));
        SandboxManager manager;
        BindResourceIdentity(manager, root, noPids);
        manager.config_.memoryLimit = "1";
        EXPECT_EQ(SANDBOX_ERR_RESOURCE_LIMIT_FAILED, manager.ApplyResourceCgroup());
        std::filesystem::remove_all(root, ec);
    }

    // The process cannot join the leaf.
    {
        const std::string root = MakeTempRoot("memcg_join_fail");
        ASSERT_FALSE(root.empty());
        const std::string session = root + "/cli_sandbox/100/com.example/abc123";
        ASSERT_TRUE(std::filesystem::create_directories(session + "/cgroup.procs", ec));
        SandboxManager manager;
        BindResourceIdentity(manager, root, noPids);
        manager.config_.memoryLimit = "1";
        EXPECT_EQ(SANDBOX_ERR_RESOURCE_LIMIT_FAILED, manager.ApplyResourceCgroup());
        std::filesystem::remove_all(root, ec);
    }
}

/**
 * @tc.name: ApplyResourceCgroup008
 * @tc.desc: The pids-side equivalent: hierarchy, limit write and join failures
 *           all fail the launch
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, ApplyResourceCgroup008, TestSize.Level0)
{
    std::error_code ec;
    const std::string noMemcg = "/nonexistent_claw_memcg";

    {
        const std::string root = MakeTempRoot("pids_write_fail");
        ASSERT_FALSE(root.empty());
        const std::string session = root + "/cli_sandbox/100/com.example/abc123";
        ASSERT_TRUE(std::filesystem::create_directories(session + "/pids.max", ec));
        SandboxManager manager;
        BindResourceIdentity(manager, noMemcg, root);
        manager.config_.pidLimit = "1";
        EXPECT_EQ(SANDBOX_ERR_RESOURCE_LIMIT_FAILED, manager.ApplyResourceCgroup());
        std::filesystem::remove_all(root, ec);
    }

    {
        const std::string root = MakeTempRoot("pids_join_fail");
        ASSERT_FALSE(root.empty());
        const std::string session = root + "/cli_sandbox/100/com.example/abc123";
        ASSERT_TRUE(std::filesystem::create_directories(session + "/cgroup.procs", ec));
        SandboxManager manager;
        BindResourceIdentity(manager, noMemcg, root);
        manager.config_.pidLimit = "1";
        EXPECT_EQ(SANDBOX_ERR_RESOURCE_LIMIT_FAILED, manager.ApplyResourceCgroup());
        std::filesystem::remove_all(root, ec);
    }

    {
        const std::string root = MakeTempRoot("pids_root_file");
        ASSERT_FALSE(root.empty());
        const std::string pidsFile = root + "/pids_file";
        {
            std::ofstream file(pidsFile);
            ASSERT_TRUE(file.is_open());
        }
        SandboxManager manager;
        BindResourceIdentity(manager, noMemcg, pidsFile);
        manager.config_.pidLimit = "1";
        EXPECT_EQ(SANDBOX_ERR_RESOURCE_LIMIT_FAILED, manager.ApplyResourceCgroup());
        std::filesystem::remove_all(root, ec);
    }
}

/**
 * @tc.name: ApplyResourceCgroup010
 * @tc.desc: A path component that is a regular file cannot be enabled or named,
 *           and the launch fails at the level it breaks
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, ApplyResourceCgroup010, TestSize.Level0)
{
    std::error_code ec;
    const std::string noPids = "/nonexistent_claw_pids";

    // The hierarchy root itself is not usable.
    {
        const std::string root = MakeTempRoot("memcg_root_file");
        ASSERT_FALSE(root.empty());
        const std::string memcgFile = root + "/memcg_file";
        {
            std::ofstream file(memcgFile);
            ASSERT_TRUE(file.is_open());
        }
        SandboxManager manager;
        BindResourceIdentity(manager, memcgFile, noPids);
        manager.config_.memoryLimit = "1";
        EXPECT_EQ(SANDBOX_ERR_RESOURCE_LIMIT_FAILED, manager.ApplyResourceCgroup());
        std::filesystem::remove_all(root, ec);
    }

    // cli_sandbox exists but is not a directory.
    {
        const std::string root = MakeTempRoot("memcg_cli_file");
        ASSERT_FALSE(root.empty());
        {
            std::ofstream file(root + "/cli_sandbox");
            ASSERT_TRUE(file.is_open());
        }
        SandboxManager manager;
        BindResourceIdentity(manager, root, noPids);
        manager.config_.memoryLimit = "1";
        EXPECT_EQ(SANDBOX_ERR_RESOURCE_LIMIT_FAILED, manager.ApplyResourceCgroup());
        std::filesystem::remove_all(root, ec);
    }

    // The user level exists but is not a directory.
    {
        const std::string root = MakeTempRoot("memcg_user_file");
        ASSERT_FALSE(root.empty());
        ASSERT_TRUE(std::filesystem::create_directories(root + "/cli_sandbox", ec));
        {
            std::ofstream file(root + "/cli_sandbox/100");
            ASSERT_TRUE(file.is_open());
        }
        SandboxManager manager;
        BindResourceIdentity(manager, root, noPids);
        manager.config_.memoryLimit = "1";
        EXPECT_EQ(SANDBOX_ERR_RESOURCE_LIMIT_FAILED, manager.ApplyResourceCgroup());
        std::filesystem::remove_all(root, ec);
    }
}

/**
 * @tc.name: ApplyResourceCgroup011
 * @tc.desc: A pid limit only: memory still gets a cgroup, written as "max"
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, ApplyResourceCgroup011, TestSize.Level0)
{
    std::error_code ec;
    const std::string memcgRoot = MakeTempRoot("memcg_only2");
    const std::string pidsRoot = MakeTempRoot("pids_only2");
    ASSERT_FALSE(memcgRoot.empty());
    ASSERT_FALSE(pidsRoot.empty());
    ASSERT_TRUE(std::filesystem::create_directories(memcgRoot + "/cli_sandbox", ec));
    ASSERT_TRUE(std::filesystem::create_directories(pidsRoot + "/cli_sandbox", ec));
    const std::string memoryLeaf = memcgRoot + "/cli_sandbox/100/com.example/abc123";
    const std::string pidsLeaf = pidsRoot + "/cli_sandbox/100/com.example/abc123";

    SandboxManager manager;
    manager.resources_.memcgRoot_ = memcgRoot;
    manager.resources_.pidsRoot_ = pidsRoot;
    SetResourceTestConfig(manager);
    manager.config_.pidLimit = "4";

    ASSERT_EQ(SANDBOX_SUCCESS, manager.ApplyResourceCgroup());
    EXPECT_EQ(memoryLeaf, manager.resources_.sessionMemCgroupPath_);
    EXPECT_EQ(pidsLeaf, manager.resources_.sessionPidsCgroupPath_);
    EXPECT_EQ("max\n", ReadTextFile(memoryLeaf + "/memory.max"));
    EXPECT_EQ("4\n", ReadTextFile(pidsLeaf + "/pids.max"));
    EXPECT_EQ(std::to_string(getpid()) + "\n", ReadTextFile(memoryLeaf + "/cgroup.procs"));

    std::filesystem::remove_all(memcgRoot, ec);
    std::filesystem::remove_all(pidsRoot, ec);
}

/**
 * @tc.name: RemoveSessionCgroup001
 * @tc.desc: Cleanup removes the session cgroup leaf; empty parents stay
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, RemoveSessionCgroup001, TestSize.Level0)
{
    const std::string memcgRoot = MakeTempRoot("memcg_remove");
    const std::string pidsRoot = MakeTempRoot("pids_remove");
    ASSERT_FALSE(memcgRoot.empty());
    ASSERT_FALSE(pidsRoot.empty());
    const std::string memcgLeaf = memcgRoot + "/cli_sandbox/100/com.example/abc";
    const std::string pidsLeaf = pidsRoot + "/cli_sandbox/100/com.example/abc";
    std::error_code ec;
    ASSERT_TRUE(std::filesystem::create_directories(memcgLeaf, ec));
    ASSERT_TRUE(std::filesystem::create_directories(pidsLeaf, ec));

    {
        SandboxManager manager;
        manager.resources_.memcgRoot_ = memcgRoot;
        manager.resources_.pidsRoot_ = pidsRoot;
        manager.resources_.sessionMemCgroupPath_ = memcgLeaf;
        manager.resources_.sessionPidsCgroupPath_ = pidsLeaf;
        manager.Cleanup();

        EXPECT_FALSE(std::filesystem::exists(memcgLeaf, ec));
        // Empty parents are left to the sweep's orphan pass.
        EXPECT_TRUE(std::filesystem::exists(memcgRoot + "/cli_sandbox/100/com.example", ec));
        EXPECT_TRUE(std::filesystem::exists(memcgRoot + "/cli_sandbox/100", ec));

        EXPECT_FALSE(std::filesystem::exists(pidsLeaf, ec));
        EXPECT_TRUE(std::filesystem::exists(pidsRoot + "/cli_sandbox/100/com.example", ec));
        EXPECT_TRUE(std::filesystem::exists(pidsRoot + "/cli_sandbox/100", ec));
    }
    std::filesystem::remove_all(memcgRoot, ec);
    std::filesystem::remove_all(pidsRoot, ec);
}

/**
 * @tc.name: RemoveSessionCgroup002
 * @tc.desc: A failed move back to the hierarchy root and a cgroup that cannot be
 *           removed are both reported, not fatal
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, RemoveSessionCgroup002, TestSize.Level0)
{
    const std::string root = MakeTempRoot("remove_session_fail");
    ASSERT_FALSE(root.empty());
    const std::string memcgFile = root + "/memcg_file";
    {
        std::ofstream file(memcgFile);
        ASSERT_TRUE(file.is_open());
    }
    const std::string session = root + "/cli_sandbox/100/com.example/sess";
    std::error_code ec;
    ASSERT_TRUE(std::filesystem::create_directories(session, ec));
    {
        std::ofstream keep(session + "/keep");
        ASSERT_TRUE(keep.is_open());
    }

    SandboxManager manager;
    manager.resources_.memcgRoot_ = memcgFile;
    manager.resources_.pidsRoot_ = root + "/pids";
    manager.resources_.sessionMemCgroupPath_ = session;
    manager.Cleanup();
    EXPECT_TRUE(std::filesystem::exists(session, ec));

    std::filesystem::remove_all(root, ec);
}

/**
 * @tc.name: RemoveOrphanSessionCgroups001
 * @tc.desc: Session cgroups are reclaimed only when their sandbox root is gone
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, RemoveOrphanSessionCgroups001, TestSize.Level0)
{
    const std::string memcgRoot = MakeTempRoot("memcg_orphan");
    const std::string pidsRoot = MakeTempRoot("pids_orphan");
    const std::string baseDir = MakeTempRoot("base_orphan");
    ASSERT_FALSE(memcgRoot.empty());
    ASSERT_FALSE(pidsRoot.empty());
    ASSERT_FALSE(baseDir.empty());
    OrphanCgroupTree tree;
    ASSERT_TRUE(CreateOrphanCgroupTree(memcgRoot, pidsRoot, baseDir, tree));

    SandboxManager manager;
    manager.resources_.memcgRoot_ = memcgRoot;
    manager.resources_.pidsRoot_ = pidsRoot;
    std::error_code ec;
    // The busy cgroup cannot be emptied, so the pass reports it.
    EXPECT_FALSE(manager.resources_.RemoveOrphans(baseDir, "100", "com.a"));
    EXPECT_FALSE(std::filesystem::exists(tree.memOrphan, ec));
    EXPECT_FALSE(std::filesystem::exists(tree.pidsOrphan, ec));
    // A session root keeps its cgroup even when empty.
    EXPECT_TRUE(std::filesystem::exists(tree.memLive, ec));
    EXPECT_TRUE(std::filesystem::exists(tree.pidsLive, ec));
    EXPECT_TRUE(std::filesystem::exists(tree.memBusy, ec));
    EXPECT_TRUE(std::filesystem::exists(tree.pidsBusy, ec));
    // Another bundle is never inspected, even though its root is equally gone.
    EXPECT_TRUE(std::filesystem::exists(tree.memForeign, ec));
    EXPECT_TRUE(std::filesystem::exists(tree.pidsForeign, ec));
    for (const auto &path : tree.pseudoFiles) {
        EXPECT_TRUE(std::filesystem::exists(path, ec));
    }

    // Once the root is gone the same cgroup becomes an orphan.
    ASSERT_TRUE(std::filesystem::remove(baseDir + "/live", ec));
    EXPECT_FALSE(manager.resources_.RemoveOrphans(baseDir, "100", "com.a"));
    EXPECT_FALSE(std::filesystem::exists(tree.memLive, ec));
    EXPECT_FALSE(std::filesystem::exists(tree.pidsLive, ec));
    EXPECT_TRUE(std::filesystem::exists(tree.memBusy, ec));
    EXPECT_TRUE(std::filesystem::exists(tree.pidsBusy, ec));

    // No identity: nothing of ours can exist in the trees either.
    EXPECT_TRUE(manager.resources_.RemoveOrphans(baseDir, "", "com.a"));

    std::filesystem::remove_all(memcgRoot, ec);
    std::filesystem::remove_all(pidsRoot, ec);
    std::filesystem::remove_all(baseDir, ec);
}

/**
 * @tc.name: RemoveOrphanSessionCgroups002
 * @tc.desc: A hierarchy that cannot be scanned is reported, never treated as empty
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, RemoveOrphanSessionCgroups002, TestSize.Level0)
{
    const std::string root = MakeTempRoot("cgroup_unreadable");
    ASSERT_FALSE(root.empty());
    const std::string memcgFile = root + "/memcg_file";
    const std::string pidsFile = root + "/pids_file";
    {
        std::ofstream memcg(memcgFile);
        ASSERT_TRUE(memcg.is_open());
    }
    {
        std::ofstream pids(pidsFile);
        ASSERT_TRUE(pids.is_open());
    }

    SandboxManager manager;
    manager.resources_.memcgRoot_ = memcgFile;
    manager.resources_.pidsRoot_ = pidsFile;
    EXPECT_FALSE(manager.resources_.RemoveOrphans(root, "100", "com.a"));
    EXPECT_FALSE(manager.RemoveStaleSessionCgroupAt("100", "com.a", "abcdef"));

    std::error_code ec;
    std::filesystem::remove_all(root, ec);
}

/**
 * @tc.name: ApplyResourceCgroup012
 * @tc.desc: Without a limit an unbuildable session cgroup is skipped, not fatal
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, ApplyResourceCgroup012, TestSize.Level0)
{
    std::error_code ec;
    // cli_sandbox is created by init; without it the leaf cannot be built, and
    // with no limit that is accounting only.
    const std::string memcgRoot = MakeTempRoot("memcg_swallow");
    ASSERT_FALSE(memcgRoot.empty());
    SandboxManager memory;
    BindResourceIdentity(memory, memcgRoot, "/nonexistent_claw_pids");
    EXPECT_EQ(SANDBOX_SUCCESS, memory.ApplyResourceCgroup());

    const std::string pidsRoot = MakeTempRoot("pids_swallow");
    ASSERT_FALSE(pidsRoot.empty());
    SandboxManager pids;
    BindResourceIdentity(pids, "/nonexistent_claw_memcg", pidsRoot);
    EXPECT_EQ(SANDBOX_SUCCESS, pids.ApplyResourceCgroup());

    std::filesystem::remove_all(memcgRoot, ec);
    std::filesystem::remove_all(pidsRoot, ec);
}

/**
 * @tc.name: ApplyResourceCgroup013
 * @tc.desc: Without a limit and without a bundleName no per-session cgroup is created
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, ApplyResourceCgroup013, TestSize.Level0)
{
    std::error_code ec;
    const std::string memcgRoot = MakeTempRoot("memcg_empty_bundle");
    const std::string pidsRoot = MakeTempRoot("pids_empty_bundle");
    ASSERT_FALSE(memcgRoot.empty());
    ASSERT_FALSE(pidsRoot.empty());
    ASSERT_TRUE(std::filesystem::create_directories(memcgRoot + "/cli_sandbox", ec));
    ASSERT_TRUE(std::filesystem::create_directories(pidsRoot + "/cli_sandbox", ec));

    SandboxManager manager;
    BindResourceIdentity(manager, memcgRoot, pidsRoot);
    manager.config_.bundleName.clear();
    EXPECT_EQ(SANDBOX_SUCCESS, manager.ApplyResourceCgroup());
    EXPECT_TRUE(manager.resources_.sessionMemCgroupPath_.empty());
    EXPECT_TRUE(manager.resources_.sessionPidsCgroupPath_.empty());

    std::filesystem::remove_all(memcgRoot, ec);
    std::filesystem::remove_all(pidsRoot, ec);
}

/**
 * @tc.name: ApplyResourceCgroup014
 * @tc.desc: memory.high writable but memory.max not: the second knob fails the launch
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, ApplyResourceCgroup014, TestSize.Level0)
{
    std::error_code ec;
    const std::string root = MakeTempRoot("memcg_max_knob");
    ASSERT_FALSE(root.empty());
    ASSERT_TRUE(std::filesystem::create_directories(root + "/cli_sandbox", ec));
    const std::string session = root + "/cli_sandbox/100/com.example/abc123";
    ASSERT_TRUE(std::filesystem::create_directories(session + "/memory.max", ec));

    SandboxManager manager;
    BindResourceIdentity(manager, root, "/nonexistent_claw_pids");
    manager.config_.memoryLimit = "1";
    EXPECT_EQ(SANDBOX_ERR_RESOURCE_LIMIT_FAILED, manager.ApplyResourceCgroup());
    // The first knob was written before the second one failed.
    EXPECT_EQ("1\n", ReadTextFile(session + "/memory.high"));

    std::filesystem::remove_all(root, ec);
}

/**
 * @tc.name: ApplyResourceCgroup015
 * @tc.desc: A non-directory cli_sandbox on the pids side fails a limited launch
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, ApplyResourceCgroup015, TestSize.Level0)
{
    std::error_code ec;
    const std::string root = MakeTempRoot("pids_cli_file");
    ASSERT_FALSE(root.empty());
    {
        std::ofstream cli(root + "/cli_sandbox");
        ASSERT_TRUE(cli.is_open());
    }

    SandboxManager manager;
    BindResourceIdentity(manager, "/nonexistent_claw_memcg", root);
    manager.config_.pidLimit = "1";
    EXPECT_EQ(SANDBOX_ERR_RESOURCE_LIMIT_FAILED, manager.ApplyResourceCgroup());

    std::filesystem::remove_all(root, ec);
}

/**
 * @tc.name: RemoveStaleSessionCgroup003
 * @tc.desc: A busy pids leaf still blocks the answer while the memory leaf goes
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, RemoveStaleSessionCgroup003, TestSize.Level0)
{
    const std::string memcgRoot = MakeTempRoot("memcg_stale_pids");
    const std::string pidsRoot = MakeTempRoot("pids_stale_pids");
    ASSERT_FALSE(memcgRoot.empty());
    ASSERT_FALSE(pidsRoot.empty());
    const std::string memLeaf = memcgRoot + "/cli_sandbox/100/com.a/sess";
    const std::string pidsLeaf = pidsRoot + "/cli_sandbox/100/com.a/sess";
    std::error_code ec;
    ASSERT_TRUE(std::filesystem::create_directories(memLeaf, ec));
    ASSERT_TRUE(std::filesystem::create_directories(pidsLeaf, ec));
    {
        std::ofstream keep(pidsLeaf + "/keep");
        ASSERT_TRUE(keep.is_open());
    }

    SandboxManager manager;
    manager.resources_.memcgRoot_ = memcgRoot;
    manager.resources_.pidsRoot_ = pidsRoot;
    EXPECT_FALSE(manager.RemoveStaleSessionCgroupAt("100", "com.a", "sess"));
    EXPECT_FALSE(std::filesystem::exists(memLeaf, ec));
    EXPECT_TRUE(std::filesystem::exists(pidsLeaf, ec));

    std::filesystem::remove_all(memcgRoot, ec);
    std::filesystem::remove_all(pidsRoot, ec);
}

/**
 * @tc.name: RemoveOrphanSessionCgroups003
 * @tc.desc: An orphan pass reports a busy pids leaf after reclaiming the memory one
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, RemoveOrphanSessionCgroups003, TestSize.Level0)
{
    const std::string memcgRoot = MakeTempRoot("memcg_orphan_pids");
    const std::string pidsRoot = MakeTempRoot("pids_orphan_pids");
    const std::string baseDir = MakeTempRoot("base_orphan_pids");
    ASSERT_FALSE(memcgRoot.empty());
    ASSERT_FALSE(pidsRoot.empty());
    ASSERT_FALSE(baseDir.empty());
    const std::string memLeaf = memcgRoot + "/cli_sandbox/100/com.a/gone";
    const std::string pidsLeaf = pidsRoot + "/cli_sandbox/100/com.a/gone";
    std::error_code ec;
    ASSERT_TRUE(std::filesystem::create_directories(memLeaf, ec));
    ASSERT_TRUE(std::filesystem::create_directories(pidsLeaf, ec));
    {
        std::ofstream keep(pidsLeaf + "/keep");
        ASSERT_TRUE(keep.is_open());
    }

    SandboxManager manager;
    manager.resources_.memcgRoot_ = memcgRoot;
    manager.resources_.pidsRoot_ = pidsRoot;
    // No sandbox root: both leaves are orphans, but only the empty one can go.
    EXPECT_FALSE(manager.resources_.RemoveOrphans(baseDir, "100", "com.a"));
    EXPECT_FALSE(std::filesystem::exists(memLeaf, ec));
    EXPECT_TRUE(std::filesystem::exists(pidsLeaf, ec));

    std::filesystem::remove_all(memcgRoot, ec);
    std::filesystem::remove_all(pidsRoot, ec);
    std::filesystem::remove_all(baseDir, ec);
}

/**
 * @tc.name: ApplyResourceCgroup016
 * @tc.desc: A mkdir that fails at each memory level fails the launch
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, ApplyResourceCgroup016, TestSize.Level0)
{
    std::error_code ec;
    const std::string root = MakeTempRoot("memcg_mkdir_fail");
    ASSERT_FALSE(root.empty());
    ASSERT_TRUE(std::filesystem::create_directories(root + "/cli_sandbox", ec));
    const std::string user = root + "/cli_sandbox/100";
    const std::string failedLevels[] = {user, user + "/com.example", user + "/com.example/abc123"};

    ScopedLifecycleMock mock;
    for (const auto &level : failedLevels) {
        g_lifecycleMockState.failMkdirPrefix = level;
        SandboxManager manager;
        BindResourceIdentity(manager, root, "/nonexistent_claw_pids");
        manager.config_.memoryLimit = "1";
        EXPECT_EQ(SANDBOX_ERR_RESOURCE_LIMIT_FAILED, manager.ApplyResourceCgroup());
    }

    std::filesystem::remove_all(root, ec);
}

/**
 * @tc.name: ApplyResourceCgroup017
 * @tc.desc: The same mkdir failure at each pids level fails the launch
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, ApplyResourceCgroup017, TestSize.Level0)
{
    std::error_code ec;
    const std::string root = MakeTempRoot("pids_mkdir_fail");
    ASSERT_FALSE(root.empty());
    ASSERT_TRUE(std::filesystem::create_directories(root + "/cli_sandbox", ec));
    const std::string user = root + "/cli_sandbox/100";
    const std::string failedLevels[] = {user, user + "/com.example", user + "/com.example/abc123"};

    ScopedLifecycleMock mock;
    for (const auto &level : failedLevels) {
        g_lifecycleMockState.failMkdirPrefix = level;
        SandboxManager manager;
        BindResourceIdentity(manager, "/nonexistent_claw_memcg", root);
        manager.config_.pidLimit = "1";
        EXPECT_EQ(SANDBOX_ERR_RESOURCE_LIMIT_FAILED, manager.ApplyResourceCgroup());
    }

    std::filesystem::remove_all(root, ec);
}

/**
 * @tc.name: ApplyResourceCgroup018
 * @tc.desc: A short write to a knob is a failure, not a silent success
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, ApplyResourceCgroup018, TestSize.Level0)
{
    std::error_code ec;
    const std::string root = MakeTempRoot("memcg_short_write");
    ASSERT_FALSE(root.empty());
    ASSERT_TRUE(std::filesystem::create_directories(root + "/cli_sandbox", ec));

    ScopedLifecycleMock mock;
    g_lifecycleMockState.shortWriteContent = "1\n";
    SandboxManager manager;
    BindResourceIdentity(manager, root, "/nonexistent_claw_pids");
    manager.config_.memoryLimit = "1";
    EXPECT_EQ(SANDBOX_ERR_RESOURCE_LIMIT_FAILED, manager.ApplyResourceCgroup());

    std::filesystem::remove_all(root, ec);
}

/**
 * @tc.name: ApplyResourceCgroup019
 * @tc.desc: A bundle level that is a regular file cannot be enabled on either tree
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, ApplyResourceCgroup019, TestSize.Level0)
{
    std::error_code ec;
    const std::string memcgRoot = MakeTempRoot("memcg_bundle_file");
    ASSERT_FALSE(memcgRoot.empty());
    ASSERT_TRUE(std::filesystem::create_directories(memcgRoot + "/cli_sandbox/100", ec));
    {
        std::ofstream bundle(memcgRoot + "/cli_sandbox/100/com.example");
        ASSERT_TRUE(bundle.is_open());
    }
    SandboxManager memory;
    BindResourceIdentity(memory, memcgRoot, "/nonexistent_claw_pids");
    memory.config_.memoryLimit = "1";
    EXPECT_EQ(SANDBOX_ERR_RESOURCE_LIMIT_FAILED, memory.ApplyResourceCgroup());
    std::filesystem::remove_all(memcgRoot, ec);

    const std::string pidsRoot = MakeTempRoot("pids_bundle_file");
    ASSERT_FALSE(pidsRoot.empty());
    ASSERT_TRUE(std::filesystem::create_directories(pidsRoot + "/cli_sandbox/100", ec));
    {
        std::ofstream bundle(pidsRoot + "/cli_sandbox/100/com.example");
        ASSERT_TRUE(bundle.is_open());
    }
    SandboxManager pids;
    BindResourceIdentity(pids, "/nonexistent_claw_memcg", pidsRoot);
    pids.config_.pidLimit = "1";
    EXPECT_EQ(SANDBOX_ERR_RESOURCE_LIMIT_FAILED, pids.ApplyResourceCgroup());
    std::filesystem::remove_all(pidsRoot, ec);
}

/**
 * @tc.name: RemoveOrphanSessionCgroups004
 * @tc.desc: An unreadable root path is reported, never treated as gone
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, RemoveOrphanSessionCgroups004, TestSize.Level0)
{
    const std::string memcgRoot = MakeTempRoot("memcg_access_fail");
    const std::string baseDir = MakeTempRoot("base_access_fail");
    ASSERT_FALSE(memcgRoot.empty());
    ASSERT_FALSE(baseDir.empty());
    const std::string memLeaf = memcgRoot + "/cli_sandbox/100/com.a/gone";
    std::error_code ec;
    ASSERT_TRUE(std::filesystem::create_directories(memLeaf, ec));

    SandboxManager manager;
    manager.resources_.memcgRoot_ = memcgRoot;
    manager.resources_.pidsRoot_ = "/nonexistent_claw_pids";
    ScopedLifecycleMock mock;
    g_lifecycleMockState.failAccessPath = baseDir + "/gone";
    // The root cannot be inspected, so nothing is proven about it.
    EXPECT_FALSE(manager.resources_.RemoveOrphans(baseDir, "100", "com.a"));
    EXPECT_TRUE(std::filesystem::exists(memLeaf, ec));

    std::filesystem::remove_all(memcgRoot, ec);
    std::filesystem::remove_all(baseDir, ec);
}
} // namespace SANDBOX
} // namespace AccessControl
} // namespace OHOS
