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
#include "sandbox_utils.h"
#include "sandbox_test_privileged.h"
#include "sandbox_mock_state.h"
#include <sys/mount.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <utility>
#include <vector>

#define private public
#include "sandbox_manager.h"
#undef private

/*
 * Last on purpose. sandbox_log.h #undefs LOG_TAG and LOG_DOMAIN and redefines
 * them, and those are plain macros read where SANDBOX_LOGx is written, not
 * settings applied once. Any header included after this one that defines its own
 * LOG_TAG silently takes over, and the log lines go out under someone else's tag
 * and domain - which looks exactly like logging being broken.
 */
#include "sandbox_log.h"

using namespace testing::ext;

namespace OHOS {
namespace AccessControl {
namespace SANDBOX {

// The high half of an AccessTokenIDEx. It gates nothing - ValidateTokenType
// masks it off - so it is here only to keep the test tokens shaped like real ones.
static constexpr uint64_t TEST_TOKEN_ID_HIGH_BIT = (static_cast<uint64_t>(1) << 32);

static constexpr uint64_t TEST_HAP_TOKEN_ID = TEST_TOKEN_ID_HIGH_BIT | 0x200D000D;

static constexpr pid_t TEST_CALLER_PID = 1000;
// A byte splits into two hex digits.
static constexpr int HEX_NIBBLE_SHIFT = 4;
static constexpr unsigned char HEX_LOW_NIBBLE_MASK = 0x0F;

// A directory this test can actually create in. Probed rather than assumed: /tmp
// is not writable everywhere this suite runs.
std::string MakeTempRoot(const std::string &tag)
{
    const char *tmpDir = getenv("TMPDIR");
    const char *candidates[] = {tmpDir, "/data/local/tmp", "/data", "/tmp", "."};
    for (const char *dir : candidates) {
        if (dir == nullptr || dir[0] == '\0') {
            continue;
        }
        std::string path = std::string(dir) + "/claw_" + tag + "_" + std::to_string(getpid());
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
        if (std::filesystem::create_directories(path, ec)) {
            return path;
        }
    }
    return "";
}

// SandboxDirGuard helper (needed for file/directory based tests)
class SandboxDirGuard {
public:
    static bool Exists(const std::string &path)
    {
        std::error_code ec;
        return std::filesystem::exists(path, ec);
    }

    static std::string HexEncode(const std::string &text)
    {
        static const char digits[] = "0123456789abcdef";
        std::string out;
        for (unsigned char c : text) {
            out.push_back(digits[c >> HEX_NIBBLE_SHIFT]);
            out.push_back(digits[c & HEX_LOW_NIBBLE_MASK]);
        }
        return out;
    }

    explicit SandboxDirGuard(const std::string &suffix)
        : SandboxDirGuard(suffix, "/mnt/sandbox/claw_ut_" +
            std::to_string(getpid()) + "_" + suffix)
    {}

    // Guards that have to see each other's roots (the sweep tests) share a base.
    SandboxDirGuard(const std::string &suffix, const std::string &baseDir)
        : sandboxDir_("/mnt/sandbox"),
          baseDir_(baseDir),
          // The name doubles as a session id; any safe directory name works here.
          rootPath_(baseDir + "/" + HexEncode("cf" + std::to_string(getpid()) + "_" + suffix)),
          sandboxDirExisted_(Exists(sandboxDir_)),
          baseDirExisted_(Exists(baseDir))
    {}

    ~SandboxDirGuard()
    {
        RemoveOwnedRoot();
        RemoveCreatedEmptyDir(baseDir_, baseDirExisted_);
        RemoveCreatedEmptyDir(sandboxDir_, sandboxDirExisted_);
    }

    const std::string &RootPath() const
    {
        return rootPath_;
    }

    const std::string &BaseDir() const
    {
        return baseDir_;
    }

    // Point the manager at this guard's base instead of the real one, and keep
    // the sweep out of the real cgroup hierarchies.
    void Bind(SandboxManager &manager) const
    {
        manager.sandboxBaseDir_ = baseDir_;
        manager.resources_.memcgRoot_ = baseDir_ + "/memcg";
        manager.resources_.pidsRoot_ = baseDir_ + "/pids";
    }

    std::string Name() const
    {
        return std::filesystem::path(rootPath_).filename().string();
    }

    void TrackCreatedRoot(const std::string &path)
    {
        rootPath_ = path;
    }

    bool MountRootExists() const
    {
        return Exists("/mnt");
    }

private:
    bool IsUnderBase() const
    {
        const std::string prefix = baseDir_ + "/";
        return rootPath_.compare(0, prefix.size(), prefix) == 0;
    }

    void RemoveOwnedRoot() const
    {
        if (!IsUnderBase()) {
            return;
        }
        std::error_code ec;
        std::filesystem::remove_all(rootPath_, ec);
        // The session lock that goes with the root.
        std::filesystem::remove(rootPath_ + ".lock", ec);
    }

    static void RemoveCreatedEmptyDir(const std::string &path, bool existedBefore)
    {
        if (existedBefore) {
            return;
        }
        std::error_code ec;
        if (std::filesystem::is_directory(path, ec) && std::filesystem::is_empty(path, ec)) {
            std::filesystem::remove(path, ec);
        }
    }

    const std::string sandboxDir_;
    const std::string baseDir_;
    std::string rootPath_;
    const bool sandboxDirExisted_;
    const bool baseDirExisted_;
};

void ClawSandboxMountTest::SetUpTestCase() {}
void ClawSandboxMountTest::TearDownTestCase() {}
void ClawSandboxMountTest::SetUp() {}
void ClawSandboxMountTest::TearDown() {}

/**
 * @tc.name: ConvertMountFlags001
 * @tc.desc: ConvertMountFlags maps flag names to mount flags
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, ConvertMountFlags001, TestSize.Level0)
{
    // Empty flags
    EXPECT_EQ(0UL, SandboxManager::ConvertMountFlags({}));
    // Single lowercase flags
    EXPECT_EQ(static_cast<unsigned long>(MS_BIND),
        SandboxManager::ConvertMountFlags({"bind"}));
    EXPECT_EQ(static_cast<unsigned long>(MS_REC),
        SandboxManager::ConvertMountFlags({"rec"}));
    EXPECT_EQ(static_cast<unsigned long>(MS_RDONLY),
        SandboxManager::ConvertMountFlags({"rdonly"}));
    EXPECT_EQ(static_cast<unsigned long>(MS_RDONLY),
        SandboxManager::ConvertMountFlags({"ro"}));
    EXPECT_EQ(static_cast<unsigned long>(MS_SLAVE),
        SandboxManager::ConvertMountFlags({"slave"}));
    EXPECT_EQ(static_cast<unsigned long>(MS_SHARED),
        SandboxManager::ConvertMountFlags({"shared"}));
    EXPECT_EQ(static_cast<unsigned long>(MS_PRIVATE),
        SandboxManager::ConvertMountFlags({"private"}));
    EXPECT_EQ(static_cast<unsigned long>(MS_NOSUID),
        SandboxManager::ConvertMountFlags({"nosuid"}));
    EXPECT_EQ(static_cast<unsigned long>(MS_NODEV),
        SandboxManager::ConvertMountFlags({"nodev"}));
    EXPECT_EQ(static_cast<unsigned long>(MS_NOEXEC),
        SandboxManager::ConvertMountFlags({"noexec"}));
    // Unknown flag name
    EXPECT_EQ(0UL, SandboxManager::ConvertMountFlags({"unknown_flag"}));
    // Combined flags
    EXPECT_EQ(static_cast<unsigned long>(MS_BIND | MS_REC | MS_RDONLY),
        SandboxManager::ConvertMountFlags({"bind", "rec", "rdonly"}));
    // MS_* style aliases
    EXPECT_EQ(static_cast<unsigned long>(MS_BIND | MS_REC),
        SandboxManager::ConvertMountFlags({"MS_BIND", "MS_REC"}));
}

/**
 * @tc.name: ConvertMountFlags015
 * @tc.desc: ConvertMountFlags handles remaining lowercase mount flag names
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, ConvertMountFlags015, TestSize.Level0)
{
    const std::pair<std::string, unsigned long> cases[] = {
        {"move", MS_MOVE},
        {"unbindable", MS_UNBINDABLE},
        {"remount", MS_REMOUNT},
        {"noatime", MS_NOATIME},
        {"lazytime", MS_LAZYTIME},
    };

    for (const auto &item : cases) {
        SCOPED_TRACE(item.first);
        EXPECT_EQ(item.second, SandboxManager::ConvertMountFlags({item.first}));
    }
}

/**
 * @tc.name: ConvertMountFlags016
 * @tc.desc: ConvertMountFlags handles MS_* style aliases for non-bind flags
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, ConvertMountFlags016, TestSize.Level0)
{
    const std::pair<std::string, unsigned long> cases[] = {
        {"MS_MOVE", MS_MOVE},
        {"MS_SLAVE", MS_SLAVE},
        {"MS_RDONLY", MS_RDONLY},
        {"MS_SHARED", MS_SHARED},
        {"MS_UNBINDABLE", MS_UNBINDABLE},
        {"MS_REMOUNT", MS_REMOUNT},
        {"MS_NOSUID", MS_NOSUID},
        {"MS_NODEV", MS_NODEV},
        {"MS_NOEXEC", MS_NOEXEC},
        {"MS_NOATIME", MS_NOATIME},
        {"MS_LAZYTIME", MS_LAZYTIME},
        {"MS_PRIVATE", MS_PRIVATE},
    };

    for (const auto &item : cases) {
        SCOPED_TRACE(item.first);
        EXPECT_EQ(item.second, SandboxManager::ConvertMountFlags({item.first}));
    }
}

/**
 * @tc.name: CreateDir001
 * @tc.desc: CreateDir creates nested sandbox directory and can be rolled back
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, CreateDir001, TestSize.Level0)
{
    SandboxDirGuard guard("create_dir");
    ASSERT_TRUE(guard.MountRootExists());

    SandboxManager manager;
    int ret = manager.CreateDir(guard.RootPath() + "/nested");
    EXPECT_EQ(SANDBOX_SUCCESS, ret);
    EXPECT_TRUE(SandboxDirGuard::Exists(guard.RootPath() + "/nested"));

    // Creating it again is not an error: every component already exists.
    ret = manager.CreateDir(guard.RootPath() + "/nested");
    EXPECT_EQ(SANDBOX_SUCCESS, ret);

    // Empty path returns PATH_CREATE_FAILED
    ret = manager.CreateDir("");
    EXPECT_EQ(SANDBOX_ERR_PATH_CREATE_FAILED, ret);
}

/**
 * @tc.name: PrepareSandboxName001
 * @tc.desc: PrepareSandboxName accepts an empty name and any alnum/underscore/dash
 *           name, and rejects the rest
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, PrepareSandboxName001, TestSize.Level0)
{
    SandboxManager manager;
    for (const char *bad : {"cli/evil", "cli.evil", "cli evil", "..", "cli\tevil",
                            "cli$evil", "cli+evil"}) {
        manager.config_.name = bad;
        EXPECT_EQ(SANDBOX_ERR_BAD_PARAMETERS, manager.PrepareSandboxName()) << bad;
    }

    for (const char *good : {"plainlabel", "cli_1700000000_123456", "a-b_c_1_2",
                             "auto1234_1793512800123_456789"}) {
        manager.config_.name = good;
        EXPECT_EQ(SANDBOX_SUCCESS, manager.PrepareSandboxName()) << good;
    }

    manager.config_.name.clear();
    EXPECT_EQ(SANDBOX_SUCCESS, manager.PrepareSandboxName());

    // Exactly at, then one past, the 64-character limit on the whole name.
    manager.config_.name = std::string(SESSION_NAME_MAX_LENGTH - 4, 'a') + "_1_2";
    EXPECT_EQ(SANDBOX_SUCCESS, manager.PrepareSandboxName());
    manager.config_.name += "2";
    EXPECT_EQ(SANDBOX_ERR_BAD_PARAMETERS, manager.PrepareSandboxName());
}

/**
 * @tc.name: CreateSessionRoot001
 * @tc.desc: CreateSessionRoot creates the requested root and its session lock
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, CreateSessionRoot001, TestSize.Level0)
{
    SandboxDirGuard guard("create_with_name");
    ASSERT_TRUE(guard.MountRootExists());

    SandboxManager manager;
    guard.Bind(manager);
    manager.config_.name = guard.Name();
    int ret = manager.CreateSessionRoot();
    EXPECT_EQ(SANDBOX_SUCCESS, ret);
    EXPECT_EQ(guard.Name(), manager.config_.name);
    EXPECT_EQ(guard.RootPath(), manager.newRootPath_);
    EXPECT_TRUE(SandboxDirGuard::Exists(guard.RootPath()));
    EXPECT_TRUE(SandboxDirGuard::Exists(guard.RootPath() + ".lock"));
}

/**
 * @tc.name: CreateSessionRoot002
 * @tc.desc: A root that already exists fails the launch and drops its new lock
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, CreateSessionRoot002, TestSize.Level0)
{
    SandboxDirGuard guard("session_dir_exists");
    ASSERT_TRUE(guard.MountRootExists());
    std::error_code ec;
    ASSERT_TRUE(std::filesystem::create_directories(guard.RootPath(), ec));

    SandboxManager manager;
    guard.Bind(manager);
    manager.config_.name = guard.Name();
    int ret = manager.CreateSessionRoot();
    EXPECT_EQ(SANDBOX_ERR_PATH_EXISTS, ret);
    // The pre-existing root stays; only the lock this launch took is removed.
    EXPECT_TRUE(SandboxDirGuard::Exists(guard.RootPath()));
    EXPECT_FALSE(SandboxDirGuard::Exists(guard.RootPath() + ".lock"));
}

/**
 * @tc.name: CreateSessionRoot003
 * @tc.desc: An empty name makes CreateSessionRoot generate one
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, CreateSessionRoot003, TestSize.Level0)
{
    SandboxDirGuard guard("create_auto_direct");
    ASSERT_TRUE(guard.MountRootExists());

    SandboxManager manager;
    guard.Bind(manager);
    int ret = manager.CreateSessionRoot();
    EXPECT_EQ(SANDBOX_SUCCESS, ret);
    ASSERT_FALSE(manager.config_.name.empty());
    guard.TrackCreatedRoot(manager.newRootPath_);
    EXPECT_EQ(guard.BaseDir() + "/" + manager.config_.name, manager.newRootPath_);
    // <label>_<time>_<random>: a generated name is marked with the auto prefix.
    EXPECT_EQ(0U, manager.config_.name.rfind("auto", 0));
    EXPECT_TRUE(IsValidSessionName(manager.config_.name));
    EXPECT_TRUE(SandboxDirGuard::Exists(manager.newRootPath_));
}

/**
 * @tc.name: CreateSessionRoot004
 * @tc.desc: Initialize with an empty name then create the session root
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, CreateSessionRoot004, TestSize.Level0)
{
    SandboxDirGuard guard("create_auto_name");
    ASSERT_TRUE(guard.MountRootExists());

    SandboxManager manager;
    SandboxConfig config;
    config.uid = TEST_UID;
    config.gid = TEST_UID;
    config.callerPid = TEST_CALLER_PID;
    config.callerTokenId = TEST_HAP_TOKEN_ID;
    CmdInfo cmdInfo;
    manager.Initialize(std::move(config), cmdInfo);
    guard.Bind(manager);

    EXPECT_EQ(SANDBOX_SUCCESS, manager.PrepareSandboxName());
    int ret = manager.CreateSessionRoot();
    EXPECT_EQ(SANDBOX_SUCCESS, ret);
    guard.TrackCreatedRoot(manager.newRootPath_);
    EXPECT_TRUE(SandboxDirGuard::Exists(manager.newRootPath_));
}

/**
 * @tc.name: CreateSessionRoot005
 * @tc.desc: An explicit session id is reused as the root name
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, CreateSessionRoot005, TestSize.Level0)
{
    SandboxDirGuard guard("create_new_root");
    ASSERT_TRUE(guard.MountRootExists());

    SandboxManager manager;
    SandboxConfig config;
    config.uid = TEST_UID;
    config.gid = TEST_UID;
    config.callerPid = TEST_CALLER_PID;
    config.callerTokenId = TEST_HAP_TOKEN_ID;
    // PrepareSandboxName accepts only <label>_<time>_<random>; the guard's hex
    // name has no separators and would be rejected.
    const std::string explicitName = "app_1700000000000_123456";
    config.name = explicitName;
    CmdInfo cmdInfo;
    manager.Initialize(std::move(config), cmdInfo);
    guard.Bind(manager);

    EXPECT_EQ(SANDBOX_SUCCESS, manager.PrepareSandboxName());
    int ret = manager.CreateSessionRoot();
    EXPECT_EQ(SANDBOX_SUCCESS, ret);
    guard.TrackCreatedRoot(manager.newRootPath_);
    EXPECT_EQ(guard.BaseDir() + "/" + explicitName, manager.newRootPath_);
    EXPECT_TRUE(SandboxDirGuard::Exists(manager.newRootPath_));
    // The sandbox root is the view root itself: creation stages nothing inside.
    EXPECT_EQ(manager.newRootPath_, manager.GetMountRootPath());
    std::error_code ec;
    EXPECT_TRUE(std::filesystem::is_empty(manager.newRootPath_, ec));
}

/**
 * @tc.name: CreateSessionRoot006
 * @tc.desc: A session id whose lock another process holds is refused
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, CreateSessionRoot006, TestSize.Level0)
{
    SandboxDirGuard guard("session_locked");
    ASSERT_TRUE(guard.MountRootExists());
    std::error_code ec;
    ASSERT_TRUE(std::filesystem::create_directories(guard.BaseDir(), ec));
    const std::string lockPath = guard.RootPath() + ".lock";

    // Child-side statuses of the lock-holder helper, and its lock file mode.
    constexpr int LOCK_FAILED = 2;
    constexpr int IO_FAILED = 3;
    constexpr mode_t LOCK_FILE_MODE = 0644;
    int ready[2] = {-1, -1};
    int release[2] = {-1, -1};
    ASSERT_EQ(0, pipe(ready));
    ASSERT_EQ(0, pipe(release));
    pid_t pid = fork();
    ASSERT_GE(pid, 0);
    if (pid == 0) {
        close(ready[0]);
        close(release[1]);
        int fd = open(lockPath.c_str(), O_CREAT | O_RDWR, LOCK_FILE_MODE);
        struct flock lock = {};
        // A live session holds the name exclusively, like AcquireSessionLock.
        lock.l_type = F_WRLCK;
        lock.l_whence = SEEK_SET;
        if (fd < 0 || fcntl(fd, F_SETLK, &lock) != 0) {
            _exit(LOCK_FAILED);
        }
        char byte = 0;
        if (write(ready[1], &byte, 1) != 1 || read(release[0], &byte, 1) != 1) {
            _exit(IO_FAILED);
        }
        _exit(0);
    }
    close(ready[1]);
    close(release[0]);
    char byte = 0;
    ASSERT_EQ(1, read(ready[0], &byte, 1));

    SandboxManager manager;
    guard.Bind(manager);
    manager.config_.name = guard.Name();
    // Same-name launch is refused while the lock is held elsewhere.
    EXPECT_EQ(SANDBOX_ERR_SESSION_ALREADY_ACTIVE, manager.CreateSessionRoot());
    // The refusal must not remove a lock file it does not own.
    EXPECT_TRUE(SandboxDirGuard::Exists(lockPath));

    ASSERT_EQ(1, write(release[1], &byte, 1));
    int status = 0;
    EXPECT_EQ(pid, waitpid(pid, &status, 0));
    EXPECT_TRUE(WIFEXITED(status));
    close(ready[0]);
    close(release[1]);
}

/**
 * @tc.name: CreateSessionRoot007
 * @tc.desc: A symlink at the lock path is refused instead of followed
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, CreateSessionRoot007, TestSize.Level0)
{
    SandboxDirGuard guard("session_lock_symlink");
    ASSERT_TRUE(guard.MountRootExists());
    std::error_code ec;
    ASSERT_TRUE(std::filesystem::create_directories(guard.BaseDir(), ec));
    std::filesystem::create_symlink("/tmp", guard.RootPath() + ".lock", ec);
    ASSERT_FALSE(ec);

    SandboxManager manager;
    guard.Bind(manager);
    manager.config_.name = guard.Name();
    EXPECT_EQ(SANDBOX_ERR_PATH_CREATE_FAILED, manager.CreateSessionRoot());
    // The symlink is left alone: it is not this launch's file to remove.
    EXPECT_TRUE(std::filesystem::is_symlink(guard.RootPath() + ".lock", ec));
}

/**
 * @tc.name: SweepStaleSessions001
 * @tc.desc: A root with a lock nobody holds is removed by the next launch
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, SweepStaleSessions001, TestSize.Level0)
{
    SandboxDirGuard guard("sweeping_root");
    SandboxDirGuard staleGuard("stale_root", guard.BaseDir());
    ASSERT_TRUE(guard.MountRootExists());
    std::error_code ec;
    ASSERT_TRUE(std::filesystem::create_directories(staleGuard.RootPath(), ec));
    {
        std::ofstream lock(staleGuard.RootPath() + ".lock");
        ASSERT_TRUE(lock.is_open());
    }

    SandboxManager manager;
    guard.Bind(manager);
    manager.config_.name = guard.Name();
    ASSERT_EQ(SANDBOX_SUCCESS, manager.CreateSessionRoot());
    EXPECT_FALSE(SandboxDirGuard::Exists(staleGuard.RootPath()));
    EXPECT_FALSE(SandboxDirGuard::Exists(staleGuard.RootPath() + ".lock"));
}

/**
 * @tc.name: SweepStaleSessions002
 * @tc.desc: A root without a lock and a lock without a root are both left alone
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, SweepStaleSessions002, TestSize.Level0)
{
    SandboxDirGuard guard("sweeping_root_2");
    SandboxDirGuard noLockGuard("no_lock_root", guard.BaseDir());
    SandboxDirGuard lockOnlyGuard("lock_only", guard.BaseDir());
    ASSERT_TRUE(guard.MountRootExists());
    std::error_code ec;
    ASSERT_TRUE(std::filesystem::create_directories(guard.BaseDir(), ec));
    ASSERT_TRUE(std::filesystem::create_directory(noLockGuard.RootPath(), ec));
    {
        std::ofstream lock(lockOnlyGuard.RootPath() + ".lock");
        ASSERT_TRUE(lock.is_open());
    }

    SandboxManager manager;
    guard.Bind(manager);
    manager.config_.name = guard.Name();
    ASSERT_EQ(SANDBOX_SUCCESS, manager.CreateSessionRoot());
    EXPECT_TRUE(SandboxDirGuard::Exists(noLockGuard.RootPath()));
    EXPECT_TRUE(SandboxDirGuard::Exists(lockOnlyGuard.RootPath() + ".lock"));
}

/**
 * @tc.name: GetMountRootPath001
 * @tc.desc: Mounts attach under the sandbox root, and an unset root is empty
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, GetMountRootPath001, TestSize.Level0)
{
    SandboxManager manager;
    manager.newRootPath_ = "/tmp/claw_root";
    EXPECT_EQ("/tmp/claw_root", manager.GetMountRootPath());

    manager.newRootPath_.clear();
    EXPECT_TRUE(manager.GetMountRootPath().empty());
}

/**
 * @tc.name: UnshareNamespaces002
 * @tc.desc: UnshareNamespaces with CLONE_NEWNS may fail in test env
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, UnshareNamespaces002, TestSize.Level0)
{
    SandboxManager manager;
    SandboxConfig config;
    config.uid = TEST_UID;
    config.gid = TEST_UID;
    config.callerPid = TEST_CALLER_PID;
    config.callerTokenId = TEST_HAP_TOKEN_ID;
    config.nsFlags = CLONE_NEWNS;
    CmdInfo cmdInfo;
    manager.Initialize(std::move(config), cmdInfo);

    int ret = 0;
    ASSERT_TRUE(RunPrivilegedStepInChild([&manager]() { return manager.UnshareNamespaces(); }, ret));
    EXPECT_TRUE(ret == SANDBOX_SUCCESS || ret == SANDBOX_ERR_NS_FAILED);
}

/**
 * @tc.name: MountNewRoot001
 * @tc.desc: MountNewRoot without newRootPath_ set returns error
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, MountNewRoot001, TestSize.Level0)
{
    SandboxManager manager;
    SandboxConfig config;
    config.uid = TEST_UID;
    config.gid = TEST_UID;
    config.callerPid = TEST_CALLER_PID;
    config.callerTokenId = TEST_HAP_TOKEN_ID;
    CmdInfo cmdInfo;
    manager.Initialize(std::move(config), cmdInfo);

    int ret = 0;
    ASSERT_TRUE(RunPrivilegedStepInChild([&manager]() { return manager.MountNewRoot(); }, ret));
    EXPECT_EQ(ret, SANDBOX_ERR_MOUNT_FAILED);
}

/**
 * @tc.name: MountProcFs001
 * @tc.desc: MountProcFs without CLONE_NEWPID returns success (no mount)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, MountProcFs001, TestSize.Level0)
{
    SandboxManager manager;
    SandboxConfig config;
    config.uid = TEST_UID;
    config.gid = TEST_UID;
    config.callerPid = TEST_CALLER_PID;
    config.callerTokenId = TEST_HAP_TOKEN_ID;
    config.nsFlags = CLONE_NEWNS;
    CmdInfo cmdInfo;
    manager.Initialize(std::move(config), cmdInfo);

    int ret = manager.MountProcFs();
    EXPECT_EQ(SANDBOX_SUCCESS, ret);
}

/**
 * @tc.name: MountProcFs002
 * @tc.desc: MountProcFs with CLONE_NEWPID set attempts mount
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, MountProcFs002, TestSize.Level0)
{
    SandboxManager manager;
    SandboxConfig config;
    config.uid = TEST_UID;
    config.gid = TEST_UID;
    config.callerPid = TEST_CALLER_PID;
    config.callerTokenId = TEST_HAP_TOKEN_ID;
    config.nsFlags = CLONE_NEWPID;
    CmdInfo cmdInfo;
    manager.Initialize(std::move(config), cmdInfo);

    int ret = manager.MountProcFs();
    EXPECT_TRUE(ret == SANDBOX_SUCCESS || ret == SANDBOX_ERR_MOUNT_FAILED);
}

/**
 * @tc.name: MountDir001
 * @tc.desc: MountDir with non-existent source attempts mount
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, MountDir001, TestSize.Level0)
{
    SandboxManager manager;
    SandboxConfig config;
    config.uid = TEST_UID;
    config.gid = TEST_UID;
    config.callerPid = TEST_CALLER_PID;
    config.callerTokenId = TEST_HAP_TOKEN_ID;
    config.type = "cli";
    CmdInfo cmdInfo;
    manager.Initialize(std::move(config), cmdInfo);

    std::vector<std::string> flags = {"bind"};
    int ret = manager.MountDir("/nonexistent_source_xyz", "/test_target", flags);
    EXPECT_TRUE(ret == SANDBOX_SUCCESS || ret == SANDBOX_ERR_MOUNT_FAILED || ret == SANDBOX_ERR_PATH_CREATE_FAILED);
}

/**
 * @tc.name: Cleanup001
 * @tc.desc: Cleanup with pivotRootDone_ returns immediately without cleanup
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, Cleanup001, TestSize.Level0)
{
    SandboxManager manager;
    manager.pivotRootDone_ = true;
    manager.mountTargets_.push_back("/nonexistent_mount");
    manager.newRootPath_ = "/tmp/test_root";

    // pivotRootDone_ == true ⇒ skip all cleanup
    manager.Cleanup();

    EXPECT_TRUE(manager.pivotRootDone_);
    EXPECT_FALSE(manager.mountTargets_.empty());
    EXPECT_FALSE(manager.newRootPath_.empty());
}

/**
 * @tc.name: Cleanup002
 * @tc.desc: Cleanup without pivotRootDone_ clears mountTargets_ and paths
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, Cleanup002, TestSize.Level0)
{
    SandboxManager manager;
    manager.pivotRootDone_ = false;
    manager.mountTargets_.push_back("/nonexistent_mount");
    manager.newRootPath_ = "/nonexistent_root";

    manager.Cleanup();

    EXPECT_FALSE(manager.pivotRootDone_);
    EXPECT_TRUE(manager.mountTargets_.empty());
    EXPECT_TRUE(manager.newRootPath_.empty());
}

/**
 * @tc.name: Cleanup003
 * @tc.desc: Cleanup recursively removes an owned sandbox root, including
 *           directories and symlinks that rmdir could not remove
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, Cleanup003, TestSize.Level0)
{
    SandboxDirGuard guard("cleanup_recursive");
    ASSERT_TRUE(guard.MountRootExists());

    SandboxManager manager;
    guard.Bind(manager);
    manager.newRootPath_ = guard.RootPath();

    std::error_code ec;
    ASSERT_TRUE(std::filesystem::create_directories(guard.RootPath() + "/system/bin", ec));
    ASSERT_EQ(0, symlink("/system/bin", (guard.RootPath() + "/bin").c_str()));

    manager.Cleanup();

    EXPECT_FALSE(std::filesystem::exists(guard.RootPath(), ec));
    EXPECT_TRUE(manager.newRootPath_.empty());
}

/**
 * @tc.name: Cleanup004
 * @tc.desc: Cleanup removes the session lock together with the root it protects
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, Cleanup004, TestSize.Level0)
{
    SandboxDirGuard guard("cleanup_lock_pair");
    ASSERT_TRUE(guard.MountRootExists());
    std::error_code ec;
    ASSERT_TRUE(std::filesystem::create_directories(guard.RootPath(), ec));
    {
        std::ofstream lock(guard.RootPath() + ".lock");
        ASSERT_TRUE(lock.is_open());
    }

    SandboxManager manager;
    guard.Bind(manager);
    manager.config_.name = guard.Name();
    manager.newRootPath_ = guard.RootPath();
    manager.Cleanup();

    EXPECT_FALSE(std::filesystem::exists(guard.RootPath(), ec));
    EXPECT_FALSE(std::filesystem::exists(guard.RootPath() + ".lock", ec));
}

/**
 * @tc.name: EnterCallerSandbox001
 * @tc.desc: EnterCallerSandbox enters the caller's mount namespace
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, EnterCallerSandbox001, TestSize.Level0)
{
    SandboxManager manager;
    SandboxConfig config;
    config.uid = getuid();
    config.gid = getgid();
    config.callerPid = getpid();
    config.callerTokenId = TEST_HAP_TOKEN_ID;
    CmdInfo cmdInfo;
    manager.Initialize(std::move(config), cmdInfo);

    int ret = 0;
    ASSERT_TRUE(RunPrivilegedStepInChild([&manager]() { return manager.EnterCallerSandbox(); }, ret));
    // EnterCallerSandbox requires:
    //   1. "readproc" group to exist in /etc/group
    //   2. CAP_SETGID for setgroups()
    // If prerequisites are not met, returns SANDBOX_ERR_NS_FAILED.
    EXPECT_TRUE(ret == SANDBOX_SUCCESS || ret == SANDBOX_ERR_NS_FAILED);
}

/**
 * @tc.name: EnterCallerSandbox002
 * @tc.desc: EnterCallerSandbox fails for invalid callerPid
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, EnterCallerSandbox002, TestSize.Level0)
{
    SandboxManager manager;
    SandboxConfig config;
    config.uid = getuid();
    config.gid = getgid();
    // callerPid defaults to 0, which is an invalid PID
    config.callerTokenId = TEST_HAP_TOKEN_ID;
    CmdInfo cmdInfo;
    manager.Initialize(std::move(config), cmdInfo);

    int ret = 0;
    ASSERT_TRUE(RunPrivilegedStepInChild([&manager]() { return manager.EnterCallerSandbox(); }, ret));
    EXPECT_EQ(SANDBOX_ERR_NS_FAILED, ret);
}

/**
 * @tc.name: EnterCallerSandbox003
 * @tc.desc: EnterCallerSandbox fails when caller uid/gid doesn't match target process
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, EnterCallerSandbox003, TestSize.Level0)
{
    // Use PID 1 (init, always uid 0). Set a different uid so that
    // OpenCallerProcDir passes the open() call but fails the uid/gid mismatch check.
    SandboxManager manager;
    SandboxConfig config;
    config.uid = 1;
    config.gid = 1;
    config.callerPid = 1;
    config.callerTokenId = TEST_HAP_TOKEN_ID;
    CmdInfo cmdInfo;
    manager.Initialize(std::move(config), cmdInfo);

    int ret = 0;
    ASSERT_TRUE(RunPrivilegedStepInChild([&manager]() { return manager.EnterCallerSandbox(); }, ret));
    // If SetReadProcGroup succeeds, this covers the uid/gid mismatch branch
    // in OpenCallerProcDir. Otherwise it covers the same SetReadProcGroup
    // failure path as the other tests.
    EXPECT_EQ(SANDBOX_ERR_NS_FAILED, ret);
}

// ==================== unified mount plan tests ====================

/**
 * @tc.name: MountPlanBuildsAllOrigins001
 * @tc.desc: The plan collects system binds, app binds and policy binds, sorted
 *           by origin and target depth; template symlinks are not plan entries
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, MountPlanBuildsAllOrigins001, TestSize.Level0)
{
    SandboxManager manager;
    manager.templateConfig_.systemMounts = {{"/sys", "/sys", {"bind", "rec"}, true}};
    manager.templateConfig_.appMounts = {{"/data/x", "/data/x", {"bind", "rec"}, true}};
    manager.templateConfig_.symLinks = {{"/system/bin", "/bin"}};
    manager.config_.policy.mounts = {{"/data/y", SandboxConfig::PolicyMountMode::NONE}};

    ASSERT_EQ(SANDBOX_SUCCESS, manager.PrepareMountPlan());
    ASSERT_EQ(3U, manager.mountPlan_.size());

    EXPECT_EQ(SandboxManager::MountOrigin::SYSTEM, manager.mountPlan_[0].origin);
    EXPECT_EQ("/sys", manager.mountPlan_[0].target);

    EXPECT_EQ(SandboxManager::MountOrigin::APP, manager.mountPlan_[1].origin);
    EXPECT_EQ("/data/x", manager.mountPlan_[1].target);

    EXPECT_EQ(SandboxManager::MountOrigin::POLICY, manager.mountPlan_[2].origin);
    EXPECT_EQ("/data/y", manager.mountPlan_[2].target);
}

/**
 * @tc.name: MountPlanKeepsSelfBinds001
 * @tc.desc: A "/" bind and template self-binds are ordinary ops. Nothing is
 *           pruned: "/" sorts first and each child stacks on the host view
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, MountPlanKeepsSelfBinds001, TestSize.Level0)
{
    SandboxManager manager;
    manager.templateConfig_.systemMounts = {
        {"/", "/", {"bind", "rec"}, true},
        {"/dev", "/dev", {"bind", "rec"}, true},
        {"/data", "/mnt/data", {"bind", "rec"}, true},
        {"/sys", "/sys", {"bind", "rec", "rdonly"}, true},
    };

    ASSERT_EQ(SANDBOX_SUCCESS, manager.PrepareMountPlan());

    ASSERT_EQ(4U, manager.mountPlan_.size());
    // "/" is depth 0; /dev and /sys are depth 1 in sequence order; /mnt/data
    // is depth 2.
    EXPECT_EQ("/", manager.mountPlan_[0].target);
    EXPECT_EQ("/dev", manager.mountPlan_[1].target);
    EXPECT_EQ("/sys", manager.mountPlan_[2].target);
    EXPECT_EQ("/mnt/data", manager.mountPlan_[3].target);
    for (const auto &op : manager.mountPlan_) {
        EXPECT_EQ(SandboxManager::MountOrigin::SYSTEM, op.origin);
    }
}

/**
 * @tc.name: MountPlanRootBindFromPolicy001
 * @tc.desc: Template and policy "/" address the same target, so the policy bind
 *           replaces the template one; only the policy "/" remains, at depth 0
 *           before any child mount is attached
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, MountPlanRootBindFromPolicy001, TestSize.Level0)
{
    SandboxManager manager;
    manager.templateConfig_.systemMounts = {
        {"/", "/", {"bind", "rec"}, true},
        {"/dev", "/dev", {"bind", "rec"}, true},
    };
    manager.config_.policy.mounts = {
        {"/data", SandboxConfig::PolicyMountMode::NONE},
        {"/", SandboxConfig::PolicyMountMode::RO},
    };

    ASSERT_EQ(SANDBOX_SUCCESS, manager.PrepareMountPlan());
    ASSERT_EQ(3U, manager.mountPlan_.size());
    // The policy "/" replaced the template "/" and is the only depth-0 op.
    // Depth 1 follows, SYSTEM before POLICY.
    EXPECT_EQ("/", manager.mountPlan_[0].target);
    EXPECT_EQ(SandboxManager::MountOrigin::POLICY, manager.mountPlan_[0].origin);
    EXPECT_EQ(SandboxConfig::PolicyMountMode::RO, manager.mountPlan_[0].mode);
    EXPECT_EQ("/dev", manager.mountPlan_[1].target);
    EXPECT_EQ(SandboxManager::MountOrigin::SYSTEM, manager.mountPlan_[1].origin);
    EXPECT_EQ("/data", manager.mountPlan_[2].target);
    EXPECT_EQ(SandboxManager::MountOrigin::POLICY, manager.mountPlan_[2].origin);
}

/**
 * @tc.name: MountPlanPolicyOverridesTemplate001
 * @tc.desc: A policy bind at the same target as a template bind replaces it, so
 *           only the policy op remains; the template symlink is not a plan entry
 *           at all
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, MountPlanPolicyOverridesTemplate001, TestSize.Level0)
{
    SandboxManager manager;
    manager.templateConfig_.systemMounts = {{"/data/x", "/data/x", {"bind", "rec"}, true}};
    manager.templateConfig_.symLinks = {{"/system/bin", "/bin"}};
    manager.config_.policy.mounts = {
        {"/data/x", SandboxConfig::PolicyMountMode::RO},
        {"/bin", SandboxConfig::PolicyMountMode::NONE},
    };

    ASSERT_EQ(SANDBOX_SUCCESS, manager.PrepareMountPlan());
    ASSERT_EQ(2U, manager.mountPlan_.size());
    EXPECT_EQ("/bin", manager.mountPlan_[0].target);
    EXPECT_EQ(SandboxManager::MountOrigin::POLICY, manager.mountPlan_[0].origin);
    EXPECT_EQ("/data/x", manager.mountPlan_[1].target);
    EXPECT_EQ(SandboxManager::MountOrigin::POLICY, manager.mountPlan_[1].origin);
    EXPECT_EQ(SandboxConfig::PolicyMountMode::RO, manager.mountPlan_[1].mode);
}

/**
 * @tc.name: MountPlanSortOrder001
 * @tc.desc: Parents mount before children whichever origin owns them, so a
 *           policy bind above a template bind attaches first; equal depth
 *           keeps SYSTEM, APP, POLICY order
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, MountPlanSortOrder001, TestSize.Level0)
{
    SandboxManager manager;
    manager.templateConfig_.systemMounts = {
        {"/a/b/c", "/a/b/c", {"bind", "rec"}, true},
        {"/s", "/s", {"bind", "rec"}, true},
    };
    manager.templateConfig_.appMounts = {{"/a/x", "/a/x", {"bind", "rec"}, true}};
    manager.config_.policy.mounts = {{"/a", SandboxConfig::PolicyMountMode::NONE}};

    ASSERT_EQ(SANDBOX_SUCCESS, manager.PrepareMountPlan());
    ASSERT_EQ(4U, manager.mountPlan_.size());
    // Depth 1: system before policy within the same depth.
    EXPECT_EQ(SandboxManager::MountOrigin::SYSTEM, manager.mountPlan_[0].origin);
    EXPECT_EQ("/s", manager.mountPlan_[0].target);
    EXPECT_EQ(SandboxManager::MountOrigin::POLICY, manager.mountPlan_[1].origin);
    EXPECT_EQ("/a", manager.mountPlan_[1].target);
    // Depth 2, then depth 3.
    EXPECT_EQ(SandboxManager::MountOrigin::APP, manager.mountPlan_[2].origin);
    EXPECT_EQ("/a/x", manager.mountPlan_[2].target);
    EXPECT_EQ(SandboxManager::MountOrigin::SYSTEM, manager.mountPlan_[3].origin);
    EXPECT_EQ("/a/b/c", manager.mountPlan_[3].target);
}

/**
 * @tc.name: MountPlanPolicyOverridesTemplateTarget001
 * @tc.desc: A policy bind replaces a template bind at the same target rather
 *           than stacking on it; symlinks are not plan entries
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, MountPlanPolicyOverridesTemplateTarget001, TestSize.Level0)
{
    SandboxManager manager;
    manager.templateConfig_.systemMounts = {{"/a", "/x", {"bind"}, true}};
    manager.config_.policy.mounts = {{"/x", SandboxConfig::PolicyMountMode::NONE}};
    ASSERT_EQ(SANDBOX_SUCCESS, manager.PrepareMountPlan());
    ASSERT_EQ(1U, manager.mountPlan_.size());
    EXPECT_EQ(SandboxManager::MountOrigin::POLICY, manager.mountPlan_[0].origin);

    manager.templateConfig_.systemMounts.clear();
    manager.config_.policy.mounts.clear();
    manager.templateConfig_.symLinks = {
        {"/system/bin", "/bin"},
        {"/system/lib", "/bin"},
    };
    ASSERT_EQ(SANDBOX_SUCCESS, manager.PrepareMountPlan());
    EXPECT_TRUE(manager.mountPlan_.empty());
}

/**
 * @tc.name: MountPlanRejectsInvalidTemplateMount001
 * @tc.desc: Unknown flags, non-bind entries, and non-canonical paths are
 *           rejected before anything is created
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, MountPlanRejectsInvalidTemplateMount001, TestSize.Level0)
{
    SandboxManager manager;
    manager.templateConfig_.systemMounts = {{"/a", "/a", {"bind", "bogus"}, true}};
    EXPECT_EQ(SANDBOX_ERR_TEMPLATE_INVALID, manager.PrepareMountPlan());

    manager.templateConfig_.systemMounts = {{"/a", "/a", {"rec"}, true}};
    EXPECT_EQ(SANDBOX_ERR_TEMPLATE_INVALID, manager.PrepareMountPlan());

    manager.templateConfig_.systemMounts = {{"/a", "/a", {"bind", "remount"}, true}};
    EXPECT_EQ(SANDBOX_ERR_TEMPLATE_INVALID, manager.PrepareMountPlan());

    manager.templateConfig_.systemMounts = {{"/a", "relative", {"bind"}, true}};
    EXPECT_EQ(SANDBOX_ERR_TEMPLATE_INVALID, manager.PrepareMountPlan());

    manager.templateConfig_.systemMounts = {{"relative", "/a", {"bind"}, true}};
    EXPECT_EQ(SANDBOX_ERR_TEMPLATE_INVALID, manager.PrepareMountPlan());
}

/**
 * @tc.name: MountPlanAllowsTemplateRootBind001
 * @tc.desc: A "/" target is an ordinary target: any source may carry the
 *           whole view, and the op still sorts first
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, MountPlanAllowsTemplateRootBind001, TestSize.Level0)
{
    SandboxManager manager;
    manager.templateConfig_.systemMounts = {
        {"/data/root", "/", {"bind", "rec"}, true},
        {"/dev", "/dev", {"bind", "rec"}, true},
    };

    ASSERT_EQ(SANDBOX_SUCCESS, manager.PrepareMountPlan());
    ASSERT_EQ(2U, manager.mountPlan_.size());
    EXPECT_EQ("/", manager.mountPlan_[0].target);
    EXPECT_EQ("/data/root", manager.mountPlan_[0].source);
    EXPECT_EQ("/dev", manager.mountPlan_[1].target);
}

/**
 * @tc.name: MountPlanRejectsPolicyConflicts001
 * @tc.desc: Policy targets must be canonical and unique; symbol links are not
 *           plan entries and are not compared against policy targets, so a
 *           policy above or below a link path is accepted
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, MountPlanRejectsPolicyConflicts001, TestSize.Level0)
{
    SandboxManager manager;
    manager.templateConfig_.symLinks = {{"/system/bin", "/usr/bin"}};

    // The link is not part of the plan; only the policy bind is.
    manager.config_.policy.mounts = {{"/usr", SandboxConfig::PolicyMountMode::NONE}};
    ASSERT_EQ(SANDBOX_SUCCESS, manager.PrepareMountPlan());
    ASSERT_EQ(1U, manager.mountPlan_.size());
    EXPECT_EQ("/usr", manager.mountPlan_[0].target);

    manager.config_.policy.mounts = {{"/usr/bin/tool", SandboxConfig::PolicyMountMode::NONE}};
    ASSERT_EQ(SANDBOX_SUCCESS, manager.PrepareMountPlan());
    ASSERT_EQ(1U, manager.mountPlan_.size());
    EXPECT_EQ("/usr/bin/tool", manager.mountPlan_[0].target);

    // A policy bind above a template bind is allowed: it is mounted first and
    // the template bind stacks on top of it.
    manager.templateConfig_.symLinks.clear();
    manager.templateConfig_.systemMounts = {{"/a/b", "/a/b", {"bind", "rec"}, true}};
    manager.config_.policy.mounts = {{"/a", SandboxConfig::PolicyMountMode::NONE}};
    ASSERT_EQ(SANDBOX_SUCCESS, manager.PrepareMountPlan());
    ASSERT_EQ(2U, manager.mountPlan_.size());
    EXPECT_EQ(SandboxManager::MountOrigin::POLICY, manager.mountPlan_[0].origin);
    EXPECT_EQ("/a", manager.mountPlan_[0].target);
    EXPECT_EQ(SandboxManager::MountOrigin::SYSTEM, manager.mountPlan_[1].origin);
    EXPECT_EQ("/a/b", manager.mountPlan_[1].target);

    // Below a template bind is fine too: parents always mount first.
    manager.config_.policy.mounts = {{"/a/b/c", SandboxConfig::PolicyMountMode::NONE}};
    EXPECT_EQ(SANDBOX_SUCCESS, manager.PrepareMountPlan());
    manager.templateConfig_.systemMounts.clear();
    manager.templateConfig_.symLinks = {{"/system/bin", "/usr/bin"}};

    // The policy owns the exact link path: the link is still not a plan entry,
    // and the mount wins when the link pass runs.
    manager.config_.policy.mounts = {{"/usr/bin", SandboxConfig::PolicyMountMode::NONE}};
    EXPECT_EQ(SANDBOX_SUCCESS, manager.PrepareMountPlan());
    ASSERT_EQ(1U, manager.mountPlan_.size());
    EXPECT_EQ(SandboxManager::MountOrigin::POLICY, manager.mountPlan_[0].origin);

    manager.config_.policy.mounts = {
        {"/data", SandboxConfig::PolicyMountMode::NONE},
        {"/data", SandboxConfig::PolicyMountMode::RO},
    };
    EXPECT_EQ(SANDBOX_ERR_CONFIG_INVALID, manager.PrepareMountPlan());

    manager.config_.policy.mounts = {{"/data/", SandboxConfig::PolicyMountMode::NONE}};
    EXPECT_EQ(SANDBOX_ERR_PATH_INVALID, manager.PrepareMountPlan());

    // "/" is legal: it is an ordinary bind onto the sandbox root, and the mode
    // is applied to that mount.
    manager.config_.policy.mounts = {{"/", SandboxConfig::PolicyMountMode::NONE}};
    ASSERT_EQ(SANDBOX_SUCCESS, manager.PrepareMountPlan());
    ASSERT_EQ(1U, manager.mountPlan_.size());
    EXPECT_EQ(SandboxManager::MountOrigin::POLICY, manager.mountPlan_[0].origin);
    EXPECT_EQ("/", manager.mountPlan_[0].target);
}

// ==================== symlink execution ====================

/**
 * @tc.name: CreateTemplateSymlinksFailsMissingViewSource001
 * @tc.desc: A source missing from the sandbox view fails the link pass instead
 *           of silently leaving the link out
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, CreateTemplateSymlinksFailsMissingViewSource001, TestSize.Level0)
{
    std::string root = MakeTempRoot("symlink_empty_root");
    ASSERT_FALSE(root.empty());

    SandboxManager manager;
    manager.newRootPath_ = root;
    manager.templateConfig_.symLinks = {{"/dev", "/dev_link"}};

    ASSERT_NE(0, access((root + "/dev").c_str(), F_OK));

    EXPECT_EQ(SANDBOX_ERR_SYMLINK_FAILED, manager.CreateTemplateSymlinks());

    struct stat st = {};
    EXPECT_NE(0, lstat((root + "/dev_link").c_str(), &st));

    std::error_code ec;
    std::filesystem::remove_all(root, ec);
}

/**
 * @tc.name: CreateTemplateSymlinksCreatesLink001
 * @tc.desc: Once the view has the source, the link is created
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, CreateTemplateSymlinksCreatesLink001, TestSize.Level0)
{
    std::string root = MakeTempRoot("symlink_ready_root");
    ASSERT_FALSE(root.empty());

    SandboxManager manager;
    manager.newRootPath_ = root;
    manager.templateConfig_.symLinks = {{"/dev", "/dev_link"}};

    std::error_code ec;
    ASSERT_TRUE(std::filesystem::create_directories(root + "/dev", ec));

    EXPECT_EQ(SANDBOX_SUCCESS, manager.CreateTemplateSymlinks());

    struct stat st = {};
    ASSERT_EQ(0, lstat((root + "/dev_link").c_str(), &st));
    EXPECT_TRUE(S_ISLNK(st.st_mode));
    char linkTarget[64] = {0};
    ASSERT_GT(readlink((root + "/dev_link").c_str(), linkTarget, sizeof(linkTarget) - 1), 0);
    EXPECT_STREQ("/dev", linkTarget);

    std::filesystem::remove_all(root, ec);
}

/**
 * @tc.name: CreateTemplateSymlinksHandlesExistingPath001
 * @tc.desc: Whatever already occupies a link path wins, so an existing path is
 *           skipped without requiring the source
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, CreateTemplateSymlinksHandlesExistingPath001, TestSize.Level0)
{
    std::string root = MakeTempRoot("symlink_existing_root");
    ASSERT_FALSE(root.empty());

    SandboxManager manager;
    manager.newRootPath_ = root;
    manager.templateConfig_.symLinks = {{"/system/missing", "/bin"}};

    std::error_code ec;
    ASSERT_TRUE(std::filesystem::create_directories(root + "/bin", ec));
    ASSERT_NE(0, access((root + "/system/missing").c_str(), F_OK));

    EXPECT_EQ(SANDBOX_SUCCESS, manager.CreateTemplateSymlinks());

    struct stat st = {};
    EXPECT_EQ(0, lstat((root + "/bin").c_str(), &st));
    EXPECT_TRUE(S_ISDIR(st.st_mode));

    std::filesystem::remove_all(root, ec);
}

/**
 * @tc.name: CreateTemplateSymlinksValidatesPaths001
 * @tc.desc: Symbol-link paths are validated when the link pass runs, after the
 *           mounts, rather than during plan preparation
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, CreateTemplateSymlinksValidatesPaths001, TestSize.Level0)
{
    std::string root = MakeTempRoot("symlink_invalid_root");
    ASSERT_FALSE(root.empty());

    SandboxManager manager;
    manager.newRootPath_ = root;

    manager.templateConfig_.symLinks = {{"relative", "/bin"}};
    EXPECT_EQ(SANDBOX_ERR_TEMPLATE_INVALID, manager.CreateTemplateSymlinks());

    manager.templateConfig_.symLinks = {{"/system/bin", "relative"}};
    EXPECT_EQ(SANDBOX_ERR_TEMPLATE_INVALID, manager.CreateTemplateSymlinks());

    manager.templateConfig_.symLinks = {{"/system/bin", "/"}};
    EXPECT_EQ(SANDBOX_ERR_TEMPLATE_INVALID, manager.CreateTemplateSymlinks());

    std::error_code ec;
    std::filesystem::remove_all(root, ec);
}

// ==================== policy bind execution ====================

/**
 * @tc.name: ExecuteBindOpRejectsTargetSymlink001
 * @tc.desc: A policy target whose leaf is a symlink is rejected rather than followed
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, ExecuteBindOpRejectsTargetSymlink001, TestSize.Level0)
{
    std::string root = MakeTempRoot("policy_target_symlink");
    ASSERT_FALSE(root.empty());

    SandboxManager manager;
    manager.newRootPath_ = root;

    std::error_code ec;
    ASSERT_TRUE(std::filesystem::create_directories(root + "/real", ec));
    ASSERT_EQ(0, symlink((root + "/real").c_str(), (root + "/dev").c_str()));
    ASSERT_TRUE(std::filesystem::is_directory("/dev"));

    SandboxManager::MountOp op;
    op.origin = SandboxManager::MountOrigin::POLICY;
    op.source = "/dev";
    op.target = "/dev";
    op.mode = SandboxConfig::PolicyMountMode::RO;

    EXPECT_EQ(SANDBOX_ERR_PATH_INVALID, manager.ExecuteBindOp(op));
    EXPECT_FALSE(std::filesystem::exists(root + "/real/child", ec));

    std::filesystem::remove_all(root, ec);
}

/**
 * @tc.name: ExecuteBindOpRejectsMissingSource001
 * @tc.desc: A policy bind fails when the canonical target has no host source
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, ExecuteBindOpRejectsMissingSource001, TestSize.Level0)
{
    std::string root = MakeTempRoot("policy_missing_source");
    ASSERT_FALSE(root.empty());

    SandboxManager manager;
    manager.newRootPath_ = root;

    SandboxManager::MountOp op;
    op.origin = SandboxManager::MountOrigin::POLICY;
    op.source = "/nonexistent/policy/source/for/unit/test";
    op.target = op.source;
    op.mode = SandboxConfig::PolicyMountMode::RO;

    EXPECT_EQ(SANDBOX_ERR_PATH_INVALID, manager.ExecuteBindOp(op));

    std::error_code ec;
    std::filesystem::remove_all(root, ec);
}

/**
 * @tc.name: ExecuteBindOpNonDirectorySource001
 * @tc.desc: A FIFO is a valid policy source, like any other non-directory inode
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, ExecuteBindOpNonDirectorySource001, TestSize.Level0)
{
    std::string root = MakeTempRoot("policy_fifo");
    ASSERT_FALSE(root.empty());

    SandboxManager manager;
    manager.newRootPath_ = root;

    const std::string fifoPath = root + "/fifo_source";
    ASSERT_EQ(0, mkfifo(fifoPath.c_str(), 0600));

    SandboxManager::MountOp op;
    op.origin = SandboxManager::MountOrigin::POLICY;
    op.source = fifoPath;
    op.target = fifoPath;
    op.mode = SandboxConfig::PolicyMountMode::NONE;
    const std::string mountTarget = root + fifoPath;

    int ret = manager.ExecuteBindOp(op);
    EXPECT_TRUE(ret == SANDBOX_SUCCESS || ret == SANDBOX_ERR_MOUNT_FAILED) << ret;
    ASSERT_TRUE(std::filesystem::exists(mountTarget));

    if (ret == SANDBOX_SUCCESS) {
        EXPECT_TRUE(std::filesystem::is_fifo(mountTarget));
        EXPECT_EQ(0, umount2(mountTarget.c_str(), MNT_DETACH));
    } else {
        // The mount never happened, so the placeholder is still a regular file.
        EXPECT_TRUE(std::filesystem::is_regular_file(mountTarget));
    }

    std::error_code ec;
    std::filesystem::remove_all(root, ec);
}

/**
 * @tc.name: ExecuteBindOpFileTarget001
 * @tc.desc: A regular-file policy mount creates a regular-file target
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, ExecuteBindOpFileTarget001, TestSize.Level0)
{
    std::string root = MakeTempRoot("policy_file_target");
    ASSERT_FALSE(root.empty());
    std::string sourceRoot = MakeTempRoot("policy_file_source");
    ASSERT_FALSE(sourceRoot.empty());

    const std::string sourceFile = sourceRoot + "/payload";
    {
        std::ofstream out(sourceFile);
        ASSERT_TRUE(out.is_open());
        out << "policy file target";
    }
    ASSERT_TRUE(std::filesystem::is_regular_file(sourceFile));

    SandboxManager manager;
    manager.newRootPath_ = root;

    SandboxManager::MountOp op;
    op.origin = SandboxManager::MountOrigin::POLICY;
    op.source = sourceFile;
    op.target = sourceFile;
    op.mode = SandboxConfig::PolicyMountMode::NONE;
    const std::string mountTarget = root + sourceFile;

    int ret = manager.ExecuteBindOp(op);
    EXPECT_TRUE(ret == SANDBOX_SUCCESS || ret == SANDBOX_ERR_MOUNT_FAILED) << ret;
    EXPECT_TRUE(std::filesystem::is_regular_file(mountTarget));

    if (ret == SANDBOX_SUCCESS) {
        umount2(mountTarget.c_str(), MNT_DETACH);
    }

    std::error_code ec;
    std::filesystem::remove_all(root, ec);
    std::filesystem::remove_all(sourceRoot, ec);
}

/**
 * @tc.name: ExecuteBindOpUsesSandboxRoot001
 * @tc.desc: A policy mount is attached under the sandbox root returned by
 *           GetMountRootPath
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, ExecuteBindOpUsesSandboxRoot001, TestSize.Level0)
{
    std::string root = MakeTempRoot("policy_sandbox_root");
    ASSERT_FALSE(root.empty());
    std::string sourceRoot = MakeTempRoot("policy_sandbox_root_source");
    ASSERT_FALSE(sourceRoot.empty());

    SandboxManager manager;
    manager.newRootPath_ = root;

    SandboxManager::MountOp op;
    op.origin = SandboxManager::MountOrigin::POLICY;
    op.source = sourceRoot;
    op.target = sourceRoot;
    op.mode = SandboxConfig::PolicyMountMode::NONE;
    const std::string mountTarget = root + sourceRoot;

    int ret = manager.ExecuteBindOp(op);
    EXPECT_TRUE(ret == SANDBOX_SUCCESS || ret == SANDBOX_ERR_MOUNT_FAILED) << ret;
    ASSERT_TRUE(std::filesystem::exists(mountTarget));

    std::error_code ec;

    if (ret == SANDBOX_SUCCESS) {
        EXPECT_EQ(0, umount2(mountTarget.c_str(), MNT_DETACH));
    }

    std::filesystem::remove_all(root, ec);
    std::filesystem::remove_all(sourceRoot, ec);
}

// ==================== plan and bind validation branches ====================

/**
 * @tc.name: MountPlanSkipsPolicyProc001
 * @tc.desc: Policy mounts at /proc or under it are platform-provided and skipped;
 *           a lookalike path such as /procfoo is not
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, MountPlanSkipsPolicyProc001, TestSize.Level0)
{
    SandboxManager manager;
    manager.templateConfig_.systemMounts = {{"/sys", "/sys", {"bind", "rec"}, true}};
    manager.config_.policy.mounts = {
        {"/proc", SandboxConfig::PolicyMountMode::NONE},
        {"/proc/self", SandboxConfig::PolicyMountMode::NONE},
        {"/procfoo", SandboxConfig::PolicyMountMode::NONE},
    };

    ASSERT_EQ(SANDBOX_SUCCESS, manager.PrepareMountPlan());
    ASSERT_EQ(2U, manager.mountPlan_.size());
    EXPECT_EQ("/sys", manager.mountPlan_[0].target);
    EXPECT_EQ("/procfoo", manager.mountPlan_[1].target);
}

/**
 * @tc.name: MountPlanProcBindUnderPidNamespace001
 * @tc.desc: Only a SYSTEM /proc bind is dropped under CLONE_NEWPID, because
 *           procfs is mounted after the fork; app entries are kept
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, MountPlanProcBindUnderPidNamespace001, TestSize.Level0)
{
    SandboxManager manager;
    manager.templateConfig_.systemMounts = {
        {"/proc", "/proc", {"bind", "rec"}, true},
        {"/dev", "/dev", {"bind", "rec"}, true},
    };
    manager.config_.nsFlags = CLONE_NEWPID;

    ASSERT_EQ(SANDBOX_SUCCESS, manager.PrepareMountPlan());
    ASSERT_EQ(1U, manager.mountPlan_.size());
    EXPECT_EQ("/dev", manager.mountPlan_[0].target);

    // Without a pid namespace the template /proc bind stays.
    manager.config_.nsFlags = 0;
    ASSERT_EQ(SANDBOX_SUCCESS, manager.PrepareMountPlan());
    EXPECT_EQ(2U, manager.mountPlan_.size());

    // The skip is for SYSTEM entries only; an app entry is kept.
    manager.config_.nsFlags = CLONE_NEWPID;
    manager.templateConfig_.appMounts = {{"/proc", "/proc", {"bind", "rec"}, true}};
    ASSERT_EQ(SANDBOX_SUCCESS, manager.PrepareMountPlan());
    ASSERT_EQ(2U, manager.mountPlan_.size());
    EXPECT_EQ("/dev", manager.mountPlan_[0].target);
    EXPECT_EQ("/proc", manager.mountPlan_[1].target);
}

/**
 * @tc.name: MountTargetPathViewRoot001
 * @tc.desc: GetMountTargetPath joins the root and the view target, keeps "/" as
 *           the root itself, and leaves the target alone without a root
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, MountTargetPathViewRoot001, TestSize.Level0)
{
    SandboxManager manager;
    SandboxManager::MountOp op;
    op.target = "/data/x";

    // No root yet: the view path stands alone.
    EXPECT_EQ("/data/x", manager.GetMountTargetPath(op));

    manager.newRootPath_ = "/";
    EXPECT_EQ("/data/x", manager.GetMountTargetPath(op));

    // A trailing slash on the root does not double up.
    manager.newRootPath_ = "/mnt/sandbox/claw/abc/";
    EXPECT_EQ("/mnt/sandbox/claw/abc/data/x", manager.GetMountTargetPath(op));

    // "/" names the root itself, and never carries a trailing slash.
    op.target = "/";
    EXPECT_EQ("/mnt/sandbox/claw/abc", manager.GetMountTargetPath(op));

    manager.newRootPath_ = "/";
    EXPECT_EQ("/", manager.GetMountTargetPath(op));
}

/**
 * @tc.name: BindOpFlagsPolicyAndTemplate001
 * @tc.desc: A policy bind always recurses into a directory source and carries no
 *           template flags; a template bind keeps the flags it declared
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, BindOpFlagsPolicyAndTemplate001, TestSize.Level0)
{
    SandboxManager::MountOp op;
    op.origin = SandboxManager::MountOrigin::POLICY;
    EXPECT_EQ(static_cast<unsigned long>(MS_BIND | MS_REC),
        SandboxManager::BindOpFlags(op, true));
    EXPECT_EQ(static_cast<unsigned long>(MS_BIND),
        SandboxManager::BindOpFlags(op, false));

    op.origin = SandboxManager::MountOrigin::SYSTEM;
    op.mountFlags = {"bind", "rec", "rdonly"};
    EXPECT_EQ(static_cast<unsigned long>(MS_BIND | MS_REC | MS_RDONLY),
        SandboxManager::BindOpFlags(op, true));
}

/**
 * @tc.name: ExecuteMountPlanEmptyPlan001
 * @tc.desc: An empty plan is a no-op success
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, ExecuteMountPlanEmptyPlan001, TestSize.Level0)
{
    SandboxManager manager;
    EXPECT_EQ(SANDBOX_SUCCESS, manager.ExecuteMountPlan());
}

/**
 * @tc.name: ExecuteBindOpRejectsEmptyRoot001
 * @tc.desc: A bind refuses to run before the sandbox root exists
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, ExecuteBindOpRejectsEmptyRoot001, TestSize.Level0)
{
    SandboxManager manager;

    SandboxManager::MountOp op;
    op.origin = SandboxManager::MountOrigin::POLICY;
    op.source = "/dev";
    op.target = "/dev";

    EXPECT_EQ(SANDBOX_ERR_PATH_INVALID, manager.ExecuteBindOp(op));
    EXPECT_TRUE(manager.mountTargets_.empty());
}

/**
 * @tc.name: ExecuteBindOpCheckExists001
 * @tc.desc: checkExists skips only ENOENT; any other source failure still fails
 *           the launch and nothing is attached
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, ExecuteBindOpCheckExists001, TestSize.Level0)
{
    std::string root = MakeTempRoot("check_exists_source");
    ASSERT_FALSE(root.empty());

    SandboxManager manager;
    manager.newRootPath_ = root;

    SandboxManager::MountOp op;
    op.origin = SandboxManager::MountOrigin::SYSTEM;
    op.source = root + "/missing_source";
    op.target = "/missing_source";
    op.checkExists = true;

    // Missing source on a best-effort entry: skipped, nothing attached.
    EXPECT_EQ(SANDBOX_SUCCESS, manager.ExecuteBindOp(op));
    EXPECT_TRUE(manager.mountTargets_.empty());

    // The same entry without best-effort fails instead.
    op.checkExists = false;
    EXPECT_EQ(SANDBOX_ERR_MOUNT_FAILED, manager.ExecuteBindOp(op));

    // A non-ENOENT failure is never swallowed, even when best-effort is on.
    const std::string filePath = root + "/plain_file";
    {
        std::ofstream out(filePath);
        ASSERT_TRUE(out.is_open());
    }
    op.source = filePath + "/child";
    op.checkExists = true;
    EXPECT_EQ(SANDBOX_ERR_MOUNT_FAILED, manager.ExecuteBindOp(op));
    EXPECT_TRUE(manager.mountTargets_.empty());

    std::error_code ec;
    std::filesystem::remove_all(root, ec);
}

/**
 * @tc.name: ExecuteBindOpRejectsInvalidTargetPath001
 * @tc.desc: A relative target fails target walking before any mount is attempted
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, ExecuteBindOpRejectsInvalidTargetPath001, TestSize.Level0)
{
    std::string root = MakeTempRoot("invalid_target_path");
    ASSERT_FALSE(root.empty());

    SandboxManager manager;
    manager.newRootPath_ = root;

    SandboxManager::MountOp op;
    op.origin = SandboxManager::MountOrigin::SYSTEM;
    op.source = "/dev";
    op.target = "relative";

    EXPECT_EQ(SANDBOX_ERR_PATH_INVALID, manager.ExecuteBindOp(op));
    EXPECT_TRUE(manager.mountTargets_.empty());

    std::error_code ec;
    std::filesystem::remove_all(root, ec);
}

/**
 * @tc.name: ExecuteBindOpRejectsMissingRootPath001
 * @tc.desc: The sandbox root must exist; failing to open it is a path error
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, ExecuteBindOpRejectsMissingRootPath001, TestSize.Level0)
{
    std::string root = MakeTempRoot("missing_root_path");
    ASSERT_FALSE(root.empty());

    SandboxManager manager;
    manager.newRootPath_ = root + "/absent";

    SandboxManager::MountOp op;
    op.origin = SandboxManager::MountOrigin::SYSTEM;
    op.source = "/dev";
    op.target = "/dev";

    EXPECT_EQ(SANDBOX_ERR_PATH_INVALID, manager.ExecuteBindOp(op));
    EXPECT_TRUE(manager.mountTargets_.empty());

    std::error_code ec;
    std::filesystem::remove_all(root, ec);
}

/**
 * @tc.name: ExecuteBindOpRejectsTargetUnderFile001
 * @tc.desc: A component of the target that is not a directory is rejected
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, ExecuteBindOpRejectsTargetUnderFile001, TestSize.Level0)
{
    std::string root = MakeTempRoot("target_under_file");
    ASSERT_FALSE(root.empty());

    SandboxManager manager;
    manager.newRootPath_ = root;

    {
        std::ofstream out(root + "/blocker");
        ASSERT_TRUE(out.is_open());
    }

    SandboxManager::MountOp op;
    op.origin = SandboxManager::MountOrigin::SYSTEM;
    op.source = "/dev";
    op.target = "/blocker/child";

    EXPECT_EQ(SANDBOX_ERR_PATH_INVALID, manager.ExecuteBindOp(op));
    EXPECT_TRUE(manager.mountTargets_.empty());

    std::error_code ec;
    std::filesystem::remove_all(root, ec);
}

/**
 * @tc.name: ExecuteBindOpRejectsNonDirectorySourceAtRoot001
 * @tc.desc: A "/" target requires a directory source, since it covers the root
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, ExecuteBindOpRejectsNonDirectorySourceAtRoot001, TestSize.Level0)
{
    std::string root = MakeTempRoot("file_source_at_root");
    ASSERT_FALSE(root.empty());

    SandboxManager manager;
    manager.newRootPath_ = root;

    const std::string sourceFile = root + "/payload";
    {
        std::ofstream out(sourceFile);
        ASSERT_TRUE(out.is_open());
    }

    SandboxManager::MountOp op;
    op.origin = SandboxManager::MountOrigin::SYSTEM;
    op.source = sourceFile;
    op.target = "/";

    EXPECT_EQ(SANDBOX_ERR_PATH_INVALID, manager.ExecuteBindOp(op));
    EXPECT_TRUE(manager.mountTargets_.empty());

    std::error_code ec;
    std::filesystem::remove_all(root, ec);
}

/**
 * @tc.name: ExecuteBindOpRejectsFileSourceLeafMismatch001
 * @tc.desc: A non-directory source refuses a symlink leaf and a directory leaf
 *           rather than following one or mounting over the other
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, ExecuteBindOpRejectsFileSourceLeafMismatch001, TestSize.Level0)
{
    std::string root = MakeTempRoot("file_source_leaf");
    ASSERT_FALSE(root.empty());

    SandboxManager manager;
    manager.newRootPath_ = root;

    const std::string sourceFile = root + "/payload";
    {
        std::ofstream out(sourceFile);
        ASSERT_TRUE(out.is_open());
    }
    ASSERT_EQ(0, symlink("/dev/null", (root + "/link_leaf").c_str()));
    std::error_code ec;
    ASSERT_TRUE(std::filesystem::create_directories(root + "/dir_leaf", ec));

    SandboxManager::MountOp op;
    op.origin = SandboxManager::MountOrigin::SYSTEM;
    op.source = sourceFile;

    op.target = "/link_leaf";
    EXPECT_EQ(SANDBOX_ERR_PATH_INVALID, manager.ExecuteBindOp(op));

    op.target = "/dir_leaf";
    EXPECT_EQ(SANDBOX_ERR_PATH_INVALID, manager.ExecuteBindOp(op));
    EXPECT_TRUE(manager.mountTargets_.empty());

    std::filesystem::remove_all(root, ec);
}

/**
 * @tc.name: CreateTemplateSymlinksSafeBranches001
 * @tc.desc: An empty link list is a no-op, and a link whose parent directory does
 *           not exist fails instead of escaping the view
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, CreateTemplateSymlinksSafeBranches001, TestSize.Level0)
{
    std::string root = MakeTempRoot("symlink_safe_branches");
    ASSERT_FALSE(root.empty());

    SandboxManager manager;
    manager.newRootPath_ = root;

    // Nothing to create.
    EXPECT_EQ(SANDBOX_SUCCESS, manager.CreateTemplateSymlinks());

    std::error_code ec;
    ASSERT_TRUE(std::filesystem::create_directories(root + "/dev", ec));
    manager.templateConfig_.symLinks = {{"/dev", "/missing_dir/link"}};
    EXPECT_EQ(SANDBOX_ERR_SYMLINK_FAILED, manager.CreateTemplateSymlinks());

    struct stat st = {};
    EXPECT_NE(0, lstat((root + "/missing_dir/link").c_str(), &st));

    std::filesystem::remove_all(root, ec);
}

/**
 * @tc.name: ApplyBindModeBranches001
 * @tc.desc: No mode is a no-op; a forced ro that cannot open its target fails
 *           without mounting anything
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, ApplyBindModeBranches001, TestSize.Level0)
{
    SandboxManager::MountOp plain;
    plain.origin = SandboxManager::MountOrigin::SYSTEM;
    plain.target = "/x";
    EXPECT_EQ(SANDBOX_SUCCESS, SandboxManager::ApplyBindMode(plain, "", "/nonexistent_target",
        true, MS_BIND));

    SandboxManager::MountOp ro;
    ro.origin = SandboxManager::MountOrigin::POLICY;
    ro.mode = SandboxConfig::PolicyMountMode::RO;
    ro.target = "/x";
    EXPECT_EQ(SANDBOX_ERR_PATH_INVALID, SandboxManager::ApplyBindMode(ro, "/nonexistent_root",
        "/nonexistent_target", true, MS_BIND));
}

/**
 * @tc.name: ApplyBindPropagationNoFlags001
 * @tc.desc: No propagation flag means no mount call
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, ApplyBindPropagationNoFlags001, TestSize.Level0)
{
    EXPECT_EQ(SANDBOX_SUCCESS,
        SandboxManager::ApplyBindPropagation("/nonexistent_target", 0));
}

/**
 * @tc.name: MountDirRejectsEmptyTarget001
 * @tc.desc: MountDir creates the target first, so an empty target fails before
 *           the mount call
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, MountDirRejectsEmptyTarget001, TestSize.Level0)
{
    SandboxManager manager;
    EXPECT_EQ(SANDBOX_ERR_PATH_CREATE_FAILED,
        manager.MountDir("/dev", "", {"bind"}));
}

/**
 * @tc.name: CleanupSkipsUnownedRoot001
 * @tc.desc: Cleanup removes only paths under the sandbox base directory; any
 *           other path is left on disk untouched
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, CleanupSkipsUnownedRoot001, TestSize.Level0)
{
    std::string root = MakeTempRoot("cleanup_unowned");
    ASSERT_FALSE(root.empty());

    SandboxManager manager;
    manager.newRootPath_ = root;

    manager.Cleanup();

    std::error_code ec;
    EXPECT_TRUE(std::filesystem::exists(root, ec));
    EXPECT_TRUE(manager.newRootPath_.empty());

    std::filesystem::remove_all(root, ec);
}

/**
 * @tc.name: DumpMountPlanAllOrigins001
 * @tc.desc: DumpMountPlan walks every origin and mode without touching the mount
 *           table, including values outside the known enumerators
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, DumpMountPlanAllOrigins001, TestSize.Level0)
{
    SandboxManager manager;
    manager.templateConfig_.systemMounts = {{"/sys", "/sys", {"bind", "rec"}, true}};
    manager.templateConfig_.appMounts = {{"/data/x", "/data/x", {"bind", "rec"}, true}};
    manager.config_.policy.mounts = {{"/data/y", SandboxConfig::PolicyMountMode::NONE}};
    ASSERT_EQ(SANDBOX_SUCCESS, manager.PrepareMountPlan());
    manager.DumpMountPlan();

    SandboxManager::MountOp unknown;
    unknown.origin = static_cast<SandboxManager::MountOrigin>(0xFF);
    unknown.mode = static_cast<SandboxConfig::PolicyMountMode>(0xFF);
    unknown.source = "/x";
    unknown.target = "/x";
    manager.mountPlan_.push_back(unknown);
    manager.DumpMountPlan();
}

namespace {
// Hold the session lock the way a live manager does, for the direct
// RetireDeadSession cases; -1 when the file cannot be locked.
int HoldSessionLockForTest(const std::string &lockPath)
{
    int fd = open(lockPath.c_str(), O_RDWR);
    if (fd < 0) {
        return -1;
    }
    struct flock lock = {};
    lock.l_type = F_WRLCK;
    lock.l_whence = SEEK_SET;
    if (fcntl(fd, F_SETLK, &lock) != 0) {
        close(fd);
        return -1;
    }
    // RetireDeadSession closes the probe with this tag.
    SANDBOX_FDSAN_MARK(fd, SANDBOX_FDSAN_SITE_SESSION_PROBE);
    return fd;
}
} // namespace

/**
 * @tc.name: CreateSessionRoot008
 * @tc.desc: A non-regular file at the lock path is refused before it is locked
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, CreateSessionRoot008, TestSize.Level0)
{
    SandboxDirGuard guard("session_lock_fifo");
    ASSERT_TRUE(guard.MountRootExists());
    std::error_code ec;
    ASSERT_TRUE(std::filesystem::create_directories(guard.BaseDir(), ec));
    ASSERT_EQ(0, mkfifo((guard.RootPath() + ".lock").c_str(), 0644));

    SandboxManager manager;
    guard.Bind(manager);
    manager.config_.name = guard.Name();
    EXPECT_EQ(SANDBOX_ERR_PATH_CREATE_FAILED, manager.CreateSessionRoot());
    EXPECT_TRUE(SandboxDirGuard::Exists(guard.RootPath() + ".lock"));
}

/**
 * @tc.name: ReclaimStaleSessionRoot001
 * @tc.desc: A pre-existing lock plus a root proves the session is dead; the root
 *           is removed and the lock stays with the name
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, ReclaimStaleSessionRoot001, TestSize.Level0)
{
    SandboxDirGuard guard("reclaim_success");
    ASSERT_TRUE(guard.MountRootExists());
    std::error_code ec;
    ASSERT_TRUE(std::filesystem::create_directories(guard.RootPath(), ec));
    {
        std::ofstream payload(guard.RootPath() + "/payload");
        ASSERT_TRUE(payload.is_open());
    }
    {
        std::ofstream lock(guard.RootPath() + ".lock");
        ASSERT_TRUE(lock.is_open());
    }

    SandboxManager manager;
    guard.Bind(manager);
    const char *reason = nullptr;
    EXPECT_TRUE(manager.ReclaimStaleSessionRoot(guard.Name(), guard.RootPath(),
        guard.RootPath() + ".lock", true, reason));
    EXPECT_FALSE(SandboxDirGuard::Exists(guard.RootPath()));
    EXPECT_TRUE(SandboxDirGuard::Exists(guard.RootPath() + ".lock"));
}

/**
 * @tc.name: ReclaimStaleSessionRoot002
 * @tc.desc: A session cgroup that still has members keeps its root, and the
 *           adopted lock fd is given back
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, ReclaimStaleSessionRoot002, TestSize.Level0)
{
    SandboxDirGuard guard("reclaim_busy");
    ASSERT_TRUE(guard.MountRootExists());
    std::error_code ec;
    ASSERT_TRUE(std::filesystem::create_directories(guard.RootPath(), ec));
    {
        std::ofstream lock(guard.RootPath() + ".lock");
        ASSERT_TRUE(lock.is_open());
    }
    const std::string sessionCgroup = guard.BaseDir() + "/memcg/cli_sandbox/100/com.example/" +
        guard.Name();
    ASSERT_TRUE(std::filesystem::create_directories(sessionCgroup, ec));
    {
        std::ofstream marker(sessionCgroup + "/keep");
        ASSERT_TRUE(marker.is_open());
    }

    SandboxManager manager;
    guard.Bind(manager);
    // The busy leaf is addressed by identity, so this launch has to carry the
    // same user and bundle the test laid out under <memcg>/cli_sandbox.
    manager.config_.currentUserId = "100";
    manager.config_.bundleName = "com.example";
    int lockFd = open((guard.RootPath() + ".lock").c_str(), O_RDWR);
    ASSERT_GE(lockFd, 0);
    // Same ownership tag a real session lock carries, so the reclaimed close
    // matches what production does.
    SANDBOX_FDSAN_MARK(lockFd, SANDBOX_FDSAN_SITE_SESSION_LOCK);
    manager.sessionLockFd_ = lockFd;
    const char *reason = nullptr;
    EXPECT_FALSE(manager.ReclaimStaleSessionRoot(guard.Name(), guard.RootPath(),
        guard.RootPath() + ".lock", true, reason));
    EXPECT_NE(std::string::npos, std::string(reason).find("still has members"));
    EXPECT_TRUE(SandboxDirGuard::Exists(guard.RootPath()));
    EXPECT_TRUE(SandboxDirGuard::Exists(guard.RootPath() + ".lock"));
    EXPECT_EQ(-1, manager.sessionLockFd_);

    std::filesystem::remove_all(guard.BaseDir() + "/memcg", ec);
}

/**
 * @tc.name: HandleExistingSessionRoot001
 * @tc.desc: A reclaimable root is reported as RECLAIMED
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, HandleExistingSessionRoot001, TestSize.Level0)
{
    SandboxDirGuard guard("handle_reclaimed");
    ASSERT_TRUE(guard.MountRootExists());
    std::error_code ec;
    ASSERT_TRUE(std::filesystem::create_directories(guard.RootPath(), ec));
    {
        std::ofstream lock(guard.RootPath() + ".lock");
        ASSERT_TRUE(lock.is_open());
    }

    SandboxManager manager;
    guard.Bind(manager);
    EXPECT_EQ(SandboxManager::StaleRootAction::RECLAIMED,
        manager.HandleExistingSessionRoot(guard.Name(), guard.RootPath(),
            guard.RootPath() + ".lock", true, true));
    EXPECT_FALSE(SandboxDirGuard::Exists(guard.RootPath()));
}

/**
 * @tc.name: HandleExistingSessionRoot002
 * @tc.desc: An explicit name keeps its root and fails when the root cannot be
 *           proven dead
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, HandleExistingSessionRoot002, TestSize.Level0)
{
    SandboxDirGuard guard("handle_fail");
    ASSERT_TRUE(guard.MountRootExists());
    std::error_code ec;
    ASSERT_TRUE(std::filesystem::create_directories(guard.RootPath(), ec));

    SandboxManager manager;
    guard.Bind(manager);
    EXPECT_EQ(SandboxManager::StaleRootAction::FAIL,
        manager.HandleExistingSessionRoot(guard.Name(), guard.RootPath(),
            guard.RootPath() + ".lock", false, true));
    EXPECT_TRUE(SandboxDirGuard::Exists(guard.RootPath()));
}

/**
 * @tc.name: HandleExistingSessionRoot003
 * @tc.desc: A generated name moves on to another name when this one is in use
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, HandleExistingSessionRoot003, TestSize.Level0)
{
    SandboxDirGuard guard("handle_retry");
    ASSERT_TRUE(guard.MountRootExists());
    std::error_code ec;
    ASSERT_TRUE(std::filesystem::create_directories(guard.RootPath(), ec));

    SandboxManager manager;
    guard.Bind(manager);
    EXPECT_EQ(SandboxManager::StaleRootAction::RETRY,
        manager.HandleExistingSessionRoot(guard.Name(), guard.RootPath(),
            guard.RootPath() + ".lock", false, false));
    EXPECT_TRUE(SandboxDirGuard::Exists(guard.RootPath()));
}

/**
 * @tc.name: SweepStaleSessions003
 * @tc.desc: A root whose lock is held by a live session is skipped
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, SweepStaleSessions003, TestSize.Level0)
{
    SandboxDirGuard guard("sweep_live_lock");
    ASSERT_TRUE(guard.MountRootExists());
    std::error_code ec;
    ASSERT_TRUE(std::filesystem::create_directories(guard.RootPath(), ec));
    const std::string lockPath = guard.RootPath() + ".lock";
    constexpr mode_t LOCK_FILE_MODE = 0644;

    int ready[2] = {-1, -1};
    int release[2] = {-1, -1};
    ASSERT_EQ(0, pipe(ready));
    ASSERT_EQ(0, pipe(release));
    pid_t pid = fork();
    ASSERT_GE(pid, 0);
    if (pid == 0) {
        close(ready[0]);
        close(release[1]);
        int fd = open(lockPath.c_str(), O_CREAT | O_RDWR, LOCK_FILE_MODE);
        struct flock lock = {};
        lock.l_type = F_WRLCK;
        lock.l_whence = SEEK_SET;
        if (fd < 0 || fcntl(fd, F_SETLK, &lock) != 0) {
            _exit(2);
        }
        char byte = 0;
        if (write(ready[1], &byte, 1) != 1 || read(release[0], &byte, 1) != 1) {
            _exit(3);
        }
        _exit(0);
    }
    close(ready[1]);
    close(release[0]);
    char byte = 0;
    ASSERT_EQ(1, read(ready[0], &byte, 1));

    SandboxManager manager;
    guard.Bind(manager);
    manager.SweepStaleSessions();
    EXPECT_TRUE(SandboxDirGuard::Exists(guard.RootPath()));

    ASSERT_EQ(1, write(release[1], &byte, 1));
    int status = 0;
    EXPECT_EQ(pid, waitpid(pid, &status, 0));
    EXPECT_TRUE(WIFEXITED(status));
    close(ready[0]);
    close(release[1]);
}

/**
 * @tc.name: SweepStaleSessions004
 * @tc.desc: A lock path that is a symlink cannot be probed and is assumed alive
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, SweepStaleSessions004, TestSize.Level0)
{
    SandboxDirGuard guard("sweep_symlink_lock");
    ASSERT_TRUE(guard.MountRootExists());
    std::error_code ec;
    ASSERT_TRUE(std::filesystem::create_directories(guard.RootPath(), ec));
    ASSERT_EQ(0, symlink("/tmp", (guard.RootPath() + ".lock").c_str()));

    SandboxManager manager;
    guard.Bind(manager);
    manager.SweepStaleSessions();
    EXPECT_TRUE(SandboxDirGuard::Exists(guard.RootPath()));
}

/**
 * @tc.name: SweepStaleSessions006
 * @tc.desc: A busy orphan cgroup makes the orphan pass report a failure
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, SweepStaleSessions006, TestSize.Level0)
{
    SandboxDirGuard guard("sweep_busy_orphan");
    ASSERT_TRUE(guard.MountRootExists());
    std::error_code ec;
    const std::string orphanCgroup = guard.BaseDir() + "/memcg/cli_sandbox/100/com.orphan/abcdef";
    ASSERT_TRUE(std::filesystem::create_directories(orphanCgroup, ec));
    {
        std::ofstream marker(orphanCgroup + "/keep");
        ASSERT_TRUE(marker.is_open());
    }

    SandboxManager manager;
    guard.Bind(manager);
    manager.SweepStaleSessions();
    EXPECT_TRUE(std::filesystem::exists(orphanCgroup + "/keep", ec));

    std::filesystem::remove_all(guard.BaseDir() + "/memcg", ec);
}

/**
 * @tc.name: SweepStaleSessions007
 * @tc.desc: A base directory that cannot be opened ends the sweep without
 *           touching anything
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, SweepStaleSessions007, TestSize.Level0)
{
    const std::string root = MakeTempRoot("sweep_base_file");
    ASSERT_FALSE(root.empty());
    const std::string baseFile = root + "/base_file";
    {
        std::ofstream file(baseFile);
        ASSERT_TRUE(file.is_open());
    }

    SandboxManager manager;
    manager.sandboxBaseDir_ = baseFile;
    manager.resources_.memcgRoot_ = root + "/memcg";
    manager.resources_.pidsRoot_ = root + "/pids";
    manager.SweepStaleSessions();
    EXPECT_TRUE(SandboxDirGuard::Exists(baseFile));

    std::error_code ec;
    std::filesystem::remove_all(root, ec);
}

/**
 * @tc.name: RetireDeadSession001
 * @tc.desc: A root outside the owned base is refused, so the pair stays for a
 *           later sweep
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, RetireDeadSession001, TestSize.Level0)
{
    const std::string root = MakeTempRoot("retire_unowned");
    ASSERT_FALSE(root.empty());
    const std::string subPath = root + "/session_root";
    const std::string lockPath = subPath + ".lock";
    std::error_code ec;
    ASSERT_TRUE(std::filesystem::create_directories(subPath, ec));
    {
        std::ofstream payload(subPath + "/payload");
        ASSERT_TRUE(payload.is_open());
    }
    {
        std::ofstream lock(lockPath);
        ASSERT_TRUE(lock.is_open());
    }

    SandboxManager manager;
    manager.sandboxBaseDir_ = root + "/base_elsewhere";
    manager.resources_.memcgRoot_ = root + "/memcg";
    manager.resources_.pidsRoot_ = root + "/pids";
    int probeFd = HoldSessionLockForTest(lockPath);
    ASSERT_GE(probeFd, 0);
    EXPECT_FALSE(manager.RetireDeadSession(subPath, lockPath, probeFd));
    EXPECT_TRUE(SandboxDirGuard::Exists(subPath));
    EXPECT_TRUE(SandboxDirGuard::Exists(lockPath));

    std::filesystem::remove_all(root, ec);
}

/**
 * @tc.name: RemoveSandboxDirTree001
 * @tc.desc: Refusals come before any deletion, and a symlink under an owned root
 *           is unlinked with the tree
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, RemoveSandboxDirTree001, TestSize.Level0)
{
    SandboxDirGuard guard("remove_dir_tree");
    ASSERT_TRUE(guard.MountRootExists());
    std::error_code ec;
    ASSERT_TRUE(std::filesystem::create_directories(guard.BaseDir(), ec));
    SandboxManager manager;
    guard.Bind(manager);

    const std::string outside = MakeTempRoot("remove_dir_outside");
    ASSERT_FALSE(outside.empty());
    const std::string outsideRoot = outside + "/root";
    ASSERT_TRUE(std::filesystem::create_directories(outsideRoot, ec));
    EXPECT_EQ(SANDBOX_ERR_PATH_INVALID, manager.RemoveSandboxDirTree(outsideRoot));
    EXPECT_TRUE(SandboxDirGuard::Exists(outsideRoot));

    EXPECT_EQ(SANDBOX_ERR_PATH_INVALID,
        manager.RemoveSandboxDirTree(guard.BaseDir() + "/deadbeef"));

    const std::string asFile = guard.BaseDir() + "/cafebabe";
    {
        std::ofstream file(asFile);
        ASSERT_TRUE(file.is_open());
    }
    EXPECT_EQ(SANDBOX_ERR_PATH_INVALID, manager.RemoveSandboxDirTree(asFile));
    std::filesystem::remove(asFile, ec);

    ASSERT_TRUE(std::filesystem::create_directories(guard.RootPath(), ec));
    ASSERT_EQ(0, symlink("/tmp", (guard.RootPath() + "/link").c_str()));
    {
        std::ofstream payload(guard.RootPath() + "/payload");
        ASSERT_TRUE(payload.is_open());
    }
    EXPECT_EQ(SANDBOX_SUCCESS, manager.RemoveSandboxDirTree(guard.RootPath()));
    EXPECT_FALSE(SandboxDirGuard::Exists(guard.RootPath()));

    std::filesystem::remove_all(outside, ec);
}

/**
 * @tc.name: Cleanup005
 * @tc.desc: An owned root that is already gone needs no lock removal
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, Cleanup005, TestSize.Level0)
{
    SandboxDirGuard guard("cleanup_missing_root");
    ASSERT_TRUE(guard.MountRootExists());
    SandboxManager manager;
    guard.Bind(manager);
    manager.newRootPath_ = guard.BaseDir() + "/deadbeef";
    manager.mountTargets_.clear();
    manager.Cleanup();
    EXPECT_TRUE(manager.newRootPath_.empty());
}

/**
 * @tc.name: IsOwnedSandboxRoot001
 * @tc.desc: Only canonical paths strictly under the base are owned
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, IsOwnedSandboxRoot001, TestSize.Level0)
{
    SandboxManager manager;
    const std::string base = "/tmp/claw_ut_owned_" + std::to_string(getpid());
    manager.sandboxBaseDir_ = base;
    EXPECT_TRUE(manager.IsOwnedSandboxRoot(base + "/x"));
    EXPECT_FALSE(manager.IsOwnedSandboxRoot(base));
    EXPECT_FALSE(manager.IsOwnedSandboxRoot("/tmp/claw_ut_other/x"));
    EXPECT_FALSE(manager.IsOwnedSandboxRoot(base + "/x/.."));

    // The base may carry a trailing slash; its derived paths still match.
    manager.sandboxBaseDir_ = base + "/";
    EXPECT_TRUE(manager.IsOwnedSandboxRoot(base + "/y"));
}

/**
 * @tc.name: ReclaimStaleSessionRoot003
 * @tc.desc: A lock this launch created is not evidence that the older root is dead
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, ReclaimStaleSessionRoot003, TestSize.Level0)
{
    SandboxDirGuard guard("reclaim_no_lock_file");
    ASSERT_TRUE(guard.MountRootExists());
    std::error_code ec;
    ASSERT_TRUE(std::filesystem::create_directories(guard.RootPath(), ec));
    const std::string lockPath = guard.RootPath() + ".lock";
    int lockFd = open(lockPath.c_str(), O_CREAT | O_RDWR, 0644);
    ASSERT_GE(lockFd, 0);
    SANDBOX_FDSAN_MARK(lockFd, SANDBOX_FDSAN_SITE_SESSION_LOCK);

    SandboxManager manager;
    guard.Bind(manager);
    manager.sessionLockFd_ = lockFd;
    const char *reason = nullptr;
    EXPECT_FALSE(manager.ReclaimStaleSessionRoot(guard.Name(), guard.RootPath(),
        lockPath, false, reason));
    EXPECT_NE(std::string::npos, std::string(reason).find("no earlier lock file"));
    EXPECT_TRUE(SandboxDirGuard::Exists(guard.RootPath()));
    // The lock belonged to this launch, so it does not outlive the attempt.
    EXPECT_FALSE(SandboxDirGuard::Exists(lockPath));
    EXPECT_EQ(-1, manager.sessionLockFd_);
}

/**
 * @tc.name: ReclaimStaleSessionRoot004
 * @tc.desc: A dangling link at the root path counts as already removed
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, ReclaimStaleSessionRoot004, TestSize.Level0)
{
    SandboxDirGuard guard("reclaim_dangling");
    ASSERT_TRUE(guard.MountRootExists());
    std::error_code ec;
    ASSERT_TRUE(std::filesystem::create_directories(guard.BaseDir(), ec));
    ASSERT_EQ(0, symlink((guard.BaseDir() + "/nowhere").c_str(), guard.RootPath().c_str()));
    const std::string lockPath = guard.RootPath() + ".lock";
    {
        std::ofstream lock(lockPath);
        ASSERT_TRUE(lock.is_open());
    }

    SandboxManager manager;
    guard.Bind(manager);
    int lockFd = open(lockPath.c_str(), O_RDWR);
    ASSERT_GE(lockFd, 0);
    SANDBOX_FDSAN_MARK(lockFd, SANDBOX_FDSAN_SITE_SESSION_LOCK);
    manager.sessionLockFd_ = lockFd;
    const char *reason = nullptr;
    EXPECT_TRUE(manager.ReclaimStaleSessionRoot(guard.Name(), guard.RootPath(),
        lockPath, true, reason));
    EXPECT_TRUE(SandboxDirGuard::Exists(lockPath));
}

/**
 * @tc.name: ReclaimStaleSessionRoot005
 * @tc.desc: A root that cannot be removed keeps its lock and says why
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, ReclaimStaleSessionRoot005, TestSize.Level0)
{
    SandboxDirGuard guard("reclaim_undeletable");
    ASSERT_TRUE(guard.MountRootExists());
    std::error_code ec;
    const std::string target = guard.BaseDir() + "/target";
    ASSERT_TRUE(std::filesystem::create_directories(target, ec));
    ASSERT_EQ(0, symlink(target.c_str(), guard.RootPath().c_str()));
    const std::string lockPath = guard.RootPath() + ".lock";
    {
        std::ofstream lock(lockPath);
        ASSERT_TRUE(lock.is_open());
    }

    SandboxManager manager;
    guard.Bind(manager);
    int lockFd = open(lockPath.c_str(), O_RDWR);
    ASSERT_GE(lockFd, 0);
    SANDBOX_FDSAN_MARK(lockFd, SANDBOX_FDSAN_SITE_SESSION_LOCK);
    manager.sessionLockFd_ = lockFd;
    const char *reason = nullptr;
    EXPECT_FALSE(manager.ReclaimStaleSessionRoot(guard.Name(), guard.RootPath(),
        lockPath, true, reason));
    EXPECT_NE(std::string::npos, std::string(reason).find("could not be removed"));
    EXPECT_TRUE(SandboxDirGuard::Exists(lockPath));
    EXPECT_EQ(-1, manager.sessionLockFd_);

    std::filesystem::remove_all(target, ec);
}

/**
 * @tc.name: CreateSessionRoot009
 * @tc.desc: An empty base or one under a regular file fails before any lock exists
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, CreateSessionRoot009, TestSize.Level0)
{
    SandboxManager emptyBase;
    emptyBase.sandboxBaseDir_.clear();
    EXPECT_EQ(SANDBOX_ERR_PATH_INVALID, emptyBase.CreateSessionRoot());

    const std::string root = MakeTempRoot("create_base_under_file");
    ASSERT_FALSE(root.empty());
    const std::string blocker = root + "/blocker";
    {
        std::ofstream file(blocker);
        ASSERT_TRUE(file.is_open());
    }
    SandboxManager underFile;
    underFile.sandboxBaseDir_ = blocker + "/base";
    underFile.resources_.memcgRoot_ = root + "/memcg";
    underFile.resources_.pidsRoot_ = root + "/pids";
    EXPECT_EQ(SANDBOX_ERR_PATH_CREATE_FAILED, underFile.CreateSessionRoot());

    std::error_code ec;
    std::filesystem::remove_all(root, ec);
}

/**
 * @tc.name: CreateSessionRoot010
 * @tc.desc: A directory at the lock path cannot be opened as a lock file
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, CreateSessionRoot010, TestSize.Level0)
{
    SandboxDirGuard guard("create_lock_dir");
    ASSERT_TRUE(guard.MountRootExists());
    std::error_code ec;
    ASSERT_TRUE(std::filesystem::create_directories(guard.RootPath() + ".lock", ec));

    SandboxManager manager;
    guard.Bind(manager);
    manager.config_.name = guard.Name();
    EXPECT_EQ(SANDBOX_ERR_PATH_CREATE_FAILED, manager.CreateSessionRoot());
    EXPECT_TRUE(manager.newRootPath_.empty());
}

/**
 * @tc.name: EstablishSessionRoot001
 * @tc.desc: A root that cannot be created drops the launch's own lock
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, EstablishSessionRoot001, TestSize.Level0)
{
    const std::string root = MakeTempRoot("establish_mkdir_fail");
    ASSERT_FALSE(root.empty());
    const std::string blocker = root + "/blocker";
    {
        std::ofstream file(blocker);
        ASSERT_TRUE(file.is_open());
    }

    SandboxManager manager;
    manager.sessionLockFd_ = -1;
    EXPECT_EQ(SANDBOX_ERR_PATH_CREATE_FAILED,
        manager.EstablishSessionRoot("sess", blocker + "/child", root + "/sess.lock"));
    EXPECT_TRUE(manager.newRootPath_.empty());

    std::error_code ec;
    std::filesystem::remove_all(root, ec);
}

/**
 * @tc.name: RetireDeadSession002
 * @tc.desc: A root outside the owned base is not removed, and its lock stays
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, RetireDeadSession002, TestSize.Level0)
{
    const std::string root = MakeTempRoot("retire_unowned");
    ASSERT_FALSE(root.empty());
    const std::string subPath = root + "/session";
    const std::string lockPath = subPath + ".lock";
    std::error_code ec;
    ASSERT_TRUE(std::filesystem::create_directories(subPath, ec));
    {
        std::ofstream lock(lockPath);
        ASSERT_TRUE(lock.is_open());
    }

    SandboxManager manager;
    manager.sandboxBaseDir_ = root + "/base_elsewhere";
    manager.resources_.memcgRoot_ = root + "/memcg";
    manager.resources_.pidsRoot_ = root + "/pids";
    int probeFd = HoldSessionLockForTest(lockPath);
    ASSERT_GE(probeFd, 0);
    EXPECT_FALSE(manager.RetireDeadSession(subPath, lockPath, probeFd));
    EXPECT_EQ(-1, probeFd);
    EXPECT_TRUE(SandboxDirGuard::Exists(subPath));
    EXPECT_TRUE(SandboxDirGuard::Exists(lockPath));

    std::filesystem::remove_all(root, ec);
}

/**
 * @tc.name: RetireDeadSession003
 * @tc.desc: A root that is already gone only needs its lock removed
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, RetireDeadSession003, TestSize.Level0)
{
    const std::string root = MakeTempRoot("retire_root_gone");
    ASSERT_FALSE(root.empty());
    const std::string subPath = root + "/session";
    const std::string lockPath = subPath + ".lock";
    {
        std::ofstream lock(lockPath);
        ASSERT_TRUE(lock.is_open());
    }

    SandboxManager manager;
    manager.sandboxBaseDir_ = root;
    manager.resources_.memcgRoot_ = root + "/memcg";
    manager.resources_.pidsRoot_ = root + "/pids";
    int probeFd = HoldSessionLockForTest(lockPath);
    ASSERT_GE(probeFd, 0);
    EXPECT_TRUE(manager.RetireDeadSession(subPath, lockPath, probeFd));
    EXPECT_FALSE(SandboxDirGuard::Exists(lockPath));

    std::error_code ec;
    std::filesystem::remove_all(root, ec);
}

/**
 * @tc.name: RemoveSandboxDirTree002
 * @tc.desc: An owned root that is already gone is reported, not treated as deleted
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, RemoveSandboxDirTree002, TestSize.Level0)
{
    SandboxDirGuard guard("remove_tree_missing");
    ASSERT_TRUE(guard.MountRootExists());
    SandboxManager manager;
    guard.Bind(manager);
    EXPECT_EQ(SANDBOX_ERR_PATH_INVALID,
        manager.RemoveSandboxDirTree(guard.BaseDir() + "/missing"));
}

/**
 * @tc.name: SweepStaleSessions005
 * @tc.desc: A free lock with a busy session cgroup is not retired
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, SweepStaleSessions005, TestSize.Level0)
{
    SandboxDirGuard guard("sweep_busy_session");
    ASSERT_TRUE(guard.MountRootExists());
    std::error_code ec;
    ASSERT_TRUE(std::filesystem::create_directories(guard.RootPath(), ec));
    {
        std::ofstream lock(guard.RootPath() + ".lock");
        ASSERT_TRUE(lock.is_open());
    }
    const std::string cgroup = guard.BaseDir() + "/memcg/cli_sandbox/100/com.example/" + guard.Name();
    ASSERT_TRUE(std::filesystem::create_directories(cgroup, ec));
    {
        std::ofstream keep(cgroup + "/keep");
        ASSERT_TRUE(keep.is_open());
    }

    SandboxManager manager;
    guard.Bind(manager);
    manager.config_.currentUserId = "100";
    manager.config_.bundleName = "com.example";
    manager.SweepStaleSessions();
    EXPECT_TRUE(SandboxDirGuard::Exists(guard.RootPath()));
    EXPECT_TRUE(SandboxDirGuard::Exists(guard.RootPath() + ".lock"));
    EXPECT_TRUE(std::filesystem::exists(cgroup + "/keep", ec));
}

/**
 * @tc.name: Cleanup006
 * @tc.desc: A pair that cannot be removed keeps its lock for the next sweep
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, Cleanup006, TestSize.Level0)
{
    SandboxDirGuard guard("cleanup_pair_fail");
    ASSERT_TRUE(guard.MountRootExists());
    std::error_code ec;
    ASSERT_TRUE(std::filesystem::create_directories(guard.BaseDir(), ec));
    // Owned by path, but a link is not a tree that RemoveSandboxDirTree deletes.
    ASSERT_EQ(0, symlink(guard.BaseDir().c_str(), guard.RootPath().c_str()));
    {
        std::ofstream lock(guard.RootPath() + ".lock");
        ASSERT_TRUE(lock.is_open());
    }

    SandboxManager manager;
    guard.Bind(manager);
    manager.config_.name = guard.Name();
    manager.newRootPath_ = guard.RootPath();
    manager.mountTargets_.clear();
    manager.Cleanup();
    EXPECT_TRUE(SandboxDirGuard::Exists(guard.RootPath() + ".lock"));
    EXPECT_TRUE(manager.newRootPath_.empty());
}

/**
 * @tc.name: CreateSessionRoot011
 * @tc.desc: A failed entropy source fails the launch instead of drawing a guessable name
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, CreateSessionRoot011, TestSize.Level0)
{
    SandboxDirGuard guard("create_no_entropy");
    ASSERT_TRUE(guard.MountRootExists());
    SandboxManager manager;
    guard.Bind(manager);

    ScopedLifecycleMock mock;
    g_lifecycleMockState.getrandomFail = true;
    EXPECT_EQ(SANDBOX_ERR_SANDBOX_PATH_EXHAUSTED, manager.CreateSessionRoot());
}

/**
 * @tc.name: AcquireSessionLock001
 * @tc.desc: Lock faults map to refusals, and an unreadable owner is still "active"
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, AcquireSessionLock001, TestSize.Level0)
{
    SandboxDirGuard guard("acquire_lock_faults");
    ASSERT_TRUE(guard.MountRootExists());
    std::error_code ec;
    ASSERT_TRUE(std::filesystem::create_directories(guard.BaseDir(), ec));

    SandboxManager manager;
    guard.Bind(manager);
    ScopedLifecycleMock mock;
    bool lockFileExisted = false;
    g_lifecycleMockState.setLockErrno = ENOLCK;
    EXPECT_EQ(SANDBOX_ERR_PATH_CREATE_FAILED,
        manager.AcquireSessionLock(guard.Name(), lockFileExisted));
    EXPECT_EQ(-1, manager.sessionLockFd_);

    g_lifecycleMockState.setLockErrno = EACCES;
    EXPECT_EQ(SANDBOX_ERR_SESSION_ALREADY_ACTIVE,
        manager.AcquireSessionLock(guard.Name(), lockFileExisted));

    // A conflicting lock whose owner cannot be read still means "active".
    g_lifecycleMockState.setLockErrno = EAGAIN;
    g_lifecycleMockState.getLockMode = 1;
    EXPECT_EQ(SANDBOX_ERR_SESSION_ALREADY_ACTIVE,
        manager.AcquireSessionLock(guard.Name(), lockFileExisted));
    g_lifecycleMockState.getLockMode = 2;
    EXPECT_EQ(SANDBOX_ERR_SESSION_ALREADY_ACTIVE,
        manager.AcquireSessionLock(guard.Name(), lockFileExisted));
}

/**
 * @tc.name: RetireDeadSession004
 * @tc.desc: A lock that cannot be unlinked is reported but not retried forever
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, RetireDeadSession004, TestSize.Level0)
{
    const std::string root = MakeTempRoot("retire_unlink_fail");
    ASSERT_FALSE(root.empty());
    const std::string subPath = root + "/session";
    const std::string lockPath = subPath + ".lock";
    std::error_code ec;
    ASSERT_TRUE(std::filesystem::create_directories(subPath, ec));
    {
        std::ofstream lock(lockPath);
        ASSERT_TRUE(lock.is_open());
    }

    SandboxManager manager;
    manager.sandboxBaseDir_ = root;
    manager.resources_.memcgRoot_ = root + "/memcg";
    manager.resources_.pidsRoot_ = root + "/pids";
    int probeFd = HoldSessionLockForTest(lockPath);
    ASSERT_GE(probeFd, 0);

    ScopedLifecycleMock mock;
    g_lifecycleMockState.failUnlinkPath = lockPath;
    // The tree is gone, so the pair is considered retired even though the
    // unlink failed; the leftover lock is the known leak path.
    EXPECT_TRUE(manager.RetireDeadSession(subPath, lockPath, probeFd));
    EXPECT_FALSE(SandboxDirGuard::Exists(subPath));
    EXPECT_TRUE(SandboxDirGuard::Exists(lockPath));

    std::filesystem::remove_all(root, ec);
}

/**
 * @tc.name: ReclaimStaleSessionRoot006
 * @tc.desc: A lock that cannot be dropped is logged, and the launch still fails
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, ReclaimStaleSessionRoot006, TestSize.Level0)
{
    SandboxDirGuard guard("reclaim_unlink_fail");
    ASSERT_TRUE(guard.MountRootExists());
    std::error_code ec;
    ASSERT_TRUE(std::filesystem::create_directories(guard.RootPath(), ec));
    const std::string lockPath = guard.RootPath() + ".lock";
    int lockFd = open(lockPath.c_str(), O_CREAT | O_RDWR, 0644);
    ASSERT_GE(lockFd, 0);
    SANDBOX_FDSAN_MARK(lockFd, SANDBOX_FDSAN_SITE_SESSION_LOCK);

    SandboxManager manager;
    guard.Bind(manager);
    manager.sessionLockFd_ = lockFd;
    const char *reason = nullptr;

    ScopedLifecycleMock mock;
    g_lifecycleMockState.failUnlinkPath = lockPath;
    EXPECT_FALSE(manager.ReclaimStaleSessionRoot(guard.Name(), guard.RootPath(),
        lockPath, false, reason));
    EXPECT_TRUE(SandboxDirGuard::Exists(guard.RootPath()));
    EXPECT_TRUE(SandboxDirGuard::Exists(lockPath));
    EXPECT_EQ(-1, manager.sessionLockFd_);
}

/**
 * @tc.name: SweepStaleSessions009
 * @tc.desc: A probe that cannot lock assumes the session is alive and leaves it alone
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxMountTest, SweepStaleSessions009, TestSize.Level0)
{
    SandboxDirGuard guard("sweep_probe_faults");
    ASSERT_TRUE(guard.MountRootExists());
    std::error_code ec;
    ASSERT_TRUE(std::filesystem::create_directories(guard.RootPath(), ec));
    {
        std::ofstream lock(guard.RootPath() + ".lock");
        ASSERT_TRUE(lock.is_open());
    }

    SandboxManager manager;
    guard.Bind(manager);
    ScopedLifecycleMock mock;
    g_lifecycleMockState.setLockErrno = ENOLCK;
    manager.SweepStaleSessions();
    EXPECT_TRUE(SandboxDirGuard::Exists(guard.RootPath()));
    g_lifecycleMockState.setLockErrno = EACCES;
    manager.SweepStaleSessions();
    EXPECT_TRUE(SandboxDirGuard::Exists(guard.RootPath()));
    EXPECT_TRUE(SandboxDirGuard::Exists(guard.RootPath() + ".lock"));
}

} // namespace SANDBOX
} // namespace AccessControl
} // namespace OHOS
