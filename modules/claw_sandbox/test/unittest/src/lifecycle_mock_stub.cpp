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
 * lifecycle_mock_stub.cpp
 *
 * Fault injection for the lifecycle branches the normal filesystem cannot
 * produce. The test target compiles every source with the corresponding -D
 * renames, so calls made from production code land here while the production
 * sources stay untouched.
 *
 * Every stub forwards through the syscall itself instead of the libc wrapper,
 * which also keeps a call from recursing into its own definition. With all knobs
 * off the behaviour is the kernel's.
 */

#include "lifecycle_mock_state.h"

#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstring>

#include <fcntl.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace OHOS {
namespace AccessControl {
namespace SANDBOX {
LifecycleMockState g_lifecycleMockState;
} // namespace SANDBOX
} // namespace AccessControl
} // namespace OHOS

using namespace OHOS::AccessControl::SANDBOX;

namespace {
// getLockMode value that makes F_GETLK report "no lock held".
constexpr int MOCK_GETLK_UNLOCKED = 2;

bool HasPrefix(const char *text, const std::string &prefix)
{
    return text != nullptr && !prefix.empty() && prefix.size() <= strlen(text) &&
        strncmp(text, prefix.c_str(), prefix.size()) == 0;
}
} // namespace

extern "C" {
ssize_t WrapGetrandom(void *buf, size_t buflen, unsigned int flags)
{
    if (g_lifecycleMockState.getrandomFail) {
        errno = g_lifecycleMockState.getrandomErrno;
        return -1;
    }
    return syscall(SYS_getrandom, buf, buflen, flags);
}

int WrapFcntl(int fd, int cmd, ...)
{
    va_list ap;
    va_start(ap, cmd);
    long arg = va_arg(ap, long);
    va_end(ap);

    LifecycleMockState &mock = g_lifecycleMockState;
    if (cmd == F_SETLK && mock.setLockErrno != 0) {
        errno = mock.setLockErrno;
        return -1;
    }
    if (cmd == F_GETLK && mock.getLockMode != 0) {
        if (mock.getLockMode == MOCK_GETLK_UNLOCKED) {
            static_cast<struct flock *>(reinterpret_cast<void *>(arg))->l_type = F_UNLCK;
            return 0;
        }
        errno = EINVAL;
        return -1;
    }
    return syscall(SYS_fcntl, fd, cmd, arg);
}

ssize_t WrapWrite(int fd, const void *buf, size_t count)
{
    const std::string &content = g_lifecycleMockState.shortWriteContent;
    if (!content.empty() && count == content.size() &&
        memcmp(buf, content.data(), count) == 0) {
        // A short write: some bytes went out, errno is not set.
        return static_cast<ssize_t>(count - 1);
    }
    return syscall(SYS_write, fd, buf, count);
}

int WrapMkdir(const char *path, mode_t mode)
{
    if (HasPrefix(path, g_lifecycleMockState.failMkdirPrefix)) {
        errno = g_lifecycleMockState.mkdirErrno;
        return -1;
    }
    return syscall(SYS_mkdirat, AT_FDCWD, path, mode);
}

int WrapAccess(const char *path, int mode)
{
    if (path != nullptr && !g_lifecycleMockState.failAccessPath.empty() &&
        g_lifecycleMockState.failAccessPath == path) {
        errno = EACCES;
        return -1;
    }
    return syscall(SYS_faccessat, AT_FDCWD, path, mode);
}

int WrapUnlink(const char *path)
{
    if (path != nullptr && !g_lifecycleMockState.failUnlinkPath.empty() &&
        g_lifecycleMockState.failUnlinkPath == path) {
        errno = EACCES;
        return -1;
    }
    return syscall(SYS_unlinkat, AT_FDCWD, path, 0);
}

} // extern "C"
