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

#ifndef LIFECYCLE_MOCK_STATE_H
#define LIFECYCLE_MOCK_STATE_H

#include <cerrno>
#include <string>

namespace OHOS {
namespace AccessControl {
namespace SANDBOX {

/*
 * Fault injection for the session lifecycle, wired up through -D renames in the
 * test target's cflags_cc (getrandom, fcntl, mkdir, access, unlink, write). Every
 * knob is off by default and the stubs forward through the corresponding
 * syscall, so the rest of the suite keeps using the real kernel.
 *
 * The faults deliberately target the error paths that normal test input cannot
 * reach: a filesystem that cannot honour a record lock, an unreadable parent,
 * a short write to a cgroup knob, and so on.
 */
struct LifecycleMockState {
    bool getrandomFail = false;
    int getrandomErrno = EIO;
    int setLockErrno = 0;              // non-zero: F_SETLK fails with it
    int getLockMode = 0;               // 0 pass, 1 fail with EINVAL, 2 report F_UNLCK
    std::string failMkdirPrefix;       // non-empty: mkdir below it fails
    int mkdirErrno = EACCES;
    std::string failAccessPath;        // non-empty: access() on it fails
    std::string failUnlinkPath;        // non-empty: unlink() on it fails
    std::string shortWriteContent;     // non-empty: matching writes are truncated
};

extern LifecycleMockState g_lifecycleMockState;

// Restores every knob on scope exit, so one failed assertion cannot leak a
// fault into the next case.
struct ScopedLifecycleMock {
    ScopedLifecycleMock() = default;
    ~ScopedLifecycleMock()
    {
        g_lifecycleMockState = LifecycleMockState();
    }
    ScopedLifecycleMock(const ScopedLifecycleMock &) = delete;
    ScopedLifecycleMock &operator=(const ScopedLifecycleMock &) = delete;
};

} // namespace SANDBOX
} // namespace AccessControl
} // namespace OHOS

#endif // LIFECYCLE_MOCK_STATE_H
