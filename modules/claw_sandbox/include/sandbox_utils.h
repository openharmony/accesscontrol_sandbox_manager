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

#ifndef CLAW_SANDBOX_UTILS_H
#define CLAW_SANDBOX_UTILS_H

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include <sys/types.h>

// Only a pointer is passed, so <dirent.h> stays out of every includer.
struct dirent;

namespace OHOS {
namespace AccessControl {
namespace SANDBOX {

std::string GetRealPath(const std::string &path);

// Strict decimal parse: the whole string or nothing, no sign and no leading
// space. A prefix reading would silently stand for a different number.
bool ParseDecimalU64(std::string_view text, uint64_t &value);

// Supplementary groups from the "Groups:" line of /proc/<pid>/status.
bool ParseStatusGroups(const std::string &status, std::vector<gid_t> &groups);

// Whether path resolves to dir itself or to something inside it. Both sides are
// canonicalised first, so ".." and symlinks cannot be used to step outside.
bool IsPathUnder(const std::string &path, const std::string &dir);

// Whether path is an absolute path that needs no lexical normalisation: no
// "//", no "." or ".." components, and no trailing slash except for "/".
// Callers that compare paths for overlap rely on this so two spellings of the
// same location cannot pass as different mount targets.
bool IsCanonicalAbsolutePath(const std::string &path);

// Decode "\ooo" octal escapes: a backslash followed by three octal digits
// carrying one byte, the form /proc/self/mountinfo uses for space, tab,
// newline and backslash. A malformed sequence is kept verbatim.
std::string DecodeOctalEscapes(const std::string &raw);

// Longest session name, and the bound the config parser applies to "name".
constexpr size_t SESSION_NAME_MAX_LENGTH = 64;

// Whether name is usable as a session id: non-empty, at most
// SESSION_NAME_MAX_LENGTH characters, all of them alphanumeric, '_' or '-'. Any
// other character is refused so the name stays a directory name that cannot
// leave the base or collide with the .lock suffix.
bool IsValidSessionName(const std::string &name);

// Whether a readdir entry is a real directory. cgroupfs mixes sub-cgroups with
// pseudo-files, and d_type may be DT_UNKNOWN, so this cannot be a d_type compare.
bool IsDirectoryEntry(int dirFd, const struct dirent *entry);

// Whether fd still refers to the file linked at path, without following a
// symlink: a link where the file was opened with O_NOFOLLOW is a different file.
// Useful after open(): a peer may have replaced or unlinked the path, and acting
// on the old inode would be invisible to everyone else.
bool IsFdSameFileAsPath(int fd, const std::string &path);

bool IsPcMode(bool defaultValue);

} // namespace SANDBOX
} // namespace AccessControl
} // namespace OHOS
#endif // CLAW_SANDBOX_UTILS_H
