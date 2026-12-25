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

#include "claw_sandbox_utils_test.h"
#include "sandbox_utils.h"
#include "scoped_pc_mode.h"
#include "securec.h"

#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

using namespace testing::ext;

namespace OHOS {
namespace AccessControl {
namespace SANDBOX {

void ClawSandboxUtilsTest::SetUpTestCase() {}
void ClawSandboxUtilsTest::TearDownTestCase() {}
void ClawSandboxUtilsTest::SetUp() {}
void ClawSandboxUtilsTest::TearDown() {}

/**
 * @tc.name: GetRealPath001
 * @tc.desc: GetRealPath resolves an existing absolute path
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxUtilsTest, GetRealPath001, TestSize.Level0)
{
    EXPECT_EQ("/", GetRealPath("/"));
}

/**
 * @tc.name: GetRealPath002
 * @tc.desc: GetRealPath returns an empty string for a path that cannot be resolved
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxUtilsTest, GetRealPath002, TestSize.Level0)
{
    EXPECT_EQ("", GetRealPath("/claw_sandbox_ut_no_such_path/nope"));
    EXPECT_EQ("", GetRealPath(""));
}

/**
 * @tc.name: IsCanonicalAbsolutePath001
 * @tc.desc: Only absolute paths with no redundant or traversing components pass
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxUtilsTest, IsCanonicalAbsolutePath001, TestSize.Level0)
{
    EXPECT_FALSE(IsCanonicalAbsolutePath(""));
    EXPECT_FALSE(IsCanonicalAbsolutePath("relative/path"));
    EXPECT_FALSE(IsCanonicalAbsolutePath("/data/"));
    EXPECT_FALSE(IsCanonicalAbsolutePath("//data"));
    EXPECT_FALSE(IsCanonicalAbsolutePath("/data//file"));
    EXPECT_FALSE(IsCanonicalAbsolutePath("/data/./file"));
    EXPECT_FALSE(IsCanonicalAbsolutePath("/data/../file"));
    EXPECT_FALSE(IsCanonicalAbsolutePath("/data/.."));

    EXPECT_TRUE(IsCanonicalAbsolutePath("/"));
    EXPECT_TRUE(IsCanonicalAbsolutePath("/data"));
    EXPECT_TRUE(IsCanonicalAbsolutePath("/data/file"));
    EXPECT_TRUE(IsCanonicalAbsolutePath("/data/.dotdir"));
    EXPECT_TRUE(IsCanonicalAbsolutePath("/data/test.dir/file"));
    EXPECT_TRUE(IsCanonicalAbsolutePath("/data/..."));
}

/**
 * @tc.name: DecodeOctalEscapes001
 * @tc.desc: Only a complete three-digit octal escape is decoded; anything else
 *           stays as written so a malformed field cannot silently change
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxUtilsTest, DecodeOctalEscapes001, TestSize.Level0)
{
    // The four characters mountinfo escapes, as a consumer example.
    EXPECT_EQ("/data/My Files", DecodeOctalEscapes("/data/My\\040Files"));
    EXPECT_EQ("a\tb\nc", DecodeOctalEscapes("a\\011b\\012c"));
    EXPECT_EQ("a\\b", DecodeOctalEscapes("a\\134b"));

    // Nothing to decode, and several escapes in one field.
    EXPECT_EQ("", DecodeOctalEscapes(""));
    EXPECT_EQ("/data", DecodeOctalEscapes("/data"));
    EXPECT_EQ("/a b c", DecodeOctalEscapes("/a\\040b\\040c"));

    // Not a decodable escape: kept verbatim, character by character.
    EXPECT_EQ("\\xyz", DecodeOctalEscapes("\\xyz"));
    EXPECT_EQ("\\08", DecodeOctalEscapes("\\08"));
    EXPECT_EQ("\\777", DecodeOctalEscapes("\\777"));
    EXPECT_EQ("trail\\", DecodeOctalEscapes("trail\\"));
}

namespace {
/*
 * A directory this process can create things in. IsPathUnder resolves both of
 * its arguments through realpath, so every path in these cases has to exist -
 * a made-up path only ever exercises the "unresolvable" branch.
 */
std::string WritableDir()
{
    const char *envDir = getenv("TMPDIR");
    const std::vector<std::string> candidates = {
        (envDir != nullptr && envDir[0] == '/') ? std::string(envDir) : std::string(),
        "/data/local/tmp", "/data", "/tmp", ".",
    };
    for (const std::string &dir : candidates) {
        if (dir.empty()) {
            continue;
        }
        const std::string probe = dir + "/claw_ut_utils_" + std::to_string(getpid());
        if (mkdir(probe.c_str(), S_IRWXU) == 0) {
            rmdir(probe.c_str());
            return dir;
        }
    }
    return "";
}
} // namespace

/**
 * @tc.name: ParseStatusGroups_001
 * @tc.desc: The Groups line of a status file parses in order, trailing space included
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxUtilsTest, ParseStatusGroups_001, TestSize.Level0)
{
    const std::string status = "Name:\tsh\nUid:\t20020026\t20020026\t20020026\t20020026\n"
        "FDSize:\t64\nGroups:\t1006 1097 3009 20020026 \nNStgid:\t1234\n";
    std::vector<gid_t> groups;
    ASSERT_TRUE(ParseStatusGroups(status, groups));
    EXPECT_EQ((std::vector<gid_t>{1006, 1097, 3009, 20020026}), groups);
}

/**
 * @tc.name: ParseStatusGroups_002
 * @tc.desc: An empty Groups line is a valid empty list, also as the last line
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxUtilsTest, ParseStatusGroups_002, TestSize.Level0)
{
    std::vector<gid_t> groups = {1};
    ASSERT_TRUE(ParseStatusGroups("Name:\tsh\nGroups:\t\nNStgid:\t1\n", groups));
    EXPECT_TRUE(groups.empty());

    groups = {1};
    ASSERT_TRUE(ParseStatusGroups("Name:\tsh\nGroups:", groups));
    EXPECT_TRUE(groups.empty());
}

/**
 * @tc.name: ParseStatusGroups_003
 * @tc.desc: A missing Groups line or a malformed entry fails and leaves the output alone
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxUtilsTest, ParseStatusGroups_003, TestSize.Level0)
{
    const std::vector<std::string> cases = {
        "",
        "Name:\tsh\nUid:\t0\t0\t0\t0\n",
        "Groups:\t1006 abc\n",
        "Groups:\t-1\n",
        "Groups:\t1006,1097\n",
        "Groups:\t4294967295\n",
        "Groups:\t99999999999\n",
    };
    for (const auto &status : cases) {
        std::vector<gid_t> groups = {7};
        EXPECT_FALSE(ParseStatusGroups(status, groups)) << status;
        EXPECT_EQ((std::vector<gid_t>{7}), groups) << status;
    }
}

/**
 * @tc.name: ParseDecimalU64_001
 * @tc.desc: A run of digits and nothing else parses, including the largest value
 *           a uint64_t holds
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxUtilsTest, ParseDecimalU64_001, TestSize.Level0)
{
    uint64_t value = 1;
    EXPECT_TRUE(ParseDecimalU64("0", value));
    EXPECT_EQ(0u, value);

    EXPECT_TRUE(ParseDecimalU64("4660", value));
    EXPECT_EQ(4660u, value);

    EXPECT_TRUE(ParseDecimalU64("18446744073709551615", value));
    EXPECT_EQ(UINT64_MAX, value);
}

/**
 * @tc.name: ParseDecimalU64_002
 * @tc.desc: Nothing numeric at all is rejected: the from_chars error code branch
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxUtilsTest, ParseDecimalU64_002, TestSize.Level0)
{
    uint64_t value = 0;
    EXPECT_FALSE(ParseDecimalU64("", value));
    EXPECT_FALSE(ParseDecimalU64("abc", value));
    EXPECT_FALSE(ParseDecimalU64(" 12", value));   // no leading space, unlike strtoull
}

/**
 * @tc.name: ParseDecimalU64_003
 * @tc.desc: Digits followed by anything else are rejected: from_chars stops
 *           early and succeeds, so the "consumed it all" half of the condition
 *           is the only thing that catches this
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxUtilsTest, ParseDecimalU64_003, TestSize.Level0)
{
    uint64_t value = 0;
    EXPECT_FALSE(ParseDecimalU64("12abc", value));
    EXPECT_FALSE(ParseDecimalU64("12 ", value));
    EXPECT_FALSE(ParseDecimalU64("1.5", value));
}

/**
 * @tc.name: ParseDecimalU64_004
 * @tc.desc: A sign is rejected rather than wrapped, and a value past UINT64_MAX
 *           is rejected rather than saturated. Both are why from_chars is used
 *           here instead of strtoull, which would turn "-1" into UINT64_MAX.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxUtilsTest, ParseDecimalU64_004, TestSize.Level0)
{
    uint64_t value = 7;
    EXPECT_FALSE(ParseDecimalU64("-1", value));
    EXPECT_FALSE(ParseDecimalU64("+1", value));
    EXPECT_FALSE(ParseDecimalU64("18446744073709551616", value));  // UINT64_MAX + 1
}

/**
 * @tc.name: IsPathUnder001
 * @tc.desc: A path that does not resolve is not under anything, and nothing is
 *           under a directory that does not resolve
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxUtilsTest, IsPathUnder001, TestSize.Level0)
{
    EXPECT_FALSE(IsPathUnder("/claw_sandbox_ut_no_such_path/nope", "/"));
    EXPECT_FALSE(IsPathUnder("/", "/claw_sandbox_ut_no_such_dir"));
    EXPECT_FALSE(IsPathUnder("", "/"));
    EXPECT_FALSE(IsPathUnder("/", ""));
}

/**
 * @tc.name: IsPathUnder002
 * @tc.desc: Root contains every resolvable path, and a path equals itself
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxUtilsTest, IsPathUnder002, TestSize.Level0)
{
    // realDir == "/" takes its own branch, because the generic test below would
    // compare against a one-character prefix and then look for a second '/'.
    EXPECT_TRUE(IsPathUnder("/", "/"));

    const std::string dir = WritableDir();
    ASSERT_FALSE(dir.empty());
    EXPECT_TRUE(IsPathUnder(dir, "/"));
    // Same path both sides: equal, so contained.
    EXPECT_TRUE(IsPathUnder(dir, dir));
}

/**
 * @tc.name: IsPathUnder003
 * @tc.desc: Real containment, and the three ways the prefix test says no: too
 *           short, different prefix, and a prefix that is not a whole component
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxUtilsTest, IsPathUnder003, TestSize.Level0)
{
    const std::string base = WritableDir();
    ASSERT_FALSE(base.empty());
    const std::string tag = std::to_string(getpid());
    const std::string dir = base + "/claw_ut_x_" + tag;
    const std::string inside = dir + "/child";
    // dir's spelling plus a suffix: a string prefix match with no component
    // boundary, which is the case a plain prefix test gets wrong.
    const std::string sibling = dir + "_sib";
    // Longer than dir and sharing none of its last component, which is the only
    // way to reach the compare() arm - a shorter path stops at the size check.
    const std::string otherChild = base + "/claw_ut_y_" + tag + "/child";

    ASSERT_EQ(0, mkdir(dir.c_str(), S_IRWXU));
    ASSERT_EQ(0, mkdir(inside.c_str(), S_IRWXU));
    ASSERT_EQ(0, mkdir(sibling.c_str(), S_IRWXU));
    ASSERT_EQ(0, mkdir((base + "/claw_ut_y_" + tag).c_str(), S_IRWXU));
    ASSERT_EQ(0, mkdir(otherChild.c_str(), S_IRWXU));

    EXPECT_TRUE(IsPathUnder(inside, dir));        // contained
    EXPECT_FALSE(IsPathUnder(dir, inside));       // shorter than the directory
    EXPECT_FALSE(IsPathUnder(base, dir));         // shorter again, via the parent
    EXPECT_FALSE(IsPathUnder(sibling, dir));      // prefix matches, no '/' boundary
    EXPECT_FALSE(IsPathUnder(otherChild, dir));   // longer, prefix differs

    rmdir(otherChild.c_str());
    rmdir((base + "/claw_ut_y_" + tag).c_str());
    rmdir(sibling.c_str());
    rmdir(inside.c_str());
    rmdir(dir.c_str());
}

/**
 * @tc.name: IsPcMode001
 * @tc.desc: A set parameter decides, and the caller's default does not interfere
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxUtilsTest, IsPcMode001, TestSize.Level0)
{
    {
        ScopedPcMode pcMode("true");
        EXPECT_TRUE(IsPcMode(true));
        EXPECT_TRUE(IsPcMode(false));
    }
    {
        ScopedPcMode pcMode("false");
        EXPECT_FALSE(IsPcMode(true));
        EXPECT_FALSE(IsPcMode(false));
    }
}

/**
 * @tc.name: IsPcMode002
 * @tc.desc: An unparsable value hands the decision back to the caller, which is
 *          what lets the shell type gate and the APP seccomp profile disagree
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxUtilsTest, IsPcMode002, TestSize.Level0)
{
    ScopedPcMode pcMode("not-a-bool");
    EXPECT_TRUE(IsPcMode(true));
    EXPECT_FALSE(IsPcMode(false));
}

/**
 * @tc.name: IsDirectoryEntry001
 * @tc.desc: A null entry is refused, and d_type is ignored: the answer always
 *           comes from fstatat, so a real directory passes whatever d_type says
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxUtilsTest, IsDirectoryEntry001, TestSize.Level0)
{
    EXPECT_FALSE(IsDirectoryEntry(-1, nullptr));

    const std::string dir = WritableDir();
    ASSERT_FALSE(dir.empty());
    DIR *handle = opendir(dir.c_str());
    ASSERT_NE(nullptr, handle);
    struct dirent entry = {};
    (void)snprintf_s(entry.d_name, sizeof(entry.d_name), sizeof(entry.d_name) - 1, ".");
    // DT_UNKNOWN is what cgroupfs reports; a wrong hint must not decide either.
    entry.d_type = DT_UNKNOWN;
    EXPECT_TRUE(IsDirectoryEntry(dirfd(handle), &entry));
    entry.d_type = DT_REG;
    EXPECT_TRUE(IsDirectoryEntry(dirfd(handle), &entry));
    closedir(handle);
}

/**
 * @tc.name: IsDirectoryEntry002
 * @tc.desc: The entry name is resolved through dirFd: a directory passes, a file
 *           and an unusable dirFd do not
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxUtilsTest, IsDirectoryEntry002, TestSize.Level0)
{
    const std::string dir = WritableDir();
    ASSERT_FALSE(dir.empty());
    const std::string subName = "claw_ut_subdir_" + std::to_string(getpid());
    const std::string fileName = "claw_ut_file_" + std::to_string(getpid());
    const std::string subPath = dir + "/" + subName;
    const std::string filePath = dir + "/" + fileName;
    ASSERT_EQ(0, mkdir(subPath.c_str(), S_IRWXU));
    FILE *file = fopen(filePath.c_str(), "w");
    ASSERT_NE(nullptr, file);
    fclose(file);

    DIR *handle = opendir(dir.c_str());
    ASSERT_NE(nullptr, handle);
    struct dirent entry = {};
    entry.d_type = DT_UNKNOWN;
    (void)snprintf_s(entry.d_name, sizeof(entry.d_name), sizeof(entry.d_name) - 1, "%s",
        subName.c_str());
    EXPECT_TRUE(IsDirectoryEntry(dirfd(handle), &entry));
    (void)snprintf_s(entry.d_name, sizeof(entry.d_name), sizeof(entry.d_name) - 1, "%s",
        fileName.c_str());
    EXPECT_FALSE(IsDirectoryEntry(dirfd(handle), &entry));
    closedir(handle);

    // fstatat cannot resolve an entry through a descriptor that is gone.
    (void)snprintf_s(entry.d_name, sizeof(entry.d_name), sizeof(entry.d_name) - 1, "%s",
        subName.c_str());
    EXPECT_FALSE(IsDirectoryEntry(-1, &entry));

    rmdir(subPath.c_str());
    unlink(filePath.c_str());
}

/**
 * @tc.name: IsFdSameFileAsPath001
 * @tc.desc: The same inode passes; another file, a symlink, a missing path, an
 *           unlinked inode and a closed descriptor all fail
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxUtilsTest, IsFdSameFileAsPath001, TestSize.Level0)
{
    const std::string dir = WritableDir();
    ASSERT_FALSE(dir.empty());
    const std::string path = dir + "/claw_ut_same_" + std::to_string(getpid());
    const std::string other = dir + "/claw_ut_other_" + std::to_string(getpid());
    int fd = open(path.c_str(), O_CREAT | O_RDWR, S_IRUSR | S_IWUSR);
    ASSERT_GE(fd, 0);
    int otherFd = open(other.c_str(), O_CREAT | O_RDWR, S_IRUSR | S_IWUSR);
    ASSERT_GE(otherFd, 0);

    EXPECT_TRUE(IsFdSameFileAsPath(fd, path));
    EXPECT_FALSE(IsFdSameFileAsPath(fd, other));
    EXPECT_FALSE(IsFdSameFileAsPath(fd, path + ".missing"));

    // A symlink at the path is a different file, so this must not follow it -
    // the same way O_NOFOLLOW refuses to open one.
    const std::string linkPath = dir + "/claw_ut_link_" + std::to_string(getpid());
    ASSERT_EQ(0, symlink(path.c_str(), linkPath.c_str()));
    EXPECT_FALSE(IsFdSameFileAsPath(fd, linkPath));
    EXPECT_TRUE(IsFdSameFileAsPath(fd, path));
    ASSERT_EQ(0, unlink(linkPath.c_str()));

    // The last link is gone: the inode is unlinked even though fd still holds it.
    ASSERT_EQ(0, unlink(path.c_str()));
    EXPECT_FALSE(IsFdSameFileAsPath(fd, path));

    const int closedFd = fd;
    close(fd);
    close(otherFd);
    EXPECT_FALSE(IsFdSameFileAsPath(closedFd, other));
    unlink(other.c_str());
}

} // namespace SANDBOX
} // namespace AccessControl
} // namespace OHOS
