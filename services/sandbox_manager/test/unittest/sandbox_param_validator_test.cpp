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

#include <cstdint>
#include <string>
#include <vector>
#include <gtest/gtest.h>
#include "sandbox_param_validator.h"
#include "sandbox_manager_const.h"
#include "sandbox_manager_err_code.h"
#include "policy_info.h"

using namespace testing::ext;

namespace OHOS {
namespace AccessControl {
namespace SandboxManager {

class SandboxParamValidatorTest : public testing::Test {
public:
    static void SetUpTestCase(void) {}
    static void TearDownTestCase(void) {}
    void SetUp() {}
    void TearDown() {}
};

/* ---- ValidateGenericPath: normal paths ---- */

/**
 * @tc.name: ValidateGenericPath_Normal_001
 * @tc.desc: Normal absolute path passes validation
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateGenericPath_Normal_001, TestSize.Level1)
{
    int32_t result = SandboxParamValidator::ValidateGenericPath(
        "/storage/Users/currentUser/Desktop/1.txt");
    EXPECT_EQ(SANDBOX_MANAGER_OK, result);
}

/**
 * @tc.name: ValidateGenericPath_Normal_002
 * @tc.desc: Normal data storage path passes validation
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateGenericPath_Normal_002, TestSize.Level1)
{
    int32_t result = SandboxParamValidator::ValidateGenericPath(
        "/data/storage/el2/base/files/1.txt");
    EXPECT_EQ(SANDBOX_MANAGER_OK, result);
}

/**
 * @tc.name: ValidateGenericPath_Normal_003
 * @tc.desc: Path with emoji filename passes validation
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateGenericPath_Normal_003, TestSize.Level1)
{
    int32_t result = SandboxParamValidator::ValidateGenericPath(
        "/storage/Users/currentUser/Desktop/\xF0\x9F\x98\x80.txt");
    EXPECT_EQ(SANDBOX_MANAGER_OK, result);
}

/**
 * @tc.name: ValidateGenericPath_Normal_004
 * @tc.desc: Path with CJK filename passes validation
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateGenericPath_Normal_004, TestSize.Level1)
{
    int32_t result = SandboxParamValidator::ValidateGenericPath(
        "/storage/Users/currentUser/Desktop/\xE4\xB8\xAD\xE6\x96\x87.txt");
    EXPECT_EQ(SANDBOX_MANAGER_OK, result);
}

/**
 * @tc.name: ValidateGenericPath_Normal_005
 * @tc.desc: Path with special characters in filename passes validation
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateGenericPath_Normal_005, TestSize.Level1)
{
    int32_t result = SandboxParamValidator::ValidateGenericPath(
        "/storage/Users/currentUser/Desktop/file@#$%^&.txt");
    EXPECT_EQ(SANDBOX_MANAGER_OK, result);
}

/* ---- ValidateGenericPath: path normalization ---- */

/**
 * @tc.name: ValidateGenericPath_Normalize_001
 * @tc.desc: Path with trailing .. is rejected (strict mode: not already normalized)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateGenericPath_Normalize_001, TestSize.Level1)
{
    int32_t result = SandboxParamValidator::ValidateGenericPath(
        "/storage/Users/currentUser/..");
    EXPECT_EQ(SandboxRetType::INVALID_PATH, result);
}

/**
 * @tc.name: ValidateGenericPath_Normalize_002
 * @tc.desc: Path with trailing . is rejected (strict mode: not already normalized)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateGenericPath_Normalize_002, TestSize.Level1)
{
    int32_t result = SandboxParamValidator::ValidateGenericPath(
        "/storage/Users/currentUser/.");
    EXPECT_EQ(SandboxRetType::INVALID_PATH, result);
}

/**
 * @tc.name: ValidateGenericPath_Normalize_003
 * @tc.desc: Path with embedded ./ is rejected (strict mode: not already normalized)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateGenericPath_Normalize_003, TestSize.Level1)
{
    int32_t result = SandboxParamValidator::ValidateGenericPath(
        "/storage/Users/currentUser/./appdata");
    EXPECT_EQ(SandboxRetType::INVALID_PATH, result);
}

/**
 * @tc.name: ValidateGenericPath_Normalize_004
 * @tc.desc: Path with embedded ../ is rejected (strict mode: not already normalized)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateGenericPath_Normalize_004, TestSize.Level1)
{
    int32_t result = SandboxParamValidator::ValidateGenericPath(
        "/storage/Users/currentUser/../appdata");
    EXPECT_EQ(SandboxRetType::INVALID_PATH, result);
}

/**
 * @tc.name: ValidateGenericPath_Normalize_005
 * @tc.desc: Trailing slash is trimmed internally and accepted
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateGenericPath_Normalize_005, TestSize.Level1)
{
    int32_t result = SandboxParamValidator::ValidateGenericPath(
        "/storage/Users/currentUser/Desktop/");
    EXPECT_EQ(SANDBOX_MANAGER_OK, result);
}

/**
 * @tc.name: ValidateGenericPath_RootPath_001
 * @tc.desc: Root path "/" is allowed
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateGenericPath_RootPath_001, TestSize.Level1)
{
    int32_t result = SandboxParamValidator::ValidateGenericPath("/");
    EXPECT_EQ(SANDBOX_MANAGER_OK, result);
}

/* ---- ValidateGenericPath: backslash paths (not allowed) ---- */

/**
 * @tc.name: ValidateGenericPath_Backslash_001
 * @tc.desc: Path with backslash in filename is rejected
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateGenericPath_Backslash_001, TestSize.Level1)
{
    int32_t result = SandboxParamValidator::ValidateGenericPath(
        "/storage/Users/currentUser\\appdata");
    EXPECT_EQ(SandboxRetType::INVALID_PATH, result);
}

/**
 * @tc.name: ValidateGenericPath_Backslash_002
 * @tc.desc: Path with double backslash at end is rejected
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateGenericPath_Backslash_002, TestSize.Level1)
{
    int32_t result = SandboxParamValidator::ValidateGenericPath(
        "/storage/Users/currentUser/appdata\\\\");
    EXPECT_EQ(SandboxRetType::INVALID_PATH, result);
}

/**
 * @tc.name: ValidateGenericPath_TrailingSlash_002
 * @tc.desc: Path with double trailing slashes is trimmed internally and accepted
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateGenericPath_TrailingSlash_002, TestSize.Level1)
{
    int32_t result = SandboxParamValidator::ValidateGenericPath(
        "/storage/Users/currentUser/Desktop//");
    EXPECT_EQ(SANDBOX_MANAGER_OK, result);
}

/**
 * @tc.name: ValidateGenericPath_TrailingSlash_003
 * @tc.desc: Path with triple trailing slashes is trimmed internally and accepted
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateGenericPath_TrailingSlash_003, TestSize.Level1)
{
    int32_t result = SandboxParamValidator::ValidateGenericPath(
        "/storage/Users/currentUser/Desktop///");
    EXPECT_EQ(SANDBOX_MANAGER_OK, result);
}

/* ---- ValidateGenericPath: '//' anywhere (not allowed) ---- */

/**
 * @tc.name: ValidateGenericPath_DoubleSlash_001
 * @tc.desc: Path with '//' in the middle is rejected
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateGenericPath_DoubleSlash_001, TestSize.Level1)
{
    int32_t result = SandboxParamValidator::ValidateGenericPath(
        "/storage/Users//currentUser/appdata");
    EXPECT_EQ(SandboxRetType::INVALID_PATH, result);
}

/**
 * @tc.name: ValidateGenericPath_DoubleSlash_002
 * @tc.desc: Path starting with '//' is rejected
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateGenericPath_DoubleSlash_002, TestSize.Level1)
{
    int32_t result = SandboxParamValidator::ValidateGenericPath(
        "//storage/Users/currentUser");
    EXPECT_EQ(SandboxRetType::INVALID_PATH, result);
}

/**
 * @tc.name: ValidateGenericPath_DoubleSlash_003
 * @tc.desc: Bare '//' trims to the root path and is accepted
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateGenericPath_DoubleSlash_003, TestSize.Level1)
{
    int32_t result = SandboxParamValidator::ValidateGenericPath("//");
    EXPECT_EQ(SANDBOX_MANAGER_OK, result);
}

/* ---- ValidateGenericPath: illegal paths rejected ---- */

/**
 * @tc.name: ValidateGenericPath_Empty_001
 * @tc.desc: Empty path is rejected with INVALID_PATH
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateGenericPath_Empty_001, TestSize.Level1)
{
    int32_t result = SandboxParamValidator::ValidateGenericPath("");
    EXPECT_EQ(SandboxRetType::INVALID_PATH, result);
}

/**
 * @tc.name: ValidateGenericPath_TooLong_001
 * @tc.desc: Path exceeding POLICY_PATH_LIMIT (4095) is rejected
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateGenericPath_TooLong_001, TestSize.Level1)
{
    std::string longPath = "/" + std::string(POLICY_PATH_LIMIT, 'a');
    int32_t result = SandboxParamValidator::ValidateGenericPath(longPath);
    EXPECT_EQ(SandboxRetType::INVALID_PATH, result);
}

/**
 * @tc.name: ValidateGenericPath_Relative_001
 * @tc.desc: Relative path (no leading /) is rejected with INVALID_PATH
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateGenericPath_Relative_001, TestSize.Level1)
{
    int32_t result = SandboxParamValidator::ValidateGenericPath(
        "storage/Users/currentUser");
    EXPECT_EQ(SandboxRetType::INVALID_PATH, result);
}

/**
 * @tc.name: ValidateGenericPath_Relative_002
 * @tc.desc: Relative path with dot is rejected
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateGenericPath_Relative_002, TestSize.Level1)
{
    int32_t result = SandboxParamValidator::ValidateGenericPath(
        "./data/test");
    EXPECT_EQ(SandboxRetType::INVALID_PATH, result);
}

/* ---- ValidateGenericPath: null byte detection (before lexically_normal) ---- */

/**
 * @tc.name: ValidateGenericPath_NullByte_001
 * @tc.desc: Path with embedded null byte is rejected (checked before lexically_normal)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateGenericPath_NullByte_001, TestSize.Level1)
{
    std::string pathWithNull = "/storage/Users/currentUser";
    pathWithNull += '\0';
    pathWithNull += "/secret";
    int32_t result = SandboxParamValidator::ValidateGenericPath(pathWithNull);
    EXPECT_EQ(SandboxRetType::INVALID_PATH, result);
}

/**
 * @tc.name: ValidateGenericPath_NullByte_002
 * @tc.desc: Path with null byte at end is rejected
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateGenericPath_NullByte_002, TestSize.Level1)
{
    std::string pathWithNull = "/storage/Users/currentUser/Desktop";
    pathWithNull += '\0';
    int32_t result = SandboxParamValidator::ValidateGenericPath(pathWithNull);
    EXPECT_EQ(SandboxRetType::INVALID_PATH, result);
}

/* ---- NormalizePath helper tests ---- */

/**
 * @tc.name: NormalizePath_001
 * @tc.desc: NormalizePath resolves .. and . components
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, NormalizePath_001, TestSize.Level1)
{
    EXPECT_EQ("/storage/Users",
        SandboxParamValidator::NormalizePath("/storage/Users/currentUser/.."));
    EXPECT_EQ("/storage/Users/currentUser",
        SandboxParamValidator::NormalizePath("/storage/Users/currentUser/."));
    EXPECT_EQ("/storage/Users/currentUser/appdata",
        SandboxParamValidator::NormalizePath("/storage/Users/currentUser/./appdata"));
    EXPECT_EQ("/storage/Users/appdata",
        SandboxParamValidator::NormalizePath("/storage/Users/currentUser/../appdata"));
}

/**
 * @tc.name: NormalizePath_002
 * @tc.desc: NormalizePath removes trailing slash
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, NormalizePath_002, TestSize.Level1)
{
    EXPECT_EQ("/storage/Users/currentUser/Desktop",
        SandboxParamValidator::NormalizePath("/storage/Users/currentUser/Desktop/"));
}

/**
 * @tc.name: NormalizePath_003
 * @tc.desc: NormalizePath preserves backslash (legal Linux char)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, NormalizePath_003, TestSize.Level1)
{
    std::string result = SandboxParamValidator::NormalizePath("/storage/Users/currentUser\\appdata");
    EXPECT_EQ("/storage/Users/currentUser\\appdata", result);
}

/* ---- CheckEmbeddedNull helper tests ---- */

/**
 * @tc.name: CheckEmbeddedNull_001
 * @tc.desc: CheckEmbeddedNull returns false for normal paths
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, CheckEmbeddedNull_001, TestSize.Level1)
{
    EXPECT_FALSE(SandboxParamValidator::CheckEmbeddedNull("/storage/Users/currentUser"));
    EXPECT_FALSE(SandboxParamValidator::CheckEmbeddedNull("/data/storage/el2/base/files/1.txt"));
    EXPECT_FALSE(SandboxParamValidator::CheckEmbeddedNull(""));
}

/**
 * @tc.name: CheckEmbeddedNull_002
 * @tc.desc: CheckEmbeddedNull returns true for paths with embedded null bytes
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, CheckEmbeddedNull_002, TestSize.Level1)
{
    std::string pathWithNull1 = "/storage/Users/currentUser";
    pathWithNull1 += '\0';
    pathWithNull1 += "/secret";
    EXPECT_TRUE(SandboxParamValidator::CheckEmbeddedNull(pathWithNull1));

    std::string pathWithNull2 = "/data/test";
    pathWithNull2 += '\0';
    EXPECT_TRUE(SandboxParamValidator::CheckEmbeddedNull(pathWithNull2));
}

/* ---- SplitPath helper tests ---- */

/**
 * @tc.name: SplitPath_001
 * @tc.desc: SplitPath splits path into components by /
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, SplitPath_001, TestSize.Level1)
{
    std::vector<std::string> components = SandboxParamValidator::SplitPath(
        "/storage/Users/currentUser/appdata/el1/base/com.test/files");
    ASSERT_EQ(8, components.size());
    EXPECT_EQ("storage", components[0]);
    EXPECT_EQ("Users", components[1]);
    EXPECT_EQ("currentUser", components[2]);
    EXPECT_EQ("appdata", components[3]);
    EXPECT_EQ("el1", components[4]);
    EXPECT_EQ("base", components[5]);
    EXPECT_EQ("com.test", components[6]);
    EXPECT_EQ("files", components[7]);
}

/**
 * @tc.name: SplitPath_002
 * @tc.desc: SplitPath with short path returns all components
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, SplitPath_002, TestSize.Level1)
{
    std::vector<std::string> components = SandboxParamValidator::SplitPath("/a/b/c");
    ASSERT_EQ(3, components.size());
    EXPECT_EQ("a", components[0]);
    EXPECT_EQ("b", components[1]);
    EXPECT_EQ("c", components[2]);
}

/**
 * @tc.name: SplitPath_003
 * @tc.desc: SplitPath handles trailing slash
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, SplitPath_003, TestSize.Level1)
{
    std::vector<std::string> components = SandboxParamValidator::SplitPath("/a/b/");
    ASSERT_EQ(2, components.size());
    EXPECT_EQ("a", components[0]);
    EXPECT_EQ("b", components[1]);
}

/**
 * @tc.name: SplitPath_004
 * @tc.desc: SplitPath with deep path caps at MAX_CHECK_COM_NUM+1 segments
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, SplitPath_004, TestSize.Level1)
{
    std::vector<std::string> components = SandboxParamValidator::SplitPath(
        "/a/b/c/d/e/f/g/h/i/j/k");
    ASSERT_EQ(8, components.size());
    EXPECT_EQ("a", components[0]);
    EXPECT_EQ("h/i/j/k", components[7]);
}

/* ---- ValidateTempMode: mode validation for temporary policies ---- */

/**
 * @tc.name: ValidateTempMode_001
 * @tc.desc: READ mode (1) passes validation
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateTempMode_001, TestSize.Level1)
{
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxParamValidator::ValidateTempMode(OperateMode::READ_MODE));
}

/**
 * @tc.name: ValidateTempMode_002
 * @tc.desc: READ+WRITE mode (3) passes validation
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateTempMode_002, TestSize.Level1)
{
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        SandboxParamValidator::ValidateTempMode(OperateMode::READ_MODE | OperateMode::WRITE_MODE));
}

/**
 * @tc.name: ValidateTempMode_003
 * @tc.desc: All normal bits 0-4 (31) passes validation
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateTempMode_003, TestSize.Level1)
{
    uint64_t allNormal = OperateMode::READ_MODE | OperateMode::WRITE_MODE | OperateMode::CREATE_MODE |
        OperateMode::DELETE_MODE | OperateMode::RENAME_MODE;
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxParamValidator::ValidateTempMode(allNormal));
}

/**
 * @tc.name: ValidateTempMode_004
 * @tc.desc: Mode 0 fails (no normal bits)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateTempMode_004, TestSize.Level1)
{
    EXPECT_EQ(SandboxRetType::INVALID_MODE, SandboxParamValidator::ValidateTempMode(0));
}

/**
 * @tc.name: ValidateTempMode_005
 * @tc.desc: DENY_READ mode (32) fails (deny bit set, no normal bits)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateTempMode_005, TestSize.Level1)
{
    EXPECT_EQ(SandboxRetType::INVALID_MODE, SandboxParamValidator::ValidateTempMode(OperateMode::DENY_READ_MODE));
}

/**
 * @tc.name: ValidateTempMode_006
 * @tc.desc: READ+DENY_READ mode (33) fails (mixed normal and deny bits)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateTempMode_006, TestSize.Level1)
{
    EXPECT_EQ(SandboxRetType::INVALID_MODE,
        SandboxParamValidator::ValidateTempMode(OperateMode::READ_MODE | OperateMode::DENY_READ_MODE));
}

/**
 * @tc.name: ValidateTempMode_007
 * @tc.desc: DENY_WRITE mode (64) fails (deny bit set, no normal bits)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateTempMode_007, TestSize.Level1)
{
    EXPECT_EQ(SandboxRetType::INVALID_MODE, SandboxParamValidator::ValidateTempMode(OperateMode::DENY_WRITE_MODE));
}

/**
 * @tc.name: ValidateTempMode_008
 * @tc.desc: DENY_READ+DENY_WRITE mode (96) fails (deny bits set, no normal bits)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateTempMode_008, TestSize.Level1)
{
    EXPECT_EQ(SandboxRetType::INVALID_MODE,
        SandboxParamValidator::ValidateTempMode(OperateMode::DENY_READ_MODE | OperateMode::DENY_WRITE_MODE));
}

/**
 * @tc.name: ValidateTempMode_009
 * @tc.desc: MAX_MODE (32) fails — MAX_MODE == DENY_READ_MODE, rejected by normalBits mask
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateTempMode_009, TestSize.Level1)
{
    EXPECT_EQ(SandboxRetType::INVALID_MODE, SandboxParamValidator::ValidateTempMode(OperateMode::MAX_MODE));
}

/* ---- ValidateDenyMode: mode validation for deny policies (GAP #3 fix) ---- */

/**
 * @tc.name: ValidateDenyMode_001
 * @tc.desc: DENY_READ mode (32) passes validation
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateDenyMode_001, TestSize.Level1)
{
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxParamValidator::ValidateDenyMode(OperateMode::DENY_READ_MODE));
}

/**
 * @tc.name: ValidateDenyMode_002
 * @tc.desc: DENY_WRITE mode (64) passes validation
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateDenyMode_002, TestSize.Level1)
{
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxParamValidator::ValidateDenyMode(OperateMode::DENY_WRITE_MODE));
}

/**
 * @tc.name: ValidateDenyMode_003
 * @tc.desc: DENY_READ+DENY_WRITE mode (96) passes validation
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateDenyMode_003, TestSize.Level1)
{
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        SandboxParamValidator::ValidateDenyMode(OperateMode::DENY_READ_MODE | OperateMode::DENY_WRITE_MODE));
}

/**
 * @tc.name: ValidateDenyMode_004
 * @tc.desc: Mode 0 fails (no deny bits)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateDenyMode_004, TestSize.Level1)
{
    EXPECT_EQ(SandboxRetType::INVALID_MODE, SandboxParamValidator::ValidateDenyMode(0));
}

/**
 * @tc.name: ValidateDenyMode_005
 * @tc.desc: READ mode (1) fails (normal bit set, no deny bits)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateDenyMode_005, TestSize.Level1)
{
    EXPECT_EQ(SandboxRetType::INVALID_MODE, SandboxParamValidator::ValidateDenyMode(OperateMode::READ_MODE));
}

/**
 * @tc.name: ValidateDenyMode_006
 * @tc.desc: READ+DENY_READ mode (33) fails - GAP #3: mixed normal and deny bits rejected
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateDenyMode_006, TestSize.Level1)
{
    EXPECT_EQ(SandboxRetType::INVALID_MODE,
        SandboxParamValidator::ValidateDenyMode(OperateMode::READ_MODE | OperateMode::DENY_READ_MODE));
}

/**
 * @tc.name: ValidateDenyMode_007
 * @tc.desc: MAX_DENY_MODE (4096) fails — sentinel, not a valid deny mode
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateDenyMode_007, TestSize.Level1)
{
    EXPECT_EQ(SandboxRetType::INVALID_MODE, SandboxParamValidator::ValidateDenyMode(OperateMode::MAX_DENY_MODE));
}

/* ---- ValidateDenyMode: extended deny bits (DENY_RENAME/REMOVE/INHERIT/SET/SET_ALL) ---- */

/**
 * @tc.name: ValidateDenyMode_008
 * @tc.desc: DENY_RENAME_MODE passes validation
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateDenyMode_008, TestSize.Level1)
{
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxParamValidator::ValidateDenyMode(OperateMode::DENY_RENAME_MODE));
}

/**
 * @tc.name: ValidateDenyMode_009
 * @tc.desc: DENY_REMOVE_MODE passes validation
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateDenyMode_009, TestSize.Level1)
{
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxParamValidator::ValidateDenyMode(OperateMode::DENY_REMOVE_MODE));
}

/**
 * @tc.name: ValidateDenyMode_010
 * @tc.desc: DENY_INHERIT_MODE passes validation
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateDenyMode_010, TestSize.Level1)
{
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxParamValidator::ValidateDenyMode(OperateMode::DENY_INHERIT_MODE));
}

/**
 * @tc.name: ValidateDenyMode_011
 * @tc.desc: DENY_SET_MODE passes validation
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateDenyMode_011, TestSize.Level1)
{
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxParamValidator::ValidateDenyMode(OperateMode::DENY_SET_MODE));
}

/**
 * @tc.name: ValidateDenyMode_012
 * @tc.desc: DENY_SET_ALL_MODE passes validation
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateDenyMode_012, TestSize.Level1)
{
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxParamValidator::ValidateDenyMode(OperateMode::DENY_SET_ALL_MODE));
}

/**
 * @tc.name: ValidateDenyMode_013
 * @tc.desc: DENY_SET_MODE | DENY_SET_ALL_MODE passes validation
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateDenyMode_013, TestSize.Level1)
{
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        SandboxParamValidator::ValidateDenyMode(OperateMode::DENY_SET_MODE | OperateMode::DENY_SET_ALL_MODE));
}

/**
 * @tc.name: ValidateDenyMode_014
 * @tc.desc: DENY_READ_MODE | DENY_SET_MODE passes (multi deny bit)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateDenyMode_014, TestSize.Level1)
{
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        SandboxParamValidator::ValidateDenyMode(OperateMode::DENY_READ_MODE | OperateMode::DENY_SET_MODE));
}

/**
 * @tc.name: ValidateDenyMode_015
 * @tc.desc: READ_MODE | DENY_SET_MODE fails - mixed normal and deny bits rejected
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateDenyMode_015, TestSize.Level1)
{
    EXPECT_EQ(SandboxRetType::INVALID_MODE,
        SandboxParamValidator::ValidateDenyMode(OperateMode::READ_MODE | OperateMode::DENY_SET_MODE));
}

/**
 * @tc.name: ValidateDenyMode_016
 * @tc.desc: All deny bits combined passes validation
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateDenyMode_016, TestSize.Level1)
{
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        SandboxParamValidator::ValidateDenyMode(OperateMode::DENY_READ_MODE | OperateMode::DENY_WRITE_MODE |
            OperateMode::DENY_RENAME_MODE | OperateMode::DENY_REMOVE_MODE |
            OperateMode::DENY_INHERIT_MODE | OperateMode::DENY_SET_MODE | OperateMode::DENY_SET_ALL_MODE));
}

/* ---- ValidatePolicyInfo: write-family composite ---- */

/**
 * @tc.name: ValidatePolicyInfo_Valid_001
 * @tc.desc: Normal path with a plain read mode passes the write composite
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidatePolicyInfo_Valid_001, TestSize.Level1)
{
    PolicyInfo policy;
    policy.path = "/data/storage/el2/base/files/1.txt";
    policy.mode = OperateMode::READ_MODE;
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxParamValidator::ValidatePolicyInfo(policy));
}

/**
 * @tc.name: ValidatePolicyInfo_Backslash_001
 * @tc.desc: A backslash in the path is rejected (new path spec)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidatePolicyInfo_Backslash_001, TestSize.Level1)
{
    PolicyInfo policy;
    policy.path = "/data/storage/el2/base/files/a\\b.txt";
    policy.mode = OperateMode::READ_MODE;
    EXPECT_EQ(SandboxRetType::INVALID_PATH, SandboxParamValidator::ValidatePolicyInfo(policy));
}

/**
 * @tc.name: ValidatePolicyInfo_MixedMode_001
 * @tc.desc: Mixed normal/deny mode bits are rejected at write entries
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidatePolicyInfo_MixedMode_001, TestSize.Level1)
{
    PolicyInfo policy;
    policy.path = "/data/storage/el2/base/files/1.txt";
    policy.mode = OperateMode::READ_MODE | OperateMode::DENY_READ_MODE;
    EXPECT_EQ(SandboxRetType::INVALID_MODE, SandboxParamValidator::ValidatePolicyInfo(policy));
}

/**
 * @tc.name: ValidatePolicyInfo_MediaMode_001
 * @tc.desc: Media paths only carry READ or READ|WRITE at write entries
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidatePolicyInfo_MediaMode_001, TestSize.Level1)
{
    PolicyInfo policy;
    policy.path = "/data/storage/el2/media/Photo/1/1.jpg";
    policy.mode = OperateMode::CREATE_MODE;
    EXPECT_EQ(SandboxRetType::INVALID_MODE, SandboxParamValidator::ValidatePolicyInfo(policy));
}

/* ---- ValidatePolicyInfoCompatible: query-family composite (mode range lock) ---- */

/**
 * @tc.name: ValidatePolicyInfoCompatible_Range_001
 * @tc.desc: Query entries accept the classic deny bits as lookup keys
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidatePolicyInfoCompatible_Range_001, TestSize.Level1)
{
    PolicyInfo policy;
    policy.path = "/data/storage/el2/base/files/1.txt";
    policy.mode = OperateMode::DENY_READ_MODE;
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxParamValidator::ValidatePolicyInfoCompatible(policy));
    policy.mode = OperateMode::DENY_WRITE_MODE;
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxParamValidator::ValidatePolicyInfoCompatible(policy));
    policy.mode = OperateMode::READ_MODE | OperateMode::DENY_READ_MODE;
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxParamValidator::ValidatePolicyInfoCompatible(policy));
}

/**
 * @tc.name: ValidatePolicyInfoCompatible_Range_002
 * @tc.desc: Modes outside [READ_MODE, DENY_WRITE_MODE] are rejected
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidatePolicyInfoCompatible_Range_002, TestSize.Level1)
{
    PolicyInfo policy;
    policy.path = "/data/storage/el2/base/files/1.txt";
    policy.mode = 0;
    EXPECT_EQ(SandboxRetType::INVALID_MODE, SandboxParamValidator::ValidatePolicyInfoCompatible(policy));
    policy.mode = OperateMode::DENY_WRITE_MODE + 1;
    EXPECT_EQ(SandboxRetType::INVALID_MODE, SandboxParamValidator::ValidatePolicyInfoCompatible(policy));
}

/**
 * @tc.name: ValidatePolicyInfoCompatible_MediaMode_001
 * @tc.desc: Media-illegal modes pass the query composite - PolicyInfoManager's
 *           media handling keeps the historical whole-call error shape
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidatePolicyInfoCompatible_MediaMode_001, TestSize.Level1)
{
    PolicyInfo policy;
    policy.path = "/data/storage/el2/media/Photo/1/1.jpg";
    policy.mode = OperateMode::DENY_READ_MODE;
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxParamValidator::ValidatePolicyInfoCompatible(policy));
}

/* ---- ValidateDenyPolicyInfo: deny composite ---- */

/**
 * @tc.name: ValidateDenyPolicyInfo_MixedMode_001
 * @tc.desc: Deny policy with mixed normal/deny mode bits is rejected
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateDenyPolicyInfo_MixedMode_001, TestSize.Level1)
{
    PolicyInfo policy;
    policy.path = "/data/storage/el2/base/files/1.txt";
    policy.mode = OperateMode::DENY_READ_MODE | OperateMode::READ_MODE;
    int32_t result = SandboxParamValidator::ValidateDenyPolicyInfo(policy);
    EXPECT_EQ(SandboxRetType::INVALID_MODE, result);
}

/**
 * @tc.name: ValidateDenyPolicyInfo_MediaMode_001
 * @tc.desc: Deny bits on a media path violate the media mode rule
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SandboxParamValidatorTest, ValidateDenyPolicyInfo_MediaMode_001, TestSize.Level1)
{
    PolicyInfo policy;
    policy.path = "/data/storage/el2/media/Photo/1/1.jpg";
    policy.mode = OperateMode::DENY_READ_MODE;
    int32_t result = SandboxParamValidator::ValidateDenyPolicyInfo(policy);
    EXPECT_EQ(SandboxRetType::INVALID_MODE, result);
}

} // namespace SandboxManager
} // namespace AccessControl
} // namespace OHOS
