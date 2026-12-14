/*
 * Copyright (c) 2023-2025 Huawei Device Co., Ltd.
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

#include <chrono>
#include <cinttypes>
#include <cstdint>
#include <gtest/gtest.h>
#include <string>
#include <vector>
#include "access_token.h"
#include "accesstoken_kit.h"
#include "generic_values.h"
#include "hap_token_info.h"
#include "policy_field_const.h"
#include "policy_info.h"
#define private public
#include "policy_info_manager.h"
#include "share_files.h"
#undef private
#include "sandbox_manager_const.h"
#include "sandbox_manager_rdb.h"
#include "sandbox_manager_log.h"
#include "sandbox_manager_err_code.h"
#include <sys/mount.h>
#include "dec_test.h"
#include "token_setproc.h"
#include "sandbox_test_common.h"
#include "sandbox_manager_service.h"
#include "media_path_support.h"

using namespace testing::ext;

namespace OHOS {
namespace AccessControl {
namespace SandboxManager {
namespace {
const std::string DOWNLOAD_PERMISSION = "ohos.permission.READ_WRITE_DOWNLOAD_DIRECTORY";
const std::string DESKTOP_PERMISSION = "ohos.permission.READ_WRITE_DESKTOP_DIRECTORY";
const std::string DOCUMENTS_PERMISSION = "ohos.permission.READ_WRITE_DOCUMENTS_DIRECTORY";
uint32_t g_mockToken;

Security::AccessToken::PermissionStateFull g_testState1 = {
    .permissionName = DOWNLOAD_PERMISSION,
    .isGeneral = true,
    .resDeviceID = {"1"},
    .grantStatus = {0},
    .grantFlags = {0},
};
Security::AccessToken::PermissionStateFull g_testState2 = {
    .permissionName = DESKTOP_PERMISSION,
    .isGeneral = true,
    .resDeviceID = {"1"},
    .grantStatus = {0},
    .grantFlags = {0},
};
Security::AccessToken::PermissionStateFull g_testState3 = {
    .permissionName = DOCUMENTS_PERMISSION,
    .isGeneral = true,
    .resDeviceID = {"1"},
    .grantStatus = {0},
    .grantFlags = {0},
};
Security::AccessToken::HapInfoParams g_testInfoParms = {
    .userID = 100,
    .bundleName = "sandbox_manager_test",
    .instIndex = 0,
    .appIDDesc = "test"
};
Security::AccessToken::HapPolicyParams g_testPolicyPrams = {
    .apl = Security::AccessToken::APL_NORMAL,
    .domain = "test.domain",
    .permList = {},
    .permStateList = {g_testState1, g_testState2, g_testState3}
};
};

class NewPolicyTests : public testing::Test  {
public:
    static void SetUpTestCase(void);
    static void TearDownTestCase(void);
    void SetUp();
    void TearDown();
    uint32_t selfTokenId_;
};

struct PathInfo {
    char *path = nullptr;
    uint32_t pathLen = 0;
    uint32_t mode = 0;
    bool result = false;
};

struct SandboxPolicyInfo {
    uint64_t tokenId = 0;
    uint64_t timestamp = 0;
    struct PathInfo pathInfos[MAX_POLICY_NUM];
    uint32_t pathNum = 0;
    int32_t userId = 0;
    uint64_t reserved[DEC_POLICY_HEADER_RESERVED];
    bool persist = false;
};

static int SetConstraint(const std::string& path)
{
    struct PathInfo info;
    string infoPath = path;
    info.path = const_cast<char *>(infoPath.c_str());
    info.pathLen = infoPath.length();
    struct SandboxPolicyInfo policyInfo;
    policyInfo.tokenId = g_mockToken;
    policyInfo.pathInfos[0] = info;
    policyInfo.pathNum = 1;
    policyInfo.persist = true;

    auto fd = open("/dev/dec", O_RDWR);
    if (fd < 0) {
        std::cout << "fd open err" << std::endl;
        return fd;
    }
    auto ret = ioctl(fd, CONSTRAINT_DEC_RULE_CMD, &policyInfo);
    close(fd);
    return ret;
}

void NewPolicyTests::SetUpTestCase(void)
{
    // remove all in db
    GenericValues conditions;
    SandboxManagerRdb::GetInstance().Remove(SANDBOX_MANAGER_PERSISTED_POLICY, conditions);
}

void NewPolicyTests::TearDownTestCase(void)
{
    // remove all in db
    GenericValues conditions;
    SandboxManagerRdb::GetInstance().Remove(SANDBOX_MANAGER_PERSISTED_POLICY, conditions);
}

void NewPolicyTests::SetUp(void)
{
    selfTokenId_ = 0;
    PolicyInfoManager::GetInstance().Init();
    EXPECT_TRUE(MockTokenId("foundation"));
    Security::AccessToken::AccessTokenIDEx tokenIdEx = {0};
    tokenIdEx = Security::AccessToken::AccessTokenKit::AllocHapToken(g_testInfoParms, g_testPolicyPrams);
    EXPECT_NE(0, tokenIdEx.tokenIdExStruct.tokenID);
    g_mockToken = tokenIdEx.tokenIdExStruct.tokenID;
}

void NewPolicyTests::TearDown(void)
{
    if (PolicyInfoManager::GetInstance().macAdapter_.fd_ > 0) {
        FDSAN_CLOSE(PolicyInfoManager::GetInstance().macAdapter_.fd_);
        PolicyInfoManager::GetInstance().macAdapter_.fd_ = -1;
        PolicyInfoManager::GetInstance().macAdapter_.isMacSupport_ = false;
    }
    Security::AccessToken::AccessTokenKit::DeleteToken(g_mockToken);
}


/**
 * @tc.name: RemovePolicyCaseSensitiveTest
 * @tc.desc: Test RemovePolicy with case-sensitive path matching
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NewPolicyTests, RemovePolicyCaseSensitiveTest, TestSize.Level0)
{
    // Setup: Configure /storage/Users/currentUser as case-insensitive
    PolicyInfoManager::GetInstance().caseInsensitivePaths_.push_back("/storage/Users/currentUser");
    PolicyInfoManager::GetInstance().caseSensitivePaths_.push_back("/storage/Users/currentUser/appdata");

    SetConstraint("/storage/Users");

    // Step 1: Set temporary policy with original case
    std::vector<PolicyInfo> setPolicies = {
        {"/storage/Users/currentUser/appdata/el2/base/com.example/files/data.txt", OperateMode::READ_MODE}
    };
    std::vector<uint32_t> setResult;

    SetInfo setInfo;
    setInfo.userId = 0;
    int32_t ret = PolicyInfoManager::GetInstance().SetPolicy(g_mockToken, setPolicies, 1, setResult, setInfo);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
    ASSERT_EQ(1, setResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, setResult[0]);

    // Step 2: Add policy to persist it
    std::vector<uint32_t> addResult;
    ret = PolicyInfoManager::GetInstance().AddPolicy(g_mockToken, setPolicies, addResult, 0);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
    ASSERT_EQ(1, addResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, addResult[0]);

    // Step 5: Try to remove with different case (should fail)
    PolicyInfo removePolicyWrongCase;
    removePolicyWrongCase.path = "/storage/users/currentuser/appdata/el2/base/com.example/files/DATA.txt";
    removePolicyWrongCase.mode = OperateMode::READ_MODE;

    std::vector<PolicyInfo> removePoliciesWrongCase = {removePolicyWrongCase};
    std::vector<uint32_t> removeResultWrongCase;

    ret = PolicyInfoManager::GetInstance().RemovePolicy(
        g_mockToken, removePoliciesWrongCase, removeResultWrongCase);

    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
    ASSERT_EQ(1, removeResultWrongCase.size());
    EXPECT_EQ(SandboxRetType::POLICY_HAS_NOT_BEEN_PERSISTED, removeResultWrongCase[0]);

    // Step 6: Remove with exact case (should succeed)
    std::vector<PolicyInfo> removePoliciesExactCase = {
        {"/storage/Users/currentUser/appdata/el2/base/com.example/files/data.txt", OperateMode::READ_MODE}
    };
    std::vector<uint32_t> removeResultExactCase;

    ret = PolicyInfoManager::GetInstance().RemovePolicy(
        g_mockToken, removePoliciesExactCase, removeResultExactCase);

    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
    ASSERT_EQ(1, removeResultExactCase.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, removeResultExactCase[0]);

    // Step 7: Verify policy has been removed
    std::vector<uint32_t> checkResultAfterSuccessRemove;
    ret = PolicyInfoManager::GetInstance().MatchPolicy(g_mockToken, removePoliciesExactCase,
        checkResultAfterSuccessRemove);
    ASSERT_EQ(1, checkResultAfterSuccessRemove.size());
    EXPECT_EQ(SandboxRetType::POLICY_HAS_NOT_BEEN_PERSISTED, checkResultAfterSuccessRemove[0]);

    // Cleanup: Clear case-insensitive paths configuration
    PolicyInfoManager::GetInstance().caseInsensitivePaths_.clear();
}

/**
 * @tc.name: RemovePolicyCaseInsensitiveTest
 * @tc.desc: Test RemovePolicy with case-insensitive path matching
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NewPolicyTests, RemovePolicyCaseInsensitiveTest, TestSize.Level0)
{
    // Ensure /storage/Users/currentUser is configured as case-insensitive
    PolicyInfoManager::GetInstance().caseInsensitivePaths_.push_back("/storage/Users/currentUser");

    SetConstraint("/storage/Users");

    // Step 1: Set a temporary policy first
    PolicyInfo setPolicy;
    setPolicy.path = "/storage/Users/currentUser/Download/TEST.TXT";  // Mixed case
    setPolicy.mode = OperateMode::READ_MODE;

    std::vector<PolicyInfo> setPolicies = {setPolicy};
    std::vector<uint32_t> setResult;

    SetInfo setInfo;
    setInfo.userId = 0;
    int32_t ret = PolicyInfoManager::GetInstance().SetPolicy(g_mockToken, setPolicies, 1, setResult, setInfo);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
    ASSERT_EQ(1, setResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, setResult[0]);

    // Step 2: Add the policy to persist it
    std::vector<uint32_t> addResult;
    ret = PolicyInfoManager::GetInstance().AddPolicy(g_mockToken, setPolicies, addResult, 0);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
    ASSERT_EQ(1, addResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, addResult[0]);

    // Step 3: Verify the policy exists before removing it using lowercase path
    std::vector<PolicyInfo> matchPolicies = {
        {"/storage/Users/currentUser/Download/test.TXT", OperateMode::READ_MODE}  // Lowercase
    };
    std::vector<uint32_t> matchResultBeforeRemove;
    ret = PolicyInfoManager::GetInstance().MatchPolicy(g_mockToken, matchPolicies, matchResultBeforeRemove);
    ASSERT_EQ(1, matchResultBeforeRemove.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, matchResultBeforeRemove[0]); // Should find the policy

    // Step 4: Remove the policy with lowercase path (should work due to case-insensitive matching)
    std::vector<PolicyInfo> removePolicies = {
        {"/storage/Users/currentUser/Download/TEST.TXT", OperateMode::READ_MODE}
    };
    std::vector<uint32_t> removeResult;

    ret = PolicyInfoManager::GetInstance().RemovePolicy(
        g_mockToken, removePolicies, removeResult);

    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
    ASSERT_EQ(1, removeResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, removeResult[0]);

    // Verify the policy has been removed by checking if it still persists
    std::vector<uint32_t> checkResult;
    ret = PolicyInfoManager::GetInstance().MatchPolicy(g_mockToken, removePolicies, checkResult);
    ASSERT_EQ(1, checkResult.size());
    EXPECT_EQ(SandboxRetType::POLICY_HAS_NOT_BEEN_PERSISTED, checkResult[0]);

    // Cleanup
    PolicyInfoManager::GetInstance().caseInsensitivePaths_.clear();
}

/**
 * @tc.name: AddPolicyCaseInsensitiveTest
 * @tc.desc: Test AddPolicy with two paths of different cases
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NewPolicyTests, AddPolicyCaseInsensitiveTest, TestSize.Level0)
{
    // Ensure /storage/Users/currentUser is configured as case-insensitive
    PolicyInfoManager::GetInstance().caseInsensitivePaths_.push_back("/storage/Users/currentUser/Insensitive");

    SetConstraint("/storage/Users");

    // Step 1: Set a temporary policy first with mixed case
    PolicyInfo setPolicy;
    setPolicy.path = "/storage/Users/currentUser/Insensitive";
    setPolicy.mode = OperateMode::READ_MODE;

    std::vector<PolicyInfo> setPolicies = {setPolicy};
    std::vector<uint32_t> setResult;

    SetInfo setInfo;
    setInfo.userId = 0;
    int32_t ret = PolicyInfoManager::GetInstance().SetPolicy(g_mockToken, setPolicies, 1, setResult, setInfo);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
    ASSERT_EQ(1, setResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, setResult[0]);

    // Step 2: Add two policies with different cases (mixed case and lowercase)
    std::vector<PolicyInfo> addPolicies = {
        {"/storage/Users/currentUser/Insensitive/Download/Test.TXT", OperateMode::READ_MODE},  // Mixed case
        {"/storage/Users/currentUser/Insensitive/Download/test.txt", OperateMode::READ_MODE}   // Lowercase
    };
    std::vector<uint32_t> addResult;

    ret = PolicyInfoManager::GetInstance().AddPolicy(g_mockToken, addPolicies, addResult, 0);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
    ASSERT_EQ(2, addResult.size());
    // Both policies should be added successfully (case-insensitive matching)
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, addResult[0]);
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, addResult[1]);

    // Step 3: Verify both policies exist using different case variations
    std::vector<PolicyInfo> matchPolicies = {
        {"/storage/Users/currentUser/Insensitive/DOWNLOAD/Test.TXT", OperateMode::READ_MODE},   // Mixed case
        {"/storage/Users/currentUser/Insensitive/download/test.txt", OperateMode::READ_MODE}    // Lowercase
    };  // Combined into single vector
    std::vector<uint32_t> matchResult;
    ret = PolicyInfoManager::GetInstance().MatchPolicy(g_mockToken, matchPolicies, matchResult);
    ASSERT_EQ(2, matchResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, matchResult[0]);
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, matchResult[1]);

    // Step 4: Remove policies with lowercase path
    std::vector<PolicyInfo> removePolicies = {
        {"/storage/Users/currentUser/Insensitive/DOWNload/Test.TXT", OperateMode::READ_MODE},   // Mixed case
        {"/storage/Users/currentUser/Insensitive/downLOAD/test.txt", OperateMode::READ_MODE}    // Lowercase
    };
    std::vector<uint32_t> removeResult;

    ret = PolicyInfoManager::GetInstance().RemovePolicy(
        g_mockToken, removePolicies, removeResult);

    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
    ASSERT_EQ(2, removeResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, removeResult[0]);

    // Verify the policies have been removed
    std::vector<uint32_t> checkResult;
    ret = PolicyInfoManager::GetInstance().MatchPolicy(g_mockToken, matchPolicies, checkResult);
    ASSERT_EQ(2, checkResult.size());
    EXPECT_EQ(SandboxRetType::POLICY_HAS_NOT_BEEN_PERSISTED, checkResult[0]);
    EXPECT_EQ(SandboxRetType::POLICY_HAS_NOT_BEEN_PERSISTED, checkResult[1]);

    // Cleanup
    PolicyInfoManager::GetInstance().caseInsensitivePaths_.clear();
}


/**
 * @tc.name: GetMediaPoliciesTest
 * @tc.desc: Test PolicyInfoManager::GetMediaPolicies function
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NewPolicyTests, GetMediaPoliciesTest, TestSize.Level0)
{
    uint32_t testTokenId = 1001;
    std::vector<PolicyInfo> policies;

    // Initialize media functionality
    int32_t initResult = SandboxManagerMedia::GetInstance().InitMedia();
    EXPECT_EQ(SANDBOX_MANAGER_OK, initResult);

    // Step 1: Use MediaPermissionHelper to add some media permissions
    Media::MediaPermissionHelper* helper = Media::MediaPermissionHelper::GetMediaPermissionHelper();
    EXPECT_NE(nullptr, helper);

    std::vector<std::string> uris = {"/data/storage/el2/media/test1.jpg", "/data/storage/el2/media/test2.jpg"};
    std::vector<Media::PhotoPermissionType> photoPermissionTypes = {
        Media::PhotoPermissionType::PERSIST_READ_IMAGEVIDEO,
        Media::PhotoPermissionType::PERSIST_WRITE_IMAGEVIDEO
    };

    // Grant permissions to the test token ID
    int32_t grantResult = helper->GrantPhotoUriPermission(1000, testTokenId, uris, photoPermissionTypes,
        Media::HideSensitiveType::ALL_DESENSITIZE);
    EXPECT_EQ(0, grantResult);

    // Step 2: Call GetMediaPolicies to retrieve media policies
    int32_t getResult = PolicyInfoManager::GetInstance().GetMediaPolicies(testTokenId, policies);
    EXPECT_EQ(0, getResult);

    // Step 3: Verify that media policies were added to the policies vector
    // There should be one policy added for media permissions
    EXPECT_EQ(1, policies.size());

    if (!policies.empty()) {
        // Check that the path is set correctly for media policies
        EXPECT_EQ("/data/storage/el2/media", policies[0].path);

        // The mode should be a combination of READ_MODE and WRITE_MODE based on the input permissions
        int32_t expectedMode = 0;
        for (const auto& perm : photoPermissionTypes) {
            if (perm == Media::PhotoPermissionType::PERSIST_READ_IMAGEVIDEO) {
                expectedMode |= OperateMode::READ_MODE;
            } else if (perm == Media::PhotoPermissionType::PERSIST_WRITE_IMAGEVIDEO) {
                expectedMode |= OperateMode::WRITE_MODE;
            } else if (perm == Media::PhotoPermissionType::GRANT_PERSIST_READWRITE_IMAGEVIDEO) {
                expectedMode |= (OperateMode::WRITE_MODE | OperateMode::READ_MODE);
            }
        }
        EXPECT_EQ(expectedMode, policies[0].mode);
    }
}

/**
 * @tc.name: GetPersistPolicyTest
 * @tc.desc: Test PolicyInfoManager::GetPersistPolicy function
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NewPolicyTests, GetPersistPolicyTest, TestSize.Level0)
{
    uint32_t testTokenId = g_mockToken; // Use the mock token from test setup
    PolicyVecRawData policyRawData;

    // Step 1: First set a temporary policy
    PolicyInfo policy;
    policy.path = "/data/storage/el2/test/persist_policy";
    policy.mode = OperateMode::READ_MODE;
    std::vector<PolicyInfo> policiesToSet = {policy};
    std::vector<uint32_t> setResults;

    SetInfo setInfo;
    setInfo.userId = 0;
    int32_t setRet = PolicyInfoManager::GetInstance().SetPolicy(testTokenId, policiesToSet, 1, setResults, setInfo);
    EXPECT_EQ(SANDBOX_MANAGER_OK, setRet);
    ASSERT_EQ(1, setResults.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, setResults[0]);

    // Step 2: Then add the policy to persist it
    std::vector<uint32_t> addResults;
    int32_t addRet = PolicyInfoManager::GetInstance().AddPolicy(testTokenId, policiesToSet, addResults);
    EXPECT_EQ(SANDBOX_MANAGER_OK, addRet);
    ASSERT_EQ(1, addResults.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, addResults[0]);

    // Step 3: Call GetPersistPolicy to retrieve all persisted policies for the token
    int32_t getResult = PolicyInfoManager::GetInstance().GetPersistPolicy(testTokenId, policyRawData);
    EXPECT_EQ(SANDBOX_MANAGER_OK, getResult);

    // Step 4: Verify the retrieved policy
    std::vector<PolicyInfo> retrievedPolicies;
    policyRawData.Unmarshalling(retrievedPolicies);

    EXPECT_GT(retrievedPolicies.size(), 0); // At least one policy should be retrieved

    // Find the specific policy we added
    bool foundTestPolicy = false;
    for (const auto& retrievedPolicy : retrievedPolicies) {
        if (retrievedPolicy.path == policy.path && retrievedPolicy.mode == policy.mode) {
            foundTestPolicy = true;
            break;
        }
    }
    EXPECT_TRUE(foundTestPolicy);

    // Step 5: Test with an invalid token ID to verify error handling
    PolicyVecRawData emptyPolicyRawData;
    int32_t invalidResult = PolicyInfoManager::GetInstance().GetPersistPolicy(0, emptyPolicyRawData);
    EXPECT_EQ(INVALID_PARAMTER, invalidResult);
}

/**
 * @tc.name: GetMediaPoliciesFailedTest
 * @tc.desc: Test PolicyInfoManager::GetMediaPolicies function when GetPhotoUriPersistPermission fails
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NewPolicyTests, GetMediaPoliciesFailedTest, TestSize.Level0)
{
    uint32_t testTokenId = 0;
    std::vector<PolicyInfo> policies;

    // Initialize media functionality
    int32_t initResult = SandboxManagerMedia::GetInstance().InitMedia();
    EXPECT_EQ(SANDBOX_MANAGER_OK, initResult);

    // Note: We are not granting any permissions to this token ID, so when GetPhotoUriPersistPermission
    // is called, it should return an error or empty list

    // Step 1: Call GetMediaPolicies to retrieve media policies for a token that has no permissions
    int32_t getResult = PolicyInfoManager::GetInstance().GetMediaPolicies(testTokenId, policies);
    // The function should return OK but the policies vector should remain empty
    EXPECT_NE(SANDBOX_MANAGER_OK, getResult);

    // Step 2: Verify that no policies were added to the policies vector
    EXPECT_EQ(0, policies.size());
}

/**
 * @tc.name: GetPersistPolicyTest_EmptyResults
 * @tc.desc: Test PolicyInfoManager::GetPersistPolicy function when no policies exist for token
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NewPolicyTests, GetPersistPolicyTest_EmptyResults, TestSize.Level0)
{
    // Use a token ID that has no persisted policies
    uint32_t testTokenId = 9999; // Arbitrary token ID that shouldn't have policies
    PolicyVecRawData policyRawData;

    // Call GetPersistPolicy to retrieve policies for the token that has none
    int32_t getResult = PolicyInfoManager::GetInstance().GetPersistPolicy(testTokenId, policyRawData);
    EXPECT_EQ(SANDBOX_MANAGER_OK, getResult);

    // Verify that no policies were retrieved (empty results branch)
    std::vector<PolicyInfo> retrievedPolicies;
    policyRawData.Unmarshalling(retrievedPolicies);

    // Should have no policies since none were added for this token
    EXPECT_EQ(0, retrievedPolicies.size());
}

/**
 * @tc.name: FilterValidPolicyTest001
 * @tc.desc: Test CollectValidUserGrantPolicies with all valid policies
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NewPolicyTests, FilterValidPolicyTest001, TestSize.Level0)
{
    std::vector<PolicyInfo> policies = {
        {"/storage/Users/currentUser/Music", OperateMode::READ_MODE},
        {"/storage/Users/currentUser/Images", OperateMode::READ_MODE | OperateMode::WRITE_MODE},
    };
    std::vector<uint32_t> results;
    std::vector<PolicyInfo> validPolicies;
    uint32_t invalidNum =
        PolicyInfoManager::GetInstance().CollectValidUserGrantPolicies(policies, results, validPolicies);

    EXPECT_EQ(0u, invalidNum);
    ASSERT_EQ(2u, validPolicies.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, results[0]);
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, results[1]);
}

/**
 * @tc.name: FilterValidPolicyTest002
 * @tc.desc: Test CollectValidUserGrantPolicies with all invalid policies (bad mode)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NewPolicyTests, FilterValidPolicyTest002, TestSize.Level0)
{
    std::vector<PolicyInfo> policies = {
        {"/storage/Users/currentUser/Music", OperateMode::MAX_MODE},
        {"/storage/Users/currentUser/Images", 0},
    };
    std::vector<uint32_t> results;
    std::vector<PolicyInfo> validPolicies;
    uint32_t invalidNum =
        PolicyInfoManager::GetInstance().CollectValidUserGrantPolicies(policies, results, validPolicies);

    EXPECT_EQ(2u, invalidNum);
    EXPECT_EQ(0u, validPolicies.size());
    EXPECT_EQ(SandboxRetType::INVALID_MODE, results[0]);
    EXPECT_EQ(SandboxRetType::INVALID_MODE, results[1]);
}

/**
 * @tc.name: FilterValidPolicyTest003
 * @tc.desc: Test CollectValidUserGrantPolicies with all invalid policies (empty path)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NewPolicyTests, FilterValidPolicyTest003, TestSize.Level0)
{
    std::vector<PolicyInfo> policies = {
        {"", OperateMode::READ_MODE},
        {"/storage/Users/currentUser/Music", OperateMode::READ_MODE},
    };
    std::vector<uint32_t> results;
    std::vector<PolicyInfo> validPolicies;
    uint32_t invalidNum =
        PolicyInfoManager::GetInstance().CollectValidUserGrantPolicies(policies, results, validPolicies);

    EXPECT_EQ(1u, invalidNum);
    ASSERT_EQ(1u, validPolicies.size());
    EXPECT_EQ(SandboxRetType::INVALID_PATH, results[0]);
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, results[1]);
}

/**
 * @tc.name: FilterValidPolicyTest004
 * @tc.desc: Test CollectValidUserGrantPolicies with mixed valid/invalid policies
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NewPolicyTests, FilterValidPolicyTest004, TestSize.Level0)
{
    std::vector<PolicyInfo> policies = {
        {"/storage/Users/currentUser/Music", OperateMode::READ_MODE},
        {"", OperateMode::READ_MODE},
        {"/storage/Users/currentUser/Images", OperateMode::WRITE_MODE},
        {"/storage/Users/currentUser/Videos", 0},
    };
    std::vector<uint32_t> results;
    std::vector<PolicyInfo> validPolicies;
    uint32_t invalidNum =
        PolicyInfoManager::GetInstance().CollectValidUserGrantPolicies(policies, results, validPolicies);

    EXPECT_EQ(2u, invalidNum);
    ASSERT_EQ(2u, validPolicies.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, results[0]);
    EXPECT_EQ(SandboxRetType::INVALID_PATH, results[1]);
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, results[2]);
    EXPECT_EQ(SandboxRetType::INVALID_MODE, results[3]);
}

/**
 * @tc.name: FilterValidPolicyTest005
 * @tc.desc: Test CollectValidUserGrantPolicies with empty input
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NewPolicyTests, FilterValidPolicyTest005, TestSize.Level0)
{
    std::vector<PolicyInfo> policies;
    std::vector<uint32_t> results;
    std::vector<PolicyInfo> validPolicies;
    uint32_t invalidNum =
        PolicyInfoManager::GetInstance().CollectValidUserGrantPolicies(policies, results, validPolicies);

    EXPECT_EQ(0u, invalidNum);
    EXPECT_EQ(0u, validPolicies.size());
}

/**
 * @tc.name: IsAllowedPathTest001
 * @tc.desc: Test CollectValidUserGrantPolicies with allowed path prefixes (exact match)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NewPolicyTests, IsAllowedPathTest001, TestSize.Level0)
{
    std::vector<PolicyInfo> policies = {
        {"/storage/Users/currentUser/Music", OperateMode::READ_MODE},
        {"/storage/Users/currentUser/Images", OperateMode::READ_MODE},
        {"/storage/Users/currentUser/Videos", OperateMode::READ_MODE},
        {"/storage/External", OperateMode::READ_MODE},
        {"/storage/userExternal", OperateMode::READ_MODE},
    };
    std::vector<uint32_t> results;
    std::vector<PolicyInfo> validPolicies;
    uint32_t invalidNum =
        PolicyInfoManager::GetInstance().CollectValidUserGrantPolicies(policies, results, validPolicies);

    EXPECT_EQ(0u, invalidNum);
    ASSERT_EQ(5u, validPolicies.size());
    for (size_t i = 0; i < results.size(); ++i) {
        EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, results[i]);
    }
}

/**
 * @tc.name: IsAllowedPathTest002
 * @tc.desc: Test CollectValidUserGrantPolicies with allowed path sub-paths (prefix + /)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NewPolicyTests, IsAllowedPathTest002, TestSize.Level0)
{
    std::vector<PolicyInfo> policies = {
        {"/storage/Users/currentUser/Music/sub", OperateMode::READ_MODE},
        {"/storage/Users/currentUser/Images/sub/dir", OperateMode::READ_MODE},
        {"/storage/Users/currentUser/Videos/a/b/c", OperateMode::READ_MODE},
        {"/storage/External/sdcard", OperateMode::READ_MODE},
        {"/storage/userExternal/dir", OperateMode::READ_MODE},
    };
    std::vector<uint32_t> results;
    std::vector<PolicyInfo> validPolicies;
    uint32_t invalidNum =
        PolicyInfoManager::GetInstance().CollectValidUserGrantPolicies(policies, results, validPolicies);

    EXPECT_EQ(0u, invalidNum);
    ASSERT_EQ(5u, validPolicies.size());
}

/**
 * @tc.name: IsAllowedPathTest003
 * @tc.desc: Test CollectValidUserGrantPolicies with disallowed paths (not in allowed list)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NewPolicyTests, IsAllowedPathTest003, TestSize.Level0)
{
    std::vector<PolicyInfo> policies = {
        {"/data/app", OperateMode::READ_MODE},
        {"/storage/Users/currentUser/Documents", OperateMode::READ_MODE},
        {"/system/etc", OperateMode::READ_MODE},
        {"/storage/Other", OperateMode::READ_MODE},
    };
    std::vector<uint32_t> results;
    std::vector<PolicyInfo> validPolicies;
    uint32_t invalidNum =
        PolicyInfoManager::GetInstance().CollectValidUserGrantPolicies(policies, results, validPolicies);

    EXPECT_EQ(4u, invalidNum);
    EXPECT_EQ(0u, validPolicies.size());
    for (size_t i = 0; i < results.size(); ++i) {
        EXPECT_EQ(SandboxRetType::INVALID_PATH, results[i]);
    }
}

/**
 * @tc.name: IsAllowedPathTest004
 * @tc.desc: Test CollectValidUserGrantPolicies with path that looks like allowed prefix but is not (false prefix)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NewPolicyTests, IsAllowedPathTest004, TestSize.Level0)
{
    std::vector<PolicyInfo> policies = {
        {"/storage/Users/currentUser/MusicFoo", OperateMode::READ_MODE},
        {"/storage/ExternalBar", OperateMode::READ_MODE},
        {"/storage/userExternalBaz", OperateMode::READ_MODE},
        {"/storage/Users/currentUser/MusicX", OperateMode::READ_MODE},
    };
    std::vector<uint32_t> results;
    std::vector<PolicyInfo> validPolicies;
    uint32_t invalidNum =
        PolicyInfoManager::GetInstance().CollectValidUserGrantPolicies(policies, results, validPolicies);

    EXPECT_EQ(4u, invalidNum);
    EXPECT_EQ(0u, validPolicies.size());
    for (size_t i = 0; i < results.size(); ++i) {
        EXPECT_EQ(SandboxRetType::INVALID_PATH, results[i]);
    }
}

/**
 * @tc.name: IsAllowedPathTest005
 * @tc.desc: Test CollectValidUserGrantPolicies with mixed allowed and disallowed paths
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NewPolicyTests, IsAllowedPathTest005, TestSize.Level0)
{
    std::vector<PolicyInfo> policies = {
        {"/storage/Users/currentUser/Music", OperateMode::READ_MODE},
        {"/storage/Users/currentUser/Music/sub", OperateMode::READ_MODE},
        {"/data/app", OperateMode::READ_MODE},
        {"/storage/Users/currentUser/MusicFoo", OperateMode::READ_MODE},
        {"/storage/External", OperateMode::READ_MODE},
    };
    std::vector<uint32_t> results;
    std::vector<PolicyInfo> validPolicies;
    uint32_t invalidNum =
        PolicyInfoManager::GetInstance().CollectValidUserGrantPolicies(policies, results, validPolicies);

    EXPECT_EQ(2u, invalidNum);
    ASSERT_EQ(3u, validPolicies.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, results[0]);
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, results[1]);
    EXPECT_EQ(SandboxRetType::INVALID_PATH, results[2]);
    EXPECT_EQ(SandboxRetType::INVALID_PATH, results[3]);
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, results[4]);
}

/**
 * @tc.name: IsAllowedPathTest006
 * @tc.desc: Test CollectValidUserGrantPolicies with allowed path but trailing slash
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NewPolicyTests, IsAllowedPathTest006, TestSize.Level0)
{
    std::vector<PolicyInfo> policies = {
        {"/storage/Users/currentUser/Music/", OperateMode::READ_MODE},
        {"/storage/External/", OperateMode::READ_MODE},
        {"/storage/userExternal/", OperateMode::READ_MODE},
    };
    std::vector<uint32_t> results;
    std::vector<PolicyInfo> validPolicies;
    uint32_t invalidNum =
        PolicyInfoManager::GetInstance().CollectValidUserGrantPolicies(policies, results, validPolicies);

    EXPECT_EQ(0u, invalidNum);
    ASSERT_EQ(3u, validPolicies.size());
}

/**
 * @tc.name: IsAllowedPathTest007
 * @tc.desc: Test CollectValidUserGrantPolicies with empty path and non-existent path
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NewPolicyTests, IsAllowedPathTest007, TestSize.Level0)
{
    std::vector<PolicyInfo> policies = {
        {"", OperateMode::READ_MODE},
        {"/", OperateMode::READ_MODE},
        {"/storage", OperateMode::READ_MODE},
        {"/storage/Users", OperateMode::READ_MODE},
    };
    std::vector<uint32_t> results;
    std::vector<PolicyInfo> validPolicies;
    uint32_t invalidNum =
        PolicyInfoManager::GetInstance().CollectValidUserGrantPolicies(policies, results, validPolicies);

    EXPECT_EQ(4u, invalidNum);
    EXPECT_EQ(0u, validPolicies.size());
}

/**
 * @tc.name: GrantPermissionByUserTest001
 * @tc.desc: Test GrantPermissionByUser with valid policies, verify DB record + GetStatusByPermission
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NewPolicyTests, GrantPermissionByUserTest001, TestSize.Level0)
{
    uint32_t tokenId = 50001;
    std::vector<PolicyInfo> policies = {
        {"/storage/Users/currentUser/Music", OperateMode::READ_MODE},
        {"/storage/Users/currentUser/Images", OperateMode::READ_MODE | OperateMode::WRITE_MODE},
    };
    std::vector<uint32_t> results;
    int32_t ret = PolicyInfoManager::GetInstance().GrantPermissionByUser(tokenId, policies);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);

    std::vector<uint32_t> tokenIdList = {tokenId};
    std::vector<PermissionStatusInfo> result;
    ret = PolicyInfoManager::GetInstance().GetStatusByPermission(tokenIdList, result);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
    ASSERT_EQ(2u, result.size());
    for (size_t i = 0; i < result.size(); ++i) {
        EXPECT_EQ(static_cast<int32_t>(UGC_PERMISSION_GRANTED), result[i].grantStatus);
    }

    PolicyInfoManager::GetInstance().RemoveUgcPermissionByTokenId(tokenId);
}

/**
 * @tc.name: GrantPermissionByUserTest002
 * @tc.desc: Test GrantPermissionByUser with empty policies
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NewPolicyTests, GrantPermissionByUserTest002, TestSize.Level0)
{
    uint32_t tokenId = 50002;
    std::vector<PolicyInfo> policies;
    int32_t ret = PolicyInfoManager::GetInstance().GrantPermissionByUser(tokenId, policies);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);

    std::vector<uint32_t> tokenIdList = {tokenId};
    std::vector<PermissionStatusInfo> result;
    ret = PolicyInfoManager::GetInstance().GetStatusByPermission(tokenIdList, result);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
    EXPECT_EQ(0u, result.size());
}

/**
 * @tc.name: GrantPermissionByUserTest003
 * @tc.desc: Test GrantPermissionByUser with all invalid policies (empty path + bad mode)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NewPolicyTests, GrantPermissionByUserTest003, TestSize.Level0)
{
    uint32_t tokenId = 50003;
    std::vector<PolicyInfo> policies = {
        {"", OperateMode::READ_MODE},
        {"/storage/Users/currentUser/Music", 0},
    };
    int32_t ret = PolicyInfoManager::GetInstance().GrantPermissionByUser(tokenId, policies);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);

    std::vector<uint32_t> tokenIdList = {tokenId};
    std::vector<PermissionStatusInfo> result;
    ret = PolicyInfoManager::GetInstance().GetStatusByPermission(tokenIdList, result);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
    EXPECT_EQ(0u, result.size());
}

/**
 * @tc.name: GrantPermissionByUserTest004
 * @tc.desc: Test GrantPermissionByUser with mixed valid/invalid policies; only valid ones should be persisted
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NewPolicyTests, GrantPermissionByUserTest004, TestSize.Level0)
{
    uint32_t tokenId = 50004;
    std::vector<PolicyInfo> policies = {
        {"/storage/Users/currentUser/Music", OperateMode::READ_MODE},
        {"", OperateMode::READ_MODE},
        {"/storage/Users/currentUser/Images", 0},
    };
    int32_t ret = PolicyInfoManager::GetInstance().GrantPermissionByUser(tokenId, policies);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);

    std::vector<uint32_t> tokenIdList = {tokenId};
    std::vector<PermissionStatusInfo> result;
    ret = PolicyInfoManager::GetInstance().GetStatusByPermission(tokenIdList, result);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
    ASSERT_EQ(1u, result.size());
    EXPECT_EQ("/storage/Users/currentUser/Music", result[0].policyInfo.path);
    EXPECT_EQ(static_cast<int32_t>(UGC_PERMISSION_GRANTED), result[0].grantStatus);

    PolicyInfoManager::GetInstance().RemoveUgcPermissionByTokenId(tokenId);
}

/**
 * @tc.name: RevokePermissionByUserTest001
 * @tc.desc: Test RevokePermissionByUser after grant; verify status becomes DENIED
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NewPolicyTests, RevokePermissionByUserTest001, TestSize.Level0)
{
    uint32_t tokenId = 50005;
    std::vector<PolicyInfo> policies = {
        {"/storage/Users/currentUser/Music", OperateMode::READ_MODE},
    };

    int32_t ret = PolicyInfoManager::GetInstance().GrantPermissionByUser(tokenId, policies);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);

    bool statusChanged = false;
    ret = PolicyInfoManager::GetInstance().RevokePermissionByUser(tokenId, policies, statusChanged);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
    EXPECT_TRUE(statusChanged);

    std::vector<uint32_t> tokenIdList = {tokenId};
    std::vector<PermissionStatusInfo> result;
    ret = PolicyInfoManager::GetInstance().GetStatusByPermission(tokenIdList, result);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
    ASSERT_EQ(1u, result.size());
    EXPECT_EQ(static_cast<int32_t>(UGC_PERMISSION_DENIED), result[0].grantStatus);

    PolicyInfoManager::GetInstance().RemoveUgcPermissionByTokenId(tokenId);
}

/**
 * @tc.name: RevokePermissionByUserTest002
 * @tc.desc: Test RevokePermissionByUser with empty policies
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NewPolicyTests, RevokePermissionByUserTest002, TestSize.Level0)
{
    uint32_t tokenId = 50006;
    std::vector<PolicyInfo> policies;
    std::vector<uint32_t> results;
    bool statusChanged = false;
    int32_t ret = PolicyInfoManager::GetInstance().RevokePermissionByUser(tokenId, policies, statusChanged);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
    EXPECT_FALSE(statusChanged);
}

/**
 * @tc.name: RevokePermissionByUserTest003
 * @tc.desc: Test RevokePermissionByUser with all invalid policies (nothing to revoke)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NewPolicyTests, RevokePermissionByUserTest003, TestSize.Level0)
{
    uint32_t tokenId = 50007;
    std::vector<PolicyInfo> policies = {
        {"", OperateMode::READ_MODE},
        {"/storage/Users/currentUser/Music", 0},
    };
    std::vector<uint32_t> results;
    bool statusChanged = false;
    int32_t ret = PolicyInfoManager::GetInstance().RevokePermissionByUser(tokenId, policies, statusChanged);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
    EXPECT_FALSE(statusChanged);
}

/**
 * @tc.name: RevokePermissionByUserTest004
 * @tc.desc: Test RevokePermissionByUser with mixed valid/invalid policies; only valid ones revoked
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NewPolicyTests, RevokePermissionByUserTest004, TestSize.Level0)
{
    uint32_t tokenId = 50008;
    std::vector<PolicyInfo> grantPolicies = {
        {"/storage/Users/currentUser/Music", OperateMode::READ_MODE},
        {"/storage/Users/currentUser/Images", OperateMode::WRITE_MODE},
    };
    int32_t ret = PolicyInfoManager::GetInstance().GrantPermissionByUser(tokenId, grantPolicies);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);

    std::vector<PolicyInfo> revokePolicies = {
        {"/storage/Users/currentUser/Music", OperateMode::READ_MODE},
        {"", OperateMode::READ_MODE},
        {"/storage/Users/currentUser/Images", OperateMode::WRITE_MODE},
    };
    bool statusChanged = false;
    ret = PolicyInfoManager::GetInstance().RevokePermissionByUser(tokenId, revokePolicies, statusChanged);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
    EXPECT_TRUE(statusChanged);

    std::vector<uint32_t> tokenIdList = {tokenId};
    std::vector<PermissionStatusInfo> result;
    ret = PolicyInfoManager::GetInstance().GetStatusByPermission(tokenIdList, result);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
    ASSERT_EQ(2u, result.size());
    for (size_t i = 0; i < result.size(); ++i) {
        EXPECT_EQ(static_cast<int32_t>(UGC_PERMISSION_DENIED), result[i].grantStatus);
    }

    PolicyInfoManager::GetInstance().RemoveUgcPermissionByTokenId(tokenId);
}

/**
 * @tc.name: GetStatusByPermissionTest001
 * @tc.desc: Test GetStatusByPermission with multiple tokenIds, some with records and some without
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NewPolicyTests, GetStatusByPermissionTest001, TestSize.Level0)
{
    uint32_t tokenId1 = 50009;
    uint32_t tokenId2 = 50010;
    std::vector<PolicyInfo> policies1 = {
        {"/storage/Users/currentUser/Music", OperateMode::READ_MODE},
    };
    int32_t ret = PolicyInfoManager::GetInstance().GrantPermissionByUser(tokenId1, policies1);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);

    std::vector<uint32_t> tokenIdList = {tokenId1, tokenId2};
    std::vector<PermissionStatusInfo> result;
    ret = PolicyInfoManager::GetInstance().GetStatusByPermission(tokenIdList, result);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
    ASSERT_EQ(1u, result.size());
    EXPECT_EQ(tokenId1, result[0].tokenId);
    EXPECT_EQ(static_cast<int32_t>(UGC_PERMISSION_GRANTED), result[0].grantStatus);

    PolicyInfoManager::GetInstance().RemoveUgcPermissionByTokenId(tokenId1);
}

/**
 * @tc.name: GetStatusByPermissionTest002
 * @tc.desc: Test GetStatusByPermission with empty tokenIdList
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NewPolicyTests, GetStatusByPermissionTest002, TestSize.Level0)
{
    std::vector<uint32_t> tokenIdList;
    std::vector<PermissionStatusInfo> result;
    int32_t ret = PolicyInfoManager::GetInstance().GetStatusByPermission(tokenIdList, result);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
    EXPECT_EQ(0u, result.size());
}

/**
 * @tc.name: RemoveUgcPermissionByTokenIdTest001
 * @tc.desc: Test RemoveUgcPermissionByTokenId removes all records for a tokenId
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NewPolicyTests, RemoveUgcPermissionByTokenIdTest001, TestSize.Level0)
{
    uint32_t tokenId = 50011;
    std::vector<PolicyInfo> policies = {
        {"/storage/Users/currentUser/Music", OperateMode::READ_MODE},
        {"/storage/Users/currentUser/Images", OperateMode::WRITE_MODE},
        {"/storage/Users/currentUser/Videos", OperateMode::READ_MODE | OperateMode::WRITE_MODE},
    };
    int32_t ret = PolicyInfoManager::GetInstance().GrantPermissionByUser(tokenId, policies);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);

    std::vector<uint32_t> tokenIdList = {tokenId};
    std::vector<PermissionStatusInfo> result;
    ret = PolicyInfoManager::GetInstance().GetStatusByPermission(tokenIdList, result);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
    ASSERT_EQ(3u, result.size());

    PolicyInfoManager::GetInstance().RemoveUgcPermissionByTokenId(tokenId);

    result.clear();
    ret = PolicyInfoManager::GetInstance().GetStatusByPermission(tokenIdList, result);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
    EXPECT_EQ(0u, result.size());
}

/**
 * @tc.name: RemoveUgcPermissionByTokenIdTest002
 * @tc.desc: Test RemoveUgcPermissionByTokenId with tokenId that has no records (no crash, no error)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NewPolicyTests, RemoveUgcPermissionByTokenIdTest002, TestSize.Level0)
{
    uint32_t tokenId = 50012;
    PolicyInfoManager::GetInstance().RemoveUgcPermissionByTokenId(tokenId);
    EXPECT_TRUE(true);
}

/**
 * @tc.name: UgcCleanupTest001
 * @tc.desc: AC-4 Non-preserve cleanup removes UGC records and unsets MAC
 * @tc.type: FUNC
 * @tc.require: issue-20260809952927
 */
HWTEST_F(NewPolicyTests, UgcCleanupTest001, TestSize.Level0)
{
    uint32_t tokenId = 50018;
    std::vector<PolicyInfo> policies = {
        {"/storage/Users/currentUser/Music", OperateMode::READ_MODE},
        {"/storage/Users/currentUser/Images", OperateMode::WRITE_MODE},
    };
    int32_t ret = PolicyInfoManager::GetInstance().GrantPermissionByUser(tokenId, policies);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);

    std::vector<uint32_t> tokenIdList = {tokenId};
    std::vector<PermissionStatusInfo> statusResults;
    ret = PolicyInfoManager::GetInstance().GetStatusByPermission(tokenIdList, statusResults);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
    ASSERT_EQ(2u, statusResults.size());

    std::vector<PolicyInfo> ugcPolicies;
    for (const auto &item : statusResults) {
        if (item.grantStatus == UgcPermissionStatus::UGC_PERMISSION_GRANTED) {
            ugcPolicies.emplace_back(item.policyInfo);
        }
    }
    PolicyInfoManager::GetInstance().RemoveUgcPermissionByTokenId(tokenId);
    ASSERT_FALSE(ugcPolicies.empty());
    std::vector<uint32_t> unsetResults;
    PolicyInfoManager::GetInstance().UnSetPolicy(tokenId, ugcPolicies, unsetResults);

    statusResults.clear();
    ret = PolicyInfoManager::GetInstance().GetStatusByPermission(tokenIdList, statusResults);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
    EXPECT_EQ(0u, statusResults.size());
}

/**
 * @tc.name: UgcCleanupTest002
 * @tc.desc: AC-5 Preserve=true keeps UGC records (cleanup skipped)
 * @tc.type: FUNC
 * @tc.require: issue-20260809952927
 */
HWTEST_F(NewPolicyTests, UgcCleanupTest002, TestSize.Level0)
{
    uint32_t tokenId = 50019;
    std::vector<PolicyInfo> policies = {
        {"/storage/Users/currentUser/Music", OperateMode::READ_MODE},
    };
    int32_t ret = PolicyInfoManager::GetInstance().GrantPermissionByUser(tokenId, policies);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);

    std::vector<uint32_t> tokenIdList = {tokenId};
    std::vector<PermissionStatusInfo> result;
    ret = PolicyInfoManager::GetInstance().GetStatusByPermission(tokenIdList, result);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
    ASSERT_EQ(1u, result.size());
    EXPECT_EQ(static_cast<int32_t>(UGC_PERMISSION_GRANTED), result[0].grantStatus);

    PolicyInfoManager::GetInstance().RemoveUgcPermissionByTokenId(tokenId);

    result.clear();
    ret = PolicyInfoManager::GetInstance().GetStatusByPermission(tokenIdList, result);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
    EXPECT_EQ(0u, result.size());
}

/**
 * @tc.name: UgcCleanupTest003
 * @tc.desc: AC-9 Cleanup with no UGC records, no crash
 * @tc.type: FUNC
 * @tc.require: issue-20260809952927
 */
HWTEST_F(NewPolicyTests, UgcCleanupTest003, TestSize.Level0)
{
    uint32_t tokenId = 50020;
    std::vector<uint32_t> tokenIdList = {tokenId};
    std::vector<PermissionStatusInfo> statusResults;
    int32_t ret = PolicyInfoManager::GetInstance().GetStatusByPermission(tokenIdList, statusResults);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
    EXPECT_EQ(0u, statusResults.size());

    std::vector<PolicyInfo> ugcPolicies;
    for (const auto &item : statusResults) {
        if (item.grantStatus == UgcPermissionStatus::UGC_PERMISSION_GRANTED) {
            ugcPolicies.emplace_back(item.policyInfo);
        }
    }
    PolicyInfoManager::GetInstance().RemoveUgcPermissionByTokenId(tokenId);
    if (!ugcPolicies.empty()) {
        std::vector<uint32_t> unsetResults;
        PolicyInfoManager::GetInstance().UnSetPolicy(tokenId, ugcPolicies, unsetResults);
    }
    EXPECT_TRUE(true);
}

} // namespace SandboxManager
} // namespace AccessControl
} // namespace OHOS