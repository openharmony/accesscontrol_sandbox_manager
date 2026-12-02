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
#include <gtest/gtest.h>
#include <string>
#include <unistd.h>
#include <vector>
#include "access_token.h"
#include "accesstoken_kit.h"
#include "generic_values.h"
#include "hap_token_info.h"
#include "policy_info.h"
#include "policy_vec_raw_data.h"
#include "policy_info_manager.h"
#include "policy_info_manager_interface.h"
#include "sandbox_manager_const.h"
#include "sandbox_manager_err_code.h"
#include "sandbox_manager_rdb.h"
#include "sandbox_test_common.h"

using namespace testing::ext;

namespace OHOS {
namespace AccessControl {
namespace SandboxManager {
namespace {
const std::string DOWNLOAD_PERMISSION = "ohos.permission.READ_WRITE_DOWNLOAD_DIRECTORY";
const std::string DESKTOP_PERMISSION = "ohos.permission.READ_WRITE_DESKTOP_DIRECTORY";
const std::string DOCUMENTS_PERMISSION = "ohos.permission.READ_WRITE_DOCUMENTS_DIRECTORY";
uint32_t g_ifaceToken;

Security::AccessToken::PermissionStateFull g_ifaceState1 = {
    .permissionName = DOWNLOAD_PERMISSION,
    .isGeneral = true,
    .resDeviceID = {"1"},
    .grantStatus = {0},
    .grantFlags = {0},
};
Security::AccessToken::PermissionStateFull g_ifaceState2 = {
    .permissionName = DESKTOP_PERMISSION,
    .isGeneral = true,
    .resDeviceID = {"1"},
    .grantStatus = {0},
    .grantFlags = {0},
};
Security::AccessToken::PermissionStateFull g_ifaceState3 = {
    .permissionName = DOCUMENTS_PERMISSION,
    .isGeneral = true,
    .resDeviceID = {"1"},
    .grantStatus = {0},
    .grantFlags = {0},
};
Security::AccessToken::PermissionStateFull g_ifaceState4 = {
    .permissionName = "ohos.permission.GET_BUNDLE_INFO_PRIVILEGED",
    .isGeneral = true,
    .resDeviceID = {"1"},
    .grantStatus = {0},
    .grantFlags = {0},
};
Security::AccessToken::HapInfoParams g_ifaceInfoParms = {
    .userID = 100,
    .bundleName = "sandbox_manager_iface_test",
    .instIndex = 0,
    .appIDDesc = "test"
};
Security::AccessToken::HapPolicyParams g_ifacePolicyPrams = {
    .apl = Security::AccessToken::APL_NORMAL,
    .domain = "test.domain",
    .permList = {},
    .permStateList = {g_ifaceState1, g_ifaceState2, g_ifaceState3, g_ifaceState4}
};
}

class PolicyInfoManagerInterfaceTest : public testing::Test {
public:
    static void SetUpTestCase(void);
    static void TearDownTestCase(void);
    void SetUp();
    void TearDown();
};

void PolicyInfoManagerInterfaceTest::SetUpTestCase(void)
{
    GenericValues conditions;
    SandboxManagerRdb::GetInstance().Remove(SANDBOX_MANAGER_PERSISTED_POLICY, conditions);
    EXPECT_TRUE(MockTokenId("foundation"));
    Security::AccessToken::AccessTokenIDEx tokenIdEx = {0};
    tokenIdEx = Security::AccessToken::AccessTokenKit::AllocHapToken(g_ifaceInfoParms, g_ifacePolicyPrams);
    EXPECT_NE(0, tokenIdEx.tokenIdExStruct.tokenID);
    g_ifaceToken = tokenIdEx.tokenIdExStruct.tokenID;
}

void PolicyInfoManagerInterfaceTest::TearDownTestCase(void)
{
    GenericValues conditions;
    SandboxManagerRdb::GetInstance().Remove(SANDBOX_MANAGER_PERSISTED_POLICY, conditions);
    Security::AccessToken::AccessTokenKit::DeleteToken(g_ifaceToken);
}

void PolicyInfoManagerInterfaceTest::SetUp(void)
{
    PolicyInfoManager::GetInstance().Init();
}

void PolicyInfoManagerInterfaceTest::TearDown(void) {}

/**
 * @tc.name: InterfaceBatchRawDataMixedValidity001
 * @tc.desc: Per-batch filtering with global index aggregation across the batch
 *           boundary: first and last items invalid, middle valid
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerInterfaceTest, InterfaceBatchRawDataMixedValidity001, TestSize.Level0)
{
    constexpr uint32_t totalCount = NON_PERSIST_POLICY_BATCH_SIZE + 1;
    std::vector<PolicyInfo> policy;
    policy.reserve(totalCount);
    for (uint32_t index = 0; index < totalCount; ++index) {
        PolicyInfo info;
        info.mode = OperateMode::READ_MODE;
        if (index == 0 || index == totalCount - 1) {
            info.path = "";  // invalid: rejected per item by the interface
        } else {
            info.path = "/data/storage/el2/base/files/mixed_" + std::to_string(index) + ".txt";
        }
        policy.emplace_back(info);
    }
    PolicyVecRawData rawData;
    ASSERT_EQ(SANDBOX_MANAGER_OK, rawData.Marshalling(policy));

    std::vector<uint32_t> setResult;
    SetInfo setInfo;
    setInfo.userId = 0;
    int32_t ret = PolicyInfoManagerInterface::GetInstance().SetPolicy(
        g_ifaceToken, rawData, 0, setResult, setInfo);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
    ASSERT_EQ(totalCount, setResult.size());
    EXPECT_EQ(SandboxRetType::INVALID_PATH, setResult[0]);
    EXPECT_EQ(SandboxRetType::INVALID_PATH, setResult[totalCount - 1]);
    for (uint32_t index = 1; index < totalCount - 1; ++index) {
        EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, setResult[index]) << "index=" << index;
    }
}

/**
 * @tc.name: InterfaceBatchRawDataTest001
 * @tc.desc: Raw-data batch processing spans multiple non-persist batches with
 *           per-batch filtering and index-true aggregation
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerInterfaceTest, InterfaceBatchRawDataTest001, TestSize.Level0)
{
    std::vector<PolicyInfo> policy;
    for (uint32_t index = 0; index < NON_PERSIST_POLICY_BATCH_SIZE + 1; ++index) {
        PolicyInfo info;
        info.path = "/data/log/" + std::to_string(index);
        info.mode = OperateMode::READ_MODE;
        policy.emplace_back(info);
    }
    PolicyVecRawData rawData;
    ASSERT_EQ(SANDBOX_MANAGER_OK, rawData.Marshalling(policy));

    std::vector<uint32_t> setResult;
    SetInfo setInfo;
    setInfo.userId = 0;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManagerInterface::GetInstance().SetPolicy(g_ifaceToken, rawData, 0, setResult, setInfo));
    ASSERT_EQ(policy.size(), setResult.size());
    for (const auto &item : setResult) {
        EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, item);
    }

    std::vector<bool> checkResult;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManagerInterface::GetInstance().CheckPolicy(g_ifaceToken, rawData, checkResult));
    ASSERT_EQ(policy.size(), checkResult.size());
    for (bool item : checkResult) {
        EXPECT_TRUE(item);
    }
}

/**
 * @tc.name: MatchPolicyMixedValidityRemap001
 * @tc.desc: Mixed batch: the invalid item carries the interface code, valid items carry
 *           PolicyInfoManager results at their original indexes (index remapping)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerInterfaceTest, MatchPolicyMixedValidityRemap001, TestSize.Level0)
{
    std::vector<PolicyInfo> policies = {
        {"/storage/Users/currentUser/Documents/iface_a.txt", OperateMode::READ_MODE},
        {"", OperateMode::READ_MODE},
        {"/storage/Users/currentUser/Documents/iface_c.txt", OperateMode::READ_MODE},
    };
    std::vector<uint32_t> result;
    int32_t ret = PolicyInfoManagerInterface::GetInstance().MatchPolicy(g_ifaceToken, policies, result);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
    ASSERT_EQ(3u, result.size());
    EXPECT_EQ(SandboxRetType::INVALID_PATH, result[1]);
    EXPECT_EQ(SandboxRetType::POLICY_HAS_NOT_BEEN_PERSISTED, result[0]);
    EXPECT_EQ(SandboxRetType::POLICY_HAS_NOT_BEEN_PERSISTED, result[2]);
}

/**
 * @tc.name: MatchPolicyAllInvalid001
 * @tc.desc: All-invalid batch returns OK with a full-size result carrying per-item codes
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerInterfaceTest, MatchPolicyAllInvalid001, TestSize.Level0)
{
    std::vector<PolicyInfo> policies = {
        {"", OperateMode::READ_MODE},
        {"/storage/Users/currentUser/Documents/iface_b.txt", 0},
    };
    std::vector<uint32_t> result;
    int32_t ret = PolicyInfoManagerInterface::GetInstance().MatchPolicy(g_ifaceToken, policies, result);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
    ASSERT_EQ(2u, result.size());
    EXPECT_EQ(SandboxRetType::INVALID_PATH, result[0]);
    EXPECT_EQ(SandboxRetType::INVALID_MODE, result[1]);
}

/**
 * @tc.name: MatchPolicyQueryModeKey001
 * @tc.desc: DENY_READ passes the interface compatible range check; the per-item
 *           answer depends on the downstream mode gate, and both outcomes are
 *           legitimate rejections (never a grant)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerInterfaceTest, MatchPolicyQueryModeKey001, TestSize.Level0)
{
    std::vector<PolicyInfo> policies = {
        {"/storage/Users/currentUser/Documents/iface_denykey.txt", OperateMode::DENY_READ_MODE},
    };
    std::vector<uint32_t> result;
    int32_t ret = PolicyInfoManagerInterface::GetInstance().MatchPolicy(g_ifaceToken, policies, result);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
    ASSERT_EQ(1u, result.size());
    // The interface compatible range check passes DENY_READ(32) through. Downstream:
    // - strict mode-gate code lines: PolicyInfoManager's [1, MAX_MODE) check marks
    //   the item INVALID_MODE before any query
    // - compatible mode-gate code lines: the item reaches the trie query and a
    //   never-set path answers POLICY_HAS_NOT_BEEN_PERSISTED
    // Both are per-item non-grant answers; OPERATE_SUCCESSFULLY would be a bug.
    EXPECT_TRUE(result[0] == SandboxRetType::INVALID_MODE ||
        result[0] == SandboxRetType::POLICY_HAS_NOT_BEEN_PERSISTED) << "result[0]=" << result[0];
}

/**
 * @tc.name: MatchPolicyMediaWholeCall001
 * @tc.desc: A media path with a media-illegal mode aborts the whole call inside
 *           PolicyInfoManager - NOT a per-item rejection at the interface
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerInterfaceTest, MatchPolicyMediaWholeCall001, TestSize.Level0)
{
    std::vector<PolicyInfo> policies = {
        {"/data/storage/el2/media/Photo/1/1.jpg", OperateMode::READ_MODE | OperateMode::CREATE_MODE},
    };
    std::vector<uint32_t> result;
    int32_t ret = PolicyInfoManagerInterface::GetInstance().MatchPolicy(g_ifaceToken, policies, result);
    EXPECT_NE(SANDBOX_MANAGER_OK, ret);
    EXPECT_TRUE(result.empty());
}

/**
 * @tc.name: SetPolicyBlockRuleShape001
 * @tc.desc: SELF_PATH block rules stay inside PolicyInfoManager and reject per item
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerInterfaceTest, SetPolicyBlockRuleShape001, TestSize.Level0)
{
    std::vector<PolicyInfo> policies = {
        {"/storage/Users/currentUser", OperateMode::READ_MODE},
    };
    policies[0].type = PolicyType::SELF_PATH;
    std::vector<uint32_t> result;
    SetInfo setInfo;
    setInfo.bundleName = "com.test";
    setInfo.userId = 0;
    int32_t ret = PolicyInfoManagerInterface::GetInstance().SetPolicy(
        g_ifaceToken, policies, 0, result, setInfo);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
    ASSERT_EQ(1u, result.size());
    EXPECT_EQ(SandboxRetType::INVALID_PATH, result[0]);
}

/**
 * @tc.name: UnSetPolicySingleInvalidPath001
 * @tc.desc: Single-item UnSetPolicy with an invalid path keeps the whole-call
 *           INVALID_PARAMTER rejection
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerInterfaceTest, UnSetPolicySingleInvalidPath001, TestSize.Level0)
{
    PolicyInfo policy;
    policy.path = "not/absolute";
    policy.mode = OperateMode::READ_MODE;
    int32_t ret = PolicyInfoManagerInterface::GetInstance().UnSetPolicy(g_ifaceToken, policy);
    EXPECT_EQ(INVALID_PARAMTER, ret);
}

/**
 * @tc.name: CheckPolicyInvalid001
 * @tc.desc: Invalid query items resolve to false; a granted policy checks true
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerInterfaceTest, CheckPolicyInvalid001, TestSize.Level0)
{
    // set a policy first so the kernel check has a deterministic answer
    std::vector<PolicyInfo> grant = {
        {"/data/storage/el2/base/files/iface_check.txt", OperateMode::READ_MODE},
    };
    std::vector<uint32_t> setResult;
    SetInfo setInfo;
    setInfo.userId = 0;
    int32_t ret = PolicyInfoManagerInterface::GetInstance().SetPolicy(g_ifaceToken, grant, 0, setResult, setInfo);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
    ASSERT_EQ(1u, setResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, setResult[0]);

    std::vector<PolicyInfo> policies = {
        {"/data/storage/el2/base/files/iface_check.txt", OperateMode::READ_MODE},
        {"/data/storage/el2/base/files/iface_check2.txt", 0},
    };
    std::vector<bool> result;
    ret = PolicyInfoManagerInterface::GetInstance().CheckPolicy(g_ifaceToken, policies, result);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
    ASSERT_EQ(2u, result.size());
    EXPECT_TRUE(result[0]);
    EXPECT_FALSE(result[1]);

    PolicyInfo unset = {"/data/storage/el2/base/files/iface_check.txt", OperateMode::READ_MODE};
    PolicyInfoManagerInterface::GetInstance().UnSetPolicy(g_ifaceToken, unset);
}

/**
 * @tc.name: MatchPolicyTrimBeforeMatch001
 * @tc.desc: Trailing slashes are stripped before PolicyInfoManager matching: a
 *           persisted path is matched through a multi-trailing-slash query
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerInterfaceTest, MatchPolicyTrimBeforeMatch001, TestSize.Level0)
{
    const std::string cleanPath = "/storage/Users/currentUser/appdata/el2/base/com.ifacetest/files/Data.txt";
    std::vector<PolicyInfo> policy = {{cleanPath, OperateMode::READ_MODE}};
    SetInfo setInfo;
    setInfo.userId = 0;
    std::vector<uint32_t> setResult;
    int32_t ret = PolicyInfoManagerInterface::GetInstance().SetPolicy(
        g_ifaceToken, policy, 1, setResult, setInfo);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
    ASSERT_EQ(1u, setResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, setResult[0]);

    std::vector<uint32_t> addResult;
    ret = PolicyInfoManagerInterface::GetInstance().AddPolicy(g_ifaceToken, policy, addResult);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
    ASSERT_EQ(1u, addResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, addResult[0]);

    // the trailing-slash query must match the stored clean path
    std::vector<PolicyInfo> query = {{cleanPath + "//", OperateMode::READ_MODE}};
    std::vector<uint32_t> matchResult;
    ret = PolicyInfoManagerInterface::GetInstance().MatchPolicy(g_ifaceToken, query, matchResult);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
    ASSERT_EQ(1u, matchResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, matchResult[0]);

    std::vector<uint32_t> removeResult;
    ret = PolicyInfoManagerInterface::GetInstance().RemovePolicy(g_ifaceToken, policy, removeResult);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
}
} // namespace SandboxManager
} // namespace AccessControl
} // namespace OHOS
