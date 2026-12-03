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
#include <ctime>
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
#include "persistent_preserve.h"
#include "sandbox_manager_rdb.h"
#undef private
#include "sandbox_manager_const.h"
#include "sandbox_manager_log.h"
#include "sandbox_manager_err_code.h"
#include <sys/mount.h>
#include "dec_test.h"
#include "token_setproc.h"
#include "sandbox_test_common.h"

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
Security::AccessToken::PermissionStateFull g_testState4 = {
    .permissionName = "ohos.permission.GET_BUNDLE_INFO_PRIVILEGED",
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
    .permStateList = {g_testState1, g_testState2, g_testState3, g_testState4}
};
};

class PolicyInfoManagerTest : public testing::Test  {
public:
    static void SetUpTestCase(void);
    static void TearDownTestCase(void);
    void SetUp();
    void TearDown();
    uint32_t selfTokenId_;
};

static constexpr OHOS::HiviewDFX::HiLogLabel LABEL = {
    LOG_CORE, ACCESSCONTROL_DOMAIN_SANDBOXMANAGER, "SandboxManagerRdbTest"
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

static int SetDeny(const std::string& path)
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

void PolicyInfoManagerTest::SetUpTestCase(void)
{
    // remove all in db
    GenericValues conditions;
    SandboxManagerRdb::GetInstance().Remove(SANDBOX_MANAGER_PERSISTED_POLICY, conditions);
}

void PolicyInfoManagerTest::TearDownTestCase(void)
{
    // remove all in db
    GenericValues conditions;
    SandboxManagerRdb::GetInstance().Remove(SANDBOX_MANAGER_PERSISTED_POLICY, conditions);
}

void PolicyInfoManagerTest::SetUp(void)
{
    selfTokenId_ = 0;
    PolicyInfoManager::GetInstance().Init();
    EXPECT_TRUE(MockTokenId("foundation"));
    Security::AccessToken::AccessTokenIDEx tokenIdEx = {0};
    tokenIdEx = Security::AccessToken::AccessTokenKit::AllocHapToken(g_testInfoParms, g_testPolicyPrams);
    EXPECT_NE(0, tokenIdEx.tokenIdExStruct.tokenID);
    g_mockToken = tokenIdEx.tokenIdExStruct.tokenID;
}

void PolicyInfoManagerTest::TearDown(void)
{
    if (PolicyInfoManager::GetInstance().macAdapter_.fd_ > 0) {
        FDSAN_CLOSE(PolicyInfoManager::GetInstance().macAdapter_.fd_);
        PolicyInfoManager::GetInstance().macAdapter_.fd_ = -1;
        PolicyInfoManager::GetInstance().macAdapter_.isMacSupport_ = false;
    }
    Security::AccessToken::AccessTokenKit::DeleteToken(g_mockToken);
}

void PrintDbRecords()
{
    GenericValues conditions;
    GenericValues symbols;
    std::vector<GenericValues> dbResult;
    EXPECT_EQ(0, SandboxManagerRdb::GetInstance().Find(SANDBOX_MANAGER_PERSISTED_POLICY,
        conditions, symbols, dbResult));
    for (size_t i = 0; i < dbResult.size(); i++) {
        int64_t tokenid;
        int64_t mode;
        int64_t depth;
        int64_t flag;
        std::string path;

        tokenid = dbResult[i].GetInt(PolicyFiledConst::FIELD_TOKENID);
        mode = dbResult[i].GetInt(PolicyFiledConst::FIELD_MODE);
        path = dbResult[i].GetString(PolicyFiledConst::FIELD_PATH);
        depth = dbResult[i].GetInt(PolicyFiledConst::FIELD_DEPTH);
        flag = dbResult[i].GetInt(PolicyFiledConst::FIELD_FLAG);

        SANDBOXMANAGER_LOG_INFO(LABEL,
            "tokenid:%{public}" PRIu64"-mode:%{public}" PRIu64
            "-depth:%{public}" PRId64"-path:%{public}s-flag:%{public}" PRId64,
            tokenid, mode, depth, path.c_str(), flag);
    }
}

/**
 * @tc.name: PolicyInfoManagerTest002
 * @tc.desc: Test AddPolicy - normal cases
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, PolicyInfoManagerTest002, TestSize.Level0)
{
    PolicyInfo info;
    uint64_t sizeLimit = 1;
    std::vector<PolicyInfo> policy;
    policy.emplace_back(info);

    info.path = "/data/log";
    info.mode = OperateMode::READ_MODE + OperateMode::WRITE_MODE;
    policy[0] = info;
    std::vector<uint32_t> setResult;
    SetInfo setInfo;
    setInfo.userId = 0;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().SetPolicy(selfTokenId_, policy, 1, setResult, setInfo));
    ASSERT_EQ(1, setResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, setResult[0]);

    std::vector<uint32_t> result11;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().AddPolicy(selfTokenId_, policy, result11));
    EXPECT_EQ(sizeLimit, result11.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, result11[0]);

    // add duplicate policy
    info.path = "/data/log/";
    info.mode = OperateMode::READ_MODE + OperateMode::WRITE_MODE;
    policy[0] = info;
    std::vector<uint32_t> result12;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().AddPolicy(selfTokenId_, policy, result12));
    EXPECT_EQ(sizeLimit, result12.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, result12[0]);

    // add duplicate policy with diff mode
    info.path = "/data/log";
    info.mode = OperateMode::READ_MODE;
    policy[0] = info;
    std::vector<uint32_t> result13;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().AddPolicy(selfTokenId_, policy, result13));
    EXPECT_EQ(sizeLimit, result13.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, result13[0]);
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY,
        PolicyInfoManager::GetInstance().UnSetAllPolicyByToken(selfTokenId_));

    PrintDbRecords();
    // db should have result9, result10, result11, result13
}

/**
 * @tc.name: PolicyInfoManagerTest003
 * @tc.desc: Test AddPolicy - block list path cases
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, PolicyInfoManagerTest003, TestSize.Level0)
{
    PolicyInfo info;
    std::vector<PolicyInfo> policy;
    policy.emplace_back(info);

    info.path = "/storage/Users/currentUser/appdata";
    info.mode = OperateMode::READ_MODE + OperateMode::WRITE_MODE;
    policy[0] = info;
    std::vector<uint32_t> setResult;
    SetInfo setInfo;
    setInfo.userId = 0;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().SetPolicy(selfTokenId_, policy, 1, setResult, setInfo));
    ASSERT_EQ(1, setResult.size());
    EXPECT_EQ(SandboxRetType::INVALID_PATH, setResult[0]);

    info.path = "/storage/Users/currentUser/appdata/el1";
    info.mode = OperateMode::READ_MODE + OperateMode::WRITE_MODE;
    policy[0] = info;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().SetPolicy(selfTokenId_, policy, 1, setResult, setInfo));
    ASSERT_EQ(1, setResult.size());
    EXPECT_EQ(SandboxRetType::INVALID_PATH, setResult[0]);

    info.path = "/storage/Users/currentUser/appdata/el1/a";
    info.mode = OperateMode::READ_MODE + OperateMode::WRITE_MODE;
    policy[0] = info;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().SetPolicy(selfTokenId_, policy, 1, setResult, setInfo));
    ASSERT_EQ(1, setResult.size());
    EXPECT_EQ(SandboxRetType::INVALID_PATH, setResult[0]);

    info.path = "/storage/Users/currentUser/appdata/el1/a/b";
    info.mode = OperateMode::READ_MODE + OperateMode::WRITE_MODE;
    policy[0] = info;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().SetPolicy(selfTokenId_, policy, 1, setResult, setInfo));
    ASSERT_EQ(1, setResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, setResult[0]);
}

/**
 * @tc.name: PolicyInfoManagerTest004
 * @tc.desc: Test AddPolicy - block list path traversal
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, PolicyInfoManagerTest004, TestSize.Level0)
{
    PolicyInfo info;
    std::vector<PolicyInfo> policy;
    policy.emplace_back(info);

    info.mode = OperateMode::READ_MODE + OperateMode::WRITE_MODE;
    policy[0] = info;
    std::vector<uint32_t> setResult;
    SetInfo setInfo;
    setInfo.userId = 0;

    info.path = "/storage";
    policy[0] = info;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().SetPolicy(selfTokenId_, policy, 1, setResult, setInfo));
    EXPECT_EQ(SandboxRetType::INVALID_PATH, setResult[0]);

    info.path = "/storage/a";
    policy[0] = info;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().SetPolicy(selfTokenId_, policy, 1, setResult, setInfo));
    EXPECT_EQ(SandboxRetType::INVALID_PATH, setResult[0]);

    info.path = "/storage/a/b";
    policy[0] = info;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().SetPolicy(selfTokenId_, policy, 1, setResult, setInfo));
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, setResult[0]);

    info.path = "/storage/Users/a";
    policy[0] = info;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().SetPolicy(selfTokenId_, policy, 1, setResult, setInfo));
    EXPECT_EQ(SandboxRetType::INVALID_PATH, setResult[0]);

    /* Setting policy for /storage/Users/currentUser is not allowed on phones. */
    info.path = "/storage/Users/currentUser/a";
    policy[0] = info;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().SetPolicy(selfTokenId_, policy, 1, setResult, setInfo));
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, setResult[0]);

    info.path = "/storage/Users/currentUser/appdata";
    policy[0] = info;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().SetPolicy(selfTokenId_, policy, 1, setResult, setInfo));
    EXPECT_EQ(SandboxRetType::INVALID_PATH, setResult[0]);
}

/**
 * @tc.name: PolicyInfoManagerTest005
 * @tc.desc: Test MatchPolicy - normal
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, PolicyInfoManagerTest005, TestSize.Level0)
{
    PolicyInfo info;
    uint64_t sizeLimit = 1;
    std::vector<PolicyInfo> policy;
    policy.emplace_back(info);

    info.path = "/data/log";
    info.mode = OperateMode::READ_MODE + OperateMode::WRITE_MODE;
    policy[0] = info;
    std::vector<uint32_t> result11;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().MatchPolicy(selfTokenId_, policy, result11));
    EXPECT_EQ(sizeLimit, result11.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, result11[0]);

    info.path = "/data/log/";
    info.mode = OperateMode::READ_MODE;
    policy[0] = info;
    std::vector<uint32_t> result12;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().MatchPolicy(selfTokenId_, policy, result12));
    EXPECT_EQ(sizeLimit, result12.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, result12[0]);

    info.path = "/data/log";
    info.mode = OperateMode::WRITE_MODE;
    policy[0] = info;
    std::vector<uint32_t> result13;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().MatchPolicy(selfTokenId_, policy, result13));
    EXPECT_EQ(sizeLimit, result13.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, result13[0]);

    info.path = "/data/log/hilog";
    info.mode = OperateMode::READ_MODE;
    policy[0] = info;
    std::vector<uint32_t> result14;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().MatchPolicy(selfTokenId_, policy, result14));
    EXPECT_EQ(sizeLimit, result14.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, result14[0]);
}

/**
 * @tc.name: PolicyInfoManagerTest006
 * @tc.desc: Test RemoveBundlePolicy
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, PolicyInfoManagerTest006, TestSize.Level0)
{
    EXPECT_EQ(true, PolicyInfoManager::GetInstance().RemoveBundlePolicy(selfTokenId_));

    PolicyInfo info = {
        .path = "/data/log",
        .mode = OperateMode::READ_MODE + OperateMode::WRITE_MODE,
    };
    std::vector<PolicyInfo> policy;
    policy.emplace_back(info);
    std::vector<uint32_t> result;
    uint64_t sizeLimit = 1;

    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().MatchPolicy(selfTokenId_, policy, result));
    EXPECT_EQ(sizeLimit, result.size());
    EXPECT_EQ(SandboxRetType::POLICY_HAS_NOT_BEEN_PERSISTED, result[0]);
}

/**
 * @tc.name: PolicyInfoManagerTest007
 * @tc.desc: Test RemoveBundlePolicy
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, PolicyInfoManagerTest007, TestSize.Level0)
{
    PolicyInfo searchPolicy {
        .path = "/test/",
        .mode = 0b01,
    };
    PolicyInfo referPolicy {
        .path = "/testa/testb",
        .mode = 0b01,
    };
    int64_t searchDepth = PolicyInfoManager::GetInstance().GetDepth(searchPolicy.path);
    int64_t referDepth = PolicyInfoManager::GetInstance().GetDepth(referPolicy.path);
    ASSERT_TRUE(searchDepth < referDepth);

    EXPECT_FALSE(PolicyInfoManager::GetInstance().IsPolicyMatch(
        searchPolicy, searchDepth, referPolicy, referDepth));
}

/**
 * @tc.name: PolicyInfoManagerTest008
 * @tc.desc: Test CheckPathIsBlocked
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, PolicyInfoManagerTest008, TestSize.Level0)
{
    std::string path1 = "/storage/Users/currentUser/appdata";
    std::string path2 = "/storage/Users/currentUser/appdata/el1";
    std::string path3 = "/storage/Users/currentUser/appdata/el6";
    std::string path4 = "/storage/Users/currentUser/appdata/test";
    std::string path5 = "/storage/Users/currentUser/appdata/el1/base";
    std::string path6 = "/storage/Users/currentUser/appdata/el6/test";
    std::string path7 = "/storage/Users/currentUser/appdata/el1/base/test";
    std::string path8 = "/storage/Users/currentUser/appdata/";

    PolicyInfo policy;
    int32_t userId = 100;
    policy.path = path1;
    EXPECT_EQ(SandboxRetType::INVALID_PATH, PolicyInfoManager::GetInstance().CheckPathIsBlocked(userId, policy));
    policy.path = path2;
    EXPECT_EQ(SandboxRetType::INVALID_PATH, PolicyInfoManager::GetInstance().CheckPathIsBlocked(userId, policy));
    policy.path = path3;
    EXPECT_EQ(SandboxRetType::INVALID_PATH, PolicyInfoManager::GetInstance().CheckPathIsBlocked(userId, policy));
    policy.path = path4;
    EXPECT_EQ(SandboxRetType::INVALID_PATH, PolicyInfoManager::GetInstance().CheckPathIsBlocked(userId, policy));
    policy.path = path5;
    EXPECT_EQ(SandboxRetType::INVALID_PATH, PolicyInfoManager::GetInstance().CheckPathIsBlocked(userId, policy));
    policy.path = path6;
    EXPECT_EQ(SandboxRetType::INVALID_PATH, PolicyInfoManager::GetInstance().CheckPathIsBlocked(userId, policy));
    policy.path = path7;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().CheckPathIsBlocked(userId, policy));
    policy.path = path8;
    EXPECT_EQ(SandboxRetType::INVALID_PATH, PolicyInfoManager::GetInstance().CheckPathIsBlocked(userId, policy));
}

/**
 * @tc.name: PolicyInfoManagerTest009
 * @tc.desc: Test CheckPathIsBlocked
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, PolicyInfoManagerTest009, TestSize.Level0)
{
    std::string path1 = "/storage/Users/currentUser/appdata";
    std::string path2 = "/storage/Users/currentUser/appdata/el1/base/com.test";
    std::string path3 = "/storage/Users/currentUser/appdata/el1/base/com.test";
    std::string path4 = "/storage/Users/currentUser/appdata/el1/base/com.test";
    std::string path5 = "/storage/Users/currentUser/appdata/el1/base/com.test";
    std::string path6 = "/storage/Users/currentUser/appdata/el1/base/com.test";
    std::string path7 = "/storage/Users/currentUser/appdata/el1/base/com.test";
    std::string path8 = "/storage/Users/currentUser/appdata/el1/base/com.test/a";

    PolicyInfo policy;
    int32_t userId = 100;
    policy.path = path1;
    policy.type = PolicyType::SELF_PATH;
    EXPECT_EQ(SandboxRetType::INVALID_PATH,
        PolicyInfoManager::GetInstance().CheckPathIsBlocked(userId, policy));
    policy.path = path2;
    policy.type = PolicyType::SELF_PATH;
    EXPECT_EQ(SandboxRetType::INVALID_PATH,
        PolicyInfoManager::GetInstance().CheckPathIsBlocked(userId, policy));
    policy.path = path3;
    policy.type = PolicyType::UNKNOWN;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().CheckPathIsBlocked(userId, policy, "com.test"));
    policy.path = path4;
    policy.type = PolicyType::UNKNOWN;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().CheckPathIsBlocked(userId, policy, ""));
    policy.path = path5;
    policy.type = PolicyType::SELF_PATH;
    EXPECT_EQ(SandboxRetType::INVALID_PATH,
        PolicyInfoManager::GetInstance().CheckPathIsBlocked(userId, policy, "com.testt"));
    policy.path = path6;
    policy.type = PolicyType::SELF_PATH;
    EXPECT_EQ(SandboxRetType::INVALID_PATH,
        PolicyInfoManager::GetInstance().CheckPathIsBlocked(userId, policy, ""));
    policy.path = path7;
    policy.type = PolicyType::SELF_PATH;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().CheckPathIsBlocked(userId, policy, "com.test"));
    policy.path = path8;
    policy.type = PolicyType::SELF_PATH;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().CheckPathIsBlocked(userId, policy, "com.test"));
}

/**
 * @tc.name: PolicyInfoManagerTest011
 * @tc.desc: Test CheckPolicyValidity
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, PolicyInfoManagerTest011, TestSize.Level0)
{
    PolicyInfo err1 {
        .path = "",
        .mode = 0b10,
    };
    PolicyInfo err2 {
        .path = std::string(POLICY_PATH_LIMIT + 1, '0'),
        .mode = 0b11,
    };
    PolicyInfo err3 {
        .path = "test",
        .mode = OperateMode::MAX_DENY_MODE,
    };
    PolicyInfo err4 {
        .path = "test",
        .mode = 0b00,
    };
    EXPECT_EQ(SandboxRetType::INVALID_PATH,
        PolicyInfoManager::GetInstance().CheckPolicyValidity(err1, SetPolicyType::NORMAL_POLICY));
    EXPECT_EQ(SandboxRetType::INVALID_PATH,
        PolicyInfoManager::GetInstance().CheckPolicyValidity(err2, SetPolicyType::NORMAL_POLICY));
    EXPECT_EQ(SandboxRetType::INVALID_MODE,
        PolicyInfoManager::GetInstance().CheckPolicyValidity(err3, SetPolicyType::NORMAL_POLICY));
    EXPECT_EQ(SandboxRetType::INVALID_MODE,
        PolicyInfoManager::GetInstance().CheckPolicyValidity(err4, SetPolicyType::NORMAL_POLICY));

    // NORMAL_POLICY upper bound: MAX_MODE (= DENY_READ_MODE) rejected
    PolicyInfo errNormal {
        .path = "/data/test",
        .mode = OperateMode::MAX_MODE,
    };
    EXPECT_EQ(SandboxRetType::INVALID_MODE,
        PolicyInfoManager::GetInstance().CheckPolicyValidity(errNormal, SetPolicyType::NORMAL_POLICY));
    // NORMAL_POLICY valid: RENAME_MODE (highest normal bit)
    PolicyInfo okNormal {
        .path = "/data/test",
        .mode = OperateMode::RENAME_MODE,
    };
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().CheckPolicyValidity(okNormal, SetPolicyType::NORMAL_POLICY));

    // DENY_POLICY lower bound: MAX_MODE (= DENY_READ_MODE) accepted
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().CheckPolicyValidity(errNormal, SetPolicyType::DENY_POLICY));
    // DENY_POLICY upper bound: MAX_DENY_MODE rejected
    EXPECT_EQ(SandboxRetType::INVALID_MODE,
        PolicyInfoManager::GetInstance().CheckPolicyValidity(err3, SetPolicyType::DENY_POLICY));
    // DENY_POLICY rejects normal mode
    EXPECT_EQ(SandboxRetType::INVALID_MODE,
        PolicyInfoManager::GetInstance().CheckPolicyValidity(okNormal, SetPolicyType::DENY_POLICY));
    // DENY_POLICY valid: DENY_SET_ALL_MODE (highest deny bit)
    PolicyInfo okDeny {
        .path = "/data/test",
        .mode = OperateMode::DENY_SET_ALL_MODE,
    };
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().CheckPolicyValidity(okDeny, SetPolicyType::DENY_POLICY));
}

/**
 * @tc.name: PolicyInfoManagerTest014
 * @tc.desc: Test single mode
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, PolicyInfoManagerTest014, TestSize.Level0)
{
    std::vector<std::pair<OperateMode, SandboxRetType>> tests = {
        {OperateMode::READ_MODE, SandboxRetType::OPERATE_SUCCESSFULLY},
        {OperateMode::WRITE_MODE, SandboxRetType::OPERATE_SUCCESSFULLY},
        {OperateMode::RENAME_MODE, SandboxRetType::OPERATE_SUCCESSFULLY},
        {OperateMode::DELETE_MODE, SandboxRetType::OPERATE_SUCCESSFULLY},
    };

    for (const auto &[mode, expectRet] : tests) {
        PolicyInfo info {
            .path = "/data/test/single_mode",
            .mode = mode
        };

        std::vector<PolicyInfo> policy;
        policy.emplace_back(info);
        std::vector<uint32_t> setResult;
        SetInfo setInfo;
        setInfo.userId = 0;
        EXPECT_EQ(SANDBOX_MANAGER_OK,
                  PolicyInfoManager::GetInstance().SetPolicy(selfTokenId_, policy, 1, setResult, setInfo));
        ASSERT_EQ(1, setResult.size());
        EXPECT_EQ(expectRet, setResult[0]);

        std::vector<uint32_t> addResult;
        EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().AddPolicy(selfTokenId_, policy, addResult));
        ASSERT_EQ(1, addResult.size());
        EXPECT_EQ(expectRet, addResult[0]);

        std::vector<uint32_t> matchResult;
        EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().MatchPolicy(selfTokenId_, policy, matchResult));
        ASSERT_EQ(1, matchResult.size());
        EXPECT_EQ(expectRet, matchResult[0]);

        PolicyInfoManager::GetInstance().UnSetAllPolicyByToken(selfTokenId_);
    }
}

/**
 * @tc.name: PolicyInfoManagerTest015
 * @tc.desc: Test combined mode and subset matching
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, PolicyInfoManagerTest015, TestSize.Level0)
{
    PolicyInfo baseInfo {
        .path = "/data/test/single_mode",
        .mode = OperateMode::READ_MODE | OperateMode::WRITE_MODE
    };

    std::vector<PolicyInfo> basePolicy;
    basePolicy.emplace_back(baseInfo);
    std::vector<uint32_t> setResult;
    SetInfo setInfo;
    setInfo.userId = 0;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
              PolicyInfoManager::GetInstance().SetPolicy(selfTokenId_, basePolicy, 1, setResult, setInfo));
    ASSERT_EQ(1, setResult.size());
    EXPECT_EQ(SANDBOX_MANAGER_OK, setResult[0]);

    std::vector<uint32_t> addResult;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().AddPolicy(selfTokenId_, basePolicy, addResult));
    ASSERT_EQ(1, addResult.size());
    EXPECT_EQ(SANDBOX_MANAGER_OK, addResult[0]);

    PolicyInfo info {
        .path = "/data/test/single_mode",
        .mode = OperateMode::READ_MODE | OperateMode::CREATE_MODE
    };

    std::vector<PolicyInfo> policy;
    policy.emplace_back(info);
    std::vector<uint32_t> matchResult;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().MatchPolicy(selfTokenId_, policy, matchResult));
    ASSERT_EQ(1, matchResult.size());
    EXPECT_EQ(SandboxRetType::POLICY_HAS_NOT_BEEN_PERSISTED, matchResult[0]);

    PolicyInfoManager::GetInstance().UnSetAllPolicyByToken(selfTokenId_);
}

/**
 * @tc.name: PolicyInfoManagerTest016
 * @tc.desc: Test invalid mode
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, PolicyInfoManagerTest016, TestSize.Level0) {
    std::vector<OperateMode> invalidModes = {
        static_cast<OperateMode>(0),
        static_cast<OperateMode>(MAX_DENY_MODE),
        static_cast<OperateMode>(~0ULL),
        static_cast<OperateMode>(OperateMode::READ_MODE | (1 << 20)),
    };

    for (const auto& mode : invalidModes) {
        PolicyInfo info {
            .path = "/data/test/invalid_mode",
            .mode = mode
        };

        std::vector<PolicyInfo> policy;
        policy.emplace_back(info);
        std::vector<uint32_t> setResult;
        std::vector<uint32_t> addResult;
        SetInfo setInfo;
        setInfo.userId = 0;

        EXPECT_EQ(SANDBOX_MANAGER_OK,
                  PolicyInfoManager::GetInstance().SetPolicy(selfTokenId_, policy, 1, setResult, setInfo));
        ASSERT_EQ(1, setResult.size());
        EXPECT_EQ(SandboxRetType::INVALID_MODE, setResult[0]);

        EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().AddPolicy(selfTokenId_, policy, addResult));
        ASSERT_EQ(1, addResult.size());
        EXPECT_EQ(SandboxRetType::INVALID_MODE, addResult[0]);
    }
}

/**
 * @tc.name: PolicyInfoManagerTest017
 * @tc.desc: Test batch add policies and repeated mode
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, PolicyInfoManagerTest017, TestSize.Level0)
{
    PolicyInfo info1 {
        .path = "/data/test",
        .mode = OperateMode::READ_MODE
    };

    PolicyInfo info2 {
        .path = "/data/test",
        .mode = OperateMode::WRITE_MODE
    };

    PolicyInfo info3 {
        .path = "/storage/Users/currentUser/appdata/a/b",
        .mode = OperateMode::READ_MODE
    };

    std::vector<PolicyInfo> policy;
    policy.emplace_back(info1);
    policy.emplace_back(info2);
    policy.emplace_back(info3);
    std::vector<uint32_t> setResult;
    std::vector<uint32_t> addResult;
    SetInfo setInfo;
    setInfo.userId = 0;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().SetPolicy(selfTokenId_, policy, 1, setResult, setInfo));
    ASSERT_EQ(3, setResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, setResult[0]);
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, setResult[1]);
    EXPECT_EQ(SandboxRetType::INVALID_PATH, setResult[2]);

    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().AddPolicy(selfTokenId_, policy, addResult));
    ASSERT_EQ(3, addResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, addResult[0]);
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, addResult[1]);
    EXPECT_EQ(SandboxRetType::FORBIDDEN_TO_BE_PERSISTED, addResult[2]);

    PolicyInfo infoRW = {
        .path = "/data/test",
        .mode = OperateMode::WRITE_MODE | OperateMode::READ_MODE
    };
    std::vector<PolicyInfo> policyRW;
    policyRW.emplace_back(infoRW);

    std::vector<uint32_t> matchRes1;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().MatchPolicy(selfTokenId_, policyRW, matchRes1));
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, matchRes1[0]);

    PolicyInfoManager::GetInstance().UnSetAllPolicyByToken(selfTokenId_);
}

/**
 * @tc.name: PolicyInfoManagerTest018
 * @tc.desc: Test add r and w and del mode
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, PolicyInfoManagerTest018, TestSize.Level0)
{
    PolicyInfo infoR {
        .path = "/data/log",
        .mode = OperateMode::READ_MODE
    };

    PolicyInfo infoW {
        .path = "/data/log",
        .mode = OperateMode::WRITE_MODE
    };

    std::vector<PolicyInfo> policy;
    policy.emplace_back(infoR);
    policy.emplace_back(infoW);

    std::vector<uint32_t> setResult;
    std::vector<uint32_t> addResult;
    SetInfo setInfo;
    setInfo.userId = 0;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().SetPolicy(selfTokenId_, policy, 1, setResult, setInfo));
    ASSERT_EQ(2, setResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, setResult[0]);
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, setResult[1]);

    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().AddPolicy(selfTokenId_, policy, addResult));
    ASSERT_EQ(2, addResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, addResult[0]);
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, addResult[1]);

    std::vector<PolicyInfo> policyR;
    policyR.emplace_back(infoR);
    std::vector<PolicyInfo> policyW;
    policyW.emplace_back(infoW);

    std::vector<uint32_t> u32Res;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().RemovePolicy(selfTokenId_, policyR, u32Res));
    ASSERT_EQ(1, u32Res.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, u32Res[0]);

    std::vector<uint32_t> matchRes1;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().MatchPolicy(selfTokenId_, policyW, matchRes1));
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, matchRes1[0]);

    PolicyInfoManager::GetInstance().UnSetAllPolicyByToken(selfTokenId_);
}

/**
 * @tc.name: PolicyInfoManagerTest019
 * @tc.desc: Test add rw and del mode
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, PolicyInfoManagerTest019, TestSize.Level0)
{
    PolicyInfo infoR {
        .path = "/data/Test019",
        .mode = OperateMode::READ_MODE
    };

    PolicyInfo infoW {
        .path = "/data/Test019",
        .mode = OperateMode::WRITE_MODE
    };

    std::vector<PolicyInfo> policy;
    policy.emplace_back(infoR);
    policy.emplace_back(infoW);

    std::vector<uint32_t> setResult;
    std::vector<uint32_t> addResult;
    SetInfo setInfo;
    setInfo.userId = 0;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().SetPolicy(selfTokenId_, policy, 1, setResult, setInfo));
    ASSERT_EQ(2, setResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, setResult[0]);
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, setResult[1]);

    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().AddPolicy(selfTokenId_, policy, addResult));
    ASSERT_EQ(2, addResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, addResult[0]);
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, addResult[1]);

    std::vector<PolicyInfo> policyWR;
    policyWR.emplace_back(infoR);
    policyWR.emplace_back(infoW);

    std::vector<uint32_t> u32Res;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().RemovePolicy(selfTokenId_, policyWR, u32Res));
    ASSERT_EQ(2, u32Res.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, u32Res[0]);

    std::vector<PolicyInfo> policyW;
    policyW.emplace_back(infoW);
    std::vector<uint32_t> matchRes1;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().MatchPolicy(selfTokenId_, policyW, matchRes1));
    EXPECT_EQ(SandboxRetType::POLICY_HAS_NOT_BEEN_PERSISTED, matchRes1[0]);

    PolicyInfoManager::GetInstance().UnSetAllPolicyByToken(selfTokenId_);
}

/**
 * @tc.name: PolicyInfoManagerTest020
 * @tc.desc: Test add rw and del mode
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, PolicyInfoManagerTest020, TestSize.Level0)
{
    PolicyInfo infoR {
        .path = "/data/Test020",
        .mode = OperateMode::READ_MODE
    };

    PolicyInfo infoW {
        .path = "/data/Test020",
        .mode = OperateMode::WRITE_MODE
    };

    std::vector<PolicyInfo> policy;
    policy.emplace_back(infoR);
    policy.emplace_back(infoW);

    std::vector<uint32_t> setResult;
    std::vector<uint32_t> addResult;
    SetInfo setInfo;
    setInfo.userId = 0;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().SetPolicy(selfTokenId_, policy, 1, setResult, setInfo));
    ASSERT_EQ(2, setResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, setResult[0]);
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, setResult[1]);

    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().AddPolicy(selfTokenId_, policy, addResult));
    ASSERT_EQ(2, addResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, addResult[0]);
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, addResult[1]);

    std::vector<PolicyInfo> policyWR;
    policyWR.emplace_back(infoR);
    policyWR.emplace_back(infoW);

    std::vector<uint32_t> u32Res;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().RemovePolicy(selfTokenId_, policyWR, u32Res));
    ASSERT_EQ(2, u32Res.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, u32Res[0]);

    std::vector<PolicyInfo> policyR;
    policyR.emplace_back(infoW);
    std::vector<uint32_t> matchRes1;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().MatchPolicy(selfTokenId_, policyR, matchRes1));
    EXPECT_EQ(SandboxRetType::POLICY_HAS_NOT_BEEN_PERSISTED, matchRes1[0]);

    PolicyInfoManager::GetInstance().UnSetAllPolicyByToken(selfTokenId_);
}

/**
 * @tc.name: PolicyInfoManagerTest021
 * @tc.desc: Test add rw and del mode
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, PolicyInfoManagerTest021, TestSize.Level0)
{
    PolicyInfo infoR {
        .path = "/data/Test021",
        .mode = OperateMode::READ_MODE
    };

    PolicyInfo infoW {
        .path = "/data/Test021",
        .mode = OperateMode::WRITE_MODE
    };

    PolicyInfo infoWR {
        .path = "/data/Test021",
        .mode = OperateMode::WRITE_MODE | READ_MODE
    };

    std::vector<PolicyInfo> policy;
    policy.emplace_back(infoWR);

    std::vector<uint32_t> setResult;
    std::vector<uint32_t> addResult;
    SetInfo setInfo;
    setInfo.userId = 0;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().SetPolicy(selfTokenId_, policy, 1, setResult, setInfo));
    ASSERT_EQ(1, setResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, setResult[0]);

    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().AddPolicy(selfTokenId_, policy, addResult));
    ASSERT_EQ(1, addResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, addResult[0]);

    std::vector<PolicyInfo> policyR;
    policyR.emplace_back(infoR);
    std::vector<PolicyInfo> policyW;
    policyW.emplace_back(infoW);

    std::vector<uint32_t> u32Res;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().RemovePolicy(selfTokenId_, policyW, u32Res));
    ASSERT_EQ(1, u32Res.size());
    EXPECT_EQ(SandboxRetType::POLICY_HAS_NOT_BEEN_PERSISTED, u32Res[0]);

    std::vector<uint32_t> matchRes1;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().MatchPolicy(selfTokenId_, policyR, matchRes1));
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, matchRes1[0]);

    PolicyInfoManager::GetInstance().UnSetAllPolicyByToken(selfTokenId_);
}

/**
 * @tc.name: PolicyInfoManagerTest022
 * @tc.desc: Test add rw and del mode
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, PolicyInfoManagerTest022, TestSize.Level0)
{
    PolicyInfo infoR {
        .path = "/data/Test022",
        .mode = OperateMode::READ_MODE
    };

    PolicyInfo infoW {
        .path = "/data/Test022",
        .mode = OperateMode::WRITE_MODE
    };

    PolicyInfo infoWR {
        .path = "/data/Test022",
        .mode = OperateMode::WRITE_MODE | READ_MODE
    };

    std::vector<PolicyInfo> policy;
    policy.emplace_back(infoWR);

    std::vector<uint32_t> setResult;
    std::vector<uint32_t> addResult;
    SetInfo setInfo;
    setInfo.userId = 0;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().SetPolicy(selfTokenId_, policy, 1, setResult, setInfo));
    ASSERT_EQ(1, setResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, setResult[0]);

    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().AddPolicy(selfTokenId_, policy, addResult));
    ASSERT_EQ(1, addResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, addResult[0]);

    std::vector<PolicyInfo> policyW;
    policyW.emplace_back(infoW);
    std::vector<PolicyInfo> policyWR;
    policyWR.emplace_back(infoWR);

    std::vector<uint32_t> u32Res;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().RemovePolicy(selfTokenId_, policyW, u32Res));
    ASSERT_EQ(1, u32Res.size());
    EXPECT_EQ(SandboxRetType::POLICY_HAS_NOT_BEEN_PERSISTED, u32Res[0]);

    std::vector<uint32_t> matchRes1;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().MatchPolicy(selfTokenId_, policyWR, matchRes1));
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, matchRes1[0]);

    PolicyInfoManager::GetInstance().UnSetAllPolicyByToken(selfTokenId_);
}

/**
 * @tc.name: PolicyInfoManagerTest023
 * @tc.desc: Test add rw and del mode
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, PolicyInfoManagerTest023, TestSize.Level0)
{
    PolicyInfo infoR {
        .path = "/data/log",
        .mode = OperateMode::READ_MODE
    };

    PolicyInfo infoW {
        .path = "/data/log",
        .mode = OperateMode::WRITE_MODE
    };

    PolicyInfo infoWR {
        .path = "/data/log",
        .mode = OperateMode::WRITE_MODE | READ_MODE
    };

    std::vector<PolicyInfo> policy;
    policy.emplace_back(infoW);
    policy.emplace_back(infoWR);

    std::vector<uint32_t> setResult;
    std::vector<uint32_t> addResult;
    SetInfo setInfo;
    setInfo.userId = 0;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().SetPolicy(selfTokenId_, policy, 1, setResult, setInfo));
    ASSERT_EQ(2, setResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, setResult[0]);
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, setResult[1]);

    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().AddPolicy(selfTokenId_, policy, addResult));
    ASSERT_EQ(2, addResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, addResult[0]);
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, addResult[1]);

    std::vector<PolicyInfo> policyW;
    policyW.emplace_back(infoW);
    std::vector<PolicyInfo> policyWR;
    policyWR.emplace_back(infoWR);

    std::vector<uint32_t> u32Res;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().RemovePolicy(selfTokenId_, policyW, u32Res));
    ASSERT_EQ(1, u32Res.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, u32Res[0]);

    std::vector<uint32_t> matchRes1;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().MatchPolicy(selfTokenId_, policyWR, matchRes1));
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, matchRes1[0]);

    PolicyInfoManager::GetInstance().UnSetAllPolicyByToken(selfTokenId_);
}

/**
 * @tc.name: QuerySandboxPolicyTest001
 * @tc.desc: Test AddPolicy with unset flag
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, QuerySandboxPolicyTest001, TestSize.Level0)
{
    SetDeny("/data/testquery");
    PolicyInfo info;
    uint64_t sizeLimit = 1;
    std::vector<PolicyInfo> policy;
    policy.emplace_back(info);

    info.path = "/data/testquery";
    info.mode = OperateMode::READ_MODE + OperateMode::WRITE_MODE;
    policy[0] = info;
    std::vector<uint32_t> setResult;
    SetInfo setInfo;
    setInfo.userId = 0;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().SetPolicy(g_mockToken, policy, 0, setResult, setInfo));
    ASSERT_EQ(1, setResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, setResult[0]);

    std::vector<uint32_t> result11;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().AddPolicy(g_mockToken, policy, result11));
    EXPECT_EQ(sizeLimit, result11.size());
    EXPECT_EQ(SandboxRetType::FORBIDDEN_TO_BE_PERSISTED, result11[0]);
}

/**
 * @tc.name: QuerySandboxPolicyTest002
 * @tc.desc: Test AddPolicy with unset flag
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, QuerySandboxPolicyTest002, TestSize.Level0)
{
    SetDeny("/data/testquery");
    PolicyInfo info;
    uint64_t sizeLimit = 1;
    std::vector<PolicyInfo> policy;
    policy.emplace_back(info);

    info.path = "/data/testquery";
    info.mode = OperateMode::READ_MODE + OperateMode::WRITE_MODE;
    policy[0] = info;

    std::vector<uint32_t> result11;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().AddPolicy(g_mockToken, policy, result11));
    EXPECT_EQ(sizeLimit, result11.size());
    EXPECT_EQ(SandboxRetType::FORBIDDEN_TO_BE_PERSISTED, result11[0]);
}

#ifdef DEC_SUPPORT_QUERY_WITH_ERROR_CODE
/**
 * @tc.name: QuerySandboxPolicyTest003
 * @tc.desc: Test AddPolicy with unset flag
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, QuerySandboxPolicyTest003, TestSize.Level0)
{
    PolicyInfo info;
    uint64_t sizeLimit = 1;
    std::vector<PolicyInfo> policy;
    policy.emplace_back(info);

    info.path = "/storage/Users/currentUser/Download";
    info.mode = OperateMode::READ_MODE + OperateMode::WRITE_MODE;
    policy[0] = info;

    std::vector<uint32_t> u32Res;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().UnSetPolicy(g_mockToken, info));

    std::vector<uint32_t> setResult;
    SetInfo setInfo;
    setInfo.userId = 0;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().SetPolicy(g_mockToken, policy, 0, setResult, setInfo));
    ASSERT_EQ(1, setResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, setResult[0]);

    std::vector<uint32_t> result11;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().AddPolicy(g_mockToken, policy, result11));
    EXPECT_EQ(sizeLimit, result11.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, result11[0]);

    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().RemovePolicy(g_mockToken, policy, u32Res));
    ASSERT_EQ(1, u32Res.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, u32Res[0]);
}
#endif

#ifdef DEC_SUPPORT_QUERY_WITH_ERROR_CODE
/**
 * @tc.name: QuerySandboxPolicyTest004
 * @tc.desc: Test AddPolicy with unset flag
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, QuerySandboxPolicyTest004, TestSize.Level0)
{
    PolicyInfo info;
    uint64_t sizeLimit = 1;
    std::vector<PolicyInfo> policy;
    policy.emplace_back(info);

    info.path = "/storage/Users/currentUser/Desktop/child";
    info.mode = OperateMode::READ_MODE + OperateMode::WRITE_MODE;
    policy[0] = info;
    std::vector<uint32_t> setResult;
    SetInfo setInfo;
    setInfo.userId = 0;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().SetPolicy(g_mockToken, policy, 0, setResult, setInfo));
    ASSERT_EQ(1, setResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, setResult[0]);

    std::vector<uint32_t> result11;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().AddPolicy(g_mockToken, policy, result11));
    EXPECT_EQ(sizeLimit, result11.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, result11[0]);

    std::vector<uint32_t> u32Res;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().RemovePolicy(g_mockToken, policy, u32Res));
    ASSERT_EQ(1, u32Res.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, u32Res[0]);
}
#endif

/**
 * @tc.name: QuerySandboxPolicyTest005
 * @tc.desc: Test AddPolicy with unset flag
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, QuerySandboxPolicyTest005, TestSize.Level0)
{
    PolicyInfo info;
    uint64_t sizeLimit = 1;
    std::vector<PolicyInfo> policy;
    policy.emplace_back(info);

    info.path = "/mnt/data/fuse";
    info.mode = OperateMode::READ_MODE + OperateMode::WRITE_MODE;
    policy[0] = info;
    std::vector<uint32_t> setResult;
    SetInfo setInfo;
    setInfo.userId = 0;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().SetPolicy(g_mockToken, policy, 0, setResult, setInfo));
    ASSERT_EQ(1, setResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, setResult[0]);

    std::vector<uint32_t> result11;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().AddPolicy(g_mockToken, policy, result11));
    EXPECT_EQ(sizeLimit, result11.size());
    EXPECT_EQ(SandboxRetType::FORBIDDEN_TO_BE_PERSISTED, result11[0]);
}

/**
 * @tc.name: QuerySandboxPolicyTest006
 * @tc.desc: Test AddPolicy with unset flag
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, QuerySandboxPolicyTest006, TestSize.Level0)
{
    PolicyInfo info;

    info.path = "/mnt/data/fuse";
    info.mode = OperateMode::READ_MODE + OperateMode::WRITE_MODE;
    EXPECT_FALSE(PolicyInfoManager::GetInstance().IsVerifyPermissionPass(g_mockToken, info));
    info.path = "/a/b";
    info.mode = OperateMode::READ_MODE + OperateMode::WRITE_MODE;
    EXPECT_FALSE(PolicyInfoManager::GetInstance().IsVerifyPermissionPass(g_mockToken, info));
    info.path = "/storage/Users/currentUser/Desktop";
    info.mode = OperateMode::READ_MODE + OperateMode::WRITE_MODE;
    EXPECT_TRUE(PolicyInfoManager::GetInstance().IsVerifyPermissionPass(g_mockToken, info));
    info.path = "/storage/Users/currentUser/Desktop/child";
    info.mode = OperateMode::READ_MODE + OperateMode::WRITE_MODE;
    EXPECT_TRUE(PolicyInfoManager::GetInstance().IsVerifyPermissionPass(g_mockToken, info));
    info.path = "/storage/Users/currentUser/Desktop/";
    info.mode = OperateMode::READ_MODE + OperateMode::WRITE_MODE;
    EXPECT_TRUE(PolicyInfoManager::GetInstance().IsVerifyPermissionPass(g_mockToken, info));
    info.path = "/storage/Users/currentUser/Deskto";
    info.mode = OperateMode::READ_MODE + OperateMode::WRITE_MODE;
    EXPECT_FALSE(PolicyInfoManager::GetInstance().IsVerifyPermissionPass(g_mockToken, info));
    info.path = "/storage/Users/currentUser/Desktopp";
    info.mode = OperateMode::READ_MODE + OperateMode::WRITE_MODE;
    EXPECT_FALSE(PolicyInfoManager::GetInstance().IsVerifyPermissionPass(g_mockToken, info));
}

/**
 * @tc.name: GenericValuesTest001
 * @tc.desc: Test generic_values.cpp
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, GenericValuesTest001, TestSize.Level0)
{
    GenericValues conditions;
    int32_t result = -1;
    conditions.Get(PolicyFiledConst::FIELD_TOKENID);
    EXPECT_EQ(result, conditions.GetInt(PolicyFiledConst::FIELD_TOKENID));
    EXPECT_EQ(result, conditions.GetInt64(PolicyFiledConst::FIELD_TOKENID));

    int64_t tokenId = 0;
    conditions.Put(PolicyFiledConst::FIELD_TOKENID, tokenId);
    EXPECT_EQ(tokenId, conditions.GetInt64(PolicyFiledConst::FIELD_TOKENID));
    conditions.Remove(PolicyFiledConst::FIELD_TOKENID);

    VariantValue variantValue;
    EXPECT_EQ(-1, variantValue.GetInt());
    EXPECT_EQ(-1, variantValue.GetInt64());
    std::string str;
    EXPECT_EQ(str, variantValue.GetString());
}

/**
 * @tc.name: CleanPersistPolicyByPathTest001
 * @tc.desc: Test CleanPersistPolicyByPath
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, CleanPersistPolicyByPathTest001, TestSize.Level0)
{
    PolicyInfo info;
    uint64_t sizeLimit = 1;
    std::vector<PolicyInfo> policy;
    policy.emplace_back(info);

    info.path = "/data/log";
    info.mode = OperateMode::READ_MODE + OperateMode::WRITE_MODE;
    policy[0] = info;
    std::vector<uint32_t> setResult;
    SetInfo setInfo;
    setInfo.userId = 0;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().SetPolicy(selfTokenId_, policy, 1, setResult, setInfo));
    ASSERT_EQ(1, setResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, setResult[0]);

    std::vector<uint32_t> result11;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().AddPolicy(selfTokenId_, policy, result11));
    EXPECT_EQ(sizeLimit, result11.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, result11[0]);

    std::vector<uint32_t> result13;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().MatchPolicy(selfTokenId_, policy, result13));
    EXPECT_EQ(sizeLimit, result13.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, result13[0]);

    std::vector<std::string> paths;
    paths.emplace_back(info.path);
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().CleanPolicyByUserId(0, paths));

    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().MatchPolicy(selfTokenId_, policy, result13));
    EXPECT_EQ(sizeLimit, result13.size());
    EXPECT_EQ(SandboxRetType::POLICY_HAS_NOT_BEEN_PERSISTED, result13[0]);
}

/**
 * @tc.name: MacAdapterTest001
 * @tc.desc: Test MacAdapterTest - not inited
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, MacAdapterTest001, TestSize.Level0)
{
    MacAdapter macAdapter;
    std::vector<PolicyInfo> policy;
    std::vector<uint32_t> u32Res;
    MacParams macParams;
    macParams.tokenId = selfTokenId_;
    EXPECT_EQ(SANDBOX_MANAGER_MAC_NOT_INIT, macAdapter.SetSandboxPolicy(policy, u32Res, macParams));
    std::vector<bool> boolRes;
    EXPECT_EQ(SANDBOX_MANAGER_MAC_NOT_INIT, macAdapter.QuerySandboxPolicy(selfTokenId_, policy, u32Res));
    EXPECT_EQ(SANDBOX_MANAGER_MAC_NOT_INIT, macAdapter.CheckSandboxPolicy(selfTokenId_, policy, boolRes));
    EXPECT_EQ(SANDBOX_MANAGER_MAC_NOT_INIT, macAdapter.UnSetSandboxPolicy(selfTokenId_, policy, boolRes));
    PolicyInfo info;
    EXPECT_EQ(SANDBOX_MANAGER_MAC_NOT_INIT, macAdapter.UnSetSandboxPolicy(selfTokenId_, info));
    EXPECT_EQ(SANDBOX_MANAGER_MAC_NOT_INIT, macAdapter.DestroySandboxPolicy(selfTokenId_, 0));
}

#ifndef NOT_RESIDENT
/**
 * @tc.name: DenyTest001
 * @tc.desc: Test DenyTest normal
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, DenyTest001, TestSize.Level0)
{
    std::string stringJson1 = R"([{"path":"/data/test", "rename":1, "delete":1, "inherit":1}])";
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().macAdapter_.SetDenyCfg(stringJson1));
}

/**
 * @tc.name: DenyTest002
 * @tc.desc: Test DenyTest delete error
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, DenyTest002, TestSize.Level0)
{
    std::string stringJson1 = R"([
        {"path":"/etc/test", "rename":1, "delete":"test", "inherit":1}])";
    EXPECT_EQ(SANDBOX_MANAGER_DENY_ERR, PolicyInfoManager::GetInstance().macAdapter_.SetDenyCfg(stringJson1));
}

/**
 * @tc.name: DenyTest003
 * @tc.desc: Test DenyTest rename error
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, DenyTest003, TestSize.Level0)
{
    std::string stringJson1 = R"([
        {"path":"/etc/test", "rename":"test", "delete":1, "inherit":1}])";
    EXPECT_EQ(SANDBOX_MANAGER_DENY_ERR, PolicyInfoManager::GetInstance().macAdapter_.SetDenyCfg(stringJson1));
}

/**
 * @tc.name: DenyTest004
 * @tc.desc: Test DenyTest inherit error
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, DenyTest004, TestSize.Level0)
{
    std::string stringJson1 = R"([
        {"path":"/etc/test", "rename":1, "delete":1, "inherit":"test"}])";
    EXPECT_EQ(SANDBOX_MANAGER_DENY_ERR, PolicyInfoManager::GetInstance().macAdapter_.SetDenyCfg(stringJson1));
}

/**
 * @tc.name: DenyTest005
 * @tc.desc: Test DenyTest pass error
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, DenyTest005, TestSize.Level0)
{
    std::string stringJson1 = R"([
        {"path":1, "rename":1, "delete":1, "inherit":1}])";
    EXPECT_EQ(SANDBOX_MANAGER_DENY_ERR, PolicyInfoManager::GetInstance().macAdapter_.SetDenyCfg(stringJson1));
}

/**
 * @tc.name: DenyTest006
 * @tc.desc: Test DenyTest empty json
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, DenyTest006, TestSize.Level0)
{
    std::string stringJson1 = R"([])";
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().macAdapter_.SetDenyCfg(stringJson1));
}

/**
 * @tc.name: DenyTest007
 * @tc.desc: Test DenyTest long json
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, DenyTest007, TestSize.Level0)
{
    std::string stringJson1 = R"([
        {"path":"/etc/test", "rename":1, "delete":1, "inherit":1},
        {"path":"/etc/test2", "rename":1, "delete":1, "inherit":1},
        {"path":"/etc/test3", "rename":1, "delete":1, "inherit":1},
        {"path":"/etc/test4", "rename":1, "delete":1, "inherit":1},
        {"path":"/etc/test5", "rename":1, "delete":1, "inherit":1},
        {"path":"/etc/test6", "rename":1, "delete":1, "inherit":1},
        {"path":"/etc/test7", "rename":1, "delete":1, "inherit":1},
        {"path":"/etc/test8", "rename":1, "delete":1, "inherit":1},
        {"path":"/etc/test9", "rename":1, "delete":1, "inherit":1}
    ])";
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().macAdapter_.SetDenyCfg(stringJson1));
}

/**
 * @tc.name: DenyTest008
 * @tc.desc: Test DenyTest json item lost
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, DenyTest008, TestSize.Level0)
{
    std::string stringJson1 = R"([
        {"path":"/etc/test", "delete":1, "inherit":1}])";
    EXPECT_EQ(SANDBOX_MANAGER_DENY_ERR, PolicyInfoManager::GetInstance().macAdapter_.SetDenyCfg(stringJson1));
}

/**
 * @tc.name: DenyTest009
 * @tc.desc: Test DenyTest path error
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, DenyTest009, TestSize.Level0)
{
    const char *jsonPath = "etc/sandbox_manager_service/test";
    std::string inputString;
    EXPECT_EQ(SANDBOX_MANAGER_DENY_ERR,
        PolicyInfoManager::GetInstance().macAdapter_.ReadDenyFile(jsonPath, inputString));
}

/**
 * @tc.name: DenyTest010
 * @tc.desc: Test DenyTest path right
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, DenyTest010, TestSize.Level0)
{
    const char *jsonPath = "etc/sandbox/appdata-sandbox.json";
    std::string inputString;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().macAdapter_.ReadDenyFile(jsonPath, inputString));
}
#endif

#ifdef NOT_RESIDENT
const char *source = "/data/dec";
const char *target = "/data/mntDenyTest";
const char *fsType = "sharefs";
const char *mountData = "override_support_delete,user_id=100";
const char *testPathParent = "/data/mntDenyTest/test1";
const char *testPathChild = "/data/mntDenyTest/test1/a";
const char *testPathChildNew = "/data/mntDenyTest/test1/b";

#ifdef DEC_SUPPORT_DENY_DELETE_RENAME
static int UnSetDeny(const std::string& path)
{
    struct PathInfo info;
    string infoPath = path;
    info.path = const_cast<char *>(infoPath.c_str());
    info.pathLen = infoPath.length();
    info.mode = 0;
    struct SandboxPolicyInfo policyInfo;
    policyInfo.tokenId = 0;
    policyInfo.pathInfos[0] = info;
    policyInfo.pathNum = 1;
    policyInfo.persist = true;
    auto fd = open("/dev/dec", O_RDWR);
    if (fd < 0) {
        std::cout << "fd open err" << std::endl;
        return fd;
    }
    auto ret = ioctl(fd, DEL_DENY_DEC_RULE_CMD, &policyInfo);
    std::cout << "set deny ret: " << ret << std::endl;
    close(fd);
    return ret;
}
#endif

#ifdef DEC_SUPPORT_DENY_DELETE_RENAME
/**
 * @tc.name: DenyTest011
 * @tc.desc: Test Deny
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, DenyTest011, TestSize.Level0)
{
    mkdir(source, 0777);
    mkdir(target, 0777);
    ASSERT_EQ(0, mount(source, target, fsType, MS_MGC_VAL, mountData));
    ConstraintPath(target);

    std::vector<PolicyInfo> policy;
    std::vector<uint32_t> policyResult;
    PolicyInfo infoParent = {
        .path = target,
        .mode = OperateMode::READ_MODE | OperateMode::WRITE_MODE
    };

    uint32_t token = GetSelfTokenID();
    policy.emplace_back(infoParent);
    SetInfo setInfo;
    setInfo.userId = 0;
    ASSERT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().SetPolicy(token, policy, 1, policyResult, setInfo));
    EXPECT_EQ(OPERATE_SUCCESSFULLY, policyResult[0]);
    mkdir(testPathParent, 0777);
    mkdir(testPathChild, 0777);
    std::string stringJson1 = R"([{"path":"/data/mntDenyTest/test1/a", "rename":1, "delete":1, "inherit":1}])";
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().macAdapter_.SetDenyCfg(stringJson1));

    ASSERT_NE(0, rename(testPathChild, testPathChildNew));
    UnSetDeny(testPathChild);
    ASSERT_EQ(0, rename(testPathChild, testPathChildNew));
    ASSERT_EQ(0, rmdir(testPathChildNew));
    ASSERT_EQ(0, umount2(target, MNT_DETACH));
    rmdir(testPathParent);
    rmdir(target);
    rmdir(source);
}
#endif

#ifdef DEC_SUPPORT_DENY_DELETE_RENAME
/**
 * @tc.name: DenyTest012
 * @tc.desc: Test Deny delete
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, DenyTest012, TestSize.Level0)
{
    mkdir(source, 0777);
    mkdir(target, 0777);
    ASSERT_EQ(0, mount(source, target, fsType, MS_MGC_VAL, mountData));
    ConstraintPath(target);
    std::vector<PolicyInfo> policy;
    std::vector<uint32_t> policyResult;
    PolicyInfo infoParent = {
        .path = target,
        .mode = OperateMode::READ_MODE | OperateMode::WRITE_MODE
    };

    uint32_t token = GetSelfTokenID();
    policy.emplace_back(infoParent);
    SetInfo setInfo;
    setInfo.userId = 0;
    ASSERT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().SetPolicy(token, policy, 1, policyResult, setInfo));
    EXPECT_EQ(OPERATE_SUCCESSFULLY, policyResult[0]);
    mkdir(testPathParent, 0777);
    mkdir(testPathChild, 0777);
    std::string stringJson1 = R"([{"path":"/data/mntDenyTest/test1/a", "rename":1, "delete":1, "inherit":1}])";
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().macAdapter_.SetDenyCfg(stringJson1));

    ASSERT_NE(0, rmdir(testPathChild));
    UnSetDeny(testPathChild);
    ASSERT_EQ(0, rmdir(testPathChild));
    ASSERT_EQ(0, umount2(target, MNT_DETACH));
    rmdir(testPathParent);
    rmdir(target);
    rmdir(source);
}
#endif

#ifdef DEC_SUPPORT_DENY_DELETE_RENAME
/**
 * @tc.name: DenyTest013
 * @tc.desc: Test Deny inherit
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, DenyTest013, TestSize.Level0)
{
    mkdir(source, 0777);
    mkdir(target, 0777);
    ASSERT_EQ(0, mount(source, target, fsType, MS_MGC_VAL, mountData));
    ConstraintPath(target);
    std::vector<PolicyInfo> policy;
    std::vector<uint32_t> policyResult;
    PolicyInfo infoParent = {
        .path = target,
        .mode = OperateMode::READ_MODE | OperateMode::WRITE_MODE
    };

    uint32_t token = GetSelfTokenID();
    policy.emplace_back(infoParent);
    SetInfo setInfo;
    setInfo.userId = 0;
    ASSERT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().SetPolicy(token, policy, 1, policyResult, setInfo));
    EXPECT_EQ(OPERATE_SUCCESSFULLY, policyResult[0]);
    mkdir(testPathParent, 0777);
    mkdir(testPathChild, 0777);
    std::string stringJson1 = R"([{"path":"/data/mntDenyTest/test1/a", "rename":1, "delete":1, "inherit":1}])";

    std::vector<PolicyInfo> policy2;
    PolicyInfo infochild = {
        .path = testPathChild,
        .mode = OperateMode::READ_MODE | OperateMode::WRITE_MODE
    };
    policy2.emplace_back(infochild);
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().macAdapter_.SetDenyCfg(stringJson1));
    std::vector<bool> boolRes;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().CheckPolicy(token, policy2, boolRes));
    ASSERT_EQ(1, boolRes.size());
    EXPECT_EQ(false, boolRes[0]);

    UnSetDeny(testPathChild);
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().CheckPolicy(token, policy2, boolRes));
    ASSERT_EQ(1, boolRes.size());
    EXPECT_EQ(true, boolRes[0]);

    ASSERT_EQ(0, rmdir(testPathChild));
    ASSERT_EQ(0, umount2(target, MNT_DETACH));
    rmdir(testPathParent);
    rmdir(target);
    rmdir(source);
}
#endif

#ifdef DEC_SUPPORT_DENY_SET
/**
 * @tc.name: DenyTest014
 * @tc.desc: Test Deny rename via SetDenyPolicy API (instead of SetDenyCfg)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, DenyTest014, TestSize.Level0)
{
    mkdir(source, 0777);
    mkdir(target, 0777);
    ASSERT_EQ(0, mount(source, target, fsType, MS_MGC_VAL, mountData));
    ConstraintPath(target);

    std::vector<PolicyInfo> policy;
    std::vector<uint32_t> policyResult;
    PolicyInfo infoParent = {
        .path = target,
        .mode = OperateMode::READ_MODE | OperateMode::WRITE_MODE
    };
    uint32_t token = GetSelfTokenID();
    policy.emplace_back(infoParent);
    SetInfo setInfo;
    setInfo.userId = 0;
    ASSERT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().SetPolicy(token, policy, 1, policyResult, setInfo));
    EXPECT_EQ(OPERATE_SUCCESSFULLY, policyResult[0]);
    mkdir(testPathParent, 0777);
    mkdir(testPathChild, 0777);

    std::vector<PolicyInfo> denyPolicy;
    denyPolicy.emplace_back(PolicyInfo{.path = testPathChild, .mode = OperateMode::DENY_RENAME_MODE});
    std::vector<uint32_t> denyResult;
    ASSERT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().SetDenyPolicy(0, denyPolicy, denyResult, 0));
    ASSERT_EQ(1, denyResult.size());
    EXPECT_EQ(OPERATE_SUCCESSFULLY, denyResult[0]);

    ASSERT_NE(0, rename(testPathChild, testPathChildNew));

    PolicyInfo denyInfo = {.path = testPathChild, .mode = OperateMode::DENY_RENAME_MODE};
    ASSERT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().UnSetDenyPolicy(0, denyInfo));
    ASSERT_EQ(0, rename(testPathChild, testPathChildNew));
    ASSERT_EQ(0, rmdir(testPathChildNew));
    ASSERT_EQ(0, umount2(target, MNT_DETACH));
    rmdir(testPathParent);
    rmdir(target);
    rmdir(source);
}

/**
 * @tc.name: DenyTest015
 * @tc.desc: Test Deny delete via SetDenyPolicy API (instead of SetDenyCfg)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, DenyTest015, TestSize.Level0)
{
    mkdir(source, 0777);
    mkdir(target, 0777);
    ASSERT_EQ(0, mount(source, target, fsType, MS_MGC_VAL, mountData));
    ConstraintPath(target);
    std::vector<PolicyInfo> policy;
    std::vector<uint32_t> policyResult;
    PolicyInfo infoParent = {
        .path = target,
        .mode = OperateMode::READ_MODE | OperateMode::WRITE_MODE
    };

    uint32_t token = GetSelfTokenID();
    policy.emplace_back(infoParent);
    SetInfo setInfo;
    setInfo.userId = 0;
    ASSERT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().SetPolicy(token, policy, 1, policyResult, setInfo));
    EXPECT_EQ(OPERATE_SUCCESSFULLY, policyResult[0]);
    mkdir(testPathParent, 0777);
    mkdir(testPathChild, 0777);

    std::vector<PolicyInfo> denyPolicy;
    denyPolicy.emplace_back(PolicyInfo{.path = testPathChild, .mode = OperateMode::DENY_REMOVE_MODE});
    std::vector<uint32_t> denyResult;
    ASSERT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().SetDenyPolicy(0, denyPolicy, denyResult, 0));
    ASSERT_EQ(1, denyResult.size());
    EXPECT_EQ(OPERATE_SUCCESSFULLY, denyResult[0]);

    ASSERT_NE(0, rmdir(testPathChild));

    PolicyInfo denyInfo = {.path = testPathChild, .mode = OperateMode::DENY_REMOVE_MODE};
    ASSERT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().UnSetDenyPolicy(0, denyInfo));
    ASSERT_EQ(0, rmdir(testPathChild));
    ASSERT_EQ(0, umount2(target, MNT_DETACH));
    rmdir(testPathParent);
    rmdir(target);
    rmdir(source);
}

/**
 * @tc.name: DenyTest016
 * @tc.desc: Test Deny inherit via SetDenyPolicy API (instead of SetDenyCfg)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, DenyTest016, TestSize.Level0)
{
    mkdir(source, 0777);
    mkdir(target, 0777);
    ASSERT_EQ(0, mount(source, target, fsType, MS_MGC_VAL, mountData));
    ConstraintPath(target);
    std::vector<PolicyInfo> policy;
    std::vector<uint32_t> policyResult;
    PolicyInfo infoParent = {
        .path = target,
        .mode = OperateMode::READ_MODE | OperateMode::WRITE_MODE
    };

    uint32_t token = GetSelfTokenID();
    policy.emplace_back(infoParent);
    SetInfo setInfo;
    setInfo.userId = 0;
    ASSERT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().SetPolicy(token, policy, 1, policyResult, setInfo));
    EXPECT_EQ(OPERATE_SUCCESSFULLY, policyResult[0]);
    mkdir(testPathParent, 0777);
    mkdir(testPathChild, 0777);

    std::vector<PolicyInfo> denyPolicy;
    denyPolicy.emplace_back(PolicyInfo{.path = testPathChild, .mode = OperateMode::DENY_INHERIT_MODE});
    std::vector<uint32_t> denyResult;
    ASSERT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().SetDenyPolicy(0, denyPolicy, denyResult, 0));
    ASSERT_EQ(1, denyResult.size());
    EXPECT_EQ(OPERATE_SUCCESSFULLY, denyResult[0]);

    std::vector<PolicyInfo> policy2;
    PolicyInfo infochild = {
        .path = testPathChild,
        .mode = OperateMode::READ_MODE | OperateMode::WRITE_MODE
    };
    policy2.emplace_back(infochild);
    std::vector<bool> boolRes;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().CheckPolicy(token, policy2, boolRes));
    ASSERT_EQ(1, boolRes.size());
    EXPECT_EQ(false, boolRes[0]);

    PolicyInfo denyInfo = {.path = testPathChild, .mode = OperateMode::DENY_INHERIT_MODE};
    ASSERT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().UnSetDenyPolicy(0, denyInfo));
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().CheckPolicy(token, policy2, boolRes));
    ASSERT_EQ(1, boolRes.size());
    EXPECT_EQ(true, boolRes[0]);

    ASSERT_EQ(0, rmdir(testPathChild));
    ASSERT_EQ(0, umount2(target, MNT_DETACH));
    rmdir(testPathParent);
    rmdir(target);
    rmdir(source);
}
#endif
#endif

/**
 * @tc.name: PolicyInfoManagerTest012
 * @tc.desc: Test PolicyInfoManager - MAC not supported
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, PolicyInfoManagerTest012, TestSize.Level0)
{
    MacAdapter original = PolicyInfoManager::GetInstance().macAdapter_;
    MacAdapter mockMacAdapter;
    PolicyInfoManager::GetInstance().macAdapter_ = mockMacAdapter;
    std::vector<PolicyInfo> policy;
    PolicyInfo info;
    info.path = "/data/log";
    info.mode = OperateMode::READ_MODE + OperateMode::WRITE_MODE;
    policy.emplace_back(info);
    uint32_t flag = 0;
    std::vector<uint32_t> u32Res;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().AddPolicy(selfTokenId_, policy, u32Res, flag));
    ASSERT_EQ(1, u32Res.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, u32Res[0]);

    u32Res.resize(0);
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().RemovePolicy(selfTokenId_, policy, u32Res));
    ASSERT_EQ(1, u32Res.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, u32Res[0]);

    u32Res.resize(0);
    SetInfo setInfo;
    setInfo.userId = 0;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().SetPolicy(selfTokenId_, policy, static_cast<uint64_t>(flag), u32Res, setInfo));
    ASSERT_EQ(1, u32Res.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, u32Res[0]);

    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().UnSetPolicy(selfTokenId_, info));

    std::vector<bool> boolRes;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().CheckPolicy(selfTokenId_, policy, boolRes));
    ASSERT_EQ(1, boolRes.size());
    EXPECT_EQ(true, boolRes[0]);

    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().StartAccessingByTokenId(selfTokenId_, 0));

    u32Res.resize(0);
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().StartAccessingPolicy(selfTokenId_, policy, u32Res, 0));
    ASSERT_EQ(1, u32Res.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, u32Res[0]);

    u32Res.resize(0);
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().StopAccessingPolicy(selfTokenId_, policy, u32Res));
    ASSERT_EQ(1, u32Res.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, u32Res[0]);

    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().UnSetAllPolicyByToken(selfTokenId_));

    PolicyInfoManager::GetInstance().macAdapter_ = original;
    original = mockMacAdapter;
}

/**
 * @tc.name: PolicyInfoManagerBatchRawDataTest001
 * @tc.desc: Test raw-data batch processing across multiple non-persist batches
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, PolicyInfoManagerBatchRawDataTest001, TestSize.Level0)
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
        PolicyInfoManager::GetInstance().SetPolicy(selfTokenId_, rawData, 0, setResult, setInfo));
    ASSERT_EQ(policy.size(), setResult.size());
    for (const auto &item : setResult) {
        EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, item);
    }

    std::vector<bool> checkResult;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().CheckPolicy(selfTokenId_, rawData, checkResult));
    ASSERT_EQ(policy.size(), checkResult.size());
    for (bool item : checkResult) {
        EXPECT_TRUE(item);
    }
}

#ifdef NOT_RESIDENT
HWTEST_F(PolicyInfoManagerTest, ShareTest001, TestSize.Level0)
{
    std::string stringJson1 = R"({
        "share_files": {
            "scopes": [
                {
                    "path": "/base/files",
                    "permission": "r+w"
                }
            ]
        }
    })";

    int32_t userId = 100;
    const std::string bundleName = "com.testshare";
    const std::string path = "/storage/Users/currentUser/appdata/el2/base/com.testshare/files";
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson1, bundleName, userId));
    EXPECT_EQ((OperateMode::READ_MODE | OperateMode::WRITE_MODE),
        SandboxManagerShare::GetInstance().FindPermission(bundleName, userId, path));
}

HWTEST_F(PolicyInfoManagerTest, ShareTest002, TestSize.Level0)
{
    std::string stringJson1 = R"({
        "share_files": {
            "scopes": [
                {
                    "path": "/base/haps",
                    "permission": "r"
                }
            ]
        }
    })";

    int32_t userId = 100;
    const std::string bundleName = "com.testshare";
    const std::string path = "/storage/Users/currentUser/appdata/el2/base/com.testshare/haps";
    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson1, bundleName, userId));
    EXPECT_EQ(OperateMode::READ_MODE, SandboxManagerShare::GetInstance().FindPermission(bundleName, userId, path));
}

HWTEST_F(PolicyInfoManagerTest, ShareTest003, TestSize.Level0)
{
    std::string stringJson1 = R"({
        "share_files": {
            "scopes": [
                {
                    "path": "/base/haps",
                }
            ]
        }
    })";

    int32_t userId = 100;
    const std::string bundleName = "com.testshare";
    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
    const std::string path = "/storage/Users/currentUser/appdata/el2/base/com.testshare/test1";
    EXPECT_EQ(INVALID_PARAMTER, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson1, bundleName, userId));
    EXPECT_EQ(ShareStatus::SHARE_BUNDLE_UNSET,
        SandboxManagerShare::GetInstance().FindPermission(bundleName, userId, path));
    std::string stringJson2 = R"({
        "share_files": {
            "scopes": [
                {
                    "path": "/test/test1",
                }
            ]
        }
    })";
    EXPECT_EQ(INVALID_PARAMTER, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson2, bundleName, userId));
    EXPECT_EQ(ShareStatus::SHARE_BUNDLE_UNSET,
        SandboxManagerShare::GetInstance().FindPermission(bundleName, userId, path));
}

HWTEST_F(PolicyInfoManagerTest, ShareTest004, TestSize.Level0)
{
    std::string stringJson1 = R"({
        "share_files": {
            "scopes": [
                {
                    "path": "/base/files",
                    "permission": "r+w"
                },
                {
                    "path": "/el2/cloud",
                    "permission": "r"
                }
            ]
        }
    })";

    int32_t userId = 100;
    const std::string bundleName = "com.testshare";
    const std::string path = "/storage/Users/currentUser/appdata/el2/base/com.testshare/files";
    const std::string path2 = "/storage/Users/currentUser/appdata/el2/cloud/com.testshare";
    const std::string path3 = "/storage/Users/currentUser/appdata/el2/cloud/com.testshare/test";
    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson1, bundleName, userId));
    EXPECT_EQ(OperateMode::READ_MODE,
        SandboxManagerShare::GetInstance().FindPermission(bundleName, userId, path2));
    EXPECT_EQ(OperateMode::READ_MODE,
        SandboxManagerShare::GetInstance().FindPermission(bundleName, userId, path3));
    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
    EXPECT_EQ(ShareStatus::SHARE_BUNDLE_UNSET,
        SandboxManagerShare::GetInstance().FindPermission(bundleName, userId, path));
}

HWTEST_F(PolicyInfoManagerTest, ShareTest005, TestSize.Level0)
{
    std::string stringJson1 = R"({
        "share_files": {
            "scopes": [
                {
                    "path": "/base/files",
                    "permission": "r+w"
                }
            ]
        }
    })";

    int32_t userId = 100;
    const std::string bundleName = "com.testshare";
    const std::string path = "/storage/Users/currentUser/appdata/el2/base/com.testshare/files";
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson1, bundleName, userId));

    PolicyInfo info;
    std::vector<PolicyInfo> policy;
    policy.emplace_back(info);

    info.path = "/storage/Users/currentUser/appdata/el2/base/com.testshare/files";
    info.mode = OperateMode::READ_MODE + OperateMode::WRITE_MODE;
    policy[0] = info;
    std::vector<uint32_t> setResult;
    SetInfo setInfo;
    setInfo.userId = userId;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().SetPolicy(g_mockToken, policy, 1, setResult, setInfo));
    ASSERT_EQ(1, setResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, setResult[0]);
}

HWTEST_F(PolicyInfoManagerTest, ShareTest006, TestSize.Level0)
{
    std::string stringJson1 = R"({
        "share_files": {
            "scopes": [
                {
                    "path": "/base/files",
                    "permission": "r+w"
                }
            ]
        }
    })";

    int32_t userId = 100;
    const std::string bundleName = "com.testshare";
    const std::string path = "/storage/Users/currentUser/appdata/el2/base/com.testshare/files";
    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson1, bundleName, userId));

    PolicyInfo info;
    std::vector<PolicyInfo> policy;
    policy.emplace_back(info);

    info.path = "/storage/Users/currentUser/appdata/el2/base/com.testshare/test2";
    info.mode = OperateMode::READ_MODE + OperateMode::WRITE_MODE;
    policy[0] = info;
    std::vector<uint32_t> setResult;
    SetInfo setInfo;
    setInfo.userId = userId;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().SetPolicy(g_mockToken, policy, 1, setResult, setInfo));
    ASSERT_EQ(1, setResult.size());
    EXPECT_EQ(SandboxRetType::INVALID_PATH, setResult[0]);
}

HWTEST_F(PolicyInfoManagerTest, ShareTest007, TestSize.Level0)
{
    std::string stringJson1 =
        R"({"share_files":{"scopes":[{"path": "/base/files", "permission": "r+w"},
        {"path": "/el3/base/preferences", "permission": "r"},
        {"path": "/base/a/b/c/d/e", "permission": "r+w"}]}})";

    int32_t userId = 100;
    const std::string bundleName = "com.testshare";
    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson1, bundleName, userId));

    PolicyInfo info;
    std::vector<PolicyInfo> policy;
    policy.emplace_back(info);

    SetInfo setInfo;
    setInfo.bundleName = "com.testshare";
    setInfo.userId = userId;
    info.path = "/storage/Users/currentUser/appdata/el2/base/com.testshare/files";
    info.mode = OperateMode::READ_MODE + OperateMode::WRITE_MODE;
    info.type = PolicyType::SELF_PATH;
    policy[0] = info;
    std::vector<uint32_t> result;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().SetPolicy(g_mockToken, policy, 1, result, setInfo));
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, result[0]);

    info.path = "/storage/Users/currentUser/appdata/el3/base/com.testshare/preferences/tmp";
    info.mode = OperateMode::READ_MODE;
    policy[0] = info;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().SetPolicy(g_mockToken, policy, 1, result, setInfo));
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, result[0]);

    info.path = "/storage/Users/currentUser/appdata/el2/base/com.testshare/a/b/c/d/e/test";
    policy[0] = info;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().SetPolicy(g_mockToken, policy, 1, result, setInfo));
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, result[0]);

    info.path = "/storage/Users/currentUser/appdata/el2/base/com.testshare/a/b";
    policy[0] = info;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().SetPolicy(g_mockToken, policy, 1, result, setInfo));
    EXPECT_EQ(SandboxRetType::INVALID_PATH, result[0]);
}

HWTEST_F(PolicyInfoManagerTest, ShareTest008, TestSize.Level0)
{
    std::string stringJson1 = R"({
        "share_files": {
            "scopes": [
                {
                    "path": "/base/files",
                    "permission": "r+w"
                }
            ]
        }
    })";
    int32_t userId = 100;
    const std::string bundleName = "com.testshare";
    const std::string path = "/storage/Users/currentUser/appdata/el2/base/com.testshare/files";
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson1, bundleName, userId));

    PolicyInfo info;
    std::vector<PolicyInfo> policy;
    policy.emplace_back(info);

    SetInfo setInfo;
    setInfo.bundleName = "com.testshare";
    setInfo.userId = userId;
    info.path = "/storage/Users/currentUser/appdata/el2/base/com.testshare/test2";
    info.mode = OperateMode::READ_MODE + OperateMode::WRITE_MODE;
    info.type = PolicyType::SELF_PATH;
    policy[0] = info;
    std::vector<uint32_t> result;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().SetPolicy(g_mockToken, policy, 1, result, setInfo));
    ASSERT_EQ(1, result.size());
    EXPECT_EQ(SandboxRetType::INVALID_PATH, result[0]);
}

HWTEST_F(PolicyInfoManagerTest, ShareTest009, TestSize.Level0)
{
    const std::string bundleName = "com.testshare";
    const std::string path = "/storage/Users/currentUser/appdata/el2/base/com.testshare/files";
    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);

    PolicyInfo info;
    std::vector<PolicyInfo> policy;
    policy.emplace_back(info);

    info.path = "/storage/Users/currentUser/appdata/el2/base/com.testshare/files";
    info.mode = OperateMode::READ_MODE + OperateMode::WRITE_MODE;
    policy[0] = info;
    std::vector<uint32_t> setResult;
    SetInfo setInfo;
    setInfo.userId = 0;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().SetPolicy(g_mockToken, policy, 1, setResult, setInfo));
    ASSERT_EQ(1, setResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, setResult[0]);
}

HWTEST_F(PolicyInfoManagerTest, ShareTest010, TestSize.Level0)
{
    std::string stringJson1 = R"({
        "share_files": {
            "scopes": [
                {
                    "path": "/base/preferences",
                    "permission": "r"
                }
            ]
        }
    })";

    int32_t userId = 100;
    const std::string bundleName = "com.testshare";
    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
    const std::string path = "/storage/Users/currentUser/appdata/el2/base/com.testshare/preferences";
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson1, bundleName, userId));

    PolicyInfo info;
    std::vector<PolicyInfo> policy;
    policy.emplace_back(info);

    info.path = "/storage/Users/currentUser/appdata/el2/base/com.testshare/preferences";
    info.mode = OperateMode::READ_MODE + OperateMode::WRITE_MODE;
    policy[0] = info;
    std::vector<uint32_t> setResult;
    SetInfo setInfo;
    setInfo.userId = userId;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().SetPolicy(g_mockToken, policy, 1, setResult, setInfo));
    ASSERT_EQ(1, setResult.size());
    EXPECT_EQ(SandboxRetType::INVALID_PATH, setResult[0]);
}

HWTEST_F(PolicyInfoManagerTest, ShareTest011, TestSize.Level0)
{
    std::string stringJson1 = R"({
        "share_files": {
            "scopes": [
                {
                    "path": "/base/preferences",
                    "permission": "r"
                }
            ]
        }
    })";

    int32_t userId = 100;
    const std::string bundleName = "com.testshare";
    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
    const std::string path = "/storage/Users/currentUser/appdata/el2/base/com.testshare/preferences";
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson1, bundleName, userId));

    PolicyInfo info;
    std::vector<PolicyInfo> policy;
    policy.emplace_back(info);

    info.path = "/storage/Users/currentUser/appdata/el2/base/com.testshare/preferences";
    info.mode = OperateMode::READ_MODE + OperateMode::WRITE_MODE;
    info.type = PolicyType::AUTHORIZATION_PATH;
    policy[0] = info;
    std::vector<uint32_t> setResult;
    SetInfo setInfo;
    setInfo.userId = 0;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().SetPolicy(g_mockToken, policy, 1, setResult, setInfo));
    ASSERT_EQ(1, setResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, setResult[0]);
}

HWTEST_F(PolicyInfoManagerTest, ShareTest012, TestSize.Level0)
{
    std::string stringJson1 = R"({
        "share_files": {
            "scopes": [
                {
                    "path": "/base/preferences",
                    "permission": "r+w"
                }
            ]
        }
    })";

    int32_t userId = 100;
    const std::string bundleName = "com.testshare";
    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
    const std::string path = "/storage/Users/currentUser/appdata/el2/base/com.testshare/preferences";
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson1, bundleName, userId));

    PolicyInfo info;
    std::vector<PolicyInfo> policy;
    policy.emplace_back(info);

    info.path = "/storage/Users/currentUser/appdata/el2/base/com.testshare/preferences/child";
    info.mode = OperateMode::WRITE_MODE;
    policy[0] = info;
    std::vector<uint32_t> setResult;
    SetInfo setInfo;
    setInfo.userId = userId;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().SetPolicy(g_mockToken, policy, 1, setResult, setInfo));
    ASSERT_EQ(1, setResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, setResult[0]);

    info.path = "/storage/Users/currentUser/appdata/el2/base/com.testshare/preferences/";
    info.mode = OperateMode::WRITE_MODE;
    policy[0] = info;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().SetPolicy(g_mockToken, policy, 1, setResult, setInfo));
    ASSERT_EQ(1, setResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, setResult[0]);
}

HWTEST_F(PolicyInfoManagerTest, ShareTest013, TestSize.Level0)
{
    std::string stringJson1 = R"({
        "share_files": {
            "scopes": [
                {
                    "path": "/base/test10/child",
                    "permission": "r+w"
                }
            ]
        }
    })";

    int32_t userId = 100;
    const std::string bundleName = "com.testshare";
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson1, bundleName, userId));

    std::string stringJson2 = R"({
        "share_files": "test"
    })";
    EXPECT_EQ(INVALID_PARAMTER,
        SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson2, bundleName, userId));

    std::string stringJson3 = R"({
        "share_files": {
            "scopes": "test"
        }
    })";
    EXPECT_EQ(INVALID_PARAMTER,
        SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson3, bundleName, userId));
}

HWTEST_F(PolicyInfoManagerTest, ShareTest014, TestSize.Level0)
{
    int32_t userId = 100;
    const std::string bundleName = "com.testshare";
    std::string stringJson4 = R"({
        "share_files": {
            "scopes": [
                {
                    "path": 1,
                    "permission": "r+w"
                }
            ]
        }
    })";
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson4, bundleName, userId));

    std::string stringJson5 = R"({
        "share_files": {
            "scopes": [
                {
                    "path": "/base/haps",
                    "permission": 1
                }
            ]
        }
    })";
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson5, bundleName, userId));
}

HWTEST_F(PolicyInfoManagerTest, ShareTest015, TestSize.Level0)
{
    std::string stringJson1 = R"({
        "share_files": {
            "scopes": [
                {
                    "path": "/base/haps",
                    "permission": "r+w"
                }
            ]
        }
    })";

    int32_t userId = 100;
    const std::string bundleName = "com.testshare";
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson1, bundleName, userId));

    PolicyInfo info;
    std::vector<PolicyInfo> policy;
    policy.emplace_back(info);

    info.path = "/storage/Users/currentUser/appdata/el2/base/+clone-1+com.testshare/haps";
    info.mode = OperateMode::WRITE_MODE;
    policy[0] = info;
    std::vector<uint32_t> setResult;
    SetInfo setInfo;
    setInfo.userId = userId;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().SetPolicy(g_mockToken, policy, 1, setResult, setInfo));
    ASSERT_EQ(1, setResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, setResult[0]);
}

HWTEST_F(PolicyInfoManagerTest, ShareTest016, TestSize.Level0)
{
    int32_t userId = 100;
    const std::string bundleName = "com.testshare";
    const std::string path = "/storage/Users/currentUser/appdata/el2/base/com.testshare/haps";
    uint32_t mode = 0;

    EXPECT_TRUE(SandboxManagerShare::GetInstance().AddToMap(bundleName, userId, path,
        OperateMode::READ_MODE | OperateMode::WRITE_MODE));
    EXPECT_EQ((OperateMode::READ_MODE | OperateMode::WRITE_MODE),
        SandboxManagerShare::GetInstance().FindPermission(bundleName, userId, path));

    const std::string bundleName1 = "";
    EXPECT_FALSE(SandboxManagerShare::GetInstance().AddToMap(bundleName1, userId, path, mode));

    const std::string emptyPath = "";
    EXPECT_FALSE(SandboxManagerShare::GetInstance().AddToMap(bundleName, userId, emptyPath, mode));
    EXPECT_EQ(ShareStatus::SHARE_BUNDLE_UNSET,
        SandboxManagerShare::GetInstance().FindPermission(bundleName, userId, path));

    EXPECT_TRUE(SandboxManagerShare::GetInstance().AddToMap(bundleName, userId, path,
        OperateMode::READ_MODE | OperateMode::WRITE_MODE));
    EXPECT_FALSE(SandboxManagerShare::GetInstance().AddToMap(bundleName, userId, path, 0));
    EXPECT_EQ(ShareStatus::SHARE_BUNDLE_UNSET,
        SandboxManagerShare::GetInstance().FindPermission(bundleName, userId, path));

    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
}

HWTEST_F(PolicyInfoManagerTest, ShareTest017, TestSize.Level0)
{
    std::string path1 = "/storage/Users/currentUser/appdat";
    std::string path2 = "/storage/Users/currentUser/appdata3";
    std::string path3 = "/storage/Users/currentUser/DATA/test/data/com.test/files/tmp";

    PolicyInfo policy;
    int32_t userId = 100;
    policy.path = path1;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().CheckPathIsBlocked(userId, policy));
    policy.path = path2;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().CheckPathIsBlocked(userId, policy));
    policy.path = path3;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().CheckPathIsBlocked(userId, policy));
}

HWTEST_F(PolicyInfoManagerTest, ShareTest018, TestSize.Level0)
{
    std::string stringJson1 = R"({"share_files":{"scopes":[{"path": "/base/test", "permission": "r+w"}]}})";
    std::string stringJson2 = R"({"share_files":{"scopes":[{"path": "/test1/test2", "permission": "r+w"}]}})";
    std::string stringJson3 = R"({"share_files":{"scopes":[{"path": "base/haps", "permission": "r+w"}]}})";
    std::string stringJson4 = R"({"share_files":{"scopes":[{"path": "/base/haps/", "permission": "r+w"}]}})";
    std::string stringJson5 = R"({"share_files":{"scopes":[{"path": "//base/haps", "permission": "r+w"}]}})";
    std::string stringJson6 = R"({"share_files":{"scopes":[{"path": "/base/file", "permission": "r+w"}]}})";
    int32_t userId = 100;
    const std::string bundleName = "com.testshare";
    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson1, bundleName, userId));
    EXPECT_EQ(INVALID_PARAMTER, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson2, bundleName, userId));
    EXPECT_EQ(INVALID_PARAMTER, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson3, bundleName, userId));
    EXPECT_EQ(INVALID_PARAMTER, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson4, bundleName, userId));
    EXPECT_EQ(INVALID_PARAMTER, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson5, bundleName, userId));
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson6, bundleName, userId));

    const std::string path1 = "/storage/Users/currentUser/appdata/el2/base/com.testshare/test";
    const std::string path2 = "/storage/Users/currentUser/appdata/el2/test1/com.testshare/test2";
    const std::string path3 = "/storage/Users/currentUser/appdata/el2/base/com.testshare/haps";
    const std::string path4 = "/storage/Users/currentUser/appdata/el2/base/com.testshare/file";
    EXPECT_EQ(ShareStatus::SHARE_PATH_UNSET,
        SandboxManagerShare::GetInstance().FindPermission(bundleName, userId, path1));
    EXPECT_EQ(ShareStatus::SHARE_PATH_UNSET,
        SandboxManagerShare::GetInstance().FindPermission(bundleName, userId, path2));
    EXPECT_EQ(ShareStatus::SHARE_PATH_UNSET,
        SandboxManagerShare::GetInstance().FindPermission(bundleName, userId, path3));
    EXPECT_EQ((OperateMode::READ_MODE | OperateMode::WRITE_MODE),
        SandboxManagerShare::GetInstance().FindPermission(bundleName, userId, path4));
}

/**
 * @tc.name: ShareTest019
 * @tc.desc: set "rw" then use "r" to overwrite, write failed
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, ShareTest019, TestSize.Level0)
{
    std::string stringJson1 = R"({
        "share_files": {
            "scopes": [
                {
                    "path": "/base/haps",
                    "permission": "r+w"
                }
            ]
        }
    })";

    int32_t userId = 100;
    const std::string bundleName = "com.testshare";
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson1, bundleName, userId));

    std::string stringJson2 = R"({
        "share_files": {
            "scopes": [
                {
                    "path": "/base/haps",
                    "permission": "r"
                }
            ]
        }
    })";
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson2, bundleName, userId));

    PolicyInfo info;
    std::vector<PolicyInfo> policy;
    policy.emplace_back(info);
    info.path = "/storage/Users/currentUser/appdata/el2/base/com.testshare/haps";
    info.mode = OperateMode::WRITE_MODE;
    policy[0] = info;
    std::vector<uint32_t> setResult;
    SetInfo setInfo;
    setInfo.userId = userId;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().SetPolicy(g_mockToken, policy, 1, setResult, setInfo));
    ASSERT_EQ(1, setResult.size());
    EXPECT_EQ(SandboxRetType::INVALID_PATH, setResult[0]);
}

/**
 * @tc.name: ShareTest020
 * @tc.desc: set "rw" then use "r" to overwrite, read succ
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, ShareTest020, TestSize.Level0)
{
    std::string stringJson1 = R"({
        "share_files": {
            "scopes": [
                {
                    "path": "/base/haps",
                    "permission": "r+w"
                }
            ]
        }
    })";

    int32_t userId = 100;
    const std::string bundleName = "com.testshare";
    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson1, bundleName, userId));

    std::string stringJson2 = R"({
        "share_files": {
            "scopes": [
                {
                    "path": "/base/haps",
                    "permission": "r"
                }
            ]
        }
    })";
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson2, bundleName, userId));

    PolicyInfo info;
    std::vector<PolicyInfo> policy;
    policy.emplace_back(info);
    info.path = "/storage/Users/currentUser/appdata/el2/base/com.testshare/haps";
    info.mode = OperateMode::READ_MODE;
    policy[0] = info;
    std::vector<uint32_t> setResult;
    SetInfo setInfo;
    setInfo.userId = userId;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().SetPolicy(g_mockToken, policy, 1, setResult, setInfo));
    ASSERT_EQ(1, setResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, setResult[0]);
}

/**
 * @tc.name: ShareTest021
 * @tc.desc: set "rw" then set "r" to other userId, read succ
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, ShareTest021, TestSize.Level0)
{
    std::string stringJson1 = R"({
        "share_files": {
            "scopes": [
                {
                    "path": "/base/haps",
                    "permission": "r+w"
                }
            ]
        }
    })";
    int32_t userId = 100;
    const std::string bundleName = "com.testshare";
    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson1, bundleName, userId));

    std::string stringJson2 = R"({
        "share_files": {
            "scopes": [
                {
                    "path": "/base/haps",
                    "permission": "r"
                }
            ]
        }
    })";
    userId = 200;
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson2, bundleName, userId));

    PolicyInfo info;
    std::vector<PolicyInfo> policy;
    policy.emplace_back(info);
    info.path = "/storage/Users/currentUser/appdata/el2/base/com.testshare/haps";
    info.mode = OperateMode::WRITE_MODE;
    policy[0] = info;
    std::vector<uint32_t> setResult;
    SetInfo setInfo;
    setInfo.userId = 100;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().SetPolicy(g_mockToken, policy, 1, setResult, setInfo));
    ASSERT_EQ(1, setResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, setResult[0]);
}

/**
 * @tc.name: ShareTest022
 * @tc.desc: set path1 "rw" then set "r" to other path, write path1 succ
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, ShareTest022, TestSize.Level0)
{
    std::string stringJson1 = R"({
        "share_files": {
            "scopes": [
                {
                    "path": "/base/haps",
                    "permission": "r+w"
                }
            ]
        }
    })";
    int32_t userId = 100;
    const std::string bundleName = "com.testshare";
    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson1, bundleName, userId));

    std::string stringJson2 = R"({
        "share_files": {
            "scopes": [
                {
                    "path": "/base/files",
                    "permission": "r"
                }
            ]
        }
    })";
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson2, bundleName, userId));

    PolicyInfo info;
    std::vector<PolicyInfo> policy;
    policy.emplace_back(info);
    info.path = "/storage/Users/currentUser/appdata/el2/base/com.testshare/haps";
    info.mode = OperateMode::WRITE_MODE;
    policy[0] = info;
    std::vector<uint32_t> setResult;
    SetInfo setInfo;
    setInfo.userId = userId;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().SetPolicy(g_mockToken, policy, 1, setResult, setInfo));
    ASSERT_EQ(1, setResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, setResult[0]);
}

/**
 * @tc.name: ShareTest023
 * @tc.desc: set "w" then use "wr" to overwrite, w succ
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, ShareTest023, TestSize.Level0)
{
    std::string stringJson1 = R"({
        "share_files": {
            "scopes": [
                {
                    "path": "/base/haps",
                    "permission": "w"
                }
            ]
        }
    })";
    int32_t userId = 100;
    const std::string bundleName = "com.testshare";
    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
    EXPECT_EQ(INVALID_PARAMTER, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson1, bundleName, userId));

    std::string stringJson2 = R"({
        "share_files": {
            "scopes": [
                {
                    "path": "/base/haps",
                    "permission": "r+w"
                }
            ]
        }
    })";
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson2, bundleName, userId));

    PolicyInfo info;
    std::vector<PolicyInfo> policy;
    policy.emplace_back(info);
    info.path = "/storage/Users/currentUser/appdata/el2/base/com.testshare/haps";
    info.mode = OperateMode::WRITE_MODE;
    policy[0] = info;
    std::vector<uint32_t> setResult;
    SetInfo setInfo;
    setInfo.userId = userId;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().SetPolicy(g_mockToken, policy, 1, setResult, setInfo));
    ASSERT_EQ(1, setResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, setResult[0]);
}

/**
 * @tc.name: ShareTest024
 * @tc.desc: set "w" then use "r" to overwrite, then delete all, w succ
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, ShareTest024, TestSize.Level0)
{
    int32_t userId = 100;
    const std::string bundleName = "com.testshare";
    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
    std::string stringJson2 = R"({
        "share_files": {
            "scopes": [
                {
                    "path": "/base/haps",
                    "permission": "r"
                }
            ]
        }
    })";
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson2, bundleName, userId));
    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
    PolicyInfo info;
    std::vector<PolicyInfo> policy;
    policy.emplace_back(info);
    info.path = "/storage/Users/currentUser/appdata/el2/base/com.testshare/haps";
    info.mode = OperateMode::WRITE_MODE;
    policy[0] = info;
    std::vector<uint32_t> setResult;
    SetInfo setInfo;
    setInfo.userId = userId;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().SetPolicy(g_mockToken, policy, 1, setResult, setInfo));
    ASSERT_EQ(1, setResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, setResult[0]);
}

const size_t MAX_JSON_SIZE = 5 * 1024 * 1024;
/**
 * @tc.name: ShareTest026
 * @tc.desc: large json
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, ShareTest026, TestSize.Level0)
{
    std::string stringJson1 = R"({
        "share_files": {
            "scopes": [
                {
                    "path": "/base/haps",
                    "permission": "r+w"
                }
            ]
        }
    })";
    int32_t userId = 100;
    const std::string bundleName = "com.testshare";
    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson1, bundleName, userId));

    while (stringJson1.size() < MAX_JSON_SIZE + 1) {
        stringJson1 += ",{\"path\":\"/base/haps\",\"permission\":\"w\"}";
    }
    stringJson1.resize(MAX_JSON_SIZE + 1);
    stringJson1.back() = '}';
    EXPECT_EQ(INVALID_PARAMTER, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson1, bundleName, userId));
}

HWTEST_F(PolicyInfoManagerTest, ShareTest027, TestSize.Level0)
{
    int32_t userId = 100;
    const std::string bundleName = "com.testshare.el";
    // Test el1/el3/el5 format
    std::string stringJson1 = R"({"share_files":{"scopes":[{"path": "/el1/base/files", "permission": "r+w"}]}})";
    std::string stringJson2 = R"({"share_files":{"scopes":[{"path": "/el3/base/preferences", "permission": "r"}]}})";
    std::string stringJson3 = R"({"share_files":{"scopes":[{"path": "/el5/base/haps", "permission": "r+w"}]}})";

    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson1, bundleName, userId));
    const std::string path1 = "/storage/Users/currentUser/appdata/el1/base/com.testshare.el/files";
    EXPECT_EQ((OperateMode::READ_MODE | OperateMode::WRITE_MODE),
        SandboxManagerShare::GetInstance().FindPermission(bundleName, userId, path1));

    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson2, bundleName, userId));
    const std::string path2 = "/storage/Users/currentUser/appdata/el3/base/com.testshare.el/preferences";
    EXPECT_EQ(OperateMode::READ_MODE, SandboxManagerShare::GetInstance().FindPermission(bundleName, userId, path2));

    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson3, bundleName, userId));
    const std::string path3 = "/storage/Users/currentUser/appdata/el5/base/com.testshare.el/haps";
    EXPECT_EQ((OperateMode::READ_MODE | OperateMode::WRITE_MODE),
        SandboxManagerShare::GetInstance().FindPermission(bundleName, userId, path3));

    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
}

HWTEST_F(PolicyInfoManagerTest, ShareTest028, TestSize.Level0)
{
    int32_t userId = 100;
    const std::string bundleName = "com.testshare.dist";
    std::string stringJson1 = R"({"share_files":{"scopes":[{"path": "/el4/tmp", "permission": "r"}]}})";

    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson1, bundleName, userId));
    const std::string path1 = "/storage/Users/currentUser/appdata/el4/tmp/com.testshare.dist";
    EXPECT_EQ(OperateMode::READ_MODE, SandboxManagerShare::GetInstance().FindPermission(bundleName, userId, path1));
    const std::string path2 = "/storage/Users/currentUser/appdata/el4/tmp/com.testshare.dist/data";
    EXPECT_EQ(OperateMode::READ_MODE, SandboxManagerShare::GetInstance().FindPermission(bundleName, userId, path2));

    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
}

HWTEST_F(PolicyInfoManagerTest, ShareTest029, TestSize.Level0)
{
    int32_t userId = 100;
    const std::string bundleName = "com.testshare.invalid";
    // Test invalid EL levels (el0/el6/el9/el10)
    std::string stringJson1 = R"({"share_files":{"scopes":[{"path": "/el0/base/files", "permission": "r+w"}]}})";
    std::string stringJson2 = R"({"share_files":{"scopes":[{"path": "/el6/base/files", "permission": "r+w"}]}})";
    std::string stringJson3 = R"({"share_files":{"scopes":[{"path": "/el9/base/files", "permission": "r+w"}]}})";
    std::string stringJson4 = R"({"share_files":{"scopes":[{"path": "/el10/base/files", "permission": "r+w"}]}})";

    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
    EXPECT_EQ(INVALID_PARAMTER, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson1, bundleName, userId));
    EXPECT_EQ(ShareStatus::SHARE_BUNDLE_UNSET, SandboxManagerShare::GetInstance().FindPermission(bundleName, userId,
        "/storage/Users/currentUser/appdata/el0/base/com.testshare.invalid/files"));

    EXPECT_EQ(INVALID_PARAMTER, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson2, bundleName, userId));
    EXPECT_EQ(ShareStatus::SHARE_BUNDLE_UNSET, SandboxManagerShare::GetInstance().FindPermission(bundleName, userId,
        "/storage/Users/currentUser/appdata/el6/base/com.testshare.invalid/files"));

    EXPECT_EQ(INVALID_PARAMTER, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson3, bundleName, userId));
    EXPECT_EQ(ShareStatus::SHARE_BUNDLE_UNSET, SandboxManagerShare::GetInstance().FindPermission(bundleName, userId,
        "/storage/Users/currentUser/appdata/el9/base/com.testshare.invalid/files"));

    EXPECT_EQ(INVALID_PARAMTER, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson4, bundleName, userId));
    EXPECT_EQ(ShareStatus::SHARE_BUNDLE_UNSET, SandboxManagerShare::GetInstance().FindPermission(bundleName, userId,
        "/storage/Users/currentUser/appdata/el10/base/com.testshare.invalid/files"));

    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
}

HWTEST_F(PolicyInfoManagerTest, ShareTest030, TestSize.Level0)
{
    int32_t userId = 100;
    const std::string bundleName = "com.testshare.invalid2";
    // Test invalid second parts
    std::string stringJson1 = R"({"share_files":{"scopes":[{"path": "/el2/invalidtype/files", "permission": "r+w"}]}})";
    std::string stringJson2 = R"({"share_files":{"scopes":[{"path": "/el2/files", "permission": "r+w"}]}})";

    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson1, bundleName, userId));
    EXPECT_EQ((OperateMode::READ_MODE | OperateMode::WRITE_MODE),
        SandboxManagerShare::GetInstance().FindPermission(bundleName, userId,
        "/storage/Users/currentUser/appdata/el2/invalidtype/com.testshare.invalid2/files"));

    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson2, bundleName, userId));
    EXPECT_EQ((OperateMode::READ_MODE | OperateMode::WRITE_MODE),
        SandboxManagerShare::GetInstance().FindPermission(bundleName, userId,
        "/storage/Users/currentUser/appdata/el2/files/com.testshare.invalid2/files"));

    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
}

HWTEST_F(PolicyInfoManagerTest, ShareTest031, TestSize.Level0)
{
    int32_t userId = 100;
    const std::string bundleName = "com.testshare.security";
    // Test path traversal attacks (..)
    std::string stringJson1 = R"({"share_files":{"scopes":[{"path": "/base/../test", "permission": "r+w"}]}})";
    std::string stringJson2 = R"({"share_files":{"scopes":[{"path": "/el2/base/../files", "permission": "r+w"}]}})";
    std::string stringJson3 = R"({"share_files":{"scopes":[{"path": "/base/files/..", "permission": "r+w"}]}})";
    std::string stringJson4 = R"({"share_files":{"scopes":[{"path": "/base/test/../files", "permission": "r+w"}]}})";
    std::string stringJson5 = R"({"share_files":{"scopes":[{"path": "/base/test/..a/files", "permission": "r+w"}]}})";
    std::string stringJson6 = R"({"share_files":{"scopes":[{"path": "/el2/base/a../files", "permission": "r+w"}]}})";

    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
    EXPECT_EQ(INVALID_PARAMTER, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson1, bundleName, userId));
    EXPECT_EQ(ShareStatus::SHARE_BUNDLE_UNSET, SandboxManagerShare::GetInstance().FindPermission(bundleName, userId,
        "/storage/Users/currentUser/appdata/el2/test/com.testshare.security/test"));

    EXPECT_EQ(INVALID_PARAMTER, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson2, bundleName, userId));
    EXPECT_EQ(ShareStatus::SHARE_BUNDLE_UNSET, SandboxManagerShare::GetInstance().FindPermission(bundleName, userId,
        "/storage/Users/currentUser/appdata/el2/base/com.testshare.security/../files"));

    EXPECT_EQ(INVALID_PARAMTER, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson3, bundleName, userId));
    EXPECT_EQ(ShareStatus::SHARE_BUNDLE_UNSET, SandboxManagerShare::GetInstance().FindPermission(bundleName, userId,
        "/storage/Users/currentUser/appdata/el2/base/com.testshare.security/files/.."));

    EXPECT_EQ(INVALID_PARAMTER, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson4, bundleName, userId));
    EXPECT_EQ(ShareStatus::SHARE_BUNDLE_UNSET, SandboxManagerShare::GetInstance().FindPermission(bundleName, userId,
        "/storage/Users/currentUser/appdata/el2/base/com.testshare.security/test/../files"));

    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson5, bundleName, userId));
    EXPECT_EQ((OperateMode::READ_MODE | OperateMode::WRITE_MODE),
        SandboxManagerShare::GetInstance().FindPermission(bundleName, userId,
        "/storage/Users/currentUser/appdata/el2/base/com.testshare.security/test/..a/files/tmp"));

    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson6, bundleName, userId));
    EXPECT_EQ((OperateMode::READ_MODE | OperateMode::WRITE_MODE),
        SandboxManagerShare::GetInstance().FindPermission(bundleName, userId,
        "/storage/Users/currentUser/appdata/el2/base/com.testshare.security/a../files/b.."));
    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
}

HWTEST_F(PolicyInfoManagerTest, ShareTest032, TestSize.Level0)
{
    int32_t userId = 100;
    const std::string bundleName = "com.testshare.parts";
    std::string stringJson1 = R"({"share_files":{"scopes":[{"path": "/el2/base", "permission": "r+w"}]}})";
    std::string stringJson2 = R"({"share_files":{"scopes":[{"path": "/el3/base/test", "permission": "r"}]}})";
    std::string stringJson3 =
        R"({"share_files":{"scopes":[{"path": "/el1/distributedfiles/test/subdir", "permission": "r+w"}]}})";
    std::string stringJson4 =
        R"({"share_files":{"scopes":[{"path": "/el1/base/3/4/5/6/7/8/9/a", "permission": "r+w"}]}})";
    std::string stringJson5 =
        R"({"share_files":{"scopes":[{"path": "/el1/base/3/4/5/6/7/8/9/a/b", "permission": "r+w"}]}})";

    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson1, bundleName, userId));
    const std::string path1 = "/storage/Users/currentUser/appdata/el2/base/com.testshare.parts";
    EXPECT_EQ((OperateMode::READ_MODE | OperateMode::WRITE_MODE),
        SandboxManagerShare::GetInstance().FindPermission(bundleName, userId, path1));

    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson2, bundleName, userId));
    const std::string path2 = "/storage/Users/currentUser/appdata/el3/base/com.testshare.parts/test";
    EXPECT_EQ(OperateMode::READ_MODE, SandboxManagerShare::GetInstance().FindPermission(bundleName, userId, path2));

    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson3, bundleName, userId));
    const std::string path3 = "/storage/Users/currentUser/appdata/el1/distributedfiles/com.testshare.parts/test/subdir";
    EXPECT_EQ((OperateMode::READ_MODE | OperateMode::WRITE_MODE),
        SandboxManagerShare::GetInstance().FindPermission(bundleName, userId, path3));

    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson4, bundleName, userId));
    const std::string path4 = "/storage/Users/currentUser/appdata/el1/base/com.testshare.parts/3/4/5/6/7/8/9/a";
    EXPECT_EQ((OperateMode::READ_MODE | OperateMode::WRITE_MODE),
        SandboxManagerShare::GetInstance().FindPermission(bundleName, userId, path3));

    EXPECT_EQ(INVALID_PARAMTER, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson5, bundleName, userId));
    const std::string path5 = "/storage/Users/currentUser/appdata/el1/base/com.testshare.parts/3/4/5/6/7/8/9/a/b";
    EXPECT_EQ(ShareStatus::SHARE_BUNDLE_UNSET,
        SandboxManagerShare::GetInstance().FindPermission(bundleName, userId, path3));

    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
}

HWTEST_F(PolicyInfoManagerTest, ShareTest033, TestSize.Level0)
{
    int32_t userId = 100;
    const std::string bundleName = "com.testshare.legacy";
    // Test legacy /base format compatibility
    std::string stringJson1 = R"({"share_files":{"scopes":[{"path": "/base/files", "permission": "r+w"}]}})";
    std::string stringJson2 = R"({"share_files":{"scopes":[{"path": "/base/preferences", "permission": "r"}]}})";
    std::string stringJson3 = R"({"share_files":{"scopes":[{"path": "/base/haps", "permission": "r+w"}]}})";
    std::string stringJson4 = R"({"share_files":{"scopes":[{"path": "/base/custom/dir", "permission": "r+w"}]}})";

    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson1, bundleName, userId));
    EXPECT_EQ((OperateMode::READ_MODE | OperateMode::WRITE_MODE),
        SandboxManagerShare::GetInstance().FindPermission(bundleName, userId,
        "/storage/Users/currentUser/appdata/el2/base/com.testshare.legacy/files"));

    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson2, bundleName, userId));
    EXPECT_EQ(OperateMode::READ_MODE, SandboxManagerShare::GetInstance().FindPermission(bundleName, userId,
        "/storage/Users/currentUser/appdata/el2/base/com.testshare.legacy/preferences"));

    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson3, bundleName, userId));
    EXPECT_EQ((OperateMode::READ_MODE | OperateMode::WRITE_MODE),
        SandboxManagerShare::GetInstance().FindPermission(bundleName, userId,
        "/storage/Users/currentUser/appdata/el2/base/com.testshare.legacy/haps"));

    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson4, bundleName, userId));
    EXPECT_EQ((OperateMode::READ_MODE | OperateMode::WRITE_MODE),
        SandboxManagerShare::GetInstance().FindPermission(bundleName, userId,
        "/storage/Users/currentUser/appdata/el2/base/com.testshare.legacy/custom/dir"));

    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
}

HWTEST_F(PolicyInfoManagerTest, ShareTest034, TestSize.Level0)
{
    int32_t userId = 100;
    const std::string bundleName = "com.testshare.atomic";
    std::string stringJson1 =
        R"({"share_files":{"scopes":[{"path": "/base/files", "permission": "r+w"},
        {"path": "/el9/base/test", "permission": "r+w"}]}})";

    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
    int32_t ret = SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson1, bundleName, userId);
    EXPECT_EQ(INVALID_PARAMTER, ret);

    EXPECT_EQ(ShareStatus::SHARE_BUNDLE_UNSET, SandboxManagerShare::GetInstance().FindPermission(bundleName, userId,
        "/storage/Users/currentUser/appdata/el2/base/com.testshare.atomic/files"));
    EXPECT_EQ(ShareStatus::SHARE_BUNDLE_UNSET, SandboxManagerShare::GetInstance().FindPermission(bundleName, userId,
        "/storage/Users/currentUser/appdata/el9/base/com.testshare.atomic/test"));

    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
}

HWTEST_F(PolicyInfoManagerTest, ShareTest035, TestSize.Level0)
{
    int32_t userId = 100;
    const std::string bundleName = "com.testshare.atomic2";
    // Test atomic rollback: valid path + path traversal (..)
    std::string stringJson1 =
        R"({"share_files":{"scopes":[{"path": "/el2/base/files", "permission": "r+w"},
        {"path": "/base/../test", "permission": "r+w"}]}})";

    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
    int32_t ret = SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson1, bundleName, userId);
    EXPECT_EQ(INVALID_PARAMTER, ret);

    EXPECT_EQ(ShareStatus::SHARE_BUNDLE_UNSET, SandboxManagerShare::GetInstance().FindPermission(bundleName, userId,
        "/storage/Users/currentUser/appdata/el2/base/com.testshare.atomic2/files"));
    EXPECT_EQ(ShareStatus::SHARE_BUNDLE_UNSET, SandboxManagerShare::GetInstance().FindPermission(bundleName, userId,
        "/storage/Users/currentUser/appdata/el2/test/com.testshare.atomic2/test"));

    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
}

HWTEST_F(PolicyInfoManagerTest, ShareTest036, TestSize.Level0)
{
    int32_t userId = 100;
    const std::string bundleName = "com.testshare.atomic3";
    // Test all valid paths: should succeed
    std::string stringJson1 =
        R"({"share_files":{"scopes":[{"path": "/el2/base/files", "permission": "r+w"},
        {"path": "/el3/base/preferences", "permission": "r"},
        {"path": "/el1/distributedfiles/test", "permission": "r+w"}]}})";

    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
    int32_t ret = SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson1, bundleName, userId);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);

    EXPECT_EQ((OperateMode::READ_MODE | OperateMode::WRITE_MODE),
        SandboxManagerShare::GetInstance().FindPermission(bundleName, userId,
        "/storage/Users/currentUser/appdata/el2/base/com.testshare.atomic3/files"));
    EXPECT_EQ(OperateMode::READ_MODE, SandboxManagerShare::GetInstance().FindPermission(bundleName, userId,
        "/storage/Users/currentUser/appdata/el3/base/com.testshare.atomic3/preferences"));
    EXPECT_EQ((OperateMode::READ_MODE | OperateMode::WRITE_MODE),
        SandboxManagerShare::GetInstance().FindPermission(bundleName, userId,
        "/storage/Users/currentUser/appdata/el1/distributedfiles/com.testshare.atomic3/test"));

    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
}

HWTEST_F(PolicyInfoManagerTest, ShareTest037, TestSize.Level0)
{
    // Configure: /el2/cloud/data
    // Should authorize: /el2/cloud/data/xxx (subdirectory)
    std::string stringJson = R"({"share_files":{"scopes":[{"path": "/el2/cloud/data", "permission": "r+w"}]}})";
    int32_t userId = 100;
    const std::string bundleName = "com.testshare.prefix";

    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson, bundleName, userId));

    // Exact match should succeed
    const std::string exactPath = "/storage/Users/currentUser/appdata/el2/cloud/com.testshare.prefix/data";
    EXPECT_EQ((OperateMode::READ_MODE | OperateMode::WRITE_MODE),
        SandboxManagerShare::GetInstance().FindPermission(bundleName, userId, exactPath));

    // Prefix match (subdirectory) should succeed
    const std::string subPath = "/storage/Users/currentUser/appdata/el2/cloud/com.testshare.prefix/data/subdir/file";
    EXPECT_EQ((OperateMode::READ_MODE | OperateMode::WRITE_MODE),
        SandboxManagerShare::GetInstance().FindPermission(bundleName, userId, subPath));

    // Deeper subpath should succeed
    const std::string deepPath = "/storage/Users/currentUser/appdata/el2/cloud/com.testshare.prefix/data/a/b/c/d";
    EXPECT_EQ((OperateMode::READ_MODE | OperateMode::WRITE_MODE),
        SandboxManagerShare::GetInstance().FindPermission(bundleName, userId, deepPath));

    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
}

HWTEST_F(PolicyInfoManagerTest, ShareTest038, TestSize.Level0)
{
    // Test deep path: /el2/cloud/data/a/b/c
    std::string stringJson = R"({"share_files":{"scopes":[{"path": "/el2/cloud/data/a/b/c", "permission": "r"}]}})";
    int32_t userId = 100;
    const std::string bundleName = "com.testshare.deep";

    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson, bundleName, userId));

    // Complete deep path should be correctly composed and matched
    const std::string deepPath = "/storage/Users/currentUser/appdata/el2/cloud/com.testshare.deep/data/a/b/c";
    EXPECT_EQ(OperateMode::READ_MODE,
        SandboxManagerShare::GetInstance().FindPermission(bundleName, userId, deepPath));

    // Subdirectory should also be authorized
    const std::string subPath = "/storage/Users/currentUser/appdata/el2/cloud/com.testshare.deep/data/a/b/c/d";
    EXPECT_EQ(OperateMode::READ_MODE,
        SandboxManagerShare::GetInstance().FindPermission(bundleName, userId, subPath));

    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
}

HWTEST_F(PolicyInfoManagerTest, ShareTest039, TestSize.Level0)
{
    int32_t userId = 100;
    const std::string bundleName = "com.testshare.limit";
    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);

    // Build 21 valid path configurations (exceeds limit)
    std::string stringJson = R"({"share_files":{"scopes":[)";
    for (int i = 0; i < 21; i++) {
        if (i > 0) stringJson += ",";
        stringJson += R"({"path": "/base/test)" + std::to_string(i) + R"(", "permission": "r+w"})";
    }
    stringJson += "]}}";

    // Should fail (exceeds 20 limit)
    EXPECT_EQ(INVALID_PARAMTER,
        SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson, bundleName, userId));

    // Verify rollback: all configurations should be cleared
    EXPECT_EQ(ShareStatus::SHARE_BUNDLE_UNSET,
        SandboxManagerShare::GetInstance().FindPermission(bundleName, userId,
            "/storage/Users/currentUser/appdata/el2/base/com.testshare.limit/test0"));

    // Test exactly 20 configurations (should succeed)
    stringJson = R"({"share_files":{"scopes":[)";
    for (int i = 0; i < 20; i++) {
        if (i > 0) stringJson += ",";
        stringJson += R"({"path": "/base/path)" + std::to_string(i) + R"(", "permission": "r+w"})";
    }
    stringJson += "]}}";

    EXPECT_EQ(SANDBOX_MANAGER_OK,
        SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson, bundleName, userId));

    // Verify configuration succeeded
    EXPECT_EQ((OperateMode::READ_MODE | OperateMode::WRITE_MODE),
        SandboxManagerShare::GetInstance().FindPermission(bundleName, userId,
            "/storage/Users/currentUser/appdata/el2/base/com.testshare.limit/path0"));

    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
}

HWTEST_F(PolicyInfoManagerTest, ShareTest040, TestSize.Level0)
{
    int32_t userId = 100;
    const std::string bundleName = "com.testshare.boundary";

    // Configure: /el2/cloud/data_backup
    std::string stringJson = R"({"share_files":{"scopes":[{"path": "/el2/cloud/data_backup", "permission": "r+w"}]}})";
    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson, bundleName, userId));

    // Subpath of data_backup should succeed
    const std::string validPath = "/storage/Users/currentUser/appdata/el2/cloud/com.testshare.boundary/data_backup/1";
    EXPECT_EQ((OperateMode::READ_MODE | OperateMode::WRITE_MODE),
        SandboxManagerShare::GetInstance().FindPermission(bundleName, userId, validPath));

    // data_backup2 (different path) should fail
    const std::string invalidPath = "/storage/Users/currentUser/appdata/el2/cloud/com.testshare.boundary/data_backup2";
    EXPECT_EQ(ShareStatus::SHARE_PATH_UNSET,
        SandboxManagerShare::GetInstance().FindPermission(bundleName, userId, invalidPath));

    // data (prefix but not complete path) should fail
    const std::string prefixOnlyPath = "/storage/Users/currentUser/appdata/el2/cloud/com.testshare.boundary/data";
    EXPECT_EQ(ShareStatus::SHARE_PATH_UNSET,
        SandboxManagerShare::GetInstance().FindPermission(bundleName, userId, prefixOnlyPath));

    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);
}

/**
 * @tc.name: ShareTest041
 * @tc.desc: set sharemap /el2/path1, then setpolciy /el2/path2 failed
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, ShareTest041, TestSize.Level0)
{
    int32_t userId = 100;
    const std::string bundleName = "com.testshare";
    SandboxManagerShare::GetInstance().DeleteByBundleName(bundleName);

    PolicyInfo info;
    std::vector<PolicyInfo> policy;
    policy.emplace_back(info);
    info.path = "/storage/Users/currentUser/appdata/el2/test1/com.testshare";
    info.mode = OperateMode::WRITE_MODE;
    policy[0] = info;
    std::vector<uint32_t> setResult;
    SetInfo setInfo;
    setInfo.userId = userId;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().SetPolicy(g_mockToken, policy, 1, setResult, setInfo));
    ASSERT_EQ(1, setResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, setResult[0]);

    std::string stringJson = R"({"share_files":{"scopes":[{"path": "/el2/test2", "permission": "r+w"}]}})";
    EXPECT_EQ(SANDBOX_MANAGER_OK, SandboxManagerShare::GetInstance().TransAndSetToMap(stringJson, bundleName, userId));
    info.path = "/storage/Users/currentUser/appdata/el2/test2/com.testshare";
    info.mode = OperateMode::WRITE_MODE;
    policy[0] = info;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().SetPolicy(g_mockToken, policy, 1, setResult, setInfo));
    ASSERT_EQ(1, setResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, setResult[0]);

    info.path = "/storage/Users/currentUser/appdata/el2/test3/com.testshare";
    info.mode = OperateMode::WRITE_MODE;
    policy[0] = info;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().SetPolicy(g_mockToken, policy, 1, setResult, setInfo));
    ASSERT_EQ(1, setResult.size());
    EXPECT_EQ(SandboxRetType::INVALID_PATH, setResult[0]);
}
#endif

/**
 * @tc.name: PersistentPreserveTest001
 * @tc.desc: Test SaveBundlePersistentPolicies and DeleteBundlePersistentPolicies
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, PersistentPreserveTest001, TestSize.Level0)
{
    // Clean up first
    GenericValues conditions;
    SandboxManagerRdb::GetInstance().Remove(SANDBOX_MANAGER_BUNDLE_PERSISTENT_POLICY, conditions);

    // Test SaveBundlePersistentPolicies
    std::string bundleName = "test.bundle.preserve";
    int32_t userId = 100;
    std::string appIdentifier = "test.bundle.preserve";
    uint32_t tokenId = 12345;

    int32_t ret = PersistentPreserve::SaveBundlePersistentPolicies(bundleName, userId, appIdentifier, tokenId,
        MAIN_MODE_MAIN_APP_INDEX);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);

    // Verify the record was saved
    GenericValues findConditions;
    findConditions.Put(PolicyFiledConst::FIELD_APPIDENTIFIER, appIdentifier);
    findConditions.Put(PolicyFiledConst::FIELD_USERID, userId);

    GenericValues symbols;
    symbols.Put(PolicyFiledConst::FIELD_APPIDENTIFIER, std::string("="));
    symbols.Put(PolicyFiledConst::FIELD_USERID, std::string("="));

    std::vector<GenericValues> dbResult;
    ret = SandboxManagerRdb::GetInstance().Find(SANDBOX_MANAGER_BUNDLE_PERSISTENT_POLICY,
        findConditions, symbols, dbResult);
    EXPECT_EQ(SandboxManagerRdb::SUCCESS, ret);
    EXPECT_EQ(1, dbResult.size());
    EXPECT_EQ(bundleName, dbResult[0].GetString(PolicyFiledConst::FIELD_BUNDLENAME));
    EXPECT_EQ(tokenId, static_cast<uint32_t>(dbResult[0].GetInt(PolicyFiledConst::FIELD_ORIGINAL_TOKENID)));

    // Test DeleteBundlePersistentPolicies
    ret = PersistentPreserve::DeleteBundlePersistentPolicies(appIdentifier, userId, MAIN_MODE_MAIN_APP_INDEX);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);

    // Verify the record was deleted
    dbResult.clear();
    ret = SandboxManagerRdb::GetInstance().Find(SANDBOX_MANAGER_BUNDLE_PERSISTENT_POLICY,
        findConditions, symbols, dbResult);
    EXPECT_EQ(SandboxManagerRdb::SUCCESS, ret);
    EXPECT_EQ(0, dbResult.size());

    // Clean up
    SandboxManagerRdb::GetInstance().Remove(SANDBOX_MANAGER_BUNDLE_PERSISTENT_POLICY, conditions);
}

/**
 * @tc.name: PersistentPreserveTest002
 * @tc.desc: Test SaveBundlePersistentPolicies with invalid parameters
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, PersistentPreserveTest002, TestSize.Level0)
{
    // Test with empty appIdentifier
    int32_t ret = PersistentPreserve::SaveBundlePersistentPolicies("test.bundle", 100, "", 12345,
        MAIN_MODE_MAIN_APP_INDEX);
    EXPECT_EQ(INVALID_PARAMTER, ret);
}

/**
 * @tc.name: PersistentPreserveTest003
 * @tc.desc: Test RestoreBundlePersistentPolicies with full workflow
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, PersistentPreserveTest003, TestSize.Level0)
{
    GenericValues conditions;
    SandboxManagerRdb::GetInstance().Remove(SANDBOX_MANAGER_BUNDLE_PERSISTENT_POLICY, conditions);
    SandboxManagerRdb::GetInstance().Remove(SANDBOX_MANAGER_PERSISTED_POLICY, conditions);

    std::string bundleName = "test.bundle.restore";
    int32_t userId = 100;
    std::string appIdentifier = "test.bundle.restore";
    uint32_t originalTokenId = 11111;
    uint32_t newTokenId = 22222;

    GenericValues policy1;
    policy1.Put(PolicyFiledConst::FIELD_TOKENID, static_cast<int32_t>(originalTokenId));
    policy1.Put(PolicyFiledConst::FIELD_PATH, "/data/test/restore1");
    policy1.Put(PolicyFiledConst::FIELD_MODE, static_cast<int64_t>(OperateMode::READ_MODE));
    policy1.Put(PolicyFiledConst::FIELD_DEPTH, static_cast<int32_t>(3));
    policy1.Put(PolicyFiledConst::FIELD_FLAG, static_cast<int32_t>(0));
    GenericValues policy2;
    policy2.Put(PolicyFiledConst::FIELD_TOKENID, static_cast<int32_t>(originalTokenId));
    policy2.Put(PolicyFiledConst::FIELD_PATH, "/data/test/restore2");
    policy2.Put(PolicyFiledConst::FIELD_MODE, static_cast<int64_t>(OperateMode::WRITE_MODE));
    policy2.Put(PolicyFiledConst::FIELD_DEPTH, static_cast<int32_t>(3));
    policy2.Put(PolicyFiledConst::FIELD_FLAG, static_cast<int32_t>(0));
    std::vector<GenericValues> policies = {policy1, policy2};
    int32_t ret = SandboxManagerRdb::GetInstance().Add(SANDBOX_MANAGER_PERSISTED_POLICY, policies);
    EXPECT_EQ(SandboxManagerRdb::SUCCESS, ret);

    ret = PersistentPreserve::SaveBundlePersistentPolicies(bundleName, userId, appIdentifier, originalTokenId,
        MAIN_MODE_MAIN_APP_INDEX);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
    ret = PersistentPreserve::RestoreBundlePersistentPolicies(appIdentifier, userId, newTokenId, bundleName,
        MAIN_MODE_MAIN_APP_INDEX);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);

    GenericValues newTokenConditions;
    newTokenConditions.Put(PolicyFiledConst::FIELD_TOKENID, static_cast<int32_t>(newTokenId));
    GenericValues newTokenSymbols;
    newTokenSymbols.Put(PolicyFiledConst::FIELD_TOKENID, std::string("="));
    std::vector<GenericValues> restoredPolicies;
    ret = SandboxManagerRdb::GetInstance().Find(SANDBOX_MANAGER_PERSISTED_POLICY,
        newTokenConditions, newTokenSymbols, restoredPolicies);
    EXPECT_EQ(SandboxManagerRdb::SUCCESS, ret);
    EXPECT_EQ(2, restoredPolicies.size());

    GenericValues oldTokenConditions;
    oldTokenConditions.Put(PolicyFiledConst::FIELD_TOKENID, static_cast<int32_t>(originalTokenId));
    std::vector<GenericValues> oldPolicies;
    ret = SandboxManagerRdb::GetInstance().Find(SANDBOX_MANAGER_PERSISTED_POLICY,
        oldTokenConditions, newTokenSymbols, oldPolicies);
    EXPECT_EQ(SandboxManagerRdb::SUCCESS, ret);
    EXPECT_EQ(0, oldPolicies.size());

    ret = PersistentPreserve::DeleteBundlePersistentPolicies(appIdentifier, userId, MAIN_MODE_MAIN_APP_INDEX);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
}

/**
 * @tc.name: PersistentPreserveTest004
 * @tc.desc: Test RestoreBundlePersistentPolicies with no bundle record
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, PersistentPreserveTest004, TestSize.Level0)
{
    // Clean up first
    GenericValues conditions;
    SandboxManagerRdb::GetInstance().Remove(SANDBOX_MANAGER_BUNDLE_PERSISTENT_POLICY, conditions);

    // Test restore with non-existent app identifier
    std::string appIdentifier = "non.existent.app";
    int32_t userId = 100;
    uint32_t newTokenId = 22222;

    int32_t ret = PersistentPreserve::RestoreBundlePersistentPolicies(appIdentifier, userId, newTokenId, "test.bundle",
        MAIN_MODE_MAIN_APP_INDEX);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret); // Should return OK when no record found

    // Clean up
    SandboxManagerRdb::GetInstance().Remove(SANDBOX_MANAGER_BUNDLE_PERSISTENT_POLICY, conditions);
}

/**
 * @tc.name: PersistentPreserveTest005
 * @tc.desc: Test RestoreBundlePersistentPolicies with invalid parameters
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, PersistentPreserveTest005, TestSize.Level0)
{
    // Test with empty appIdentifier
    int32_t ret = PersistentPreserve::RestoreBundlePersistentPolicies("", 100, 22222, "test.bundle",
        MAIN_MODE_MAIN_APP_INDEX);
    EXPECT_EQ(INVALID_PARAMTER, ret);
}

/**
 * @tc.name: PersistentPreserveTest006
 * @tc.desc: Test RestoreBundlePersistentPolicies with no persisted policies
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, PersistentPreserveTest006, TestSize.Level0)
{
    // Clean up first
    GenericValues conditions;
    SandboxManagerRdb::GetInstance().Remove(SANDBOX_MANAGER_BUNDLE_PERSISTENT_POLICY, conditions);
    SandboxManagerRdb::GetInstance().Remove(SANDBOX_MANAGER_PERSISTED_POLICY, conditions);

    std::string bundleName = "test.bundle.nopolicies";
    int32_t userId = 100;
    std::string appIdentifier = "test.bundle.nopolicies";
    uint32_t originalTokenId = 33333;
    uint32_t newTokenId = 44444;

    // Save bundle persistent policy but no persisted policies
    int32_t ret = PersistentPreserve::SaveBundlePersistentPolicies(bundleName, userId, appIdentifier, originalTokenId,
        MAIN_MODE_MAIN_APP_INDEX);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);

    // Restore should succeed even with no policies
    ret = PersistentPreserve::RestoreBundlePersistentPolicies(appIdentifier, userId, newTokenId, bundleName,
        MAIN_MODE_MAIN_APP_INDEX);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);

    // Clean up
    SandboxManagerRdb::GetInstance().Remove(SANDBOX_MANAGER_BUNDLE_PERSISTENT_POLICY, conditions);
    SandboxManagerRdb::GetInstance().Remove(SANDBOX_MANAGER_PERSISTED_POLICY, conditions);
}

/**
 * @tc.name: PersistentPreserveTest013
 * @tc.desc: Test FindBundleRecord with duplicate records - should use latest and delete old ones
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, PersistentPreserveTest013, TestSize.Level0)
{
    GenericValues conditions;
    int64_t currentTime = static_cast<int64_t>(time(nullptr));
    std::string appIdentifier = "test.bundle.duplicate";
    int32_t userId = 100;

    // Create 3 bundle records with same appIdentifier but different timestamps
    std::vector<GenericValues> duplicateBundles;
    for (int i = 0; i < 3; i++) {
        GenericValues bundle;
        bundle.Put(PolicyFiledConst::FIELD_BUNDLENAME, std::string("test.bundle.dup") + std::to_string(i));
        bundle.Put(PolicyFiledConst::FIELD_USERID, userId);
        bundle.Put(PolicyFiledConst::FIELD_APPIDENTIFIER, appIdentifier);
        bundle.Put(PolicyFiledConst::FIELD_ORIGINAL_TOKENID, static_cast<int32_t>(90000 + i));
        bundle.Put(PolicyFiledConst::FIELD_TIMESTAMP, static_cast<int64_t>(currentTime - ((2 - i) * 5 * 24 * 60 * 60)));
        bundle.Put(PolicyFiledConst::FIELD_APPINDEX, MAIN_MODE_MAIN_APP_INDEX);
        duplicateBundles.push_back(bundle);
    }
    int32_t ret = SandboxManagerRdb::GetInstance().Add(SANDBOX_MANAGER_BUNDLE_PERSISTENT_POLICY, duplicateBundles);
    EXPECT_EQ(SandboxManagerRdb::SUCCESS, ret);

    // Call FindBundleRecord - should use latest record and delete old ones
    GenericValues bundleRecord;
    ret = PersistentPreserve::FindBundleRecord(appIdentifier, userId, MAIN_MODE_MAIN_APP_INDEX, bundleRecord);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
    EXPECT_FALSE(bundleRecord.GetAllKeys().empty());

    // Verify latest record (tokenId = 90002) is used
    uint32_t actualTokenId = static_cast<uint32_t>(bundleRecord.GetInt(PolicyFiledConst::FIELD_ORIGINAL_TOKENID));
    EXPECT_EQ(90002u, actualTokenId);

    // Verify only 1 record remains (old ones deleted)
    GenericValues findConditions;
    findConditions.Put(PolicyFiledConst::FIELD_APPIDENTIFIER, appIdentifier);
    findConditions.Put(PolicyFiledConst::FIELD_USERID, userId);
    GenericValues symbols;
    symbols.Put(PolicyFiledConst::FIELD_APPIDENTIFIER, std::string("="));
    symbols.Put(PolicyFiledConst::FIELD_USERID, std::string("="));
    std::vector<GenericValues> afterFind;
    ret = SandboxManagerRdb::GetInstance().Find(SANDBOX_MANAGER_BUNDLE_PERSISTENT_POLICY,
        findConditions, symbols, afterFind);
    EXPECT_EQ(SandboxManagerRdb::SUCCESS, ret);
    EXPECT_EQ(1, afterFind.size());

    SandboxManagerRdb::GetInstance().Remove(SANDBOX_MANAGER_BUNDLE_PERSISTENT_POLICY, conditions);
    SandboxManagerRdb::GetInstance().Remove(SANDBOX_MANAGER_PERSISTED_POLICY, conditions);
}

/**
 * @tc.name: GetSharedDirectoryInfoTest001
 * @tc.desc: Test GetSharedDirectoryInfo interface call
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, GetSharedDirectoryInfoTest001, TestSize.Level0)
{
    int32_t userId = 100;
    std::vector<SharedDirectoryInfo> result;
    int32_t ret = PolicyInfoManager::GetInstance().GetSharedDirectoryInfo(result, userId);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
}

/**
 * @tc.name: GrantSharedDirectoryPermissionTest001
 * @tc.desc: Test GrantSharedDirectoryPermission interface call
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, GrantSharedDirectoryPermissionTest001, TestSize.Level0)
{
    int32_t userId = 100;
    int32_t ret = PolicyInfoManager::GetInstance().GrantSharedDirectoryPermission(g_mockToken, userId);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
}

/**
 * @tc.name: RevokeSharedDirectoryPermissionTest001
 * @tc.desc: Test RevokeSharedDirectoryPermission interface call
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, RevokeSharedDirectoryPermissionTest001, TestSize.Level0)
{
    int32_t userId = 100;
    int32_t ret = PolicyInfoManager::GetInstance().RevokeSharedDirectoryPermission(g_mockToken, userId);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
}

/**
 * @tc.name: SetPolicyWithSpecificUserIdTest
 * @tc.desc: Test setting policy with specific userId (200), check permission, clean by userId, and verify cleanup
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, SetPolicyWithSpecificUserIdTest, TestSize.Level0)
{
    SetDeny("/data/test");
    // Step 1: Prepare test data with specific userId = 200
    uint32_t testTokenId = 10000; // Use a test token ID
    int32_t testUserId = 200;     // Special userId for this test
    std::vector<PolicyInfo> policies;
    PolicyInfo policy;
    policy.path = "/data/test/user_specific_dir";
    policy.mode = OperateMode::READ_MODE;
    policies.push_back(policy);

    // Step 2: Set policy with specific userId using SetInfo.userId
    SetInfo setInfo;
    setInfo.bundleName = "com.test.userSpecificApp";
    setInfo.userId = testUserId; // Set specific userId = 200

    std::vector<uint32_t> setResult;
    int32_t ret = PolicyInfoManager::GetInstance().SetPolicy(testTokenId, policies, 1, setResult, setInfo);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
    ASSERT_EQ(1, setResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, setResult[0]);

    // Step 3: Check that the policy was set successfully using CheckPolicy
    std::vector<bool> checkResult;
    ret = PolicyInfoManager::GetInstance().CheckPolicy(testTokenId, policies, checkResult);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
    ASSERT_EQ(1, checkResult.size());
    EXPECT_TRUE(checkResult[0]); // Should have permission

    // Step 4: Clean policy by specific userId (200)
    std::vector<std::string> filePaths;
    filePaths.push_back("/data/test/user_specific_dir");
    ret = PolicyInfoManager::GetInstance().CleanPolicyByUserId(testUserId, filePaths);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);

    // Step 5: Verify that the policy was successfully removed by checking CheckPolicy again
    checkResult.clear();
    ret = PolicyInfoManager::GetInstance().CheckPolicy(testTokenId, policies, checkResult);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
    ASSERT_EQ(1, checkResult.size());
    EXPECT_FALSE(checkResult[0]); // Should NOT have permission anymore
}

/**
 * @tc.name: PolicyInfoManagerTest013
 * @tc.desc: Test CleanPolicyByUserId truncates path at '\0' before processing
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, PolicyInfoManagerTest013, TestSize.Level0)
{
    uint32_t userId = 100;

    // Path with trailing '\0' should be truncated and handled gracefully
    std::string pathWithNull = "/data/test/clean_dir";
    pathWithNull.push_back('\0');
    pathWithNull.append("extra_garbage");

    std::vector<std::string> filePathList;
    filePathList.push_back(pathWithNull);

    // Should not crash, should return OK even if no matching policies exist
    int32_t ret = PolicyInfoManager::GetInstance().CleanPolicyByUserId(userId, filePathList);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);

    // Path that becomes empty after '\0' truncation should be skipped gracefully
    std::string emptyAfterTrunc;
    emptyAfterTrunc.push_back('\0');
    emptyAfterTrunc.append("garbage");

    std::vector<std::string> filePathList2;
    filePathList2.push_back(emptyAfterTrunc);

    ret = PolicyInfoManager::GetInstance().CleanPolicyByUserId(userId, filePathList2);
    EXPECT_EQ(SANDBOX_MANAGER_OK, ret);
}

/**
 * @tc.name: ArrayOutOfBoundsTest001
 * @tc.desc: Test AddPolicy with high-index valid policies - core array bounds fix test
 * @tc.type: FUNC
 * @tc.require: Issue #396 - Fix array out of bounds vulnerability
 */
HWTEST_F(PolicyInfoManagerTest, ArrayOutOfBoundsTest001, TestSize.Level0)
{
    PolicyInfo info;
    uint64_t sizeLimit = 3;
    std::vector<PolicyInfo> policy;
    policy.emplace_back(info);

    info.path = "/data/log";
    info.mode = OperateMode::READ_MODE + OperateMode::WRITE_MODE;
    policy[0] = info;
    std::vector<uint32_t> setResult;
    SetInfo setInfo;
    setInfo.userId = 0;
    EXPECT_EQ(SANDBOX_MANAGER_OK,
        PolicyInfoManager::GetInstance().SetPolicy(selfTokenId_, policy, 1, setResult, setInfo));
    ASSERT_EQ(1, setResult.size());
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, setResult[0]);


    std::vector<PolicyInfo> policies;

    // Add 2 invalid policies and 1 pass policy
    for (int i = 0; i < 2; ++i) {
        info.path = "/data/log";
        info.mode = OperateMode::MAX_DENY_MODE;
        policies.push_back(info);
    }

    info.path = "/data/log";
    info.mode = OperateMode::READ_MODE;
    policies.push_back(info);

    std::vector<uint32_t> result11;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().AddPolicy(selfTokenId_, policies, result11));
    EXPECT_EQ(sizeLimit, result11.size());
    EXPECT_EQ(SandboxRetType::INVALID_MODE, result11[0]);
    EXPECT_EQ(SandboxRetType::INVALID_MODE, result11[1]);
    EXPECT_EQ(SandboxRetType::OPERATE_SUCCESSFULLY, result11[2]);
    PolicyInfoManager::GetInstance().UnSetAllPolicyByToken(selfTokenId_);
}

/**
 * @tc.name: PolicyInfoManagerTestMatchPolicyIndexMissing001
 * @tc.desc: MatchPolicy fails while the index is missing; restored index heals
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PolicyInfoManagerTest, PolicyInfoManagerTestMatchPolicyIndexMissing001, TestSize.Level0)
{
    constexpr const char *indexSql =
        "CREATE INDEX IF NOT EXISTS persisted_policy_token_lower_path_idx "
        "ON persisted_policy_table (tokenId, lower(path))";
    auto db = SandboxManagerRdb::GetInstance().GetRdb();
    ASSERT_NE(nullptr, db);
    ASSERT_EQ(NativeRdb::E_OK, db->ExecuteSql("DROP INDEX persisted_policy_token_lower_path_idx"));

    PolicyInfo info;
    info.path = "/storage/Users/currentUser/appdata/el2/base/com.ohos.dlpmanager/haps/entry/files/covdb";
    info.mode = OperateMode::READ_MODE;
    std::vector<PolicyInfo> policies = {info};
    // FindPersistedPaths surfaces the prepare failure of INDEXED BY on the missing index,
    // so MatchPolicy propagates SANDBOX_MANAGER_DB_ERR instead of an empty match.
    std::vector<uint32_t> results;
    EXPECT_EQ(SANDBOX_MANAGER_DB_ERR,
        PolicyInfoManager::GetInstance().MatchPolicy(g_mockToken, policies, results));

    // Restore the shared index no matter how the assertions above evaluated.
    ASSERT_EQ(NativeRdb::E_OK, db->ExecuteSql(indexSql));
    std::vector<uint32_t> resultsAfter;
    EXPECT_EQ(SANDBOX_MANAGER_OK, PolicyInfoManager::GetInstance().MatchPolicy(
        g_mockToken, policies, resultsAfter));
    ASSERT_EQ(1u, resultsAfter.size());
    EXPECT_EQ(static_cast<uint32_t>(SandboxRetType::POLICY_HAS_NOT_BEEN_PERSISTED), resultsAfter[0]);
}
} // SandboxManager
} // AccessControl
} // OHOS
