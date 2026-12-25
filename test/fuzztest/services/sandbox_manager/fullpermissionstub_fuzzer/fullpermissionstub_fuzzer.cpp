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

#include "fullpermissionstub_fuzzer.h"

#include <cstdint>
#include <string>
#include <vector>
#include "access_token.h"
#include "accesstoken_kit.h"
#include "alloc_token.h"
#include "fuzz_common.h"
#include "isandbox_manager.h"
#include "permission_def.h"
#include "permission_state_full.h"
#include "policy_vec_raw_data.h"
#include "token_setproc.h"
#include "uint32_vec_raw_data.h"
#define private public
#include "sandbox_manager_service.h"
#undef private

using namespace OHOS::AccessControl::SandboxManager;

namespace OHOS {
namespace {
// ipccode from ISandboxManager.idl, the overloaded commands have no usable enum entry name
const uint32_t COMMAND_UN_PERSIST_POLICY_SINGLE = 0xffc9;
const uint32_t COMMAND_GRANT_SHARED_DIRECTORY = 0xffc7;
const uint32_t COMMAND_REVOKE_SHARED_DIRECTORY = 0xffc8;
const uint32_t SUB_CMD_NUM = 6;
const uint32_t TOKEN_TARGET_NUM = 3;
const uint32_t TOKEN_LIST_MAX = 10;
// chance (1/4) to pass 0 so the INVALID_PARAMTER branch stays covered
const uint32_t INVALID_CHANCE_NUM = 4;

enum SubCommand {
    UN_PERSIST_POLICY_CMD = 0,
    GRANT_SHARED_DIRECTORY_CMD,
    REVOKE_SHARED_DIRECTORY_CMD,
    GRANT_PERMISSION_BY_USER_CMD,
    REVOKE_PERMISSION_BY_USER_CMD,
    GET_STATUS_BY_PERMISSION_CMD,
};

enum TokenTarget {
    SYS_APP_TOKEN = 0,
    SELF_TOKEN,
    RANDOM_TOKEN,
};

// system-app token with the sensitive permissions required by the interfaces
// below, so the calls get past the system-app and CheckPermission gates
Security::AccessToken::PermissionStateFull g_grantSensitiveState = {
    .permissionName = "ohos.permission.GRANT_SENSITIVE_PERMISSIONS",
    .isGeneral = true,
    .resDeviceID = {"1"},
    .grantStatus = {0},
    .grantFlags = {0},
};
Security::AccessToken::PermissionStateFull g_revokeSensitiveState = {
    .permissionName = "ohos.permission.REVOKE_SENSITIVE_PERMISSIONS",
    .isGeneral = true,
    .resDeviceID = {"1"},
    .grantStatus = {0},
    .grantFlags = {0},
};
Security::AccessToken::PermissionStateFull g_getSensitiveState = {
    .permissionName = "ohos.permission.GET_SENSITIVE_PERMISSIONS",
    .isGeneral = true,
    .resDeviceID = {"1"},
    .grantStatus = {0},
    .grantFlags = {0},
};
Security::AccessToken::PermissionStateFull g_accessSharedFileState = {
    .permissionName = "ohos.permission.ACCESS_SHARED_FILE",
    .isGeneral = true,
    .resDeviceID = {"1"},
    .grantStatus = {0},
    .grantFlags = {0},
};
Security::AccessToken::PermissionStateFull g_revokePersistState = {
    .permissionName = "ohos.permission.REVOKE_FILE_ACCESS_PERSIST",
    .isGeneral = true,
    .resDeviceID = {"1"},
    .grantStatus = {0},
    .grantFlags = {0},
};
Security::AccessToken::HapInfoParams g_sysAppInfoParams = {
    .userID = 1,
    .bundleName = "sandbox_manager_fuzz_sysapp",
    .instIndex = 0,
    .appIDDesc = "fuzz",
    .isSystemApp = true,
};
Security::AccessToken::HapPolicyParams g_sysAppPolicyParams = {
    .apl = Security::AccessToken::APL_SYSTEM_BASIC,
    .domain = "test.domain",
    .permStateList = {g_grantSensitiveState, g_revokeSensitiveState, g_getSensitiveState,
        g_accessSharedFileState, g_revokePersistState}
};

// pick a target token: valid sys-app token, valid mock token, or a random value
uint32_t SelectTargetToken(PolicyInfoRandomGenerator &gen, uint32_t sysAppToken, uint32_t selfToken)
{
    switch (static_cast<TokenTarget>(gen.GetData<uint8_t>() % TOKEN_TARGET_NUM)) {
        case SYS_APP_TOKEN:
            return sysAppToken;
        case SELF_TOKEN:
            return selfToken;
        default:
            return gen.GetData<uint32_t>();
    }
}

void CallGrantOrRevokeSharedDirectory(uint32_t code)
{
    MessageParcel datas;
    if (!datas.WriteInterfaceToken(ISandboxManager::GetDescriptor())) {
        return;
    }
    // no additional parameters - uses calling context
    MessageParcel reply;
    MessageOption option;
    DelayedSingleton<SandboxManagerService>::GetInstance()->OnRemoteRequest(code, datas, reply, option);
}

void CallGrantOrRevokePermissionByUser(uint32_t code, uint32_t tokenId,
    const std::vector<PolicyInfo> &policyVec)
{
    PolicyVecRawData policyRawData;
    policyRawData.Marshalling(policyVec);
    MessageParcel datas;
    if (!datas.WriteInterfaceToken(ISandboxManager::GetDescriptor())) {
        return;
    }
    if (!datas.WriteUint32(tokenId)) {
        return;
    }
    if (!datas.WriteUint32(policyRawData.size)) {
        return;
    }
    if (!datas.WriteRawData(policyRawData.data, policyRawData.size)) {
        return;
    }
    MessageParcel reply;
    MessageOption option;
    DelayedSingleton<SandboxManagerService>::GetInstance()->OnRemoteRequest(code, datas, reply, option);
}

// UnPersistPolicy(tokenId): valid HAP token reaches KillProcessForPermissionUpdate,
// zero/invalid tokens keep the INVALID_PARAMTER branches
void UnPersistPolicySingleStub(PolicyInfoRandomGenerator &gen, uint32_t sysAppToken, uint32_t selfToken)
{
    uint32_t tokenId = SelectTargetToken(gen, sysAppToken, selfToken);
    MessageParcel datas;
    if (!datas.WriteInterfaceToken(ISandboxManager::GetDescriptor())) {
        return;
    }
    if (!datas.WriteUint32(tokenId)) {
        return;
    }
    MessageParcel reply;
    MessageOption option;
    DelayedSingleton<SandboxManagerService>::GetInstance()->OnRemoteRequest(
        COMMAND_UN_PERSIST_POLICY_SINGLE, datas, reply, option);
}

void GrantOrRevokePermissionByUserStub(PolicyInfoRandomGenerator &gen, uint32_t sysAppToken,
    uint32_t code)
{
    std::vector<PolicyInfo> policyVec;
    gen.GeneratePolicyInfoVec(policyVec);
    uint32_t tokenId = (gen.GetData<uint8_t>() % INVALID_CHANCE_NUM == 0) ? 0 : sysAppToken;
    CallGrantOrRevokePermissionByUser(code, tokenId, policyVec);
}

// GetStatusByPermission: mix valid tokens and random tokens
void GetStatusByPermissionStub(PolicyInfoRandomGenerator &gen, uint32_t sysAppToken, uint32_t selfToken)
{
    std::vector<uint32_t> tokenIdList;
    uint32_t listSize = gen.GetData<uint32_t>() % TOKEN_LIST_MAX;
    for (uint32_t i = 0; i < listSize; ++i) {
        tokenIdList.push_back(SelectTargetToken(gen, sysAppToken, selfToken));
    }
    Uint32VecRawData tokenIdListRawData;
    tokenIdListRawData.Marshalling(tokenIdList);
    MessageParcel datas;
    if (!datas.WriteInterfaceToken(ISandboxManager::GetDescriptor())) {
        return;
    }
    if (!datas.WriteUint32(tokenIdListRawData.size)) {
        return;
    }
    if (!datas.WriteRawData(tokenIdListRawData.data, tokenIdListRawData.size)) {
        return;
    }
    uint32_t code = static_cast<uint32_t>(ISandboxManagerIpcCode::COMMAND_GET_STATUS_BY_PERMISSION);
    MessageParcel reply;
    MessageOption option;
    DelayedSingleton<SandboxManagerService>::GetInstance()->OnRemoteRequest(code, datas, reply, option);
}
}

bool FullPermissionStub(const uint8_t *data, size_t size)
{
    if ((data == nullptr) || (size == 0)) {
        return false;
    }

    PolicyInfoRandomGenerator gen(data, size);
    uint32_t selfToken = GetSelfTokenID();

    Security::AccessToken::AccessTokenIDEx sysTokenEx = {0};
    sysTokenEx = Security::AccessToken::AccessTokenKit::AllocHapToken(g_sysAppInfoParams, g_sysAppPolicyParams);
    uint32_t sysAppToken = sysTokenEx.tokenIdExStruct.tokenID;
    if (sysAppToken != 0) {
        SetSelfTokenID(sysAppToken);
    }

    DelayedSingleton<SandboxManagerService>::GetInstance()->Initialize();

    SubCommand subCmd = static_cast<SubCommand>(gen.GetData<uint8_t>() % SUB_CMD_NUM);
    switch (subCmd) {
        case UN_PERSIST_POLICY_CMD:
            UnPersistPolicySingleStub(gen, sysAppToken, selfToken);
            break;
        case GRANT_SHARED_DIRECTORY_CMD:
            CallGrantOrRevokeSharedDirectory(COMMAND_GRANT_SHARED_DIRECTORY);
            break;
        case REVOKE_SHARED_DIRECTORY_CMD:
            CallGrantOrRevokeSharedDirectory(COMMAND_REVOKE_SHARED_DIRECTORY);
            break;
        case GRANT_PERMISSION_BY_USER_CMD:
            GrantOrRevokePermissionByUserStub(gen, sysAppToken,
                static_cast<uint32_t>(ISandboxManagerIpcCode::COMMAND_GRANT_PERMISSION_BY_USER));
            break;
        case REVOKE_PERMISSION_BY_USER_CMD:
            GrantOrRevokePermissionByUserStub(gen, sysAppToken,
                static_cast<uint32_t>(ISandboxManagerIpcCode::COMMAND_REVOKE_PERMISSION_BY_USER));
            break;
        case GET_STATUS_BY_PERMISSION_CMD:
            GetStatusByPermissionStub(gen, sysAppToken, selfToken);
            break;
    }

    SetSelfTokenID(selfToken);
    if (sysAppToken != 0) {
        Security::AccessToken::AccessTokenKit::DeleteToken(sysAppToken);
    }
    return true;
}
}

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Run your code on data */
    OHOS::AllocTokenWithFuzz(data, size, OHOS::FullPermissionStub);
    return 0;
}
