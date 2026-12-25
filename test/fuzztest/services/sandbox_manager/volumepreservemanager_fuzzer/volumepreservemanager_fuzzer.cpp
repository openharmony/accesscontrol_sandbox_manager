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

#include "volumepreservemanager_fuzzer.h"

#include <cstdint>
#include <string>
#include <vector>
#include "accesstoken_kit.h"
#include "alloc_token.h"
#include "fuzz_common.h"
#include "isandbox_manager.h"
#include "policy_info.h"
#include "policy_vec_raw_data.h"
#include "sandbox_manager_const.h"
#include "set_info_parcel.h"
#include "token_setproc.h"
#define private public
#include "volume_preserve_manager.h"
#include "sandbox_manager_service.h"
#undef private

using namespace OHOS::AccessControl::SandboxManager;

namespace OHOS {
namespace {
const std::string VOLUME_EXTERNAL_PREFIX = "/storage/External/";
const std::string VOLUME_VOLDATA_PREFIX = "/storage/voldata/";
const char SUFFIX_CHARS[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-";
const uint32_t SUFFIX_CHAR_NUM = 63;
const uint32_t SUFFIX_MAX = 64;
const uint32_t PATH_TYPE_NUM = 8;
// 1: IS_POLICY_ALLOWED_TO_BE_PERSISTED, seed must land in the persisted policy table
const uint64_t PERSIST_ALLOWED_FLAG = 1;
// zero ttl makes deactivated records expire immediately, covering the aging branch
const int64_t FAST_AGING_TTL_MS = 0;

enum VolumePathType {
    EXTERNAL_VALID = 0,
    VOLDATA_VALID,
    NO_SUFFIX_INVALID,
    EMPTY_INVALID,
    NO_PREFIX_INVALID,
    RANDOM_INVALID,
    EXTERNAL_TRAILING_SLASH,
    VOLDATA_DEEP,
};

void GenerateVolumeSuffix(PolicyInfoRandomGenerator &gen, std::string &suffix)
{
    uint32_t length = gen.GetData<uint8_t>() % SUFFIX_MAX + 1; // 1-64 chars
    for (uint32_t i = 0; i < length; ++i) {
        suffix += SUFFIX_CHARS[gen.GetData<uint8_t>() % SUFFIX_CHAR_NUM];
    }
}

// valid prefixes hit ValidatePath's success path; the rest keep the
// early INVALID_PARAMTER branches covered
std::string BuildVolumeMountPath(PolicyInfoRandomGenerator &gen, const std::string &suffix)
{
    switch (static_cast<VolumePathType>(gen.GetData<uint8_t>() % PATH_TYPE_NUM)) {
        case EXTERNAL_VALID:
            return VOLUME_EXTERNAL_PREFIX + suffix;
        case VOLDATA_VALID:
            return VOLUME_VOLDATA_PREFIX + suffix;
        case NO_SUFFIX_INVALID:
            return VOLUME_EXTERNAL_PREFIX; // no suffix, invalid
        case EMPTY_INVALID:
            return ""; // empty, invalid
        case NO_PREFIX_INVALID:
            return "/" + suffix; // no volume prefix, invalid
        case RANDOM_INVALID: {
            std::string randomPath;
            gen.GenerateString(randomPath);
            return randomPath;
        }
        case EXTERNAL_TRAILING_SLASH:
            return VOLUME_EXTERNAL_PREFIX + suffix + "/"; // trailing slash, trimmed then valid
        default:
            return VOLUME_VOLDATA_PREFIX + suffix + "/dir";
    }
}

// Call SetPolicy/PersistPolicy via OnRemoteRequest in-process, so the seeded
// policies land in the RDB read by the in-process service (counts in coverage).
bool SeedPersistedPolicy(const std::vector<PolicyInfo> &policyVec, uint32_t tokenId)
{
    MessageParcel datas;
    if (!datas.WriteInterfaceToken(ISandboxManager::GetDescriptor())) {
        return false;
    }
    if (!datas.WriteUint32(tokenId)) {
        return false;
    }
    PolicyVecRawData policyRawData;
    policyRawData.Marshalling(policyVec);
    if (!datas.WriteUint32(policyRawData.size)) {
        return false;
    }
    if (!datas.WriteRawData(policyRawData.data, policyRawData.size)) {
        return false;
    }
    if (!datas.WriteUint64(PERSIST_ALLOWED_FLAG)) {
        return false;
    }
    SetInfoParcel setInfoParcel;
    SetInfo setInfo;
    setInfoParcel.setInfo = setInfo;
    if (!datas.WriteParcelable(&setInfoParcel)) {
        return false;
    }
    uint32_t code = static_cast<uint32_t>(ISandboxManagerIpcCode::COMMAND_SET_POLICY);
    MessageParcel reply;
    MessageOption option;
    DelayedSingleton<SandboxManagerService>::GetInstance()->OnRemoteRequest(code, datas, reply, option);

    MessageParcel persistDatas;
    if (!persistDatas.WriteInterfaceToken(ISandboxManager::GetDescriptor())) {
        return false;
    }
    if (!persistDatas.WriteUint32(policyRawData.size)) {
        return false;
    }
    if (!persistDatas.WriteRawData(policyRawData.data, policyRawData.size)) {
        return false;
    }
    code = static_cast<uint32_t>(ISandboxManagerIpcCode::COMMAND_PERSIST_POLICY);
    DelayedSingleton<SandboxManagerService>::GetInstance()->OnRemoteRequest(code, persistDatas, reply, option);
    return true;
}

bool CallVolumePolicyByPathStub(uint32_t code, const std::string &volumeMountPath)
{
    MessageParcel datas;
    if (!datas.WriteInterfaceToken(ISandboxManager::GetDescriptor())) {
        return false;
    }
    if (!datas.WriteString(volumeMountPath)) {
        return false;
    }
    MessageParcel reply;
    MessageOption option;
    DelayedSingleton<SandboxManagerService>::GetInstance()->OnRemoteRequest(code, datas, reply, option);
    return true;
}
}

bool VolumePreserveManagerFuzzTest(const uint8_t *data, size_t size)
{
    if ((data == nullptr) || (size == 0)) {
        return false;
    }

    PolicyInfoRandomGenerator gen(data, size);
    uint32_t selfToken = GetSelfTokenID();

    std::string suffix;
    GenerateVolumeSuffix(gen, suffix);
    std::string volumeMountPath = BuildVolumeMountPath(gen, suffix);

    DelayedSingleton<SandboxManagerService>::GetInstance()->Initialize();

    // seed a persisted policy under the volume path so QuerySubPathRecords has records
    if (gen.GetData<uint8_t>() & 1) {
        std::vector<PolicyInfo> policyVec;
        PolicyInfo policy;
        policy.path = volumeMountPath + "/seed";
        policy.mode = OperateMode::READ_MODE;
        policyVec.push_back(policy);
        SeedPersistedPolicy(policyVec, selfToken);
    }

    // switch to file_manager_service native token to pass IsFileManagerCalling
    uint32_t fileManagerToken = Security::AccessToken::AccessTokenKit::GetNativeTokenId(
        "file_manager_service");
    SetSelfTokenID(fileManagerToken);

    uint32_t code = static_cast<uint32_t>(ISandboxManagerIpcCode::COMMAND_DEACTIVE_POLICY_BY_PATH);
    CallVolumePolicyByPathStub(code, volumeMountPath);

    // toggle aging ttl in-process to reach both restorable and expired branches
    VolumePreserveManager::GetInstance().SetAgingTtlMs(
        (gen.GetData<uint8_t>() & 1) ? FAST_AGING_TTL_MS : VOLUME_POLICY_AGING_TTL_MS);

    code = static_cast<uint32_t>(ISandboxManagerIpcCode::COMMAND_ACTIVE_POLICY_BY_PATH);
    CallVolumePolicyByPathStub(code, volumeMountPath);

    SetSelfTokenID(selfToken);
    return true;
}
}

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Run your code on data */
    OHOS::AllocTokenWithFuzz(data, size, OHOS::VolumePreserveManagerFuzzTest);
    return 0;
}
