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

#include "persistentpreserve_fuzzer.h"

#include <cstdint>
#include <map>
#include <string>
#include <vector>
#include "accesstoken_kit.h"
#include "alloc_token.h"
#include "fuzz_common.h"
#include "generic_values.h"
#include "isandbox_manager.h"
#include "policy_field_const.h"
#include "policy_info.h"
#include "policy_vec_raw_data.h"
#include "sandbox_manager_const.h"
#include "sandbox_manager_rdb.h"
#include "token_setproc.h"
#define private public
#include "sandbox_manager_service.h"
#undef private

using namespace OHOS::AccessControl::SandboxManager;

namespace OHOS {
namespace {
const std::string PACKAGE_REMOVED_EVENT = "usual.event.PACKAGE_REMOVED";
const std::string PACKAGE_ADDED_EVENT = "usual.event.PACKAGE_ADDED";
const std::string PERSIST_SEED_PATH = "/data/preserve/fuzz/seed";
const std::string PRESERVE_CONFIG_KEY = "ohos.fileshare.supportPreservePersistentPermission";
// random appIndex bound: covers main app, sub-mode main app and clone app indices
const int32_t APP_INDEX_FUZZ_RANGE = 10006;
// userId must be > 0 for GetDemandReasonInfo
const int32_t USER_ID_FUZZ_MAX = 1000;
const uint32_t IDENTIFIER_SUFFIX_MAX = 100;
// chance (1/8) for empty appIdentifier to cover INVALID_PARAMTER branches
const uint32_t EMPTY_IDENTIFIER_CHANCE_NUM = 8;
// chance (3/4) that the removed event preserves the bundle policies
const uint32_t PRESERVE_CHANCE_NUM = 4;
// chance (1/4) to dirty the RDB with duplicate records
const uint32_t DUPLICATE_CHANCE_NUM = 4;
const uint32_t APP_INDEX_TYPE_NUM = 4;

enum AppIndexType {
    MAIN_MODE_INDEX = 0,
    SUB_MODE_INDEX,
    RANDOM_INDEX,
};

// Persist one policy under the current caller token via in-process IPC, so
// MigratePersistedPoliciesTokenId finds policies bound to the saved original tokenId.
bool SeedPersistedPolicy()
{
    std::vector<PolicyInfo> policyVec;
    PolicyInfo policy;
    policy.path = PERSIST_SEED_PATH;
    policy.mode = OperateMode::READ_MODE;
    policyVec.push_back(policy);

    PolicyVecRawData policyRawData;
    policyRawData.Marshalling(policyVec);
    MessageParcel datas;
    if (!datas.WriteInterfaceToken(ISandboxManager::GetDescriptor())) {
        return false;
    }
    if (!datas.WriteUint32(policyRawData.size)) {
        return false;
    }
    if (!datas.WriteRawData(policyRawData.data, policyRawData.size)) {
        return false;
    }
    uint32_t code = static_cast<uint32_t>(ISandboxManagerIpcCode::COMMAND_PERSIST_POLICY);
    MessageParcel reply;
    MessageOption option;
    DelayedSingleton<SandboxManagerService>::GetInstance()->OnRemoteRequest(code, datas, reply, option);
    return true;
}

// HandleDuplicateBundleRecords is defensive code for dirty data: normal flows never
// produce duplicates because Save deletes-then-adds. Seed two records with the same
// (appIdentifier, userId, appIndex) but different timestamps directly into the RDB,
// then drive the restore flow through the service event.
void SeedDuplicateBundleRecords(const std::string &appIdentifier, int32_t userId, int32_t appIndex,
    const std::string &bundleName, int32_t originalTokenId)
{
    std::vector<GenericValues> records;
    for (int32_t i = 0; i < 2; i++) { // 2 records with the same key triple
        GenericValues record;
        record.Put(PolicyFiledConst::FIELD_BUNDLENAME, bundleName);
        record.Put(PolicyFiledConst::FIELD_USERID, userId);
        record.Put(PolicyFiledConst::FIELD_APPIDENTIFIER, appIdentifier);
        record.Put(PolicyFiledConst::FIELD_ORIGINAL_TOKENID, originalTokenId + i);
        record.Put(PolicyFiledConst::FIELD_TIMESTAMP, static_cast<int64_t>(100 + i)); // 100/101: latest wins
        record.Put(PolicyFiledConst::FIELD_APPINDEX, appIndex);
        records.push_back(record);
    }
    (void)SandboxManagerRdb::GetInstance().Add(SANDBOX_MANAGER_BUNDLE_PERSISTENT_POLICY, records);
}

bool FirePackageEvent(const std::string &eventName, const std::map<std::string, std::string> &want)
{
    SystemAbilityOnDemandReason startReason;
    startReason.SetName(eventName);
    OnDemandReasonExtraData extraData(0, "fuzz_test", want);
    startReason.SetExtraData(extraData);
    DelayedSingleton<SandboxManagerService>::GetInstance()->Initialize();
    return DelayedSingleton<SandboxManagerService>::GetInstance()->StartByEventAction(startReason);
}

bool FirePackageRemovedEvent(const std::string &bundleName, int32_t userId, uint32_t oldTokenId,
    int32_t appIndex, const std::string &appIdentifier, bool preserve)
{
    std::map<std::string, std::string> want = {
        {"bundleName", bundleName},
        {"userId", std::to_string(userId)},
        {"accessTokenId", std::to_string(oldTokenId)},
        {"appIndex", std::to_string(appIndex)},
        {PRESERVE_CONFIG_KEY, preserve ? "true" : "false"},
        {"appIdentifier", appIdentifier},
    };
    return FirePackageEvent(PACKAGE_REMOVED_EVENT, want);
}

bool FirePackageAddedEvent(const std::string &bundleName, int32_t userId, uint32_t newTokenId,
    int32_t appIndex, const std::string &appIdentifier)
{
    std::map<std::string, std::string> want = {
        {"bundleName", bundleName},
        {"userId", std::to_string(userId)},
        {"accessTokenId", std::to_string(newTokenId)},
        {"appIdentifier", appIdentifier},
        {"appIndex", std::to_string(appIndex)},
    };
    return FirePackageEvent(PACKAGE_ADDED_EVENT, want);
}

// main app (0/10000) mostly so IsMainApp passes; sometimes random
int32_t GenerateAppIndex(PolicyInfoRandomGenerator &gen)
{
    switch (static_cast<AppIndexType>(gen.GetData<uint8_t>() % APP_INDEX_TYPE_NUM)) {
        case MAIN_MODE_INDEX:
            return MAIN_MODE_MAIN_APP_INDEX;
        case SUB_MODE_INDEX:
            return SUB_MODE_MAIN_APP_INDEX;
        default:
            return gen.GetData<int32_t>() % APP_INDEX_FUZZ_RANGE;
    }
}
}

bool PersistentPreserveFuzzTest(const uint8_t *data, size_t size)
{
    if ((data == nullptr) || (size == 0)) {
        return false;
    }

    PolicyInfoRandomGenerator gen(data, size);
    std::string appIdentifier = "appIdentifier_" + std::to_string(gen.GetData<uint32_t>() % IDENTIFIER_SUFFIX_MAX);
    if (gen.GetData<uint8_t>() % EMPTY_IDENTIFIER_CHANCE_NUM == 0) { // occasionally empty
        appIdentifier = "";
    }
    std::string bundleName = "com.example.fuzz";
    int32_t userId = gen.GetData<int32_t>() % USER_ID_FUZZ_MAX + 1; // must be > 0
    uint32_t newTokenId = gen.GetData<uint32_t>();
    int32_t appIndex = GenerateAppIndex(gen);

    DelayedSingleton<SandboxManagerService>::GetInstance()->Initialize();
    // persist records are bound to the calling token, so the removed event must
    // report the same token for MigratePersistedPoliciesTokenId to find the seeds
    uint32_t oldTokenId = GetSelfTokenID();

    // seed persisted policies under oldTokenId so Migrate covers the migration branch
    if (gen.GetData<uint8_t>() & 1) {
        SeedPersistedPolicy();
    }

    bool preserve = (gen.GetData<uint8_t>() % PRESERVE_CHANCE_NUM) != 0; // mostly true
    (void)FirePackageRemovedEvent(bundleName, userId, oldTokenId, appIndex, appIdentifier, preserve);

    // occasionally dirty the RDB with duplicate bundle records for the same triple
    if (gen.GetData<uint8_t>() % DUPLICATE_CHANCE_NUM == 0) {
        SeedDuplicateBundleRecords(appIdentifier, userId, appIndex, bundleName,
            static_cast<int32_t>(oldTokenId));
    }

    // PACKAGE_ADDED: RestoreBundlePersistentPolicies -> Migrate + DeleteBundlePersistentPolicies
    (void)FirePackageAddedEvent(bundleName, userId, newTokenId, appIndex, appIdentifier);
    return true;
}
}

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Run your code on data */
    OHOS::AllocTokenWithFuzz(data, size, OHOS::PersistentPreserveFuzzTest);
    return 0;
}
