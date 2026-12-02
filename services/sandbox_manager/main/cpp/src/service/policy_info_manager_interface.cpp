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

#include "policy_info_manager_interface.h"

#include <algorithm>
#include <cinttypes>
#include <cstdint>
#include <string>
#include <vector>
#include "policy_info_manager.h"
#include "sandbox_manager_const.h"
#include "sandbox_manager_err_code.h"
#include "sandbox_manager_log.h"
#include "sandbox_param_validator.h"

namespace OHOS {
namespace AccessControl {
namespace SandboxManager {
namespace {
static constexpr OHOS::HiviewDFX::HiLogLabel LABEL = {
    LOG_CORE, ACCESSCONTROL_DOMAIN_SANDBOXMANAGER, "SandboxPolicyInfoManagerInterface"
};
}

PolicyInfoManagerInterface &PolicyInfoManagerInterface::GetInstance()
{
    static PolicyInfoManagerInterface instance;
    return instance;
}

void PolicyInfoManagerInterface::ReportValidationFailure(const std::string &operation, uint32_t tokenId,
    int32_t result, const std::string &path, uint64_t mode)
{
    LOGE_WITH_REPORT(LABEL, "%{public}s: policy rejected, tokenId=%{public}u, ret=%{public}d, "
        "path=%{public}s, mode=%{public}" PRIu64,
        operation.c_str(), tokenId, result, SandboxManagerLog::MaskRealPath(path).c_str(), mode);
}

PolicyGroup PolicyInfoManagerInterface::FilterValidPolicies(const std::vector<PolicyInfo> &policy,
    const std::string &operation, uint32_t tokenId, int32_t (*validator)(const PolicyInfo &),
    std::vector<uint32_t> &result)
{
    PolicyGroup group;
    result.resize(policy.size());
    for (size_t i = 0; i < policy.size(); ++i) {
        PolicyInfo trimmed = policy[i];
        trimmed.path = SandboxParamValidator::TrimPath(policy[i].path);
        int32_t validRet = validator(trimmed);
        if (validRet != SANDBOX_MANAGER_OK) {
            result[i] = static_cast<uint32_t>(validRet);
            ReportValidationFailure(operation, tokenId, validRet, trimmed.path, trimmed.mode);
            continue;
        }
        group.Push(i, trimmed);
    }
    return group;
}

// Template helper for batch processing with PolicyVecRawData
// Handles batch reading, result aggregation, and delegation to vector-based overloads
template<typename Func, typename ResultType>
int32_t PolicyInfoManagerInterface::ProcessPolicyBatch(
    const PolicyVecRawData &policyRawData,
    std::vector<ResultType> &result,
    Func&& processFunc,
    uint32_t batchSize,
    ResultType defaultValue)
{
    PolicyVecBatchReader reader(policyRawData);
    if (!reader.IsValid()) {
        LOGE_WITH_REPORT(LABEL, "PolicyVecBatchReader initialization failed");
        return SANDBOX_MANAGER_SERVICE_PARCEL_ERR;
    }

    uint32_t policyCount = reader.GetPolicyCount();
    if (policyCount == 0) {
        LOGE_WITH_REPORT(LABEL, "Policy count is zero");
        return INVALID_PARAMTER;
    }

    uint32_t finalBatchSize = CalculateBatchSize(policyCount, batchSize);
    uint32_t globalIndex = 0;
    result.resize(policyCount, defaultValue);

    while (globalIndex < policyCount) {
        uint32_t currentBatchSize = std::min(finalBatchSize, policyCount - globalIndex);
        std::vector<PolicyInfo> batchPolicies;

        int32_t ret = reader.ReadNextBatch(currentBatchSize, batchPolicies);
        if (ret != SANDBOX_MANAGER_OK) {
            SANDBOXMANAGER_LOG_ERROR(LABEL, "ReadNextBatch failed at index %{public}u", globalIndex);
            return ret;
        }

        std::vector<ResultType> batchResult;
        ret = processFunc(batchPolicies, batchResult);
        if (ret != SANDBOX_MANAGER_OK) {
            SANDBOXMANAGER_LOG_ERROR(LABEL, "Batch processing failed at index %{public}u", globalIndex);
            return ret;
        }

        for (size_t i = 0; i < batchResult.size(); ++i) {
            result[globalIndex + i] = batchResult[i];
        }

        globalIndex += currentBatchSize;
    }

    return SANDBOX_MANAGER_OK;
}

uint32_t PolicyInfoManagerInterface::CalculateBatchSize(uint32_t policyCount, uint32_t batchSize)
{
    if (batchSize == 0) {
        return 1;
    }
    if (policyCount <= batchSize) {
        return policyCount;
    }

    uint32_t dynamicBatchSize = policyCount >> MAX_BATCH_COUNT_SHIFT;
    if ((policyCount & (MAX_BATCH_COUNT - 1)) != 0) {
        ++dynamicBatchSize;
    }

    return std::max(batchSize, dynamicBatchSize);
}

// ---------------------------------------------------------------------------
// Write family: strict composite (path + family mode + media rule), the
// blocklist / share rules stay inside PolicyInfoManager
// ---------------------------------------------------------------------------
int32_t PolicyInfoManagerInterface::SetPolicy(uint32_t tokenId, const std::vector<PolicyInfo> &policy,
    uint64_t policyFlag, std::vector<uint32_t> &result, const SetInfo &setInfo)
{
    PolicyGroup group = FilterValidPolicies(policy,
        "SetPolicy",
        tokenId, &SandboxParamValidator::ValidatePolicyInfo, result);
    if (group.IsEmpty()) {
        return SANDBOX_MANAGER_OK;
    }
    int32_t ret = PolicyInfoManager::GetInstance().SetPolicy(
        tokenId, group.policies, policyFlag, group.results, setInfo);
    if (ret != SANDBOX_MANAGER_OK) {
        result.clear();
        return ret;
    }
    group.ScatterInto(result);
    return SANDBOX_MANAGER_OK;
}

int32_t PolicyInfoManagerInterface::SetPolicy(uint32_t tokenId, const PolicyVecRawData &policyRawData,
    uint64_t policyFlag, std::vector<uint32_t> &result, const SetInfo &setInfo)
{
    return ProcessPolicyBatch(policyRawData, result,
        [this, tokenId, policyFlag, &setInfo](const std::vector<PolicyInfo> &policies,
            std::vector<uint32_t> &batchResult) {
            return this->SetPolicy(tokenId, policies, policyFlag, batchResult, setInfo);
        }, NON_PERSIST_POLICY_BATCH_SIZE, static_cast<uint32_t>(SandboxRetType::INVALID_PATH));
}

int32_t PolicyInfoManagerInterface::SetDenyPolicy(uint32_t tokenId, const std::vector<PolicyInfo> &policy,
    std::vector<uint32_t> &result, int32_t userId)
{
    PolicyGroup group = FilterValidPolicies(policy,
        "SetDenyPolicy",
        tokenId, &SandboxParamValidator::ValidateDenyPolicyInfo, result);
    if (group.IsEmpty()) {
        return SANDBOX_MANAGER_OK;
    }
    int32_t ret = PolicyInfoManager::GetInstance().SetDenyPolicy(tokenId, group.policies, group.results, userId);
    if (ret != SANDBOX_MANAGER_OK) {
        result.clear();
        return ret;
    }
    group.ScatterInto(result);
    return SANDBOX_MANAGER_OK;
}

int32_t PolicyInfoManagerInterface::SetDenyPolicy(uint32_t tokenId, const PolicyVecRawData &policyRawData,
    std::vector<uint32_t> &result, int32_t userId)
{
    return ProcessPolicyBatch(policyRawData, result,
        [this, tokenId, userId](const std::vector<PolicyInfo> &policies,
            std::vector<uint32_t> &batchResult) {
            return this->SetDenyPolicy(tokenId, policies, batchResult, userId);
        }, NON_PERSIST_POLICY_BATCH_SIZE, static_cast<uint32_t>(SandboxRetType::INVALID_PATH));
}

int32_t PolicyInfoManagerInterface::AddPolicy(const uint32_t tokenId, const std::vector<PolicyInfo> &policy,
    std::vector<uint32_t> &result, const uint32_t flag)
{
    PolicyGroup group = FilterValidPolicies(policy,
        "AddPolicy",
        tokenId, &SandboxParamValidator::ValidatePolicyInfo, result);
    if (group.IsEmpty()) {
        return SANDBOX_MANAGER_OK;
    }
    int32_t ret = PolicyInfoManager::GetInstance().AddPolicy(tokenId, group.policies, group.results, flag);
    if (ret != SANDBOX_MANAGER_OK) {
        result.clear();
        return ret;
    }
    group.ScatterInto(result);
    return SANDBOX_MANAGER_OK;
}

int32_t PolicyInfoManagerInterface::AddPolicy(const uint32_t tokenId, const PolicyVecRawData &policyRawData,
    std::vector<uint32_t> &result, const uint32_t flag)
{
    return ProcessPolicyBatch(policyRawData, result,
        [this, tokenId, flag](const std::vector<PolicyInfo> &policies,
            std::vector<uint32_t> &batchResult) {
            return this->AddPolicy(tokenId, policies, batchResult, flag);
        }, PERSIST_POLICY_BATCH_SIZE, static_cast<uint32_t>(SandboxRetType::INVALID_PATH));
}

int32_t PolicyInfoManagerInterface::RemovePolicy(const uint32_t tokenId, const std::vector<PolicyInfo> &policy,
    std::vector<uint32_t> &result)
{
    PolicyGroup group = FilterValidPolicies(policy,
        "RemovePolicy",
        tokenId, &SandboxParamValidator::ValidatePolicyInfo, result);
    if (group.IsEmpty()) {
        return SANDBOX_MANAGER_OK;
    }
    int32_t ret = PolicyInfoManager::GetInstance().RemovePolicy(tokenId, group.policies, group.results);
    if (ret != SANDBOX_MANAGER_OK) {
        result.clear();
        return ret;
    }
    group.ScatterInto(result);
    return SANDBOX_MANAGER_OK;
}

int32_t PolicyInfoManagerInterface::RemovePolicy(const uint32_t tokenId,
    const PolicyVecRawData &policyRawData, std::vector<uint32_t> &result)
{
    return ProcessPolicyBatch(policyRawData, result,
        [this, tokenId](const std::vector<PolicyInfo> &policies,
            std::vector<uint32_t> &batchResult) {
            return this->RemovePolicy(tokenId, policies, batchResult);
        }, PERSIST_POLICY_BATCH_SIZE, static_cast<uint32_t>(SandboxRetType::INVALID_PATH));
}

// ---------------------------------------------------------------------------
// Query family: compatible mode range; the media-path mode restriction is
// intentionally NOT applied here so media-illegal modes keep flowing into
// PolicyInfoManager, whose media handling preserves the historical
// whole-call error shape
// ---------------------------------------------------------------------------
int32_t PolicyInfoManagerInterface::MatchPolicy(const uint32_t tokenId, const std::vector<PolicyInfo> &policy,
    std::vector<uint32_t> &result)
{
    PolicyGroup group = FilterValidPolicies(policy,
        "MatchPolicy",
        tokenId, &SandboxParamValidator::ValidatePolicyInfoCompatible, result);
    if (group.IsEmpty()) {
        return SANDBOX_MANAGER_OK;
    }
    int32_t ret = PolicyInfoManager::GetInstance().MatchPolicy(tokenId, group.policies, group.results);
    if (ret != SANDBOX_MANAGER_OK) {
        result.clear();
        return ret;
    }
    group.ScatterInto(result);
    return SANDBOX_MANAGER_OK;
}

int32_t PolicyInfoManagerInterface::MatchPolicy(const uint32_t tokenId,
    const PolicyVecRawData &policyRawData, std::vector<uint32_t> &result)
{
    return ProcessPolicyBatch(policyRawData, result,
        [this, tokenId](const std::vector<PolicyInfo> &policies,
            std::vector<uint32_t> &batchResult) {
            return this->MatchPolicy(tokenId, policies, batchResult);
        }, PERSIST_POLICY_BATCH_SIZE, static_cast<uint32_t>(SandboxRetType::INVALID_PATH));
}

int32_t PolicyInfoManagerInterface::CheckPolicy(uint32_t tokenId, const std::vector<PolicyInfo> &policy,
    std::vector<bool> &result)
{
    result.resize(policy.size(), false);
    std::vector<uint32_t> resultCode;
    PolicyGroup group = FilterValidPolicies(policy,
        "CheckPolicy",
        tokenId, &SandboxParamValidator::ValidatePolicyInfoCompatible, resultCode);
    if (group.IsEmpty()) {
        return SANDBOX_MANAGER_OK;
    }
    // result is a bool vector, so it cannot ride group.results; the bool
    // results are scattered by index
    std::vector<bool> checkResult;
    int32_t ret = PolicyInfoManager::GetInstance().CheckPolicy(tokenId, group.policies, checkResult);
    if (ret != SANDBOX_MANAGER_OK) {
        result.clear();
        return ret;
    }
    for (size_t j = 0; j < group.Size(); ++j) {
        result[group.indexes[j]] = checkResult[j];
    }
    return SANDBOX_MANAGER_OK;
}

int32_t PolicyInfoManagerInterface::CheckPolicy(uint32_t tokenId, const PolicyVecRawData &policyRawData,
    std::vector<bool> &result)
{
    return ProcessPolicyBatch(policyRawData, result,
        [this, tokenId](const std::vector<PolicyInfo> &policies,
            std::vector<bool> &batchResult) {
            return this->CheckPolicy(tokenId, policies, batchResult);
        }, NON_PERSIST_POLICY_BATCH_SIZE, false);
}

int32_t PolicyInfoManagerInterface::StartAccessingPolicy(const uint32_t tokenId,
    const std::vector<PolicyInfo> &policy, std::vector<uint32_t> &results, int32_t userId,
    uint64_t timestamp)
{
    PolicyGroup group = FilterValidPolicies(policy, "StartAccessingPolicy", tokenId,
        &SandboxParamValidator::ValidatePolicyInfoCompatible, results);
    if (group.IsEmpty()) {
        return SANDBOX_MANAGER_OK;
    }
    int32_t ret = PolicyInfoManager::GetInstance().StartAccessingPolicy(
        tokenId, group.policies, group.results, userId, timestamp);
    if (ret != SANDBOX_MANAGER_OK) {
        results.clear();
        return ret;
    }
    group.ScatterInto(results);
    return SANDBOX_MANAGER_OK;
}

int32_t PolicyInfoManagerInterface::StartAccessingPolicy(const uint32_t tokenId,
    const PolicyVecRawData &policyRawData, std::vector<uint32_t> &results, int32_t userId,
    uint64_t timestamp)
{
    return ProcessPolicyBatch(policyRawData, results,
        [this, tokenId, userId, timestamp](const std::vector<PolicyInfo> &policies,
            std::vector<uint32_t> &batchResult) {
            return this->StartAccessingPolicy(tokenId, policies, batchResult, userId, timestamp);
        }, PERSIST_POLICY_BATCH_SIZE, static_cast<uint32_t>(SandboxRetType::INVALID_PATH));
}

int32_t PolicyInfoManagerInterface::StopAccessingPolicy(const uint32_t tokenId,
    const std::vector<PolicyInfo> &policy, std::vector<uint32_t> &results)
{
    PolicyGroup group = FilterValidPolicies(policy, "StopAccessingPolicy", tokenId,
        &SandboxParamValidator::ValidatePolicyInfoCompatible, results);
    if (group.IsEmpty()) {
        return SANDBOX_MANAGER_OK;
    }
    int32_t ret = PolicyInfoManager::GetInstance().StopAccessingPolicy(tokenId, group.policies, group.results);
    if (ret != SANDBOX_MANAGER_OK) {
        results.clear();
        return ret;
    }
    group.ScatterInto(results);
    return SANDBOX_MANAGER_OK;
}

int32_t PolicyInfoManagerInterface::StopAccessingPolicy(const uint32_t tokenId,
    const PolicyVecRawData &policyRawData, std::vector<uint32_t> &results)
{
    return ProcessPolicyBatch(policyRawData, results,
        [this, tokenId](const std::vector<PolicyInfo> &policies,
            std::vector<uint32_t> &batchResult) {
            return this->StopAccessingPolicy(tokenId, policies, batchResult);
        }, PERSIST_POLICY_BATCH_SIZE, static_cast<uint32_t>(SandboxRetType::INVALID_PATH));
}

// ---------------------------------------------------------------------------
// Unset family: single-item entries keep the historical whole-call
// INVALID_PARAMTER rejection; the batch entry marks per item
// ---------------------------------------------------------------------------
int32_t PolicyInfoManagerInterface::UnSetPolicy(uint32_t tokenId, const PolicyInfo &policy)
{
    PolicyInfo trimmed = policy;
    trimmed.path = SandboxParamValidator::TrimPath(policy.path);
    int32_t ret = SandboxParamValidator::ValidatePolicyInfo(trimmed);
    if (ret != SANDBOX_MANAGER_OK) {
        ReportValidationFailure("UnSetPolicy", tokenId, ret, trimmed.path, trimmed.mode);
        return INVALID_PARAMTER;
    }
    return PolicyInfoManager::GetInstance().UnSetPolicy(tokenId, trimmed);
}

int32_t PolicyInfoManagerInterface::UnSetPolicy(uint32_t tokenId, const std::vector<PolicyInfo> &policies,
    std::vector<uint32_t> &result)
{
    PolicyGroup group = FilterValidPolicies(policies,
        "UnSetPolicyBatch",
        tokenId, &SandboxParamValidator::ValidatePolicyInfo, result);
    if (group.IsEmpty()) {
        return SANDBOX_MANAGER_OK;
    }
    int32_t ret = PolicyInfoManager::GetInstance().UnSetPolicy(tokenId, group.policies, group.results);
    if (ret != SANDBOX_MANAGER_OK) {
        result.clear();
        return ret;
    }
    group.ScatterInto(result);
    return SANDBOX_MANAGER_OK;
}

int32_t PolicyInfoManagerInterface::UnSetDenyPolicy(uint32_t tokenId, const PolicyInfo &policy)
{
    PolicyInfo trimmed = policy;
    trimmed.path = SandboxParamValidator::TrimPath(policy.path);
    int32_t ret = SandboxParamValidator::ValidateDenyPolicyInfo(trimmed);
    if (ret != SANDBOX_MANAGER_OK) {
        ReportValidationFailure("UnSetDenyPolicy", tokenId, ret, trimmed.path, trimmed.mode);
        return INVALID_PARAMTER;
    }
    return PolicyInfoManager::GetInstance().UnSetDenyPolicy(tokenId, trimmed);
}

// ---------------------------------------------------------------------------
// User-grant family: reject silently (historical shape), forward trimmed
// ---------------------------------------------------------------------------
int32_t PolicyInfoManagerInterface::GrantPermissionByUser(const uint32_t tokenId,
    const std::vector<PolicyInfo> &policies)
{
    std::vector<uint32_t> result;
    PolicyGroup group = FilterValidPolicies(policies, "GrantPermissionByUser", tokenId,
        &SandboxParamValidator::ValidatePolicyInfo, result);
    if (group.IsEmpty()) {
        return SANDBOX_MANAGER_OK;
    }
    return PolicyInfoManager::GetInstance().GrantPermissionByUser(tokenId, group.policies);
}

int32_t PolicyInfoManagerInterface::RevokePermissionByUser(const uint32_t tokenId,
    const std::vector<PolicyInfo> &policies, bool &statusChanged)
{
    std::vector<uint32_t> result;
    PolicyGroup group = FilterValidPolicies(policies, "RevokePermissionByUser", tokenId,
        &SandboxParamValidator::ValidatePolicyInfo, result);
    if (group.IsEmpty()) {
        return SANDBOX_MANAGER_OK;
    }
    return PolicyInfoManager::GetInstance().RevokePermissionByUser(tokenId, group.policies, statusChanged);
}

int32_t PolicyInfoManagerInterface::CleanPolicyByUserId(uint32_t userId,
    const std::vector<std::string> &filePaths)
{
    std::vector<std::string> validPaths;
    validPaths.reserve(filePaths.size());
    for (const std::string &path : filePaths) {
        std::string trimmed = SandboxParamValidator::TrimPath(path);
        if (SandboxParamValidator::ValidateGenericPath(trimmed) != SANDBOX_MANAGER_OK) {
            ReportValidationFailure("CleanPolicyByUserId", 0, SandboxRetType::INVALID_PATH, trimmed, 0);
            continue;
        }
        validPaths.emplace_back(trimmed);
    }
    if (validPaths.empty()) {
        return SANDBOX_MANAGER_OK;
    }
    return PolicyInfoManager::GetInstance().CleanPolicyByUserId(userId, validPaths);
}

// ---------------------------------------------------------------------------
// No policy input: pass straight through
// ---------------------------------------------------------------------------
void PolicyInfoManagerInterface::Init()
{
    PolicyInfoManager::GetInstance().Init();
}

int32_t PolicyInfoManagerInterface::GetStatusByPermission(const std::vector<uint32_t> &tokenIdList,
    std::vector<PermissionStatusInfo> &result)
{
    return PolicyInfoManager::GetInstance().GetStatusByPermission(tokenIdList, result);
}

void PolicyInfoManagerInterface::RemoveUgcPermissionByTokenId(const uint32_t tokenId)
{
    PolicyInfoManager::GetInstance().RemoveUgcPermissionByTokenId(tokenId);
}

int32_t PolicyInfoManagerInterface::StartAccessingByTokenId(const uint32_t tokenId, int32_t userId,
    uint64_t timestamp)
{
    return PolicyInfoManager::GetInstance().StartAccessingByTokenId(tokenId, userId, timestamp);
}

int32_t PolicyInfoManagerInterface::UnSetAllPolicyByToken(const uint32_t tokenId, uint64_t timestamp)
{
    return PolicyInfoManager::GetInstance().UnSetAllPolicyByToken(tokenId, timestamp);
}

int32_t PolicyInfoManagerInterface::GetPersistPolicy(const uint32_t tokenId, PolicyVecRawData &policyRawData)
{
    return PolicyInfoManager::GetInstance().GetPersistPolicy(tokenId, policyRawData);
}

bool PolicyInfoManagerInterface::RemoveBundlePolicy(const uint32_t tokenId)
{
    return PolicyInfoManager::GetInstance().RemoveBundlePolicy(tokenId);
}

int32_t PolicyInfoManagerInterface::CleanPolicyByPackageChanged(const std::string &bundleName, int32_t userID,
    int32_t appIndex)
{
    return PolicyInfoManager::GetInstance().CleanPolicyByPackageChanged(bundleName, userID, appIndex);
}

int32_t PolicyInfoManagerInterface::GetSharedDirectoryInfo(std::vector<SharedDirectoryInfo> &result,
    int32_t userId)
{
    return PolicyInfoManager::GetInstance().GetSharedDirectoryInfo(result, userId);
}

int32_t PolicyInfoManagerInterface::GrantSharedDirectoryPermission(const uint32_t tokenId, int32_t userId)
{
    return PolicyInfoManager::GetInstance().GrantSharedDirectoryPermission(tokenId, userId);
}

int32_t PolicyInfoManagerInterface::RevokeSharedDirectoryPermission(const uint32_t tokenId, int32_t userId)
{
    return PolicyInfoManager::GetInstance().RevokeSharedDirectoryPermission(tokenId, userId);
}
} // namespace SandboxManager
} // namespace AccessControl
} // namespace OHOS
