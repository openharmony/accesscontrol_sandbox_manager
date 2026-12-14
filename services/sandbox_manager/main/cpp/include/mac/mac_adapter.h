/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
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

#ifndef SANDBOX_MANAGER_MAC_ADAPTER_H
#define SANDBOX_MANAGER_MAC_ADAPTER_H

#include <string>
#include <vector>
#include "policy_info.h"

namespace OHOS {
namespace AccessControl {
namespace SandboxManager {

struct MacParams {
    uint32_t tokenId;
    uint64_t policyFlag;
    uint64_t timestamp;
    int32_t userId;
};
class MacAdapter {
public:
    explicit MacAdapter();
    virtual ~MacAdapter();
    void Init(bool initDeny = true);
    bool IsMacSupport();

    int32_t SetSandboxPolicy(const std::vector<PolicyInfo> &policy, std::vector<uint32_t> &result,
        MacParams &macParams);
    int32_t SetUgcRule(const std::vector<PolicyInfo> &policy, std::vector<uint32_t> &result,
        MacParams &macParams);
    int32_t UnSetSandboxPolicy(uint32_t tokenId, const PolicyInfo &policy);
    int32_t SetDenyPolicy(const std::vector<PolicyInfo> &policy, std::vector<uint32_t> &result,
        MacParams &macParams);
    int32_t UnSetDenyPolicy(uint32_t tokenId, const PolicyInfo &policy);
    int32_t UnSetSandboxPolicy(uint32_t tokenId, const std::vector<PolicyInfo> &policy, std::vector<bool> &result);
    int32_t QuerySandboxPolicy(uint32_t tokenId, const std::vector<PolicyInfo> &policy, std::vector<uint32_t> &result);
    int32_t CheckSandboxPolicy(uint32_t tokenId, const std::vector<PolicyInfo> &policy, std::vector<bool> &result);
    int32_t DestroySandboxPolicy(uint32_t tokenId, uint64_t timestamp);
    int32_t DestroyUgcRule(uint32_t tokenId, uint64_t timestamp);
    int32_t UnSetSandboxPolicyByUser(int32_t userId, const std::vector<PolicyInfo> &policy, std::vector<bool> &result);
    int32_t GetMaxAuthTokenId(uint64_t &tokenId, int32_t &count);
    void CheckResult(std::vector<uint32_t> &result);
    int32_t ReadDenyFile(const char *jsonPath, std::string& rawData);
    int32_t SetDenyCfg(std::string& json);
    void DenyInit();
    const std::vector<std::string> &GetBlockedInheritPaths() const;
private:
    void SetQueryResult(struct SandboxPolicyInfo &info, size_t offset, size_t i, std::vector<uint32_t> &result);
    int32_t SetPolicyToMac(const std::vector<PolicyInfo> &policy, std::vector<uint32_t> &result,
        MacParams &macParams, int32_t cmd);
    int32_t SetValidatedPolicyToMac(const std::vector<PolicyInfo> &policy, std::vector<uint32_t> &result,
        MacParams &macParams, int32_t cmd);
    int32_t UnSetPolicyToMac(uint32_t tokenId, const PolicyInfo &policy, int32_t cmd);
    int32_t fd_ = -1;
    bool isMacSupport_ = false;
    std::vector<std::string> blockedInheritPaths_;
};
} // namespace SandboxManager
} // namespace AccessControl
} // namespace OHOS
#endif // SANDBOX_MANAGER_MAC_ADAPTER_H
