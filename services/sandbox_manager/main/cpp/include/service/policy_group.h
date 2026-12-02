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

#ifndef SANDBOX_MANAGER_POLICY_GROUP_H
#define SANDBOX_MANAGER_POLICY_GROUP_H

#include <cstddef>
#include <cstdint>
#include <vector>

#include "policy_info.h"

#include "sandbox_manager_log.h"

namespace OHOS {
namespace AccessControl {
namespace SandboxManager {

// Parallel arrays for a policy work group: original indexes, policy copies,
// and per-item results. Push() maintains the size invariant; ScatterInto()
// writes the per-item results back into a full-size result vector.
// Shared by the PolicyInfoManagerInterface pipelines and the MacAdapter defense
// filter; service-layer internal, not part of the SDK ABI.
struct PolicyGroup {
    std::vector<size_t> indexes;
    std::vector<PolicyInfo> policies;
    std::vector<uint32_t> results;

    size_t Size() const
    {
        return policies.size();
    }

    bool IsEmpty() const
    {
        return policies.empty();
    }

    void Push(size_t index, const PolicyInfo &policy)
    {
        indexes.push_back(index);
        policies.push_back(policy);
        results.push_back(0);
    }

    // contract: finalResults must cover every index passed to Push(); an
    // out-of-range index aborts the scatter instead of writing out of bounds
    void ScatterInto(std::vector<uint32_t> &finalResults) const
    {
        for (size_t i = 0; i < Size(); ++i) {
            if (indexes[i] >= finalResults.size()) {
                const OHOS::HiviewDFX::HiLogLabel label = {
                    LOG_CORE, ACCESSCONTROL_DOMAIN_SANDBOXMANAGER, "SandboxPolicyGroup"};
                SANDBOXMANAGER_LOG_ERROR(label,
                    "scatter index %{public}zu out of range (size=%{public}zu), abort scatter",
                    indexes[i], finalResults.size());
                return;
            }
            finalResults[indexes[i]] = results[i];
        }
    }
};

} // namespace SandboxManager
} // namespace AccessControl
} // namespace OHOS

#endif // SANDBOX_MANAGER_POLICY_GROUP_H
