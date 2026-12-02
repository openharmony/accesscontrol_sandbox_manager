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

// SandboxParamValidator implementation: path primitives, mode checks and the
// per-family composites. Enforced by PolicyInfoManagerInterface before
// requests enter PolicyInfoManager; block rules (bundleName / share map)
// stay inside PolicyInfoManager. The composites consult the media-path rule,
// which is the only service-layer singleton use.

#include "sandbox_param_validator.h"

#include <filesystem>
#include <sstream>

#include "media_path_support.h"
#include "policy_info.h"
#include "sandbox_manager_const.h"
#include "sandbox_manager_err_code.h"

namespace OHOS {
namespace AccessControl {
namespace SandboxManager {

namespace {
constexpr int32_t MAX_CHECK_COM_NUM = 6;

// A media path may only carry READ_MODE / WRITE_MODE
int32_t CheckMediaModeRule(const PolicyInfo& policy)
{
    if (!SandboxManagerMedia::GetInstance().IsMediaPolicy(policy.path)) {
        return SANDBOX_MANAGER_OK;
    }
    if (policy.mode < OperateMode::READ_MODE ||
        policy.mode > OperateMode::READ_MODE + OperateMode::WRITE_MODE) {
        return SandboxRetType::INVALID_MODE;
    }
    return SANDBOX_MANAGER_OK;
}
} // namespace

// sub-mode (clone) bundle prefix probe, used by PolicyInfoManager's share-map walk
bool IsSubModePath(const std::string &bundleSegment)
{
    const std::string prefix = "+clone-";
    if (bundleSegment.find(prefix) != 0) {
        return false;
    }
    size_t numStart = prefix.size();
    size_t plusEnd = bundleSegment.find('+', numStart);
    if (plusEnd == std::string::npos) {
        return false;
    }
    constexpr int32_t decimalBase = 10;
    int32_t result = 0;
    for (size_t i = numStart; i < plusEnd; i++) {
        if (bundleSegment[i] < '0' || bundleSegment[i] > '9') {
            return false;
        }
        int32_t digit = bundleSegment[i] - '0';
        if (result > (INT32_MAX - digit) / decimalBase) {
            return false;
        }
        result = result * decimalBase + digit;
    }
    return result >= SUB_MODE_MAIN_APP_INDEX;
}

std::string SandboxParamValidator::NormalizePath(const std::string& path)
{
    std::string normalized = std::filesystem::path(path).lexically_normal().string();
    // Strip trailing '/' (lexically_normal may keep it on some implementations);
    // root "/" is preserved by TrimPath
    return TrimPath(normalized);
}

std::string SandboxParamValidator::TrimPath(const std::string& path)
{
    std::string trimmed = path;
    while (trimmed.size() > 1 && trimmed.back() == '/') {
        trimmed.pop_back();
    }
    return trimmed;
}

bool SandboxParamValidator::CheckEmbeddedNull(const std::string& path)
{
    return path.find('\0') != std::string::npos;
}

int32_t SandboxParamValidator::ValidateGenericPath(const std::string& path)
{
    // Step 1: Check for embedded null bytes BEFORE lexically_normal (UB risk)
    if (CheckEmbeddedNull(path)) {
        return SandboxRetType::INVALID_PATH;
    }

    // Step 2: Backslash is not allowed in sandbox policy paths
    if (path.find('\\') != std::string::npos) {
        return SandboxRetType::INVALID_PATH;
    }

    // Step 3: Trim trailing '/' characters (any count; root "/" preserved),
    // then normalize. The trimmed form must already be normalized.
    std::string trimmed = TrimPath(path);
    std::string normalized = NormalizePath(trimmed);
    if (normalized != trimmed) {
        return SandboxRetType::INVALID_PATH;
    }

    // Step 4: Check normalized length
    if (normalized.empty() || normalized.length() > POLICY_PATH_LIMIT) {
        return SandboxRetType::INVALID_PATH;
    }

    // Step 5: Check that path is absolute (starts with '/'); root "/" is allowed
    if (normalized[0] != '/') {
        return SandboxRetType::INVALID_PATH;
    }

    return SANDBOX_MANAGER_OK;
}

std::vector<std::string> SandboxParamValidator::SplitPath(const std::string& path)
{
    std::vector<std::string> components;
    std::stringstream ss(path);
    std::string component;
    int comNum = 0;
    while (std::getline(ss, component, '/')) {
        if (!component.empty()) {
            components.push_back(component);
        }
        comNum++;
        // For check bundleName, must split more than MAX_CHECK_COM_NUM length
        if (comNum > (MAX_CHECK_COM_NUM + 1)) {
            // Put the remaining path as a whole into the last element
            if (std::getline(ss, component) && !component.empty()) {
                components.push_back(component);
            }
            break;
        }
    }
    return components;
}

int32_t SandboxParamValidator::ValidateTempMode(uint64_t mode)
{
    constexpr uint64_t normalBits = OperateMode::READ_MODE | OperateMode::WRITE_MODE |
        OperateMode::CREATE_MODE | OperateMode::DELETE_MODE | OperateMode::RENAME_MODE;
    if ((mode & normalBits) == 0 || (mode & ~normalBits) != 0) {
        return SandboxRetType::INVALID_MODE;
    }
    return SANDBOX_MANAGER_OK;
}

int32_t SandboxParamValidator::ValidateDenyMode(uint64_t mode)
{
    constexpr uint64_t denyBits = OperateMode::DENY_READ_MODE | OperateMode::DENY_WRITE_MODE |
        OperateMode::DENY_RENAME_MODE | OperateMode::DENY_REMOVE_MODE |
        OperateMode::DENY_INHERIT_MODE | OperateMode::DENY_SET_MODE | OperateMode::DENY_SET_ALL_MODE;
    if ((mode & denyBits) == 0 || (mode & ~denyBits) != 0) {
        return SandboxRetType::INVALID_MODE;
    }
    return SANDBOX_MANAGER_OK;
}

int32_t SandboxParamValidator::ValidateCompatibleMode(uint64_t mode)
{
    if (mode < OperateMode::READ_MODE || mode > OperateMode::DENY_WRITE_MODE) {
        return SandboxRetType::INVALID_MODE;
    }
    return SANDBOX_MANAGER_OK;
}

int32_t SandboxParamValidator::ValidatePolicyInfo(const PolicyInfo& policy)
{
    int32_t result = ValidateGenericPath(policy.path);
    if (result != SANDBOX_MANAGER_OK) {
        return result;
    }
    result = ValidateTempMode(policy.mode);
    if (result != SANDBOX_MANAGER_OK) {
        return result;
    }
    return CheckMediaModeRule(policy);
}

int32_t SandboxParamValidator::ValidateDenyPolicyInfo(const PolicyInfo& policy)
{
    int32_t result = ValidateGenericPath(policy.path);
    if (result != SANDBOX_MANAGER_OK) {
        return result;
    }
    result = ValidateDenyMode(policy.mode);
    if (result != SANDBOX_MANAGER_OK) {
        return result;
    }
    return CheckMediaModeRule(policy);
}

int32_t SandboxParamValidator::ValidatePolicyInfoCompatible(const PolicyInfo& policy)
{
    int32_t result = ValidateGenericPath(policy.path);
    if (result != SANDBOX_MANAGER_OK) {
        return result;
    }
    // the media-path mode restriction is deliberately NOT applied here: query
    // entries keep media-illegal modes flowing into PolicyInfoManager, whose
    // media handling preserves the historical whole-call error shape
    return ValidateCompatibleMode(policy.mode);
}

} // namespace SandboxManager
} // namespace AccessControl
} // namespace OHOS
