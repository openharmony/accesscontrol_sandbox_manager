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

#ifndef SANDBOX_PARAM_VALIDATOR_H
#define SANDBOX_PARAM_VALIDATOR_H

#include <cstdint>
#include <string>
#include <vector>

#include "policy_info.h"

namespace OHOS {
namespace AccessControl {
namespace SandboxManager {

// Forward declarations to avoid circular includes
class SandboxManagerShare;
class SandboxManagerMedia;

/**
 * @brief Static utility class for the sandbox policy param spec: path
 *        normalization/validation and per-family mode checks. Enforced by
 *        PolicyInfoManagerInterface before requests enter PolicyInfoManager;
 *        block rules (bundleName / share map) stay inside PolicyInfoManager.
 */
class SandboxParamValidator {
public:
    /**
     * @brief Validate a generic file path for sandbox policies (strict mode).
     *
     * Performs the following checks in order:
     * 1. CheckEmbeddedNull - reject paths with embedded null bytes (before lexically_normal)
     * 2. Backslash check - reject paths containing '\' (not allowed in sandbox policy paths)
     * 3. TrimPath + NormalizePath - trailing '/' characters are trimmed internally
     *    (any count, root "/" preserved), then '.' and '..' components are resolved
     * 4. Strict check - reject any path whose normalized form differs from its
     *    trimmed form (non-normalized paths: "..", ".", "//" in the middle, etc.)
     * 5. Length check - reject empty or paths exceeding POLICY_PATH_LIMIT (4095)
     * 6. Absolute path check - reject relative paths (must start with '/'); root "/" is allowed
     *
     * @param path Input path to validate (may carry trailing '/' characters;
     *        they are trimmed internally).
     * @return SANDBOX_MANAGER_OK on success, SandboxRetType::INVALID_PATH on failure.
     */
    static int32_t ValidateGenericPath(const std::string& path);

    /**
     * @brief Trim trailing '/' characters from a policy path.
     *
     * Drops ALL trailing '/' characters (any count); the root path "/" is
     * preserved as-is. This is the single normalization primitive for the
     * trailing-slash rule of the path spec. ValidateGenericPath trims
     * internally, so validation callers do not need to pre-trim; write
     * boundaries (RDB storage, MAC dispatch in PolicyInfoManager) must
     * normalize paths via TrimPath so only canonical forms are persisted.
     *
     * @param path Input path.
     * @return Trimmed path string.
     */
    static std::string TrimPath(const std::string& path);

    /**
     * @brief Validate the path and mode of a policy (spec core).
     *
     * Combines ValidateGenericPath (trailing '/' trimmed internally),
     * ValidateTempMode and the media-path mode restriction (a media path
     * may only carry READ_MODE / WRITE_MODE). Returns the first failure.
     *
     * @param policy Policy to validate.
     * @return SANDBOX_MANAGER_OK on success, SandboxRetType code on failure.
     */
    static int32_t ValidatePolicyInfo(const PolicyInfo& policy);

    /**
     * @brief Deny-policy variant: ValidateGenericPath + ValidateDenyMode +
     * the media-path mode restriction.
     *
     * @param policy Deny policy to validate.
     * @return SANDBOX_MANAGER_OK on success, SandboxRetType code on failure.
     */
    static int32_t ValidateDenyPolicyInfo(const PolicyInfo& policy);

    /**
     * @brief Query-family mode check: MatchPolicy / CheckPolicy / Start-StopAccessing
     * accept lookup keys across the historical kernel mode range [READ_MODE,
     * DENY_WRITE_MODE] (normal modes plus the classic deny bits); the deny
     * extensions above DENY_WRITE are managed via the deny entries.
     */
    static int32_t ValidateCompatibleMode(uint64_t mode);
    /**
     * @brief Composite for query-family entries (MatchPolicy / CheckPolicy /
     * Start-StopAccessing): ValidateGenericPath + ValidateCompatibleMode.
     * Media-illegal modes are NOT rejected here - they flow into
     * PolicyInfoManager, whose media handling keeps the historical
     * whole-call error shape.
     */
    static int32_t ValidatePolicyInfoCompatible(const PolicyInfo& policy);

    /**
     * @brief Normalize a path using std::filesystem::path::lexically_normal().
     *
     * Resolves "." and ".." components and removes trailing slashes.
     * Backslash '\' is preserved (legal filename character on Linux).
     *
     * @param path Input path.
     * @return Normalized path string.
     */
    static std::string NormalizePath(const std::string& path);

    /**
     * @brief Check for embedded null bytes in a path string.
     *
     * Must be called BEFORE lexically_normal to avoid std::filesystem undefined behavior.
     * Uses std::string::find('\0') to detect embedded null bytes.
     *
     * @param path Input path.
     * @return true if embedded null byte found, false otherwise.
     */
    static bool CheckEmbeddedNull(const std::string& path);

    /**
     * @brief Split a path into components by '/'.
     *
     * Maximum MAX_CHECK_COM_NUM+1 (7) segments. When the path exceeds this,
     * the remaining path is kept as a single segment in the last element.
     * Empty segments (from consecutive '/' or leading '/') are excluded.
     *
     * @param path Input path.
     * @return Vector of path components.
     */
    static std::vector<std::string> SplitPath(const std::string& path);

    /**
     * @brief Validate mode for temporary policies (SetPolicy).
     *
     * Mode must have at least one of bits 0-4 (READ|WRITE|CREATE|DELETE|RENAME)
     * AND no deny bits (bits 5-6). Valid range: 1-31 (any non-zero subset of bits 0-4).
     *
     * @param mode OperateMode bitmask.
     * @return SANDBOX_MANAGER_OK on success, SandboxRetType::INVALID_MODE on failure.
     */
    static int32_t ValidateTempMode(uint64_t mode);

    /**
     * @brief Validate mode for deny policies (SetDenyPolicy).
     *
     * Mode must have at least one deny bit (bits 5-11) AND no normal bits
     * (bits 0-4). Valid deny bits: DENY_READ, DENY_WRITE, DENY_RENAME,
     * DENY_REMOVE, DENY_INHERIT, DENY_SET, DENY_SET_ALL.
     *
     * @param mode OperateMode bitmask.
     * @return SANDBOX_MANAGER_OK on success, SandboxRetType::INVALID_MODE on failure.
     */
    static int32_t ValidateDenyMode(uint64_t mode);
};

} // namespace SandboxManager
} // namespace AccessControl
} // namespace OHOS
#endif // SANDBOX_PARAM_VALIDATOR_H
