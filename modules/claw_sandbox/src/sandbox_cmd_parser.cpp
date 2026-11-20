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

#include "sandbox_cmd_parser.h"
#include "sandbox_error.h"
#include "sandbox_limits.h"
#include "sandbox_log.h"
#include "sandbox_utils.h"
#include <cstdlib>
#include <iostream>
#include <cstring>
#include "cJSON.h"
#include <sched.h>
#include <functional>
#include <set>
#include <utility>
#include <securec.h>
#include <cerrno>
#include <fcntl.h>
#include <unistd.h>

namespace OHOS {
namespace AccessControl {
namespace SANDBOX {

// Maximum allowed JSON nesting depth (prevents stack overflow in recursive cJSON parser)
constexpr uint32_t MAX_JSON_DEPTH = 10;

// Entry gate for the "shell" type: refused outright unless the shell sandbox is built in.
static int CheckShellTypeAllowed()
{
#ifdef CONFIG_SHELL_SANDBOX
    // Shell is only meaningful in PC mode; outside it "cli" is the only type a
    // caller may ask for. An unset parameter reads as PC mode here, unchanged.
    if (IsPcMode(true)) {
        return SANDBOX_SUCCESS;
    }
    std::cerr << "Error: Config field 'type' value 'shell' requires PC mode" << std::endl;
    SANDBOX_LOGE("Config field 'type' value 'shell' requires PC mode");
#else
    std::cerr << "Error: Config field 'type' value 'shell' is not supported by this build" << std::endl;
    SANDBOX_LOGE("Config field 'type' value 'shell' is not supported by this build");
#endif
    return SANDBOX_ERR_CONFIG_INVALID;
}

// Check that a JSON string does not exceed the maximum nesting depth.
// Scans the raw string character-by-character, tracking bracket depth.
// Properly skips JSON string contents (including escape sequences) so that
// brackets embedded inside string values cannot interfere with depth counting.
static int CheckJsonDepth(const std::string &jsonStr)
{
    uint32_t depth = 0;
    bool inString = false;
    size_t i = 0;
    while (i < jsonStr.size()) {
        char c = jsonStr[i];

        // Inside a JSON string: skip everything including escape sequences
        if (inString) {
            if (c == '\\' && i + 1 < jsonStr.size()) {
                i++; // extra skip for the escaped character
            } else if (c == '"') {
                inString = false; // end of string
            }
            i++;
            continue;
        }

        // Outside a string — check if a string starts here
        if (c == '"') {
            inString = true;
            i++;
            continue;
        }

        // Track structural bracket depth (only outside strings)
        if (c == '{' || c == '[') {
            depth++;
            if (depth > MAX_JSON_DEPTH) {
                std::cerr << "Error: JSON nesting depth (" << depth <<
                    ") exceeds maximum allowed (" << MAX_JSON_DEPTH << ")" << std::endl;
                SANDBOX_LOGE("JSON nesting depth (%{public}u) exceeds maximum (%{public}u)",
                    depth, MAX_JSON_DEPTH);
                return SANDBOX_ERR_CONFIG_INVALID;
            }
        } else if (c == '}' || c == ']') {
            if (depth > 0) {
                depth--;
            }
        }
        i++;
    }
    return SANDBOX_SUCCESS;
}

// Maximum safe integer value representable by double's 53-bit mantissa (2^53)
constexpr double DOUBLE_SAFE_MAX = 9007199254740992.0;

// Maximum value for uint32 (2^32 - 1)
constexpr double UINT32_MAX_VALUE = 4294967295.0;

// Maximum length constraints for config string fields
constexpr size_t MAX_CLI_NAME_LENGTH = 256;
constexpr size_t MAX_SUB_CLI_NAME_LENGTH = 256;
constexpr size_t MAX_CHALLENGE_LENGTH = 40960;
constexpr size_t MAX_APP_IDENTIFIER_LENGTH = 64;
constexpr size_t MAX_SUBJECT_ID_LENGTH = 4096;
// Kept at 256 as before. A value above NAME_MAX (255) still reaches mkdir and
// fails with ENAMETOOLONG, which MakeCgroupDir calls out by name.
constexpr size_t MAX_BUNDLE_NAME_LENGTH = 256;
constexpr size_t MAX_WORKDIR_LENGTH = 1024;
constexpr size_t MAX_ENV_LENGTH = 10240;
constexpr size_t MAX_TYPE_LENGTH = 10;
constexpr size_t MAX_MEMORY_LIMIT_LENGTH = 32;
constexpr size_t MAX_PID_LIMIT_LENGTH = 16;

// Maximum constraints for nsFlags array
constexpr size_t MAX_NS_FLAGS_COUNT = 10;
constexpr size_t MAX_NS_FLAG_STRING_LENGTH = 24;

// Maximum byte length of a dynamic mount source path
constexpr size_t MAX_POLICY_MOUNT_SOURCE_LENGTH = 1024;

// Default Namespace flags if not specified in config
// mnt|net namespaces are required for sandbox isolation, so they are included in the default flags.
// The rest of the namespaces are optional and can be added via the "nsFlags" config field.
constexpr uint32_t DEFAULT_NS_FLAGS = CLONE_NEWNS;

// Helper: clean up cJSON root and return error code
static inline int CleanupAndReturn(cJSON *root, int ret)
{
    cJSON_Delete(root);
    return ret;
}

static inline int CleanupParsedObjectAndReturn(cJSON *parsedObject, int ret)
{
    if (parsedObject != nullptr) {
        cJSON_Delete(parsedObject);
    }
    return ret;
}

static int ExtractFieldString(cJSON *object, const char *key, std::string &outStr, bool &isNative)
{
    if (cJSON_IsObject(object)) {
        char *printedObj = cJSON_PrintUnformatted(object);
        if (printedObj != nullptr) {
            outStr = printedObj;
            cJSON_free(printedObj);
        }
        isNative = true;
        return SANDBOX_SUCCESS;
    }
    if (cJSON_IsString(object) && object->valuestring != nullptr) {
        outStr = object->valuestring;
        isNative = false;
        return SANDBOX_SUCCESS;
    }
    std::cerr << "Error: Config field '" << key <<
        "' type mismatch: expected object or JSON object string" << std::endl;
    SANDBOX_LOGE("Config field '%{public}s' type mismatch", key);
    return SANDBOX_ERR_CONFIG_INVALID;
}

static int ValidateJsonConstraints(const std::string &jsonStr, const char *key, size_t maxLen)
{
    if (jsonStr.length() > maxLen) {
        std::cerr << "Error: Config field '" << key << "' exceeds max length (" << maxLen << ")" << std::endl;
        SANDBOX_LOGE("Config field '%{public}s' exceeds max length (%{public}zu)", key, maxLen);
        return SANDBOX_ERR_CONFIG_INVALID;
    }
    return CheckJsonDepth(jsonStr);
}

static int GetOptionalObjectField(cJSON *root, const char *key, cJSON *&object, cJSON *&parsedObject, size_t maxLen)
{
    object = cJSON_GetObjectItem(root, key);
    parsedObject = nullptr;
    if (object == nullptr) {
        return SANDBOX_SUCCESS;
    }

    std::string objectStr;
    bool isNativeObject = false;

    int ret = ExtractFieldString(object, key, objectStr, isNativeObject);
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }

    if (!isNativeObject && objectStr.empty()) {
        object = nullptr;
        return SANDBOX_SUCCESS;
    }

    ret = ValidateJsonConstraints(objectStr, key, maxLen);
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }

    if (isNativeObject) {
        return SANDBOX_SUCCESS;
    }

    parsedObject = cJSON_Parse(objectStr.c_str());
    if (!cJSON_IsObject(parsedObject)) {
        std::cerr << "Error: Config field '" << key << "' parsed result is not an object" << std::endl;
        SANDBOX_LOGE("Config field '%{public}s' parsed result is not an object", key);
        return CleanupParsedObjectAndReturn(parsedObject, SANDBOX_ERR_CONFIG_INVALID);
    }
    object = parsedObject;
    return SANDBOX_SUCCESS;
}

// Helper: parse a required uint64 field
// Uses cJSON_GetNumberValue() for better precision; falls back to string parsing
// for values that may exceed double's 53-bit mantissa precision.
static int ParseUint64Field(cJSON *root, const char *key, uint64_t &out)
{
    cJSON *item = cJSON_GetObjectItem(root, key);
    if (!cJSON_IsNumber(item)) {
        std::cerr << "Error: Config field '" << key << "' missing or not a number" << std::endl;
        SANDBOX_LOGE("Config field '%{public}s' missing or not a number (expected uint64)", key);
        return SANDBOX_ERR_CONFIG_INVALID;
    }
    double d = cJSON_GetNumberValue(item);
    // If the value fits safely in double's 53-bit mantissa, use direct cast
    if (d >= 0 && d <= DOUBLE_SAFE_MAX) {
        out = static_cast<uint64_t>(d);
    } else {
        // For values exceeding 2^53, parse from the raw JSON string to avoid precision loss
        std::cerr << "Error: Config field '" << key << "' value out of range for uint64: " << d << std::endl;
        SANDBOX_LOGE("Config field '%{public}s' value out of range for uint64: %{public}f", key, d);
        return SANDBOX_ERR_CONFIG_INVALID;
    }
    return SANDBOX_SUCCESS;
}

// Helper: parse a required uint32 field
// Uses valuedouble and range check to avoid cJSON valueint truncation for
// values exceeding INT_MAX.
static int ParseUint32Field(cJSON *root, const char *key, uint32_t &out)
{
    cJSON *item = cJSON_GetObjectItem(root, key);
    if (!cJSON_IsNumber(item)) {
        std::cerr << "Error: Config field '" << key << "' missing or not a number" << std::endl;
        SANDBOX_LOGE("Config field '%{public}s' missing or not a number (expected uint32)", key);
        return SANDBOX_ERR_CONFIG_INVALID;
    }
    double d = cJSON_GetNumberValue(item);
    if (d < 0 || d > UINT32_MAX_VALUE) {
        std::cerr << "Error: Config field '" << key << "' value out of range for uint32: " << d << std::endl;
        SANDBOX_LOGE("Config field '%{public}s' value out of range for uint32: %{public}f", key, d);
        return SANDBOX_ERR_CONFIG_INVALID;
    }
    out = static_cast<uint32_t>(d);
    return SANDBOX_SUCCESS;
}

// Helper: parse a required int32 field (signed, e.g. pid_t)
static int ParseInt32Field(cJSON *root, const char *key, int32_t &out)
{
    cJSON *item = cJSON_GetObjectItem(root, key);
    if (!cJSON_IsNumber(item)) {
        std::cerr << "Error: Config field '" << key << "' missing or not a number" << std::endl;
        SANDBOX_LOGE("Config field '%{public}s' missing or not a number (expected int32)", key);
        return SANDBOX_ERR_CONFIG_INVALID;
    }
    double d = cJSON_GetNumberValue(item);
    if (d < INT32_MIN || d > INT32_MAX) {
        std::cerr << "Error: Config field '" << key << "' value out of range for int32: " << d << std::endl;
        SANDBOX_LOGE("Config field '%{public}s' value out of range for int32: %{public}f", key, d);
        return SANDBOX_ERR_CONFIG_INVALID;
    }
    out = static_cast<int32_t>(d);
    return SANDBOX_SUCCESS;
}

// Parse a decimal/hex string into a u64. Returns false if the text is empty,
// negative, overflows u64, or carries trailing non-numeric characters.
static bool ParseU64Strict(const std::string &text, uint64_t &value)
{
    if (text.empty() || text.front() == '-') {
        return false;
    }
    errno = 0;
    char *end = nullptr;
    unsigned long long parsed = std::strtoull(text.c_str(), &end, 0);
    if (errno == ERANGE || end == text.c_str() || *end != '\0') {
        return false;
    }
    value = static_cast<uint64_t>(parsed);
    return true;
}

// Helper: parse a required string field with maximum length check
static int ParseStringFieldWithMaxLen(cJSON *root, const char *key,
    std::string &out, size_t maxLen)
{
    cJSON *item = cJSON_GetObjectItem(root, key);
    if (!cJSON_IsString(item) || item->valuestring == nullptr) {
        std::cerr << "Error: Config field '" << key << "' missing or not a string" << std::endl;
        SANDBOX_LOGE("Config field '%{public}s' missing or not a string", key);
        return SANDBOX_ERR_CONFIG_INVALID;
    }
    std::string val = item->valuestring;
    if (val.length() > maxLen) {
        std::cerr << "Error: Config field '" << key << "' exceeds max length (" <<
                  maxLen << ")" << std::endl;
        SANDBOX_LOGE("Config field '%{public}s' exceeds max length (%{public}zu)",
            key, maxLen);
        return SANDBOX_ERR_CONFIG_INVALID;
    }
    out = val;
    return SANDBOX_SUCCESS;
}

// Helper: parse an optional string field with maximum length check
static int ParseOptionalStringFieldWithMaxLen(cJSON *root, const char *key,
    std::string &out, size_t maxLen)
{
    cJSON *item = cJSON_GetObjectItem(root, key);
    if (item == nullptr) {
        return SANDBOX_SUCCESS;
    }
    if (!cJSON_IsString(item) || item->valuestring == nullptr) {
        std::cerr << "Error: Config field '" << key << "' must be a string" << std::endl;
        SANDBOX_LOGE("Config field '%{public}s' must be a string", key);
        return SANDBOX_ERR_CONFIG_INVALID;
    }
    std::string val = item->valuestring;
    if (val.length() > maxLen) {
        std::cerr << "Error: Config field '" << key << "' exceeds max length (" <<
                  maxLen << ")" << std::endl;
        SANDBOX_LOGE("Config field '%{public}s' exceeds max length (%{public}zu)",
            key, maxLen);
        return SANDBOX_ERR_CONFIG_INVALID;
    }
    out = val;
    return SANDBOX_SUCCESS;
}

// Helper: parse an optional cgroup limit: "max" or a non-zero decimal value.
static int ParseLimitField(cJSON *root, const char *key, std::string &out, size_t maxLen)
{
    cJSON *item = cJSON_GetObjectItem(root, key);
    if (item == nullptr) {
        return SANDBOX_SUCCESS;
    }
    if (!cJSON_IsString(item) || item->valuestring == nullptr) {
        std::cerr << "Error: Config field '" << key << "' must be a string" << std::endl;
        SANDBOX_LOGE("Config field '%{public}s' must be a string", key);
        return SANDBOX_ERR_CONFIG_INVALID;
    }
    const std::string value = item->valuestring;
    uint64_t parsed = 0;
    if (value.size() > maxLen || value.empty() ||
        (value != CGROUP_LIMIT_MAX && (!ParseDecimalU64(value, parsed) || parsed == 0))) {
        std::cerr << "Error: Config field '" << key <<
            "' must be \"max\" or a positive decimal value" << std::endl;
        SANDBOX_LOGE("Config field '%{public}s' has an invalid limit value", key);
        return SANDBOX_ERR_CONFIG_INVALID;
    }
    out = value;
    return SANDBOX_SUCCESS;
}

// Helper: parse type field (max length MAX_TYPE_LENGTH)
static int ParseTypeField(cJSON *root, std::string &out)
{
    cJSON *item = cJSON_GetObjectItem(root, "type");
    if (item == nullptr) {
        out = "cli"; // default type is cli
        return SANDBOX_SUCCESS;
    }
    return ParseStringFieldWithMaxLen(root, "type", out, MAX_TYPE_LENGTH);
}

// Helper: parse the optional name field, or empty
static int ParseNameField(cJSON *root, std::string &out)
{
    cJSON *item = cJSON_GetObjectItem(root, "name");
    if (item == nullptr) {
        return SANDBOX_SUCCESS;
    }
    if (!cJSON_IsString(item) || item->valuestring == nullptr) {
        std::cerr << "Error: Config field 'name' must be a string" << std::endl;
        SANDBOX_LOGE("Config field 'name' must be a string");
        return SANDBOX_ERR_CONFIG_INVALID;
    }
    // Same rule the service applies: alphanumeric, '_' or '-', within
    // SESSION_NAME_MAX_LENGTH. Empty means "generate one later".
    const std::string nameVal = item->valuestring;
    if (!nameVal.empty() && !IsValidSessionName(nameVal)) {
        std::cerr << "Error: Config field 'name' may only contain alphanumerics, '_' or '-'" << std::endl;
        SANDBOX_LOGE("Config field 'name' has a character the service does not allow");
        return SANDBOX_ERR_CONFIG_INVALID;
    }
    out = nameVal;
    return SANDBOX_SUCCESS;
}

/*
 * bundleName is used as a cgroup path component. Refuse separators and dot
 * entries so it cannot escape the user's directory; empty stays legal because
 * only the limited-resource path requires it.
 */
static int ParseBundleNameField(cJSON *root, std::string &out)
{
    int ret = ParseStringFieldWithMaxLen(root, "bundleName", out, MAX_BUNDLE_NAME_LENGTH);
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }
    if (!out.empty() && (out == "." || out == ".." || out.find('/') != std::string::npos)) {
        std::cerr << "Error: Invalid bundleName: " << out << std::endl;
        SANDBOX_LOGE("Invalid bundleName: %{public}s", out.c_str());
        return SANDBOX_ERR_CONFIG_INVALID;
    }
    return SANDBOX_SUCCESS;
}

// Helper: parse optional env object
static int ParseEnvField(cJSON *root, std::map<std::string, std::string> &out)
{
    cJSON *item = nullptr;
    cJSON *parsedEnv = nullptr;
    int ret = GetOptionalObjectField(root, "env", item, parsedEnv, MAX_ENV_LENGTH);
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }
    if (item == nullptr) {
        return SANDBOX_SUCCESS;
    }
    cJSON *envItem = nullptr;
    cJSON_ArrayForEach(envItem, item) {
        if (envItem == nullptr || envItem->string == nullptr ||
            !cJSON_IsString(envItem) || envItem->valuestring == nullptr) {
            std::cerr << "Error: Config field 'env' should contain string key-value pairs" << std::endl;
            SANDBOX_LOGE("Config field 'env' should contain string key-value pairs");
            return CleanupParsedObjectAndReturn(parsedEnv, SANDBOX_ERR_CONFIG_INVALID);
        }
        if (envItem->string[0] == '\0' || strchr(envItem->string, '=') != nullptr) {
            std::cerr << "Error: Config field 'env' key must not be empty or contain '='" << std::endl;
            SANDBOX_LOGE("Config field 'env' key must not be empty or contain '='");
            return CleanupParsedObjectAndReturn(parsedEnv, SANDBOX_ERR_CONFIG_INVALID);
        }
        out[envItem->string] = envItem->valuestring;
    }
    return CleanupParsedObjectAndReturn(parsedEnv, SANDBOX_SUCCESS);
}

static int ParsePolicyMountSource(cJSON *mountItem, SandboxConfig::PolicyMount &mount)
{
    cJSON *source = cJSON_GetObjectItem(mountItem, "source");
    if (!cJSON_IsString(source) || source->valuestring == nullptr) {
        std::cerr << "Error: Config field 'policy.mounts[].source' missing or not a string" << std::endl;
        SANDBOX_LOGE("Config field 'policy.mounts[].source' missing or not a string");
        return SANDBOX_ERR_CONFIG_INVALID;
    }
    std::string path = source->valuestring;
    if (path.length() > MAX_POLICY_MOUNT_SOURCE_LENGTH) {
        std::cerr << "Error: Config field 'policy.mounts[].source' exceeds max length (" <<
                  MAX_POLICY_MOUNT_SOURCE_LENGTH << ")" << std::endl;
        SANDBOX_LOGE("Config field 'policy.mounts[].source' exceeds max length (%{public}zu)",
            MAX_POLICY_MOUNT_SOURCE_LENGTH);
        return SANDBOX_ERR_CONFIG_INVALID;
    }
    if (!IsCanonicalAbsolutePath(path)) {
        std::cerr << "Error: Config field 'policy.mounts[].source' must be a canonical absolute path: " <<
                  path << std::endl;
        SANDBOX_LOGE("Config field 'policy.mounts[].source' is not a canonical absolute path");
        return SANDBOX_ERR_CONFIG_INVALID;
    }
    // "/" is accepted: it carries the whole filesystem into the view, the same
    // bind a "/" -> "/" template entry does. A policy mount at a template bind's
    // exact target replaces that bind.
    mount.source = std::move(path);
    return SANDBOX_SUCCESS;
}

static int ParsePolicyMountMode(cJSON *mountItem, SandboxConfig::PolicyMount &mount)
{
    cJSON *mode = cJSON_GetObjectItem(mountItem, "mode");
    if (mode == nullptr) {
        std::cerr << "Error: Config field 'policy.mounts[].mode' missing" << std::endl;
        SANDBOX_LOGE("Config field 'policy.mounts[].mode' missing");
        return SANDBOX_ERR_CONFIG_INVALID;
    }
    if (!cJSON_IsString(mode) || mode->valuestring == nullptr) {
        std::cerr << "Error: Config field 'policy.mounts[].mode' must be a string" << std::endl;
        SANDBOX_LOGE("Config field 'policy.mounts[].mode' must be a string");
        return SANDBOX_ERR_CONFIG_INVALID;
    }
    // "rw" asks for no change: the bind already carries the source's mode, and
    // a read-only superblock cannot be made writable by a bind remount.
    if (mode->valuestring[0] == '\0' ||
        strcmp(mode->valuestring, "none") == 0 ||
        strcmp(mode->valuestring, "rw") == 0) {
        mount.mode = SandboxConfig::PolicyMountMode::NONE;
        return SANDBOX_SUCCESS;
    }
    if (strcmp(mode->valuestring, "ro") == 0) {
        mount.mode = SandboxConfig::PolicyMountMode::RO;
        return SANDBOX_SUCCESS;
    }
    std::cerr << "Error: Config field 'policy.mounts[].mode' must be 'ro', 'rw', 'none' or '' "
                 "(same as 'none')" << std::endl;
    SANDBOX_LOGE("Config field 'policy.mounts[].mode' must be 'ro', 'rw', 'none' or '' "
        "(same as 'none')");
    return SANDBOX_ERR_CONFIG_INVALID;
}

static int ParsePolicyMountItem(cJSON *mountItem, SandboxConfig::PolicyMount &mount)
{
    if (!cJSON_IsObject(mountItem)) {
        std::cerr << "Error: Config field 'policy.mounts' should contain objects" << std::endl;
        SANDBOX_LOGE("Config field 'policy.mounts' should contain objects");
        return SANDBOX_ERR_CONFIG_INVALID;
    }

    int ret = ParsePolicyMountSource(mountItem, mount);
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }
    return ParsePolicyMountMode(mountItem, mount);
}

static int ParsePolicyMounts(cJSON *policy, SandboxConfig::Policy &out)
{
    cJSON *mounts = cJSON_GetObjectItem(policy, "mounts");
    if (mounts == nullptr) {
        return SANDBOX_SUCCESS;
    }
    if (!cJSON_IsArray(mounts)) {
        std::cerr << "Error: Config field 'policy.mounts' type mismatch: expected array" << std::endl;
        SANDBOX_LOGE("Config field 'policy.mounts' type mismatch: expected array");
        return SANDBOX_ERR_CONFIG_INVALID;
    }

    int size = cJSON_GetArraySize(mounts);
    std::set<std::string> targets;
    for (int i = 0; i < size; i++) {
        SandboxConfig::PolicyMount mount;
        int ret = ParsePolicyMountItem(cJSON_GetArrayItem(mounts, i), mount);
        if (ret != SANDBOX_SUCCESS) {
            return ret;
        }
        if (!targets.insert(mount.source).second) {
            std::cerr << "Error: Duplicate policy mount target: " << mount.source << std::endl;
            SANDBOX_LOGE("Duplicate policy mount target: %{public}s", mount.source.c_str());
            return SANDBOX_ERR_CONFIG_INVALID;
        }
        out.mounts.push_back(std::move(mount));
    }
    return SANDBOX_SUCCESS;
}

static int ParsePolicyField(cJSON *root, SandboxConfig &config)
{
    cJSON *item = nullptr;
    cJSON *parsedPolicy = nullptr;
    int ret = GetOptionalObjectField(root, "policy", item, parsedPolicy, MAX_POLICY_JSON_LENGTH);
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }
    if (item == nullptr) {
        return SANDBOX_SUCCESS;
    }
    ret = ParseLimitField(item, "memoryLimit", config.memoryLimit, MAX_MEMORY_LIMIT_LENGTH);
    if (ret != SANDBOX_SUCCESS) {
        return CleanupParsedObjectAndReturn(parsedPolicy, ret);
    }
    ret = ParseLimitField(item, "pidLimit", config.pidLimit, MAX_PID_LIMIT_LENGTH);
    if (ret != SANDBOX_SUCCESS) {
        return CleanupParsedObjectAndReturn(parsedPolicy, ret);
    }
    ret = ParsePolicyMounts(item, config.policy);
    if (ret != SANDBOX_SUCCESS) {
        SANDBOX_LOGE("Parse policy mounts failed, ret=%{public}d", ret);
        return CleanupParsedObjectAndReturn(parsedPolicy, ret);
    }
#ifdef CONFIG_SHELL_SANDBOX
    ret = CmdParser::ParseOperationControlRuleGroups(item, config.policy.addOperationControlRuleGroups,
        SANDBOX_POLICY_PARSE_STARTUP);
    if (ret != SANDBOX_SUCCESS) {
        SANDBOX_LOGE("Parse AddOperationControlRuleGroups failed, ret=%{public}d", ret);
        return CleanupParsedObjectAndReturn(parsedPolicy, ret);
    }
#endif
    return CleanupParsedObjectAndReturn(parsedPolicy, SANDBOX_SUCCESS);
}

// Helper: parse optional nsFlags string array and convert directly to bitmask
static int ParseNsFlagsField(cJSON *root, uint32_t &out)
{
    out = DEFAULT_NS_FLAGS;
    cJSON *item = cJSON_GetObjectItem(root, "nsFlags");
    if (item == nullptr) {
        return SANDBOX_SUCCESS;
    }
    if (!cJSON_IsArray(item)) {
        std::cerr << "Error: Config field 'nsFlags' type mismatch: expected array" << std::endl;
        SANDBOX_LOGE("Config field 'nsFlags' type mismatch: expected array");
        return SANDBOX_ERR_CONFIG_INVALID;
    }
    int size = cJSON_GetArraySize(item);
    if (static_cast<size_t>(size) > MAX_NS_FLAGS_COUNT) {
        std::cerr << "Error: nsFlags array size (" << size << ") exceeds max (" <<
                  MAX_NS_FLAGS_COUNT << ")" << std::endl;
        SANDBOX_LOGE("nsFlags array size (%{public}d) exceeds max (%{public}zu)",
            size, MAX_NS_FLAGS_COUNT);
        return SANDBOX_ERR_CONFIG_INVALID;
    }
    std::vector<std::string> flags;
    for (int i = 0; i < size; i++) {
        cJSON *flagItem = cJSON_GetArrayItem(item, i);
        if (!cJSON_IsString(flagItem) || flagItem->valuestring == nullptr) {
            std::cerr << "Error: nsFlags[" << i << "] should be string" << std::endl;
            SANDBOX_LOGE("nsFlags[%{public}d] should be string", i);
            return SANDBOX_ERR_CONFIG_INVALID;
        }
        std::string flagVal = flagItem->valuestring;
        if (flagVal.length() > MAX_NS_FLAG_STRING_LENGTH) {
            std::cerr << "Error: nsFlags[" << i << "] exceeds max length (" <<
                      MAX_NS_FLAG_STRING_LENGTH << ")" << std::endl;
            SANDBOX_LOGE("nsFlags[%{public}d] exceeds max length (%{public}zu)",
                i, MAX_NS_FLAG_STRING_LENGTH);
            return SANDBOX_ERR_CONFIG_INVALID;
        }
        flags.push_back(flagVal);
    }
    return CmdParser::ConvertNsFlags(flags, out);
}

int CmdParser::ParseConfig(const std::string &jsonStr, SandboxConfig &config)
{
    config = SandboxConfig();

    int depthRet = CheckJsonDepth(jsonStr);
    if (depthRet != SANDBOX_SUCCESS) {
        return depthRet;
    }

    cJSON *root = cJSON_Parse(jsonStr.c_str());
    if (root == nullptr) {
        const char *p = cJSON_GetErrorPtr();
        std::cerr << "Error: Failed to parse config JSON: " <<
                  (p != nullptr ? p : "unknown") << std::endl;
        SANDBOX_LOGE("Failed to parse config JSON: %{public}s",
            p != nullptr ? p : "unknown");
        return SANDBOX_ERR_CONFIG_INVALID;
    }

    std::function<int()> parseSteps[] = {
        [&]() -> int { return ParseUint64Field(root, "callerTokenId", config.callerTokenId); },
        [&]() -> int { return ParseInt32Field(root, "callerPid", config.callerPid); },
        [&]() -> int { return ParseUint32Field(root, "uid", config.uid); },
        [&]() -> int { return ParseUint32Field(root, "gid", config.gid); },
        [&]() -> int {
            return ParseOptionalStringFieldWithMaxLen(root, "challenge", config.challenge, MAX_CHALLENGE_LENGTH);
        },
        [&]() -> int {
            int ret = ParseStringFieldWithMaxLen(root, "appIdentifier", config.appIdentifier,
                                                 MAX_APP_IDENTIFIER_LENGTH);
            if (ret != SANDBOX_SUCCESS) {
                SANDBOX_LOGE("Parse config field 'appIdentifier' failed, ret=%{public}d", ret);
                return ret;
            }
            // A cli caller sends it empty and nothing on that path reads the
            // number, so 0 stands in for it. A value that is there must be a u64,
            // refused here so the whole config goes before any delivery step.
            uint64_t appIdentifierU64 = 0;
            if (!config.appIdentifier.empty() &&
                !ParseU64Strict(config.appIdentifier, appIdentifierU64)) {
                std::cerr << "Error: appIdentifier is not a valid u64: \"" << config.appIdentifier << "\"" << std::endl;
                SANDBOX_LOGE("appIdentifier '%{public}s' is not a valid u64", config.appIdentifier.c_str());
                return SANDBOX_ERR_CONFIG_INVALID;
            }
            config.appIdentifierU64 = appIdentifierU64;
            return SANDBOX_SUCCESS;
        },
        [&]() -> int { return ParseBundleNameField(root, config.bundleName); },
        [&]() -> int {
            int ret = ParseTypeField(root, config.type);
            if (ret != SANDBOX_SUCCESS) {
                return ret;
            }
            if (config.type == "cli") {
                ret = ParseStringFieldWithMaxLen(root, "cliName", config.cliName, MAX_CLI_NAME_LENGTH);
                if (ret != SANDBOX_SUCCESS) {
                    return ret;
                }
                return ParseStringFieldWithMaxLen(root, "subCliName", config.subCliName, MAX_SUB_CLI_NAME_LENGTH);
            } else if (config.type == "shell") {
                ret = CheckShellTypeAllowed();
                if (ret != SANDBOX_SUCCESS) {
                    return ret;
                }
                config.cliName = "";
                config.subCliName = "";
                return SANDBOX_SUCCESS;
            } else {
                std::cerr << "Error: Config field 'type' must be 'cli' or 'shell'" << std::endl;
                SANDBOX_LOGE("Config field 'type' must be 'cli' or 'shell'");
                return SANDBOX_ERR_CONFIG_INVALID;
            }
        },
        [&]() -> int { return ParseNameField(root, config.name); },
        [&]() -> int {
            return ParseOptionalStringFieldWithMaxLen(root, "workdir", config.workdir, MAX_WORKDIR_LENGTH);
        },
        [&]() -> int {
            return ParseOptionalStringFieldWithMaxLen(root, "subjectId", config.subjectId,
                                                      MAX_SUBJECT_ID_LENGTH);
        },
        [&]() -> int { return ParseEnvField(root, config.env); },
        [&]() -> int { return ParsePolicyField(root, config); },
        [&]() -> int { return ParseNsFlagsField(root, config.nsFlags); },
    };

    for (const auto& step : parseSteps) {
        int ret = step();
        if (ret != SANDBOX_SUCCESS) {
            return CleanupAndReturn(root, ret);
        }
    }

    cJSON_Delete(root);
    return SANDBOX_SUCCESS;
}

#ifdef CONFIG_SHELL_SANDBOX
int CmdParser::ParseOperationControlPolicy(const std::string &jsonStr,
    std::vector<SandboxPolicyRuleGroup> &ruleGroups)
{
    if (jsonStr.size() > MAX_POLICY_JSON_LENGTH) {
        SANDBOX_LOGE("Operation control policy exceeds maximum length");
        return SANDBOX_ERR_CONFIG_INVALID;
    }
    int ret = CheckJsonDepth(jsonStr);
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }

    cJSON *root = cJSON_Parse(jsonStr.c_str());
    if (!cJSON_IsObject(root)) {
        SANDBOX_LOGE("Operation control policy must be a JSON object");
        cJSON_Delete(root);
        return SANDBOX_ERR_CONFIG_INVALID;
    }

    std::vector<SandboxPolicyRuleGroup> parsedRuleGroups;
    // DYNAMIC, not STARTUP: this is a policy handed to a sandbox that is already
    // running, so the phase rules refuse the modules that only make sense at boot.
    ret = CmdParser::ParseOperationControlRuleGroups(root, parsedRuleGroups,
        SANDBOX_POLICY_PARSE_DYNAMIC);
    cJSON_Delete(root);
    if (ret == SANDBOX_SUCCESS) {
        ruleGroups.swap(parsedRuleGroups);
    }
    return ret;
}

#endif // CONFIG_SHELL_SANDBOX

CmdInfo CmdParser::ParseCommandFromArgv(int argc, char *argv[])
{
    CmdInfo info;
    if (argc <= 0 || argv == nullptr) {
        return info;
    }

    for (int i = 0; i < argc; i++) {
        if (argv[i] != nullptr) {
            info.argv.push_back(argv[i]);
        }
    }

    SANDBOX_LOGD("CmdParser: argv array - parsed to %{public}zu args", info.argv.size());
    return info;
}

int CmdParser::ConvertNsFlags(const std::vector<std::string> &nsFlags, uint32_t &flags)
{
    uint32_t parsed = DEFAULT_NS_FLAGS;
    for (const auto &flag : nsFlags) {
        if (flag == "mnt") {
            parsed |= CLONE_NEWNS;
        } else if (flag == "net") {
            parsed |= CLONE_NEWNET;
        } else if (flag == "uts") {
            parsed |= CLONE_NEWUTS;
        } else if (flag == "ipc") {
            parsed |= CLONE_NEWIPC;
        } else if (flag == "pid") {
            parsed |= CLONE_NEWPID;
        } else if (flag == "user") {
            parsed |= CLONE_NEWUSER;
        } else {
            // Not skipped: an unknown name is a namespace the caller believes it
            // asked for. Dropping it would start a sandbox weaker than the one
            // the config describes, and nothing downstream could tell.
            std::cerr << "Error: Config field 'nsFlags' has unknown namespace '" <<
                         flag << "'" << std::endl;
            SANDBOX_LOGE("Config field 'nsFlags' has unknown namespace '%{public}s'", flag.c_str());
            return SANDBOX_ERR_CONFIG_INVALID;
        }
    }

    flags = parsed;
    return SANDBOX_SUCCESS;
}

} // namespace SANDBOX
} // namespace AccessControl
} // namespace OHOS
