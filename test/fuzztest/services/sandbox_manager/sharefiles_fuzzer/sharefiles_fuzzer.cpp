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

#include "sharefiles_fuzzer.h"

#include <cstdint>
#include <string>
#include <vector>
#include "fuzz_common.h"
#include "share_files.h"

using namespace OHOS::AccessControl::SandboxManager;

namespace OHOS {
namespace {
const uint32_t CFG_TYPE_NUM = 3;
const uint32_t BUNDLE_TYPE_NUM = 3;
const uint32_t PREFIX_NUM = 7;
const uint32_t PERMISSION_NUM = 4;
const uint32_t SCOPE_MAX = 3;
// TransAndSetToMap is only reachable via GetAllShareCfg/GetShareCfgByBundle, which
// need the BundleMgr SA and always fail in the fuzz environment, so fuzz it directly
// in-process with structured JSON to cover the profile parsing branches.
const std::string SHARE_PATH_PREFIXES[] = {
    "/el2/", "/base/", "/el5/", "/el1/", "", "/", "el2/x",
};
const std::string SHARE_PERMISSIONS[] = {"r", "r+w", "w", ""};
const std::vector<std::string> PREDEFINED_CFGS = {
    R"({"share_files":{"scopes":[{"path":"/el2/bundle","permission":"r"}]}})",
    R"({"share_files":{"scopes":[{"path":"/base/bundle","permission":"r+w"}]}})",
    R"({"share_files":{"scopes":[{"path":"not-exist","permission":"r"}]}})",
    R"({"share_files":{"scopes":[]}})",
    R"({"share_files":{}})",
    R"({"share_files":null})",
    R"({"other":1})",
    R"([1,2,3])",
    R"("str")",
    "",
    R"({"share_files":{"scopes":[{"path":"/el2/a/b/c/d/e/f/g/h","permission":"r"}]}})",
    R"({"share_files":{"scopes":[{"path":"/el2/","permission":"r"}]}})",
};

std::string BuildShareCfgJson(PolicyInfoRandomGenerator &gen)
{
    std::string json = "{\"share_files\":{\"scopes\":[";
    uint32_t scopeNum = gen.GetData<uint8_t>() % SCOPE_MAX + 1; // 1-3 scopes
    for (uint32_t i = 0; i < scopeNum; ++i) {
        std::string name;
        gen.GenerateString(name);
        json += "{\"path\":\"" + SHARE_PATH_PREFIXES[gen.GetData<uint8_t>() % PREFIX_NUM] + name +
            "\",\"permission\":\"" + SHARE_PERMISSIONS[gen.GetData<uint8_t>() % PERMISSION_NUM] + "\"},";
    }
    json += "]}}";
    return json;
}
}

bool ShareFilesFuzzTest(const uint8_t *data, size_t size)
{
    if ((data == nullptr) || (size == 0)) {
        return false;
    }

    PolicyInfoRandomGenerator gen(data, size);

    std::string cfginfo;
    uint32_t cfgType = gen.GetData<uint8_t>() % CFG_TYPE_NUM;
    if (cfgType == 0) {
        cfginfo = PREDEFINED_CFGS[gen.GetData<uint8_t>() % PREDEFINED_CFGS.size()];
    } else if (cfgType == 1) {
        cfginfo = BuildShareCfgJson(gen);
    } else {
        gen.GenerateString(cfginfo);
    }

    std::string bundleName;
    uint32_t bundleType = gen.GetData<uint8_t>() % BUNDLE_TYPE_NUM;
    if (bundleType == 0) {
        bundleName = "com.example.fuzz";
    } else if (bundleType == 1) {
        bundleName = ""; // empty name makes AddToMap fail and rollback
    } else {
        gen.GenerateString(bundleName);
    }
    int32_t userId = gen.GetData<int32_t>() % 1000;

    SandboxManagerShare &share = SandboxManagerShare::GetInstance();
    (void)share.TransAndSetToMap(cfginfo, bundleName, userId);

    // query the accumulated share map so FindPermission covers the prefix-match branches
    std::string queryPath;
    gen.GenerateString(queryPath);
    (void)share.FindPermission(bundleName, static_cast<uint32_t>(userId), queryPath);

    if (gen.GetData<uint8_t>() % 2 == 0) { // 2 is flag max
        share.DeleteByBundleName(bundleName);
    }
    return true;
}
}

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Run your code on data */
    OHOS::ShareFilesFuzzTest(data, size);
    return 0;
}
