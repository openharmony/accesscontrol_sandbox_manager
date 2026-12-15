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

#ifndef RAW_DATA_COMMON_H
#define RAW_DATA_COMMON_H
#include <cstdint>
#include <sstream>
#include <string>
#include "sandbox_manager_dfx_helper.h"
#include "sandbox_manager_err_code.h"

namespace OHOS {
namespace AccessControl {
namespace SandboxManager {
constexpr uint32_t RAW_DATA_MAX_SIZE = 128 * 1024 * 1024;

inline void ReportRawDataError(const std::string &msg)
{
    std::string error = msg;
    SandboxManagerDfxHelper::WriteExceptionBranch(error);
}

struct RawDataBase {
    uint32_t size = 0;
    const void* data = nullptr;
    std::string serializedData;

    int32_t RawDataCpy(const void* inData)
    {
        if (inData == nullptr || size > RAW_DATA_MAX_SIZE) {
            ReportRawDataError("RawDataCpy invalid size");
            return SANDBOX_MANAGER_SERVICE_PARCEL_ERR;
        }
        std::stringstream ss;
        ss.write(reinterpret_cast<const char *>(inData), size);
        serializedData = ss.str();
        data = reinterpret_cast<const void *>(serializedData.data());
        return SANDBOX_MANAGER_OK;
    }
};
} // namespace SandboxManager
} // namespace AccessControl
} // namespace OHOS
#endif // RAW_DATA_COMMON_H
