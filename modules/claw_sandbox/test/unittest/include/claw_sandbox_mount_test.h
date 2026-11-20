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

#ifndef CLAW_SANDBOX_MOUNT_TEST_H
#define CLAW_SANDBOX_MOUNT_TEST_H

#include <gtest/gtest.h>

#include <cstdint>
#include <fstream>
#include <iterator>
#include <string>
#include <sys/types.h>

namespace OHOS {
namespace AccessControl {
namespace SANDBOX {

// Caller identity shared by the session and resource placement tests.
constexpr uint32_t TEST_UID = 20020026;
constexpr pid_t TEST_APP_CALLER_PID = 4242;

// A directory this test can actually create in, or "" when there is none.
std::string MakeTempRoot(const std::string &tag);

inline std::string ReadTextFile(const std::string &path)
{
    std::ifstream in(path);
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

class ClawSandboxMountTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();

    void SetUp();
    void TearDown();
};
} // SANDBOX
} // AccessControl
} // OHOS

#endif // CLAW_SANDBOX_MOUNT_TEST_H
