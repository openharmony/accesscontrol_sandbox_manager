# sandbox_manager — AI Agent Instructions

> **Target audience**: Coding agents (Codex / Claude Code / Copilot / other LLM tools) making changes, reviewing code, or debugging within OpenHarmony `base/accesscontrol/sandbox_manager`.  
> **This file is the top-level guide.** Subdirectory `AGENTS.md` files complement it — see [Where to look](#2-where-to-look-task-to-path).  
> **Before editing**: state the task category (from §2 table), and declare the `standards/` chapters + rule IDs you will follow (§3.1.2) — then start coding. This ensures maintainers can verify your reasoning.  
> **Before declaring done**: output the §9.3 Done-definition checklist with every item ticked or explicitly marked as not executed (with reason + repro command).

---

## 1. Project Overview

Sandbox Manager is an OpenHarmony SystemAbility that **persists, validates, and delivers file-sharing rules between application sandboxes to the kernel MAC layer**. It solves cross-app file access caused by sandbox directory isolation. The project is structured in four layers:

| Layer | Path | Responsibility |
| --- | --- | --- |
| **Interfaces (SDK)** | `interfaces/inner_api/sandbox_manager/` | Public C++ API, IPC client (`SandboxManagerKit`) |
| **Frameworks** | `frameworks/sandbox_manager/` `frameworks/inner_api/sandbox_manager/` | Parcel serialization, logging, DFX, SDK impl |
| **Services (SA)** | `services/sandbox_manager/main/cpp/` | `SystemAbility` main service, policy core logic, RDB persistence, MAC adaptation |
| **Common utils** | `services/common/` `services/sandbox_manager/main/cpp/include/service/` | Shared types, memory mgmt, statistics reporting |
| **Aux modules** | `modules/claw_sandbox/` | seccomp config and execution (see [Where to look](#2-where-to-look-task-to-path)) |

**Language**: C++17  ·  **Build**: GN / Ninja  ·  **Subsystem**: `accesscontrol`  ·  **Component**: `sandbox_manager` (published as `@ohos/sandbox_manager`, see `bundle.json`)

**Knowledge base**: 本仓在 SDD 各阶段（需求分析 / 设计 / 编码 / 验证）引用的详细知识库内容均来自 [abilitykit_sdd](https://gitcode.com/abilitykit_public/abilitykit_sdd)。执行具体要求前请确认该知识库已在本地存在；如不存在，则在代码仓同级目录执行 `git clone https://gitcode.com/abilitykit_public/abilitykit_sdd.git`，下文所有 `abilitykit_sdd/...` 路径均相对该克隆根目录（若本机已装 sdd-insight 镜像，同一套目录结构可直接使用）。该知识库已收录本仓专属规格（`specifications/security/sandbox_manager/`）与概念总结（`summarys/security/sandbox_manager_summarys.md`）。若知识库文档与本文档冲突，以知识库文档为准。

**本文件的分工**：本文档只保留**仓内特有**内容（目录、路由、高危红线、验证流程、Feature Flag）。凡是头文件或知识库已定义的契约，本文档只给指针、不复述——复述必然漂移（历史版本曾把 `OperateMode` 位值与权限常量数量写错）。详见 §7。

---

## 2. Where to look (task → path)

> **Before writing code, classify your task below, open the listed path(s) and any referenced sub-`AGENTS.md`.** Prefer the nearest (subdirectory) file over the top-level one.

| Task category | Open first | Sub-`AGENTS.md` |
| --- | --- | --- |
| Change public SDK API / error codes / public structs | `interfaces/inner_api/sandbox_manager/include/{sandbox_manager_kit.h,sandbox_manager_err_code.h,policy_info.h}` | — |
| Change IPC Stub / Parcel serialization order | `frameworks/sandbox_manager/include/*.h` (esp. `policy_info_vector_parcel.h`, `set_info_parcel.h`, `policy_info_parcel.h`, `*_vec_raw_data.h`) | — |
| Change `SystemAbility` lifecycle / permission check / dispatch | `services/sandbox_manager/main/cpp/include/service/sandbox_manager_service.h` | `services/sandbox_manager/AGENTS.md` |
| Change persistent policy RDB operations / schema / upgrade | `services/sandbox_manager/main/cpp/include/database/*` | `services/sandbox_manager/AGENTS.md` §2 |
| Change MAC kernel dispatch (commands, ioctl, Deny policy) | `services/sandbox_manager/main/cpp/include/mac/mac_adapter.h` | `services/sandbox_manager/AGENTS.md` §3 |
| Change `PolicyInfoManager` business logic (validate, filter, match, cleanup) | `services/sandbox_manager/main/cpp/include/service/policy_info_manager.h` | `services/sandbox_manager/AGENTS.md` §1 |
| Change media-library path handling / shared-file config | `services/sandbox_manager/main/cpp/include/media/*`, `services/sandbox_manager/main/cpp/include/share/*` | — |
| Change `PersistentPreserve` (save on uninstall, restore on reinstall) | `services/sandbox_manager/main/cpp/include/preserve/persistent_preserve.h` | — |
| Change common utilities (`GenericValues` / memory mgmt / DFX reporting) | `services/common/include/**` | `services/common/AGENTS.md` |
| Change feature flags / component metadata / dependency closure | `bundle.json`, `sandbox_manager.gni` | — |
| Change seccomp command config / `claw_sandbox` execution | `modules/claw_sandbox/include/` | — |
| Change tests / add fuzz entry | `test/fuzztest/**`, `services/sandbox_manager/test/` | — |
| Add / change a policy capability or scenario (spec conflicts, missing contracts) | `abilitykit_sdd/specifications/security/sandbox_manager/panorama.md` | KB §3.1.3 |
| Look up coding / memory / concurrency / security rules before coding | `abilitykit_sdd/standards` | KB §3.1.2 |
| Get domain concepts and architecture mental model | `abilitykit_sdd/summarys/security/sandbox_manager_summarys.md` | KB §3.1.1 |
| Pick a tool for UT / device verification / review / PR | `abilitykit_sdd/suits` | KB §3.1.4 |

---

## 3. Knowledge Base & Routing

§3.1 索引外部知识库；§3.2 指向仓内子 `AGENTS.md`；§3.3 按术语定位权威源。

### 3.1 Knowledge base index (`abilitykit_sdd`)

#### 3.1.1 Summarys: 领域概念与概述

**文档路径**：`abilitykit_sdd/summarys`（本仓必读：`summarys/security/sandbox_manager_summarys.md`）

**文档内容**：沙箱管理服务的定位与职责、单服务架构、关键类、策略类型与上下游协作等基础概念；另含 `ability_summarys.md` / `bms_summarys.md` 供跨域问题参考。

**文档适用**：涉及本仓的任何问题、需求及业务讨论，均先读 `summarys/security/sandbox_manager_summarys.md` 建立术语与架构心智模型。例如"新增一个 XXX 策略能力"时，先确认策略类型、`policyFlag` 语义与激活路径，再动手。

**SDD适用**：Define 阶段为主；Specify/Design 前用于补齐术语。

#### 3.1.2 Standards: 编码与设计规范

**文档路径**：`abilitykit_sdd/standards`

**文档内容**：通用编程元准则（哲学层 → 规范层 → 工程层 → 质量层）：`00-philosophy` / `01-coding-standards` / `02-memory-management` / `03-performance` / `04-architecture` / `05-concurrency` / `06-security` / `07-maintainability` / `09-errorcode-conventions`，以及附录 `appendix-a`~`appendix-e`。

**文档适用**：本仓所有 C++ 代码修改必须遵从上述 `00`–`07`、`09` 与附录规则，编码及后续修改不得出现违反规则的实现。注意：`08-constraints.md` 是面向 ability_runtime / ability_base / bundlemanager 的领域约束篇，本仓**仅作参考**，其不变量以本文档 §4 与本仓实际契约（IPC 序号、`MacParams`、RDB schema）为准。

**取用规则（禁止无边界通读）**：`standards/` 共 16 篇，按任务只读命中的篇目，通常 2–3 篇足够：

| 改动性质 | 必读篇目 |
| --- | --- |
| 任何代码改动 | `01-coding-standards`、`09-errorcode-conventions` |
| 内存 / 生命周期 / 智能指针 / 句柄 / RAII | `02-memory-management` |
| 锁 / 单例 / 回调 / 线程 / 异步 | `05-concurrency` |
| 热路径（每 IPC、每条 policy 循环内） | `03-performance` |
| 新增类 / 接口 / 分层 / 依赖 | `04-architecture` |
| 权限校验 / 路径校验 / 日志脱敏 | `06-security` |
| 重命名 / 拆分 / 删除 / 模块整理 | `07-maintainability` |

**声明要求**：编码前须在实施说明或 PR 描述中写出所读篇目及引用的规则 ID（形如 `P9-2.3`、`P2-1.1`）。未声明，或引用的规则 ID 在 `standards/` 中不存在 → 视为未完成（见 §9.3）。

**SDD适用**：Design / Plan 阶段为主；Coding 前必须按上表读命中的篇目。

#### 3.1.3 Specifications: 模块场景与特性规格

**文档路径**：`abilitykit_sdd/specifications/security/sandbox_manager`（入口 `panorama.md`，分层 `0_concepts` / `1_modules` / `2_capabilities` / `3_scenarios` / `4_crosscutting`）

**文档内容**：1 个模块（沙箱规则管理）、12 个能力（`policy_info` / `persist_policy` / `set_policy` / `deny_policy` / `file_deny_policy` / `policy_activation` / `policy_check` / `permission_gate` / `package_lifecycle` / `media_policy` / `share_files` / `ugc_grant`）、35 个场景（persist / temp / deny / access / check / pkg_event / share / ugc 八族）、5 份横切契约（`security_model` / `errorcode_contract` / `compatibility_policy` / `performance_budget` / `dfx_contract`）。规格建立了 `proposal AC → scenario → capability → code` 的可追溯链路。

**文档适用**：新增或调整能力/场景前，先读 `panorama.md` 定位受影响的 capability 与 scenario，确认不与既有规格冲突；若是对原有模块/场景/特性的调整，需与用户交互明确变更点。一旦 `specifications` 内容发生变更（新增、删除或调整），必须以当前用户身份向 abilitykit_sdd 代码仓按原有格式提交变更，并推送到远端请求 Committer 合入。

**SDD适用**：Specify / Design 阶段为主；Check 时用于回归比对。

#### 3.1.4 Suits: 研发工具套件

**文档路径**：`abilitykit_sdd/suits`

**文档内容**：`codecheck`（代码检视）、`ohos-innerapi-ut-gen`（InnerAPI UT 生成，本仓无 NAPI/TS 层，适配度最高）、`simulator_use`（编译 / 烧录 / UT + XTS）、`atomgit-fork-pr-workflow`（提交与 PR）、`ohos-spec-review`（规格对照源码检视）、`kb-batch-spec-gen`、`ohos-hap-gen`、`sdd-suitcase-evaluation`。

**文档适用**：编码完成后的 UT 补充、系统验证、代码检视与提交各阶段按需调用对应 skill。本仓对外面是 C++ inner API，补 UT 优先 `ohos-innerapi-ut-gen`，设备验证优先 `simulator_use`，检视优先 `codecheck`。

**SDD适用**：Plan 之后的 Implement / Verify / Review / Commit 阶段。

### 3.2 Path-based routing

Before editing files under the following directories, read their sub-`AGENTS.md` (or the relevant section of this file if none exists):

| Path | Sub-`AGENTS.md` exists? |
| --- | --- |
| `services/sandbox_manager/` | ✅ `services/sandbox_manager/AGENTS.md` |
| `services/common/` | ✅ `services/common/AGENTS.md` |
| `modules/claw_sandbox/` | ❌ (none yet — use §2 table to find headers) |
| `test/fuzztest/` | ❌ (none yet) |

> **Rule: subdirectory first, then top-level.** If a subdirectory has no `AGENTS.md`, read the headers listed in the §2 table.

### 3.3 Vocabulary-based routing

> 下表只做**术语 → 权威源**定位，不复述取值（取值以权威源为准）。

| Term / abbreviation | Authoritative definition | Use when |
| --- | --- | --- |
| `OperateMode` | `policy_info.h` · 规格 `2_capabilities/policy_info.md` §3.2 | 读写位/Deny 位组合、`MODE_FILTER` 判定 |
| `SandboxRetType` | `policy_info.h` · `4_crosscutting/errorcode_contract.md` §3 | 逐条结果码（`#ret-*`） |
| `SandboxManagerErrCode` | `sandbox_manager_err_code.h` · `errorcode_contract.md` §2 | 接口级返回码（`#code-*`） |
| `PolicyType` / `PolicyInfo` / `SetInfo` | `policy_info.h` · `policy_info.md` §3.1/§3.3 | 载荷结构与路径类型 |
| `policyFlag`（`SetPolicy` 参数） | `policy_info.md` §3.4（`IS_POLICY_ALLOWED_TO_BE_PERSISTED`） | 临时规则后续能否被持久化 |
| `MacParams.policyFlag`（MAC 层） | `mac/mac_adapter.h` | 内核侧规则标签，与上面同名但不同物 |
| `GenericValues` / `VariantValue` | `services/common/AGENTS.md` | RDB 通用键值容器 |
| `PersistentPreserve` | `preserve/persistent_preserve.h` | 卸载保存 / 重装恢复（tokenId 迁移） |
| `MacAdapter::IsMacSupport()` | `mac/mac_adapter.h` | 改 MAC 代码前必须先确认内核支持 |
| `CheckPermission()` / 权限常量 | `sandbox_manager_service.cpp` · `sandbox_manager_const.h` · `permission_gate.md` §3.1 | 新增接口或改鉴权链 |
| 限值（路径长度 / 批量 / SA 空闲 / `MODE_FILTER`） | `sandbox_manager_const.h` · `performance_budget.md` | 批量、长度与生命周期取值 |

---

## 4. Do not / Ask before (high-risk operations)

> These items reflect **real incidents or easily triggered destructive changes** in this repository. Do not bypass them without maintainer confirmation.

### 4.1 Do not (without upgrade confirmation)

- Do **not** change the field order or bit values of `PolicyInfo`, `OperateMode`, `SandboxRetType`, or `SharedDirectoryInfo` — these form the SDK ABI consumed by all apps and services.
- Do **not** change `SandboxManagerErrCode` values or insert new enum values in the middle — append at the end only, and sync the cross-process Stub.
- Do **not** change field order in `*_parcel.h` / `*_raw_data.h` under `frameworks/sandbox_manager/include/` — this breaks IPC serialization.
- Do **not** modify the `MacParams` layout or ioctl command words in `mac/mac_adapter.h` — these are a contract with the kernel driver.
- Do **not** rename `FIELD_*` columns or table names in `database/policy_field_const.h` — schema upgrades must go through `SandboxManagerRdbOpenCallback::OnUpgrade`; `DROP TABLE` is forbidden.
- Do **not** bypass `SandboxManagerService::CheckPermission()` (including mocking it out in unit tests). Mock the `AccessToken` framework result instead.
- Do **not** add runtime dependencies beyond `cJSON` / `hilog` / `relational_store` / `selinux` / `safwk` / `samgr`. Check `bundle.json#deps.components` for the closure.
- Do **not** treat temporary policies (`SetPolicy`, `policyFlag=0`) as persistent — 语义见 KB `2_capabilities/set_policy.md` 与 `persist_policy.md`。
- Do **not** call `MacAdapter` without checking `IsMacSupport()` first — MAC 在内核未使能的产品/模拟器上不可用，所有调用路径须先判空/判支持。
- Do **not** directly `delete` `SandboxManagerService` / `PolicyInfoManager` singletons from `services/common/` utility code; they are managed by `DECLARE_DELAYED_SINGLETON`.

### 4.2 Ask before (escalate to maintainers before starting)

- Changing SA ID / `bundle.json#component.name` / `syscap` — cross-subsystem contract.
- Changing Feature Flag defaults (`sandbox_manager_*.gn` or `bundle.json#features`) — affects all build products.
- Changing batch limits (`MAX_BATCH_COUNT`, `NON_PERSIST_POLICY_BATCH_SIZE`, `PERSIST_POLICY_BATCH_SIZE`) or path limit (`POLICY_PATH_LIMIT`).
- Changing the `CheckPermission()` verification chain or adding new permissions to `sandbox_manager_const.h` — must also update `bundle.json` `requestPermissions`.
- Changing MAC `ioctl` commands or adding new Deny policy modes — couples with kernel and selinux policy files.
- Marking an existing public API `[[deprecated]]` or migrating to a new API — needs release notes.
- Changing seccomp rule loading in `modules/claw_sandbox` — affects device runtime security.

---

## 5. Basic Information

| Attribute | Value |
| --- | --- |
| Repository | `base/accesscontrol/sandbox_manager` |
| Published name | `@ohos/sandbox_manager` (`bundle.json#name`) |
| Subsystem | `accesscontrol` |
| Component | `sandbox_manager` |
| Adapted system type | `standard` |
| ROM / RAM | `10000KB` / `5000KB` |
| Primary language | C++17 |
| Build system | GN / Ninja |
| Feature flags | 5 entries, see §8 |

---

## 6. Directory Structure

```
accesscontrol_sandbox_manager/
├── bundle.json                            # Component metadata, deps, Feature Flags
├── sandbox_manager.gni                    # GN declarations (Feature Flag defaults)
├── BUILD.gn                               # Build entry point
├── interfaces/                            # SDK interface layer (external ABI)
│   └── inner_api/sandbox_manager/
│       ├── include/                       # Public headers (SDK ABI)
│       │   ├── sandbox_manager_kit.h      # SandboxManagerKit entry
│       │   ├── policy_info.h              # PolicyInfo / OperateMode / SandboxRetType / SharedDirectoryInfo
│       │   └── sandbox_manager_err_code.h # SandboxManagerErrCode enum
│       └── src/                           # SDK implementation (IPC client)
├── frameworks/                            # Framework layer
│   ├── sandbox_manager/include/           # Parcel serialization + DFX
│   │   ├── policy_info_vector_parcel.h    # PolicyInfo vector Parcel
│   │   ├── policy_info_parcel.h           # Single PolicyInfo Parcel
│   │   ├── set_info_parcel.h              # SetInfo Parcel
│   │   ├── policy_vec_raw_data.h          # Vector IPC data
│   │   ├── uint32_vec_raw_data.h          # uint32 result vector
│   │   ├── bool_vec_raw_data.h            # bool result vector
│   │   ├── shared_directory_info_vec_raw_data.h
│   │   └── sandbox_manager_dfx_helper.h
│   └── inner_api/sandbox_manager/         # SDK logging, DFX
├── services/                              # Service layer
│   ├── common/                            # Common utilities (indep. .so) → services/common/AGENTS.md
│   │   ├── database/{variant_value,generic_values}.h
│   │   └── utils/{sandbox_memory_manager,data_size_report_adapter}.h
│   └── sandbox_manager/                   # → services/sandbox_manager/AGENTS.md
│       ├── main/cpp/
│       │   ├── include/
│       │   │   ├── service/               # SA main class, PolicyInfoManager, PolicyTrie, constants
│       │   │   ├── database/              # RDB wrapper, field constants, OpenCallback
│       │   │   ├── mac/                   # MacAdapter
│       │   │   ├── media/                 # Media paths
│       │   │   ├── sensitive/             # HiSysEvent subscription
│       │   │   ├── share/                 # Shared files JSON
│       │   │   └── preserve/              # PersistentPreserve
│       │   └── src/                       # Corresponding implementations
│       └── test/{unittest,mock}/
├── modules/claw_sandbox/                  # seccomp command config + execution (no AGENTS.md)
└── test/fuzztest/                         # Fuzz tests (no AGENTS.md)
    ├── innerkits/sandbox_manager/         # SDK-side fuzz (one per API)
    └── services/sandbox_manager/          # SA Stub fuzz
```

---

## 7. Authoritative sources (本文件不复述)

> 接口签名、错误码、枚举位值、限值、生命周期流程、DFX 事件字段**均不在本文件复述**。需要细节时按下表打开权威源；代码与知识库不一致时以代码为准，并同步修正知识库规格。改动契约时须三处同步：**头文件 → KB 规格 → 引用它的场景文件**。

| 需要确认的事实 | 代码权威源 | 规格（`abilitykit_sdd/...`） |
| --- | --- | --- |
| 接口签名与调用形态 | `interfaces/inner_api/sandbox_manager/include/sandbox_manager_kit.h` | `3_scenarios/<族>/*.md` |
| 接口 × 权限矩阵 | `sandbox_manager_service.cpp::CheckPermission` + `sandbox_manager_const.h` | `2_capabilities/permission_gate.md` |
| 接口级错误码 | `sandbox_manager_err_code.h` | `4_crosscutting/errorcode_contract.md` §2（`#code-0`~`#code-14`） |
| 逐条结果码 | `policy_info.h`（`SandboxRetType`） | `4_crosscutting/errorcode_contract.md` §3（`#ret-0`~`#ret-6`） |
| `PolicyInfo` / `PolicyType` / `OperateMode` / `SetInfo` / `policyFlag` | `policy_info.h` | `2_capabilities/policy_info.md` §3.1–§3.4 |
| 限值：路径长度 / 批量 / SA 空闲 / `MODE_FILTER` | `sandbox_manager_const.h` | `4_crosscutting/performance_budget.md`（`#path-limit` / `#batch-limit` / `#sa-lifetime`） |
| 服务架构、SA 3508、启停策略、关键类 | `sandbox_manager_service.h` + `sandbox_manager_service.cpp` | `panorama.md`、`summarys/security/sandbox_manager_summarys.md` |
| 规则生命周期：持久 / 临时 / 激活 / 卸载重装 | `policy_info_manager.cpp`、`persistent_preserve.h` | `persist_policy.md`、`set_policy.md`、`policy_activation.md`、`package_lifecycle.md` |
| DFX 事件与字段 | `hisysevent.yaml`、`sandbox_manager_dfx_helper.{h,cpp}` | `4_crosscutting/dfx_contract.md` |
| 兼容性原则（枚举冻结 / parcel / 降级） | `policy_info.h`、`frameworks/sandbox_manager/include/*parcel*` | `4_crosscutting/compatibility_policy.md` |

---

## 8. Feature Flags

| Flag | Default | Meaning |
| --- | --- | --- |
| `sandbox_manager_feature_coverage` | `false` | Code coverage instrumentation |
| `sandbox_manager_process_resident` | `false` | Process resident (PC=resident, Phone=non-resident); when `false`, builds `sandbox_memory_manager` |
| `sandbox_manager_with_dec` | `false` | Data Execution Prevention |
| `sandbox_manager_dec_ext` | `false` | DEC extension |
| `sandbox_manager_enable_aids` | `false` | AIDs compatibility switch (affects `modules/claw_sandbox`) |

> Defaults are defined in both `sandbox_manager.gni` (top-level) and `bundle.json#features`. They must match; if they diverge, `bundle.json` wins and the `.gni` file should be updated.

---

## 9. Verification Loop

> **You must run the checks in this section before declaring "Done".** List any failures explicitly — do not silently ignore them.

### 9.1 Minimum checks (every change)

```bash
# Build main service + module unit tests
hb build -T sandbox_manager --product-name {product_name}
hb build -T sandbox_manager_build_module_test --product-name {product_name}

# Build fuzz targets
hb build -T sandbox_manager_build_fuzz_test --product-name {product_name}
```

### 9.2 Task-specific checks

| Change path / type | Extra validation |
| --- | --- |
| Changed `interfaces/inner_api/sandbox_manager/include/` | Rebuild and run module UT (`sandbox_manager_build_module_test`); diff SDK ABI |
| Changed `frameworks/sandbox_manager/include/*parcel*` | Run module UT — at minimum `sandboxstub_test`, `persistpolicystub_test`, `unpersistpolicystub_test` |
| Changed `services/sandbox_manager/main/cpp/include/database/` | Run `SandboxManagerRdbOpenCallback::OnUpgrade` upgrade-path test cases, confirm schema evolution executable |
| Changed `mac/mac_adapter.h` | Run module UT + real device or MAC-capable emulator; compare `SANDBOX_MANAGER_MAC_IOCTL_ERR` counts |
| Changed `preserve/persistent_preserve.h` | Simulate uninstall→reinstall flow, verify policy rebinds to new `tokenId` |
| Changed Feature Flag / `bundle.json` | Build on at least 2 products (e.g. `rk3568`, `phone`) |
| Changed `modules/claw_sandbox/` | Run module UT; verify seccomp loading on real device |

### 9.3 Done definition

- [ ] Build passes (`sandbox_manager` + module tests)
- [ ] All relevant module UT tests PASS
- [ ] 编码前声明所读 `standards/` 篇目，并至少引用一条相关规则 ID（如 `P9-2.3`）；缺声明或规则 ID 在 `standards/` 中查不到 → 视为未完成
- [ ] If public API changed: PR description includes **Public API Impact** (signature / enum value / serialization field changes) and maintainer confirmation
- [ ] If RDB schema changed: PR description gives the `OnUpgrade` migration SQL
- [ ] If MAC / permissions changed: PR description explains kernel driver or `bundle.json#permissions` sync points
- [ ] If Feature Flag changed: both `bundle.json` and `sandbox_manager.gni` updated, and PR includes build comparison across 2 products
- [ ] 若改动触及接口 / 错误码 / 限值 / DFX：PR 描述列出所引用的契约锚点（`#code-N` / `#ret-N` / `#path-limit` / `#batch-limit` / `#sa-lifetime`），且每个锚点都能在 `abilitykit_sdd` 规格中解析到

### 9.4 Fallback (when validation cannot be run)

Your final response **must explicitly state**:

1. **Which** checks were **not executed** (e.g. specific product build missing, device-level runtime validation not performed).
2. **Why** — build-machine limitation, environment dependency, product matrix gap (not "the change is small").
3. **Minimum repro command** — a copy-pasteable `hb build -T` line for the maintainer to run on their machine.

> Missing these items means the PR/reply is considered **incomplete**.

---

## 10. Subordinate AGENTS.md Files

Two sub-`AGENTS.md` files exist in this repository. Read them before entering their directories:

- `services/sandbox_manager/AGENTS.md` — Service layer (`PolicyInfoManager` / RDB / MAC / Media / Share / Sensitive) implementation details, component relationships, debugging tips.
- `services/common/AGENTS.md` — Common utilities (`VariantValue` / `GenericValues` / `SandboxMemoryManager` / `DataSizeReportAdapter`) usage and pitfalls.

Subordinate files may supplement implementation details not covered here, but **must not conflict** with the §4 Do not or §9 Verification sections. If a conflict arises, this file takes precedence — notify the maintainer.

---

## 11. Version History

| Version | Date | Changes | Maintainer |
| --- | --- | --- | --- |
| v2.2 | 2026-12-17 | Deduplication pass: removed content already owned by headers or `abilitykit_sdd` (API reference, error-code table, policy-type/limit tables, architecture diagram, policy lifecycle, pitfalls) and replaced them with the §7 authoritative-source table; merged duplicated task-routing bullets into the §2 table. Fixed facts that had drifted from source: `OperateMode` bit values, permission constant count. Added task-routed `standards/` reading table (§3.1.2) plus two Done-definition gates: rule-ID declaration and contract-anchor citation (§9.3). | AI Assistant |
| v2.1 | 2026-12-17 | Added `abilitykit_sdd` knowledge base index (§3.1: Summarys / Standards / Specifications / Suits, mirroring `foundation/bundlemanager/bundle_framework/AGENTS.md`); expanded §2 task table with KB entry rows; renumbered §3.2–§3.4 routing | AI Assistant |
| v2.0 | 2026-07-10 | Full English translation; added "state task/doc/constraints before editing" preamble; repolished for clarity and consistency with the review rubric | AI Assistant |
| v1.1 | 2026-07-08 | Added Where to look / Knowledge Routing / Do not-Ask before / Verification Loop; fixed PolicyInfo fields, error codes, OperateMode bit values, batch limits; added modules/claw_sandbox and PersistentPreserve routing | AI Assistant |
| v1.0 | 2026-01-31 | Initial version | AI Assistant |