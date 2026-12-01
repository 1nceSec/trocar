<div align="center">

# Trocar

**把安全测试方法论跑成独立服务的引擎**

中文 | [English](README_EN.md)

[![GitHub release](https://img.shields.io/github/v/release/1nceSec/trocar)](https://github.com/1nceSec/trocar/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

</div>

## 这是什么？

Trocar 是一个 Python 标准库实现的引擎：把一套安全测试的**方法论**跑成自主任务——循环归代码，黑板是真值，每个工具调用都过门禁，看板可视化。零第三方依赖，不依附任何 Agent 宿主，支持 Docker。

**仓库里只有框架和门禁，不带方法论。** 引擎自带一套内置的通用提示词（板怎么记、门禁怎么配合、什么时候收工），开箱就能跑。你的打法以 **skill** 的形式放进 `skills/` 目录，见 [skills/README.md](skills/README.md)。设计上参考 ZCode（方法论即规格）和 DSH（对抗证伪），任务可视化参考 ARTEX（探索图 / 发现 / 前沿 / 活动流）。

四个业务模式：`pentest`（渗透测试，覆盖矩阵）、`hunt`（漏洞挖掘，升链表）、`redteam`（红队，Kill Chain）、`audit`（代码审计，账本 + 候选证伪）。

## 形态

```
trocar/                       引擎（约 4200 行，零第三方依赖）
  board.py                    任务板：编号分配、引用校验、四个 mode 的路线图、模式切换
  methodology.py              内置提示词 + 可选叠加（AGENTS.md / modes / rules / skills）
  llm.py                      模型调用：可配置的动态调用（anthropic / openai 协议，只用标准库 HTTP）
  tools.py                    工具：board_view / board_update / http_request / run_command / 文件 / ask_user / finish
  guard.py                    门禁：确定性规则 → 任务规则 → 裁判 → 挂起等人
  agent.py                    循环：调模型 → 执行工具 → 回写板；存盘、留痕、跨进程任务锁
  web.py                      看板服务 + 任务接口
  render.py / static/         看板页面（自包含 HTML）
  __main__.py                 命令行：serve / run / render / tick / guard
skills/                       你的 skill 放这里（每个子目录一份 SKILL.md）；仓库里只有一份说明
tests/                        unittest 套件（230 个，只用标准库）
```

## 用法

模型是可配置的动态调用，不绑定任何网关：

```
TROCAR_LLM_API=anthropic|openai        协议（默认 anthropic）
TROCAR_LLM_BASE_URL=…                  接口地址（anthropic 拼 /v1/messages，openai 拼 /chat/completions）
TROCAR_LLM_MODEL=…  TROCAR_LLM_API_KEY=…
TROCAR_LLM_MAX_TOKENS / TROCAR_LLM_TIMEOUT / TROCAR_LLM_EXTRA   可选
```

```powershell
python -m trocar run --mode hunt --target https://目标 --scope "*.example.com,10.0.0.0/24"   # 同步跑完出结论
python -m trocar run --resume <任务id>            # 续做：暂停 / 跑满 / 中断的任务从板上接着打
python -m trocar run --root D:\my-specs --mode pentest --target https://目标    # 方法论放在仓库之外
python -m trocar serve --port 8000 --sessions sessions    # 看板，默认只绑 127.0.0.1
```

Docker：

```powershell
docker build -t trocar .
docker run --rm -p 127.0.0.1:8000:8000 -v trocar-data:/data -e TROCAR_LOCAL_ONLY=1 -e TROCAR_LLM_… trocar
docker run --rm -p 8000:8000 -v trocar-data:/data -e TROCAR_TOKEN=一串口令 -e TROCAR_LLM_… trocar   # 给别的机器用必须带口令
```

## 看板

- **总览**：新建任务（四个模式各带说明）、**方法论面板**（身份 / 红线 / 各 mode 来自文件还是内置、加载了哪些 skill、裁判配没配）、每个任务一张卡片。
- **任务页**：探索图（事实 F-n → 意图 I-n → 发现 V-n → 目标，连线是血缘）、发现、意图前沿、事实、路线图、决策时间线、引擎活动流、门禁（待审卡 / 拦截历史 / 任务规则）。
- **切换模式**：任务没在跑时可以在任务页切换四个模式或合规档。事实、意图、发现保留，路线图按新模式重建，下次续跑用新模式的提示词从头起。
- **合规档**：勾「国内 SRC 资产」才走红线档——hunt 模式下范围内的写请求一律挂起等人，裁判从严。不勾按模式默认（挖洞默认算国内 SRC，其它模式默认口径）。任务页和总览卡片上都标着当前档位和门禁口径。

## 门禁

引擎里每个工具调用都过三层门禁（`trocar/guard.py`），挂在 `call_tool()` 的唯一入口上：

1. **确定性层**：范围外目标、外传形态、读系统凭据文件、畸形主机直接拒；破坏类端点挂起等人。
2. **任务规则**：任务目录里的 `guard-rules.json`，面板可增删改启停；待审卡上的「一直允许」把批准沉淀成规则。规则放不开确定性拒绝和 mode 硬策略。
3. **裁判**：灰区（范围内的状态变更请求、联网命令、本地脚本）交给模型裁判判「这一次调用的直接效果」，返回严格 JSON。裁判不在或不可达时兜底：灰区一律挂起等人。

裁判跟主模型共用地址 / 协议 / 密钥，模型名单独给，建议用便宜快的模型：

```
TROCAR_JUDGE_MODEL=<Flash 类模型名>      # 或 --judge-model；不设 = 用主模型
TROCAR_JUDGE_TIMEOUT=60                   # 裁判单次最长秒数
```

裁判能看到命令里引用的任务目录脚本的开头部分；缓存按「命令 + 脚本内容」做键。挂起时任务暂停、面板出待审卡（允许一次 / 一直允许 / 拒绝），批准后引擎重放这次调用，拒绝会把理由回给模型。`audit` 模式不出网。

## 安全模型

- 默认只绑 127.0.0.1；没设口令时一律校验 Host 头（挡 DNS 重绑定）；对外暴露必须设口令，恒时比较
- 写操作校验 Origin / Sec-Fetch-Site
- `http_request` 只放行授权范围内的主机，每一跳重定向都重新查；敏感请求头的值在留痕里隐去
- 文件工具只准在任务目录内；板的存档、留痕、门禁文件模型不能碰
- 凭据只进当前任务的提示词，不落盘；一个任务同一时刻只被一个进程跑（文件锁）

## v2 变了什么

v1 是一个带数据库和模板的 Web 应用。v2 把它收敛成标准库引擎：去掉数据库、模板和外部依赖，状态全在任务目录；循环、路线图、门禁都归代码，方法论变成可插拔的 skill。v1 的代码保留在 `v1.x` 标签里。

## 没做的

- 工具镜像：当前镜像只有引擎，nmap / nuclei / sqlmap 这类外部工具要另起 toolset 镜像再挂给 `run_command`
- 多资产并行调度、自动报告生成还没进引擎
