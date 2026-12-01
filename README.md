<div align="center">

# Trocar

**把安全测试方法论跑成独立服务的引擎**

中文 | [English](README_EN.md)

[![GitHub release](https://img.shields.io/github/v/release/1nceSec/trocar)](https://github.com/1nceSec/trocar/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

</div>

## 这是什么？

Trocar 是一个 Python 标准库实现的引擎：把一套安全测试的**方法论**（Markdown 规格文件）跑成自主任务——循环归代码，黑板是真值，每个工具调用都过门禁，看板可视化。不依附任何现成的 Agent 宿主，零第三方依赖，支持 Docker。设计上参考 ZCode（方法论即规格）和 DSH（对抗证伪），任务可视化参考 ARTEX（探索图 / 发现 / 前沿 / 活动流）。

四个业务模式：`pentest`（渗透测试，覆盖矩阵）、`hunt`（挖洞，升链表）、`redteam`（红队，Kill Chain）、`audit`（代码审计，账本 + 候选证伪）。

**方法论是插拔的。** 仓库里带的是一套脱敏的**示例规格**（`AGENTS.md`、`modes/`、`skills/trocar-core/SKILL.md`、`rules/boundaries.md`），只描述板怎么记、门禁怎么配合，打法部分是占位。换成你自己的方法论只需要改这几个文件，引擎在启动时把它们拼进系统提示词，代码里不复制它们的内容；也可以用 `--root <规格目录>` 指到仓库之外。

## 形态

```
AGENTS.md                     全局身份 + 模式路由表（引擎启动时加载）
modes/<mode>.md               各模式的滤镜：报什么 / 路线图 / 门禁（示例规格）
skills/trocar-core/SKILL.md   速查卡 + 黑板纪律 + 门禁配合（示例规格）
rules/boundaries.md           红线（示例规格）
trocar/                       引擎（约 3900 行，零第三方依赖）
  board.py                    任务板：编号分配、引用校验、四个 mode 的路线图、进度
  methodology.py              规格加载 → 系统提示词
  llm.py                      模型调用：可配置的动态调用（anthropic / openai 协议，只用标准库 HTTP）
  tools.py                    工具：board_view / board_update / http_request / run_command / 文件 / ask_user / finish
  guard.py                    门禁：确定性规则 → 任务规则 → 裁判 → 挂起等人
  agent.py                    循环：调模型 → 执行工具 → 回写板；存盘、留痕、跨进程任务锁
  web.py                      看板服务 + 任务接口
  render.py / static/         看板页面（自包含 HTML，探索图按最长路径分层、重心法排序）
  __main__.py                 命令行：serve / run / render / tick / guard
tests/                        unittest 套件（211 个，只用标准库），python -X utf8 -m unittest discover -s tests
```

## 用法

模型是可配置的动态调用，不绑定任何网关：

```
TROCAR_LLM_API=anthropic|openai        协议（默认 anthropic）
TROCAR_LLM_BASE_URL=…                  接口地址（anthropic 拼 /v1/messages，openai 拼 /chat/completions）
TROCAR_LLM_MODEL=…  TROCAR_LLM_API_KEY=…
TROCAR_LLM_MAX_TOKENS / TROCAR_LLM_TIMEOUT / TROCAR_LLM_EXTRA   可选
```

命令行（同步跑完出结论，任务停下来等回答时直接在终端里问）：

```powershell
python -m trocar run --mode hunt --target https://目标 --scope "*.example.com,10.0.0.0/24" --credentials "Cookie: …"
python -m trocar run --resume <任务id>            # 续做：暂停 / 跑满 / 中断的任务从板上接着打
python -m trocar render sessions\<任务目录>       # 只出看板页面
```

服务（看板 + 新建 / 回答 / 停止）：

```powershell
python -m trocar serve --port 8000 --sessions sessions    # 默认只绑 127.0.0.1
```

Docker：

```powershell
docker build -t trocar .
# 只给本机用（端口只映射到 127.0.0.1）：
docker run --rm -p 127.0.0.1:8000:8000 -v trocar-data:/data -e TROCAR_LOCAL_ONLY=1 -e TROCAR_LLM_… trocar
# 给别的机器用（必须带口令）：
docker run --rm -p 8000:8000 -v trocar-data:/data -e TROCAR_TOKEN=一串口令 -e TROCAR_LLM_… trocar
```

任务数据（板 / 留痕 / 证据）在任务的会话目录里：`task.json`（板）、`transcript.jsonl`（每轮模型输出与工具结果，含问答）、`http.log`（带序号的请求记录，板上引用它当证据位置）、`guard.log`（门禁的每次判定）、`files/`（存档的响应）、`run.lock`（跨进程任务锁）。

## 看板

每个任务一块板：**探索图**（事实 F-n → 意图 I-n → 发现 V-n → 目标，连线是血缘）、**发现**、**意图前沿**、**事实**、**路线图**（pentest 覆盖矩阵 / hunt 升链表 / redteam Kill Chain / audit 账本）、**决策时间线**、**引擎活动流**、**门禁**（待审卡、拦截历史、任务规则）。服务模式下页面每 2 秒查一次状态戳，板变了自动刷新。

## 安全模型

- 默认只绑 127.0.0.1；**没设口令时一律校验 Host 头**（挡 DNS 重绑定）
- 对外暴露必须设口令（`--token` / `TROCAR_TOKEN`），恒时比较
- 写操作校验 Origin / Sec-Fetch-Site：别的网页没法向本服务提交表单
- `http_request` 只放行授权范围内的主机，**每一跳重定向都重新查**；敏感请求头的值在留痕里隐去
- `read_file` / `write_file` 只准在任务目录内；板的存档、留痕、门禁文件模型不能碰
- 凭据只进当前任务的提示词，不落盘；一个任务同一时刻只被一个进程跑（文件锁）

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

裁判能看到命令里引用的任务目录脚本的开头部分；缓存按「命令 + 脚本内容」做键。hunt 模式的写请求不交给裁判，一律挂起等人（可用规则按端点放宽）。audit 模式不出网。挂起时任务暂停、面板出待审卡（允许一次 / 一直允许 / 拒绝），批准后引擎重放这次调用，拒绝会把理由回给模型。

## v2 变了什么

v1 是一个带数据库和模板的 Web 应用。v2 把它收敛成标准库引擎：去掉数据库、模板和外部依赖，状态全在任务目录；循环、路线图、门禁都归代码，方法论变成可插拔的规格文件。v1 的代码保留在 `v1.x` 标签里。

## 没做的

- 工具镜像：当前镜像只有引擎 + 规格目录，nmap / nuclei / sqlmap 这类外部工具要另起 toolset 镜像再挂给 `run_command`
- 多资产并行调度、自动报告生成还没进引擎
