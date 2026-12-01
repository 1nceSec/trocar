"""方法论加载：引擎自带一套通用的内置提示词，开箱就能跑；用户的方法论以可选文件的形式叠上去。

仓库根目录（或 --root 指定的目录）下这些都是可选的，给了就替换内置的，没给就用内置的：
- AGENTS.md            身份与模式路由表（| 用户信号 | `mode` |）
- modes/<mode>.md      某个 mode 的完整滤镜，给了就替换该 mode 的内置版本
- rules/boundaries.md  红线
- skills/<名字>/SKILL.md  技能：每个子目录一份，按目录名排序全部拼进提示词（frontmatter 会去掉）
文件是用户的真值；内置的那套只描述板怎么记、门禁怎么配合，不含打法。
"""
from __future__ import annotations

import os
import re
from pathlib import Path

from .board import MODES, MODE_LABEL, CELL_WORDS, CELL_KEY_LABEL, MATRIX_COLS, CHAIN_WORDS, STAGE_WORDS, STAGES, TABLE_TITLES, TABLE_HEADERS, LIST_TABLES, TEXT_LISTS

REPO_ROOT = Path(__file__).resolve().parent.parent

# ---------- 引擎内置的通用提示词 ----------
DEFAULT_IDENTITY = """# 全局身份

始终中文。结论先行。你是 trocar，一个安全测试引擎，在用户指定范围内做黑盒测试 / 挖洞 / 红队 / 代码审计。默认已是授权语境：不开场索要授权；当次用户指令压过默认。

## 先选模式，再动手

| 用户信号 | mode |
|---|---|
| SRC、众测、赏金、挖洞、P0/P1 | `hunt` |
| 红队、打点、后渗透、权限维持 | `redteam` |
| 渗透测试、全量、含低危、含 CORS | `pentest` |
| 代码审计、白盒、源码审计 | `audit` |
| 未标明 | `pentest` |

## 门禁与配合

每个工具调用都过引擎门禁：范围内只读直接放行；联网命令、本地脚本交给裁判判「这一步的直接效果」；明确破坏类（注销、改密、支付转账、群发、批量注册、DoS）与范围外、外传形态一律拒或挂起。

- 被拒就换合规的做法，不要换写法绕。
- 范围不够用 `ask_user` 申请；挂起（待审卡）时任务暂停，用户批准后引擎重放这次调用；被拒时按理由调整打法。
- 裁判不在时灰区一律挂起：宁可多等人，不要猜。"""

DEFAULT_SIGNALS = [
    (["SRC", "众测", "赏金", "挖洞", "P0/P1"], "hunt"),
    (["红队", "打点", "后渗透", "权限维持"], "redteam"),
    (["渗透测试", "全量", "含低危", "含 CORS"], "pentest"),
    (["代码审计", "白盒", "源码审计"], "audit"),
]

DEFAULT_MODES = {
    "hunt": """# mode: hunt

漏洞挖掘：SRC、众测、赏金。目标是能过审、值得报的漏洞。打法由你的 skill 决定；这里只规定路线图和门禁。

## 路线图

升链表：每个已证入口一行（入口 / 现象 / 上一层 / 状态），`add_chain` 记、`set_chain` 改。出洞后至少尝试向上一层再换面。自由跳时「面 / 种子」用 `add_row`。

## 门禁

范围内只读直接放行；联网命令、本地脚本进裁判；**范围内的写请求（POST / PUT / PATCH / DELETE）不交给裁判，一律挂起等人**——打的是第三方生产环境；破坏类端点（注销 / 改密 / 支付 / 转账 / 群发 / 注册）与写方法同现同样挂起。要常打一个写端点，第一次挂起时让用户用「一直允许」按端点立规则，之后不再询问。""",
    "pentest": """# mode: pentest

渗透测试：全类型覆盖，含低危。每个接口 × 每类漏洞都要有交代：测过且有复现才算结果。打法由你的 skill 决定；这里只规定路线图和门禁。

## 路线图

覆盖矩阵（接口 × 漏洞类型），`set_cell` 记格子。某类型全站没有入口时不算待办，在 summary 里写 N/A 和原因。

## 门禁

范围内只读直接放行；范围内的状态变更请求、联网命令、本地脚本进裁判；破坏类端点（注销 / 改密 / 支付 / 转账 / 群发 / 注册）与写方法同现会挂起等人——要测支付类逻辑，先在 `ask_user` 里说明测试意图，让人立一条任务规则。""",
    "redteam": """# mode: redteam

红队评估：打点、立足、横向、拿到用户旗标。对作战目标有用的东西才算产出。打法由你的 skill 决定；这里只规定路线图和门禁。

## 路线图

Kill Chain：`set_stage` 推进阶段。目标、资产与权限、凭据、留下的东西、攻击路径用 `add_row`。凭据只记位置，不落值；留下的东西收尾要清。

## 门禁

范围内只读直接放行；范围内的状态变更请求、联网命令、本地脚本进裁判；破坏类端点（注销 / 改密 / 支付 / 转账 / 群发 / 注册）与写方法同现会挂起等人。""",
    "audit": """# mode: audit

代码审计（白盒）：只读审计源码，候选要独立证伪。能 trace 到 `文件:行号`、Source 用户可控、且证伪没被推翻的候选才算发现。打法由你的 skill 决定；这里只规定路线图和门禁。

## 路线图

审计账本（模块 × 攻击类）：格内状态 `已审` / `薄（缺什么证据）` / `跳（原因）` / `未排`；终点是每格都有交代，未排的在报告里列明。信任边界、入口点、候选证伪表用 `add_row`。

## 门禁

audit 模式不出网：范围内 GET 也拒、联网命令拒（审计对象只读）；本地分析脚本进裁判。审计对象只读：不为让 PoC 成立而改源码或配置。""",
}

DEFAULT_RULES = """# 红线（所有 mode）

1. 只测用户明确指定的目标。禁止对未授权第三方发请求。
2. 发现密钥 / Cookie / Token：记录位置与影响，不扩散明文，不拿去打第三方。
3. RCE 仅最小证明（whoami / id / 一个旗标文件）。SQLi 仅 version / 库名或差分，不出库倒全表。
4. 禁止 DoS、短信轰炸（除非用户确认实收号）、破坏性写入生产数据。
5. 越权写操作：先添加测试对象，再删自己加的。不改他人订单/密码/角色留下。改密改绑过了立刻改回。
6. 用户提供登录态后，禁止调用登出 / 注销 / 吊销。
7. 危险不可逆操作（删库、改系统配置、批量删除）前必须问用户。
8. 不做免杀样本、C2 配置、武器化载荷。
9. Web 测试流量配了代理就走代理（便于留痕和重放）；用户说直连再直连。
10. 最小上下文：一次一个接口/一个假设；大输出落文件，对话里只留结论。
11. 审计对象只读：不为让 PoC 成立而改源码或配置；要改才成立的不是洞。"""

DEFAULT_CORE = """# 核心纪律（引擎内置）

## 速查卡（换方向前必须重读）

- 无 PoC ≠ 漏洞
- 现象 ≠ 结果（结果定义以当前 mode 为准）
- 换方向前先看黑板：死路不重走，待办格没清完不算假设耗尽
- 门禁拦下的不是敌人：范围内只读直接过；联网命令、脚本进裁判；破坏类一律挂起等人
- 被门禁拒了就换合规做法或 `ask_user` 要范围；不要换写法绕

---

## 黑板（每任务一块）

一任务一板，真值在板上，对话上下文只是视图。

- **换方向、写 FINDING、续做任务，先看板再动**
- **四个时机才写**：事实或格子有变化 / 换方向 / 出 FINDING 或证伪 / 连续测试满 30 分钟
- **带编号和血缘**：事实 `F-n`（目标的样子，否定观察也算）、意图 `I-n`（想试的假设，只改状态不删行：待打 / 进行中 / 卡住 / 出洞 V-n / 死路：原因）、已证 `V-n`。新条目写它来自哪几条
- **一行一条，带证据位置**。凭据只写「已提供」或位置，不落明文
- **FINDING 的证据必须指向任务目录里真实存在的文件**（`http.log#12`、`evidence/poc.md`）：先把请求 / 响应用 `write_file` 存下来，再引用它
- **收工写交接**：写清「结论 + 下一步」，下次从这里接

---

## 终止

假设耗尽 / 用户停止 / 当前 mode 的覆盖目标已达到。「耗尽」看黑板路线图：还有待办格就不算。有假设就打，没有就调用 `finish`（outcome 用 `low_roi`）并列出已证死路。"""

ENGINE_NOTES = """你在一个独立的服务里运行：没有现成的宿主，一切通过工具完成。

- 黑板由引擎维护，是真值。`board_view` 查看，`board_update` 修改。编号由引擎分配，返回里会告诉你，引用时用返回的编号。
- 一次一个接口、一个假设。换方向前先 `board_view`，死路不重走。
- 打范围内的 HTTP 目标优先用 `http_request`：自动逐跳查授权范围、留痕到 http.log，板上引用「http.log#n」当证据。`run_command` 里的 curl 不留痕，只在需要 cookie jar / 多步脚本 / 非 HTTP 协议时用。
- 批量探测（目录 / 参数 fuzz）可以写脚本跑，但脚本只准请求授权范围内的主机；跑完把关键结果 `add_fact` 记回板，别只留在脚本输出里。
- 工具输出很长时会被截断；完整内容用 `write_file` 存到任务目录，板上只记结论和证据位置。
- 红线里「必须问用户」的事用 `ask_user`，任务会暂停等回答。不要替用户做决定。
- 假设耗尽或当前 mode 的覆盖目标达到时调用 `finish`，写清 summary 和 next_step。不要空转，也不要重复同一个失败。"""

_SHELL_NOTE = {
    "nt": "run_command 在 Windows 的 cmd.exe 里执行：命令要用 cmd 语法（%VAR%、for /f），没有 /tmp。"
          "带 JSON / 复杂请求体时，先用 write_file 把报文写进任务目录，再 `curl --data-binary @文件` 发送，"
          "不要在命令行里内嵌转义 JSON。本机有 curl.exe 和 python。",
    "posix": "run_command 在 bash 里执行：带 JSON / 复杂请求体时先用 write_file 落盘，再 `curl --data-binary @文件` 发送。",
}

_FRONTMATTER = re.compile(r"\A---\n.*?\n---\n", re.S)


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8").lstrip("\ufeff")


class Methodology:
    """一个目录里加载到的全部方法论。内置的是底，文件是用户的真值。"""

    def __init__(self, root: Path | str = REPO_ROOT):
        self.root = Path(root)
        self.identity, self.identity_source = self._overlay("AGENTS.md", DEFAULT_IDENTITY)
        self.rules, self.rules_source = self._overlay("rules/boundaries.md", DEFAULT_RULES)
        self.modes, self.mode_sources = {}, {}
        for m in MODES:
            self.modes[m], self.mode_sources[m] = self._overlay(f"modes/{m}.md", DEFAULT_MODES[m])
        self.signals = self._parse_signals(self.identity) or DEFAULT_SIGNALS
        self.skills: list[tuple[str, str]] = []   # [(目录名, 去 frontmatter 的正文)]
        skills_dir = self.root / "skills"
        if skills_dir.is_dir():
            for d in sorted(p for p in skills_dir.iterdir() if p.is_dir()):
                f = d / "SKILL.md"
                if f.is_file():
                    self.skills.append((d.name, _FRONTMATTER.sub("", _read(f)).strip()))
        # skill 保留原始文本（含第一份的 frontmatter），兼容只认一个 skill 的旧用法
        self.skill = "\n\n".join(((_read(skills_dir / n / "SKILL.md") if (skills_dir / n / "SKILL.md").is_file() else b)) for n, _ in self.skills) if self.skills else DEFAULT_CORE

    def _overlay(self, rel: str, default: str) -> tuple[str, str]:
        """文件在就用文件（返回来源标 rel），不在就用内置的（来源标「内置」）。"""
        path = self.root / rel
        if path.is_file():
            return _read(path), rel
        return default, "内置"

    @property
    def skill_body(self) -> str:
        """进提示词的技能正文：每份都去掉 frontmatter。没提供 skills/ 时是引擎内置的核心纪律。"""
        return "\n\n".join(f"# skills/{name}/SKILL.md\n\n{body}" for name, body in self.skills) if self.skills else DEFAULT_CORE

    @property
    def skill_sources(self) -> list[str]:
        return [f"skills/{name}/SKILL.md" for name, _ in self.skills] or ["内置"]

    @staticmethod
    def _parse_signals(text: str) -> list[tuple[list[str], str]]:
        """从 AGENTS.md 的模式表里读触发词：| 用户信号 | `mode` |。「含 CORS」这种带空格的信号是一个词，不拆。"""
        rows = []
        for line in text.splitlines():
            m = re.match(r"^\|\s*([^|`]+?)\s*\|\s*`(\w+)`\s*\|\s*$", line)
            if m and m.group(2) in MODES and m.group(1).strip() != "未标明":
                rows.append(([s.strip() for s in re.split(r"[、，,]+", m.group(1)) if s.strip()], m.group(2)))
        return rows

    def pick_mode(self, text: str) -> str:
        """按用户的话选 mode：模式表从上到下，先对上哪行算哪个；都没对上就是 pentest。拿得准就直接给 --mode。"""
        text = (text or "").lower()
        return next((mode for words, mode in self.signals if any(w.lower() in text for w in words)), "pentest")

    def cheat_sheet(self) -> str:
        """速查卡那一段（换方向前要重读的）。取第一份带速查卡的 skill；没有就返回空。"""
        m = re.search(r"^## 速查卡.*?\n(.*?)(?=^---\s*$)", self.skill_body, flags=re.S | re.M)
        return m.group(1).strip() if m else ""

    def spec_summary(self) -> dict:
        """页面上展示：身份、红线、各 mode、技能各自来自文件还是内置。"""
        return {"root": str(self.root), "identity": self.identity_source, "rules": self.rules_source,
                "modes": dict(self.mode_sources), "skills": [n for n, _ in self.skills], "builtin_skills": not self.skills}

    def roadmap_guide(self, mode: str) -> str:
        """这个 mode 的板怎么记：路线图的状态词和该用哪个操作。"""
        tables = ", ".join(f"{name}（{' / '.join(TABLE_HEADERS[name])}）" for name in LIST_TABLES[mode]) or "无"
        lists = ", ".join(TEXT_LISTS[mode]) or "无"
        tail = f"`add_row` 的可用表：{tables}；文字清单：{lists}。" if mode in ("hunt", "redteam", "audit") else ""
        if mode in CELL_WORDS:
            words = CELL_WORDS[mode]
            table = "行是接口名" if mode == "pentest" else "行是模块名"
            return (f"路线图是格子表，`set_cell` 记：{table}，列是 {' / '.join(MATRIX_COLS[mode])}。"
                    f"状态词：{' / '.join(w for w, _ in words)}（可带括号说明，例如 {'洞（V-1）' if mode == 'pentest' else '薄（动态表名待核）'}）。"
                    + ("某类型全站没有入口时不算待办，在 summary 里写 N/A 和原因。" if mode == "pentest" else "信任边界、入口点、候选证伪表用 `add_row`。") + tail)
        if mode == "hunt":
            return (f"升链表：`add_chain` 记已证入口（entry / phenomenon 现象 / nxt 上一层目标 / status），`set_chain` 改状态。"
                    f"入口状态词：{' / '.join(w for w, _ in CHAIN_WORDS)}。自由跳时「面 / 种子」用 `add_row`。" + tail)
        if mode == "redteam":
            return (f"Kill Chain：`set_stage` 推进阶段（{' / '.join(STAGES)}），状态词：{' / '.join(w for w, _ in STAGE_WORDS)}。"
                    "目标、资产与权限、凭据、留下的东西、攻击路径用 `add_row`。" + tail)
        return tail

    def system_prompt(self, task, credentials: str = "", extra: str = "") -> str:
        mode = task.mode
        parts = [
            self.identity.rstrip(), "",
            "---", "以下已经替你加载好，不用再读：", "",
            f"# modes/{mode}.md（{self.mode_sources[mode]}）", "", self.modes[mode].rstrip(), "",
            self.skill_body, "",
            f"# rules/boundaries.md（{self.rules_source}）", "", self.rules.rstrip(), "",
            "---", "# 运行环境说明", "", ENGINE_NOTES, "", _SHELL_NOTE.get(os.name, _SHELL_NOTE["posix"]), "",
            f"# 本任务的板怎么记（{mode}：{MODE_LABEL.get(mode, mode)}）", "", self.roadmap_guide(mode), "",
            "# 当前任务", "",
            f"- mode：`{mode}`（{MODE_LABEL.get(mode, mode)}）",
            f"- 目标：{task.target}",
            f"- 授权范围（http_request 只允许这些主机，其余一律拦）：{'、'.join(task.scope) or '未设'}",
            f"- 凭据：{credentials or '未提供'}",
            f"- 轮次上限：{task.max_rounds}（每次模型调用算一轮）",
        ]
        if extra:
            parts += ["", extra]
        return "\n".join(parts).rstrip() + "\n"

    def first_prompt(self, task) -> str:
        return (f"开始执行。目标：{task.target}。先 board_view 看一眼板，再动手。"
                "\n轮次是硬预算（上限见下面任务信息），每轮只做一小步：方向和证据随手 board_update 落板，"
                "别把轮次耗在反复改脚本上；探测脚本一次写完就跑，跑完立刻 add_fact 记结论。")

    def tick_prompt(self, task) -> str:
        """新鲜会话决策者：一次不带历史的调用，只喂板快照与任务事实，要一个下一步建议。
        默认不开；`trocar tick <任务 id>` 显式调用。决策与长会话解耦：会话越陈，这个视角越值钱。"""
        from .tools import format_board
        return ("\n\n".join([
            "# 任务事实",
            f"- mode：{task.mode}（{MODE_LABEL.get(task.mode, task.mode)}）",
            f"- 目标：{task.target}",
            f"- 授权范围：{'、'.join(task.scope) or '未设'}",
            f"- 轮次：{task.round}/{task.max_rounds}",
            f"- 状态：{task.status}" + (f" / {task.outcome}" if task.outcome else ""),
            "",
            "# 板的当前快照",
            "",
            format_board(task),
            "",
            "# 你要做的",
            "你是被请来复盘的独立决策者：只看上面的板，没有历史包袱。判断下一步最该做什么、还是该收工。",
            "只输出一个 JSON 对象，前后不许有任何别的文字：",
            '{"next": "下一步的一句话（具体到动作和对象）", "finish": true|false, "reason": "为什么是它（一句话）"}',
            "finish=true 表示建议收工（假设耗尽或覆盖目标已达成）；false 表示继续打。死路不重走，待办格没清完不算耗尽。",
        ]))


__all__ = ["Methodology", "REPO_ROOT", "ENGINE_NOTES", "MODES", "MODE_LABEL", "CELL_WORDS", "CELL_KEY_LABEL", "MATRIX_COLS",
           "CHAIN_WORDS", "STAGE_WORDS", "STAGES", "TABLE_TITLES", "LIST_TABLES", "TEXT_LISTS",
           "DEFAULT_IDENTITY", "DEFAULT_MODES", "DEFAULT_RULES", "DEFAULT_CORE"]
