"""方法论加载：把仓里的规格文件读进来，拼成提示词。规格文件是唯一的真值，这里不复制它们的内容。"""
from __future__ import annotations

import os
import re
from pathlib import Path

from .board import MODES, MODE_LABEL, CELL_WORDS, CELL_KEY_LABEL, MATRIX_COLS, CHAIN_WORDS, STAGE_WORDS, STAGES, TABLE_TITLES, TABLE_HEADERS, LIST_TABLES, TEXT_LISTS

REPO_ROOT = Path(__file__).resolve().parent.parent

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


class Methodology:
    def __init__(self, root: Path | str = REPO_ROOT):
        self.root = Path(root)
        self.identity = self._read("AGENTS.md")
        self.skill = self._read("skills/trocar-core/SKILL.md")
        self.rules = self._read("rules/boundaries.md")
        self.modes = {m: self._read(f"modes/{m}.md") for m in MODES}
        self.signals = self._parse_signals(self.identity)

    def _read(self, rel: str) -> str:
        path = self.root / rel
        if not path.is_file():
            raise FileNotFoundError(f"找不到规格文件：{path}")
        return path.read_text(encoding="utf-8").lstrip("\ufeff")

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

    @property
    def skill_body(self) -> str:
        """SKILL.md 的正文，去掉给技能加载器看的 frontmatter。"""
        return re.sub(r"\A---\n.*?\n---\n", "", self.skill, count=1, flags=re.S).strip()

    def cheat_sheet(self) -> str:
        """速查卡那一段（换方向前要重读的）。"""
        m = re.search(r"^## 速查卡.*?\n(.*?)(?=^---\s*$)", self.skill, flags=re.S | re.M)
        return m.group(1).strip() if m else ""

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
            "---", "以下三份已经替你加载好，不用再读：", "",
            f"# modes/{mode}.md", "", self.modes[mode].rstrip(), "",
            "# skills/trocar-core/SKILL.md", "", self.skill_body, "",
            "# rules/boundaries.md", "", self.rules.rstrip(), "",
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
            f"# 任务事实",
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
           "CHAIN_WORDS", "STAGE_WORDS", "STAGES", "TABLE_TITLES", "LIST_TABLES", "TEXT_LISTS"]
