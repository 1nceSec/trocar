"""任务板：一个任务一块板。真值在板上，对话上下文只是视图。

编号由引擎分配（事实 F-n、意图 I-n、已证 V-n），引用在写入时就校验，所以板里不会有重复编号或悬空引用。
四种 mode 各有自己的路线图：pentest 覆盖矩阵 / hunt 升链表 + 面 / redteam Kill Chain / audit 审计账本。
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Any

MODES = ("pentest", "hunt", "redteam", "audit")
MODE_LABEL = {"pentest": "渗透测试", "hunt": "漏洞挖掘", "redteam": "红队", "audit": "代码审计"}

INTENT_WORDS = {"待打": "pending", "进行中": "active", "出洞": "done", "死路": "dead", "卡住": "blocked"}
INTENT_KEY_LABEL = {"pending": "待打", "active": "进行中", "done": "出洞", "dead": "死路", "blocked": "卡住"}

SEV_RULES = (
    ("critical", re.compile(r"严重|critical|p0", re.I)),
    ("high", re.compile(r"高|high|p1", re.I)),
    ("medium", re.compile(r"中|medium|p2", re.I)),
    ("low", re.compile(r"低|low|p3", re.I)),
    ("info", re.compile(r"信息|info", re.I)),
)
SEV_LABEL = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危", "info": "信息", "unknown": "未定级"}
SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}

# 路线图的状态词 → 键。按前缀匹配，长的在前
CELL_WORDS = {
    "pentest": (("跳", "skip"), ("待", "pending"), ("无", "none"), ("洞", "found"), ("拦", "blocked"), ("疑", "interest")),
    "audit": (("已审", "done"), ("未排", "todo"), ("薄", "thin"), ("跳", "skip")),
}
CELL_KEY_LABEL = {
    "pentest": {"skip": "跳", "pending": "待", "none": "无", "found": "洞", "blocked": "拦", "interest": "疑"},
    "audit": {"done": "已审", "todo": "未排", "thin": "薄", "skip": "跳"},
}
MATRIX_COLS = {
    "pentest": ["未授权", "越权", "注入", "XSS", "SSRF", "上传", "逻辑", "认证/凭证", "CORS/头/泄露"],
    "audit": ["RCE 链", "注入", "文件", "SSRF", "认证", "越权", "XSS", "逻辑 / 泄露"],
}
CHAIN_WORDS = (("升不动", "stuck"), ("待升", "pending"), ("升中", "active"), ("已升", "done"))
CHAIN_KEY_LABEL = {"stuck": "升不动", "pending": "待升", "active": "升中", "done": "已升"}
STAGE_WORDS = (("未开始", "na"), ("进行中", "active"), ("卡住", "blocked"), ("达成", "done"), ("不做", "na"))
STAGES = ("打点", "立足", "横向", "旗标达成", "维持 / 清理")
STAGE_DEFAULT_WORD = {"打点": "进行中", "立足": "未开始", "横向": "未开始", "旗标达成": "未开始", "维持 / 清理": "不做"}

# 各 mode 的附表：列表表（一行多格）和文字清单
LIST_TABLES = {
    "hunt": ("seeds",),
    "redteam": ("objectives", "assets", "creds", "leftovers"),
    "audit": ("boundaries", "candidates"),
    "pentest": (),
}
TEXT_LISTS = {"redteam": ("paths",), "audit": ("entrypoints",), "hunt": (), "pentest": ()}
TABLE_TITLES = {"seeds": "面 / 种子", "objectives": "目标", "assets": "资产与权限", "creds": "凭据（只记位置，不落值）",
                "leftovers": "留下的东西（收尾要清）", "boundaries": "信任边界（候选只准引用这里的 ID）",
                "candidates": "候选 → 证伪", "paths": "攻击路径", "entrypoints": "入口点（高价值在前）"}
TABLE_HEADERS = {"seeds": ["面 / 种子", "身份", "试过", "结果", "下一步"], "objectives": ["目标", "权重", "达成条件", "状态", "证据"],
                 "assets": ["资产", "权限级别", "怎么进来的"], "creds": ["类型", "主体", "来源资产", "有效"],
                 "leftovers": ["资产", "什么东西", "怎么收"], "boundaries": ["ID", "边界", "强制点"],
                 "candidates": ["候选", "TB", "Source → Sink", "证伪", "回源", "PoC"]}


def sev_of(text: str) -> tuple[str, str]:
    """严重度 → (等级键, 显示名)。认不出的等级键是 unknown，显示名保留原文。"""
    for level, rx in SEV_RULES:
        if rx.search(text or ""):
            return level, SEV_LABEL[level]
    return "unknown", (text or SEV_LABEL["unknown"])


def cell_state(text: str, words) -> tuple[str, str, str]:
    """状态格 → (键, 状态词, 说明)。状态词保留原来的大小写。"""
    raw = (text or "").strip().replace("`", "")
    lower = raw.lower()
    for word, key in words:
        if lower.startswith(word.lower()):
            note = raw[len(word):].strip()
            if (note.startswith("（") and note.endswith("）")) or (note.startswith("(") and note.endswith(")")):
                note = note[1:-1].strip()
            return key, raw[: len(word)], note
    return "unknown", raw, ""


def _now() -> int:
    return int(time.time())


def _norm_id(text: Any) -> str:
    """把 f1 / F-1 / f-1 / F1 都认成 F-1；认不出返回原字符串。"""
    m = re.match(r"^\s*([FIVfiv])\s*-?\s*(\d+)\s*$", str(text or ""))
    return f"{m.group(1).upper()}-{m.group(2)}" if m else str(text or "").strip()


_IDS_RE = re.compile(r"\b[FIV]-\d+\b", re.I)


def _ids(text: str) -> list[str]:
    return [m.group(0).upper() for m in _IDS_RE.finditer(text or "")]


def scope_from_target(target: str) -> list[str]:
    """从目标推出默认授权范围：带协议的取主机（含端口），否则把目标本身当主机规则。"""
    m = re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://([^/?#]+)", target or "")
    return [m.group(1)] if m else [target or ""]


def make_task_id(mode: str, target: str) -> str:
    slug = re.sub(r"[^\w\u4e00-\u9fff]+", "-", (target or "task")).strip("-")
    slug = re.sub(r"^https?-+", "", slug)[:24].strip("-") or "task"
    return f"{mode}-{time.strftime('%Y%m%d', time.localtime())}-{slug}"


@dataclass
class Fact:
    id: str = ""
    text: str = ""
    evidence: str = ""


@dataclass
class Intent:
    id: str = ""
    text: str = ""
    sources: list[str] = field(default_factory=list)
    state: str = "pending"
    note: str = ""

    @property
    def label(self) -> str:
        return INTENT_KEY_LABEL.get(self.state, "待打")


@dataclass
class Finding:
    id: str = ""
    severity: str = ""
    type: str = ""
    endpoint: str = ""
    title: str = ""
    evidence: str = ""
    sources: list[str] = field(default_factory=list)

    @property
    def level(self) -> str:
        return sev_of(self.severity)[0]

    @property
    def label(self) -> str:
        return sev_of(self.severity)[1]

    @property
    def name(self) -> str:
        return self.title or self.endpoint or self.severity


@dataclass
class Decision:
    round: int = 0
    parts: list[str] = field(default_factory=list)


@dataclass
class Cell:
    key: str = "pending"
    word: str = ""
    note: str = ""


@dataclass
class Row:
    name: str = ""
    cells: dict[str, Cell] = field(default_factory=dict)


@dataclass
class Chain:
    entry: str = ""
    phenomenon: str = ""
    nxt: str = ""
    key: str = "pending"
    word: str = "待升"
    note: str = ""
    evidence: str = ""


@dataclass
class Stage:
    name: str = ""
    key: str = "na"
    word: str = "未开始"
    status_note: str = ""
    evidence: str = ""
    note: str = ""


@dataclass
class Task:
    id: str = ""
    mode: str = "pentest"
    target: str = ""
    scope: list[str] = field(default_factory=list)
    status: str = "running"       # running / paused / finished / stopped / failed
    outcome: str = ""             # done / low_roi / blocked / need_user / stopped / max_rounds / error
    round: int = 0
    max_rounds: int = 60
    created: int = field(default_factory=_now)
    updated: int = field(default_factory=_now)
    summary: str = ""
    next_step: str = ""
    question: str = ""            # 暂停时等用户回答的问题
    guard_pending: dict | None = None   # 门禁待审卡（脱敏）：面板据此渲染批准 / 拒绝；原始调用只在内存里
    cn_src: bool = False          # 国内 SRC 资产：才走红线档（hunt 的写请求一律挂起、裁判从严）；其它资产用默认口径
    facts: list[Fact] = field(default_factory=list)
    intents: list[Intent] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    decisions: list[Decision] = field(default_factory=list)
    matrix_cols: list[str] = field(default_factory=list)
    matrix_rows: list[Row] = field(default_factory=list)       # pentest 覆盖矩阵 / audit 审计账本
    chains: list[Chain] = field(default_factory=list)          # hunt 升链表
    seeds: list[list[str]] = field(default_factory=list)       # hunt 面 / 种子
    stages: list[Stage] = field(default_factory=list)          # redteam Kill Chain
    objectives: list[list[str]] = field(default_factory=list)
    assets: list[list[str]] = field(default_factory=list)
    creds: list[list[str]] = field(default_factory=list)
    paths: list[str] = field(default_factory=list)
    leftovers: list[list[str]] = field(default_factory=list)
    boundaries: list[list[str]] = field(default_factory=list)  # audit 信任边界
    entrypoints: list[str] = field(default_factory=list)
    candidates: list[list[str]] = field(default_factory=list)
    log: list[dict] = field(default_factory=list)              # 引擎级活动流：每轮调了什么工具

    # ---------- 建 / 存 / 读 ----------
    @classmethod
    def new(cls, mode: str, target: str, scope: list[str] | None = None, task_id: str | None = None, max_rounds: int = 60) -> "Task":
        task = cls(id=task_id or make_task_id(mode, target), mode=mode if mode in MODES else "pentest", target=target,
                   scope=[s for s in (scope or scope_from_target(target)) if s], max_rounds=max_rounds)
        if task.mode in MATRIX_COLS:
            task.matrix_cols = list(MATRIX_COLS[task.mode])
        if task.mode == "redteam":
            task.stages = [Stage(name=s, key=dict(STAGE_WORDS)[STAGE_DEFAULT_WORD[s]], word=STAGE_DEFAULT_WORD[s]) for s in STAGES]
        return task

    def touch(self) -> None:
        self.updated = _now()

    def apply_mode(self, mode: str, cn_src: bool | None = None) -> str:
        """切换模式或合规档。事实、意图、发现、决策都保留；路线图按新模式重建（旧路线图的格子不跨模式沿用）。
        返回给面板看的一句话；出错时以「错误：」开头。"""
        if mode not in MODES:
            return f"错误：没有 {mode!r} 这个模式。"
        if mode == self.mode and cn_src is None:
            return "错误：模式没变。"
        if mode != self.mode:
            old, self.mode = self.mode, mode
            self.matrix_cols = list(MATRIX_COLS[mode]) if mode in MATRIX_COLS else []
            self.matrix_rows = []
            self.stages = ([Stage(name=s, key=dict(STAGE_WORDS)[STAGE_DEFAULT_WORD[s]], word=STAGE_DEFAULT_WORD[s]) for s in STAGES]
                           if mode == "redteam" else [])
            if mode != "hunt":
                self.chains, self.seeds = [], []
            note = f"切换模式 {old} → {mode}：路线图重建，事实 / 意图 / 发现保留"
        else:
            note = "合规档调整"
        parts = [note]
        if cn_src is not None:
            self.cn_src = bool(cn_src)
            parts.append(f"{'国内 SRC 红线档' if self.cn_src else '默认口径'}")
        parts.append("从此按新口径继续")
        self.decisions.append(Decision(self.round, parts))
        self.touch()
        return "。".join(parts[:2]) + "。"

    def to_dict(self) -> dict:
        return {
            "id": self.id, "mode": self.mode, "target": self.target, "scope": list(self.scope), "status": self.status,
            "outcome": self.outcome, "round": self.round, "max_rounds": self.max_rounds, "created": self.created, "updated": self.updated,
            "summary": self.summary, "next_step": self.next_step, "question": self.question,
            "guard_pending": dict(self.guard_pending) if self.guard_pending else None,
            "cn_src": bool(self.cn_src),
            "facts": [vars(f) for f in self.facts],
            "intents": [vars(i) for i in self.intents],
            "findings": [vars(v) for v in self.findings],
            "decisions": [{"round": d.round, "parts": list(d.parts)} for d in self.decisions],
            "matrix_cols": list(self.matrix_cols),
            "matrix_rows": [{"name": r.name, "cells": {c: vars(x) for c, x in r.cells.items()}} for r in self.matrix_rows],
            "chains": [vars(c) for c in self.chains],
            "seeds": [list(s) for s in self.seeds],
            "stages": [vars(s) for s in self.stages],
            "objectives": [list(x) for x in self.objectives], "assets": [list(x) for x in self.assets], "creds": [list(x) for x in self.creds],
            "paths": list(self.paths), "leftovers": [list(x) for x in self.leftovers], "boundaries": [list(x) for x in self.boundaries],
            "entrypoints": list(self.entrypoints), "candidates": [list(x) for x in self.candidates],
            "log": [dict(e) for e in self.log[-200:]],
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Task":
        task = cls(id=d.get("id", ""), mode=d.get("mode", "pentest"), target=d.get("target", ""), scope=list(d.get("scope", [])),
                   status=d.get("status", "finished"), outcome=d.get("outcome", ""), round=int(d.get("round", 0)), max_rounds=int(d.get("max_rounds", 60)),
                   created=int(d.get("created", 0)), updated=int(d.get("updated", 0)), summary=d.get("summary", ""), next_step=d.get("next_step", ""),
                   question=d.get("question", ""), matrix_cols=list(d.get("matrix_cols", [])), log=list(d.get("log", [])))
        task.guard_pending = d.get("guard_pending") or None
        task.cn_src = bool(d.get("cn_src", False))
        task.facts = [Fact(**x) for x in d.get("facts", [])]
        task.intents = [Intent(**x) for x in d.get("intents", [])]
        task.findings = [Finding(**x) for x in d.get("findings", [])]
        task.decisions = [Decision(**x) for x in d.get("decisions", [])]
        task.matrix_rows = [Row(name=r["name"], cells={c: Cell(**x) for c, x in r["cells"].items()}) for r in d.get("matrix_rows", [])]
        task.chains = [Chain(**x) for x in d.get("chains", [])]
        task.stages = [Stage(**x) for x in d.get("stages", [])]
        for name in ("seeds", "objectives", "assets", "creds", "leftovers", "boundaries", "candidates", "paths", "entrypoints"):
            setattr(task, name, [list(x) if isinstance(x, list) else x for x in d.get(name, [])])
        return task

    # ---------- 查 ----------
    def known_ids(self) -> set[str]:
        return {x.id for x in (*self.facts, *self.intents, *self.findings) if x.id}

    def intent_counts(self) -> dict[str, int]:
        counts = {"pending": 0, "active": 0, "blocked": 0, "done": 0, "dead": 0}
        for i in self.intents:
            counts[i.state] = counts.get(i.state, 0) + 1
        return counts

    def open_intents(self) -> list[Intent]:
        return [i for i in self.intents if i.state in ("pending", "active", "blocked")]

    def _next_id(self, prefix: str) -> str:
        n = max([int(x.id.split("-")[1]) for x in (*self.facts, *self.intents, *self.findings) if re.fullmatch(rf"{prefix}-\d+", x.id)] or [0])
        return f"{prefix}-{n + 1}"

    def _find(self, item_id: str) -> Fact | Intent | Finding | None:
        want = _norm_id(item_id)
        return next((x for x in (*self.facts, *self.intents, *self.findings) if x.id == want), None)

    def _check_refs(self, refs: list[str]) -> str | None:
        missing = [r for r in map(_norm_id, refs) if r not in self.known_ids()]
        return f"引用了不存在的编号：{'、'.join(missing)}。先用 board_view 看现有编号。" if missing else None

    # ---------- 改。每个操作返回给模型看的一句话；出错时以「错误：」开头 ----------
    def add_fact(self, text: str, evidence: str = "") -> str:
        if not (text or "").strip():
            return "错误：事实内容不能为空。"
        fid = self._next_id("F")
        self.facts.append(Fact(fid, text.strip(), (evidence or "").strip()))
        self.touch()
        return f"已记 {fid}。"

    def add_intent(self, text: str, sources: list[str] | None = None, state: str = "pending", note: str = "") -> str:
        if not (text or "").strip():
            return "错误：意图内容不能为空。"
        if state not in INTENT_KEY_LABEL:
            return "错误：state 只能是 " + " / ".join(INTENT_KEY_LABEL) + "。"
        sources = [_norm_id(s) for s in (sources or [])]
        err = self._check_refs(sources)
        if err:
            return f"错误：{err}"
        iid = self._next_id("I")
        self.intents.append(Intent(iid, text.strip(), sources, state, (note or "").strip()))
        self.touch()
        return f"已记 {iid}（{INTENT_KEY_LABEL[state]}）。"

    def set_intent(self, item_id: str, state: str, note: str | None = None) -> str:
        item = self._find(item_id)
        if not isinstance(item, Intent):
            return f"错误：没有这条意图 {_norm_id(item_id)}。"
        if state not in INTENT_KEY_LABEL:
            return "错误：state 只能是 " + " / ".join(INTENT_KEY_LABEL) + "。"
        item.state = state
        if note is not None:
            item.note = note.strip()
        if state == "done":   # 出洞：顺手把发现和这条意图连起来
            for ref in _ids(item.note):
                target = self._find(ref)
                if ref.startswith("V-") and isinstance(target, Finding) and item.id not in target.sources:
                    target.sources.append(item.id)
        self.touch()
        return f"{item.id} 已改为「{item.label}」" + (f"：{item.note}" if item.note else "") + "。"

    def add_finding(self, severity: str, title: str, type_: str = "", endpoint: str = "", evidence: str = "", sources: list[str] | None = None) -> str:
        if not (title or "").strip():
            return "错误：发现的标题不能为空。"
        if not (evidence or "").strip():
            return "错误：没有证据位置的发现不算 FINDING。写明证据在哪（请求 / 响应摘录、文件、流量记录）。"
        sources = [_norm_id(s) for s in (sources or [])]
        err = self._check_refs(sources)
        if err:
            return f"错误：{err}"
        vid = self._next_id("V")
        _, label = sev_of(severity)
        self.findings.append(Finding(vid, (severity or "").strip(), (type_ or "").strip(), (endpoint or "").strip(), title.strip(), evidence.strip(), sources))
        self.touch()
        return f"已记 {vid}（{label}）。"

    def _resolve_col(self, col: str) -> tuple[str | None, str]:
        if col in self.matrix_cols:
            return col, ""
        hits = [c for c in self.matrix_cols if col and col.lower() in c.lower()]
        if len(hits) == 1:
            return hits[0], ""
        if len(hits) > 1:
            return None, f"「{col}」匹配到多列（{' / '.join(hits)}），写全名。"
        return None, f"没有「{col}」这一列。可用列：{' / '.join(self.matrix_cols)}"

    def set_cell(self, row: str, col: str, status: str, note: str = "") -> str:
        if self.mode not in CELL_WORDS:
            return "错误：这个 mode 的路线图不是格子表。" + ("用 add_chain / set_chain 记升链。" if self.mode == "hunt" else "用 set_stage 推进阶段。")
        if not (row or "").strip():
            return "错误：接口 / 模块名不能为空。"
        name, err = self._resolve_col((col or "").strip())
        if name is None:
            return f"错误：{err}"
        key, word, tail = cell_state(status, CELL_WORDS[self.mode])
        if key == "unknown":
            return f"错误：「{status}」不是状态词。要用：{' / '.join(w for w, _ in CELL_WORDS[self.mode])}，可以带括号说明，例如 洞（V-1）、跳（纯 JSON）。"
        target = next((r for r in self.matrix_rows if r.name == row.strip()), None)
        if target is None:
            target = Row(row.strip())
            self.matrix_rows.append(target)
        target.cells[name] = Cell(key, word, "；".join(x for x in (tail, (note or "").strip()) if x))
        self.touch()
        cell = target.cells[name]
        return f"已记：{target.name} × {name} = {word}" + (f"（{cell.note}）" if cell.note else "") + "。"

    def add_chain(self, entry: str, phenomenon: str = "", nxt: str = "", status: str = "待升", note: str = "", evidence: str = "") -> str:
        if not (entry or "").strip():
            return "错误：入口不能为空。"
        if any(c.entry == entry.strip() for c in self.chains):
            return f"错误：{entry} 已在升链表里，改状态用 set_chain。"
        key, word, tail = cell_state(status, CHAIN_WORDS)
        self.chains.append(Chain(entry.strip(), phenomenon.strip(), nxt.strip(), key, word, "；".join(x for x in (tail, (note or "").strip()) if x), evidence.strip()))
        self.touch()
        return f"已记：{entry.strip()}（{word}）。"

    def set_chain(self, entry: str, status: str | None = None, nxt: str | None = None, note: str | None = None, phenomenon: str | None = None, evidence: str | None = None) -> str:
        chain = next((c for c in self.chains if c.entry == (entry or "").strip()), None)
        if chain is None:
            return f"错误：升链表里没有「{entry}」。"
        if status is not None:
            key, word, tail = cell_state(status, CHAIN_WORDS)
            if key == "unknown":
                return f"错误：「{status}」不是状态词。要用：{' / '.join(w for w, _ in CHAIN_WORDS)}。"
            chain.key, chain.word, chain.note = key, word, tail
        if nxt is not None:
            chain.nxt = nxt.strip()
        if note is not None:
            chain.note = note.strip()
        if phenomenon is not None:
            chain.phenomenon = phenomenon.strip()
        if evidence is not None:
            chain.evidence = evidence.strip()
        self.touch()
        return f"已改：{chain.entry}（{chain.word}）。"

    def set_stage(self, name: str, status: str, evidence: str | None = None, note: str | None = None) -> str:
        stage = next((s for s in self.stages if s.name == (name or "").strip()), None)
        if stage is None:
            return f"错误：没有「{name}」这个阶段。阶段只有：{' / '.join(s.name for s in self.stages) or ' / '.join(STAGES)}。"
        key, word, tail = cell_state(status, STAGE_WORDS)
        if key == "unknown":
            return f"错误：「{status}」不是状态词。要用：{' / '.join(w for w, _ in STAGE_WORDS)}。"
        stage.key, stage.word, stage.status_note = key, word, tail
        if evidence is not None:
            stage.evidence = evidence.strip()
        if note is not None:
            stage.note = note.strip()
        self.touch()
        return f"已推进：{stage.name} = {word}" + (f"（{stage.status_note}）" if stage.status_note else "") + "。"

    def add_row(self, table: str, values) -> str:
        if table in LIST_TABLES[self.mode]:
            row = [str(x).strip() for x in values] if isinstance(values, list) else [x.strip() for x in str(values).split("|")]
            row = [x for x in row if x]
            if not row:
                return "错误：内容不能为空。"
            getattr(self, table).append(row)
            self.touch()
            return f"已记 {TABLE_TITLES[table]}：{' ｜ '.join(row[:2])}" + ("…" if len(row) > 2 else "") + "。"
        if table in TEXT_LISTS[self.mode]:
            text = (values if isinstance(values, str) else " ｜ ".join(str(x) for x in values)).strip()
            if not text:
                return "错误：内容不能为空。"
            getattr(self, table).append(text)
            self.touch()
            return f"已记 {TABLE_TITLES[table]}：{text[:40]}" + ("…" if len(text) > 40 else "") + "。"
        allowed = " / ".join((*LIST_TABLES[self.mode], *TEXT_LISTS[self.mode])) or "（这个 mode 没有附表）"
        return f"错误：{self.mode} 模式没有「{table}」。可用的表：{allowed}。"

    def log_decision(self, situation: str, choice: str, nxt: str = "") -> str:
        self.decisions.append(Decision(self.round, [x.strip() for x in (situation, choice, nxt) if x and x.strip()]))
        self.touch()
        return "已记决策。"

    def finish(self, outcome: str, summary: str = "", next_step: str = "") -> None:
        self.outcome = outcome
        self.status = "stopped" if outcome == "stopped" else "finished"
        self.summary = (summary or "").strip()
        self.next_step = (next_step or "").strip()
        self.question = ""
        self.touch()

    # ---------- 进度 ----------
    def progress(self) -> dict[str, Any]:
        p: dict[str, Any] = {"label": "进度", "pct": None, "value": "", "note": "", "detail": "", "met": False, "intents": self.intent_counts()}

        def pct(done: int, todo: int) -> int | None:
            return round(100 * done / (done + todo)) if done + todo else None

        if self.mode in CELL_WORDS:
            cells = [c for r in self.matrix_rows for c in r.cells.values()]
            n = lambda key: sum(1 for c in cells if c.key == key)  # noqa: E731
            if self.mode == "pentest":
                done, todo, todo_label = n("none") + n("found"), n("pending") + n("blocked") + n("interest"), "待 / 拦 / 疑"
                label = "覆盖"
            else:
                done, todo, todo_label = n("done"), n("thin") + n("todo"), "薄 / 未排"
                label = "账本"
            p.update(label=label, pct=pct(done, todo), note=f"{len(self.matrix_rows)} 个{'接口' if self.mode == 'pentest' else '模块'} · 跳过 {n('skip')} 格",
                     detail=f"{'已测' if self.mode == 'pentest' else '已审'} {done} · 待办 {todo}（{todo_label}）", met=bool(cells) and todo == 0)
        elif self.mode == "hunt":
            n = lambda key: sum(1 for c in self.chains if c.key == key)  # noqa: E731
            done, todo = n("done"), n("pending") + n("active")
            p.update(label="升链", pct=pct(done, todo), note=f"{len(self.chains)} 个入口 · 升不动 {n('stuck')}",
                     detail=f"已升 {done} · 待升 {todo}", met=bool(self.chains) and todo == 0)
        elif self.mode == "redteam":
            cur = next((s for s in self.stages if s.key in ("active", "blocked")), None)
            live = [s for s in self.stages if s.word != "不做"]
            done = sum(1 for s in live if s.key == "done")
            p.update(label="阶段", pct=pct(done, len(live) - done), value=cur.name if cur else ("达成" if live and done == len(live) else "—"),
                     note=f"资产 {len(self.assets)} · 凭据 {len(self.creds)}",
                     detail=(f"{cur.word}：{cur.status_note}" if cur and cur.status_note else (cur.word if cur else "")),
                     met=any(s.name == "旗标达成" and s.key == "done" for s in self.stages))
        return p
