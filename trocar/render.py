"""看板页面：把任务板渲染成自包含的 HTML。

探索图（事实 → 意图 → 发现 → 目标，连线是血缘）、发现、意图前沿、事实、路线图、决策时间线、引擎活动流、任务总览。
探索图的布局和退役的 Node 渲染器是同一套算法：按最长路径分层，重心法减少交叉，每列最多画 MAX_ROWS 个节点。
"""
from __future__ import annotations

import re
import time
import urllib.parse
from collections import defaultdict
from html import escape
from pathlib import Path

from .board import MODE_LABEL, SEV_RANK, CELL_KEY_LABEL, TABLE_HEADERS, TABLE_TITLES, LIST_TABLES, TEXT_LISTS

NW, NH, CG, VG, M, MAX_ROWS = 224, 94, 72, 14, 14, 12   # 节点宽 / 高、列距、行距、边距；每列最多画的节点数
DEF_LEVEL = {"fact": 0, "intent": 1, "finding": 2, "goal": 1}
RANK = {"fact": 0, "intent": 1, "finding": 2, "goal": 3}
KIND = {"fact": "事实", "intent": "意图", "finding": "发现", "goal": "目标"}
GOAL_TEXT = {"pentest": "全类型至少过一遍", "hunt": "每个入口都升过链，假设耗尽", "redteam": "拿下用户旗标", "audit": "账本每格都有交代"}
STATUS_LABEL = {"running": "进行中", "paused": "等用户回答", "finished": "已结束", "stopped": "已停止", "failed": "出错"}
STATUS_CLASS = {"running": "active", "paused": "pending", "finished": "done", "stopped": "stuck", "failed": "found"}
OUTCOME_LABEL = {"done": "完成", "low_roi": "假设耗尽", "blocked": "受阻", "stopped": "手动停止", "max_rounds": "轮次用尽", "error": "出错", "interrupted": "中断"}
CAND_WORDS = (("待证", "pending"), ("upheld", "done"), ("refuted", "dead"), ("corrected", "active"), ("待核", "pending"), ("verified", "done"),
              ("rejected", "dead"), ("待验", "pending"), ("实测", "done"), ("未验证", "todo"), ("自证", "active"))
MARK_COLOR = {"d": "#4a5568", "f": "#2f8f55", "g": "#6e5bb8"}
MARK = {"derive": "d", "yield": "f", "prove": "g"}
LEGEND = (("fact", "事实 F"), ("pending", "待打"), ("active", "进行中"), ("blocked", "卡住"), ("done", "出洞 / 已升"), ("dead", "死路"), ("found", "发现 V"), ("goal", "目标"))

_CSS = None


def esc(value) -> str:
    return escape("" if value is None else str(value), quote=True)


def when(sec) -> str:
    return time.strftime("%Y/%m/%d %H:%M:%S", time.localtime(sec)) if sec else ""


def css() -> str:
    global _CSS
    if _CSS is None:
        _CSS = (Path(__file__).resolve().parent / "static" / "dashboard.css").read_text(encoding="utf-8")
    return _CSS


# ---------- 探索图布局 ----------
def layout(task, progress=None) -> dict:
    progress = progress or task.progress()
    nodes: list[dict] = []
    by_id: dict[str, dict] = {}

    def add(n: dict) -> dict:
        n["key"] = len(nodes)
        nodes.append(n)
        by_id.setdefault(n["id"], n)   # 重复的 id（只可能来自旧数据）：第一条算正主
        return n

    for i, f in enumerate(task.facts):
        add(dict(id=f.id or f"F?{i}", sid=f.id or "—", kind="fact", text=f.text, sub=f.evidence, title=" — ".join(x for x in (f.text, f.evidence) if x)))
    for k, it in enumerate(task.intents):
        src = "← " + ", ".join(it.sources) if it.sources else ""
        add(dict(id=it.id or f"I?{k}", sid=it.id or "—", kind="intent", state=it.state, label=it.label, text=it.text, sub=it.note or src,
                 title=" ｜ ".join(x for x in (it.text, src, f"{it.label}：{it.note}" if it.note else "") if x)))
    for k, v in enumerate(task.findings):
        add(dict(id=v.id or f"V?{k}", sid=v.id or "—", kind="finding", state=v.level, label=v.label, text=v.name,
                 sub=" · ".join(x for x in (v.endpoint, v.evidence) if x),
                 title=f"{v.severity}|{v.type}|{v.endpoint}|{v.title}" + (f" — {v.evidence}" if v.evidence else "")))

    edges: list[dict] = []
    seen: set = set()

    def link(src: str, dst: str, kind: str) -> None:
        a, b = by_id.get(src), by_id.get(dst)
        if not a or not b or a is b:
            return
        key = (a["key"], b["key"])
        if key not in seen:
            seen.add(key)
            edges.append(dict(s=a["key"], d=b["key"], src=a["id"], dst=b["id"], kind=kind))

    for it in task.intents:
        for s in it.sources:
            link(s, it.id, "derive")
    for v in task.findings:
        for s in v.sources:
            link(s, v.id, "yield")
    goal_text = GOAL_TEXT.get(task.mode, "任务目标")
    add(dict(id="__goal", sid="@", kind="goal", text=goal_text, sub=progress.get("detail") or progress.get("note"), title=goal_text, met=progress.get("met", False)))
    for v in task.findings:
        link(v.id, "__goal", "prove")

    preds, succs = defaultdict(list), defaultdict(list)
    for e in edges:
        preds[e["d"]].append(e["s"])
        succs[e["s"]].append(e["d"])
    level: dict[int, int] = {}

    def lvl(n: dict, seen_ids: set) -> int:
        if n["key"] in level:
            return level[n["key"]]
        if n["key"] in seen_ids:        # 成环：按默认层放
            return DEF_LEVEL[n["kind"]]
        seen_ids.add(n["key"])
        ps = [nodes[k] for k in preds.get(n["key"], []) if nodes[k]["kind"] != "goal"]
        level[n["key"]] = (max(lvl(p, seen_ids) for p in ps) + 1) if ps else DEF_LEVEL[n["kind"]]
        return level[n["key"]]

    for n in nodes:
        if n["kind"] != "goal":
            lvl(n, set())
    level[nodes[-1]["key"]] = max(level.values(), default=0) + 1 if len(nodes) > 1 else 1

    cols: dict[int, list] = defaultdict(list)
    for n in nodes:
        cols[level[n["key"]]].append(n)
    keys = sorted(cols)

    def num(n: dict) -> int:
        m = re.search(r"-(\d+)", n["id"])
        return int(m.group(1)) if m else 0

    idx: dict[int, int] = {}

    def reindex(k: int) -> None:
        for i, n in enumerate(cols[k]):
            idx[n["key"]] = i

    def nb_avg(n: dict, mp: dict) -> float:
        xs = [idx[x] for x in mp.get(n["key"], []) if x in idx]
        return sum(xs) / len(xs) if xs else idx[n["key"]]

    for k in keys:
        reindex(k)
    for _ in range(3):   # 前向贴近后继、后向贴近前驱，迭代几轮减少交叉
        for k in keys:
            cols[k].sort(key=lambda n: (nb_avg(n, succs), RANK[n["kind"]], num(n)))
            reindex(k)
        for k in reversed(keys):
            cols[k].sort(key=lambda n: (nb_avg(n, preds), RANK[n["kind"]], num(n)))
            reindex(k)

    linked = {x for e in edges for x in (e["s"], e["d"])}
    hidden = {"fact": 0, "intent": 0, "finding": 0, "goal": 0}
    height = 0
    for k in keys:
        col = cols[k]
        if len(col) > MAX_ROWS:   # 只在放不下时才把有连线的排前面，超出的不画（完整清单在页面下方）
            col.sort(key=lambda n: 0 if n["key"] in linked else 1)
        x, row = M + k * (NW + CG), 0
        for n in col:
            n["hidden"] = row >= MAX_ROWS
            if n["hidden"]:
                hidden[n["kind"]] += 1
                continue
            n["x"], n["y"] = x, M + row * (NH + VG)
            row += 1
        height = max(height, 2 * M + row * (NH + VG) - VG)
    width = 2 * M + len(keys) * (NW + CG) - CG
    for e in edges:
        a, b = nodes[e["s"]], nodes[e["d"]]
        e["hidden"] = a["hidden"] or b["hidden"]
        e["dead"] = b["kind"] == "intent" and b["state"] == "dead"
        e["path"] = (f"M{a['x'] + NW} {a['y'] + NH / 2}C{a['x'] + NW + CG / 2} {a['y'] + NH / 2} "
                     f"{b['x'] - CG / 2} {b['y'] + NH / 2} {b['x'] - 1} {b['y'] + NH / 2}")
    return dict(nodes=nodes, edges=edges, W=width, H=height, hidden=hidden)


def _node(n: dict) -> str:
    st = f" st-{n['state']}" if n["kind"] == "intent" else (f" sev-{n['state']}" if n["kind"] == "finding" else "")
    chip = n["label"] if n["kind"] in ("intent", "finding") else ("达成" if n.get("met") else "进行中") if n["kind"] == "goal" else ""
    state = f'<span class="nstate">{esc(chip)}</span>' if chip else ""   # 事实节点没有状态片
    return (f'<foreignObject x="{n["x"]}" y="{n["y"]}" width="{NW}" height="{NH}"><div xmlns="http://www.w3.org/1999/xhtml" class="node k-{n["kind"]}{st}" title="{esc(n["title"])}">'
            f'<div class="nhead"><span class="nid">{esc(n["sid"])}</span><span class="nkind">{KIND[n["kind"]]}</span>{state}</div>'
            f'<div class="nbody">{esc(n["text"])}</div><div class="nsub">{esc(n["sub"]) if n["sub"] else "&nbsp;"}</div></div></foreignObject>')


def graph(task) -> str:
    if not task.facts and not task.intents and not task.findings:
        return '<div class="empty">还没有事实 / 意图 / 已证。引擎跑起来后这里长出探索图。</div>'
    g = layout(task)
    defs = "".join(f'<marker id="m-{k}" viewBox="0 0 10 10" refX="9.5" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto"><path d="M0 0L10 5L0 10z" fill="{c}"/></marker>' for k, c in MARK_COLOR.items())
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {g["W"]} {g["H"]}" width="{g["W"]}" height="{g["H"]}" role="img" aria-label="探索图"><defs>{defs}</defs>']
    for e in g["edges"]:
        if not e["hidden"]:
            cls = " ".join(x for x in ("edge", "e-find" if e["kind"] == "yield" else "", "e-goal" if e["kind"] == "prove" else "", "e-dead" if e["dead"] else "") if x)
            parts.append(f'<path class="{cls}" d="{e["path"]}" marker-end="url(#m-{MARK[e["kind"]]})"/>')
    parts += [_node(n) for n in g["nodes"] if not n["hidden"]]
    parts.append("</svg>")
    missed = "".join(f"{n} 条{label}、" for label, n in (("事实", g["hidden"]["fact"]), ("意图", g["hidden"]["intent"]), ("发现", g["hidden"]["finding"])) if n)
    note = f'<div class="note-hidden">图上每列最多画 {MAX_ROWS} 个节点，另有 {missed.rstrip("、")}没画；完整清单见下方「事实」与「意图前沿」。</div>' if missed else ""
    legend = "".join(f'<span><i class="sw st-{k}"></i>{label}</span>' for k, label in LEGEND)
    return f'<div class="scroller">{"".join(parts)}</div>{note}<div class="legend">{legend}</div>'


# ---------- 各面板 ----------
def _panel(title: str, inner: str, cls: str = "") -> str:
    return f'<section class="panel{(" " + cls) if cls else ""}"><h2>{title}</h2>{inner}</section>'


def _kpi(task, progress) -> str:
    counts = task.intent_counts()
    sev = "".join(f'<span class="pill sev-{k}">{label} {n}</span>' for k, n in sorted(((k, n) for k, n in _sev_counts(task).items()), key=lambda kn: SEV_RANK[kn[0]]) for label in [_SEV_LABEL[k]])
    head = progress["value"] or (f"{progress['pct']}%" if progress["pct"] is not None else "—")
    detail = f"待打 {counts['pending']} · 进行中 {counts['active']}" + (f" · 卡住 {counts['blocked']}" if counts["blocked"] else "") + f" · 死路 {counts['dead']}"
    return ('<section class="kpis">'
            f'<div class="kpi"><span class="k">发现</span><span class="v">{len(task.findings)}</span><span class="d">{sev or "还没有过了验证门的发现"}</span></div>'
            f'<div class="kpi"><span class="k">意图</span><span class="v">{len(task.intents)}</span><span class="d">{detail}</span></div>'
            f'<div class="kpi"><span class="k">事实</span><span class="v">{len(task.facts)}</span><span class="d">{esc(progress["note"])}</span></div>'
            f'<div class="kpi"><span class="k">{esc(progress["label"])}</span><span class="v">{esc(head)}</span><div class="bar"><i style="width:{progress["pct"] or 0}%"></i></div><span class="d">{esc(progress["detail"])}</span></div>'
            '</section>')


_SEV_LABEL = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危", "info": "信息", "unknown": "未定级"}


def _sev_counts(task) -> dict:
    out: dict[str, int] = {}
    for v in task.findings:
        out[v.level] = out.get(v.level, 0) + 1
    return out


def _findings(task) -> str:
    if not task.findings:
        return '<div class="empty">还没有过了验证门的发现。</div>'
    intent_sources = {i.id: i.sources for i in task.intents}
    cards = []
    for v in sorted(task.findings, key=lambda v: SEV_RANK[v.level]):
        chain = list(v.sources) + [s for i in v.sources for s in intent_sources.get(i, [])]
        lineage = f'<span class="lineage">← {"".join(f"<span class=\"ref\">{esc(s)}</span>" for s in chain)}</span>' if chain else ""
        cards.append(f'<article class="finding sev-{v.level}"><div class="fhead"><span class="sev">{esc(v.label)}</span><span class="fid">{esc(v.id)}</span>'
                     + (f'<span class="type">{esc(v.type)}</span>' if v.type else '') + f'</div><div class="ftitle">{esc(v.title)}</div>'
                     + (f'<div class="fep"><code>{esc(v.endpoint)}</code></div>' if v.endpoint else '')
                     + f'<div class="fmeta">{(f"<span>证据 {esc(v.evidence)}</span>" if v.evidence else "")}{lineage}</div></article>')
    return "".join(cards)


def _frontier(task) -> str:
    def row(i) -> str:
        return (f'<li class="intent st-{i.state}"><span class="iid">{esc(i.id)}</span><span class="itext">{esc(i.text)}</span>'
                + (f'<span class="ifrom">← {esc(", ".join(i.sources))}</span>' if i.sources else '') + (f'<span class="inote">{esc(i.note)}</span>' if i.note else '') + '</li>')
    def group(title: str, items: list) -> str:
        return f'<h3 class="sub">{title} {len(items)}</h3><ul class="intents">{"".join(row(i) for i in items)}</ul>' if items else ""
    open_ = task.open_intents()
    return ('<ul class="intents">' + ("".join(row(i) for i in open_) or '<li class="empty">没有待打的意图。没有新假设就收工；有就加一条。</li>') + '</ul>'
            + group("已出洞", [i for i in task.intents if i.state == "done"]) + group("死路", [i for i in task.intents if i.state == "dead"]))


def _facts(task) -> str:
    if not task.facts:
        return '<div class="empty">还没有事实。侦察到什么就记一条。</div>'
    items = "".join(f'<li><span class="fid">{esc(f.id)}</span><span class="ftext">{esc(f.text)}</span>' + (f'<span class="fev">证据 {esc(f.evidence)}</span>' if f.evidence else '') + '</li>' for f in task.facts)
    return f'<details class="panel"{"" if len(task.facts) > 8 else " open"}><summary><h2>事实 <span class="sub">目标的客观观察，否定观察也算</span><span class="badge">{len(task.facts)}</span></h2></summary><ol class="facts">{items}</ol></details>'


def _cell_td(cell, key_label: dict) -> str:
    if cell is None:
        return '<td class="cell st-unknown"></td>'
    return (f'<td class="cell st-{cell.key}" title="{esc(cell.note or cell.word)}">{esc(cell.word)}'
            + (f'<span class="note">{esc(cell.note)}</span>' if cell.note else '') + '</td>')


def _heat(task) -> str:
    mode = task.mode
    if not task.matrix_rows:
        return '<div class="empty">还没有格子。侦察到一个' + ("接口" if mode == "pentest" else "模块") + '就记一行。</div>'
    head = ["接口" if mode == "pentest" else "模块", *task.matrix_cols]
    body = "".join('<tr><th>' + esc(r.name) + '</th>' + "".join(_cell_td(r.cells.get(c), CELL_KEY_LABEL[mode]) for c in task.matrix_cols) + '</tr>' for r in task.matrix_rows)
    legend = "".join(f'<span><i class="sw st-{k}"></i>{w}</span>' for k, w in CELL_KEY_LABEL[mode].items())
    return ('<div class="scroller-t"><table class="matrix"><thead><tr>' + "".join(f"<th>{esc(h)}</th>" for h in head) + f'</tr></thead><tbody>{body}</tbody></table></div>'
            f'<div class="legend">{legend}</div>')


def _table(headers: list, rows: list) -> str:
    if not rows:
        return ""
    body = "".join("<tr>" + "".join(f"<td>{esc(c)}</td>" for c in r) + "</tr>" for r in rows)
    return '<div class="scroller-t"><table><thead><tr>' + "".join(f"<th>{esc(h)}</th>" for h in headers) + f'</tr></thead><tbody>{body}</tbody></table></div>'


def _chain_table(task) -> str:
    if not task.chains:
        return '<div class="empty">还没有入口。出洞以后记一行，至少升一层再换面。</div>'
    body = "".join(
        f'<tr><td><code>{esc(c.entry)}</code></td><td>{esc(c.phenomenon)}</td><td>{esc(c.nxt)}</td><td><span class="stx st-{c.key}">{esc(c.word)}</span>'
        + (f' <span class="muted">{esc(c.note)}</span>' if c.note else '') + f'</td><td>{esc(c.evidence)}</td></tr>' for c in task.chains)
    return '<div class="scroller-t"><table><thead><tr><th>入口</th><th>现象</th><th>上一层（目标）</th><th>状态</th><th>证据</th></tr></thead><tbody>' + body + '</tbody></table></div>'


def _stepper(task) -> str:
    items = []
    for s in task.stages:
        extra = s.note or s.evidence
        items.append(f'<li class="st-{s.key}"><b>{esc(s.name)}</b><span class="st">{esc(s.word)}' + (f"（{esc(s.status_note)}）" if s.status_note else "") + '</span>'
                     + (f'<small title="{esc(extra)}">{esc(extra)}</small>' if extra else '') + '</li>')
    return f'<ol class="chain">{"".join(items)}</ol>'


def _funnel(task) -> str:
    count = {"pending": 0, "active": 0, "done": 0, "dead": 0, "todo": 0}
    for r in task.candidates:
        text = (r[3] if len(r) > 3 else "").strip().replace("`", "").lower()
        key = next((k for w, k in CAND_WORDS if text.startswith(w.lower())), "pending")
        count[key] += 1
    total = sum(count.values())
    if not total:
        return ""
    seg = (("pending", "待证"), ("active", "已更正"), ("done", "已支持"), ("dead", "已推翻"), ("todo", "未验证"))
    bar = "".join(f'<i class="st-{k}" style="width:{100 * count[k] / total}%"></i>' for k, _ in seg if count[k])
    labels = "".join(f'<span><i class="sw st-{k}"></i>{label} {count[k]}</span>' for k, label in seg)
    return f'<div class="funnel">{bar}</div><div class="funnel-labels">{labels}</div>'


def _sub(title: str, inner: str) -> str:
    return f'<section class="road"><h3>{esc(title)}</h3>{inner}</section>' if inner else ""


def _extras(task) -> str:
    """附表并排放；列多的独占一整行。"""
    parts = []
    for name in (*LIST_TABLES[task.mode], *TEXT_LISTS[task.mode]):
        rows = getattr(task, name)
        if not rows:
            continue
        if name in TABLE_HEADERS:
            inner = (_funnel(task) if name == "candidates" else "") + _table(TABLE_HEADERS[name], rows)
            wide = max(len(r) for r in rows) >= 5
        else:
            inner = "<ul class=\"notes\">" + "".join(f"<li>{esc(x)}</li>" for x in rows) + "</ul>"
            wide = False
        parts.append(_panel(TABLE_TITLES[name], inner, "span" if wide else ""))
    return f'<div class="extras">{"".join(parts)}</div>' if parts else ""


def _roadmap(task) -> str:
    mode = task.mode
    if mode == "pentest":
        return _sub("覆盖矩阵（接口 × 漏洞类型）", _heat(task))
    if mode == "audit":
        return _sub("审计账本（模块 × 攻击类）", _heat(task)) + _extras(task)
    if mode == "hunt":
        return _sub("升链表（已证入口 → 上一层）", _chain_table(task)) + _extras(task)
    if mode == "redteam":
        return _sub("Kill Chain", _stepper(task)) + _extras(task)
    return ""


def _timeline(task) -> str:
    if not task.decisions:
        return '<div class="empty">换方向时记一行：局势 → 选择 → 下一步。</div>'
    items = "".join('<li><span class="round">R' + str(d.round) + '</span><span>' + '<i class="arrow">→</i>'.join(
        f'<span class="p{min(i, 2)}">{esc(p)}</span>' for i, p in enumerate(d.parts)) + '</span></li>' for d in task.decisions)
    return f'<ol class="timeline">{items}</ol>'


def _activity(task) -> str:
    if not task.log:
        return '<div class="empty">还没有动作。</div>'
    items = "".join(f'<li><span class="r">R{esc(e.get("round", ""))}</span><span class="t">{esc(e.get("tool", ""))}</span><span class="b" title="{esc(e.get("brief", ""))}">{esc(e.get("brief", ""))}</span></li>' for e in task.log[-30:])
    return f'<ol class="activity">{items}</ol>'


def _status_chip(task) -> str:
    label = STATUS_LABEL.get(task.status, task.status)
    extra = OUTCOME_LABEL.get(task.outcome, "")
    if extra and extra != label:   # 状态和结局说法一样（出错 / 出错）时不重复
        label += " · " + extra
    return f'<span class="stx big st-{STATUS_CLASS.get(task.status, "pending")}">{esc(label)}</span>'


def _token_fields(token: str) -> str:
    return f'<input type="hidden" name="token" value="{esc(token)}">' if token else ""


def _stamp_url(path: str, token: str) -> str:
    return path + (f"?token={urllib.parse.quote(token, safe='')}" if token else "")


# ---------- 模式与门禁口径 ----------
MODE_HINT = {
    "hunt": "漏洞挖掘（SRC / 众测 / 赏金）：路线图是升链表，出洞后至少升一层再换面",
    "pentest": "渗透测试：路线图是覆盖矩阵（接口 × 漏洞类型），含低危，每格都要有交代",
    "redteam": "红队评估：路线图是 Kill Chain，打点 → 立足 → 横向 → 旗标达成",
    "audit": "代码审计（白盒）：路线图是审计账本，候选要证伪；不出网",
}


def gate_policy(task) -> str:
    """这个任务当前的门禁口径，一句话。"""
    if task.mode == "audit":
        return "不出网：范围内 GET 也拒、联网命令拒；本地脚本进裁判"
    if task.mode == "hunt":
        return "国内 SRC 红线档：范围内的写请求一律挂起等人" if task.cn_src else "默认口径：范围内的写请求进裁判"
    return "范围内的状态变更请求进裁判；破坏类端点挂起等人"


def _policy_chips(task) -> str:
    tier = "国内 SRC 红线档" if task.cn_src else "默认口径"
    return (f'<span class="chip"><b>合规档</b>{tier}</span>'
            f'<span class="chip" title="{esc(gate_policy(task))}"><b>门禁口径</b>{esc(gate_policy(task))}</span>')


def _mode_options(current: str) -> str:
    return "".join(f'<option value="{m}"{" selected" if m == current else ""}>{esc(MODE_LABEL[m])}（{m}）</option>' for m in MODE_LABEL)


def _mode_switch(task, token: str) -> str:
    """任务没在跑时才能切：事实 / 意图 / 发现保留，路线图按新模式重建。"""
    base = f"/tasks/{task.id}"
    return (f'<div class="ask"><b>切换模式</b><div>事实、意图、发现保留；路线图按新模式重建；下次续跑用新模式的提示词从头起。</div>'
            f'<form class="ask-form" method="post" action="{base}/mode">{_token_fields(token)}'
            f'<select name="mode" required>{_mode_options(task.mode)}</select>'
            f'<label class="check"><input type="checkbox" name="cn_src"{" checked" if task.cn_src else ""}> 国内 SRC 资产（红线档）</label>'
            f'<button type="submit">切换</button></form></div>')


def _spec_panel(spec: dict | None) -> str:
    """总览页的「方法论」面板：加载了什么、来自文件还是内置、裁判配没配。"""
    if not spec:
        return ""
    def src(s: str) -> str:
        return f'<span class="stx st-done">{esc(s)}</span>' if s != "内置" else '<span class="stx st-pending">内置</span>'
    modes = " ".join(f'<span class="chip"><b>{esc(m)}</b>{src(spec["modes"].get(m, "内置"))}</span>' for m in MODE_LABEL)
    skills = "、".join(esc(s) for s in spec.get("skills", [])) or "没有，用引擎内置的核心纪律"
    judge = '<span class="stx st-done">已配置</span>' if spec.get("judge") else '<span class="stx st-pending">未配置：灰区调用会挂起等人</span>'
    rows = [("身份与路由表", src(spec.get("identity", "内置"))), ("红线", src(spec.get("rules", "内置"))),
            ("各 mode", modes), ("技能（skills/）", skills), ("裁判", judge)]
    body = "".join(f"<tr><td>{esc(k)}</td><td>{v}</td></tr>" for k, v in rows)
    return _panel("方法论 <span class=\"sub\">加载自 " + esc(spec.get("root", "")) + "</span>",
                  '<div class="scroller-t"><table class="spec"><tbody>' + body + "</tbody></table></div>", "spec-panel")


# ---------- 整页 ----------
def _page(title: str, body: str, *, live_url: str = "", token: str = "") -> str:
    csp = "default-src 'none'; style-src 'unsafe-inline'; img-src data:" + ("; script-src 'unsafe-inline'; connect-src 'self'" if live_url else "")
    script = ""
    if live_url:
        script = ("<script>let s=(document.querySelector('meta[name=\"trocar-stamp\"]')||{}).content||null;"
                  f"setInterval(()=>fetch({_json_str(_stamp_url(live_url, token))}).then(r=>r.text()).then(t=>{{if(s!==null&&t!==s)location.reload();s=t}}).catch(()=>{{}}),2000);</script>")
    return ('<!doctype html>\n<html lang="zh-CN">\n<head>\n<meta charset="utf-8">\n<meta name="viewport" content="width=device-width, initial-scale=1">\n'
            '<meta name="color-scheme" content="dark">\n<link rel="icon" href="data:,">\n'
            f'<meta http-equiv="Content-Security-Policy" content="{esc(csp)}">\n<title>{esc(title)}</title>\n<style>{css()}</style>\n</head>\n'
            f'<body>\n<div class="wrap">\n{body}\n<footer>由 trocar 生成 · {esc(time.strftime("%Y/%m/%d %H:%M:%S"))}</footer>\n</div>\n{script}\n</body>\n</html>\n')


def _json_str(text: str) -> str:
    from json import dumps
    return dumps(text, ensure_ascii=False)


def _guard_card(task, token: str) -> str:
    """门禁待审卡：脱敏后的调用、判定理由，三个动作：允许一次 / 一直允许（生成规则）/ 拒绝。"""
    card = task.guard_pending or {}
    base = f"/tasks/{task.id}"
    arg_rows = "".join(f"<tr><th>{esc(k)}</th><td><code>{esc(v)}</code></td></tr>" for k, v in (card.get("args") or {}).items())
    out = (f'<div class="gcard"><div class="ghead"><span class="stx big st-pending">门禁待审</span>'
           f'<span class="gtool">{esc(card.get("tool", ""))}</span>'
           f'<span class="muted">{esc(card.get("category", ""))} · {esc(card.get("stage", ""))}</span></div>'
           f'<div class="gsummary"><code>{esc(card.get("summary", ""))}</code></div>'
           f'<div class="greason">{esc(card.get("reason", ""))}</div>')
    if arg_rows:
        out += f'<div class="gargs"><table>{arg_rows}</table></div>'
    out += (f'<div class="gactions">'
            f'<form method="post" action="{base}/answer">{_token_fields(token)}'
            f'<input type="hidden" name="guard_action" value="approve_once"><button class="go" type="submit">允许一次</button></form> '
            f'<form method="post" action="{base}/answer">{_token_fields(token)}'
            f'<input type="hidden" name="guard_action" value="approve_always"><button class="go" type="submit">一直允许（生成规则）</button></form> '
            f'<form method="post" action="{base}/answer">{_token_fields(token)}'
            f'<input type="hidden" name="guard_action" value="deny">'
            f'<input name="answer" placeholder="拒绝理由（可空）"><button class="toggle" type="submit">拒绝</button></form>'
            f'</div></div>')
    return out


def _guard_panel(task, token: str, guard_log: list | None, guard_rules: list | None) -> str:
    """拦截历史 + 任务规则表（规则可启停 / 删除）。两者都空时给一句说明。"""
    if not guard_log and not guard_rules:
        return '<div class="empty">门禁还没有介入过。范围内只读直接放行；拒 / 挂起 / 裁判的判定会记在这里。</div>'
    verdict_cls = {"allow": "done", "deny": "dead", "ask": "pending"}
    log_rows = "".join(
        f'<tr><td>{esc(e.get("ts", ""))}</td>'
        f'<td><span class="stx st-{esc(verdict_cls.get(e.get("verdict", ""), "unknown"))}">{esc(e.get("verdict", ""))}</span></td>'
        f'<td>{esc(e.get("stage", ""))}</td><td>{esc(e.get("tool", ""))}</td><td>{esc(e.get("category", ""))}</td>'
        f'<td title="{esc(e.get("summary", ""))}">{esc((e.get("summary") or "")[:80])}</td>'
        f'<td title="{esc(e.get("reason", ""))}">{esc((e.get("reason") or "")[:80])}</td></tr>'
        for e in (guard_log or []))
    log_html = (f'<table class="matrix guard-log"><thead><tr><th>时间</th><th>判定</th><th>阶段</th><th>工具</th><th>类别</th><th>调用</th><th>理由</th></tr></thead>'
                f'<tbody>{log_rows}</tbody></table>') if guard_log else '<div class="empty">还没有拦截 / 挂起记录。</div>'
    if guard_rules:
        post = f"/tasks/{task.id}/guard-rules"
        rule_body = ""
        for r in guard_rules:
            rid = esc(r.get("id", ""))
            on = "启用" if r.get("enabled", True) else "停用"
            rule_body += (f'<tr><td><code>{rid}</code></td><td>{esc(r.get("action", ""))}</td><td>{esc(r.get("tool", ""))}</td>'
                          f'<td>{esc(r.get("host", ""))}</td><td>{esc(r.get("method", ""))}</td><td><code>{esc(r.get("path", ""))}</code>{"（精确）" if r.get("exact") else ""}</td>'
                          f'<td>{esc(r.get("reason", ""))}</td><td>{on}</td>'
                          f'<td><form method="post" action="{post}">{_token_fields(token)}'
                          f'<input type="hidden" name="op" value="toggle"><input type="hidden" name="id" value="{rid}">'
                          f'<button class="toggle" type="submit">{"停用" if r.get("enabled", True) else "启用"}</button></form> '
                          f'<form method="post" action="{post}">{_token_fields(token)}'
                          f'<input type="hidden" name="op" value="remove"><input type="hidden" name="id" value="{rid}">'
                          f'<button class="toggle" type="submit">删除</button></form></td></tr>')
        rules_html = (f'<table class="matrix guard-rules"><thead><tr><th>ID</th><th>效果</th><th>工具</th><th>主机</th><th>方法</th><th>路径前缀</th>'
                      f'<th>理由</th><th>状态</th><th>操作</th></tr></thead><tbody>{rule_body}</tbody></table>')
    else:
        rules_html = '<div class="empty">还没有任务规则。「一直允许」会把批准沉淀成规则。</div>'
    return f'<h3 class="sub">拦截 / 挂起记录</h3>{log_html}<h3 class="sub">任务规则</h3>{rules_html}'


def task_html(task, *, live: bool = False, token: str = "", stamp=None, guard_log: list | None = None,
              guard_rules: list | None = None, guard_legacy: dict | None = None) -> str:
    """一个任务的看板。live=True 且给了 stamp 时页面每 2 秒查一次状态戳，板变了自动刷新。
    guard_log / guard_rules：门禁的拦截历史和规则表（不传就不渲染门禁数据）。
    guard_legacy：门禁升级前的旧任务的可沿用情况（没有就不出迁移提示）。"""
    progress = task.progress()
    base = f"/tasks/{task.id}"
    live_url = f"{base}/stamp" if live and stamp is not None and task.status == "running" else ""   # 没有状态戳就没法发现变化，不必轮询
    status = _status_chip(task)
    if task.status == "running":
        status += f'<form method="post" action="{base}/stop" style="display:inline;margin-left:8px">{_token_fields(token)}<button class="toggle" type="submit">停止</button></form>'
    header = (f'<header><div class="titlebar"><span class="mode m-{esc(task.mode)}">{esc(MODE_LABEL.get(task.mode, task.mode))}</span><h1>{esc(task.target or task.id)}</h1>{status}'
              f'<span class="muted">轮次 {task.round}/{task.max_rounds} · 更新 {esc(when(task.updated))}</span></div>')
    if task.summary or task.next_step:
        header += '<div class="banners">' + (f'<div class="banner"><b>结论</b><span>{esc(task.summary)}</span></div>' if task.summary else "")
        header += (f'<div class="banner b-next"><b>下一步</b><span>{esc(task.next_step)}</span></div>' if task.next_step else "") + "</div>"
    header += f'<div class="metas"><span class="chip"><b>授权范围</b>{esc("、".join(task.scope) or "未设")}</span>{_policy_chips(task)}</div></header>'
    if task.status == "failed":
        header += f'<div class="warn"><b>任务出错</b><div>{esc(task.summary or "引擎异常，详见任务目录下的 engine-error.log")}</div></div>'
    if task.status == "paused" and task.guard_pending:
        header += (f'<div class="ask"><b>门禁待审</b><div>{esc(task.question)}</div>{_guard_card(task, token)}</div>')
    elif task.status == "paused":
        header += (f'<div class="ask"><b>等用户回答</b><div>{esc(task.question)}</div>'
                   f'<form class="ask-form" method="post" action="{base}/answer">{_token_fields(token)}<input name="answer" required placeholder="回答后任务从这里继续">'
                   f'<input name="scope" placeholder="可选：新增授权范围，逗号分隔（引擎会重查每一跳）">'
                   f'<button type="submit">回答并继续</button></form></div>')
    elif task.status != "running":   # 结束的任务都能从板上接着跑
        if guard_legacy and guard_legacy.get("adoptable"):
            n, cmds = guard_legacy["adoptable"], guard_legacy.get("commands", 0)
            said = f"历史上有 {n} 个可沿用的写端点" + (f"、{cmds} 条命令" if cmds else "") + "。"
            rule = (f"沿用 = 把这 {n} 个范围内、非破坏类的写端点立成允许规则（命令不沿用，照常交裁判）。"
                    "不沿用也行：续做时按新门禁走，写请求进裁判或挂起。")
            header += (f'<div class="warn"><b>门禁升级前的任务</b><div>{said}{rule}</div>'
                       f'<form method="post" action="{base}/guard-adopt" style="margin-top:8px">{_token_fields(token)}'
                       f'<button class="go" type="submit">沿用历史写端点（{n} 个）</button></form></div>')
        header += (f'<div class="ask"><b>任务已结束</b><div>要接着跑就点「继续跑」，可以先写一句补充（换了方向、补了材料）。</div>'
                   f'<form class="ask-form" method="post" action="{base}/answer">{_token_fields(token)}<input name="answer" placeholder="可选：补充说明，留空直接继续">'
                   f'<button type="submit">继续跑</button></form></div>')
    if task.status != "running":
        header += _mode_switch(task, token)
    findings_title = f'发现 <span class="sub">找到什么</span><span class="badge">{len(task.findings)}</span>'
    frontier_title = f'意图前沿 <span class="sub">待打 / 进行中 / 卡住</span><span class="badge">{len(task.open_intents())}</span>'
    body = [header, _kpi(task, progress),
            '<section class="panel"><input type="checkbox" id="fit" class="fit"><h2>探索图<span class="sub">事实 → 意图 → 发现 → 目标；悬停节点看全文</span><label for="fit" class="toggle">适配宽度</label></h2>'
            + graph(task) + '</section>',
            f'<div class="two">{_panel(findings_title, _findings(task))}{_panel(frontier_title, _frontier(task))}</div>',
            _facts(task), _panel("路线图 <span class=\"sub\">按当前 mode</span>", _roadmap(task) or '<div class="empty">这个 mode 没有路线图。</div>'),
            _panel("决策时间线", _timeline(task)), _panel("引擎活动 <span class=\"sub\">每轮调了什么工具</span>", _activity(task)),
            _panel("门禁 <span class=\"sub\">拦截历史与任务规则</span>", _guard_panel(task, token, guard_log, guard_rules))]
    stamp_meta = f'<meta name="trocar-stamp" content="{esc(stamp)}">' if live and stamp is not None else ""
    page = _page(f"{task.target or task.id} · {MODE_LABEL.get(task.mode, task.mode)}", "\n".join(body), live_url=live_url, token=token)
    return page.replace('<link rel="icon" href="data:,">', '<link rel="icon" href="data:,">\n' + stamp_meta, 1) if stamp_meta else page


def index_html(tasks: list, *, live: bool = False, token: str = "", stamp=None, spec: dict | None = None) -> str:
    """任务总览：新建任务 + 方法论面板 + 每个任务一张卡片。spec 是 Service.spec_summary() 的结果，不传就不出面板。"""
    modes = "".join(f'<option value="{m}">{label}（{m}）</option>' for m, label in MODE_LABEL.items())
    hints = "<br>".join(f"<b>{label}</b>：{MODE_HINT[m]}" for m, label in MODE_LABEL.items())
    form = (_panel("新建任务", '<form class="new-task" method="post" action="/tasks">' + _token_fields(token)
                   + '<label for="nt-mode">模式</label><select id="nt-mode" name="mode" required>' + modes + '</select>'
                   + f'<span></span><div class="hint">{hints}</div>'
                   + '<label for="nt-target">目标</label><input id="nt-target" name="target" required placeholder="https://目标 或 源码目录">'
                   + '<label for="nt-scope">授权范围</label><input id="nt-scope" name="scope" placeholder="可选；主机 / *.域名 / 网段，逗号分隔。不填 = 只限目标主机">'
                   + '<label for="nt-cred">凭据</label><input id="nt-cred" name="credentials" placeholder="可选；Cookie 等，只进本次任务的提示词，不落盘">'
                   + '<label for="nt-rounds">轮次上限</label><input id="nt-rounds" name="max_rounds" type="number" min="1" max="500" value="60">'
                   + '<label for="nt-cn">合规档</label><div class="hint"><label class="check" for="nt-cn"><input id="nt-cn" type="checkbox" name="cn_src"> 国内 SRC 资产（红线档）</label>'
                   + '<br>不勾 = 按模式默认：挖洞默认按国内 SRC，其它模式默认口径。建好后在任务页可以改。</div>'
                   + '<span></span><button class="go" type="submit">开始</button></form>', "new"))
    cards = []
    for t in tasks:
        p = t.progress()
        head = p["value"] or (f"{p['pct']}%" if p["pct"] is not None else "—")
        tier = " · 国内 SRC" if t.cn_src else ""
        cards.append(f'<a class="task m-{esc(t.mode)}" href="{esc(_stamp_url(f"/tasks/{t.id}", token))}"><div class="thead"><span class="mode m-{esc(t.mode)}">{esc(MODE_LABEL.get(t.mode, t.mode))}{tier}</span>'
                     f'{_status_chip(t)}<span class="muted">{esc(when(t.updated))}</span></div><h3>{esc(t.target or t.id)}</h3>'
                     + (f'<div class="sum">{esc(t.summary or t.question)}</div>' if (t.summary or t.question) else "")
                     + f'<div class="stats"><span>发现 <b>{len(t.findings)}</b></span><span>意图待办 <b>{len(t.open_intents())}</b></span>'
                     f'<span>{esc(p["label"])} <b>{esc(head)}</b></span><span>事实 <b>{len(t.facts)}</b></span></div></a>')
    body = (f'<header><div class="titlebar"><h1>Trocar</h1><span class="muted">{len(tasks)} 个任务 · 按最近更新排序</span></div></header>'
            + form + _spec_panel(spec) + (f'<div class="tasks">{"".join(cards)}</div>' if cards else '<div class="empty panel">还没有任务。在上面新建一个。</div>'))
    page = _page("Trocar", body, live_url="/stamp" if live and stamp is not None else "", token=token)
    if live and stamp is not None:
        page = page.replace('<link rel="icon" href="data:,">', f'<link rel="icon" href="data:,">\n<meta name="trocar-stamp" content="{esc(stamp)}">', 1)
    return page
