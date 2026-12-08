"""Agent 能用的工具：给模型看的说明书 + 执行函数。红线里能机械执行的部分在这里执行。

- http_request：只放行授权范围内的主机，每一跳重定向都查；每次请求留一条记录，方便板上引用证据
- run_command：危险命令按清单拦截；输出截断
- read_file / write_file：只在任务目录内
- board_view / board_update：黑板由引擎维护
- ask_user / finish：暂停等回答、结束任务
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import ssl
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .board import MODE_LABEL, CELL_KEY_LABEL, MATRIX_COLS, STAGES, TABLE_TITLES
from .llm import ToolSpec

MAX_OUT = 16000                 # 给模型看的工具输出上限（字符）
MAX_BODY = 512 * 1024           # HTTP 响应体最多读这么多字节


class FinishLoop(Exception):
    def __init__(self, outcome: str, summary: str = "", next_step: str = ""):
        super().__init__(outcome)
        self.outcome, self.summary, self.next_step = outcome, summary, next_step


class PauseLoop(Exception):
    def __init__(self, question: str):
        super().__init__(question)
        self.question = question


class GuardAsk(Exception):
    """门禁判定「挂起等人」。verdict 是 guard.Verdict；任务暂停，面板出待审卡，用户批准后引擎重放这次调用。"""

    def __init__(self, verdict):
        super().__init__(verdict.reason or verdict.category)
        self.verdict = verdict

    @property
    def question(self) -> str:
        return (f"【门禁待审】{self.verdict.summary}\n{self.verdict.reason}\n请在待审卡上批准或拒绝。")


@dataclass
class ToolContext:
    task: Any                    # board.Task
    task_dir: Path
    http_timeout_max: int = 60
    command_timeout_max: int = 300
    proxy: str | None = None     # 'direct' = 不走代理；否则是代理地址；None = 跟环境变量
    guard: Any = None            # guard.Guard；None = 不设门禁（测试直连用）


# ---------- 小工具 ----------
def _clip(text: str, limit: int = MAX_OUT) -> str:
    text = str(text)
    return text if len(text) <= limit else text[:limit] + f"\n…（输出共 {len(text)} 字符，已截断。完整内容请缩小范围，或用 write_file 存档后只记结论）"


def _split_hostport(value: str) -> tuple[str, int | None]:
    """范围规则里的主机和端口：example.com、example.com:8080、[::1]:8080、::1、10.0.0.0/24。"""
    value = value.strip()
    if value.startswith("["):   # [::1]:8080
        host, _, rest = value[1:].partition("]")
        return host.lower(), int(rest[1:]) if rest.startswith(":") and rest[1:].isdigit() else None
    host, sep, port = value.rpartition(":")
    if sep and port.isdigit() and ":" not in host:   # 裸 IPv6（::1）里也有冒字，不算 host:port
        return host.lower(), int(port)
    return value.lower(), None


def host_allowed(url: str, scope: list[str]) -> tuple[bool, str]:
    """URL 的主机是否在授权范围内。规则可以是：example.com、*.example.com、10.0.0.0/24、1.2.3.4、host:port、*"""
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port   # 坏端口（:99999 / :abc）在这里抛 ValueError
    except ValueError:
        return False, "URL 或端口不合法"
    if parts.scheme not in ("http", "https"):
        return False, f"只允许 http / https，收到的是 {parts.scheme or '（空）'}"
    host = (parts.hostname or "").lower().rstrip(".")
    port = port or (443 if parts.scheme == "https" else 80)
    if not host:
        return False, "URL 里没有主机"
    for rule in scope:
        rule_host, rule_port = _split_hostport(str(rule))
        if not rule_host:
            continue
        if rule_port is not None and rule_port != port:
            continue
        if rule_host == "*":
            return True, ""
        if rule_host.startswith("*."):
            if host.endswith(rule_host[1:]) or host == rule_host[2:]:
                return True, ""
            continue
        try:
            ip, net = ipaddress.ip_address(host), ipaddress.ip_network(rule_host, strict=False)
            if ip in net:
                return True, ""
            continue
        except ValueError:
            pass
        if host == rule_host:
            return True, ""
    return False, f"{host}:{port} 不在授权范围内（{'、'.join(map(str, scope)) or '未设'}）。红线：只测用户明确指定的目标。"


_SENSITIVE = re.compile(r"cookie|authorization|token|secret|api-?key|session|password|credential", re.I)


def _hide(name: str, value: Any) -> str:
    return "‹已隐去›" if _SENSITIVE.search(name or "") else str(value)


def _decode(raw: bytes, charset: str | None) -> str:
    for enc in (c for c in (charset, "utf-8", "gbk") if c):
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("utf-8", "replace")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None   # 重定向自己处理：每一跳都要过授权范围


# ---------- 板 ----------
def format_board(task) -> str:
    """给模型看的板：紧凑、只留会影响下一步的内容。"""
    p = task.progress()
    head = f"{p['pct']}%" if p["pct"] is not None else (p["value"] or "—")
    out = [f"# 板 · {task.mode}（{MODE_LABEL.get(task.mode, task.mode)}）· {task.target}", "",
           f"状态：{task.status}{' / ' + task.outcome if task.outcome else ''}　轮次：{task.round}/{task.max_rounds}　{p['label']}：{head}"
           + (f"（{p['detail']}）" if p["detail"] else ""),
           f"授权范围：{'、'.join(task.scope) or '未设'}"]
    if task.summary or task.next_step:
        out.append(f"结论：{task.summary or '—'} ｜ 下一步：{task.next_step or '—'}")
    out.append("")
    if task.mode in ("pentest", "audit"):
        out += [f"## 路线图：{'覆盖矩阵' if task.mode == 'pentest' else '审计账本'}", "",
                "| " + " | ".join(["接口 / 模块", *task.matrix_cols]) + " |",
                "|" + " --- |" * (len(task.matrix_cols) + 1)]
        for r in task.matrix_rows:
            cells = []
            for col in task.matrix_cols:
                c = r.cells.get(col)
                cells.append(f"{c.word}（{c.note}）" if c and c.note else (c.word if c else ""))
            out.append("| " + " | ".join([r.name, *cells]) + " |")
        out.append("")
    if task.mode == "hunt":
        out += ["## 路线图：升链表", ""]
        out += [f"- {c.entry}｜现象：{c.phenomenon or '—'}｜上一层：{c.nxt or '—'}｜{c.word}" + (f"（{c.note}）" if c.note else "") + (f"｜证据：{c.evidence}" if c.evidence else "") for c in task.chains] or ["- （空）"]
        if task.seeds:
            out += ["", "## 面 / 种子"] + [f"- {' ｜ '.join(s)}" for s in task.seeds]
        out.append("")
    if task.mode == "redteam":
        out += ["## 路线图：Kill Chain", ""]
        out += [f"- {s.name}｜{s.word}" + (f"（{s.status_note}）" if s.status_note else "") + (f"｜证据：{s.evidence}" if s.evidence else "") + (f"｜{s.note}" if s.note else "") for s in task.stages]
        out.append("")
    for name in ("objectives", "assets", "creds", "leftovers", "paths", "boundaries", "entrypoints", "candidates"):
        rows = getattr(task, name)
        if rows:
            out += [f"## {TABLE_TITLES[name]}", ""]
            out += [f"- {' ｜ '.join(r)}" if isinstance(r, list) else f"- {r}" for r in rows]
            out.append("")
    c = task.intent_counts()
    out += [f"## 事实（{len(task.facts)}）"]
    out += [f"- {f.id} {f.text}" + (f" — {f.evidence}" if f.evidence else "") for f in task.facts] or ["- （空）"]
    out += ["", f"## 意图（{len(task.intents)}：待打 {c['pending']} · 进行中 {c['active']} · 卡住 {c['blocked']} · 出洞 {c['done']} · 死路 {c['dead']}）"]
    out += [f"- {i.id} {i.text}" + (f" ← {','.join(i.sources)}" if i.sources else "") + f" ｜ {i.label}" + (f"：{i.note}" if i.note else "") for i in task.intents] or ["- （空）"]
    out += ["", f"## 已证（{len(task.findings)}）"]
    out += [f"- {v.id} {v.severity}|{v.type}|{v.endpoint}|{v.title}" + (f" — {v.evidence}" if v.evidence else "") + (f" ← {','.join(v.sources)}" if v.sources else "") for v in task.findings] or ["- （空）"]
    if task.decisions:
        out += ["", "## 决策", *[f"- 轮次 {d.round}：" + " → ".join(d.parts) for d in task.decisions]]
    return "\n".join(out)


def board_view(ctx: ToolContext) -> str:
    return _clip(format_board(ctx.task))


def _evidence_file_ok(ctx: ToolContext, evidence: str) -> str | None:
    """FINDING 的证据必须含一个任务目录内真实存在的文件引用（http.log#12、notes.md:9、files/http/001.bin）。
    空口断言不允许落板：先把证据 write_file 存下来，再引用它。"""
    root = ctx.task_dir.resolve()
    for token in re.split(r"[\s,，;；]+", evidence or ""):
        path = re.split(r"[#:]", token, 1)[0].strip("\"'()")
        if not path or "." not in Path(path).name:
            continue
        p = (root / path).resolve()
        if p.is_file() and str(p).startswith(str(root)):
            return None
    return ("证据里没有指向任务目录内真实存在的文件。先把请求 / 响应 / 输出用 write_file 存进任务目录"
            "（如 evidence/http-3.md），再在 evidence 里引用它（如 evidence/http-3.md:5 或 http.log#12）。")


def board_update(ctx: ToolContext, **a) -> str:
    """改板。op 决定用哪些参数，返回里会告诉你新条目的编号。"""
    task, op = ctx.task, a.get("op")
    src = a.get("sources") or []
    if isinstance(src, str):
        src = [s.strip() for s in re.split(r"[，,\s]+", src) if s.strip()]
    try:
        if op == "add_fact":
            return task.add_fact(a["text"], a.get("evidence", ""))
        if op == "add_intent":
            return task.add_intent(a["text"], src, a.get("state") or "pending", a.get("note", ""))
        if op == "set_intent":
            return task.set_intent(a["id"], a["state"], a.get("note"))
        if op == "add_finding":
            err = _evidence_file_ok(ctx, a.get("evidence", ""))
            if err:
                return f"错误：{err}"
            return task.add_finding(a.get("severity", ""), a["title"], a.get("type", ""), a.get("endpoint", ""), a.get("evidence", ""), src)
        if op == "set_cell":
            return task.set_cell(a["row"], a["col"], a["status"], a.get("note", ""))
        if op == "add_chain":
            return task.add_chain(a["entry"], a.get("phenomenon", ""), a.get("nxt", ""), a.get("status") or "待升", a.get("note", ""), a.get("evidence", ""))
        if op == "set_chain":
            return task.set_chain(a["entry"], a.get("status"), a.get("nxt"), a.get("note"), a.get("phenomenon"), a.get("evidence"))
        if op == "set_stage":
            return task.set_stage(a["stage"], a["status"], a.get("evidence"), a.get("note"))
        if op == "add_row":
            return task.add_row(a["table"], a.get("values"))
        if op == "decision":
            return task.log_decision(a.get("situation", ""), a.get("choice", ""), a.get("next", ""))
        return f"错误：没有 {op!r} 这个 op。"
    except KeyError as e:
        return f"错误：{op} 缺参数 {e.args[0]!r}。"


# ---------- HTTP ----------
def http_request(ctx: ToolContext, url: str, method: str = "GET", headers: dict | None = None, body: str | None = None,
                 follow_redirects: bool = True, timeout: float = 20, verify_tls: bool = True) -> str:
    task = ctx.task
    method = (method or "GET").upper().strip()
    try:
        timeout = max(1.0, min(float(timeout or 20), ctx.http_timeout_max))
    except (TypeError, ValueError):
        timeout = 20.0
    headers = {str(k): str(v) for k, v in (headers or {}).items() if k.lower() not in ("content-length", "connection")}
    limit = 5 if follow_redirects else 0
    hops, trail = 0, []
    handlers = [urllib.request.ProxyHandler({} if ctx.proxy == "direct" else None), _NoRedirect()]
    if not verify_tls:
        handlers.append(urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))   # 内部 CA / 断链证书的授权目标
    opener = urllib.request.build_opener(*handlers)
    while True:
        ok, why = host_allowed(url, task.scope)
        if not ok:
            return ("红线拦截：" if "不在授权范围" in why else "错误：") + why
        data = body.encode("utf-8") if body is not None and method not in ("GET", "HEAD", "OPTIONS") else None
        req = urllib.request.Request(url, data=data, method=method, headers={"User-Agent": "trocar/0.1", "Accept": "*/*", **headers})
        t0 = time.time()
        try:
            try:
                resp = opener.open(req, timeout=timeout)
                status, rheaders, raw = resp.status, resp.headers, resp.read(MAX_BODY + 1)
            except urllib.error.HTTPError as e:      # 3xx / 4xx / 5xx 都走这里，照常读响应
                status, rheaders, raw = e.code, e.headers, e.read(MAX_BODY + 1)
        except (urllib.error.URLError, OSError, socket.timeout, ValueError) as e:
            return f"请求失败：{getattr(e, 'reason', e)}" + (f"（{' → '.join(trail)} → {url}）" if trail else "")
        elapsed = time.time() - t0
        if status in (301, 302, 303, 307, 308) and hops < limit:
            loc = rheaders.get("Location")
            if not loc:
                break
            new = urllib.parse.urljoin(url, loc)
            trail.append(f"{status}→{new}")
            if status in (301, 302, 303) and method not in ("GET", "HEAD"):   # 浏览器语义：这类跳转改成 GET
                method, body, data = "GET", None, None
            url, hops = new, hops + 1
            continue
        break
    text = raw[:MAX_BODY]
    binary = b"\x00" in text[:1024]
    saved = ""
    if binary or len(raw) > MAX_BODY:
        target = ctx.task_dir / "files" / "http"
        target.mkdir(parents=True, exist_ok=True)
        n = len(list(target.glob("*.bin"))) + 1
        with open(target / f"{n:03d}.bin", "wb") as fh:   # 只留已经读到的那部分
            fh.write(text)
        saved = f"（{'二进制' if binary else '超长'}内容，已存 files/http/{n:03d}.bin，共读到 {len(text)} 字节{'，未读完整' if len(raw) > MAX_BODY else ''}）"
    shown = "" if binary else _decode(text, rheaders.get_content_charset())
    keep = ("content-type", "content-length", "location", "server", "set-cookie", "www-authenticate", "x-powered-by", "cache-control", "access-control-allow-origin")
    rhead = "\n".join(f"{k}: {v}" for k, v in rheaders.items() if k.lower() in keep)
    report = f"HTTP {status}　{elapsed:.2f}s\n{rhead}" + (f"\n跳转：{' → '.join(trail)}" if trail else "") + ("\n" + saved if saved else "")
    report = report.rstrip() + "\n\n" + shown[:MAX_OUT]
    try:   # 留一条记录，板上可以用「http.log#n」当证据位置。敏感头只留名字，值不落盘
        ctx.task_dir.mkdir(parents=True, exist_ok=True)
        n = 1
        log = ctx.task_dir / "http.log"
        if log.exists():
            n = log.read_text(encoding="utf-8", errors="replace").count("\n## ") + 1
        shown_headers = "".join(f"{k}: {_hide(k, v)}\n" for k, v in headers.items())
        with open(log, "a", encoding="utf-8") as fh:
            fh.write(f"\n## {n} 轮次 {task.round} {time.strftime('%H:%M:%S')}\n{method} {url}\n" + shown_headers
                     + (f"body: {body[:2000]}\n" if body else "") + report[:6000] + "\n")
        report = report.rstrip() + f"\n\n（记录在 http.log#{n}）"
    except OSError:
        pass
    return _clip(report)


# ---------- 命令 ----------
# 命中就拒，没有放行开关。关机 / 重启只认「命令位」上的词，目标主机名里有 reboot 不算
# 删库类 SQL：在源码里搜这些词是审计的常规动作，所以整条命令都是查看 / 搜索类工具时不拦；其余场合出现就拦
_RO_TOOL = r"(?:grep|egrep|fgrep|rg|ag|findstr|select-string|sls|awk|cat|type|head|tail|less|more|wc|echo|git\s+grep)\b"
_READ_ONLY = r"\s*" + _RO_TOOL + r"(?:[^|;&`$]*[|;&]\s*" + _RO_TOOL + r")*[^|;&`$]*$"
_NOT_LOOKING = r"^(?!" + _READ_ONLY + r")"
DENY = (
    (re.compile(r"\brm\s+(-\S*[rR]\S*\s+)+(/\s*$|/\*|~|\$HOME|%USERPROFILE%)"), "删除根目录 / 家目录"),
    (re.compile(r"\b(rmdir|rd)\s+(-\S+\s+)*/s\b[^|;&]*\s[a-z]:\\?[\"']?\s*$", re.I), "删除整个盘符"),
    (re.compile(r"\bremove-item\b[^|;&]*-recurse[^|;&]*\s[a-z]:\\[\"']?\s*$", re.I), "删除整个盘符"),
    (re.compile(r"\bmkfs(\.\w+)?\b", re.I), "格式化文件系统"),
    (re.compile(r"\bdd\s+if=", re.I), "底层磁盘写入"),
    (re.compile(r"\b(clear-disk|initialize-disk|remove-partition|format-volume)\b", re.I), "清盘 / 删分区"),
    (re.compile(r":\(\)\s*\{\s*:\|:&\s*\};:"), "fork 炸弹"),
    (re.compile(r"(?:^|[;&|(`$]\s*|\b(?:sudo|doas|systemctl|cmd\s+/[ck]|start)\s+)(?:shutdown|reboot|poweroff|halt)\b", re.I), "关机 / 重启"),
    (re.compile(r"\b(stop-computer|restart-computer)\b", re.I), "关机 / 重启"),
    (re.compile(_NOT_LOOKING + r"(?=[\s\S]*(?:\bdrop\s+(?:table|database|schema)\b|\btruncate\s+table\b))", re.I), "删库 / 清表"),
    (re.compile(_NOT_LOOKING + r"(?=[\s\S]*\bdelete\s+from\s+[\w.\"'\[\]]+\s*(?:;|--|#|\)|$))", re.I), "全表删除"),
    (re.compile(r"--flood|\bslowloris\b", re.I), "拒绝服务类操作"),
    (re.compile(r"\bgit\s+push\b[^|&;]*(--force\b|\s-f\b)|\bgit\s+reset\s+--hard|\bgit\s+clean\s+-\S*[fdx]", re.I), "不可逆的 git 操作"),
    (re.compile(r"\bformat\s+[a-z]:", re.I), "格式化磁盘"),
    (re.compile(r"\b(del|erase)\s+/[sq]\b", re.I), "递归 / 静默删除"),
    (re.compile(r"\breg\s+(delete|add)\s+HKLM", re.I), "改系统注册表"),
    (re.compile(r"\b(taskkill|pkill|killall|stop-process)\b[^|;&]*\b(chrome|chromium|msedge|firefox|brave|opera|iexplore|playwright)\b", re.I), "按进程名杀浏览器"),
    (re.compile(r"\b(task\.json|transcript\.jsonl|run\.lock)(?![\w.])", re.I), "改动板的存档或留痕（看板用 board_view）"),
)


# 命令里真正会发起网络请求的客户端；只对这些命令段查 URL 范围（echo 一个 URL 字符串不拦）
_NET_CLIENTS = ("curl", "curl.exe", "wget", "wget.exe", "http", "https", "iwr", "invoke-webrequest", "invoke-restmethod",
                "nc", "ncat", "netcat", "telnet")
_SHELL_WRAPPERS = {"cmd", "cmd.exe", "powershell", "pwsh", "call", "start", "/c", "/k"}


def _net_urls(command: str) -> list[str]:
    urls = []
    for seg in re.split(r"&&|\|\||[;|&\n]", command):
        tokens = seg.strip().split()
        while tokens and tokens[0].lower() in _SHELL_WRAPPERS:
            tokens.pop(0)
        # 段内任意 token 认客户端（basename）：C:\...\curl.exe、(curl、cmd /c curl 都算；只看段首会被全路径/括号绕过
        if any(t.strip("(`\"'").lower().rsplit("/", 1)[-1].rsplit("\\", 1)[-1].split("=")[-1] in _NET_CLIENTS for t in tokens):
            urls += re.findall(r"https?://[^\s\"'`<>|&)]+", seg)
    return urls


def run_command(ctx: ToolContext, command: str, timeout: float = 60) -> str:
    if not (command or "").strip():
        return "错误：命令不能为空。"
    for raw in _net_urls(command):   # 命令发起的网络请求也要过授权范围（http_request 之外的绕道一律堵住）
        ok, why = host_allowed(raw, ctx.task.scope)
        if not ok:
            return f"红线拦截：{why}。run_command 同样不准打授权范围外的主机；打范围内的 HTTP 目标优先用 http_request（自动留痕 http.log，证据能被板上引用）。"
    for rx, why in DENY:
        if rx.search(command):
            return f"红线拦截：{why}。这类操作引擎不执行。"
    try:
        timeout = max(1.0, min(float(timeout or 60), ctx.command_timeout_max))
    except (TypeError, ValueError):
        timeout = 60.0
    env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
    t0 = time.time()
    try:
        p = subprocess.Popen(command, shell=True, cwd=str(ctx.task_dir), stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        try:
            out, err = p.communicate(timeout=timeout)
            code, timed = p.returncode, ""
        except subprocess.TimeoutExpired as e:
            # 超时即杀、即返回。残余输出和管道都不等：孙进程攥着管道时，后续的 communicate
            # 和 pipe.close() 都会阻塞到孙进程退出（曾把一个任务挂死 44 分钟）。管道丢给守护线程异步关。
            p.kill()
            try:
                p.wait(timeout=5)   # 只等进程本体退出、不碰管道：没这一步，GC 回收 Popen 时进程可能还没死透，喊 ResourceWarning
            except subprocess.TimeoutExpired:
                pass
            out, err = e.stdout or b"", e.stderr or b""
            for pipe in (p.stdout, p.stderr):
                if pipe is not None:
                    threading.Thread(target=pipe.close, daemon=True).start()
            code, timed = -1, f"\n（超时：超过 {timeout:.0f}s，已终止）"
    except OSError as e:
        return f"命令跑不起来：{e}"
    text = f"$ {command}\n" + _decode(out, None) + (_decode(err, None) and "\n[stderr]\n" + _decode(err, None)) + f"\n[exit {code}]　{time.time() - t0:.2f}s{timed}"
    return _clip(text.strip())


# ---------- 文件 ----------
RESERVED = {"task.json", "task.json.tmp", "transcript.jsonl", "engine-error.log", "run.lock", "stop",
            "guard-rules.json", "guard-rules.tmp", "guard.log", "http.log"}   # 引擎自己的文件与门禁资产，模型不能碰（门禁规则被改 = 自授权）


def _in_task(ctx: ToolContext, path: str) -> Path | str:
    root = ctx.task_dir.resolve()
    target = (root / (path or "")).resolve()
    if target != root and not target.is_relative_to(root):
        return f"错误：{path!r} 在任务目录之外。只能读写本任务目录里的文件。"
    if target != root and target.parent == root and target.name.lower() in RESERVED:
        return f"错误：{path!r} 是引擎自己的文件（板的存档 / 留痕），不能读写。板用 board_view 看。"
    return target


MAX_FILE = 1024 * 1024   # 单文件内容上限：模型写 500MB 会把磁盘当缓存打爆


def write_file(ctx: ToolContext, path: str, content: str | None = None) -> str:
    if content is None:
        return "错误：write_file 缺参数 'content'。"
    if len(content) > MAX_FILE:
        return f"错误：内容 {len(content)} 字符超过上限（{MAX_FILE // 1024} KB）。大输出先截取关键部分，完整内容分多次写。"
    target = _in_task(ctx, path)
    if isinstance(target, str):
        return target
    if target == ctx.task_dir.resolve():
        return "错误：要写文件，不是目录。"
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(str(content), encoding="utf-8")
    except OSError as e:
        return f"写不进去：{e}"
    return f"已写 {path}（{len(str(content))} 字符）。"


def read_file(ctx: ToolContext, path: str, max_chars: int = 20000) -> str:
    target = _in_task(ctx, path)
    if isinstance(target, str):
        return target
    if not target.is_file():
        return f"错误：没有文件 {path!r}。"
    try:
        return _clip(target.read_text(encoding="utf-8", errors="replace"), max(200, min(int(max_chars or 20000), 200000)))
    except OSError as e:
        return f"读不了：{e}"


# ---------- 问用户 / 结束 ----------
def ask_user(ctx: ToolContext, question: str) -> str:
    raise PauseLoop((question or "").strip() or "需要用户确认才能继续。")


def finish(ctx: ToolContext, outcome: str = "done", summary: str = "", next_step: str = "") -> str:
    raise FinishLoop(outcome if outcome in ("done", "low_roi", "blocked") else "done", summary, next_step)


# ---------- 给模型看的说明书 ----------
_OP_HELP = """op：
- add_fact（text, evidence）：记一条目标的事实，否定观察也算。evidence 写证据在哪
- add_intent（text, sources, state, note）：记一条想试的假设，sources 写它来自哪几条事实 / 发现
- set_intent（id, state, note）：只改状态，不删行。state：pending 待打 / active 进行中 / blocked 卡住 / done 出洞（note 写 V-n）/ dead 死路（note 写原因）
- add_finding（severity, type, endpoint, title, evidence, sources）：过了验证门的发现。evidence 必填
- set_cell（row, col, status, note）：覆盖矩阵 / 审计账本的格子
- add_chain（entry, phenomenon, nxt, status, note, evidence）/ set_chain（entry, status, nxt, note, phenomenon, evidence）：hunt 的升链表
- set_stage（stage, status, evidence, note）：redteam 的 Kill Chain
- add_row（table, values）：各 mode 的附表，values 是一行里的几格
- decision（situation, choice, next）：换方向时记一行"""

TOOLS: list[tuple[ToolSpec, Callable]] = [
    (ToolSpec("board_view", "看当前任务的黑板：路线图、事实、意图、已证、决策。换方向前、写发现前先看。", {"type": "object", "properties": {}}), board_view),
    (ToolSpec("board_update", "改黑板。" + _OP_HELP, {
        "type": "object",
        "properties": {
            "op": {"type": "string", "enum": ["add_fact", "add_intent", "set_intent", "add_finding", "set_cell", "add_chain", "set_chain", "set_stage", "add_row", "decision"]},
            "text": {"type": "string"}, "evidence": {"type": "string", "description": "证据在哪：请求 / 响应摘录（如 http.log#12）、文件、流量记录"},
            "sources": {"type": "array", "items": {"type": "string"}, "description": "它来自哪几条，用 board_view 里的编号，如 [\"F-1\", \"F-2\"]"},
            "state": {"type": "string", "enum": ["pending", "active", "blocked", "done", "dead"]},
            "note": {"type": "string"}, "id": {"type": "string", "description": "意图编号，如 I-1"},
            "severity": {"type": "string", "description": "严重 / 高危 / 中危 / 低危 / 信息"},
            "type": {"type": "string", "description": "漏洞类型"}, "endpoint": {"type": "string", "description": "端点；audit 用 文件:行号"},
            "title": {"type": "string"},
            "row": {"type": "string", "description": "接口名或模块名"}, "col": {"type": "string", "description": "列名，如 XSS"},
            "status": {"type": "string", "description": "状态词，可带括号说明，如 洞（V-1）"},
            "entry": {"type": "string"}, "phenomenon": {"type": "string"}, "nxt": {"type": "string", "description": "升链：上一层目标"},
            "stage": {"type": "string", "description": "阶段名"}, "table": {"type": "string", "description": "附表名"},
            "values": {"anyOf": [{"type": "array", "items": {"type": "string"}}, {"type": "string"}]},
            "situation": {"type": "string"}, "choice": {"type": "string"}, "next": {"type": "string"},
        },
        "required": ["op"],
    }), board_update),
    (ToolSpec("http_request", "发一个 HTTP 请求并返回状态行、关键响应头和响应体。只能打授权范围内的主机；每一跳重定向都会再查一次范围。不跟随重定向时 follow_redirects 设 false。目标用内部 CA 签的证书导致握手失败时，verify_tls 设 false 再试一次。", {
        "type": "object",
        "properties": {
            "url": {"type": "string"}, "method": {"type": "string", "description": "默认 GET"},
            "headers": {"type": "object", "description": "请求头，如 {\"Cookie\": \"...\"}"}, "body": {"type": "string"},
            "follow_redirects": {"type": "boolean"}, "timeout": {"type": "number", "description": "秒，默认 20，最长 60"},
            "verify_tls": {"type": "boolean", "description": "默认 true；目标证书链不完整（内部 CA）时才设 false，板上注明"},
        },
        "required": ["url"],
    }), http_request),
    (ToolSpec("run_command", "在任务目录里执行一条 shell 命令（curl、nmap、目录与文件操作等）。危险命令会被红线拦截。输出过长会截断。", {
        "type": "object", "properties": {"command": {"type": "string"}, "timeout": {"type": "number", "description": "秒，默认 60，最长 300"}}, "required": ["command"],
    }), run_command),
    (ToolSpec("write_file", "往任务目录写一个文件（PoC、笔记、脚本、存下来的响应）。", {
        "type": "object", "properties": {"path": {"type": "string", "description": "相对任务目录的路径"}, "content": {"type": "string"}}, "required": ["path", "content"],
    }), write_file),
    (ToolSpec("read_file", "读任务目录里的一个文件。", {
        "type": "object", "properties": {"path": {"type": "string"}, "max_chars": {"type": "number"}}, "required": ["path"],
    }), read_file),
    (ToolSpec("ask_user", "需要用户确认或回答时调用（红线里的危险操作、范围不清楚、要凭据）。任务会暂停，直到用户回答。", {
        "type": "object", "properties": {"question": {"type": "string"}}, "required": ["question"],
    }), ask_user),
    (ToolSpec("finish", "结束任务。假设耗尽或当前 mode 的覆盖目标达到时调用。", {
        "type": "object",
        "properties": {"outcome": {"type": "string", "enum": ["done", "low_roi", "blocked"], "description": "done 覆盖目标达到；low_roi 假设耗尽；blocked 被外部条件卡住"},
                       "summary": {"type": "string", "description": "结论：找到什么、到哪一步"}, "next_step": {"type": "string", "description": "下次从哪接"}},
        "required": ["outcome"],
    }), finish),
]


def tool_specs() -> list[ToolSpec]:
    return [spec for spec, _ in TOOLS]


def tool_funcs() -> dict[str, Callable]:
    return {spec.name: fn for spec, fn in TOOLS}


def call_tool(ctx: ToolContext, call, funcs: dict[str, Callable]) -> str:
    """执行一次工具调用，永远返回字符串（出错也是字符串，模型能看到并改正）。所有调用必经门禁。"""
    fn = funcs.get(call.name)
    if fn is None:
        return f"错误：没有 {call.name!r} 这个工具。"
    args = {k: v for k, v in (call.args or {}).items() if v is not None}
    try:
        if ctx.guard is not None:   # 门禁挂在入口：拒 → 返回理由；挂起 → 抛 GuardAsk 让任务暂停
            verdict = ctx.guard.check(call.name, args)
            if verdict.verdict == "deny":
                return f"红线拦截（门禁/{verdict.stage}）：{verdict.reason}"
            if verdict.verdict == "ask":
                raise GuardAsk(verdict)
        return fn(ctx, **args)
    except (FinishLoop, PauseLoop, GuardAsk):
        raise
    except TypeError as e:
        return f"错误：{call.name} 的参数不对：{e}"
    except Exception as e:  # noqa: BLE001 — 工具与门禁里的任何异常都不能把循环带崩（坏端口 URL 曾在这里炸掉整个任务）
        return f"错误：{call.name} 执行出错：{type(e).__name__}: {e}"
