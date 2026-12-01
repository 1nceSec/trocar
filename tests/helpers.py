"""测试公共件：本地靶站、样例板、页面结构检查、临时目录。只用标准库。"""
from __future__ import annotations

import json
import re
import shutil
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from trocar.board import Task, MODES  # noqa: E402
from trocar.render import css  # noqa: E402

VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}


class Target(ThreadingHTTPServer):
    """可编程的本地靶站。只在 127.0.0.1 的随机端口上，测试自己用。hits 记下收到的每个请求。"""

    ORDERS = {"1": "order#1 of alice", "2": "order#2 of bob"}

    def __init__(self):
        self.hits: list[tuple[str, dict]] = []
        super().__init__(("127.0.0.1", 0), Target.Handler)
        self.thread = threading.Thread(target=self.serve_forever, daemon=True)

    @property
    def base(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}"

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.shutdown()
        self.server_close()

    def handle_error(self, request, client_address):   # 客户端超时断开后靶站写不出去是预期的，不打堆栈
        pass

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, body, ctype="text/html"):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("X-Request-Id", "req-42")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            self.server.hits.append((self.path, dict(self.headers)))
            p = self.path
            if p == "/redir-in":       # 跳回站内：应该跟着走
                return self._redirect("/hello")
            if p == "/redir-out":      # 跳到站外：这一跳必须被拦
                return self._redirect("http://evil.example/x")
            if p == "/loop":           # 一直跳自己：最多跟 5 跳
                return self._redirect("/loop")
            if p == "/slow":
                time.sleep(2)
            if p.startswith("/api/order"):
                oid = p.split("id=")[-1] if "id=" in p else ""
                return self._send(200, json.dumps({"order": self.server.ORDERS.get(oid, "not found")}).encode(), "application/json")
            if p == "/bin":
                return self._send(200, b"\x00\x01\x02binary", "application/octet-stream")
            if p == "/secret":
                return self._send(403, b"forbidden")
            if p == "/gbk":
                return self._send(200, "中文GBK".encode("gbk"), "text/plain; charset=gbk")
            return self._send(200, b'<html>example app <a href="/api/order?id=1">my order</a></html>')

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            self.server.hits.append((self.path, dict(self.headers)))
            return self._send(200, self.rfile.read(n), "application/octet-stream")

        def _redirect(self, to):
            self.send_response(302)
            self.send_header("Location", to)
            self.send_header("Content-Length", "0")
            self.end_headers()


def sample_task(mode: str) -> Task:
    """四种 mode 各一块有内容的样例板（假数据）。"""
    t = Task.new(mode, "https://app.example" if mode != "audit" else "D:/src/app", task_id=f"{mode}-sample")
    t.add_fact("现象甲", "ev.md:1")
    t.add_fact("现象乙", "ev.md:2")
    t.add_fact("否定观察：/admin 返回 404", "http.log#3")
    t.add_intent("假设一", ["F-1", "F-2"], "done", "出洞 V-1")
    t.add_intent("假设二", ["F-1"], "active")
    t.add_intent("假设三", ["F-3"], "dead", "登录墙")
    t.add_intent("假设四", ["F-2"], "blocked", "缺工具")
    t.add_finding("严重" if mode == "hunt" else "高危", "标题甲", "IDOR", "/api/x", "ev.md:9", ["I-1"])
    t.add_finding("低危", "标题乙", "XSS", "/api/y", "ev.md:10")
    if mode in ("pentest", "audit"):
        # 每行的前 5 列。pentest：无 7 · 洞 1 · 跳 3 · 待 2 · 拦 1 · 疑 1；audit：已审 5 · 薄 1 · 未排 4 · 跳 5
        states = ([["无", "洞（V-1）", "跳（纯 JSON）", "拦（403）", "疑（时间差）"], ["待", "无", "无", "跳", "无"], ["待", "无", "跳", "无", "无"]] if mode == "pentest"
                  else [["已审", "薄（待核）", "跳（无）", "未排", "跳"], ["未排", "跳（无入口）", "已审", "未排", "跳"], ["已审", "已审", "跳", "未排", "已审"]])
        for row, sts in zip(["/api/x", "/api/y", "/login"], states):
            for col, st in zip(t.matrix_cols[:5], sts):
                assert not t.set_cell(row, col, st).startswith("错误"), (mode, row, col, st)
    if mode == "hunt":
        t.add_chain("/api/x", "换 id 读到", "跨租户写", "已升", evidence="V-1")
        t.add_chain("/api/y", "反射", "打到后台", "升不动", "CSP 严")
        t.add_row("seeds", ["主站", "有号", "换 id", "IDOR 已证", "清参数"])
    if mode == "redteam":
        t.set_stage("打点", "达成", "ev.txt")
        t.set_stage("立足", "达成")
        t.set_stage("横向", "卡住（无凭据）")
        for table, row in [("objectives", ["域管", "critical", "DC 上 whoami", "未开始", ""]), ("assets", ["WEB01", "user", "RCE"]),
                           ("creds", ["ntlm", "user@a", "WEB01", "有效"]), ("leftovers", ["WEB01", "x.jsp", "删除"]), ("paths", "external → WEB01：RCE")]:
            t.add_row(table, row)
    if mode == "audit":
        for table, row in [("boundaries", ["TB-1", "匿名 → 业务", "拦截器"]), ("entrypoints", "GET /api/x → A:1 [DB] 鉴权：无"),
                           ("candidates", ["c-1", "TB-1", "a → b", "upheld", "VERIFIED", "实测"]), ("candidates", ["c-2", "TB-1", "c → d", "refuted", "REJECTED", "待验"])]:
            t.add_row(table, row)
    for i in range(3):
        t.log_decision(f"局{i}", "选", "下")
        t.log.append({"round": i, "ts": 0, "tool": "http_request", "brief": "HTTP 200"})
    t.finish("done", "结论：找到东西了", "下一步：继续")
    return t


def unbalanced(html: str) -> list:
    """标签配对检查：style / script 的内容不参与。"""
    errs, stack = [], []
    cleaned = re.sub(r"(<style[\s\S]*?</style>|<script[\s\S]*?</script>)", lambda m: re.sub(r"[^\n]", " ", m.group(0)), html)
    for m in re.finditer(r"<(/?)([a-zA-Z][\w:-]*)([^>]*?)(/?)>", cleaned):
        if m.group(1):
            top = stack.pop() if stack else None
            if top != m.group(2):
                errs.append(f"</{m.group(2)}> 对不上 <{top}>")
        elif not m.group(4) and m.group(2) not in VOID:
            stack.append(m.group(2))
    return errs + ([f"未闭合 {','.join(stack)}"] if stack else [])


def css_audit(pages: list) -> tuple[list, list]:
    """页面用到的类名都有样式规则；url(#…) / for= 引用的 id 都存在。"""
    c = css()
    classes = {x for h in pages for x in re.findall(r'class="([^"]+)"', h) for x in x.split()}
    norule = sorted(x for x in classes if not re.search(re.escape(".") + re.escape(x) + r"(?![\w-])", c))
    flat = {x for h in pages for pair in re.findall(r'url\(#([\w-]+)\)|for="([\w-]+)"', h) for x in pair if x}
    return norule, sorted(x for x in flat if not any(f'id="{x}"' in h for h in pages))


STRAY = re.compile(r"undefined|NaN|\{len\(|None</|\[object ")


def wait_until(fn, timeout: float = 8.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        if fn():
            return True
        time.sleep(0.05)
    return bool(fn())


class TempDirCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="trocar-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
