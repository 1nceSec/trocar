"""HTTP 服务：看板页、任务接口、新建 / 回答 / 停止。

安全模型：
- 没设口令：一律校验 Host 头，只接受通过本机地址（127.0.0.1 / localhost）访问，挡 DNS 重绑定。默认也只绑 127.0.0.1。
- 要对外暴露（--host 0.0.0.0）必须设口令，之后每个请求都要带 token（?token= 或 Authorization: Bearer），页面的表单和链接会自动带上。
- 写操作还校验 Origin / Sec-Fetch-Site：别的网页没法向本服务提交表单（否则任何页面都能让引擎去打它指定的目标）。
"""
from __future__ import annotations

import hmac
import json
import re
import threading
import urllib.parse
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import __version__
from .agent import Runner, TaskLock, TaskStore
from .board import Task, make_task_id
from .guard import Guard, adopt_history, legacy_info
from .llm import LLM, LLMConfig, LLMError, make_llm
from .methodology import REPO_ROOT, Methodology
from .render import css, index_html, task_html

MAX_BODY = 1024 * 1024
_TASK_PATH = re.compile(r"^/tasks/([^/]+)(/.*)?$")
_LOOPBACK_HOST = re.compile(r"^(127\.0\.0\.1|localhost|\[::1\])(:\d+)?$")


class Service:
    """任务的总管：建任务、找任务、续跑、停止。HTTP 层只做路由。"""

    def __init__(self, root=REPO_ROOT, sessions="sessions", llm: LLM | None = None, llm_config: LLMConfig | None = None, token: str = "",
                 http_proxy: str | None = None, command_timeout_max: int = 300, reground_minutes: int = 30, guard_judge=None, guard: bool = False):
        self.methodology = Methodology(root)
        self.store = TaskStore(sessions)
        self.llm = llm
        self.llm_config = llm_config
        self.token = token or ""
        self.http_proxy = http_proxy
        self.command_timeout_max = command_timeout_max
        self.reground_minutes = reground_minutes
        self.guard_judge = guard_judge   # 裁判对象；None = 门禁走兜底（灰区挂起等人）
        self.guard = guard               # True：每个任务必挂门禁（命令行入口一律如此）；False：只在给了裁判时才挂（测试与兼容）
        self.runners: dict[str, Runner] = {}
        self.lock = threading.RLock()

    def _new_llm(self) -> LLM:
        if self.llm is not None:
            return self.llm
        cfg = self.llm_config or LLMConfig.from_env()
        cfg.validate()
        return make_llm(cfg)

    def _make_guard(self, task: Task) -> Guard | None:
        """任务的门禁：规则表和审计都在任务目录里，跨进程共用；给了任务目录，裁判才看得到命令里引用的脚本内容。"""
        if not self.guard and self.guard_judge is None:
            return None
        return Guard(lambda: task.mode, lambda: task.scope, self.store.dir_of(task.id) / "guard-rules.json",
                     self.store.dir_of(task.id) / "guard.log", judge=self.guard_judge, task_dir=self.store.dir_of(task.id),
                     cn_src_getter=lambda: bool(task.cn_src))

    def _runner(self, task: Task) -> Runner:
        with self.lock:
            r = self.runners.get(task.id)
            if r is None:
                r = Runner(self.store, self.methodology, self._new_llm(), task, http_proxy=self.http_proxy,
                           command_timeout_max=self.command_timeout_max, reground_minutes=self.reground_minutes, guard=self._make_guard(task))
                self.runners[task.id] = r
            return r

    def _reconcile(self, task: Task) -> Task:
        """盘上写着「进行中」、本进程却没有它的线程：别的进程在跑就原样显示（看板每 2 秒重读，照常是活的）；
        谁都没在跑（引擎重启过）就标成中断，页面上给出「继续跑」。"""
        if task.status == "running" and TaskLock.holder(self.store.dir_of(task.id) / "run.lock") is None:
            task.status, task.outcome = "stopped", "interrupted"
            task.summary = task.summary or "引擎重启，任务中断。"
            task.next_step = "从板上接着跑。"
            try:
                self.store.save(task)
            except OSError:
                pass
        return task

    def list_tasks(self) -> list[Task]:
        out = []
        with self.lock:
            for task_id in self.store.ids():
                r = self.runners.get(task_id)
                if r is not None:
                    out.append(r.snapshot())   # 本进程在跑的：用内存里的快照，不去读它正在被替换的存档
                    continue
                try:
                    out.append(self._reconcile(self.store.load(task_id)))
                except (ValueError, OSError, KeyError, TypeError):
                    continue   # 坏了的任务目录跳过，不拖垮总览
        out.sort(key=lambda t: t.updated, reverse=True)
        return out

    def get(self, task_id: str) -> Task | None:
        with self.lock:
            r = self.runners.get(task_id)
            if r is not None:
                return r.snapshot()
            try:
                task = self.store.load(task_id)
            except (ValueError, OSError, KeyError, TypeError):
                return None
            return self._reconcile(task)

    def create(self, mode: str, target: str, scope=None, credentials: str = "", max_rounds: int = 60, cn_src: bool | None = None) -> Task:
        target = (target or "").strip()
        if not target:
            raise ValueError("目标不能为空")
        mode = mode if mode in self.methodology.modes else self.methodology.pick_mode(target)
        max_rounds = max(1, min(int(max_rounds or 60), 1000))
        scope = [s.strip() for s in (scope or []) if s and s.strip()]
        with self.lock:
            task = Task.new(mode, target, scope, task_id=self.store.unique_id(make_task_id(mode, target)), max_rounds=max_rounds)
            task.cn_src = (mode == "hunt") if cn_src is None else bool(cn_src)   # 没说就按模式定：挖洞默认国内 SRC 红线档
            r = Runner(self.store, self.methodology, self._new_llm(), task, credentials, http_proxy=self.http_proxy,   # 模型没配好就在这里报错，不留半截任务
                       command_timeout_max=self.command_timeout_max, reground_minutes=self.reground_minutes, guard=self._make_guard(task))
            self.runners[task.id] = r
            r.start()   # 先锁住任务再存盘：别的进程不会在中间把它看成没人跑
            return r.snapshot()

    def switch_mode(self, task_id: str, mode: str, cn_src: bool | None = None) -> Task | None:
        """切换模式或合规档。只能在任务没在跑的时候切：路线图按新模式重建，事实 / 意图 / 发现保留；
        下次续跑用新模式的提示词从头起（旧对话不沿用）。任务不存在返回 None。"""
        with self.lock:
            r = self.runners.get(task_id)
            if r is not None and r.alive():
                raise ValueError("任务正在跑，先停止再切换模式。")
            task = r.task if r is not None else None
            if task is None:
                try:
                    task = self.store.load(task_id)
                except (ValueError, OSError, KeyError, TypeError):
                    return None   # 没这个任务，或存档坏了：按不存在处理，不回 500
            note = task.apply_mode(mode, cn_src)
            if note.startswith("错误："):
                raise ValueError(note[3:])
            if r is not None:
                r.messages, r._pending, r._guard_pending = None, None, None   # 旧对话按旧模式展开的，不带到新模式
                r._save()
            else:
                self.store.save(task)
            return self.get(task_id)

    def resume(self, task_id: str, answer: str = "", credentials: str = "", extra_scope=None, guard_action: str = "") -> Task | None:
        """续跑：暂停的任务带上回答继续；门禁待审用 guard_action（approve_once / approve_always / deny）；
        已结束的任务从板上接着打；extra_scope 是用户授予的新范围。"""
        with self.lock:
            task = self.get(task_id)
            if task is None:
                return None
            r = self._runner(task)
            if credentials:
                r.credentials = credentials
            r.task.max_rounds = max(r.task.max_rounds, task.round + (task.max_rounds or 60))   # 续跑：轮次上限再放宽一档
            if not r.resume(answer, extra_scope, guard_action=guard_action) and r.lock_error:
                if not r.alive() and self.runners.get(task_id) is r:
                    del self.runners[task_id]   # 它其实在别的进程里跑：这里不留一个停在旧状态的副本，读的时候重新从盘上拿
                raise ValueError(r.lock_error)
            return r.snapshot()

    def answer(self, task_id: str, text: str = "", extra_scope=None, guard_action: str = "") -> Task | None:
        return self.resume(task_id, text, extra_scope=extra_scope, guard_action=guard_action)

    def spec_summary(self) -> dict:
        """总览页的「方法论」面板：身份 / 红线 / 各 mode 来自文件还是内置、加载了哪些 skill、裁判配没配、门禁挂不挂。"""
        info = self.methodology.spec_summary()
        info.update(judge=self.guard_judge is not None, guard=self.guard,
                    gate_on=self.guard or self.guard_judge is not None)
        return info

    # ---- 门禁：待审卡的批准 / 拒绝走 answer(guard_action=…)；规则表和审计日志在这里读写 ----
    def _task_guard(self, task: Task) -> Guard:
        """只为读写规则表和门禁日志用的门禁：不建 Runner、不需要模型。
        以前这里走 _runner()，没配模型时连看一眼任务页都会 500。"""
        return Guard(lambda: task.mode, lambda: task.scope, self.store.dir_of(task.id) / "guard-rules.json",
                     self.store.dir_of(task.id) / "guard.log", task_dir=self.store.dir_of(task.id),
                     cn_src_getter=lambda: bool(task.cn_src))

    def guard_rules(self, task_id: str) -> list[dict]:
        task = self.get(task_id)
        if task is None:
            return []
        return self._task_guard(task).rules()

    def guard_log(self, task_id: str, n: int = 30) -> list[dict]:
        task = self.get(task_id)
        if task is None:
            return []
        return self._task_guard(task).tail_log(n)

    def guard_rule_ops(self, task_id: str, op: str, **kw) -> dict:
        """op：add / remove / toggle。返回给面板的一句话结果。任务不存在回错误而不是 500。"""
        task = self.get(task_id)
        if task is None:
            return {"ok": False, "error": f"没有任务 {task_id}"}
        r = self._task_guard(task)   # 规则表是文件：任务在跑时引擎每次判定都重新读盘，这里改了立即生效
        if op == "add":
            entry = r.add_rule(kw.get("action") or "deny", tool=kw.get("tool") or "*", host=kw.get("host") or "",
                               method=kw.get("method") or "", path=kw.get("path") or "",
                               reason=kw.get("reason") or "", ttl_hours=float(kw["ttl_hours"]) if kw.get("ttl_hours") else None)
            return {"ok": True, "rule": entry}
        if op == "remove":
            return {"ok": r.remove_rule(kw.get("id") or "")}
        if op == "toggle":
            return {"ok": r.toggle_rule(kw.get("id") or "")}
        return {"ok": False, "error": f"没有 {op!r} 这个操作"}

    def guard_legacy(self, task_id: str) -> dict | None:
        """门禁升级前跑过的旧任务：返回可沿用的历史写端点数；不是旧任务或没得沿用返回 None。"""
        task = self.get(task_id)
        if task is None:
            return None
        try:
            return legacy_info(self.store.dir_of(task_id), list(task.scope))
        except OSError:
            return None

    def guard_adopt(self, task_id: str) -> dict | None:
        """旧任务迁移：把升级前已执行过、现在口径下仍合规的写端点立成允许规则。任务不存在返回 None。"""
        task = self.get(task_id)
        if task is None:
            return None
        return adopt_history(self._task_guard(task), self.store.dir_of(task_id))

    def stop(self, task_id: str) -> bool:
        r = self.runners.get(task_id)
        if r is not None and r.alive():
            r.stop()
            return True
        task = self.get(task_id)
        if task is not None and task.status == "running":   # 在别的进程里跑：留一个停止标记，那边的循环每轮看一眼
            try:
                (self.store.dir_of(task_id) / "STOP").write_text("stop", encoding="utf-8")
            except OSError:
                return False
            return True
        return False

    def stamp(self) -> str:
        return "|".join(f"{t.id}:{t.updated}:{t.round}:{t.status}:{len(t.findings)}" for t in self.list_tasks())

    @staticmethod
    def task_stamp(task: Task) -> str:
        return f"{task.updated}:{task.round}:{task.status}:{len(task.findings)}:{len(task.facts)}:{len(task.intents)}:{len(task.log)}"


_SEPARATORS = re.compile(r"[,，、;；\s]+")


def _parse_scope(text: str) -> list[str]:
    """授权范围：逗号分隔，中文输入法打出来的全角逗号、顿号、分号和空格也都认。"""
    return [s for s in _SEPARATORS.split(text or "") if s.strip()]


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "trocar/" + __version__
    timeout = 60   # 只发请求头不发请求体的客户端不能把线程挂住

    @property
    def service(self) -> Service:
        return self.server.service  # type: ignore[attr-defined]

    def log_message(self, fmt, *args):   # 默认的日志写 stderr，太吵；只记 5xx
        if args and str(args[1]).startswith("5"):
            super().log_message(fmt, *args)

    # ---- 基础 ----
    def _drain(self) -> None:
        """回响应之前把还没读的请求体读掉。不读的话：这个连接上剩下的字节会被当成下一个请求（浏览器会复用连接），
        关连接时还会把刚发出去的响应冲掉（Windows 上是 RST）。请求体太大就不读了，回完直接关连接。"""
        self._body_read = True
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0:
            if (self.headers.get("Transfer-Encoding") or "").lower() == "chunked":
                self.close_connection = True
            return
        if length > MAX_BODY:
            self.close_connection = True
            return
        try:
            while length > 0:
                chunk = self.rfile.read(min(length, 65536))
                if not chunk:
                    break
                length -= len(chunk)
        except OSError:
            self.close_connection = True

    def _send(self, code: int, body, ctype: str = "text/html; charset=utf-8", extra: dict | None = None) -> None:
        if self.command == "POST" and not getattr(self, "_body_read", False):
            self._drain()
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _redirect(self, location: str) -> None:
        self._send(303, b"", "text/plain; charset=utf-8", {"Location": location})

    def _authed(self) -> bool:
        token = self.service.token
        if not token:
            return True
        auth = self.headers.get("Authorization") or ""
        given = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
        given = given or urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query).get("token", [""])[0]
        return hmac.compare_digest(given.encode("utf-8"), token.encode("utf-8"))

    def _same_origin(self) -> bool:
        """挡跨站表单：浏览器发的 POST 带 Origin / Sec-Fetch-Site，不是从本看板发起的一律拒。curl 这类客户端不带这些头，照常。"""
        site = self.headers.get("Sec-Fetch-Site")
        if site and site not in ("same-origin", "none"):
            return False
        origin = self.headers.get("Origin")
        if origin:
            try:
                if (urllib.parse.urlsplit(origin).netloc or "").lower() != (self.headers.get("Host") or "").lower():
                    return False
            except ValueError:
                return False
        return True

    def _gate(self, post: bool = False) -> bool:
        """Host 校验 + 口令 + 跨站校验。不过就回 403 / 401。"""
        host = (self.headers.get("Host") or "").lower()
        if getattr(self.server, "strict_host", True) and not _LOOPBACK_HOST.match(host):
            self._send(403, "只接受通过本机地址访问。要对外暴露请用 --host 0.0.0.0 并设置口令。", "text/plain; charset=utf-8")
            return False
        if post and not self._same_origin():
            self._send(403, "拒绝跨站提交：只接受从看板页面发起的操作。", "text/plain; charset=utf-8")
            return False
        if self._authed():
            return True
        if not post and urllib.parse.urlsplit(self.path).path == "/health":   # 健康检查不带口令也放行（只回 ok）
            return True
        self._send(401, '<!doctype html><meta charset="utf-8"><body style="background:#0d1117;color:#d7dee8;font:14px system-ui;padding:40px">需要口令：在地址后加 ?token=…</body>')
        return False

    def _error_page(self, code: int, what: str, detail: str) -> None:
        back = "/" + (f"?token={urllib.parse.quote(self.service.token)}" if self.service.token else "")
        self._send(code, f'<!doctype html><meta charset="utf-8"><title>{escape(what)}</title>'
                         f'<body style="background:#0d1117;color:#d7dee8;font:15px system-ui;padding:40px;max-width:760px;line-height:1.6">'
                         f'<h2 style="color:#f0b4b4">{escape(what)}</h2><p>{escape(detail)}</p><p><a style="color:#7aa2f7" href="{back}">返回任务总览</a></p></body>')

    def _read_body(self) -> dict:
        self._body_read = True
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            self.close_connection = True
            raise ValueError("Content-Length 不是数字") from None
        raw = self.rfile.read(min(length, MAX_BODY)) if length > 0 else b""
        if length > MAX_BODY:
            self.close_connection = True   # 多出来的部分不读，这个连接不再复用
        ctype = (self.headers.get("Content-Type") or "").lower()
        if "json" in ctype:
            data = json.loads(raw.decode("utf-8") or "{}")
            return data if isinstance(data, dict) else {}
        form = urllib.parse.parse_qs(raw.decode("utf-8"), keep_blank_values=True)
        return {k: v[0] for k, v in form.items()}

    def _token(self) -> str:
        return self.service.token

    # ---- GET ----
    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        if not self._gate():
            return
        try:
            self._get()
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as e:  # noqa: BLE001
            self._error_page(500, "服务出错", f"{type(e).__name__}: {e}")

    def _get(self):
        svc, path = self.service, urllib.parse.unquote(urllib.parse.urlsplit(self.path).path)
        if path in ("/", "/index.html"):
            return self._send(200, index_html(svc.list_tasks(), live=True, token=self._token(), stamp=svc.stamp(), spec=svc.spec_summary()))
        if path == "/stamp":
            return self._send(200, svc.stamp(), "text/plain; charset=utf-8")
        if path == "/static/dashboard.css":
            return self._send(200, css(), "text/css; charset=utf-8")
        if path == "/health":
            body = {"ok": True} if not self._authed() else {"ok": True, "version": __version__, "tasks": len(svc.list_tasks())}
            return self._send(200, json.dumps(body), "application/json")
        m = _TASK_PATH.match(path)
        if not m:
            return self._send(404, "没有这个页面", "text/plain; charset=utf-8")
        task_id, rest = m.group(1), m.group(2) or ""
        task = svc.get(task_id)
        if task is None:
            return self._send(404, "没有这个任务", "text/plain; charset=utf-8")
        if rest in ("", "/"):
            return self._send(200, task_html(task, live=True, token=self._token(), stamp=Service.task_stamp(task),
                                             guard_log=svc.guard_log(task_id), guard_rules=svc.guard_rules(task_id),
                                             guard_legacy=None if task.status == "running" else svc.guard_legacy(task_id)))
        if rest == "/stamp":
            return self._send(200, Service.task_stamp(task), "text/plain; charset=utf-8")
        if rest == "/board.json":
            return self._send(200, json.dumps(task.to_dict(), ensure_ascii=False, indent=1), "application/json")
        if rest == "/guard-rules.json":
            return self._send(200, json.dumps(svc.guard_rules(task_id), ensure_ascii=False, indent=1), "application/json")
        if rest == "/guard.log":
            entries = svc.guard_log(task_id)
            return self._send(200, "\n".join(json.dumps(e, ensure_ascii=False) for e in entries) or "（还没有门禁记录）", "text/plain; charset=utf-8")
        if rest == "/transcript":
            p = svc.store.dir_of(task_id) / "transcript.jsonl"
            return self._send(200, p.read_text(encoding="utf-8") if p.is_file() else "", "text/plain; charset=utf-8")
        return self._send(404, "没有这个内容", "text/plain; charset=utf-8")

    # ---- POST ----
    def do_POST(self):
        self._body_read = False   # 一个连接上可以连着来好几个请求，每个都要重新算
        if not self._gate(post=True):
            return
        try:
            self._post()
        except LLMError as e:
            self._error_page(503, "模型没配好", f"{e}　修好配置后在任务总览里点「继续跑」。")
        except ValueError as e:
            self._error_page(400, "参数不对", str(e))
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as e:  # noqa: BLE001
            self._error_page(500, "服务出错", f"{type(e).__name__}: {e}")

    def _post(self):
        svc, path = self.service, urllib.parse.unquote(urllib.parse.urlsplit(self.path).path)
        tok = self._token()
        q = f"?token={urllib.parse.quote(tok, safe='')}" if tok else ""
        if path == "/tasks":
            body = self._read_body()
            scope = body.get("scope") or []
            if isinstance(scope, str):
                scope = _parse_scope(scope)
            cn_src = None if "cn_src" not in body else str(body.get("cn_src")).lower() not in ("off", "false", "0", "no")   # 没勾 = 不提交 = 按模式默认
            task = svc.create(body.get("mode") or "", body.get("target") or "", scope, body.get("credentials") or "", int(body.get("max_rounds") or 60), cn_src=cn_src)
            return self._redirect(f"/tasks/{urllib.parse.quote(task.id)}" + q)
        m = _TASK_PATH.match(path)
        if not m:
            return self._send(404, "没有这个接口", "text/plain; charset=utf-8")
        task_id, rest, back = m.group(1), m.group(2) or "", f"/tasks/{urllib.parse.quote(m.group(1))}" + q
        if rest == "/answer":
            body = self._read_body()
            scope = body.get("scope") or []
            if isinstance(scope, str):
                scope = _parse_scope(scope)
            if svc.answer(task_id, body.get("answer") or "", extra_scope=scope,
                          guard_action=body.get("guard_action") or "") is None:
                return self._send(404, "没有这个任务", "text/plain; charset=utf-8")
            return self._redirect(back)
        if rest == "/guard-rules":
            body = self._read_body()
            result = svc.guard_rule_ops(task_id, body.get("op") or "", action=body.get("action") or "", tool=body.get("tool") or "*",
                                        host=body.get("host") or "", method=body.get("method") or "", path=body.get("path") or "",
                                        reason=body.get("reason") or "", ttl_hours=body.get("ttl_hours") or "", id=body.get("id") or "")
            if not result.get("ok"):
                return self._send(400, f"门禁规则操作失败：{result.get('error', '没有这条规则')}", "text/plain; charset=utf-8")
            return self._redirect(back)
        if rest == "/guard-adopt":   # 旧任务迁移：沿用升级前已执行过的写端点（POST 才动，跨站表单过不了上面的门）
            if svc.guard_adopt(task_id) is None:
                return self._send(404, "没有这个任务", "text/plain; charset=utf-8")
            return self._redirect(back)
        if rest == "/mode":   # 切换模式 / 合规档：只能在任务没在跑的时候切；在跑会抛 ValueError → 400
            body = self._read_body()
            if svc.switch_mode(task_id, body.get("mode") or "", cn_src="cn_src" in body) is None:
                return self._send(404, "没有这个任务", "text/plain; charset=utf-8")
            return self._redirect(back)
        if rest == "/stop":
            svc.stop(task_id)
            return self._redirect(back)
        return self._send(404, "没有这个接口", "text/plain; charset=utf-8")


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, service: Service, strict_host: bool = True):
        self.service = service
        self.strict_host = strict_host
        super().__init__(address, Handler)


def make_server(service: Service, host: str = "127.0.0.1", port: int = 8000, allow_exposed: bool = False) -> Server:
    """建好监听但不开始服务（测试用）；返回的 Server 调 serve_forever() 才接请求。

    绑到非回环地址就是对外的：要么带口令，要么调用方明确说这个端口只映射给本机（容器里 -p 127.0.0.1:… 的情形）。
    没带口令时一律校验 Host 必须是本机地址：这是挡 DNS 重绑定的唯一一道，和绑在哪个地址无关。
    """
    loopback = host in ("127.0.0.1", "localhost", "::1")
    if not loopback and not service.token and not allow_exposed:
        raise ValueError(f"绑定 {host} 会对外暴露，必须设置口令（--token 或 TROCAR_TOKEN）；端口只映射给本机时另设 TROCAR_LOCAL_ONLY=1")
    return Server((host, port), service, strict_host=not service.token)
