"""引擎：驱动「调模型 → 执行工具 → 回写板」的循环，并把任务存盘。循环在代码里，不靠模型自觉。

一个任务一个目录：task.json（板）、transcript.jsonl（每轮的模型输出与工具结果）、files/、http.log。
板只有引擎线程写；页面读的是每次存盘时生成的只读快照。
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
import traceback
from pathlib import Path

from .board import Task
from .guard import Guard, redacted_args
from .llm import LLM, LLMError
from .tools import FinishLoop, GuardAsk, PauseLoop, ToolContext, call_tool, tool_funcs, tool_specs

_ID_RE = re.compile(r"[\w\u4e00-\u9fff][\w\u4e00-\u9fff.-]*")
_SENSITIVE_KEY = re.compile(r"cookie|authorization|token|secret|api-?key|session|password|credential", re.I)
ANSWER = object()   # 暂停时 ask_user 那一格的占位：等用户的回答
GUARD_HOLD = object()   # 门禁待审那一格的占位：批准后引擎重放这次调用，结果填进这里


_REPLACE_TRIES = 40   # Windows 上，正被别人打开的文件替换不了，替换的瞬间读的人也会扑空；两边都等一下再试


class TaskStore:
    def __init__(self, root):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def dir_of(self, task_id: str) -> Path:
        if not _ID_RE.fullmatch(task_id or "") or len(task_id) > 120:
            raise ValueError(f"非法的任务 id：{task_id!r}")
        return self.root / task_id

    def save(self, task: Task) -> None:
        d = self.dir_of(task.id)
        d.mkdir(parents=True, exist_ok=True)
        tmp = d / "task.json.tmp"
        with self._lock:   # 先写临时文件再替换，读到的一半不会是半截
            tmp.write_text(json.dumps(task.to_dict(), ensure_ascii=False, indent=1), encoding="utf-8")
            for attempt in range(_REPLACE_TRIES):
                try:
                    os.replace(tmp, d / "task.json")
                    return
                except PermissionError:   # 看板正开着这个文件读：它只读一眼，等它松手
                    if attempt == _REPLACE_TRIES - 1:
                        tmp.unlink(missing_ok=True)
                        raise
                    time.sleep(0.05)

    def load(self, task_id: str) -> Task:
        d = self.dir_of(task_id)
        path = d / "task.json"
        last: OSError | None = None
        for attempt in range(_REPLACE_TRIES):
            try:
                return Task.from_dict(json.loads(path.read_text(encoding="utf-8")))
            except FileNotFoundError:
                # Windows 上替换的瞬间，读的人会扑空：目标被短暂移走，此时 tmp 可能已不在了。
                # 「tmp 在」= 明确在替换，多等；「tmp 不在」也可能只是恰好撞进替换瞬间，给短宽限；
                # 连续几次都不是替换才认定真读不了——确实不存在的任务不该被拖慢。
                if attempt >= 2 and not (d / "task.json.tmp").is_file():
                    raise
                time.sleep(0.02)
            except OSError as e:
                # 文件在但读不了（PermissionError 等）：被杀软扫描或替换锁住了。
                # 2026-12-08 全量压测真踩过：3 次快速重试全撞进锁窗口，tmp 又恰好不在，
                # 真任务被当成不存在把读挂了。文件在 = 任务在，给满重试预算等它松手。
                last = e
                time.sleep(0.01)
        raise last if last is not None else FileNotFoundError(f"任务 {task_id!r} 的存档一直读不到")

    def ids(self) -> list[str]:
        """任务目录名。只看目录，不读文件：正在跑的任务用内存里的快照，不必碰它的存档。"""
        return [d.name for d in self.root.iterdir() if d.is_dir() and ((d / "task.json").is_file() or (d / "task.json.tmp").is_file())]

    def list(self) -> list[Task]:
        out = []
        for task_id in self.ids():
            try:
                out.append(self.load(task_id))
            except (ValueError, OSError, KeyError, TypeError):
                continue   # 坏了的任务目录跳过，不拖垮总览
        out.sort(key=lambda t: t.updated, reverse=True)
        return out

    def unique_id(self, base: str) -> str:
        task_id, n = base, 2
        while (self.root / task_id).exists():
            task_id, n = f"{base}-{n}", n + 1
        return task_id


def _redact(value):
    """敏感字段（Cookie、密钥这类）的值不进记录。"""
    if isinstance(value, dict):
        return {k: ("‹已隐去›" if _SENSITIVE_KEY.search(str(k)) else _redact(v)) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact(x) for x in value]
    return value


def _brief(out: str) -> str:
    return (out or "").strip().splitlines()[0][:140] if (out or "").strip() else ""


class TaskLock:
    """跨进程的任务锁：谁锁住 <任务目录>/run.lock，谁才能跑这个任务。

    看板（serve）和命令行 run 常常同时开着、共用一个任务目录。有这把锁，一个任务同一时刻只有一个引擎在写板；
    进程崩了锁由操作系统释放，所以不会留下打不开的死锁。
    """
    LOCK_AT = 4096   # 锁这一字节（在文件末尾之外也行）；PID 写在开头，没被锁住，别的进程读得到

    def __init__(self, path: Path):
        self.path, self._fh = path, None

    def acquire(self) -> int | None:
        """锁得住返回 None；被别的进程占着，返回那个进程的 PID（读不到给 -1）。"""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fh = open(self.path, "a+", encoding="utf-8")
        try:
            if os.name == "nt":
                import msvcrt
                fh.seek(self.LOCK_AT)
                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            try:
                fh.seek(0)
                other = fh.read().strip()
            except OSError:
                other = ""
            fh.close()
            return int(other) if other.isdigit() else -1
        fh.seek(0)
        fh.truncate()
        fh.write(str(os.getpid()))
        fh.flush()
        self._fh = fh
        return None

    def release(self) -> None:
        if self._fh is None:
            return
        try:
            if os.name == "nt":
                import msvcrt
                self._fh.seek(self.LOCK_AT)
                msvcrt.locking(self._fh.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(self._fh, fcntl.LOCK_UN)
        except OSError:
            pass
        finally:
            self._fh.close()
            self._fh = None

    @classmethod
    def holder(cls, path: Path) -> int | None:
        """这个任务现在有没有进程在跑：没有返回 None，有就返回那个进程的 PID。"""
        probe = cls(path)
        pid = probe.acquire()
        probe.release()
        return pid


class Runner:
    """一个任务的循环。同一时刻只跑一个线程；板由它独占写，别人只读快照。"""

    def __init__(self, store: TaskStore, methodology, llm: LLM, task: Task, credentials: str = "", http_proxy: str | None = None,
                 command_timeout_max: int = 300, reground_minutes: int = 30, guard: Guard | None = None):
        self.store, self.methodology, self.llm, self.task = store, methodology, llm, task
        self.credentials = credentials or ""      # 只进提示词，不落盘
        self.http_proxy = http_proxy
        self.command_timeout_max = command_timeout_max
        self.reground_minutes = reground_minutes
        self.lock = threading.RLock()
        self.messages: list | None = None
        self._pending: list | None = None
        self._guard_pending = None        # 门禁待审的原始调用（内存；重启后待审卡只能拒绝）
        self._guard = guard               # 显式注入的门禁；None = 不挂门禁（工具层检查照旧）
        self._ctx: ToolContext | None = None
        self._snapshot: Task | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._file_lock = TaskLock(self.task_dir / "run.lock")
        self.lock_error = ""        # 起不来时的原因（任务在别的进程里跑）

    @property
    def guard(self) -> Guard:
        """任务的门禁。规则表和 guard.log 都在任务目录里，跨进程共用。
        没挂门禁的 Runner（面板只是来看看规则、旧任务迁移）：给一个独立的门禁对象，不改变引擎自己的行为——
        在这里把 _guard 补上会让「看一眼规则」变成「给任务挂上门禁」。"""
        if self._guard is not None:
            return self._guard
        return Guard(lambda: self.task.mode, lambda: self.task.scope,
                     self.task_dir / "guard-rules.json", self.task_dir / "guard.log", task_dir=self.task_dir,
                     cn_src_getter=lambda: bool(self.task.cn_src))

    @property
    def task_dir(self) -> Path:
        return self.store.dir_of(self.task.id)

    def alive(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def snapshot(self) -> Task:
        """页面用的只读副本。没跑起来之前就是任务本身。"""
        with self.lock:
            return self._snapshot if self._snapshot is not None else self.task

    def _save(self) -> None:
        with self.lock:
            self.store.save(self.task)
            self._snapshot = Task.from_dict(self.task.to_dict())   # 引擎线程在自己的空当里生成快照，不和页面的读打架

    def start(self) -> bool:
        with self.lock:
            if self.alive():
                return False
            holder = self._file_lock.acquire()
            if holder is not None:
                self.lock_error = f"这个任务正在别的进程里跑（PID {holder}）。等它结束，或先在那边停掉。"
                return False
            self.lock_error = ""
            if not (self.task_dir / "task.json").exists():   # 新任务先落一次盘再起线程：建完就能在总览里看到，此刻崩了也有存档
                self._save()
            self._stop.clear()
            self._thread = threading.Thread(target=self._run, name=f"trocar-{self.task.id}", daemon=True)
            self._thread.start()
            return True

    def stop(self) -> None:
        self._stop.set()

    def resume(self, answer: str = "", extra_scope: list[str] | None = None, guard_action: str = "") -> bool:
        """续跑。门禁待审：批准（approve_once / approve_always=先生成规则）/ 拒绝（空或 deny）。
        ask_user 暂停：回答填进那一格。已结束的任务：从板上接着打。进程重启过：板是真值，从头起（重启失效的待审卡按拒绝收场）。
        extra_scope：用户在回答里授予的新范围（比如 ask_user 请求扩范围、回答同意时）。"""
        with self.lock:
            if extra_scope:
                scope = list(self.task.scope)
                scope += [s for s in extra_scope if s and s.strip() and s.strip() not in scope]
                self.task.scope = scope
                self.task.touch()
                answer = (answer or "").strip() + f"\n（授权范围已更新为：{'、'.join(self.task.scope)}）"
            if self.task.summary == "引擎重启，任务中断。":   # 中断占位已被续跑取代：别让它混进最终结论
                self.task.summary = ""
            was_paused = self._pending is not None or self.task.status == "paused"
            before = (self.task.status, self.task.question)
            handled = False
            if self._guard_pending is not None and self._pending is not None:
                call, approved = self._guard_pending, guard_action.startswith("approve")
                if approved:
                    filtered = {k: v for k, v in (call.args or {}).items() if v is not None}   # 与 call_tool 同一过滤口径，票据键才对得上
                    rule = self.guard.rule_from_call(call.name, filtered) if guard_action == "approve_always" else None
                    if rule is None:   # 一次批准，或「一直允许」但命令没有稳定特征立不了规则：都靠票据保证重放能过
                        self.guard.grant_once(call.name, filtered)
                    try:
                        ctx = self._ctx or ToolContext(self.task, self.task_dir, command_timeout_max=self.command_timeout_max,
                                                       proxy=self.http_proxy, guard=self.guard)
                        out = str(call_tool(ctx, call, tool_funcs()))
                        if guard_action == "approve_always":
                            out += ("（已生成任务规则：同目标的这类调用之后不再询问。）" if rule is not None
                                    else "（这类调用没有稳定特征，不能生成规则；本次已按一次批准执行。）")
                    except Exception as e:  # noqa: BLE001 — 批准重放的调用自己出错，也按工具结果回给模型
                        out = f"错误：{call.name} 执行出错：{type(e).__name__}: {e}"
                else:
                    out = ("门禁待审的调用被用户拒绝。" + (f"理由：{answer.strip()}" if answer.strip() else "换合规的做法，或用 ask_user 说明为什么必须这么做。"))
                results = [(c, out if text is GUARD_HOLD else text) for c, text in self._pending]
                self._pending = None
                self._guard_pending = None
                self.task.guard_pending = None
                self.llm.append_tool_results(self.messages, results)
                self._write(self.task_dir / "transcript.jsonl", {"round": self.task.round, "ts": int(time.time()),
                                                                 "guard": "approved" if approved else "denied",
                                                                 "tool": call.name, "answer": (answer or "")[:500]})
                handled = True
            elif self.task.guard_pending is not None:   # 重启过，原始调用丢了：按拒绝收场，落回「从板重新起」
                self.task.guard_pending = None
                answer = (answer or "").strip() + "（待审的调用因引擎重启失效，已按拒绝处理。）"
                self._write(self.task_dir / "transcript.jsonl", {"ts": int(time.time()), "guard": "expired"})
            if not handled and self._pending is not None:
                results = [(call, answer if text is ANSWER else text) for call, text in self._pending]
                self._pending = None
                self.llm.append_tool_results(self.messages, results)
                self._write(self.task_dir / "transcript.jsonl", {"round": self.task.round, "ts": int(time.time()),
                                                                 "question": before[1], "answer": answer})   # 问答进留痕：以后看得出引擎为什么接着这么打
            elif not handled and self.messages is None:
                self.messages = self.llm.initial_messages(self.methodology.first_prompt(self.task)
                                                          + "\n\n这是续做。先 board_view 看板，再接着打。" + (f"\n\n用户的补充：{answer}" if answer else ""))
                self._write(self.task_dir / "transcript.jsonl", {"ts": int(time.time()), "resumed": "从板上重新起", "answer": answer})
            elif not handled:
                self.llm.append_user(self.messages, (f"用户的补充：{answer}" if answer else "用户要求继续跑。") + " 先 board_view 看板，再接着打。")
                self._write(self.task_dir / "transcript.jsonl", {"round": self.task.round, "ts": int(time.time()), "resumed": "继续跑", "answer": answer})
            self.task.question = ""
            self.task.status = "running"
        old = self._thread
        if was_paused and old is not None and old.is_alive():
            old.join(timeout=5)   # 刚暂停、老线程还在收尾（写 transcript）：等它退出再起，否则这次回答会丢
        if self.start():
            return True
        if self.lock_error:   # 别的进程占着这个任务：这里的副本退回原状，页面别停在「进行中」
            with self.lock:
                self.task.status, self.task.question = before
        return False

    def _run(self):
        try:
            self.loop()
        except Exception as e:  # noqa: BLE001 — 引擎自己的 bug 不能让线程悄悄死掉
            with self.lock:
                self.task.status, self.task.outcome = "failed", "error"
                self.task.summary = f"引擎异常：{type(e).__name__}: {e}"
                try:
                    (self.task_dir / "engine-error.log").write_text(traceback.format_exc(), encoding="utf-8")
                except OSError:
                    pass
                self._save()
        finally:
            self._file_lock.release()

    def loop(self):
        task, llm = self.task, self.llm
        system = self.methodology.system_prompt(task, self.credentials)
        specs, funcs = tool_specs(), tool_funcs()
        stop_file = self.task_dir / "STOP"   # 看板对别的进程里的任务点「停止」：留这个标记，循环每轮看一眼
        with self.lock:
            if self.messages is None:
                self.messages = llm.initial_messages(self.methodology.first_prompt(task))
            task.status, task.question = "running", ""
            task.touch()
            stop_file.unlink(missing_ok=True)   # 上一次没来得及处理的停止请求不算数
        self._save()
        ctx = ToolContext(task, self.task_dir, command_timeout_max=self.command_timeout_max, proxy=self.http_proxy, guard=self._guard)
        self._ctx = ctx   # 门禁待审的恢复要重放调用：留着这份上下文
        transcript = self.task_dir / "transcript.jsonl"
        idle, last_ground = 0, time.time()
        self._wrapping = False   # 收尾轮标志：到轮次上限后给一次不计轮次的收尾（只在一次收尾内生效）

        while True:
            if self._stop.is_set() or stop_file.exists():
                stop_file.unlink(missing_ok=True)
                task.finish("stopped", task.summary or "用户手动停止。", task.next_step)
                self._save()
                return
            if task.round >= task.max_rounds:
                if self._wrapping:   # 收尾轮也没说完：按上限收工
                    task.finish("max_rounds", task.summary or f"跑满 {task.max_rounds} 轮，按上限停止。", task.next_step or "看板上的待办格，决定要不要续跑。")
                    self._save()
                    return
                self._wrapping = True   # 第一次到顶不硬截：给一轮不计轮次的收尾，让模型把结论说完（真模型实测有发现没结论，跑满被截断）
            else:
                task.round += 1
            ground = ""
            if time.time() - last_ground >= self.reground_minutes * 60:   # 连续测试满了设定的时间：停一拍，重读速查卡
                last_ground = time.time()
                ground = (f"\n\n【系统提示：已连续测试 {self.reground_minutes} 分钟。停一拍：重读下面的速查卡，先 board_view 把板更新到现状，再决定下一步。】\n\n"
                          + self.methodology.cheat_sheet())
            elif task.round % 8 == 0:   # 连续多轮只跑工具不写板：提醒把事实落板（板是真值，落盘才有留痕）
                last_board = max((e.get("round", 0) for e in task.log if e.get("tool") == "board_update"), default=0)
                if task.round - last_board >= 8:
                    ground = "\n\n【系统提示：连续多轮没有更新黑板。把已确认的事实 add_fact、当前假设 add_intent（用引擎返回的编号），再继续打。】"
            try:
                resp = llm.chat(system, self.messages, specs)
            except LLMError as e:
                task.status, task.outcome = "failed", "error"
                task.summary, task.next_step = f"模型调用失败：{e}", "修好模型配置后点「继续跑」，或新建任务。"
                self._save()
                return
            llm.append_assistant(self.messages, resp)
            record = {"round": task.round, "ts": int(time.time()), "text": resp.text[:2000],
                      "calls": [{"name": c.name, "args": _redact(c.args)} for c in resp.tool_calls], "results": []}
            results: list = []
            try:
                for call in resp.tool_calls:   # 工具在这里执行（最长几分钟），不占锁：页面照常读上一个快照
                    out = call_tool(ctx, call, funcs)
                    results.append((call, out))
                    record["results"].append(out[:4000])
                    task.log.append({"round": task.round, "ts": int(time.time()), "tool": call.name, "brief": _brief(out)})
                    task.log = task.log[-200:]
            except FinishLoop as e:
                task.finish(e.outcome, e.summary, e.next_step)
                self._save()
                self._write(transcript, record)
                return
            except PauseLoop as e:
                pausing = resp.tool_calls[len(results)]
                rest = resp.tool_calls[len(results) + 1:]
                self._pending = results + [(pausing, ANSWER)] + [(c, "（未执行：任务在 ask_user 处暂停）") for c in rest]
                task.status, task.question = "paused", e.question
                task.touch()
                self._save()
                self._write(transcript, record)
                return
            except GuardAsk as e:
                pausing = resp.tool_calls[len(results)]
                rest = resp.tool_calls[len(results) + 1:]
                self._guard_pending = pausing
                self._pending = results + [(pausing, GUARD_HOLD)] + [(c, "（未执行：门禁待审，任务暂停）") for c in rest]
                v = e.verdict
                task.guard_pending = {"tool": pausing.name, "summary": v.summary, "category": v.category, "stage": v.stage,
                                      "reason": v.reason, "mode": task.mode, "args": redacted_args(pausing.name, pausing.args or {}),
                                      "ts": int(time.time())}
                task.status, task.question = "paused", e.question
                task.touch()
                self._save()
                self._write(transcript, record)
                return

            if not resp.tool_calls:
                idle += 1
                self._write(transcript, record)
                if idle >= 2:   # 连续两轮只说话不调工具：当作说完收工
                    task.finish("done", task.summary or resp.text[:800] or "模型没有再调用工具。", task.next_step)
                    self._save()
                    return
                llm.append_user(self.messages, "继续。下一步要么调用工具，要么调用 finish 结束任务。" + ground)
                self._save()
                continue
            idle = 0
            if ground:   # 速查卡跟着工具结果一起回给模型：不另外插一条 user 消息，严格的兼容接口也收
                results[0] = (results[0][0], results[0][1] + ground)
            # 轮次余量每轮可见：模型看不见预算就不会规划收尾（真模型实测把记账全堆到最后一轮，跑满被截断）
            left = task.max_rounds - task.round
            tail = f"\n\n（第 {task.round}/{task.max_rounds} 轮"
            if left == 2:
                tail += "，快到上限：开始把已确认的事实落板、准备结论"
            elif left == 1:
                tail += "，下一轮是最后一轮：这轮别再开新探测线了，把事实落板，下轮直接 finish"
            elif left <= 0:
                tail += "，已到上限：这是收尾轮——别再开新探测，把事实落板并调用 finish 给出结论和下一步"
            tail += "）"
            results[-1] = (results[-1][0], results[-1][1] + tail)
            llm.append_tool_results(self.messages, results)
            self._write(transcript, record)
            self._save()

    def _write(self, path: Path, record: dict) -> None:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        except OSError:
            pass
