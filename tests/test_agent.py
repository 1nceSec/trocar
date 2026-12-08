"""引擎：循环、暂停 / 回答 / 续跑、各种结束方式、存盘与留痕、不落明文、跨进程任务锁、任务总管。"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path

from helpers import REPO, Target, TempDirCase, wait_until

from trocar.agent import ANSWER, Runner, TaskLock, TaskStore
from trocar.board import Task
from trocar.llm import LLMConfig, LLMError, Response, ScriptedLLM, ToolCall
from trocar.methodology import Methodology
from trocar.web import Service


class ForeverLLM(ScriptedLLM):
    """每轮都调一次工具，永不自己结束：用来试上限和停止。"""

    def chat(self, system, messages, tools):
        time.sleep(0.02)                                  # 别把磁盘刷爆：每轮都要存盘
        self.calls.append({"system": system, "messages": [], "tools": []})
        return Response(tool_calls=[ToolCall("c", "board_view", {})])


class CrashingLLM(ScriptedLLM):
    def __init__(self, exc):
        super().__init__([])
        self.exc = exc

    def chat(self, *a):
        raise self.exc


class EngineCase(TempDirCase):
    def setUp(self):
        super().setUp()
        self.m = Methodology()
        self.store = TaskStore(self.tmp / "sessions")
        self.tg = Target()
        self.tg.__enter__()
        self.addCleanup(self.tg.__exit__, None, None, None)

    def run_task(self, steps, mode="pentest", task_id="t1", **kw):
        task = Task.new(mode, self.tg.base, task_id=task_id, max_rounds=kw.pop("max_rounds", 20))
        llm = ScriptedLLM(steps)
        r = Runner(self.store, self.m, llm, task, **kw)
        self.assertTrue(r.start())
        return r, llm, task

    def read(self, name, task_id="t1"):
        return (self.tmp / "sessions" / task_id / name).read_text(encoding="utf-8")


class LoopTest(EngineCase):
    def test_round_budget_is_visible_to_the_model(self):
        """每轮结果都带轮次余量，剩 2 轮内带收尾提醒：模型看不见预算就不会规划收尾
        （真模型实测把记账全堆到最后一轮，跑满被截断）。"""
        r, llm, task = self.run_task([
            {"calls": [{"name": "board_view", "args": {}}]},
            {"calls": [{"name": "board_view", "args": {}}]},
        ], max_rounds=3)
        self.assertTrue(wait_until(lambda: not r.alive()))
        self.assertEqual(task.round, 3)
        tools_of = lambda call: [m for m in call["messages"] if m["role"] == "tool"]
        self.assertIn("第 1/3 轮", tools_of(llm.calls[1])[-1]["content"])          # 第 1 轮的结果带计数
        self.assertNotIn("最后一轮", tools_of(llm.calls[1])[-1]["content"])
        self.assertIn("第 2/3 轮", tools_of(llm.calls[2])[-1]["content"])          # 还剩 1 轮：带收尾提醒
        self.assertIn("最后一轮", tools_of(llm.calls[2])[-1]["content"])

    def test_wrapup_round_lets_the_model_finish(self):
        """到轮次上限不硬截：给一次不计轮次的收尾轮，模型能把结论说完（真模型实测有发现没结论，跑满被截断）。"""
        r, llm, task = self.run_task([
            {"calls": [{"name": "board_view", "args": {}}]},
            {"calls": [{"name": "board_view", "args": {}}]},
            {"calls": [{"name": "board_view", "args": {}}]},
            {"calls": [{"name": "finish", "args": {"outcome": "done", "summary": "收尾轮给出结论", "next_step": "换个端点"}}]},
        ], max_rounds=3)
        self.assertTrue(wait_until(lambda: not r.alive()))
        self.assertEqual((task.status, task.outcome, task.round), ("finished", "done", 3))
        self.assertEqual(task.summary, "收尾轮给出结论")
        self.assertIn("收尾轮", [m for m in llm.calls[3]["messages"] if m["role"] == "tool"][-1]["content"])
        self.assertEqual([f.text for f in task.facts], [])   # 收尾轮不计轮次：板上没有多余动作

    def test_pause_answer_finish(self):
        base = self.tg.base
        r, llm, task = self.run_task([
            {"text": "先看首页", "calls": [{"name": "http_request", "args": {"url": base + "/"}}]},
            {"calls": [{"name": "board_update", "args": {"op": "add_fact", "text": "首页 200", "evidence": "http.log#1"}},
                       {"name": "http_request", "args": {"url": base + "/", "headers": {"Cookie": "sid=TOPSECRET", "X-Ok": "1"}}},
                       {"name": "ask_user", "args": {"question": "有两个账号吗？"}},
                       {"name": "board_update", "args": {"op": "add_fact", "text": "不该执行", "evidence": "x"}}]},
            {"calls": [{"name": "board_update", "args": {"op": "add_intent", "text": "换 id 越权", "sources": ["F-1"], "state": "active"}},
                       {"name": "finish", "args": {"outcome": "done", "summary": "找到一个越权", "next_step": "换第二个租户"}}]},
        ])
        self.assertTrue(wait_until(lambda: not r.alive()))
        self.assertEqual((task.status, task.question, task.round), ("paused", "有两个账号吗？", 2))
        self.assertTrue(r.resume("有，账号 B"))
        self.assertTrue(wait_until(lambda: not r.alive()))
        self.assertEqual((task.status, task.outcome, task.summary, task.next_step), ("finished", "done", "找到一个越权", "换第二个租户"))
        self.assertEqual([f.text for f in task.facts], ["首页 200"])          # ask_user 之后的调用不执行
        self.assertEqual([(i.text, i.state) for i in task.intents], [("换 id 越权", "active")])
        self.assertEqual(task.question, "")
        self.assertEqual(len(llm.calls), 3)
        tools = [m["content"] for m in llm.calls[-1]["messages"] if m["role"] == "tool"]
        self.assertEqual(tools[1], "已记 F-1。")
        self.assertTrue(all(x.startswith("HTTP 200") for x in (tools[0], tools[2])), tools[2][:80])
        self.assertEqual(tools[3:], ["有，账号 B", "（未执行：任务在 ask_user 处暂停）"])
        sys_prompt = llm.calls[0]["system"]                                 # 提示词：规格 + 授权范围 + 工具清单
        self.assertIn("# modes/pentest.md", sys_prompt)
        self.assertIn(f"授权范围（http_request 只允许这些主机，其余一律拦）：{base.split('://')[1]}", sys_prompt)
        self.assertIn("- 凭据：未提供", sys_prompt)
        self.assertEqual(llm.calls[0]["tools"], ["board_view", "board_update", "http_request", "run_command", "write_file", "read_file", "ask_user", "finish"])
        self.assertEqual([m["content"] for m in llm.calls[0]["messages"]], [self.m.first_prompt(task)])
        lines = [json.loads(x) for x in self.read("transcript.jsonl").splitlines()]   # 留痕
        self.assertEqual([x["round"] for x in lines], [1, 2, 2, 3])
        self.assertEqual({k: lines[2][k] for k in ("question", "answer")}, {"question": "有两个账号吗？", "answer": "有，账号 B"})   # 问答也进了留痕
        self.assertEqual([c["name"] for c in lines[1]["calls"]], ["board_update", "http_request", "ask_user", "board_update"])
        self.assertEqual(lines[1]["calls"][1]["args"]["headers"], {"Cookie": "‹已隐去›", "X-Ok": "1"})
        log = self.read("http.log")
        self.assertEqual(log.count("\n## "), 2)
        self.assertIn("X-Ok: 1", log)
        for blob in (log, self.read("transcript.jsonl"), self.read("task.json")):
            self.assertNotIn("TOPSECRET", blob)
        self.assertEqual(json.loads(self.read("task.json"))["status"], "finished")
        self.assertEqual([e["tool"] for e in task.log], ["http_request", "board_update", "http_request", "board_update"])   # ask_user 之后的那次没执行
        self.assertIsNone(TaskLock.holder(self.tmp / "sessions" / "t1" / "run.lock"))   # 跑完锁就放了

    def test_credentials_only_reach_the_prompt(self):
        r, llm, task = self.run_task([], credentials="Cookie: sid=CREDS-XYZ")
        self.assertTrue(wait_until(lambda: not r.alive()))
        self.assertIn("- 凭据：Cookie: sid=CREDS-XYZ", llm.calls[0]["system"])
        for blob in (self.read("task.json"), self.read("transcript.jsonl"), json.dumps(r.snapshot().to_dict(), ensure_ascii=False)):
            self.assertNotIn("CREDS-XYZ", blob)

    def test_two_idle_turns_end_the_task(self):
        r, llm, task = self.run_task([{"text": "我看可以收工了"}, {"text": "确实没有可打的了"}])
        self.assertTrue(wait_until(lambda: not r.alive()))
        self.assertEqual((task.status, task.outcome, task.round), ("finished", "done", 2))
        self.assertEqual(task.summary, "确实没有可打的了")
        nudge = [m for m in llm.calls[1]["messages"] if m["role"] == "user"][-1]
        self.assertTrue(nudge["content"].startswith("继续。下一步要么调用工具"))

    def test_max_rounds_stops_the_loop(self):
        task = Task.new("pentest", self.tg.base, task_id="t1", max_rounds=3)
        llm = ForeverLLM()
        r = Runner(self.store, self.m, llm, task)
        r.start()
        self.assertTrue(wait_until(lambda: not r.alive()))
        self.assertEqual((task.status, task.outcome, task.round), ("finished", "max_rounds", 3))
        self.assertEqual(len(llm.calls), 4)   # 3 轮 + 1 次不计轮次的收尾：上限会停，但给模型一次把结论说完的机会
        self.assertIn("待办格", task.next_step)
        self.assertEqual(len(self.read("transcript.jsonl").splitlines()), 4)

    def test_stop(self):
        sleep = f'"{sys.executable}" -c "import time; time.sleep(2.5)"'
        r, llm, task = self.run_task([{"calls": [{"name": "run_command", "args": {"command": sleep}}]},
                                      {"calls": [{"name": "run_command", "args": {"command": sleep}}]}])
        self.assertTrue(wait_until(lambda: task.round == 1))
        self.assertEqual(r.snapshot().round, 0)          # 工具在跑的这几秒里，页面读到的是上一个快照
        self.assertTrue(r.alive())
        self.assertFalse(r.start())                      # 同一时刻只有一个线程
        r.stop()
        self.assertTrue(wait_until(lambda: not r.alive(), timeout=10))
        self.assertEqual((task.status, task.outcome, task.round), ("stopped", "stopped", 1))   # 停下之后不再调模型
        self.assertEqual(len(llm.calls), 1)
        self.assertIn("用户手动停止", task.summary)
        self.assertTrue(r.resume())                      # 停了还能接着跑
        self.assertTrue(wait_until(lambda: not r.alive(), timeout=10))
        self.assertEqual((task.status, task.round), ("finished", 3))

    def test_llm_error_marks_task_failed(self):
        task = Task.new("pentest", self.tg.base, task_id="t1")
        r = Runner(self.store, self.m, CrashingLLM(LLMError("模型接口返回 401：bad key")), task)
        r.start()
        self.assertTrue(wait_until(lambda: not r.alive()))
        self.assertEqual((task.status, task.outcome), ("failed", "error"))
        self.assertIn("模型调用失败：模型接口返回 401", task.summary)
        self.assertIn("继续跑", task.next_step)
        self.assertEqual(json.loads(self.read("task.json"))["status"], "failed")
        self.assertFalse((self.tmp / "sessions" / "t1" / "engine-error.log").exists())   # 模型的错不是引擎的错

    def test_engine_bug_is_recorded_not_swallowed(self):
        task = Task.new("pentest", self.tg.base, task_id="t1")
        r = Runner(self.store, self.m, CrashingLLM(RuntimeError("引擎有 bug")), task)
        r.start()
        self.assertTrue(wait_until(lambda: not r.alive()))
        self.assertEqual((task.status, task.outcome), ("failed", "error"))
        self.assertIn("引擎异常：RuntimeError: 引擎有 bug", task.summary)
        err = self.read("engine-error.log")
        self.assertIn("RuntimeError: 引擎有 bug", err)
        self.assertIn("Traceback", err)
        r.llm = ScriptedLLM([])                          # 修好之后从原来的上下文接着跑
        self.assertTrue(r.resume("修好了，继续"))
        self.assertTrue(wait_until(lambda: not r.alive()))
        self.assertEqual(task.status, "finished")
        self.assertEqual(r.llm.calls[0]["messages"][-1]["content"], "用户的补充：修好了，继续 先 board_view 看板，再接着打。")

    def test_finish_outcomes(self):
        for outcome in ("low_roi", "blocked", "done"):
            r, llm, task = self.run_task([{"calls": [{"name": "finish", "args": {"outcome": outcome, "summary": "s", "next_step": "n"}}]}], task_id=f"t-{outcome}")
            self.assertTrue(wait_until(lambda: not r.alive()))
            self.assertEqual((task.status, task.outcome, task.summary, task.next_step), ("finished", outcome, "s", "n"), outcome)

    def test_resume_after_restart_rebuilds_from_board(self):
        r, llm, task = self.run_task([{"calls": [{"name": "board_update", "args": {"op": "add_fact", "text": "首页 200", "evidence": "http.log#1"}}]},
                                      {"calls": [{"name": "ask_user", "args": {"question": "继续吗？"}}]}])
        self.assertTrue(wait_until(lambda: not r.alive()))
        self.assertEqual(task.status, "paused")
        stored = self.store.load("t1")                   # 相当于进程重启：只剩盘上的板，没有对话上下文
        self.assertEqual([f.id for f in stored.facts], ["F-1"])
        llm2 = ScriptedLLM([])
        r2 = Runner(self.store, self.m, llm2, stored)
        self.assertTrue(r2.resume("继续，用账号 B"))
        self.assertTrue(wait_until(lambda: not r2.alive()))
        self.assertEqual(stored.status, "finished")
        first = llm2.calls[0]["messages"][0]["content"]
        self.assertIn("这是续做。先 board_view 看板", first)
        self.assertIn("用户的补充：继续，用账号 B", first)
        self.assertNotIn("F-1 首页 200", first)          # 板不塞进提示词，让模型自己 board_view

    def test_answer_during_pause_tail_is_not_lost(self):
        r, llm, task = self.run_task([{"calls": [{"name": "ask_user", "args": {"question": "继续吗？"}}]}])
        self.assertTrue(wait_until(lambda: not r.alive()))
        self.assertEqual(task.status, "paused")
        tail = threading.Thread(target=time.sleep, args=(0.4,))
        tail.start()
        r._thread = tail                                # 人为制造那个窗口：暂停状态已存，老线程还没退干净
        self.assertTrue(r.resume("继续"))
        self.assertTrue(wait_until(lambda: not r.alive()))
        self.assertEqual(task.status, "finished")        # 没有这个保护的话，回答会丢，任务卡在「进行中」
        self.assertEqual([m for m in llm.calls[-1]["messages"] if m["role"] == "tool"][-1]["content"], "继续")

    def test_reground_note_rides_on_tool_results(self):
        r, llm, task = self.run_task([{"calls": [{"name": "board_view", "args": {}}]}, {"text": "好"}], reground_minutes=0)
        self.assertTrue(wait_until(lambda: not r.alive()))
        msgs = llm.calls[1]["messages"]
        self.assertEqual([m["role"] for m in msgs], ["user", "assistant", "tool"])   # 没有另外插一条 user 消息
        last = msgs[-1]["content"]
        self.assertIn("已连续测试 0 分钟", last)
        self.assertIn("无 PoC ≠ 漏洞", last)

    def test_cheat_sheet_is_re_read_at_the_configured_interval(self):
        r, llm, task = self.run_task([{"calls": [{"name": "board_view", "args": {}}]}, {"text": "好"}], reground_minutes=30)
        self.assertTrue(wait_until(lambda: not r.alive()))
        self.assertNotIn("速查卡", llm.calls[1]["messages"][-1]["content"])


class TaskStoreTest(TempDirCase):
    def test_save_load_list(self):
        store = TaskStore(self.tmp / "s")
        self.assertTrue((self.tmp / "s").is_dir())
        a = Task.new("hunt", "https://a.example", task_id="a", scope=["*.a.example"])
        a.add_fact("甲", "ev")
        b = Task.new("audit", "D:/x", task_id="b")
        b.updated = a.updated + 5
        store.save(a)
        store.save(b)
        self.assertEqual(store.load("a").to_dict(), a.to_dict())
        self.assertEqual([t.id for t in store.list()], ["b", "a"])        # 最近更新的在前
        self.assertFalse((self.tmp / "s" / "a" / "task.json.tmp").exists())
        self.assertTrue((self.tmp / "s" / "a" / "task.json").is_file())
        with self.assertRaises(FileNotFoundError):
            store.load("zzz")

    def test_bad_ids_and_broken_dirs(self):
        store = TaskStore(self.tmp / "s")
        for bad in ("", "../x", "a/b", "a\\b", "..", "x" * 300, "a:b"):
            with self.assertRaises(ValueError):
                store.dir_of(bad)
        self.assertEqual(store.dir_of("hunt-20261127-目标").name, "hunt-20261127-目标")
        junk = self.tmp / "s"
        (junk / "broken").mkdir()
        (junk / "broken" / "task.json").write_text("{not json", encoding="utf-8")
        (junk / "empty").mkdir()
        (junk / "note.txt").write_text("x", encoding="utf-8")
        store.save(Task.new("hunt", "x", task_id="good"))
        self.assertEqual([t.id for t in store.list()], ["good"])          # 坏目录跳过，不拖垮总览

    def test_unique_id(self):
        store = TaskStore(self.tmp / "s")
        store.save(Task.new("hunt", "x", task_id="t"))
        self.assertEqual(store.unique_id("t"), "t-2")
        self.assertEqual(store.unique_id("fresh"), "fresh")

    def test_saving_while_others_read(self):
        """Windows 上替换一个正被读取的文件会失败，替换的瞬间读的人也会扑空。引擎每轮存盘、看板每 2 秒轮询：两边都不许出错。"""
        store = TaskStore(self.tmp / "s")
        task = Task.new("hunt", "https://x.example", task_id="busy")
        stop, errors = time.time() + 1.5, []
        seen = []

        def writer():
            n = 0
            while time.time() < stop:
                task.round = n
                try:
                    store.save(task)
                except OSError as e:
                    errors.append(f"存盘失败：{e!r}")
                    return
                n += 1
            seen.append(n)

        def reader():
            while time.time() < stop:
                try:
                    if store.load("busy").round < 0 or [t.id for t in store.list()] != ["busy"]:
                        errors.append("读到了不对的内容")
                        return
                except (OSError, ValueError) as e:
                    errors.append(f"读取失败：{e!r}")
                    return
                time.sleep(0.001)   # 仍然每秒上千次；不看板 2 秒一次那么稀，但给写方留出替换窗口（机器忙时两个全速读方能连续占住文件直到写方重试耗尽）

        threads = [threading.Thread(target=writer), threading.Thread(target=reader), threading.Thread(target=reader)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])          # 性质：读写同时进行时，写方不失败、读方不读到半截或扑空
        self.assertGreater(seen[0], 2)        # 机器忙时存盘会慢，只验证窗口内确实一直在写（曾经写 20，全量跑时偶发抖动）

    def test_load_waits_out_a_locked_file(self):
        """task.json 被别的线程锁住（杀软扫描的样子）时，load 要等它解锁，
        而不是看 tmp 不在就 3 次快速放弃（2026-12-08 全量跑真踩过：PermissionError 直接把读挂了）。"""
        if os.name != "nt":
            self.skipTest("Windows 特有的共享锁")
        import msvcrt

        def unlock_later():
            time.sleep(0.3)
            try:
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
            except (ValueError, OSError):   # load 已经放弃了、finally 把文件关了：别再吵
                pass
        store = TaskStore(self.tmp / "s")
        task = Task.new("hunt", "https://x.example", task_id="locked")
        task.round = 7
        store.save(task)
        fh = open(self.tmp / "s" / "locked" / "task.json", "r+b")
        msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)   # 锁第一个字节：读方的 read 撞共享冲突
        unlock = threading.Thread(target=unlock_later)
        unlock.start()
        try:
            self.assertEqual(store.load("locked").round, 7)   # 旧实现 ~20ms 就放弃，锁 0.3s 才放
        finally:
            unlock.join(1.5)
            fh.close()


class TaskLockTest(TempDirCase):
    def test_exclusive_and_released(self):
        path = self.tmp / "run.lock"
        self.assertIsNone(TaskLock.holder(path))
        a = TaskLock(path)
        self.assertIsNone(a.acquire())
        self.assertEqual(path.read_text(encoding="utf-8"), str(os.getpid()))
        b = TaskLock(path)
        self.assertEqual(b.acquire(), os.getpid())                       # 同一个进程里的另一个句柄也拿不到
        self.assertEqual(TaskLock.holder(path), os.getpid())
        a.release()
        a.release()                                                     # 重复释放无害
        self.assertIsNone(TaskLock.holder(path))
        self.assertIsNone(b.acquire())
        b.release()
        self.assertIsNone(TaskLock.holder(path))

    def test_held_by_another_process(self):
        path = self.tmp / "s" / "t" / "run.lock"                         # 和下面这个 Runner 用的是同一个任务目录
        code = ("import sys, time, pathlib; sys.path.insert(0, sys.argv[1]); from trocar.agent import TaskLock; "
                "lock = TaskLock(pathlib.Path(sys.argv[2])); print('held' if lock.acquire() is None else 'no', flush=True); "
                "time.sleep(3); lock.release()")
        child = subprocess.Popen([sys.executable, "-c", code, str(REPO), str(path)], stdout=subprocess.PIPE,
                                 env={**os.environ, "PYTHONIOENCODING": "utf-8"})
        try:
            self.assertEqual(child.stdout.readline().strip(), b"held")
            self.assertEqual(TaskLock.holder(path), child.pid)
            r = Runner(TaskStore(self.tmp / "s"), Methodology(), ScriptedLLM([]), Task.new("pentest", "x", task_id="t"))
            self.assertFalse(r.start())                                 # 别的进程占着：不起，也不改任务状态
            self.assertIn(f"PID {child.pid}", r.lock_error)
            self.assertEqual(r.task.status, "running")
            self.assertTrue(wait_until(lambda: child.poll() is not None, timeout=10))
            child.stdout.close()
            self.assertIsNone(TaskLock.holder(path))                    # 进程退出，操作系统放锁
            self.assertTrue(r.start())
            self.assertTrue(wait_until(lambda: not r.alive()))
        finally:
            if child.poll() is None:
                child.kill()


class ServiceTest(TempDirCase):
    def setUp(self):
        super().setUp()
        self.tg = Target()
        self.tg.__enter__()
        self.addCleanup(self.tg.__exit__, None, None, None)
        self.base = self.tg.base

    def test_create_list_get(self):
        svc = Service(llm=ScriptedLLM([{"calls": [{"name": "board_update", "args": {"op": "add_fact", "text": "首页 200", "evidence": "http.log#1"}}]}]), sessions=self.tmp / "s")
        t = svc.create("hunt", self.base)
        self.assertRegex(t.id, r"^hunt-\d{8}-127-0-0-1-\d+$")
        self.assertEqual(t.scope, [self.base.split("://")[1]])
        self.assertTrue(wait_until(lambda: svc.get(t.id).status == "finished"))
        self.assertEqual(svc.get(t.id).facts[0].text, "首页 200")
        self.assertIsNone(svc.get("nope"))
        self.assertIsNone(svc.get("../x"))
        self.assertEqual([x.id for x in svc.list_tasks()], [t.id])
        self.assertIn(f"{t.id}:", svc.stamp())
        t2 = svc.create("hunt", self.base)
        self.assertTrue(t2.id.startswith(t.id + "-"))                    # 同一个目标再建一次：编号不撞
        self.assertTrue(wait_until(lambda: svc.get(t2.id).status == "finished"))
        with self.assertRaises(ValueError):
            svc.create("", "")
        with self.assertRaises(ValueError):
            svc.create("pentest", "x", max_rounds="many")
        picked = svc.create("nope", "源码审计 D:/x", scope=[" 10.0.0.0/24 ", ""], max_rounds=5000)
        self.assertEqual((picked.mode, picked.max_rounds, picked.scope), ("audit", 1000, ["10.0.0.0/24"]))
        last = svc.create("pentest", "https://y.example", max_rounds=0)
        self.assertEqual(last.max_rounds, 60)                            # 0 当作没给
        self.assertIsNone(svc.resume("nope"))
        self.assertEqual({x.id for x in svc.list_tasks()}, {t.id, t2.id, picked.id, last.id})

    def test_model_not_configured_leaves_no_task_behind(self):
        svc = Service(llm_config=LLMConfig(), sessions=self.tmp / "s")
        with self.assertRaises(LLMError):
            svc.create("hunt", self.base)
        self.assertEqual(svc.list_tasks(), [])
        self.assertEqual(svc.runners, {})

    def test_interrupted_task_is_marked_and_can_continue(self):
        svc = Service(llm=ScriptedLLM([{"calls": [{"name": "board_update", "args": {"op": "add_fact", "text": "甲", "evidence": "e"}}]}]), sessions=self.tmp / "s")
        t = svc.create("hunt", self.base)
        self.assertTrue(wait_until(lambda: svc.get(t.id).status == "finished"))
        stored = svc.store.load(t.id)
        stored.status, stored.outcome, stored.summary = "running", "", ""   # 假装引擎跑到一半崩了：存档还写着进行中
        svc.store.save(stored)
        svc2 = Service(llm=ScriptedLLM([]), sessions=self.tmp / "s")     # 重启后的进程
        got = svc2.get(t.id)
        self.assertEqual((got.status, got.outcome), ("stopped", "interrupted"))
        self.assertIn("中断", got.summary)
        self.assertEqual(svc2.store.load(t.id).status, "stopped")        # 存档也改了
        self.assertFalse(svc2.stop(t.id))                                # 没在跑，停不了
        self.assertEqual(svc2.list_tasks()[0].outcome, "interrupted")
        self.assertIsNotNone(svc2.resume(t.id))
        self.assertTrue(wait_until(lambda: not svc2.runners[t.id].alive()))
        self.assertEqual(svc2.get(t.id).status, "finished")
        self.assertEqual(svc2.get(t.id).facts[0].text, "甲")              # 板上的东西还在

    def test_task_running_in_another_process_is_left_alone(self):
        store = TaskStore(self.tmp / "s")
        r = Runner(store, Methodology(), ForeverLLM(), Task.new("pentest", self.base, task_id="elsewhere"))
        r.start()
        svc = Service(llm=ScriptedLLM([]), sessions=self.tmp / "s")      # 看板进程：没有这个任务的线程
        try:
            self.assertTrue(wait_until(lambda: svc.get("elsewhere").status == "running"))
            self.assertEqual(svc.get("elsewhere").outcome, "")           # 没被误判成中断
            self.assertEqual(store.load("elsewhere").status, "running")
            with self.assertRaisesRegex(ValueError, "别的进程里跑"):
                svc.resume("elsewhere", "")
            self.assertEqual(svc.get("elsewhere").status, "running")     # 拒绝之后副本没停在奇怪的状态
            self.assertNotIn("elsewhere", svc.runners)                    # 拒绝之后没留下冻在旧状态的副本
            self.assertTrue(svc.stop("elsewhere"))                       # 看板上的「停止」：留标记，那边的循环看得到
            self.assertTrue((self.tmp / "s" / "elsewhere" / "STOP").is_file())
            self.assertTrue(wait_until(lambda: not r.alive()))
            self.assertEqual((r.task.status, r.task.outcome), ("stopped", "stopped"))
            self.assertFalse((self.tmp / "s" / "elsewhere" / "STOP").exists())
            self.assertTrue(wait_until(lambda: svc.get("elsewhere").status == "stopped"))
        finally:
            r.stop()


if __name__ == "__main__":
    unittest.main()
