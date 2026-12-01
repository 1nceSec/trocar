"""模式切换、合规档、方法论面板：四个模式的切换在数据层、服务层、页面三层都要对得上。"""
from __future__ import annotations

import json
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from helpers import REPO, Target, TempDirCase, css_audit, unbalanced, wait_until

from trocar.board import Task
from trocar.llm import ScriptedLLM
from trocar.render import MODE_HINT, gate_policy, index_html, task_html
from trocar.web import Service, make_server

SCOPE = ["example.com"]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):
        return None


class TestApplyMode(unittest.TestCase):
    def test_switch_keeps_lineage_and_rebuilds_roadmap(self):
        t = Task.new("pentest", "http://example.com", list(SCOPE))
        t.add_fact("首页 200", "http.log#1")
        t.add_intent("试 IDOR", ["F-1"])
        t.set_cell("/api/x", "XSS", "洞（V-1）")
        note = t.apply_mode("hunt", True)
        self.assertIn("pentest → hunt", note)
        self.assertEqual((t.mode, t.cn_src), ("hunt", True))
        self.assertEqual([f.id for f in t.facts], ["F-1"])        # 事实保留
        self.assertEqual([i.id for i in t.intents], ["I-1"])      # 意图保留
        self.assertEqual((t.matrix_cols, t.matrix_rows), ([], []))  # 覆盖矩阵清掉
        self.assertEqual(t.decisions[-1].parts[0], "切换模式 pentest → hunt：路线图重建，事实 / 意图 / 发现保留")

    def test_switch_to_redteam_builds_stages_to_audit_builds_ledger(self):
        t = Task.new("hunt", "http://example.com", list(SCOPE))
        t.add_chain("/a", "现象", "上一层")
        t.apply_mode("redteam")
        self.assertEqual([s.name for s in t.stages][:2], ["打点", "立足"])
        self.assertEqual(t.chains, [])                              # 升链表不带到红队
        t.apply_mode("audit")
        self.assertEqual(t.matrix_cols[0], "RCE 链")
        self.assertEqual(t.stages, [])
        t.apply_mode("hunt")
        self.assertEqual(t.matrix_cols, [])

    def test_tier_only_and_errors(self):
        t = Task.new("hunt", "http://example.com", list(SCOPE))
        self.assertTrue(t.apply_mode("hunt", True).startswith("合规档调整"))
        self.assertTrue(t.cn_src)
        self.assertTrue(t.apply_mode("hunt").startswith("错误：模式没变"))
        self.assertTrue(t.apply_mode("nope").startswith("错误："))
        self.assertEqual(t.mode, "hunt")

    def test_persists(self):
        t = Task.new("hunt", "http://example.com", list(SCOPE), task_id="t1")
        t.cn_src = True
        t2 = Task.from_dict(t.to_dict())
        self.assertTrue(t2.cn_src)


class TestGatePolicyText(unittest.TestCase):
    def test_each_mode_has_its_own_line(self):
        t = Task.new("hunt", "http://example.com", list(SCOPE))
        t.cn_src = True                                                  # 建任务时默认按国内 SRC；这里是直接建的对象
        self.assertIn("一律挂起", gate_policy(t))
        t.cn_src = False
        self.assertIn("进裁判", gate_policy(t))
        self.assertIn("不出网", gate_policy(Task.new("audit", "D:/src")))
        self.assertIn("状态变更请求进裁判", gate_policy(Task.new("redteam", "http://example.com")))
        self.assertIn("状态变更请求进裁判", gate_policy(Task.new("pentest", "http://example.com")))
        self.assertEqual(set(MODE_HINT), {"hunt", "pentest", "redteam", "audit"})


class TestServiceModes(TempDirCase):
    def setUp(self):
        super().setUp()
        self.svc = Service(llm=ScriptedLLM([]), sessions=self.tmp / "s", guard=True)

    def _finish(self, mode, cn_src=None):
        task = self.svc.create(mode, "http://example.com", list(SCOPE), max_rounds=2, cn_src=cn_src)
        wait_until(lambda: not self.svc.runners[task.id].alive())
        return task.id

    def test_cn_src_defaults_by_mode(self):
        self.assertTrue(self.svc.get(self._finish("hunt")).cn_src)       # 挖洞默认国内 SRC
        self.assertFalse(self.svc.get(self._finish("pentest")).cn_src)    # 其它模式默认口径
        self.assertFalse(self.svc.get(self._finish("hunt", cn_src=False)).cn_src)   # 明说了就听明说的
        self.assertTrue(self.svc.get(self._finish("pentest", cn_src=True)).cn_src)

    def test_switch_mode_resets_conversation_and_saves(self):
        tid = self._finish("pentest")
        r = self.svc.runners[tid]
        r.messages = [{"role": "user", "content": "旧对话"}]
        r.task.add_fact("保留我", "http.log#1")
        t = self.svc.switch_mode(tid, "hunt", True)
        self.assertEqual((t.mode, t.cn_src), ("hunt", True))
        self.assertIsNone(r.messages)                                # 旧对话不带到新模式
        self.assertEqual([f.text for f in Task.from_dict(self.svc.store.load(tid).to_dict()).facts], ["保留我"])  # 落盘了
        self.assertEqual(self.svc.store.load(tid).cn_src, True)

    def test_switch_mode_refuses_while_running_and_bad_mode(self):
        task = self.svc.create("pentest", "http://example.com", list(SCOPE), max_rounds=50)
        with self.assertRaisesRegex(ValueError, "正在跑"):
            self.svc.switch_mode(task.id, "hunt")
        self.svc.stop(task.id)
        wait_until(lambda: not self.svc.runners[task.id].alive())
        with self.assertRaisesRegex(ValueError, "模式没变"):
            self.svc.switch_mode(task.id, "pentest")
        self.assertIsNone(self.svc.switch_mode("no-such", "hunt"))

    def test_switch_mode_on_task_not_in_this_process(self):
        """别的进程建的任务（本进程没有它的 Runner）：直接改盘上的存档，不需要配模型。"""
        t = Task.new("hunt", "http://example.com", list(SCOPE), task_id="orphan")
        t.status = "finished"
        self.svc.store.save(t)
        out = self.svc.switch_mode("orphan", "audit")
        self.assertEqual(out.mode, "audit")
        self.assertEqual(self.svc.store.load("orphan").mode, "audit")

    def test_spec_summary(self):
        info = self.svc.spec_summary()
        self.assertEqual(set(info["modes"]), {"hunt", "pentest", "redteam", "audit"})
        self.assertIn("judge", info)
        self.assertIn("skills", info)


class _Web(TempDirCase):
    def setUp(self):
        super().setUp()
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        self.servers = []

    def start(self, service):
        server = make_server(service, "127.0.0.1", 0)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.servers.append(server)
        return f"http://127.0.0.1:{server.server_address[1]}"

    def tearDown(self):
        for s in self.servers:
            s.shutdown()
            s.server_close()
        super().tearDown()

    def call(self, url, method="GET", path="/", data=None, headers=None):
        body = urllib.parse.urlencode(data).encode() if isinstance(data, dict) else data
        req = urllib.request.Request(url + path, data=body if method == "POST" else None, method=method,
                                     headers={"Content-Type": "application/x-www-form-urlencoded", **(headers or {})})
        try:
            with self.opener.open(req, timeout=5) as resp:
                return resp.status, resp.read().decode("utf-8")
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8", "replace")


class TestPagesWithoutModel(_Web):
    """没配模型时，只读的页面和接口都要能用：模拟测试抓到过任务页 500（看门禁日志顺手建了要模型的 Runner）。"""

    def test_task_pages_and_guard_reads_need_no_model(self):
        svc = Service(sessions=self.tmp / "s")          # 没给 llm，也没给 llm_config
        t = Task.new("hunt", "http://example.com", list(SCOPE), task_id="t1")
        t.status, t.cn_src = "finished", True
        svc.store.save(t)
        (svc.store.dir_of("t1") / "http.log").write_text("\n## 1 轮次 1 10:00:00\nPOST http://example.com/a\n\nHTTP 200\n", encoding="utf-8")
        url = self.start(svc)
        st, body = self.call(url, path="/tasks/t1")
        self.assertEqual(st, 200, body[:300])
        self.assertIn("切换模式", body)
        st, body = self.call(url, path="/tasks/t1/guard-rules.json")
        self.assertEqual((st, json.loads(body)), (200, []))
        st, body = self.call(url, path="/tasks/t1/guard.log")
        self.assertEqual(st, 200)
        self.assertEqual(svc.guard_rules("t1"), [])
        self.assertEqual(svc.guard_log("t1"), [])
        self.assertEqual(svc.guard_legacy("t1"), {"adoptable": 1, "commands": 0})   # 旧任务识别也不需要模型
        self.assertTrue(svc.guard_rule_ops("t1", "add", action="allow", tool="http_request", host="example.com")["ok"])
        self.assertEqual(len(svc.guard_rules("t1")), 1)
        self.assertEqual(svc.runners, {})                # 全程没有建 Runner


class TestModePages(_Web):
    def test_task_page_shows_policy_and_switch_form(self):
        svc = Service(llm=ScriptedLLM([]), sessions=self.tmp / "s")
        t = Task.new("hunt", "http://example.com", list(SCOPE), task_id="t1")
        t.status, t.cn_src = "finished", True
        svc.store.save(t)
        html = task_html(svc.get("t1"))
        self.assertIn("合规档</b>国内 SRC 红线档", html)
        self.assertIn("范围内的写请求一律挂起等人", html)
        self.assertIn('action="/tasks/t1/mode"', html)
        self.assertIn('name="cn_src" checked', html)                 # 当前档位勾上
        self.assertIn('<option value="hunt" selected>', html)
        for m in ("pentest", "redteam", "audit"):
            self.assertIn(f'<option value="{m}">', html)
        self.assertEqual(unbalanced(html), [])
        t.status = "running"
        html = task_html(t)
        self.assertNotIn('action="/tasks/t1/mode"', html)            # 在跑的时候不给切
        self.assertNotIn("切换模式", html)

    def test_index_has_hints_checkbox_and_spec_panel(self):
        pages = []
        for spec in (None, {"root": "E:/x", "identity": "AGENTS.md", "rules": "内置", "modes": {"hunt": "modes/hunt.md", "pentest": "内置"},
                            "skills": ["alpha"], "judge": False, "guard": False, "gate_on": False}):
            pages.append(index_html([], spec=spec, token="k"))
        html = pages[1]
        self.assertIn('name="cn_src"', html)
        self.assertIn("国内 SRC 资产（红线档）", html)
        self.assertIn("漏洞挖掘（hunt）", html)
        for hint in MODE_HINT.values():
            self.assertIn(hint, html)
        self.assertIn("方法论", html)
        self.assertIn("alpha", html)
        self.assertIn("未配置", html)
        self.assertIn("modes/hunt.md", html)
        self.assertNotIn("方法论", pages[0])                          # 不传 spec 就不出面板
        for h in pages:
            self.assertEqual(unbalanced(h), [])
        norule, missing = css_audit(pages)
        self.assertEqual((norule, missing), ([], []))

    def test_switch_endpoint_and_csrf(self):
        svc = Service(llm=ScriptedLLM([]), sessions=self.tmp / "s")
        t = Task.new("pentest", "http://example.com", list(SCOPE), task_id="t1")
        t.status = "finished"
        svc.store.save(t)
        url = self.start(svc)
        st, _ = self.call(url, "POST", "/tasks/t1/mode", {"mode": "hunt", "cn_src": "on"}, headers={"Origin": "http://evil.example"})
        self.assertEqual(st, 403)
        self.assertEqual(svc.get("t1").mode, "pentest")
        st, _ = self.call(url, "POST", "/tasks/t1/mode", {"mode": "hunt", "cn_src": "on"})
        self.assertEqual(st, 303)
        self.assertEqual((svc.get("t1").mode, svc.get("t1").cn_src), ("hunt", True))
        st, _ = self.call(url, "POST", "/tasks/t1/mode", {"mode": "hunt"})   # 不勾 = 默认口径
        self.assertEqual((st, svc.get("t1").cn_src), (303, False))
        st, _ = self.call(url, "POST", "/tasks/t1/mode", {"mode": "bogus"})
        self.assertEqual(st, 400)
        st, _ = self.call(url, "POST", "/tasks/no-such/mode", {"mode": "hunt"})
        self.assertEqual(st, 404)
        st, body = self.call(url, path="/tasks/t1")
        self.assertIn("默认口径", body)

    def test_create_reads_checkbox(self):
        svc = Service(llm=ScriptedLLM([]), sessions=self.tmp / "s")
        url = self.start(svc)
        st, _ = self.call(url, "POST", "/tasks", {"mode": "hunt", "target": "http://example.com"})            # 没勾 → 按模式默认（hunt = 国内 SRC）
        tid = svc.list_tasks()[0].id
        wait_until(lambda: not svc.runners[tid].alive())
        self.assertTrue(svc.get(tid).cn_src)
        st, _ = self.call(url, "POST", "/tasks", {"mode": "hunt", "target": "http://example.com", "cn_src": ""})   # 勾上了但值为空也算勾
        tid2 = [t.id for t in svc.list_tasks() if t.id != tid][0]
        wait_until(lambda: not svc.runners[tid2].alive())
        self.assertTrue(svc.get(tid2).cn_src)
        st, _ = self.call(url, "POST", "/tasks", {"mode": "pentest", "target": "http://example.com"})           # pentest 没勾 → 默认口径
        tid3 = [t.id for t in svc.list_tasks() if t.id not in (tid, tid2)][0]
        wait_until(lambda: not svc.runners[tid3].alive())
        self.assertFalse(svc.get(tid3).cn_src)


if __name__ == "__main__":
    unittest.main()
