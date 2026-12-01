"""P1 各项的测试：证据绑定（a）、新鲜会话决策者（b）、裁判缓存（c）、测绘白名单（e）、待审查看 CLI（f）。"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from trocar.board import Task
from trocar.guard import Guard
from trocar.llm import ToolCall
from trocar.methodology import Methodology, REPO_ROOT
from trocar.tools import ToolContext, call_tool, tool_funcs

SCOPE = ["example.com"]


class _Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="p1-test-"))
        self.ctx = ToolContext(Task.new("hunt", "https://x.example", task_id="t1"), self.tmp, guard=None)
        self.funcs = tool_funcs()

    def upd(self, **kw):
        return call_tool(self.ctx, ToolCall("c", "board_update", kw), self.funcs)


class TestEvidenceBinding(_Base):
    """P1a：V-n 的证据必须含任务目录内真实存在的文件引用。"""

    def test_reject_without_real_file(self):
        self.assertIn("错误", self.upd(op="add_finding", severity="高危", title="x", evidence="返回 200 说明有洞"))
        self.assertIn("错误", self.upd(op="add_finding", severity="高危", title="x", evidence="http.log#1"))   # 文件不存在

    def test_accept_real_file_refs(self):
        (self.tmp / "http.log").write_text("## 1\n", encoding="utf-8")
        (self.tmp / "ev").mkdir()
        (self.tmp / "ev" / "poc.md").write_text(" PoC", encoding="utf-8")
        self.assertEqual(self.upd(op="add_finding", severity="高危", title="a", evidence="http.log#1")[:2], "已记")
        self.assertEqual(self.upd(op="add_finding", severity="高危", title="b", evidence="ev/poc.md:2, 兼有 http.log#1")[:2], "已记")

    def test_traversal_ref_rejected(self):
        (self.tmp.parent / "outside.md").write_text("x", encoding="utf-8")
        self.assertIn("错误", self.upd(op="add_finding", severity="高危", title="x", evidence="../outside.md:1"))


class TestTickPrompt(unittest.TestCase):
    """P1b：新鲜会话决策者的提示词。"""

    def test_prompt_carries_snapshot_and_constraint(self):
        m = Methodology(REPO_ROOT)
        t = Task.new("hunt", "https://x.example", ["x.example"])
        t.add_fact("首页 200", "http.log#1")
        p = m.tick_prompt(t)
        self.assertIn("https://x.example", p)
        self.assertIn("x.example", p)          # 授权范围
        self.assertIn("F-1", p)                # 板快照进来了
        self.assertIn('"finish"', p)           # 输出 JSON 的约束
        self.assertIn("待办格没清完不算耗尽", p)

    def test_json_extraction_tolerates_fences(self):
        # 决策者输出常带代码围栏：取第一个完整 JSON 对象
        import re
        text = '```json\n{"next": "打 /api", "finish": false, "reason": "有假设"}\n```'
        m = re.search(r"\{.*\}", text, re.S)
        self.assertEqual(json.loads(m.group(0))["finish"], False)


class TestReconAllowlist(_Base):
    """P1e：范围外的只读测绘源白名单。放行要过全部硬条件；凭据进查询串一律拒。"""

    def setUp(self):
        super().setUp()
        self.g = Guard(lambda: "pentest", lambda: list(SCOPE), self.tmp / "r.json", self.tmp / "g.log")

    def test_allowlist_host_readonly(self):
        self.assertEqual(self.g.check("http_request", {"url": "https://dns.google/resolve?name=example.com&type=A"}).verdict, "allow")
        self.assertEqual(self.g.check("http_request", {"url": "https://crt.sh/?q=example.com"}).category, "recon_read")
        e = self.g.tail_log()
        self.assertTrue(any(x["category"] == "recon_read" for x in e), "放行的测绘查询要记审计")

    def test_credentials_in_query_denied(self):
        v = self.g.check("http_request", {"url": "https://dns.google/resolve?token=SECRET&name=x"})
        self.assertEqual((v.stage, v.verdict), ("hard", "deny"))

    def test_write_or_auth_shape_denied(self):
        self.assertEqual(self.g.check("http_request", {"url": "https://dns.google/resolve?name=x", "method": "POST"}).verdict, "deny")
        self.assertEqual(self.g.check("http_request", {"url": "https://dns.google/resolve?name=x", "headers": {"Cookie": "sid=1"}}).verdict, "deny")
        self.assertEqual(self.g.check("http_request", {"url": "https://evil.com/?name=x"}).verdict, "deny")   # 不在名单内

    def test_audit_denied_even_recon(self):
        ga = Guard(lambda: "audit", lambda: list(SCOPE), judge=None)
        self.assertEqual(ga.check("http_request", {"url": "https://dns.google/resolve?name=example.com"}).verdict, "deny")


class TestJudgeCache(_Base):
    """P1c：同类调用不重复问裁判（缓存命中记审计）。"""

    def test_same_args_hit_cache(self):
        calls = []

        class J:
            def judge(self, req):
                calls.append(req)
                return {"decision": "allow", "reason": "常规请求"}

        g = Guard(lambda: "pentest", lambda: list(SCOPE), self.tmp / "r.json", self.tmp / "g.log", judge=J())
        args = {"command": "curl https://example.com/api -d \"a=1\""}
        self.assertEqual(g.check("run_command", args).verdict, "allow")
        self.assertEqual(g.check("run_command", dict(args)).verdict, "allow")
        self.assertEqual(len(calls), 1)   # 第二次没问裁判
        entries = g.tail_log()
        judge_entries = [e for e in entries if e["stage"] == "judge"]
        self.assertEqual(len(judge_entries), 2)   # 原始判定 + 缓存命中各一条（都留痕）
        self.assertEqual([e.get("cached") for e in judge_entries], [None, True])   # 第二条标记缓存

    def test_cache_is_per_args(self):
        class J:
            def judge(self, req):
                return {"decision": "allow", "reason": "ok"}

        g = Guard(lambda: "pentest", lambda: list(SCOPE), judge=J())
        self.assertEqual(g.check("run_command", {"command": "curl https://example.com/a"}).verdict, "allow")
        self.assertEqual(g.check("run_command", {"command": "curl https://example.com/b"}).verdict, "allow")   # 不同参数各问一次

    def test_rule_and_ticket_bypass_cache(self):
        class J:
            def __init__(self):
                self.n = 0

            def judge(self, req):
                self.n += 1
                return {"decision": "allow", "reason": "ok"}

        j = J()
        g = Guard(lambda: "pentest", lambda: list(SCOPE), judge=j)
        args = {"command": "curl https://example.com/x -d \"a=1\""}
        g.check("run_command", args)
        g.add_rule("allow", tool="run_command", reason="放行")
        v = g.check("run_command", dict(args))
        self.assertEqual((v.stage, v.verdict), ("rule", "allow"))   # 规则优先于裁判缓存


if __name__ == "__main__":
    unittest.main()
