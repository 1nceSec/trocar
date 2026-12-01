"""板：编号分配、引用校验、路线图操作、存读、进度。"""
from __future__ import annotations

import unittest

from helpers import TempDirCase, sample_task  # noqa: F401  (tests 以 tests/ 为顶层目录被 discover)

from trocar.board import MODES, Task, make_task_id, scope_from_target


class BoardTest(TempDirCase):
    def test_new_task_defaults(self):
        t = Task.new("pentest", "https://app.example.com:8443/x?y=1")
        self.assertEqual(t.scope, ["app.example.com:8443"])
        self.assertEqual(t.matrix_cols[:3], ["未授权", "越权", "注入"])
        self.assertTrue(t.id.startswith("pentest-"))
        r = Task.new("redteam", "10.0.0.0/24")
        self.assertEqual([s.name for s in r.stages], ["打点", "立足", "横向", "旗标达成", "维持 / 清理"])
        self.assertEqual([s.word for s in r.stages][:2] + [s.word for s in r.stages][-1:], ["进行中", "未开始", "不做"])
        self.assertEqual(Task.new("nope", "x").mode, "pentest")
        self.assertEqual(Task.new("hunt", "x", ["*.example.com"]).scope, ["*.example.com"])
        self.assertEqual(scope_from_target("example.com"), ["example.com"])
        self.assertRegex(make_task_id("hunt", "https://a.b/c d"), r"^hunt-\d{8}-a-b-c-d$")

    def test_ids_are_assigned_and_refs_checked(self):
        t = Task.new("hunt", "https://x.example")
        self.assertEqual(t.add_fact("甲", "ev"), "已记 F-1。")
        self.assertEqual(t.add_fact("乙"), "已记 F-2。")
        self.assertEqual(t.add_intent("一", ["F-1", "f2"]), "已记 I-1（待打）。")      # f2 也认成 F-2
        self.assertTrue(t.add_intent("坏", ["F-9"]).startswith("错误：引用了不存在的编号：F-9"))
        self.assertTrue(t.add_intent("", []).startswith("错误"))
        self.assertTrue(t.add_intent("x", [], "sleeping").startswith("错误：state"))
        self.assertTrue(t.add_finding("高危", "没证据").startswith("错误：没有证据位置"))
        self.assertTrue(t.add_finding("高危", "", evidence="e").startswith("错误：发现的标题"))
        self.assertEqual(t.add_finding("高危", "标题", "IDOR", "/a", "http.log#2", ["I-1"]), "已记 V-1（高危）。")
        self.assertTrue(t.add_finding("高危", "标题", evidence="e", sources=["I-7"]).startswith("错误"))
        self.assertEqual(t.known_ids(), {"F-1", "F-2", "I-1", "V-1"})

    def test_done_intent_links_finding(self):
        t = Task.new("hunt", "https://x.example")
        t.add_fact("甲", "ev")
        t.add_intent("一", ["F-1"])
        t.add_finding("严重", "标题", evidence="e")
        self.assertEqual(t.findings[0].sources, [])
        self.assertEqual(t.set_intent("I-1", "done", "出洞 V-1"), "I-1 已改为「出洞」：出洞 V-1。")
        self.assertEqual(t.findings[0].sources, ["I-1"])
        self.assertTrue(t.set_intent("I-9", "dead").startswith("错误：没有这条意图"))
        self.assertEqual(t.set_intent("i1", "dead", "登录墙").split("：")[0], "I-1 已改为「死路」")
        self.assertEqual(t.intent_counts()["dead"], 1)

    def test_severity(self):
        t = Task.new("pentest", "https://x.example")
        for sev, level in [("严重", "critical"), ("P1", "high"), ("中危", "medium"), ("低危", "low"), ("info", "info"), ("奇怪", "unknown")]:
            t.add_finding(sev, "t", evidence="e")
        self.assertEqual([v.level for v in t.findings], ["critical", "high", "medium", "low", "info", "unknown"])
        self.assertEqual(t.findings[-1].label, "奇怪")

    def test_matrix_ops(self):
        t = Task.new("pentest", "https://x.example")
        self.assertEqual(t.set_cell("/api/x", "XSS", "洞（V-1）"), "已记：/api/x × XSS = 洞（V-1）。")
        self.assertEqual(t.set_cell("/api/x", "xss", "跳").split("= ")[1], "跳。")                 # 列名不分大小写
        self.assertEqual(t.set_cell("/api/x", "认证", "待", "等账号"), "已记：/api/x × 认证/凭证 = 待（等账号）。")   # 模糊匹配到唯一列
        self.assertTrue(t.set_cell("/api/x", "SS", "待").startswith("错误：「SS」匹配到多列（XSS / SSRF），写全名"))
        self.assertTrue(t.set_cell("/api/x", "没有的列", "待").startswith("错误：没有「没有的列」这一列"))
        self.assertTrue(t.set_cell("/api/x", "XSS", "乱写").startswith("错误：「乱写」不是状态词"))
        self.assertTrue(t.set_cell("", "XSS", "待").startswith("错误"))
        self.assertEqual(len(t.matrix_rows), 1)
        t.set_cell("/api/y", "XSS", "无")
        self.assertEqual([r.name for r in t.matrix_rows], ["/api/x", "/api/y"])
        self.assertEqual((t.matrix_rows[0].cells["XSS"].key, t.matrix_rows[0].cells["XSS"].note), ("skip", ""))
        self.assertTrue(Task.new("hunt", "x").set_cell("a", "b", "待").startswith("错误：这个 mode 的路线图不是格子表"))

    def test_chain_stage_row_ops(self):
        h = Task.new("hunt", "https://x.example")
        self.assertEqual(h.add_chain("/a", "现象", "上一层", "已升", evidence="V-1"), "已记：/a（已升）。")
        self.assertTrue(h.add_chain("/a").startswith("错误：/a 已在升链表里"))
        self.assertEqual(h.set_chain("/a", "升不动（CSP 严）"), "已改：/a（升不动）。")
        self.assertEqual(h.chains[0].note, "CSP 严")
        self.assertTrue(h.set_chain("/a", "乱写").startswith("错误：「乱写」不是状态词"))
        self.assertTrue(h.set_chain("/zz").startswith("错误：升链表里没有"))
        self.assertEqual(h.add_row("seeds", "主站 | 有号 | 换 id | 出数 | 清参数"), "已记 面 / 种子：主站 ｜ 有号…。")
        self.assertEqual(h.seeds, [["主站", "有号", "换 id", "出数", "清参数"]])
        self.assertTrue(h.add_row("objectives", ["x"]).startswith("错误：hunt 模式没有「objectives」。可用的表：seeds"))
        r = Task.new("redteam", "https://x.example")
        self.assertEqual(r.set_stage("横向", "卡住（无凭据）", note="见 creds"), "已推进：横向 = 卡住（无凭据）。")
        self.assertTrue(r.set_stage("没有的阶段", "达成").startswith("错误：没有「没有的阶段」这个阶段"))
        self.assertEqual(r.add_row("creds", ["ntlm", "u@a", "WEB01", "有效"]).startswith("已记"), True)
        self.assertTrue(r.add_row("boundaries", ["TB-1"]).startswith("错误"))
        a = Task.new("audit", "D:/src")
        a.set_cell("auth/", "注入", "薄（动态表名待核）")
        self.assertEqual(a.matrix_rows[0].cells["注入"].key, "thin")
        self.assertEqual(a.add_row("entrypoints", "GET /x → A:1"), "已记 入口点（高价值在前）：GET /x → A:1。")
        self.assertEqual(a.add_row("nope", "x").split("。")[0], "错误：audit 模式没有「nope」")
        self.assertTrue(Task.new("pentest", "x").add_row("seeds", "a").startswith("错误：pentest 模式没有"))

    def test_roundtrip_and_progress(self):
        for mode in MODES:
            t = sample_task(mode)
            again = Task.from_dict(t.to_dict())
            self.assertEqual(again.to_dict(), t.to_dict(), mode)
        self.assertEqual(sample_task("pentest").progress()["pct"], 67)     # 已测 8（无 7 + 洞 1）/ 12，跳过的不算
        self.assertEqual(sample_task("audit").progress()["pct"], 50)       # 已审 5 / 10（薄 1 + 未排 4 是待办）
        self.assertEqual(sample_task("hunt").progress()["pct"], 100)       # 1 已升 / 1；升不动的不算待办
        p = sample_task("redteam").progress()
        self.assertEqual((p["value"], p["pct"], p["note"], p["detail"]), ("横向", 50, "资产 1 · 凭据 1", "卡住：无凭据"))
        done = Task.new("redteam", "x")
        for s in done.stages:
            done.set_stage(s.name, "达成")
        self.assertTrue(done.progress()["met"])
        empty = Task.new("pentest", "x").progress()
        self.assertIsNone(empty["pct"])
        self.assertFalse(empty["met"])
        t = Task.new("pentest", "x")
        t.set_cell("/a", "注入", "无")
        self.assertEqual(t.progress()["pct"], 100)
        self.assertTrue(t.progress()["met"])
