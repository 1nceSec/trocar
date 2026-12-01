"""看板页面：四个 mode 的任务页和总览页结构完好、探索图分层且不重叠不越界、转义、状态与表单。"""
from __future__ import annotations

import re
import unittest

from helpers import MODES, STRAY, css_audit, sample_task, unbalanced

from trocar.board import Task
from trocar.render import MAX_ROWS, NW, graph, index_html, layout, task_html

_FOREIGN = re.compile(r'<foreignObject x="(-?\d+)" y="(-?\d+)" width="(\d+)" height="(\d+)"><div xmlns="[^"]+" class="node k-(\w+)')


def boxes(html: str) -> list:
    """图上每个节点的 (x, y, 宽, 高, 类型)。"""
    return [(int(x), int(y), int(w), int(h), kind) for x, y, w, h, kind in _FOREIGN.findall(html)]


def assert_no_overlap(test: unittest.TestCase, nodes: list) -> None:
    for i, a in enumerate(nodes):
        for b in nodes[i + 1:]:
            apart = a[0] + a[2] <= b[0] or b[0] + b[2] <= a[0] or a[1] + a[3] <= b[1] or b[1] + b[3] <= a[1]
            test.assertTrue(apart, f"节点重叠：{a} {b}")


class TaskPageTest(unittest.TestCase):
    def check(self, html: str) -> None:
        self.assertEqual(unbalanced(html), [])
        stray = STRAY.search(html)
        self.assertIsNone(stray, stray and stray.group(0))
        self.assertEqual(css_audit([html]), ([], []))
        self.assertEqual(re.findall(r'(?:src|href)="(https?:[^"]*)"', html), [], "页面要自包含，不引外部资源")
        self.assertIn('http-equiv="Content-Security-Policy"', html)

    def test_every_mode(self):
        for mode in MODES:
            t = sample_task(mode)
            html = task_html(t, live=True, stamp="abc")
            self.check(html)
            self.assertIn(f"<h1>{t.target}</h1>", html)
            self.assertIn(f'<span class="mode m-{mode}">', html)
            self.assertIn("<title>", html)
            for part in ("探索图", '找到什么</span><span class="badge">2</span>', '待打 / 进行中 / 卡住</span><span class="badge">2</span>',
                         "标题甲", "标题乙", "假设一", "现象甲", "决策时间线", "引擎活动", "ev.md:9", "http.log#3"):
                self.assertIn(part, html, (mode, part))
            roadmap = {"pentest": ["覆盖矩阵（接口 × 漏洞类型）", 'class="matrix"', '<span class="note">V-1</span>', "认证/凭证"],
                       "audit": ["审计账本（模块 × 攻击类）", "信任边界（候选只准引用这里的 ID）", "候选 → 证伪", 'class="funnel"',
                                 "入口点（高价值在前）", "已推翻 1", "薄"],
                       "hunt": ["升链表（已证入口 → 上一层）", "面 / 种子", "<code>/api/x</code>", "CSP 严", "升不动"],
                       "redteam": ["Kill Chain", 'class="chain"', "凭据（只记位置，不落值）", "攻击路径", "留下的东西（收尾要清）", "卡住（无凭据）"]}[mode]
            for part in roadmap:
                self.assertIn(part, html, (mode, part))
            self.assertNotIn("这个 mode 没有路线图", html)
            head = {"pentest": "67%", "audit": "50%", "hunt": "100%", "redteam": "横向"}[mode]
            self.assertIn(f'<span class="v">{head}</span>', html)
            self.assertEqual(html.count("<foreignObject"), 10)        # 3 事实 + 4 意图 + 2 发现 + 目标
            self.assertEqual(len(re.findall(r'<path class="edge', html)), 8)
            self.assertEqual(len(re.findall(r'<path class="[^"]*\be-dead\b', html)), 1) # 死路意图的入边画成虚线
            self.assertEqual(len(re.findall(r'<path class="[^"]*\be-goal\b', html)), 2) # 两个发现都指向目标
            for marker in ("m-d", "m-f", "m-g"):
                self.assertIn(f"url(#{marker})", html)
                self.assertIn(f'<marker id="{marker}"', html)
            nodes = boxes(html)
            assert_no_overlap(self, nodes)
            g = layout(t)
            self.assertIn(f'viewBox="0 0 {g["W"]} {g["H"]}"', html)
            self.assertEqual((min(x for x, *_ in nodes), max(x for x, *_ in nodes) + NW), (14, g["W"] - 14))
            self.assertLessEqual(max(y for _, y, _, h, _ in nodes) + 94, g["H"])
            self.assertEqual(len(nodes), 10)
            self.assertEqual(len(g["hidden"]), 4)                    # hidden 计数字典：事实 / 意图 / 发现 / 目标
            self.assertFalse(any(g["hidden"].values()))

    def test_graph_layers_left_to_right(self):
        g = layout(sample_task("pentest"))
        xs = {n["kind"]: n["x"] for n in g["nodes"]}
        self.assertLess(xs["fact"], xs["intent"])
        self.assertLess(xs["intent"], xs["finding"])
        self.assertLess(xs["finding"], xs["goal"])
        self.assertEqual({(e["src"], e["dst"]) for e in g["edges"]},
                         {("F-1", "I-1"), ("F-2", "I-1"), ("F-1", "I-2"), ("F-3", "I-3"), ("F-2", "I-4"), ("I-1", "V-1"), ("V-1", "__goal"), ("V-2", "__goal")})
        self.assertEqual({e["kind"] for e in g["edges"]}, {"derive", "yield", "prove"})
        # 没有来源的意图 / 发现各按默认层放；重复的边只留一条
        t = Task.new("hunt", "x")
        t.add_fact("甲")
        t.add_intent("独立假设")
        t.add_intent("重复来源", ["F-1", "f-1"])
        t.add_finding("高危", "丁", evidence="e")
        g = layout(t)
        xs = {n["id"]: n["x"] for n in g["nodes"]}
        self.assertEqual(xs["I-1"], xs["F-1"] + NW + 72)
        self.assertEqual(xs["V-1"], xs["F-1"] + 2 * (NW + 72))
        self.assertEqual(sum(1 for e in g["edges"] if e["dst"] == "I-2"), 1)
        self.assertEqual([n["x"] for n in g["nodes"] if n["kind"] == "goal"][0], xs["F-1"] + 3 * (NW + 72))
        self.assertEqual(layout(Task.new("hunt", "x"))["W"], 2 * 14 + NW)   # 只有目标一个节点
        html = task_html(t)
        self.assertEqual(html.count("<foreignObject"), 5)
        self.assertEqual(len(re.findall(r'<path class="edge', html)), 2)   # F-1→I-2、V-1→目标；I-1 没有来源
        assert_no_overlap(self, boxes(html))

    def test_overflow_is_capped_and_noted(self):
        t = Task.new("hunt", "https://x.example")
        for i in range(20):
            t.add_fact(f"事实{i}")
        html = task_html(t)
        self.check(html)
        self.assertEqual(html.count('class="node k-fact"'), MAX_ROWS)
        self.assertIn(f"图上每列最多画 {MAX_ROWS} 个节点，另有 {20 - MAX_ROWS} 条事实没画", html)
        self.assertIn('<span class="badge">20</span>', html)          # 完整清单还在页面下方
        self.assertIn("事实19", html)
        self.assertEqual(layout(t)["hidden"]["fact"], 20 - MAX_ROWS)

    def test_empty_states(self):
        for mode in MODES:
            html = task_html(Task.new(mode, "10.0.0.0/24" if mode != "audit" else "D:/src"))
            self.check(html)
            for part in ("还没有事实 / 意图 / 已证", "还没有过了验证门的发现", "还没有事实", "换方向时记一行", "还没有动作", "没有待打的意图"):
                self.assertIn(part, html, (mode, part))
        self.assertNotIn("<svg", graph(Task.new("hunt", "x")))
        self.assertIn("<svg", graph(sample_task("hunt")))
        empty_hunt = task_html(Task.new("hunt", "x"))
        self.assertIn("还没有入口", empty_hunt)
        self.assertIn("还没有格子", task_html(Task.new("pentest", "x")))

    def test_escaping(self):
        t = Task.new("pentest", 'https://x.example/?a=1"><script>alert(1)</script>')
        t.add_fact('<img src=x onerror=alert(1)>', 'a"b')
        t.add_intent("换 id</span><script>x</script>", ["F-1"])
        t.add_finding("高危", "<b>标题</b>", "XSS", "/a?x=<script>", 'http.log#1" onmouseover="x')
        t.set_cell('/x" onmouseover="alert(1)', "注入", '无" onmouseover="alert(1)')
        html = task_html(t)
        self.check(html)
        for raw in ("<img src=x", "<script>alert", "<b>标题", "</span><script>", 'onmouseover="alert', 'onmouseover="x'):
            self.assertNotIn(raw, html, raw)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", html)
        self.assertIn("&lt;b&gt;标题&lt;/b&gt;", html)
        self.assertIn("a&quot;b", html)
        self.assertEqual(re.findall(r"<script", html), [])            # 静态页面里没有任何脚本
        self.assertEqual(html.count("<foreignObject"), 4)

    def test_status_and_forms(self):
        t = Task.new("hunt", "https://x.example", task_id="t1")
        running = task_html(t, live=True, stamp="s1")
        self.check(running)
        self.assertIn('action="/tasks/t1/stop"', running)
        self.assertIn(">停止</button>", running)
        self.assertIn('<span class="stx big st-active">进行中</span>', running)
        self.assertIn('<meta name="trocar-stamp" content="s1">', running)
        self.assertIn("setInterval", running)
        self.assertIn('"/tasks/t1/stamp"', running)
        self.assertNotIn("/answer", running)
        self.assertNotIn("setInterval", task_html(t, live=True))      # 没给状态戳就不轮询（否则永远发现不了变化）
        self.assertNotIn('<meta name="trocar-stamp"', task_html(t, live=True))
        self.assertNotIn("<meta name=\"trocar-stamp\"", task_html(t, stamp="x"))   # 静态页面不需要
        t.status, t.question = "paused", "有两个账号吗？"
        paused = task_html(t, live=True, stamp="s2")
        self.check(paused)
        self.assertIn("等用户回答", paused)
        self.assertIn("有两个账号吗？", paused)
        self.assertIn('action="/tasks/t1/answer"', paused)
        self.assertIn("回答并继续", paused)
        self.assertNotIn("/stop", paused)
        self.assertNotIn("setInterval", paused)                       # 暂停中不轮询
        self.assertIn('<span class="stx big st-pending">等用户回答</span>', paused)
        for status, outcome, chip in [("finished", "done", "已结束 · 完成"), ("finished", "max_rounds", "已结束 · 轮次用尽"),
                                      ("finished", "low_roi", "已结束 · 假设耗尽"), ("finished", "blocked", "已结束 · 受阻"),
                                      ("stopped", "interrupted", "已停止 · 中断"), ("stopped", "stopped", "已停止 · 手动停止")]:
            t.status, t.outcome = status, outcome
            html = task_html(t, live=True, stamp="s")
            self.check(html)
            self.assertIn(f">{chip}</span>", html)
            self.assertIn("任务已结束", html)
            self.assertIn("继续跑", html)
            self.assertIn('action="/tasks/t1/answer"', html)
            self.assertNotIn("/stop", html)
            self.assertNotIn("setInterval", html)
        t.status, t.outcome, t.summary, t.question = "failed", "error", "模型调用失败：模型接口返回 401", ""
        failed = task_html(t)
        self.check(failed)
        self.assertIn("任务出错", failed)
        self.assertIn("模型调用失败：模型接口返回 401", failed)
        self.assertIn("继续跑", failed)
        self.assertIn('<span class="stx big st-found">出错</span>', failed)   # 状态和结局说法一样时不重复成「出错 · 出错」
        t.summary = "<engine-error>"
        self.assertNotIn("<engine-error>", task_html(t))

    def test_token_is_threaded_through(self):
        t = Task.new("hunt", "https://x.example", task_id="t1")
        html = task_html(t, live=True, token='a b"c', stamp="s")
        self.check(html)
        self.assertIn('<input type="hidden" name="token" value="a b&quot;c">', html)
        self.assertIn('"/tasks/t1/stamp?token=a%20b%22c"', html)
        index = index_html([t], live=True, token="k1", stamp="i")
        self.check(index)
        self.assertIn('<a class="task m-hunt" href="/tasks/t1?token=k1">', index)
        self.assertIn('action="/tasks"><input type="hidden" name="token" value="k1">', index)
        self.assertIn('"/stamp?token=k1"', index)
        self.assertIn('href="/tasks/t1"', index_html([t], token=""))
        self.assertEqual(len(boxes(task_html(t))), 0)                   # 板是空的就不画图，只留一句提示


class IndexPageTest(unittest.TestCase):
    def check(self, html: str) -> None:
        self.assertEqual(unbalanced(html), [])
        stray = STRAY.search(html)
        self.assertIsNone(stray, stray and stray.group(0))
        self.assertEqual(css_audit([html]), ([], []))
        self.assertEqual(re.findall(r'(?:src|href)="(https?:[^"]*)"', html), [])

    def test_index(self):
        tasks = [sample_task(m) for m in MODES]
        html = index_html(tasks, live=True, stamp="idx")
        self.check(html)
        self.assertIn("4 个任务", html)
        self.assertIn('<meta name="trocar-stamp" content="idx">', html)
        self.assertIn('"/stamp"', html)
        for part in ('action="/tasks"', 'name="mode"', 'name="target"', 'name="scope"', 'name="credentials"', 'name="max_rounds"',
                     'value="60"', "<option value=\"hunt\">漏洞挖掘（hunt）</option>", "<option value=\"redteam\">红队（redteam）</option>"):
            self.assertIn(part, html, part)
        for t in tasks:
            self.assertIn(f'<a class="task m-{t.mode}" href="/tasks/{t.id}">', html)
            self.assertIn(f"<h3>{t.target}</h3>", html)
        self.assertEqual(html.count("意图待办 <b>2</b>"), 4)
        self.assertIn("发现 <b>2</b>", html)
        self.assertIn("结论：找到东西了", html)                         # 卡片上带结论
        self.assertEqual(html.count('<a class="task '), 4)
        empty = index_html([], live=True, stamp="e")
        self.check(empty)
        self.assertIn("0 个任务", empty)
        self.assertIn("还没有任务", empty)
        self.assertNotIn("<script", index_html(tasks))                # 不开自动刷新就没有脚本

    def test_card_shows_question_when_paused(self):
        t = Task.new("hunt", "https://x.example", task_id="q1")
        t.status, t.question = "paused", "要继续打第二层吗？"
        html = index_html([t])
        self.check(html)
        self.assertIn("要继续打第二层吗？", html)
        self.assertIn("等用户回答", html)
        self.assertIn('<span class="mode m-hunt">漏洞挖掘</span>', html)


if __name__ == "__main__":
    unittest.main()
