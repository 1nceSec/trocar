"""方法论加载：规格文件读得全、模式选得对、提示词里只装当前 mode 的东西、退役的东西不再出现。"""
from __future__ import annotations

import shutil
import unittest

from helpers import REPO, TempDirCase

from trocar.board import MODES, Task
from trocar.methodology import ENGINE_NOTES, Methodology


class MethodologyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = Methodology()

    def test_loads_every_spec_file(self):
        self.assertIn("始终中文", self.m.identity)
        self.assertEqual(set(self.m.modes), set(MODES))
        for mode, text in self.m.modes.items():
            self.assertIn("路线图", text, mode)
        self.assertIn("红线", self.m.rules)
        self.assertNotIn("\ufeff", self.m.identity + self.m.skill)   # BOM 去掉了，不然提示词第一个字是看不见的

    def test_signals_and_pick_mode(self):
        self.assertEqual(self.m.signals[0], (["SRC", "众测", "赏金", "挖洞", "P0/P1"], "hunt"))
        self.assertIn("含 CORS", [w for words, _ in self.m.signals for w in words])   # 带空格的信号是一个词，不拆
        for text, mode in {"SRC 挖洞，要 P0/P1": "hunt", "赏金项目": "hunt", "红队打点": "redteam", "后渗透": "redteam",
                           "渗透测试、全量、含低危": "pentest", "代码审计": "audit", "白盒看源码": "audit",
                           "随便看看": "pentest", "": "pentest", None: "pentest"}.items():
            self.assertEqual(self.m.pick_mode(text), mode, text)

    def test_skill_body_drops_frontmatter(self):
        self.assertTrue(self.m.skill.startswith("---\n"))
        self.assertFalse(self.m.skill_body.startswith("---"))
        self.assertIn("速查卡", self.m.skill_body)

    def test_cheat_sheet_is_only_that_section(self):
        c = self.m.cheat_sheet()
        self.assertTrue(c.startswith("- 无 PoC ≠ 漏洞"))
        self.assertIn("待办格没清完不算假设耗尽", c)
        self.assertNotIn("\n## ", c)

    def test_system_prompt_contents(self):
        t = Task.new("hunt", "https://app.example", ["*.example.com", "10.0.0.0/24"])
        p = self.m.system_prompt(t, credentials="Cookie: sid=abc", extra="补充一句")
        for needle in ("# modes/hunt.md", self.m.modes["hunt"].strip(), "# skills/trocar-core/SKILL.md", self.m.skill_body.strip(),
                       "# rules/boundaries.md", self.m.rules.strip(), ENGINE_NOTES, "add_chain",
                       "授权范围（http_request 只允许这些主机，其余一律拦）：*.example.com、10.0.0.0/24",
                       "- 凭据：Cookie: sid=abc", "- 轮次上限：60", "补充一句"):
            self.assertIn(needle, p)
        self.assertNotIn(self.m.modes["redteam"].strip(), p)   # 别的 mode 的滤镜不装进来
        self.assertIn("- 凭据：未提供", self.m.system_prompt(t))
        self.assertNotIn("补充一句", self.m.system_prompt(t))
        self.assertIn("https://app.example", self.m.first_prompt(t))
        self.assertIn("board_view", self.m.first_prompt(t))

    def test_retired_things_stay_out_of_the_prompt(self):
        p = self.m.system_prompt(Task.new("pentest", "x")) + self.m.cheat_sheet()
        for gone in ("render.mjs", "workflow", "knowledge/", "magpie", "grok", "claude code", "boards/", "packages/weapons"):
            self.assertNotIn(gone, p.lower(), gone)
        for word in ("board_view", "board_update", "ask_user", "finish"):   # 换成了引擎里的说法
            self.assertIn(word, p)

    def test_shell_note_matches_host(self):
        import os
        needle = "cmd.exe" if os.name == "nt" else "bash"
        p = self.m.system_prompt(Task.new("hunt", "x"))
        self.assertIn(needle, p)
        self.assertIn("--data-binary @文件", p)   # 报文先落盘再发的固定指导

    def test_roadmap_guide_per_mode(self):
        g = {m: self.m.roadmap_guide(m) for m in MODES}
        self.assertIn("set_cell", g["pentest"])
        self.assertIn("洞（V-1）", g["pentest"])
        self.assertNotIn("add_row", g["pentest"])
        self.assertIn("薄（动态表名待核）", g["audit"])
        self.assertIn("seeds（面 / 种子 / 身份 / 试过 / 结果 / 下一步）", g["hunt"])
        self.assertIn("creds（类型 / 主体 / 来源资产 / 有效）", g["redteam"])
        self.assertIn("set_stage", g["redteam"])

    def test_example_specs_are_a_routed_skeleton(self):
        """仓库里带的是示例规格：四个 mode 都有路线图和门禁两段，打法是占位；核心技能有速查卡和黑板纪律。"""
        for mode, text in self.m.modes.items():
            self.assertIn("## 路线图", text, mode)
            self.assertIn("## 门禁", text, mode)
            self.assertIn("## 打法（占位示例）", text, mode)
        self.assertIn("## 黑板", self.m.skill)
        self.assertIn("## 终止", self.m.skill)
        self.assertIn("## 打法（占位示例）", self.m.skill)

    def test_hunt_filter_says_writes_are_held(self):
        """hunt 的写请求不交给裁判：滤镜里要告诉模型，常打的端点用「一直允许」立规则。"""
        self.assertIn("一律挂起等人", self.m.modes["hunt"])
        self.assertIn("一直允许", self.m.modes["hunt"])
        self.assertIn("不出网", self.m.modes["audit"])


class MissingSpecTest(TempDirCase):
    def test_missing_files_are_reported_by_name(self):
        with self.assertRaisesRegex(FileNotFoundError, "AGENTS.md"):
            Methodology(self.tmp)
        shutil.copy(REPO / "AGENTS.md", self.tmp / "AGENTS.md")
        with self.assertRaisesRegex(FileNotFoundError, "SKILL.md"):
            Methodology(self.tmp)
        for folder in ("skills", "rules", "modes"):
            shutil.copytree(REPO / folder, self.tmp / folder)
        self.assertEqual(Methodology(self.tmp).modes, Methodology().modes)   # 只靠这四样规格就能加载
        (self.tmp / "modes" / "hunt.md").unlink()
        with self.assertRaisesRegex(FileNotFoundError, r"modes.hunt\.md"):
            Methodology(self.tmp)


if __name__ == "__main__":
    unittest.main()
