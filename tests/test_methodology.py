"""方法论加载：内置提示词开箱能跑；规格文件是可选的叠加——文件读得全、模式选得对、提示词里只装当前 mode 的东西。"""
from __future__ import annotations

import unittest

from helpers import REPO, TempDirCase

from trocar.board import MODES, Task
from trocar.methodology import DEFAULT_CORE, DEFAULT_IDENTITY, DEFAULT_MODES, DEFAULT_RULES, DEFAULT_SIGNALS, ENGINE_NOTES, Methodology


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

    def test_builtin_core_is_loaded(self):
        """仓库不带任何 skill：用的是引擎内置的核心纪律，没有 frontmatter，速查卡在里面。"""
        self.assertEqual(self.m.skill, DEFAULT_CORE)
        self.assertIn("速查卡", self.m.skill_body)
        self.assertFalse(self.m.skill.startswith("---"))

    def test_cheat_sheet_is_only_that_section(self):
        c = self.m.cheat_sheet()
        self.assertTrue(c.startswith("- 无 PoC ≠ 漏洞"))
        self.assertIn("待办格没清完不算假设耗尽", c)
        self.assertNotIn("\n## ", c)

    def test_system_prompt_contents(self):
        t = Task.new("hunt", "https://app.example", ["*.example.com", "10.0.0.0/24"])
        p = self.m.system_prompt(t, credentials="Cookie: sid=abc", extra="补充一句")
        for needle in ("# modes/hunt.md", self.m.modes["hunt"].strip(), self.m.skill_body.strip(),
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

    def test_repo_ships_no_methodology(self):
        """仓库只给框架和门禁：根目录不放规格文件，skills/ 里不放 SKILL.md（只有一份说明）。谁往里加了方法论，这条就红。"""
        for rel in ("AGENTS.md", "modes", "rules"):
            self.assertFalse((REPO / rel).exists(), f"仓库里不该有 {rel}，方法论由用户自己放")
        skills = REPO / "skills"
        self.assertTrue((skills / "README.md").is_file())
        self.assertEqual([p.name for p in skills.iterdir()], ["README.md"])


class OptionalSpecTest(TempDirCase):
    """引擎自带内置提示词；AGENTS.md / modes / rules / skills 都是可选的叠加，给了就替换内置的。"""

    def test_empty_dir_runs_on_builtin_specs(self):
        m = Methodology(self.tmp)
        self.assertEqual(m.identity, DEFAULT_IDENTITY)
        self.assertEqual(m.rules, DEFAULT_RULES)
        self.assertEqual(m.modes, {mode: DEFAULT_MODES[mode] for mode in MODES})
        self.assertEqual(m.skills, [])
        self.assertEqual(m.signals, DEFAULT_SIGNALS)          # 没有路由表就用内置的
        self.assertIn("核心纪律（引擎内置）", m.skill_body)
        self.assertIn("无 PoC ≠ 漏洞", m.cheat_sheet())
        p = m.system_prompt(Task.new("hunt", "https://x.example"))   # 开箱就能拼出提示词
        self.assertIn(DEFAULT_MODES["hunt"].strip(), p)
        self.assertIn(DEFAULT_RULES.strip(), p)
        self.assertIn("# modes/hunt.md（内置）", p)
        self.assertEqual(m.spec_summary()["skills"], [])

    def test_files_replace_builtins_per_piece(self):
        (self.tmp / "AGENTS.md").write_text("# 我的身份\n\n| 用户信号 | mode |\n|---|---|\n| 甲 | `audit` |\n\n正文", encoding="utf-8")
        (self.tmp / "modes").mkdir()
        (self.tmp / "modes" / "hunt.md").write_text("# 我的 hunt 滤镜\n\n我的规则", encoding="utf-8")
        (self.tmp / "rules").mkdir()
        (self.tmp / "rules" / "boundaries.md").write_text("# 我的红线\n\n1. 只打我给的", encoding="utf-8")
        m = Methodology(self.tmp)
        self.assertEqual(m.identity_source, "AGENTS.md")
        self.assertEqual(m.signals, [(["甲"], "audit")])
        self.assertEqual(m.pick_mode("做个甲"), "audit")
        self.assertEqual(m.modes["hunt"], "# 我的 hunt 滤镜\n\n我的规则")   # 给了就整个替换
        self.assertEqual(m.mode_sources["hunt"], "modes/hunt.md")
        self.assertEqual(m.modes["pentest"], DEFAULT_MODES["pentest"])    # 没给的仍是内置
        self.assertEqual(m.rules, "# 我的红线\n\n1. 只打我给的")
        self.assertEqual(m.spec_summary(), {"root": str(self.tmp), "identity": "AGENTS.md", "rules": "rules/boundaries.md",
                                            "modes": {"hunt": "modes/hunt.md", "pentest": "内置", "redteam": "内置", "audit": "内置"},
                                            "skills": [], "builtin_skills": True})

    def test_skills_dir_is_scanned_sorted_and_frontmatter_stripped(self):
        skills = self.tmp / "skills"
        (skills / "zeta").mkdir(parents=True)
        (skills / "zeta" / "SKILL.md").write_text("---\nname: zeta\n---\n\n## 速查卡（换方向前必须重读）\n\n- 后加载的速查卡\n\n---\n\n## 其它\n\nzeta 正文", encoding="utf-8")
        (skills / "alpha").mkdir()
        (skills / "alpha" / "SKILL.md").write_text("---\nname: alpha\n---\n\n## 速查卡（换方向前必须重读）\n\n- 第一份的速查卡\n\n---\n\n## 黑板\n\nalpha 正文", encoding="utf-8")
        (skills / "not-a-skill").mkdir()
        (skills / "not-a-skill" / "README.md").write_text("没有 SKILL.md 的目录不算技能", encoding="utf-8")
        (skills / " stray.md").write_text("游离的文件不算技能", encoding="utf-8")
        m = Methodology(self.tmp)
        self.assertEqual([n for n, _ in m.skills], ["alpha", "zeta"])        # 按目录名排序
        body = m.skill_body
        self.assertNotIn("name: alpha", body)                                 # frontmatter 去掉了
        self.assertLess(body.index("# skills/alpha/SKILL.md"), body.index("# skills/zeta/SKILL.md"))
        self.assertIn("alpha 正文", body)
        self.assertIn("zeta 正文", body)
        self.assertNotIn("没有 SKILL.md", body)
        self.assertTrue(m.cheat_sheet().startswith("- 第一份的速查卡"))          # 取第一份带速查卡的
        self.assertEqual(m.skill_sources, ["skills/alpha/SKILL.md", "skills/zeta/SKILL.md"])
        p = m.system_prompt(Task.new("pentest", "x"))
        self.assertIn("# skills/zeta/SKILL.md", p)                            # 多份技能都进提示词

    def test_skills_override_builtin_core(self):
        skills = self.tmp / "skills"
        (skills / "mine").mkdir(parents=True)
        (skills / "mine" / "SKILL.md").write_text("---\nname: mine\n---\n\n# 我的打法\n\n## 速查卡（换方向前必须重读）\n\n- 我的速查卡\n\n---\n\n## 黑板\n\n内容", encoding="utf-8")
        m = Methodology(self.tmp)
        self.assertNotIn("核心纪律（引擎内置）", m.skill_body)                 # 给了技能就不再带内置的核心纪律
        self.assertIn("# 我的打法", m.skill_body)
        self.assertEqual(m.cheat_sheet(), "- 我的速查卡")
        self.assertEqual(m.spec_summary()["builtin_skills"], False)


if __name__ == "__main__":
    unittest.main()
