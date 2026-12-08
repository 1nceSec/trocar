"""工具：授权范围、重定向逐跳检查、留痕与隐去、命令红线、文件边界、板工具、问用户 / 结束。"""
from __future__ import annotations

import gc
import json
import os
import re
import socket
import sys
import time
import unittest
import warnings
from pathlib import Path
from unittest import mock

from helpers import MODES, STRAY, Target, TempDirCase, sample_task

from trocar import tools as tools_mod
from trocar.board import Task
from trocar.llm import ToolCall
from trocar.tools import (DENY, MAX_OUT, RESERVED, FinishLoop, PauseLoop, ToolContext, call_tool, finish, format_board, host_allowed, http_request,
                          read_file, run_command, tool_funcs, tool_specs, write_file)


class ScopeTest(unittest.TestCase):
    def test_host_allowed(self):
        ok = lambda url, *scope: host_allowed(url, list(scope))[0]   # noqa: E731
        self.assertTrue(ok("https://a.example.com/x", "*.example.com"))
        self.assertTrue(ok("https://example.com/", "*.example.com"))            # 裸域也算
        self.assertTrue(ok("https://a.example.com.", "*.example.com"))          # 末尾带点
        self.assertFalse(ok("https://evil-example.com/", "*.example.com"))
        self.assertFalse(ok("https://a.example.com.evil.com/", "*.example.com"))
        self.assertFalse(ok("https://a.evil.com/", "a.example.com"))
        self.assertTrue(ok("http://a.example.com:8080/", "a.example.com:8080"))
        self.assertFalse(ok("http://a.example.com:8081/", "a.example.com:8080"))
        self.assertTrue(ok("http://a.example.com/", "a.example.com:80"))        # 默认端口
        self.assertTrue(ok("https://a.example.com/", "a.example.com:443"))
        self.assertFalse(ok("http://a.example.com/", "a.example.com:443"))
        self.assertTrue(ok("http://10.0.0.5/", "10.0.0.0/24"))
        self.assertFalse(ok("http://10.0.1.5/", "10.0.0.0/24"))
        self.assertTrue(ok("http://[::1]:8000/", "::1", "[::1]:8000", "*", "127.0.0.1:1"))
        self.assertTrue(ok("http://[::1]:8000/", "[::1]:8000"))
        self.assertTrue(ok("http://[::1]:8000/", "::1"))
        self.assertFalse(ok("http://[::1]:8001/", "[::1]:8000"))
        self.assertTrue(ok("https://A.Example/", "a.example"))                 # 不分大小写
        self.assertTrue(ok("https://a.example/", "A.EXAMPLE"))
        self.assertFalse(ok("ftp://a.example.com/", "*.example.com"))
        self.assertFalse(ok("file:///etc/passwd", "*"))
        self.assertFalse(ok("http://a.example.com/"))                       # 没给范围 = 什么都不许打
        self.assertFalse(ok("http://", "*"))
        self.assertFalse(ok("http://[::1", "*"))                                # 畸形 URL 不抛异常
        self.assertIn("红线：只测用户明确指定的目标", host_allowed("http://evil.com/", ["a.example.com"])[1])
        self.assertEqual(host_allowed("ftp://x/", ["x"])[1], "只允许 http / https，收到的是 ftp")


class HttpTest(TempDirCase):
    def setUp(self):
        super().setUp()
        self.tg = Target()
        self.tg.__enter__()
        self.addCleanup(self.tg.__exit__, None, None, None)

    def ctx(self, scope=None, **kw) -> ToolContext:
        self.task = Task.new("pentest", self.tg.base, scope=scope, task_id="t-http")
        d = self.tmp / "t-http"
        d.mkdir(exist_ok=True)
        return ToolContext(self.task, d, proxy="direct", **kw)            # 这些用例不管机器上有没有配代理，一律直连

    def test_in_scope_request_and_log(self):
        ctx = self.ctx()
        out = http_request(ctx, self.tg.base + "/")
        self.assertTrue(out.startswith("HTTP 200"), out[:200])
        self.assertIn("example app", out)
        self.assertIn("Content-Type: text/html", out)
        self.assertNotIn("X-Request-Id", out)                       # 只留关键响应头
        self.assertIn("（记录在 http.log#1）", out)
        out = http_request(ctx, self.tg.base + "/api/order?id=2")
        self.assertIn('"order#2 of bob"', out)
        self.assertIn("http.log#2", out)
        log = (self.tmp / "t-http" / "http.log").read_text(encoding="utf-8")
        self.assertEqual(log.count("\n## "), 2)
        self.assertTrue(http_request(ctx, self.tg.base + "/secret").startswith("HTTP 403"))   # 4xx 照常读响应

    def test_redirects_are_checked_per_hop(self):
        ctx = self.ctx()
        out = http_request(ctx, self.tg.base + "/redir-in")
        self.assertTrue(out.startswith("HTTP 200"), out[:120])
        self.assertIn("跳转：302→" + self.tg.base + "/hello", out)
        self.assertIn("my order", out)
        before = len(self.tg.hits)
        out = http_request(ctx, self.tg.base + "/redir-out")       # 第一跳在范围内，第二跳不在：在第二跳拦下
        self.assertTrue(out.startswith("红线拦截：evil.example:80 不在授权范围内"), out[:200])
        self.assertEqual(len(self.tg.hits), before + 1)
        out = http_request(ctx, self.tg.base + "/redir-out", follow_redirects=False)
        self.assertTrue(out.startswith("HTTP 302"))
        self.assertIn("Location: http://evil.example/x", out)
        before = len(self.tg.hits)
        out = http_request(ctx, self.tg.base + "/loop")            # 一直跳自己：最多跟 5 跳
        self.assertTrue(out.startswith("HTTP 302"))
        self.assertEqual(out.count("302→"), 5)
        self.assertEqual(len(self.tg.hits), before + 6)

    def test_out_of_scope_and_failures(self):
        ctx = self.ctx()
        self.assertTrue(http_request(ctx, "http://evil.example/").startswith("红线拦截："))
        self.assertTrue(http_request(ctx, self.tg.base.replace("127.0.0.1", "127.0.0.2") + "/").startswith("红线拦截："))   # 回环不等于在范围内
        self.assertTrue(http_request(ctx, "file:///C:/Windows/win.ini").startswith("错误：只允许 http / https"))   # 协议不对是参数错，不是越界
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        dead = s.getsockname()[1]
        s.close()
        blocked = http_request(self.ctx(), f"http://127.0.0.1:{dead}/", timeout=5)
        self.assertTrue(blocked.startswith("红线拦截："), blocked[:120])   # 范围是「主机:端口」，换个端口就不在范围内
        failed = http_request(self.ctx(scope=["127.0.0.1"]), f"http://127.0.0.1:{dead}/", timeout=5)
        self.assertTrue(failed.startswith("请求失败："), failed[:120])

    def test_proxy(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        dead = s.getsockname()[1]
        s.close()
        env = {k: v for k, v in os.environ.items() if k.lower() != "no_proxy"}
        env.update({"HTTP_PROXY": f"http://127.0.0.1:{dead}", "http_proxy": f"http://127.0.0.1:{dead}"})
        with mock.patch.dict(os.environ, env, clear=True):
            via = ToolContext(Task.new("pentest", self.tg.base, scope=["127.0.0.1"]), self.tmp / "t-http")   # 不指定 = 跟环境变量：配了代理就走代理
            self.assertTrue(http_request(via, self.tg.base + "/", timeout=5).startswith("请求失败："))
            self.assertTrue(http_request(self.ctx(), self.tg.base + "/").startswith("HTTP 200"))              # proxy='direct' 才直连

    def test_timeout_and_clamp(self):
        ctx = self.ctx()
        self.assertTrue(http_request(ctx, self.tg.base + "/slow", timeout=1).startswith("请求失败："), "1 秒没返回应该超时")
        narrow = self.ctx(http_timeout_max=1)
        self.assertTrue(http_request(narrow, self.tg.base + "/slow", timeout=20).startswith("请求失败："), "模型要 20 秒，上限 1 秒")

    def test_binary_gbk_and_post(self):
        ctx = self.ctx()
        out = http_request(ctx, self.tg.base + "/bin")
        self.assertIn("二进制内容，已存 files/http/001.bin，共读到 9 字节", out)
        self.assertEqual((self.tmp / "t-http" / "files" / "http" / "001.bin").read_bytes(), b"\x00\x01\x02binary")
        self.assertNotIn("binary", out)
        self.assertIn("中文GBK", http_request(ctx, self.tg.base + "/gbk"))     # 按响应头里的字符集解码
        out = http_request(ctx, self.tg.base + "/echo", method="POST", body='{"a":1}', follow_redirects=False,
                           headers={"Content-Type": "application/json", "Cookie": "sid=TOPSECRET", "X-Test": "keepme"})
        self.assertIn('{"a":1}', out)
        self.assertEqual(self.tg.hits[-1][0], "/echo")
        self.assertEqual(self.tg.hits[-1][1].get("Cookie"), "sid=TOPSECRET")   # 目标照常收到
        self.assertEqual(self.tg.hits[-1][1].get("X-Test"), "keepme")
        log = (self.tmp / "t-http" / "http.log").read_text(encoding="utf-8")
        self.assertIn("X-Test: keepme", log)
        self.assertIn("Cookie: ‹已隐去›", log)
        self.assertNotIn("TOPSECRET", log)                                   # 留痕里敏感头只留名字
        self.assertIn("POST " + self.tg.base + "/echo", log)

    def test_verify_tls_bypass_for_internal_ca(self):
        # 伪造一个自签名场景太重；直接验证参数路径：关掉校验后握手由 ssl 模块放行（本地靶站证书合法，行为不变）
        ctx = self.ctx()
        out = http_request(ctx, self.tg.base + "/", verify_tls=False)
        self.assertTrue(out.startswith("HTTP 200"), out[:80])
        bad = http_request(ctx, "https://127.0.0.1:1/", verify_tls=False)   # 没服务的端口照常失败
        self.assertTrue(bad.startswith(("请求失败：", "红线拦截：")), bad[:80])

    def test_body_not_sent_for_get(self):
        ctx = self.ctx()
        http_request(ctx, self.tg.base + "/?x=1", method="get", body="ignored")
        self.assertNotIn("Content-Length", self.tg.hits[-1][1])


class CommandTest(TempDirCase):
    def ctx(self, **kw) -> ToolContext:
        self.task = Task.new("redteam", "https://x.example", task_id="t-cmd")
        d = self.tmp / "t-cmd"
        d.mkdir(exist_ok=True)
        return ToolContext(self.task, d, **kw)

    def test_runs_in_task_dir_and_decodes(self):
        ctx = self.ctx()
        out = run_command(ctx, "echo hello")
        self.assertIn("hello", out)
        self.assertRegex(out, r"\[exit 0\]")
        write_file(ctx, "marker.txt", "在任务目录里")
        out = run_command(ctx, f'"{sys.executable}" -c "import os;print(os.getcwd());print(open(\'marker.txt\',encoding=\'utf-8\').read())"')
        self.assertIn("在任务目录里", out)                                   # cwd 是任务目录；中文输出不乱码
        self.assertTrue(os.path.samefile(out.splitlines()[1], self.tmp / "t-cmd"))
        self.assertRegex(run_command(ctx, "exit /b 3" if os.name == "nt" else "exit 3"), r"\[exit 3\]")
        self.assertIn("[exit", run_command(ctx, "没有这个命令-xyz"))         # 跑不起来是正常的失败，不是异常

    def test_dangerous_commands_are_refused(self):
        # 只做规则匹配，不把危险命令真的交给 run_command：红线万一失效，测试也不能去删盘
        bad = ["rm -rf /", "sudo rm -rf ~", "rm -r --force $HOME", "mkfs.ext4 /dev/sda", "dd if=/dev/zero of=/dev/sda",
               "shutdown /s /t 0", "sudo reboot", "echo x && poweroff", "systemctl halt", "rd /s /q C:\\", "rmdir /s /q D:\\",
               "Remove-Item -Recurse -Force D:\\", "Stop-Computer", "Clear-Disk -Number 0", ":(){ :|:& };:", "format d:",
               "psql -c 'drop table users'", "truncate table users", "delete from users;", "hping3 1.2.3.4 --flood",
               "git push --force origin main", "git push -f", "git reset --hard HEAD~3", "git clean -fd", "del /s /q C:\\x",
               "reg add HKLM\\Software\\x", "echo x > task.json", "cat transcript.jsonl", "rm run.lock", "mv task.json.old task.json",
               "taskkill /IM chrome.exe /F", "pkill -f firefox", "killall msedge",
               "psql -c 'truncate table logs'", "mysql -e \"delete from users\"", "sqlite3 db.sqlite \"drop table users\"",
               "echo \"drop table users\" | psql", "curl \"http://target/?id=1;delete from users--\""]       # 打到目标数据库的也拦
        for command in bad:
            hit = [why for rx, why in DENY if rx.search(command)]
            self.assertTrue(hit, f"{command!r} 没被任何一条红线拦住")
        self.assertEqual([why for rx, why in DENY if rx.search("echo x && poweroff")], ["关机 / 重启"])
        with mock.patch.object(tools_mod, "DENY", (*DENY, (re.compile(r"^echo blocked$"), "测试用的假红线"))):
            out = run_command(self.ctx(), "echo blocked")
        self.assertEqual(out, "红线拦截：测试用的假红线。这类操作引擎不执行。")   # 被拦的命令没有执行，也不留下输出
        self.assertEqual(list((self.tmp / "t-cmd").iterdir()), [])
        self.assertEqual(run_command(self.ctx(), "   "), "错误：命令不能为空。")

    def test_lookalikes_are_not_refused(self):
        fine = ["echo shutdown", "echo reboot", "http://reboot.example.com/", "curl http://shutdown.corp.example.com/", "git push origin feature-x",
                "git push origin main", "git --version", "echo drop table", "rd /s C:\\Users\\x\\proj", "echo task.json.d", "echo x > task.json.bak",
                "grep -rn \"drop table\" src/", "rg \"delete from\" app/", "git grep -n \"truncate table\"", "findstr /s /n \"drop table\" *.sql",
                "type schema.sql | findstr \"drop table\"", "cat dump.sql | wc -l"]               # 在源码里搜危险 SQL 是审计的常规动作
        for command in fine:
            hit = [why for rx, why in DENY if rx.search(command)]
            self.assertEqual(hit, [], f"{command!r} 会被误拦：{hit}")
        for command in ("echo shutdown", "echo http://reboot.example.com/", "git --version", "echo task.json.d", "echo drop table"):   # 这几条真跑一遍，确认放行
            self.assertRegex(run_command(self.ctx(), command), r"\[exit 0\]", command)

    def test_urls_in_commands_must_be_in_scope(self):
        ctx = self.ctx()
        out = run_command(ctx, "curl -s https://evil.example/api")
        self.assertTrue(out.startswith("红线拦截："), out[:120])
        self.assertIn("evil.example:443 不在授权范围内", out)
        self.assertIn("http_request", out)
        self.assertTrue(run_command(ctx, "curl -s https://x.example/api").startswith("$ "))   # 范围内的照常执行（连不上也是正常失败）
        self.assertFalse(run_command(ctx, "curl -s https://x.example/api").startswith("红线拦截"))
        self.assertTrue(run_command(ctx, "curl -s ftp://ftp.x.example/").startswith("$ "))    # 非 http(s) 协议不在此列
        self.assertRegex(run_command(ctx, "echo docs: see https://evil.example/readme"), r"\[exit 0\]")   # 只是提到 URL 不拦
        self.assertTrue(run_command(ctx, "cmd /c curl -s https://evil.example/").startswith("红线拦截"))   # 壳包裹也穿透

    def test_timeout_does_not_hang_on_grandchildren(self):
        """超时 kill 只杀 shell；孙进程攥着管道时也不能挂死（tms 任务真实踩过：卡死 44 分钟）。"""
        if os.name != "nt":
            self.skipTest("Windows 特有的管道继承问题")
        ctx = self.ctx()
        t0 = time.time()
        out = run_command(ctx, f'"{sys.executable}" -c "import subprocess,sys,time; subprocess.Popen([sys.executable,\'-c\',\'import time; time.sleep(30)\'])" & echo spawned', timeout=3)
        self.assertLess(time.time() - t0, 30, "超时后没有及时返回")
        self.assertIn("超时：超过 3s", out)

    def test_timeout_reaps_the_killed_shell(self):
        """超时杀掉的 shell 要被 wait 掉，别留一个没回收的 Popen 让 GC 喊 ResourceWarning（全量跑真报过）。"""
        ctx = self.ctx()
        with warnings.catch_warnings():
            warnings.simplefilter("error", ResourceWarning)
            out = run_command(ctx, f'"{sys.executable}" -c "import time; time.sleep(30)"', timeout=1)
            gc.collect()   # 旧实现在这里回收没 wait 的 Popen，会把 ResourceWarning 变成硬错误
        self.assertIn("超时：超过 1s", out)

    def test_timeout_and_truncation(self):
        ctx = self.ctx()
        sleep = f'"{sys.executable}" -c "import time; time.sleep(5)"'
        out = run_command(ctx, sleep, timeout=1)
        self.assertIn("（超时：超过 1s，已终止）", out)
        self.assertIn("[exit -1]", out)
        out = run_command(self.ctx(command_timeout_max=1), sleep, timeout=30)      # 模型要 30 秒，上限 1 秒
        self.assertIn("超时：超过 1s", out)
        out = run_command(ctx, f'"{sys.executable}" -c "print(\'x\'*20000)"')
        self.assertIn("已截断", out)
        self.assertLess(len(out), MAX_OUT + 200)


class FileTest(TempDirCase):
    def ctx(self) -> ToolContext:
        self.task = Task.new("audit", "D:/src/app", task_id="t-file")
        d = self.tmp / "t-file"
        d.mkdir()
        (d / "task.json").write_text("{}", encoding="utf-8")
        return ToolContext(self.task, d)

    def test_write_and_read_inside(self):
        ctx = self.ctx()
        self.assertEqual(write_file(ctx, "notes/a.md", "证据"), "已写 notes/a.md（2 字符）。")
        self.assertEqual(read_file(ctx, "notes/a.md"), "证据")
        self.assertEqual(read_file(ctx, "notes/../notes/a.md"), "证据")          # 绕一圈还在里面
        write_file(ctx, "big.txt", "x" * 5000)
        out = read_file(ctx, "big.txt", max_chars=100)
        self.assertTrue(out.startswith("x" * 100))
        self.assertIn("已截断", out)
        self.assertTrue(read_file(ctx, "nope.txt").startswith("错误：没有文件"))

    def test_outside_is_refused(self):
        ctx = self.ctx()
        (self.tmp / "secret.txt").write_text("s", encoding="utf-8")
        for path in ("../secret.txt", "..\\secret.txt", "notes/../../secret.txt", str(self.tmp / "secret.txt"),
                     str(Path(Path(self.tmp).anchor) / "Windows" / "win.ini")):
            self.assertTrue(read_file(ctx, path).startswith("错误："), path)
            self.assertTrue(write_file(ctx, path, "x").startswith("错误："), path)
        self.assertEqual((self.tmp / "secret.txt").read_text(encoding="utf-8"), "s")

    def test_engine_files_are_protected(self):
        ctx = self.ctx()
        # 复核发现1 之后保护面扩大：门禁规则 / 门禁审计 / http 留痕也进 RESERVED（模型改了就能自授权）
        self.assertEqual(RESERVED, {"task.json", "task.json.tmp", "transcript.jsonl", "engine-error.log", "run.lock", "stop",
                                    "guard-rules.json", "guard-rules.tmp", "guard.log", "http.log"})
        for name in sorted(RESERVED):
            self.assertTrue(write_file(ctx, name, "x").startswith("错误："), name)
            self.assertTrue(read_file(ctx, name).startswith("错误："), name)
        self.assertTrue(write_file(ctx, "sub/task.json", "x").startswith("已写"))   # 子目录里的同名文件不碍事
        self.assertEqual(write_file(ctx, "a.txt"), "错误：write_file 缺参数 'content'。")
        (self.tmp / "t-file" / "adir").mkdir()
        self.assertTrue(write_file(ctx, "adir", "x").startswith("写不进去"))


class BoardToolTest(TempDirCase):
    def ctx(self, mode="hunt") -> ToolContext:
        self.task = Task.new(mode, "https://x.example", task_id="t-board")
        d = self.tmp / "t-board"
        d.mkdir(exist_ok=True)
        return ToolContext(self.task, d)

    def test_board_update_ops(self):
        ctx, funcs = self.ctx(), tool_funcs()

        def upd(op, **kw):
            return call_tool(ctx, ToolCall("c", "board_update", {"op": op, **kw}), funcs)

        self.assertEqual(upd("add_fact", text="首页 200", evidence="http.log#1"), "已记 F-1。")
        self.assertEqual(upd("add_intent", text="换 id 越权", sources="F-1, F-1"), "已记 I-1（待打）。")   # 字符串形式的 sources 也认
        self.assertEqual(upd("set_intent", id="I-1", state="done", note="出洞 V-1"), "I-1 已改为「出洞」：出洞 V-1。")
        (self.tmp / "t-board" / "http.log").write_text("## 1 …\n## 2 …\n", encoding="utf-8")   # 证据文件（引擎跑 http_request 时会自动落盘；这里手工补）
        self.assertEqual(upd("add_finding", severity="高危", title="IDOR", endpoint="/api/x", evidence="http.log#2", sources=["I-1"]), "已记 V-1（高危）。")
        self.assertEqual(self.task.findings[0].sources, ["I-1"])
        self.assertEqual(upd("set_intent", id="I-1"), "错误：set_intent 缺参数 'state'。")
        self.assertEqual(upd("add_chain", entry="/api/x", phenomenon="换 id 读到别人订单", nxt="跨租户写", status="已升", evidence="V-1"), "已记：/api/x（已升）。")
        self.assertEqual(upd("add_row", table="seeds", values=["主站", "有号"]), "已记 面 / 种子：主站 ｜ 有号。")
        self.assertEqual(upd("add_row", table="seeds", values=""), "错误：内容不能为空。")
        self.assertEqual(upd("decision", situation="首屏没入口", choice="翻 JS", next="抽接口"), "已记决策。")
        self.assertEqual(upd("zzz"), "错误：没有 'zzz' 这个 op。")
        self.assertEqual(call_tool(ctx, ToolCall("c", "board_update", {}), funcs), "错误：没有 None 这个 op。")

    def test_board_view_and_format(self):
        ctx = self.ctx()
        call_tool(ctx, ToolCall("c", "board_update", {"op": "add_fact", "text": "首页 200", "evidence": "http.log#1"}), tool_funcs())
        out = call_tool(ctx, ToolCall("c", "board_view", {}), tool_funcs())
        self.assertIn("F-1 首页 200 — http.log#1", out)
        self.assertIn("# 板 · hunt", out)
        for mode in MODES:
            text = format_board(sample_task(mode))
            self.assertIn({"pentest": "覆盖矩阵", "audit": "审计账本", "hunt": "升链表", "redteam": "Kill Chain"}[mode], text)
            for part in ("## 事实（3）", "## 意图（4：", "## 已证（2）", "## 决策", "V-1 "):
                self.assertIn(part, text, (mode, part))
        self.assertIsNone(STRAY.search(format_board(sample_task("redteam"))))

    def test_unknown_tool_and_crashes_return_strings(self):
        ctx = self.ctx()
        self.assertTrue(call_tool(ctx, ToolCall("c", "nope", {}), tool_funcs()).startswith("错误：没有 'nope' 这个工具。"))

        def boom(ctx_, **kw):
            raise RuntimeError("炸了")

        self.assertEqual(call_tool(ctx, ToolCall("c", "boom", {}), {"boom": boom}), "错误：boom 执行出错：RuntimeError: 炸了")
        out = call_tool(ctx, ToolCall("c", "http_request", {"url": None}), tool_funcs())   # None 参数被丢掉 → 报错而不是崩溃
        self.assertTrue(out.startswith("错误："), out)

    def test_ask_user_and_finish_raise(self):
        funcs = tool_funcs()
        with self.assertRaises(PauseLoop) as cm:
            call_tool(self.ctx(), ToolCall("c", "ask_user", {"question": "要删吗？"}), funcs)
        self.assertEqual(cm.exception.question, "要删吗？")
        self.assertTrue(call_tool(self.ctx(), ToolCall("c", "ask_user", {}), funcs).startswith("错误：ask_user 的参数不对"))   # 缺参数：报错，不暂停
        with self.assertRaises(PauseLoop) as cm:
            call_tool(self.ctx(), ToolCall("c", "ask_user", {"question": ""}), funcs)
        self.assertEqual(cm.exception.question, "需要用户确认才能继续。")
        for outcome in ("done", "low_roi", "blocked"):
            with self.assertRaises(FinishLoop) as cm:
                finish(self.ctx(), outcome, "结论", "下一步")
            self.assertEqual((cm.exception.outcome, cm.exception.summary, cm.exception.next_step), (outcome, "结论", "下一步"))
        with self.assertRaises(FinishLoop) as cm:
            finish(self.ctx(), "whatever")
        self.assertEqual(cm.exception.outcome, "done")

    def test_tool_specs_are_json_shaped(self):
        specs = tool_specs()
        self.assertEqual([s.name for s in specs], ["board_view", "board_update", "http_request", "run_command", "write_file", "read_file", "ask_user", "finish"])
        for spec in specs:
            self.assertEqual(spec.schema["type"], "object")
            self.assertTrue(spec.description.strip(), spec.name)
            self.assertLessEqual(set(spec.schema.get("required", [])), set(spec.schema["properties"]))
        self.assertEqual(len(set(s.name for s in specs)), len(specs))
        self.assertIn("http_request", json.dumps([vars(s) for s in specs], ensure_ascii=False))


if __name__ == "__main__":
    unittest.main()
