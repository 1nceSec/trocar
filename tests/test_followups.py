"""三项跟进的测试：hunt 写请求收紧、裁判单独配模型、旧任务迁移；外加命令行必挂门禁与终端批不了时不崩。"""
from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from unittest import mock

from helpers import Target, TempDirCase, unbalanced

import trocar.__main__ as cli
from trocar.agent import TaskStore
from trocar.board import Task
from trocar.guard import GUARD_POLICY_PROMPT, POLICY, Guard, adopt_history, is_legacy, legacy_info
from trocar.llm import ScriptedLLM
from trocar.render import task_html
from trocar.web import Service, make_server

SCOPE = ["example.com"]
HTTP_LOG = (
    "\n## 1 轮次 1 10:00:00\nPOST http://example.com/api/search?day=1\n\nHTTP 200\n"
    "\n## 2 轮次 2 10:00:05\nPOST http://example.com/api/search?day=2\n\nHTTP 200\n"   # 同端点不同查询串：算一个
    "\n## 3 轮次 3 10:00:09\nPOST http://example.com/api/pay\n\nHTTP 200\n"              # 破坏类：不沿用
    "\n## 4 轮次 4 10:00:12\nPOST http://evil.com/x\n\nHTTP 200\n"                       # 范围外：不沿用
    "\n## 5 轮次 5 10:00:15\nGET http://example.com/\n\nHTTP 200\n"                      # 只读：本来放行
)
TRANSCRIPT = (json.dumps({"round": 1, "calls": [{"name": "run_command", "args": {"command": "python probe.py"}}]}) + "\n"
              + json.dumps({"round": 2, "calls": [{"name": "http_request", "args": {}}, {"name": "run_command", "args": {"command": "curl x"}}]}) + "\n")


class ScriptedJudge:
    def __init__(self, decisions=()):
        self.decisions, self.requests = list(decisions), []

    def judge(self, request):
        self.requests.append(request)
        return self.decisions.pop(0) if self.decisions else {"decision": "ask", "reason": "剧本用完"}


def legacy_dir(parent: Path, name: str = "old-task", http_log: str | None = None, transcript: str | None = None) -> Path:
    """造一个门禁升级前的任务目录：只有 http.log / transcript，没有 guard-rules.json、guard.log。"""
    d = parent / name
    d.mkdir(parents=True, exist_ok=True)
    if http_log is not None:
        (d / "http.log").write_text(http_log, encoding="utf-8")
    if transcript is not None:
        (d / "transcript.jsonl").write_text(transcript, encoding="utf-8")
    return d


def wait_done(runner, timeout=10):
    end = time.time() + timeout
    while runner.alive() and time.time() < end:
        time.sleep(0.05)


class TestHuntTighter(unittest.TestCase):
    """① hunt 比 pentest 更紧：范围内的写请求不交给裁判自动放行，一律挂起；规则可以按端点放宽。"""

    def test_hunt_write_asks_on_cn_src_even_with_allow_judge(self):
        j = ScriptedJudge([{"decision": "allow", "reason": "裁判说行"}])
        g = Guard(lambda: "hunt", lambda: list(SCOPE), judge=j, cn_src_getter=lambda: True)
        v = g.check("http_request", {"url": "http://example.com/api/search", "method": "POST", "body": "q=1"})
        self.assertEqual((v.stage, v.verdict), ("policy", "ask"))
        self.assertIn("hunt 模式的写请求", v.reason)
        self.assertEqual(j.requests, [])   # 国内 SRC 档：没问裁判，写请求不归裁判放

    def test_hunt_write_goes_to_judge_when_not_cn_src(self):
        """红线只针对国内 SRC：境外 SRC 的 hunt 写请求进裁判，不一律挂起。"""
        j = ScriptedJudge([{"decision": "allow", "reason": "常规业务请求"}])
        g = Guard(lambda: "hunt", lambda: list(SCOPE), judge=j)          # 没给 cn_src_getter = 默认口径
        v = g.check("http_request", {"url": "http://example.com/api/search", "method": "POST", "body": "q=1"})
        self.assertEqual((v.stage, v.verdict), ("judge", "allow"))
        self.assertEqual(j.requests[0]["cn_src"], False)
        g2 = Guard(lambda: "hunt", lambda: list(SCOPE), judge=ScriptedJudge([{"decision": "allow", "reason": "x"}]), cn_src_getter=lambda: True)
        g2.check("run_command", {"command": "python -c \"print(1)\""})    # 裁判请求里带合规档
        self.assertEqual(g2.judge.requests[0]["cn_src"], True)

    def test_hunt_read_still_passes(self):
        g = Guard(lambda: "hunt", lambda: list(SCOPE))
        self.assertEqual(g.check("http_request", {"url": "http://example.com/api/search?q=1"}).verdict, "allow")

    def test_hunt_write_relaxed_per_endpoint(self):
        g = Guard(lambda: "hunt", lambda: list(SCOPE))
        g.rule_from_call("http_request", {"url": "http://example.com/api/search?day=1", "method": "POST"})
        v = g.check("http_request", {"url": "http://example.com/api/search?day=9", "method": "POST", "body": "q=2"})
        self.assertEqual((v.stage, v.verdict), ("rule", "allow"))
        self.assertEqual(g.check("http_request", {"url": "http://example.com/api/other", "method": "POST"}).verdict, "ask")   # 别的端点照旧挂起
        g.add_rule("allow", tool="http_request", host="evil.com")
        self.assertEqual(g.check("http_request", {"url": "http://evil.com/x", "method": "POST"}).verdict, "deny")              # 规则放不开硬拒

    def test_pentest_and_redteam_unchanged(self):
        self.assertEqual((POLICY[("pentest", "http_write")], POLICY[("redteam", "http_write")]), ("judge", "judge"))

    def test_hunt_scripts_and_net_still_judged(self):
        j = ScriptedJudge([{"decision": "allow", "reason": "只读探测"}])
        g = Guard(lambda: "hunt", lambda: list(SCOPE), judge=j)
        self.assertEqual(g.check("run_command", {"command": "curl https://example.com/a"}).verdict, "allow")
        self.assertEqual(j.requests[0]["mode"], "hunt")

    def test_judge_prompt_and_ask_reason(self):
        self.assertIn("mode 是 hunt", GUARD_POLICY_PROMPT)
        g = Guard(lambda: "pentest", lambda: list(SCOPE))
        self.assertIn("破坏类", g.check("http_request", {"url": "http://example.com/logout", "method": "POST"}).reason)
        self.assertIn("任务目录之外", g.check("run_command", {"command": "echo x > C:/Windows/x"}).reason)

    def test_command_rule_carries_path(self):
        g = Guard(lambda: "hunt", lambda: list(SCOPE))
        rule = g.rule_from_call("run_command", {"command": "curl https://example.com/api/probe -d a=1"})
        self.assertEqual((rule["host"], rule["path"]), ("example.com", "/api/probe"))   # 不再是「这台主机的所有命令」
        self.assertEqual(g.check("run_command", {"command": "curl https://example.com/api/probe -d a=2"}).stage, "rule")
        self.assertEqual(g.check("run_command", {"command": "curl https://example.com/api/other -d a=2"}).verdict, "ask")


class TestJudgeConfig(unittest.TestCase):
    """② 裁判单独配模型：地址 / 协议 / 密钥跟主模型共用，模型名与超时单独给。"""

    ENV = {"TROCAR_LLM_BASE_URL": "http://llm.invalid", "TROCAR_LLM_MODEL": "main-m", "TROCAR_LLM_API_KEY": "k"}

    def test_follows_main_model_by_default(self):
        with mock.patch.dict(os.environ, self.ENV, clear=False):
            j = cli._judge(cli.build_parser().parse_args(["run", "--target", "http://a.example"]))
        self.assertEqual((j.llm.cfg.model, j.llm.cfg.base_url, j.llm.cfg.timeout, j.llm.cfg.max_tokens),
                         ("main-m", "http://llm.invalid", 60, 2000))

    def test_env_then_cli_override(self):
        with mock.patch.dict(os.environ, {**self.ENV, "TROCAR_JUDGE_MODEL": "flash-env", "TROCAR_JUDGE_TIMEOUT": "9"}, clear=False):
            args = cli.build_parser().parse_args(["run", "--target", "http://a.example"])
            self.assertEqual((cli._judge(args).llm.cfg.model, cli._judge(args).llm.cfg.timeout), ("flash-env", 9))
            args = cli.build_parser().parse_args(["run", "--target", "http://a.example", "--judge-model", "flash-cli", "--judge-timeout", "3"])
            self.assertEqual((cli._judge(args).llm.cfg.model, cli._judge(args).llm.cfg.timeout), ("flash-cli", 3))

    def test_no_judge_and_unconfigured(self):
        self.assertIsNone(cli._judge(cli.build_parser().parse_args(["run", "--target", "http://a.example", "--no-guard-judge"])))
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"TROCAR_LLM_BASE_URL": "", "TROCAR_LLM_MODEL": ""}, clear=False), contextlib.redirect_stdout(out):
            self.assertIsNone(cli._judge(cli.build_parser().parse_args(["run", "--target", "http://a.example"])))
        self.assertIn("门禁裁判没有启用", out.getvalue())

    def test_cli_always_attaches_guard(self):
        """命令行入口必挂门禁：没配裁判也挂（兜底挂起），不是回到升级前的不设防。只读子命令不挂。"""
        with mock.patch.dict(os.environ, self.ENV, clear=False):
            run = cli._service(cli.build_parser().parse_args(["run", "--target", "http://a.example", "--no-guard-judge", "--sessions", tempfile.mkdtemp()]))
            view = cli._service(cli.build_parser().parse_args(["guard", "x", "--sessions", tempfile.mkdtemp()]), guard=False)
        self.assertTrue(run.guard)
        self.assertIsNone(run.guard_judge)
        self.assertFalse(view.guard)

    def test_service_guard_flag_without_judge_pauses(self):
        tmp = Path(tempfile.mkdtemp())
        svc = Service(llm=ScriptedLLM([{"calls": [{"name": "run_command", "args": {"command": "python -c \"print(1)\""}}]}]),
                      sessions=str(tmp / "s"), guard=True)
        t = svc.create("pentest", "http://example.com", list(SCOPE), max_rounds=5)
        wait_done(svc.runners[t.id])
        t = svc.get(t.id)
        self.assertEqual((t.status, t.guard_pending["stage"]), ("paused", "fallback"))

    def test_viewing_rules_does_not_attach_guard(self):
        """面板看一眼规则，不能把没挂门禁的任务变成挂了门禁。"""
        tmp = Path(tempfile.mkdtemp())
        svc = Service(llm=ScriptedLLM([]), sessions=str(tmp / "s"))
        t = svc.create("pentest", "http://example.com", list(SCOPE), max_rounds=2)
        wait_done(svc.runners[t.id])
        svc.guard_rules(t.id)
        self.assertIsNone(svc.runners[t.id]._guard)


class TestJudgeSeesScripts(TempDirCase):
    """裁判看得到命令里引用的任务目录脚本内容才判得了；缓存键连着内容，脚本改了要重判。"""

    def test_script_content_goes_to_judge(self):
        (self.tmp / "probe.py").write_text("import urllib.request\nprint(urllib.request.urlopen('http://example.com/').status)\n", encoding="utf-8")
        j = ScriptedJudge([{"decision": "allow", "reason": "只读探测"}])
        g = Guard(lambda: "pentest", lambda: list(SCOPE), judge=j, task_dir=self.tmp)
        v = g.check("run_command", {"command": "python -X utf8 probe.py --fast"})
        self.assertEqual((v.stage, v.verdict), ("judge", "allow"))
        self.assertEqual(j.requests[0]["scripts"][0]["path"], "probe.py")
        self.assertIn("urlopen", j.requests[0]["scripts"][0]["head"])
        self.assertEqual(j.requests[0]["scripts"][0]["lines"], 2)

    def test_cache_follows_script_content(self):
        (self.tmp / "probe.py").write_text("print(1)\n", encoding="utf-8")
        j = ScriptedJudge([{"decision": "allow", "reason": "只读"}, {"decision": "ask", "reason": "改坏了"}])
        g = Guard(lambda: "pentest", lambda: list(SCOPE), judge=j, task_dir=self.tmp)
        cmd = {"command": "python probe.py"}
        self.assertEqual(g.check("run_command", cmd).verdict, "allow")
        self.assertTrue(g.check("run_command", cmd).cached)      # 内容没变：命中缓存，不再问裁判
        (self.tmp / "probe.py").write_text("import shutil; shutil.rmtree('C:/')\n", encoding="utf-8")
        self.assertEqual(g.check("run_command", cmd).verdict, "ask")   # 内容变了：重判
        self.assertEqual(len(j.requests), 2)

    def test_only_task_dir_scripts_and_none_for_inline(self):
        (self.tmp.parent / "outside.py").write_text("print(0)\n", encoding="utf-8")
        self.addCleanup(lambda: (self.tmp.parent / "outside.py").unlink(missing_ok=True))
        j = ScriptedJudge([{"decision": "allow", "reason": "ok"}] * 3)
        g = Guard(lambda: "pentest", lambda: list(SCOPE), judge=j, task_dir=self.tmp)
        g.check("run_command", {"command": "python ../outside.py"})
        self.assertNotIn("scripts", j.requests[0])                # 任务目录外的文件不读
        g.check("run_command", {"command": "python -c \"print(1)\""})
        self.assertNotIn("scripts", j.requests[1])                # 内联代码没有文件
        g.check("run_command", {"command": "python missing.py"})
        self.assertNotIn("scripts", j.requests[2])                # 文件不存在


class TestLegacyAdoption(unittest.TestCase):
    """③ 旧任务方案：升级前跑过的任务，把已执行过、现在口径下仍合规的写端点立成精确匹配的允许规则。"""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="legacy-"))
        self.d = legacy_dir(self.tmp, http_log=HTTP_LOG, transcript=TRANSCRIPT)

    def test_detect_and_count(self):
        self.assertTrue(is_legacy(self.d))
        self.assertEqual(legacy_info(self.d, list(SCOPE)), {"adoptable": 1, "commands": 2})   # 同端点两个查询串算一个；历史命令只报数
        self.assertIsNone(legacy_info(self.d, ["other.com"]))                                  # 换了范围：历史端点都不在范围内
        (self.d / "guard.log").write_text("", encoding="utf-8")                                 # 新引擎跑过就不算旧任务
        self.assertFalse(is_legacy(self.d))

    def test_adopt_seeds_only_clean_writes(self):
        g = Guard(lambda: "hunt", lambda: list(SCOPE), self.d / "guard-rules.json", self.d / "guard.log")
        self.assertEqual(adopt_history(g, self.d), {"rules": 1, "commands": 2})
        rules = g.rules()
        self.assertEqual([(r["tool"], r["host"], r["method"], r["path"], r["exact"]) for r in rules],
                         [("http_request", "example.com", "POST", "/api/search", True)])
        self.assertIn("旧任务迁移", rules[0]["reason"])
        self.assertFalse(is_legacy(self.d))   # 处理过就不再提示
        self.assertEqual(g.check("http_request", {"url": "http://example.com/api/search?day=9", "method": "POST", "body": "q=3"}).stage, "rule")
        self.assertEqual(g.check("http_request", {"url": "http://example.com/api/search/deep", "method": "POST", "body": "q=3"}).verdict, "ask")   # 精确匹配：子路径不连累
        self.assertEqual(g.check("http_request", {"url": "http://example.com/api/pay", "method": "POST", "body": "x"}).verdict, "ask")         # 破坏类照旧
        self.assertEqual(g.check("http_request", {"url": "http://evil.com/x", "method": "POST"}).verdict, "deny")

    def test_nothing_to_adopt_marks_handled(self):
        d = legacy_dir(self.tmp, "only-reads", http_log="\n## 1 轮次 1 10:00:00\nGET http://example.com/\n\nHTTP 200\n")
        self.assertTrue(is_legacy(d))
        self.assertIsNone(legacy_info(d, list(SCOPE)))   # 没有可沿用的：面板不出提示
        g = Guard(lambda: "hunt", lambda: list(SCOPE), d / "guard-rules.json", d / "guard.log")
        self.assertEqual(adopt_history(g, d)["rules"], 0)
        self.assertFalse(is_legacy(d))                    # 也算处理过

    def test_batch_rule_ids_unique(self):
        d = legacy_dir(self.tmp, "many", http_log="".join(f"\n## {i} 轮次 1 10:00:00\nPOST http://example.com/p{i}\n\nHTTP 200\n" for i in range(40)))
        g = Guard(lambda: "hunt", lambda: list(SCOPE), d / "guard-rules.json", d / "guard.log")
        self.assertEqual(adopt_history(g, d)["rules"], 40)
        ids = [r["id"] for r in g.rules()]
        self.assertEqual(len(set(ids)), 40)   # 毫秒时间戳做 id，批量立规则不许撞

    def test_render_banner(self):
        t = Task.new("hunt", "http://example.com", list(SCOPE), task_id="old-task")
        t.status = "finished"
        html = task_html(t, guard_legacy=legacy_info(self.d, list(SCOPE)))
        self.assertIn("门禁升级前的任务", html)
        self.assertIn("/tasks/old-task/guard-adopt", html)
        self.assertIn("沿用历史写端点（1 个）", html)
        self.assertIn("2 条命令", html)
        self.assertEqual(unbalanced(html), [])
        self.assertNotIn("门禁升级前的任务", task_html(t))   # 没传迁移信息就不出

    def test_service_entry_points(self):
        svc = Service(llm=ScriptedLLM([]), sessions=str(self.tmp / "s"))
        task = Task.new("hunt", "http://example.com", list(SCOPE), task_id="old-task")
        TaskStore(svc.store.root).save(task)
        for name in ("http.log", "transcript.jsonl"):
            shutil.copyfile(self.d / name, svc.store.dir_of("old-task") / name)
        self.assertEqual(svc.guard_legacy("old-task"), {"adoptable": 1, "commands": 2})
        self.assertIsNone(svc.guard_legacy("no-such"))
        self.assertIsNone(svc.guard_adopt("no-such"))
        self.assertEqual(svc.guard_adopt("old-task"), {"rules": 1, "commands": 2})
        self.assertIsNone(svc.guard_legacy("old-task"))
        self.assertEqual(len(svc.guard_rules("old-task")), 1)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):
        return None


class _Web(TempDirCase):
    def setUp(self):
        super().setUp()
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
        self.servers = []

    def start(self, service) -> str:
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


class TestLegacyViaPanel(_Web):
    def test_page_shows_banner_and_button_adopts(self):
        svc = Service(llm=ScriptedLLM([]), sessions=str(self.tmp / "s"))
        d = legacy_dir(self.tmp / "s", "old-task", http_log=HTTP_LOG)
        TaskStore(svc.store.root).save(Task.new("hunt", "http://example.com", list(SCOPE), task_id="old-task"))
        url = self.start(svc)
        st, body = self.call(url, path="/tasks/old-task")
        self.assertEqual(st, 200)
        self.assertIn("门禁升级前的任务", body)
        self.assertIn("/tasks/old-task/guard-adopt", body)
        self.assertEqual(svc.guard_rules("old-task"), [])   # 看页面本身不立规则
        st, _ = self.call(url, "POST", "/tasks/old-task/guard-adopt")
        self.assertEqual(st, 303)
        self.assertEqual(len(svc.guard_rules("old-task")), 1)
        st, body = self.call(url, path="/tasks/old-task")
        self.assertNotIn("门禁升级前的任务", body)
        self.assertIn("旧任务迁移", body)
        self.assertTrue((d / "guard-rules.json").is_file())

    def test_cross_site_adopt_rejected(self):
        svc = Service(llm=ScriptedLLM([]), sessions=str(self.tmp / "s"))
        legacy_dir(self.tmp / "s", "old-task", http_log=HTTP_LOG)
        url = self.start(svc)
        self.assertEqual(self.call(url, "POST", "/tasks/old-task/guard-adopt", headers={"Origin": "http://evil.example"})[0], 403)
        self.assertEqual(self.call(url, "POST", "/tasks/no-such/guard-adopt")[0], 404)


class TestCliGuardFlow(TempDirCase):
    """命令行：旧任务续做前的迁移提示；终端里批不了（没有标准输入）时不崩。"""

    def setUp(self):
        super().setUp()
        self.tg = Target()
        self.tg.__enter__()
        self.addCleanup(self.tg.__exit__, None, None, None)
        self.sessions = self.tmp / "s"
        self.steps: list = []
        self.with_guard = False

    def service(self, args, guard=True):
        return Service(args.root, args.sessions, llm=ScriptedLLM(self.steps), http_proxy=args.proxy,
                       command_timeout_max=args.command_timeout, reground_minutes=args.reground, guard=self.with_guard)

    def main(self, argv, input_side_effect=None):
        out, err = io.StringIO(), io.StringIO()
        clean = {k: v for k, v in os.environ.items() if not k.startswith("TROCAR_")}
        with mock.patch.object(cli, "_service", self.service), mock.patch.dict(os.environ, clean, clear=True), \
                contextlib.ExitStack() as stack:
            stack.enter_context(contextlib.redirect_stdout(out))
            stack.enter_context(contextlib.redirect_stderr(err))
            if input_side_effect is not None:
                stack.enter_context(mock.patch("builtins.input", side_effect=input_side_effect))
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def old_task(self) -> str:
        legacy_dir(self.sessions, "old-hunt", http_log=HTTP_LOG, transcript=TRANSCRIPT)
        TaskStore(self.sessions).save(Task.new("hunt", "http://example.com", list(SCOPE), task_id="old-hunt"))
        return "old-hunt"

    def test_resume_prompts_and_adopts(self):
        tid = self.old_task()
        self.steps = [{"calls": [{"name": "finish", "args": {"outcome": "done", "summary": "续做完成"}}]}]
        code, out, err = self.main(["run", "--resume", tid, "--sessions", str(self.sessions)], input_side_effect=["y"])
        self.assertEqual((code, err), (0, ""), out)
        self.assertIn("门禁升级前的任务", out)
        self.assertIn("已沿用 1 个历史写端点", out)
        self.assertIn("续做完成", out)

    def test_resume_adopt_flag_yes_without_prompt(self):
        tid = self.old_task()
        self.steps = [{"calls": [{"name": "finish", "args": {"outcome": "done", "summary": "续做完成"}}]}]
        code, out, err = self.main(["run", "--resume", tid, "--adopt-history", "yes", "--sessions", str(self.sessions)])
        self.assertEqual((code, err), (0, ""), out)
        self.assertIn("已沿用 1 个历史写端点", out)
        self.assertTrue((self.sessions / tid / "guard-rules.json").is_file())

    def test_resume_adopt_flag_no_keeps_clean(self):
        tid = self.old_task()
        self.steps = [{"calls": [{"name": "finish", "args": {"outcome": "done", "summary": "续做完成"}}]}]
        code, out, err = self.main(["run", "--resume", tid, "--adopt-history", "no", "--sessions", str(self.sessions)])
        self.assertEqual((code, err), (0, ""), out)
        self.assertFalse((self.sessions / tid / "guard-rules.json").exists())
        self.assertNotIn("沿用", out)

    def test_pending_without_stdin_does_not_crash(self):
        self.with_guard = True   # 没有裁判：脚本调用兜底挂起
        self.steps = [{"calls": [{"name": "run_command", "args": {"command": "python -c \"print(1)\""}}]}]
        code, out, err = self.main(["run", "--target", self.tg.base, "--mode", "pentest", "--scope", f"127.0.0.1:{self.tg.server_address[1]}",
                                    "--sessions", str(self.sessions)], input_side_effect=EOFError)
        self.assertEqual(code, 1, out + err)   # 任务停在暂停，不算收工
        self.assertIn("门禁待审", out)
        self.assertIn("没有可读的标准输入", out)
        self.assertNotIn("Traceback", err)

    def test_guard_view_and_adopt(self):
        tid = self.old_task()
        code, out, err = self.main(["guard", tid, "--sessions", str(self.sessions)])
        self.assertEqual((code, err), (0, ""), out)
        self.assertIn("可沿用的历史写端点", out)
        code, out, err = self.main(["guard", tid, "--adopt", "--sessions", str(self.sessions)])
        self.assertEqual((code, err), (0, ""), out)
        self.assertIn("已沿用 1 个", out)


if __name__ == "__main__":
    unittest.main()
