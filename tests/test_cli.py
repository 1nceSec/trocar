"""命令行：run（含终端问答、--resume）、serve（口令、只给本机）、render；Dockerfile 的 COPY 清单够不够起一个容器。"""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from unittest import mock

from helpers import REPO, STRAY, Target, TempDirCase, unbalanced, wait_until

import trocar.__main__ as cli
from trocar import __version__
from trocar.agent import TaskStore
from trocar.board import Task
from trocar.llm import Response, ScriptedLLM, ToolCall
from trocar.web import Service

_ENV = {k: v for k, v in os.environ.items() if not k.startswith("TROCAR_")}   # 这台机器上可能本来就设了 TROCAR_*，测试不认它们


def clean_env(**extra):
    return {**_ENV, **extra}


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):
        return None


_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())   # 直连、不跟随跳转：跳转本身就是被测的行为


def get(url, headers=None):
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with _opener.open(req, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def post(url, path, form):
    """POST 表单，不跟随跳转。返回 (状态码, 跳转地址或响应体)。"""
    req = urllib.request.Request(url + path, data=urllib.parse.urlencode(form).encode(), method="POST",
                                 headers={"Content-Type": "application/x-www-form-urlencoded"})
    try:
        with _opener.open(req, timeout=5) as resp:
            return resp.status, resp.headers.get("Location")
    except urllib.error.HTTPError as e:                                 # urllib 把「不跟随的 3xx」也当成错误抛出来
        return e.code, e.headers.get("Location") if e.code in (301, 302, 303, 307, 308) else e.read().decode("utf-8", "replace")


def post_raw(url, path, form):
    """POST 表单，返回 (状态码, 响应体)；3xx 当作错误体抛出时也取响应体。"""
    req = urllib.request.Request(url + path, data=urllib.parse.urlencode(form).encode(), method="POST",
                                 headers={"Content-Type": "application/x-www-form-urlencoded"})
    try:
        with _opener.open(req, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


class ForeverLLM(ScriptedLLM):
    def chat(self, system, messages, tools):
        return Response(tool_calls=[ToolCall("c", "board_view", {})])


def transcript_of(sessions, task_id):
    return [json.loads(x) for x in (sessions / task_id / "transcript.jsonl").read_text(encoding="utf-8").splitlines()]


class CliCase(TempDirCase):
    def setUp(self):
        super().setUp()
        self.tg = Target()
        self.tg.__enter__()
        self.addCleanup(self.tg.__exit__, None, None, None)
        self.steps = []
        self.llm_factory = None                    # 测试可以换掉模型

    def service(self, args):
        llm = self.llm_factory() if self.llm_factory else ScriptedLLM(self.steps)
        return Service(args.root, args.sessions, llm=llm, http_proxy=args.proxy,
                       command_timeout_max=args.command_timeout, reground_minutes=args.reground)

    def main(self, argv, env=None, stdin=None):
        """在当前进程里跑命令行，模型换成剧本。返回 (退出码, 标准输出, 标准错误)。"""
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(cli, "_service", self.service), \
                mock.patch.dict(os.environ, clean_env() if env is None else env, clear=True), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), contextlib.ExitStack() as stack:
            if stdin is not None:
                stack.enter_context(mock.patch("builtins.input", **stdin))
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()


class RunTest(CliCase):
    def setUp(self):
        super().setUp()
        self.sessions = self.tmp / "s"
        self.base = self.tg.base
        self.host = self.base.split("://")[1]

    def test_run_finishes_and_writes_dashboard(self):
        self.steps = [{"calls": [
            {"name": "http_request", "args": {"url": self.base + "/api/order?id=1"}},
            {"name": "board_update", "args": {"op": "add_fact", "text": "订单接口回 alice 的单", "evidence": "http.log#1"}},
            {"name": "board_update", "args": {"op": "add_finding", "severity": "高危", "type": "IDOR", "endpoint": "/api/order",
                                              "title": "换 id 读别人订单", "evidence": "http.log#1", "sources": ["F-1"]}},
            {"name": "finish", "args": {"outcome": "done", "summary": "订单接口越权", "next_step": "试写操作"}}]}]
        code, out, err = self.main(["run", "--target", self.base, "--mode", "hunt", "--scope", f"{self.host}，*.example.com", "--sessions", str(self.sessions)])
        self.assertEqual((code, err), (0, ""), out)
        self.assertRegex(out, r"任务 hunt-\d{8}-127-0-0-1-\d+　finished / done　轮次 1")
        self.assertIn("结论：订单接口越权", out)
        self.assertIn("下一步：试写操作", out)
        self.assertIn("V-1 高危　IDOR　/api/order", out)
        self.assertIn("看板：", out)
        self.assertNotIn("接着跑", out)
        board = TaskStore(self.sessions).list()
        self.assertEqual(len(board), 1)
        self.assertEqual(board[0].scope, [self.host, "*.example.com"])       # 全角逗号也拆开
        self.assertEqual(board[0].findings[0].title, "换 id 读别人订单")
        page = (self.sessions / board[0].id / "dashboard.html").read_text(encoding="utf-8")
        self.assertEqual(unbalanced(page), [])
        self.assertIsNone(STRAY.search(page))
        self.assertIn("换 id 读别人订单", page)
        self.assertNotIn("setInterval", page)                                # 落盘的页面是静态的

    def test_run_asks_in_the_terminal_when_paused(self):
        self.steps = [{"calls": [{"name": "ask_user", "args": {"question": "有两个账号吗？"}}]}, {"text": "好的"}, {"text": "收工"}]
        code, out, err = self.main(["run", "--target", self.base, "--sessions", str(self.sessions)], stdin={"return_value": "有，账号 B"})
        self.assertEqual((code, err), (0, ""), out)
        self.assertIn("任务暂停，等你的回答：有两个账号吗？", out)
        task = TaskStore(self.sessions).list()[0]
        self.assertEqual((task.status, task.outcome, task.round), ("finished", "done", 3))
        record = transcript_of(self.sessions, task.id)
        self.assertEqual(len(record), 4)
        self.assertEqual({k: record[1][k] for k in ("question", "answer")}, {"question": "有两个账号吗？", "answer": "有，账号 B"})

    def test_run_without_stdin_stays_paused_and_can_be_resumed(self):
        self.steps = [{"calls": [{"name": "ask_user", "args": {"question": "有两个账号吗？"}}]}, {"text": "好的"}, {"text": "收工"}]
        code, out, err = self.main(["run", "--target", self.base, "--sessions", str(self.sessions)], stdin={"side_effect": EOFError})
        self.assertEqual((code, err), (1, ""), out)
        self.assertIn("没有可读的标准输入，任务保持暂停", out)
        task = TaskStore(self.sessions).list()[0]
        self.assertEqual(task.status, "paused")
        self.assertIn(f"接着跑：python -m trocar run --resume {task.id} --sessions {self.sessions}", out)
        self.steps = self.steps[1:]                                           # 续做从暂停的地方往后走
        code, out, err = self.main(["run", "--resume", task.id, "--sessions", str(self.sessions), "--credentials", "Cookie: sid=x"], stdin={"return_value": "账号 B"})
        self.assertEqual((code, err), (0, ""), out)
        self.assertIn(f"续做任务 {task.id}", out)
        after = TaskStore(self.sessions).load(task.id)
        self.assertEqual((after.status, after.round), ("finished", 3))
        self.assertEqual([r["resumed"] for r in transcript_of(self.sessions, task.id) if "resumed" in r], ["从板上重新起"])
        self.assertEqual(len(TaskStore(self.sessions).list()), 1)            # 续做不新建任务

    def test_run_max_rounds(self):
        self.llm_factory = ForeverLLM
        code, out, err = self.main(["run", "--target", self.base, "--max-rounds", "3", "--sessions", str(self.sessions)])
        self.assertEqual((code, err), (1, ""), out)
        self.assertIn("finished / max_rounds　轮次 3", out)
        task = TaskStore(self.sessions).list()[0]
        self.assertEqual(task.round, 3)
        self.assertIn(f"接着跑：python -m trocar run --resume {task.id}", out)

    def test_run_argument_errors(self):
        for argv, needle in [(["run"], "新建任务要给 --target"), (["run", "--target", " "], "新建任务要给 --target"),
                             (["run", "--resume", "nope"], "没有任务 'nope'")]:
            code, out, err = self.main(argv + ["--sessions", str(self.sessions)])
            self.assertEqual((code, needle in err), (2, True), (argv, err))
        self.assertEqual(TaskStore(self.sessions).list(), [])

    def test_run_without_model_config(self):
        real = lambda args: Service(args.root, args.sessions, llm_config=cli._llm_config(args))   # noqa: E731
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(cli, "_service", real), mock.patch.dict(os.environ, clean_env(), clear=True), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["run", "--target", "https://x.example", "--sessions", str(self.sessions)])
        self.assertEqual(code, 2)
        self.assertIn("错误：没配模型", err.getvalue())
        self.assertEqual(TaskStore(self.sessions).list(), [])

    def test_llm_settings_come_from_env(self):
        args = argparse.Namespace(llm_api=None, llm_base_url=None, llm_model=None, llm_key=None)
        env = clean_env(TROCAR_LLM_API="openai", TROCAR_LLM_BASE_URL="http://127.0.0.1:1/v1/", TROCAR_LLM_MODEL="m", TROCAR_LLM_EXTRA='{"temperature": 0}')
        with mock.patch.dict(os.environ, env, clear=True):
            cfg = cli._llm_config(args)
        self.assertEqual((cfg.api, cfg.base_url, cfg.model, cfg.extra_body), ("openai", "http://127.0.0.1:1/v1", "m", {"temperature": 0}))
        with mock.patch.dict(os.environ, env, clear=True):
            cfg = cli._llm_config(argparse.Namespace(llm_api="anthropic", llm_base_url="http://y", llm_model=None, llm_key="k"))
        self.assertEqual((cfg.api, cfg.base_url, cfg.model, cfg.api_key), ("anthropic", "http://y", "m", "k"))   # 参数压过环境变量，没给的沿用

    def test_render(self):
        store = TaskStore(self.tmp / "s")
        t = Task.new("redteam", "10.0.0.0/24", task_id="r1")
        t.set_stage("打点", "达成", "ev.txt")
        store.save(t)
        code, out, err = self.main(["render", str(self.tmp / "s" / "r1")])
        self.assertEqual((code, err), (0, ""))
        self.assertTrue((self.tmp / "s" / "r1" / "dashboard.html").is_file())
        target = self.tmp / "elsewhere.html"
        code, out, err = self.main(["render", str(self.tmp / "s" / "r1"), "--out", str(target)])
        self.assertEqual((code, err), (0, ""))
        self.assertIn("Kill Chain", target.read_text(encoding="utf-8"))
        code, out, err = self.main(["render", str(self.tmp / "nope")])
        self.assertEqual(code, 2)
        self.assertIn("错误：", err)

    def test_version(self):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, clean_env(), clear=True), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as cm:
                cli.main(["--version"])
        self.assertEqual((cm.exception.code, out.getvalue().strip(), err.getvalue()), (0, f"trocar {__version__}", ""))
        with mock.patch.dict(os.environ, clean_env(), clear=True), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as cm:                   # 子命令必填
                cli.main([])
        self.assertEqual(cm.exception.code, 2)


class ServeTest(CliCase):
    """在线程里跑 serve，用真实 HTTP 访问，再关掉。"""

    def serve(self, argv, env=None):
        made, result = [], {}
        real_make = cli.make_server

        def capture(service, host="127.0.0.1", port=8000, allow_exposed=False):
            server = real_make(service, host, port, allow_exposed=allow_exposed)
            made.append(server)
            return server

        def go():
            with mock.patch.object(cli, "make_server", capture), mock.patch.object(cli, "_service", self.service), \
                    mock.patch.dict(os.environ, clean_env() if env is None else env, clear=True), \
                    contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
                result["out"], result["err"] = out, err
                result["code"] = cli.main(argv)
        thread = threading.Thread(target=go, daemon=True)
        thread.start()
        self.assertTrue(wait_until(lambda: made, timeout=10), result.get("err", io.StringIO()).getvalue())
        self.addCleanup(lambda: (made[0].shutdown(), made[0].server_close()))
        return made[0], thread, result

    def test_serve_and_create_from_the_dashboard(self):
        self.steps = []
        server, thread, result = self.serve(["serve", "--port", "0", "--sessions", str(self.tmp / "s")])
        url = f"http://127.0.0.1:{server.server_address[1]}"
        self.assertIn(f"trocar {__version__}　看板：{url}/", result["out"].getvalue())
        self.assertIn(str(self.tmp / "s"), result["out"].getvalue())
        self.assertEqual(get(url + "/health")[0], 200)
        self.assertEqual(post(url, "/tasks", {"mode": "hunt", "target": "https://x.example"}), (303, "/tasks/" + TaskStore(self.tmp / "s").list()[0].id))
        self.assertTrue(wait_until(lambda: "finished" in get(url + "/stamp")[1], timeout=10))
        server.shutdown()
        thread.join(5)
        self.assertEqual((result["code"], result["err"].getvalue()), (0, ""))

    def test_exposed_bind_refused_without_token(self):
        for extra in ({}, {"TROCAR_LOCAL_ONLY": "0"}):
            code, out, err = self.main(["serve", "--host", "0.0.0.0", "--port", "0", "--sessions", str(self.tmp / "s")], env=clean_env(**extra))
            self.assertEqual((code, "必须设置口令" in err), (2, True), err)
        server, thread, result = self.serve(["serve", "--host", "0.0.0.0", "--port", "0", "--sessions", str(self.tmp / "s")], env=clean_env(TROCAR_LOCAL_ONLY="1"))
        self.assertIn("没设口令，只接受通过本机地址访问", result["out"].getvalue())
        url = f"http://127.0.0.1:{server.server_address[1]}"
        self.assertEqual(get(url)[0], 200)
        self.assertEqual(get(url, {"Host": "evil.example"})[0], 403)
        server.shutdown()
        thread.join(5)

    def test_token_from_env(self):
        server, thread, result = self.serve(["serve", "--host", "0.0.0.0", "--port", "0", "--sessions", str(self.tmp / "s")], env=clean_env(TROCAR_TOKEN="envtok"))
        url = f"http://127.0.0.1:{server.server_address[1]}"
        self.assertIn(f"看板：http://127.0.0.1:{server.server_address[1]}/?token=envtok", result["out"].getvalue())
        self.assertIn("所有请求都要带口令", result["out"].getvalue())
        self.assertEqual(get(url)[0], 401)
        self.assertEqual(get(url + "/?token=envtok")[0], 200)
        self.assertEqual(get(url + "/?token=envtok", {"Host": "192.168.1.5:8000"})[0], 200)
        server.shutdown()
        thread.join(5)

    def test_token_flag_wins_over_env(self):
        server, thread, result = self.serve(["serve", "--host", "0.0.0.0", "--port", "0", "--token", "flagtok", "--sessions", str(self.tmp / "s")], env=clean_env(TROCAR_TOKEN="envtok"))
        url = f"http://127.0.0.1:{server.server_address[1]}"
        self.assertEqual(get(url + "/?token=envtok")[0], 401)
        self.assertEqual(get(url + "/?token=flagtok")[0], 200)
        server.shutdown()
        thread.join(5)


class DockerfileTest(TempDirCase):
    def image_layout(self) -> Path:
        """照着 Dockerfile 的 COPY 行，在一个空目录里摆出镜像里的文件布局。"""
        text = (REPO / "Dockerfile").read_text(encoding="utf-8")
        copies = [line.split()[1:-1] for line in text.splitlines() if line.startswith("COPY ")]
        self.assertEqual(len(copies), 3)   # 公开版镜像只有引擎、skills/ 和 README：方法论由用户自己放进来
        image = self.tmp / "image"
        for srcs in copies:
            for src in srcs:
                self.assertTrue((REPO / src).exists(), src)
                if (REPO / src).is_dir():
                    shutil.copytree(REPO / src, image / src, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
                else:
                    (image / src).parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy(REPO / src, image / src)
        self.assertEqual(sorted(p.name for p in image.iterdir()), ["README.md", "skills", "trocar"])
        for gone in ("tests", "attic", "packages", "sessions", "Dockerfile"):
            self.assertFalse((image / gone).exists(), gone)
        return image

    def test_dockerfile_shape(self):
        text = (REPO / "Dockerfile").read_text(encoding="utf-8")
        lines = text.splitlines()
        self.assertIn('ENTRYPOINT ["python", "-m", "trocar"]', lines)        # 入口不写死子命令：容器里也能 run / render
        self.assertIn('CMD ["serve", "--host", "0.0.0.0", "--port", "8000"]', lines)
        self.assertIn("USER trocar", lines)
        self.assertTrue(any(line.startswith("HEALTHCHECK") for line in lines))
        self.assertIn("urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)", text)
        for env in ("TROCAR_ROOT=/app", "TROCAR_SESSIONS=/data/sessions"):
            self.assertIn(env, text)
        self.assertNotIn("pip install", text)                               # 引擎只用标准库
        self.assertIn("VOLUME", text)
        ignore = (REPO / ".dockerignore").read_text(encoding="utf-8").split()
        for name in ("tests", "attic", "sessions", "packages", ".git"):
            self.assertIn(name, ignore)
        self.assertIn('trocar = "trocar.__main__:main"', (REPO / "pyproject.toml").read_text(encoding="utf-8"))

    def test_image_layout_runs_like_a_container(self):
        image = self.image_layout()
        version = subprocess.run([sys.executable, "-m", "trocar", "--version"], cwd=image, env=clean_env(), capture_output=True, timeout=30)
        self.assertEqual((version.returncode, version.stdout.decode("utf-8").strip()), (0, f"trocar {__version__}"))
        entry = [sys.executable, "-m", "trocar", "serve", "--host", "0.0.0.0", "--port"]   # 镜像里 ENTRYPOINT + CMD
        denied = subprocess.run(entry + ["0"], cwd=image, env=clean_env(), capture_output=True, timeout=30)
        self.assertEqual(denied.returncode, 2)
        self.assertIn("必须设置口令", denied.stderr.decode("utf-8"))           # 既没口令也没声明只给本机：起不来
        port = free_port()
        proc = subprocess.Popen(entry + [str(port)], cwd=image, env=clean_env(TROCAR_LOCAL_ONLY="1", TROCAR_SESSIONS=str(self.tmp / "data")),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            url = f"http://127.0.0.1:{port}"
            self.assertTrue(wait_until(lambda: get(url + "/health")[0] == 200, timeout=20), "按容器入口没起来")
            self.assertEqual(json.loads(get(url + "/health")[1]), {"ok": True, "version": __version__, "tasks": 0})
            self.assertEqual(get(url)[0], 200)
            self.assertEqual(get(url + "/static/dashboard.css")[0], 200)
            self.assertEqual(get(url, {"Host": "evil.example"})[0], 403)   # 没口令就查 Host：DNS 重绑定进不来
            st, body = post_raw(url, "/tasks", {"mode": "hunt", "target": "https://x.example"})
            self.assertEqual((st, "模型没配好" in body), (503, True))      # curl 这类客户端不带 Origin 也放行；没配模型就明说，不留半截任务
            self.assertEqual(json.loads(get(url + "/health")[1])["tasks"], 0)
        finally:
            proc.terminate()
            proc.wait(timeout=10)
            proc.stdout.close()
            proc.stderr.close()
        self.assertTrue((self.tmp / "data").is_dir())                     # 任务目录落在 TROCAR_SESSIONS 指的卷上

    def test_cli_tools_work_in_the_image_layout(self):
        image = self.image_layout()
        ran = subprocess.run([sys.executable, "-m", "trocar", "run", "--target", "https://x.example"], cwd=image, env=clean_env(), capture_output=True, timeout=30)
        self.assertEqual((ran.returncode, "没配模型" in ran.stderr.decode("utf-8")), (2, True))   # 覆盖 CMD 就能当命令行工具用


if __name__ == "__main__":
    unittest.main()
