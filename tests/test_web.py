"""Web 服务：路由、Host 校验、口令、跨站防护、新建 / 回答 / 停止 / 续跑、模型没配好时的页面。"""
from __future__ import annotations

import http.client
import json
import sys
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request

from helpers import STRAY, Target, TempDirCase, unbalanced, wait_until

from trocar import __version__
from trocar.llm import LLMConfig, ScriptedLLM
from trocar.web import Service, make_server


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):
        return None


class WebCase(TempDirCase):
    def setUp(self):
        super().setUp()
        self.tg = Target()
        self.tg.__enter__()
        self.addCleanup(self.tg.__exit__, None, None, None)
        self.servers = []
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())   # 直连，不看系统代理

    def start(self, service, host="127.0.0.1", **kw):
        server = make_server(service, host, 0, **kw)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.servers.append(server)
        return server, f"http://127.0.0.1:{server.server_address[1]}"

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
                return resp.status, resp.read().decode("utf-8"), dict(resp.headers)
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8", "replace"), dict(e.headers)


class ReadRoutesTest(WebCase):
    def setUp(self):
        super().setUp()
        self.svc = Service(llm=ScriptedLLM([]), sessions=self.tmp / "s")
        _, self.url = self.start(self.svc)

    def test_pages_and_health(self):
        st, body, headers = self.call(self.url)
        self.assertEqual(st, 200)
        self.assertIn("新建任务", body)
        self.assertIn("还没有任务", body)
        self.assertEqual(headers["Content-Type"], "text/html; charset=utf-8")
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertTrue(headers["Server"].startswith("trocar/"))
        self.assertEqual(unbalanced(body), [])
        self.assertIsNone(STRAY.search(body))
        st, body, _ = self.call(self.url, path="/health")
        self.assertEqual((st, json.loads(body)), (200, {"ok": True, "version": headers["Server"].split()[0].split("/")[1], "tasks": 0}))
        st, css, headers = self.call(self.url, path="/static/dashboard.css")
        self.assertEqual((st, headers["Content-Type"]), (200, "text/css; charset=utf-8"))
        self.assertIn(".panel", css)
        self.assertEqual(self.call(self.url, path="/stamp")[1], "")
        self.assertEqual(self.call(self.url, path="/index.html")[0], 200)

    def test_unknown_paths(self):
        for path in ("/nope", "/tasks/nope", "/tasks/..%2F..%2Fx", "/tasks/%2e%2e", "/tasks/a/b/c", "/static/../pyproject.toml", "/Dockerfile"):
            self.assertEqual(self.call(self.url, path=path)[0], 404, path)
        self.assertNotIn("[project]", self.call(self.url, path="/pyproject.toml")[1])

    def test_host_header_check(self):
        port = self.servers[0].server_address[1]
        for host in ("evil.example:8000", "127.0.0.1.evil.com", "evil.example", "", "localhost.evil.com"):
            self.assertEqual(self.call(self.url, headers={"Host": host})[0], 403, host)
        for host in (f"127.0.0.1:{port}", "127.0.0.1", f"localhost:{port}", f"LOCALHOST:{port}", f"[::1]:{port}"):
            self.assertEqual(self.call(self.url, headers={"Host": host})[0], 200, host)
        self.assertEqual(self.call(self.url, "POST", "/tasks", {"mode": "hunt", "target": "https://x.example"}, {"Host": "evil.example:8000"})[0], 403)


class WriteRoutesTest(WebCase):
    def setUp(self):
        super().setUp()
        base = self.tg.base
        steps = [
            {"calls": [{"name": "http_request", "args": {"url": base + "/"}}]},
            {"calls": [{"name": "ask_user", "args": {"question": "给个账号？"}}]},
            {"calls": [{"name": "board_update", "args": {"op": "add_fact", "text": "首页 200", "evidence": "http.log#1"}},
                       {"name": "finish", "args": {"outcome": "done", "summary": "看完了", "next_step": "换接口"}}]},
        ]
        self.svc = Service(llm=ScriptedLLM(steps), sessions=self.tmp / "s")
        _, self.url = self.start(self.svc)
        self.origin = {"Origin": self.url}

    def create(self, **fields):
        return self.call(self.url, "POST", "/tasks", {"mode": "pentest", "target": self.tg.base, **fields}, self.origin)

    def test_create_pause_answer_finish(self):
        st, _, headers = self.create(credentials="Cookie: sid=SECRET")
        self.assertEqual(st, 303)
        loc = headers["Location"]
        self.assertRegex(loc, r"^/tasks/pentest-\d{8}-127-0-0-1-\d+$")
        tid = loc.rsplit("/", 1)[-1]
        self.assertTrue(wait_until(lambda: self.svc.get(tid).status == "paused"))
        self.assertIn("Cookie: sid=SECRET", self.svc.runners[tid].llm.calls[0]["system"])   # 表单里的凭据真的进了提示词
        st, page, _ = self.call(self.url, path=loc)
        self.assertEqual(st, 200)
        self.assertIn("给个账号？", page)
        self.assertIn(f'action="{loc}/answer"', page)
        self.assertEqual(unbalanced(page), [])
        self.assertNotIn("SECRET", page)
        st, _, headers = self.call(self.url, "POST", loc + "/answer", {"answer": "账号A", "scope": "extra.example.com, 10.0.0.0/24"}, self.origin)
        self.assertEqual((st, headers["Location"]), (303, loc))
        task = self.svc.get(tid)
        self.assertIn("extra.example.com", task.scope)                   # 回答时授予的新范围进了任务
        self.assertIn("10.0.0.0/24", task.scope)
        self.assertTrue(wait_until(lambda: self.svc.get(tid).status == "finished"))
        msgs = self.svc.runners[tid].llm.calls[-1]["messages"]
        self.assertTrue(any("授权范围已更新" in m["content"] for m in msgs if m["role"] == "tool"),
                        "续跑轮的 llm 消息里没有范围更新：" + json.dumps(msgs[-4:], ensure_ascii=False)[:900])
        st, page, _ = self.call(self.url, path=loc)
        self.assertIn("继续跑", page)
        self.assertIn("已结束 · 完成", page)
        self.assertIn("看完了", page)
        st, body, _ = self.call(self.url, path=loc + "/board.json")
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body)["facts"][0]["text"], "首页 200")
        st, body, _ = self.call(self.url, path=loc + "/transcript")
        self.assertIn("账号A", body)
        self.assertNotIn("SECRET", body)
        self.assertRegex(self.call(self.url, path=loc + "/stamp")[1], r"^\d+:3:finished:0:1:0:2$")
        st, index, _ = self.call(self.url)
        self.assertIn("1 个任务", index)
        self.assertIn(f'href="{loc}"', index)
        self.assertIn(self.svc.stamp(), index)                            # 页面里嵌的状态戳和接口给的一致，自动刷新才对得上

    def test_continue_after_finish(self):
        _, _, headers = self.create()
        loc, tid = headers["Location"], headers["Location"].rsplit("/", 1)[-1]
        self.assertTrue(wait_until(lambda: self.svc.get(tid).status == "paused"))
        self.call(self.url, "POST", loc + "/answer", {"answer": "账号A"}, self.origin)
        self.assertTrue(wait_until(lambda: self.svc.get(tid).status == "finished"))
        self.call(self.url, "POST", loc + "/answer", {"answer": "再看看 /api/order"}, self.origin)   # 结束了也能接着跑
        self.assertTrue(wait_until(lambda: self.svc.get(tid).status == "finished" and self.svc.get(tid).round >= 4))
        task = self.svc.get(tid)
        self.assertEqual((task.status, task.round), ("finished", 4))
        self.assertGreater(task.max_rounds, 60)                           # 续跑放宽轮次上限
        self.assertEqual(self.call(self.url, "POST", "/tasks/nope/answer", {"answer": "x"}, self.origin)[0], 404)

    def test_stop_button(self):
        sleep = f'"{sys.executable}" -c "import time; time.sleep(3)"'
        svc = Service(llm=ScriptedLLM([{"calls": [{"name": "run_command", "args": {"command": sleep}}]}]), sessions=self.tmp / "s2")
        _, url = self.start(svc)
        st, _, headers = self.call(url, "POST", "/tasks", {"mode": "redteam", "target": self.tg.base}, {"Origin": url})
        loc, tid = headers["Location"], headers["Location"].rsplit("/", 1)[-1]
        st, page, _ = self.call(url, path=loc)
        self.assertIn(f'action="{loc}/stop"', page)
        self.assertIn("Kill Chain", page)
        self.assertTrue(wait_until(lambda: svc.runners[tid].task.round == 1))   # 第一轮的工具（睡 3 秒）正在跑
        self.assertEqual(self.call(url, "POST", loc + "/stop", {}, {"Origin": url})[0], 303)
        self.assertTrue(wait_until(lambda: svc.get(tid).status == "stopped", timeout=10))
        self.assertEqual(self.call(url, "POST", loc + "/stop", {}, {"Origin": url})[0], 303)   # 已经停了再点：没事

    def test_json_body_scope_and_validation(self):
        raw = json.dumps({"mode": "audit", "target": "D:/src/app", "max_rounds": 5, "scope": ["a.example.com", "*.b.example.com"]}).encode()
        st, _, headers = self.call(self.url, "POST", "/tasks", raw, {"Content-Type": "application/json", **self.origin})
        self.assertEqual(st, 303)
        task = self.svc.get(headers["Location"].rsplit("/", 1)[-1])
        self.assertEqual((task.mode, task.target, task.max_rounds, task.scope), ("audit", "D:/src/app", 5, ["a.example.com", "*.b.example.com"]))
        st, _, headers = self.call(self.url, "POST", "/tasks", {"mode": "pentest", "target": self.tg.base, "scope": "a.example.com, *.b.example.com；10.0.0.0/24"}, self.origin)
        self.assertEqual(self.svc.get(headers["Location"].rsplit("/", 1)[-1]).scope, ["a.example.com", "*.b.example.com", "10.0.0.0/24"])   # 全角分号也拆开
        self.assertEqual(self.create(target="")[0], 400)                  # 目标不能为空
        self.assertEqual(self.create(max_rounds="many")[0], 400)          # 轮次不是数字
        self.assertIn("参数不对", self.create(max_rounds="many")[1])
        self.assertEqual(self.call(self.url, "POST", "/nope", {}, self.origin)[0], 404)
        self.assertEqual(self.call(self.url, "POST", "/tasks/x/zzz", {}, self.origin)[0], 404)

    def test_cross_site_posts_are_refused(self):
        before = len(self.svc.list_tasks())
        form = {"mode": "hunt", "target": "https://x.example"}
        for headers in ({"Origin": "http://evil.example"}, {"Origin": "null"}, {"Sec-Fetch-Site": "cross-site"},
                        {"Sec-Fetch-Site": "same-site"}, {"Origin": "https://127.0.0.1:1"}):
            st, body, _ = self.call(self.url, "POST", "/tasks", form, headers)
            self.assertEqual((st, "跨站" in body), (403, True), headers)
        self.assertEqual(len(self.svc.list_tasks()), before)             # 被拒的请求没建出任务
        self.assertEqual(self.call(self.url, "POST", "/tasks", form, {"Origin": self.url, "Sec-Fetch-Site": "same-origin"})[0], 303)
        self.assertEqual(self.call(self.url, "POST", "/tasks", form)[0], 303)   # 不带这些头的客户端（curl、脚本）照常
        self.assertEqual(self.call(self.url, "POST", "/tasks", form, {"Sec-Fetch-Site": "none"})[0], 303)

    def test_rejected_post_does_not_poison_the_keep_alive_connection(self):
        """浏览器会复用连接：被拒的 POST 的请求体必须先排空，同一个连接上的下一个请求才不会被当成垃圾。"""
        port = self.servers[0].server_address[1]
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        body = urllib.parse.urlencode({"mode": "hunt", "target": "https://x.example", "pad": "x" * 5000}).encode()
        plain = {"Content-Type": "application/x-www-form-urlencoded"}
        try:
            for extra in ({"Origin": "http://evil.example"}, {"Sec-Fetch-Site": "cross-site"}):
                conn.request("POST", "/tasks", body=body, headers={**plain, **extra})
                resp = conn.getresponse()
                self.assertEqual(resp.status, 403)
                self.assertEqual(resp.read().decode("utf-8"), "拒绝跨站提交：只接受从看板页面发起的操作。")
                conn.request("GET", "/health")
                resp = conn.getresponse()
                self.assertEqual(json.loads(resp.read()), {"ok": True, "version": __version__, "tasks": 0})
            conn.request("POST", "/nope", body=body, headers={**plain, "Origin": self.url})   # 没有这个接口：404，同样先排空
            resp = conn.getresponse()
            self.assertEqual((resp.status, resp.read().decode("utf-8")), (404, "没有这个接口"))
            conn.request("POST", "/tasks", body=body[:0], headers={**plain, "Origin": self.url})   # 空请求体
            resp = conn.getresponse()
            self.assertEqual(resp.status, 400)                            # 目标不能为空
            resp.read()
            conn.request("GET", "/health")
            resp = conn.getresponse()
            self.assertEqual(json.loads(resp.read())["ok"], True)
        finally:
            conn.close()

    def test_model_misconfiguration_gives_a_page(self):
        svc = Service(llm_config=LLMConfig(), sessions=self.tmp / "s3")
        _, url = self.start(svc)
        st, body, _ = self.call(url, "POST", "/tasks", {"mode": "hunt", "target": "https://x.example"}, {"Origin": url})
        self.assertEqual(st, 503)
        self.assertIn("模型没配好", body)
        self.assertIn("没配模型", body)
        self.assertIn("返回任务总览", body)
        self.assertIn('href="/"', body)
        self.assertEqual(unbalanced(body), [])
        self.assertEqual(svc.list_tasks(), [])                           # 不留半截任务


class TokenTest(WebCase):
    def setUp(self):
        super().setUp()
        self.svc = Service(llm=ScriptedLLM([]), sessions=self.tmp / "s", token="s3cret")
        _, self.url = self.start(self.svc)
        self.origin = {"Origin": self.url}

    def test_token_required_on_every_route(self):
        for path in ("/", "/stamp", "/tasks/x", "/static/dashboard.css", "/tasks/x/board.json"):
            self.assertEqual(self.call(self.url, path=path)[0], 401, path)
        self.assertIn("需要口令", self.call(self.url)[1])
        self.assertEqual(self.call(self.url, "POST", "/tasks", {"mode": "hunt", "target": "https://x.example"}, self.origin)[0], 401)
        self.assertEqual(self.call(self.url, path="/?token=wrong")[0], 401)
        self.assertEqual(self.call(self.url, path="/?token=s3cre")[0], 401)
        st, page, _ = self.call(self.url, path="/?token=s3cret")
        self.assertEqual(st, 200)
        self.assertIn('<input type="hidden" name="token" value="s3cret">', page)
        self.assertEqual(self.call(self.url, headers={"Authorization": "Bearer s3cret"})[0], 200)
        self.assertEqual(self.call(self.url, headers={"Authorization": "bearer s3cret", "Host": "192.168.1.5:8000"})[0], 200)   # 带口令时不限制 Host

    def test_health_needs_no_token_but_says_less(self):
        self.assertEqual(json.loads(self.call(self.url, path="/health")[1]), {"ok": True})   # 容器里的健康检查不带口令
        full = json.loads(self.call(self.url, path="/health?token=s3cret")[1])
        self.assertEqual((full["ok"], "tasks" in full, "version" in full), (True, True, True))

    def test_token_follows_redirects_and_pages(self):
        st, _, headers = self.call(self.url, "POST", "/tasks?token=s3cret", {"mode": "hunt", "target": "https://x.example"}, self.origin)
        self.assertEqual(st, 303)
        loc = headers["Location"]
        tid = loc.split("?")[0].rsplit("/", 1)[-1]
        self.assertRegex(loc, r"^/tasks/hunt-\d{8}-x-example\?token=s3cret$")
        self.assertTrue(wait_until(lambda: self.svc.get(tid).status == "finished"))
        st, page, _ = self.call(self.url, path=loc)                     # Location 里带着口令，直接打开就行
        self.assertEqual(st, 200)
        self.assertIn(f'action="{loc.split("?")[0]}/answer">', page)
        self.assertIn('<input type="hidden" name="token" value="s3cret">', page)
        st, page, _ = self.call(self.url, path="/?token=s3cret")
        self.assertIn(f'href="{loc}"', page)
        self.assertEqual(self.call(self.url, "POST", loc + "&x=1", {}, self.origin)[0], 404)   # 往任务页本身 POST 不是接口


class ExposureTest(WebCase):
    def test_binding_non_loopback_needs_token_or_explicit_local_only(self):
        svc = Service(llm=ScriptedLLM([]), sessions=self.tmp / "s")
        with self.assertRaisesRegex(ValueError, "必须设置口令"):
            make_server(svc, "0.0.0.0", 0)
        with self.assertRaises(ValueError):
            make_server(svc, "192.168.1.5", 0)
        s1 = make_server(svc, "127.0.0.1", 0)
        self.assertEqual(s1.strict_host, True)
        s2 = make_server(Service(llm=ScriptedLLM([]), sessions=self.tmp / "s", token="t"), "0.0.0.0", 0)
        self.assertEqual(s2.strict_host, False)
        for s in (s1, s2):
            s.server_close()   # 只查属性不 serve 也要关：不关就漏一个监听 socket（ResourceWarning）

    def test_local_only_container_mode_keeps_host_check(self):
        svc = Service(llm=ScriptedLLM([]), sessions=self.tmp / "s")
        server, url = self.start(svc, "0.0.0.0", allow_exposed=True)    # 容器里的样子：监听 0.0.0.0，端口只映射给本机，没口令
        self.assertTrue(server.strict_host)
        self.assertEqual(self.call(url)[0], 200)
        self.assertEqual(json.loads(self.call(url, path="/health")[1])["tasks"], 0)
        self.assertEqual(self.call(url, headers={"Host": "evil.example"})[0], 403)   # DNS 重绑定进不来
        self.assertEqual(self.call(url, "POST", "/tasks", {"mode": "hunt", "target": "https://x.example"},
                                   {"Host": "evil.example", "Origin": "http://evil.example"})[0], 403)

    def test_token_mode_ignores_host_but_keeps_origin_check(self):
        svc = Service(llm=ScriptedLLM([]), sessions=self.tmp / "s", token="t")
        server, url = self.start(svc, "0.0.0.0")
        self.assertFalse(server.strict_host)
        self.assertEqual(self.call(url, path="/?token=t", headers={"Host": "192.168.1.5:8000"})[0], 200)
        self.assertEqual(self.call(url, "POST", "/tasks?token=t", {"mode": "hunt", "target": "https://x.example"},
                                   {"Host": "192.168.1.5:8000", "Origin": "http://192.168.1.5:8000"})[0], 303)
        self.assertEqual(self.call(url, "POST", "/tasks?token=t", {"mode": "hunt", "target": "https://x.example"},
                                   {"Host": "192.168.1.5:8000", "Origin": "http://evil.example"})[0], 403)


if __name__ == "__main__":
    unittest.main()
