"""模型调用：两种协议的请求 / 响应形状、重试与报错（密钥不外露）、配置读取、回环不走代理、脚本模型。"""
from __future__ import annotations

import json
import os
import socket
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from helpers import TempDirCase

from trocar.llm import (AnthropicLLM, LLM, LLMConfig, LLMError, OpenAILLM, Response, ScriptedLLM, ToolCall, ToolSpec, _as_args, make_llm)
from trocar.tools import tool_specs

ANTHROPIC_OK = {"content": [{"type": "text", "text": "好的"}, {"type": "tool_use", "id": "toolu_1", "name": "board_view", "input": {"op": "x"}}],
                "stop_reason": "tool_use", "usage": {"input_tokens": 10, "output_tokens": 5}}
OPENAI_OK = {"choices": [{"message": {"role": "assistant", "content": "好的",
                                      "tool_calls": [{"id": "call_1", "type": "function", "function": {"name": "board_view", "arguments": "{\"op\": \"x\"}"}}]},
                         "finish_reason": "tool_calls"}],
             "usage": {"prompt_tokens": 10, "completion_tokens": 5}}


class FakeAPI(ThreadingHTTPServer):
    """假的模型接口：两种协议各一份默认响应，也可以按剧本逐个给（状态码 + 响应体）。记下收到的每个请求。"""

    def __init__(self, script=None):
        self.script = list(script or [])
        self.requests: list[dict] = []
        super().__init__(("127.0.0.1", 0), FakeAPI.Handler)
        self.thread = threading.Thread(target=self.serve_forever, daemon=True)

    @property
    def base(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}"

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.shutdown()
        self.server_close()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            try:
                body = json.loads(raw)
            except json.JSONDecodeError:
                body = raw.decode("utf-8", "replace")
            self.server.requests.append({"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()}, "body": body})
            item = self.server.script.pop(0) if self.server.script else {"code": 200, "body": None}
            payload = item["body"](self.server) if callable(item["body"]) else item["body"]
            if payload is None:
                payload = ANTHROPIC_OK if self.path.startswith("/v1/messages") else OPENAI_OK
            data = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
            self.send_response(item.get("code", 200))
            self.send_header("Content-Type", item.get("ctype", "application/json"))
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)


class FakeAPICase(TempDirCase):
    def setUp(self):
        super().setUp()
        self.api = FakeAPI()
        self.api.__enter__()
        self.addCleanup(self.api.__exit__, None, None, None)


class AnthropicProtocolTest(FakeAPICase):
    def llm(self, **kw):
        return make_llm(LLMConfig(api="anthropic", base_url=self.api.base, model="m1", api_key="k-secret", **kw))

    def test_request_and_response_shape(self):
        llm = self.llm(extra_body={"temperature": 0.2})
        self.assertIsInstance(llm, AnthropicLLM)
        msgs = llm.initial_messages("开始")
        resp = llm.chat("系统提示", msgs, tool_specs())
        self.assertEqual(resp.text, "好的")
        self.assertEqual([(c.id, c.name, c.args) for c in resp.tool_calls], [("toolu_1", "board_view", {"op": "x"})])
        self.assertFalse(resp.done)
        self.assertEqual(resp.usage["input_tokens"], 10)
        req = self.api.requests[0]
        self.assertEqual(req["path"], "/v1/messages")
        b = req["body"]
        self.assertEqual((b["model"], b["max_tokens"], b["system"]), ("m1", 4096, "系统提示"))
        self.assertEqual(b["messages"], [{"role": "user", "content": "开始"}])
        self.assertEqual(b["tools"][0]["name"], "board_view")
        self.assertEqual(b["tools"][0]["input_schema"]["type"], "object")
        self.assertNotIn("parameters", b["tools"][0])            # 不混进 OpenAI 的字段名
        self.assertEqual(b["temperature"], 0.2)
        self.assertEqual(req["headers"]["x-api-key"], "k-secret")
        self.assertEqual(req["headers"]["authorization"], "Bearer k-secret")
        self.assertEqual(req["headers"]["anthropic-version"], "2023-06-01")
        self.assertEqual(req["headers"]["content-type"], "application/json")
        llm.append_assistant(msgs, resp)
        llm.append_tool_results(msgs, [(resp.tool_calls[0], "板内容")])
        llm.append_user(msgs, "继续")
        llm.chat("系统提示", msgs, tool_specs())
        self.assertEqual(self.api.requests[1]["body"]["messages"], [
            {"role": "user", "content": "开始"},
            {"role": "assistant", "content": ANTHROPIC_OK["content"]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_1", "content": "板内容"}]},
            {"role": "user", "content": "继续"}])

    def test_response_variants(self):
        llm = self.llm()
        self.api.script = [{"body": {"content": "纯文本"}}]
        resp = llm.chat("s", [], [])
        self.assertEqual((resp.text, resp.done), ("纯文本", True))
        self.api.script = [{"body": {"content": [{"type": "tool_use", "name": "http_request", "input": "{\"url\": \"http://a\"}"},   # input 是字符串、没 id
                                                  {"type": "tool_use", "name": "run_command", "input": "不是 json"}]}}]
        resp = llm.chat("s", [], [])
        self.assertEqual([(c.id, c.args) for c in resp.tool_calls], [("toolu_0", {"url": "http://a"}), ("toolu_1", {"value": "不是 json"})])
        self.api.script = [{"body": {"content": []}}]
        self.assertTrue(llm.chat("s", [], []).done)


class OpenAIProtocolTest(FakeAPICase):
    def llm(self, **kw):
        return make_llm(LLMConfig(api="openai", base_url=self.api.base + "/v4", model="gpt-x", api_key="k-secret", **kw))

    def test_request_and_response_shape(self):
        llm = self.llm()
        self.assertIsInstance(llm, OpenAILLM)
        msgs = llm.initial_messages("开始")
        resp = llm.chat("系统提示", msgs, tool_specs())
        self.assertEqual(resp.text, "好的")
        self.assertEqual([(c.id, c.name, c.args) for c in resp.tool_calls], [("call_1", "board_view", {"op": "x"})])
        req = self.api.requests[0]
        self.assertEqual(req["path"], "/v4/chat/completions")
        b = req["body"]
        self.assertEqual(b["messages"], [{"role": "system", "content": "系统提示"}, {"role": "user", "content": "开始"}])
        self.assertEqual(b["tools"][0]["type"], "function")
        self.assertEqual(b["tools"][0]["function"]["name"], "board_view")
        self.assertEqual(b["tools"][0]["function"]["parameters"]["type"], "object")
        self.assertEqual(req["headers"]["authorization"], "Bearer k-secret")
        self.assertNotIn("x-api-key", req["headers"])
        llm.append_assistant(msgs, resp)
        llm.append_tool_results(msgs, [(resp.tool_calls[0], "板内容")])
        llm.chat("系统提示", msgs, tool_specs())
        self.assertEqual(self.api.requests[1]["body"]["messages"][2:], [      # 前两条是 system 和最初的 user
            {"role": "assistant", "content": "好的", "tool_calls": OPENAI_OK["choices"][0]["message"]["tool_calls"]},
            {"role": "tool", "tool_call_id": "call_1", "content": "板内容"}])

    def test_response_variants(self):
        llm = self.llm()
        self.api.script = [{"body": {"choices": [{"message": {"role": "assistant", "content": None, "reasoning_content": "想了想",
                                                                  "tool_calls": [{"function": {"name": "run_command", "arguments": "whoami"}}]}}]}}]
        resp = llm.chat("s", [], [])
        self.assertEqual(resp.text, "")
        self.assertEqual([(c.id, c.args) for c in resp.tool_calls], [("call_0", {"value": "whoami"})])
        msgs = llm.initial_messages("开始")
        llm.append_assistant(msgs, resp)
        self.assertEqual(msgs[-1]["reasoning_content"], "想了想")     # 有些接口要求原样带回推理内容
        self.assertEqual(msgs[-1]["content"], None)


class ErrorTest(FakeAPICase):
    def setUp(self):
        super().setUp()
        patch = mock.patch("trocar.llm.time.sleep")               # 重试之间的等待不真等
        patch.start()
        self.addCleanup(patch.stop)

    def llm(self, script, api="anthropic"):
        self.api.script = list(script)
        return make_llm(LLMConfig(api=api, base_url=self.api.base, model="m", api_key="k-secret"))

    def test_retries_then_succeeds(self):
        llm = self.llm([{"code": 429, "body": {"error": "slow down"}}, {"code": 502, "body": "bad gateway"}])
        self.assertEqual(llm.chat("s", [], []).text, "好的")
        self.assertEqual(len(self.api.requests), 3)

    def test_gives_up_after_three_tries(self):
        llm = self.llm([{"code": 503, "body": "down"}] * 3)
        with self.assertRaisesRegex(LLMError, "模型接口返回 503"):
            llm.chat("s", [], [])
        self.assertEqual(len(self.api.requests), 3)

    def test_client_error_is_not_retried_and_key_never_leaks(self):
        echo = "bad request: key k-secret rejected (Authorization: Bearer k-secret)"
        llm = self.llm([{"code": 400, "body": {"error": echo}}])
        with self.assertRaises(LLMError) as cm:
            llm.chat("s", [], [])
        self.assertEqual(len(self.api.requests), 1)
        self.assertIn("模型接口返回 400", str(cm.exception))
        self.assertIn(echo.replace("k-secret", "‹已隐去›"), str(cm.exception))
        self.assertNotIn("k-secret", str(cm.exception))            # 服务端把密钥回显在错误体里也不能透出来

    def test_error_envelope_and_bad_bodies(self):
        with self.assertRaisesRegex(LLMError, "模型接口报错"):
            self.llm([{"body": {"type": "error", "error": {"type": "overloaded_error", "message": "Overloaded"}}}]).chat("s", [], [])
        with self.assertRaisesRegex(LLMError, "不是 JSON"):
            self.llm([{"body": b"<html>502 Bad Gateway</html>", "ctype": "text/html"}]).chat("s", [], [])
        for body in ({"error": {"message": "no choices"}}, {"choices": []}, {"choices": "x"}, [1, 2]):
            with self.assertRaisesRegex(LLMError, "返回结构不对"):
                self.llm([{"body": body}], api="openai").chat("s", [], [])
        with self.assertRaises(LLMError):                          # 协议选错：拿 OpenAI 的解析器去读 Anthropic 的返回
            self.llm([{"body": ANTHROPIC_OK}], api="openai").chat("s", [], [])

    def test_unreachable(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        dead = s.getsockname()[1]
        s.close()
        llm = make_llm(LLMConfig(api="openai", base_url=f"http://user:pw@127.0.0.1:{dead}", model="m", api_key="k", timeout=3))
        with self.assertRaises(LLMError) as cm:
            llm.chat("s", [], [])
        self.assertIn("连不上模型接口", str(cm.exception))
        self.assertNotIn(":pw@", str(cm.exception))                # 地址里的用户名密码不外露


class ProxyTest(FakeAPICase):
    def test_loopback_bypasses_proxy(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        dead = s.getsockname()[1]
        s.close()
        env = {k: v for k, v in os.environ.items() if k.lower() != "no_proxy"}
        env.update({"HTTP_PROXY": f"http://127.0.0.1:{dead}", "HTTPS_PROXY": f"http://127.0.0.1:{dead}",
                    "http_proxy": f"http://127.0.0.1:{dead}", "https_proxy": f"http://127.0.0.1:{dead}"})
        with mock.patch.dict(os.environ, env, clear=True):
            llm = make_llm(LLMConfig(base_url=self.api.base, model="m", timeout=5))
            self.assertEqual(llm.chat("s", [], []).text, "好的")
        self.assertEqual(len(self.api.requests), 1)


class ConfigTest(unittest.TestCase):
    def test_from_env_and_overrides(self):
        env = {"TROCAR_LLM_API": " OpenAI ", "TROCAR_LLM_BASE_URL": "http://x.example/v1/", "TROCAR_LLM_API_KEY": " k ", "TROCAR_LLM_MODEL": " m ",
               "TROCAR_LLM_MAX_TOKENS": "1024", "TROCAR_LLM_TIMEOUT": "30", "TROCAR_LLM_EXTRA": '{"temperature": 0.3}'}
        cfg = LLMConfig.from_env(env)
        self.assertEqual((cfg.api, cfg.base_url, cfg.api_key, cfg.model, cfg.max_tokens, cfg.timeout, cfg.extra_body),
                         ("openai", "http://x.example/v1", "k", "m", 1024, 30, {"temperature": 0.3}))
        d = LLMConfig.from_env({})
        self.assertEqual((d.api, d.max_tokens, d.timeout, d.extra_body, d.base_url), ("anthropic", 4096, 180, {}, ""))
        o = LLMConfig.from_env(env, api="anthropic", base_url="http://y", model="", api_key=None)
        self.assertEqual((o.api, o.base_url, o.model, o.api_key), ("anthropic", "http://y", "m", "k"))   # 空值不覆盖环境变量
        with mock.patch.dict(os.environ, {"TROCAR_LLM_MODEL": "env-model"}):
            self.assertEqual(LLMConfig.from_env().model, "env-model")

    def test_validate(self):
        LLMConfig(base_url="http://x", model="m").validate()
        for cfg, needle in [(LLMConfig(api="gemini", base_url="http://x", model="m"), "TROCAR_LLM_API 只能是 anthropic 或 openai"),
                            (LLMConfig(), "没配模型"), (LLMConfig(base_url="http://x"), "没配模型"),
                            (LLMConfig(base_url="x.example", model="m"), "要以 http:// 或 https:// 开头")]:
            with self.assertRaisesRegex(LLMError, needle):
                cfg.validate()
        with self.assertRaises(LLMError):
            make_llm(LLMConfig())
        self.assertIsInstance(make_llm(LLMConfig(api="openai", base_url="http://x", model="m")), OpenAILLM)

    def test_bad_env_values(self):
        for env, needle in [({"TROCAR_LLM_MAX_TOKENS": "many"}, "模型配置读不出来"), ({"TROCAR_LLM_TIMEOUT": "later"}, "模型配置读不出来"),
                            ({"TROCAR_LLM_EXTRA": "{bad"}, "TROCAR_LLM_EXTRA 要是 JSON"), ({"TROCAR_LLM_EXTRA": "[1, 2]"}, "TROCAR_LLM_EXTRA 要是 JSON 对象")]:
            with self.assertRaisesRegex(LLMError, needle):
                LLMConfig.from_env(env)
        self.assertEqual(LLMConfig.from_env({"TROCAR_LLM_EXTRA": " "}).extra_body, {})


class HelpersTest(unittest.TestCase):
    def test_as_args(self):
        self.assertEqual(_as_args({"a": 1}), {"a": 1})
        self.assertEqual(_as_args('{"a": 1}'), {"a": 1})
        self.assertEqual(_as_args("裸字符串"), {"value": "裸字符串"})
        self.assertEqual(_as_args("42"), {"value": 42})
        self.assertEqual(_as_args(["x"]), {})
        self.assertTrue(Response().done)

    def test_base_methods(self):
        base = LLM(LLMConfig())                                        # 基类只定了接口：协议相关的部分必须由子类实现
        with self.assertRaises(NotImplementedError):
            base.chat("s", [], [])
        with self.assertRaises(NotImplementedError):
            base.append_tool_results([], [])
        msgs = []
        base.append_user(msgs, "x")
        self.assertEqual(msgs, [{"role": "user", "content": "x"}])


class ScriptedLLMTest(unittest.TestCase):
    def test_script_is_consumed_then_finishes(self):
        llm = ScriptedLLM([Response(text="想一想"),
                          {"calls": [{"name": "board_view", "args": {}}, {"id": "x1", "name": "http_request", "args": {"url": "http://a"}}]},
                          lambda: Response(tool_calls=[ToolCall("f", "finish", {"outcome": "done", "summary": "完"})])])
        self.assertTrue(llm.chat("s", [], []).done)
        r = llm.chat("s", [], [ToolSpec("board_view", "d", {})])
        self.assertEqual([(c.id, c.name) for c in r.tool_calls], [("call_0", "board_view"), ("x1", "http_request")])
        self.assertEqual(llm.calls[1]["tools"], ["board_view"])
        self.assertEqual(llm.chat("s", [], []).tool_calls[0].name, "finish")
        end = llm.chat("s", [], [])                                # 剧本用完：自动结束，不会空转
        self.assertEqual((end.tool_calls[0].name, end.tool_calls[0].args["summary"]), ("finish", "剧本用完，自动结束。"))
        self.assertEqual(len(llm.calls), 4)

    def test_records_context_and_formats_messages(self):
        llm = ScriptedLLM([{"calls": [{"name": "board_view", "args": {}}]}, {"text": "好"}])
        msgs = llm.initial_messages("开始")
        resp = llm.chat("系统", msgs, [ToolSpec("board_view", "d", {})])
        llm.append_assistant(msgs, resp)
        llm.append_tool_results(msgs, [(resp.tool_calls[0], "结果")])
        llm.append_user(msgs, "继续")
        self.assertEqual(msgs, [{"role": "user", "content": "开始"},
                                {"role": "assistant", "content": "", "tool_calls": [{"id": "call_0", "name": "board_view", "args": {}}]},
                                {"role": "tool", "tool_call_id": "call_0", "content": "结果"},
                                {"role": "user", "content": "继续"}])
        llm.chat("系统", msgs, [])
        self.assertEqual(len(llm.calls[0]["messages"]), 1)         # 每次记的是当时的样子
        self.assertEqual(len(llm.calls[1]["messages"]), 4)
        self.assertEqual(llm.calls[0]["system"], "系统")


if __name__ == "__main__":
    unittest.main()
