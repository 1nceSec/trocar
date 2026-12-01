"""调模型：一个可配置的动态调用。协议、地址、密钥、模型都来自配置，不绑定任何网关。只用标准库。

两种协议：
- anthropic：POST {base_url}/v1/messages（Anthropic Messages API 及兼容接口）
- openai：   POST {base_url}/chat/completions（OpenAI Chat Completions 及兼容接口，base_url 含 /v4 或 /v1 这类前缀）
"""
from __future__ import annotations

import copy
import ipaddress
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable


class LLMError(Exception):
    pass


@dataclass
class ToolSpec:
    name: str
    description: str
    schema: dict


@dataclass
class ToolCall:
    id: str
    name: str
    args: dict
    raw: Any = None


@dataclass
class Response:
    text: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    raw: Any = None
    usage: dict = field(default_factory=dict)

    @property
    def done(self) -> bool:
        return not self.tool_calls


@dataclass
class LLMConfig:
    api: str = "anthropic"          # anthropic | openai
    base_url: str = ""
    api_key: str = ""
    model: str = ""
    max_tokens: int = 4096
    timeout: int = 180
    extra_body: dict = field(default_factory=dict)   # 需要时附加的请求字段（如 temperature、thinking）

    @classmethod
    def from_env(cls, env: dict | None = None, **override) -> "LLMConfig":
        env = os.environ if env is None else env
        try:
            cfg = cls(
                api=(env.get("TROCAR_LLM_API") or "anthropic").strip().lower(),
                base_url=(env.get("TROCAR_LLM_BASE_URL") or "").strip().rstrip("/"),
                api_key=(env.get("TROCAR_LLM_API_KEY") or "").strip(),
                model=(env.get("TROCAR_LLM_MODEL") or "").strip(),
                max_tokens=int(env.get("TROCAR_LLM_MAX_TOKENS") or 4096),
                timeout=int(env.get("TROCAR_LLM_TIMEOUT") or 180),
                extra_body=_extra(env.get("TROCAR_LLM_EXTRA")),
            )
        except ValueError as e:   # int() 解析失败
            raise LLMError(f"模型配置读不出来：{e}") from None
        for k, v in override.items():
            if v not in (None, ""):
                setattr(cfg, k, v)
        return cfg

    def validate(self) -> None:
        if self.api not in ("anthropic", "openai"):
            raise LLMError(f"TROCAR_LLM_API 只能是 anthropic 或 openai，收到的是 {self.api!r}")
        if not self.base_url or not self.model:
            raise LLMError("没配模型：需要 TROCAR_LLM_BASE_URL 和 TROCAR_LLM_MODEL（密钥用 TROCAR_LLM_API_KEY）")
        if not self.base_url.startswith(("http://", "https://")):
            raise LLMError("TROCAR_LLM_BASE_URL 要以 http:// 或 https:// 开头")


def _extra(text: str | None) -> dict:
    """TROCAR_LLM_EXTRA：附加请求字段的 JSON 对象。"""
    text = (text or "").strip()
    if not text:
        return {}
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        raise LLMError("TROCAR_LLM_EXTRA 要是 JSON，例如 {\"temperature\": 0.2}") from None
    if not isinstance(data, dict):
        raise LLMError("TROCAR_LLM_EXTRA 要是 JSON 对象")
    return data


def _is_loopback(host: str) -> bool:
    if host in ("localhost", "::1"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _scrub(text: str, headers: dict) -> str:
    """错误信息里不带回密钥：服务端把请求头回显在错误体里也不行。"""
    for k, v in headers.items():
        if v and k.lower() in ("x-api-key", "authorization"):
            for piece in (v, v.split(" ", 1)[-1]):
                if len(piece) > 3:
                    text = text.replace(piece, "‹已隐去›")
    return text


def _post_json(url: str, headers: dict, body: dict, timeout: int) -> dict:
    """POST JSON，带重试（限流和网关类错误重试两次）。错误信息里绝不带密钥。"""
    data = json.dumps(body, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST", headers={"Content-Type": "application/json", "Accept": "application/json", **headers})
    host = urllib.parse.urlsplit(url).hostname or ""
    opener = urllib.request.build_opener(*([urllib.request.ProxyHandler({})] if _is_loopback(host) else []))
    shown_url = re.sub(r"://[^/@]+@", "://‹已隐去›@", url)   # 地址里带了用户名密码的也不外露
    for attempt in range(3):
        try:
            with opener.open(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            detail = _scrub(e.read().decode("utf-8", "replace"), headers)[:600]
            if e.code in (429, 500, 502, 503, 504) and attempt < 2:
                time.sleep(1.5 * (attempt + 1))
                continue
            raise LLMError(f"模型接口返回 {e.code}：{detail}") from None
        except (urllib.error.URLError, OSError, TimeoutError) as e:
            if attempt < 2:
                time.sleep(1.5 * (attempt + 1))
                continue
            raise LLMError(f"连不上模型接口 {shown_url}：{getattr(e, 'reason', e)}") from None
        except json.JSONDecodeError:
            raise LLMError("模型接口返回的不是 JSON，检查 TROCAR_LLM_API 是否选对协议") from None
    raise LLMError("模型接口重试三次仍失败")


def _as_args(value: Any) -> dict:
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
            return parsed if isinstance(parsed, dict) else {"value": parsed}
        except json.JSONDecodeError:
            return {"value": value}
    return {}


class LLM:
    def __init__(self, cfg: LLMConfig):
        self.cfg = cfg

    def initial_messages(self, text: str) -> list:
        return [{"role": "user", "content": text}]

    def chat(self, system: str, messages: list, tools: list[ToolSpec]) -> Response:
        raise NotImplementedError

    def append_assistant(self, messages: list, resp: Response) -> None:
        raise NotImplementedError

    def append_user(self, messages: list, text: str) -> None:
        messages.append({"role": "user", "content": text})

    def append_tool_results(self, messages: list, results: list[tuple[ToolCall, str]]) -> None:
        raise NotImplementedError


class AnthropicLLM(LLM):
    def chat(self, system, messages, tools):
        body = {
            "model": self.cfg.model, "max_tokens": self.cfg.max_tokens, "system": system, "messages": messages,
            "tools": [{"name": t.name, "description": t.description, "input_schema": t.schema} for t in tools],
            **self.cfg.extra_body,
        }
        key = self.cfg.api_key
        data = _post_json(self.cfg.base_url + "/v1/messages", {"x-api-key": key, "Authorization": f"Bearer {key}", "anthropic-version": "2023-06-01"}, body, self.cfg.timeout)
        if isinstance(data, dict) and data.get("type") == "error":
            raise LLMError(f"模型接口报错：{data.get('error')}")
        blocks = data.get("content") or []
        if isinstance(blocks, str):
            blocks = [{"type": "text", "text": blocks}]
        resp = Response(raw=blocks, usage=data.get("usage") or {})
        for i, b in enumerate(blocks):
            if b.get("type") == "text":
                resp.text += b.get("text", "")
            elif b.get("type") == "tool_use":
                resp.tool_calls.append(ToolCall(b.get("id") or f"toolu_{i}", b.get("name", ""), _as_args(b.get("input")), b))
        return resp

    def append_assistant(self, messages, resp):
        messages.append({"role": "assistant", "content": resp.raw if resp.raw else [{"type": "text", "text": resp.text}]})

    def append_tool_results(self, messages, results):
        messages.append({"role": "user", "content": [{"type": "tool_result", "tool_use_id": c.id, "content": text} for c, text in results]})


class OpenAILLM(LLM):
    def chat(self, system, messages, tools):
        body = {
            "model": self.cfg.model,
            "messages": [{"role": "system", "content": system}, *messages],
            "tools": [{"type": "function", "function": {"name": t.name, "description": t.description, "parameters": t.schema}} for t in tools],
            **self.cfg.extra_body,
        }
        data = _post_json(self.cfg.base_url + "/chat/completions", {"Authorization": f"Bearer {self.cfg.api_key}"}, body, self.cfg.timeout)
        try:
            msg = data["choices"][0]["message"]
        except (KeyError, IndexError, TypeError):
            raise LLMError(f"模型接口的返回结构不对：{json.dumps(data, ensure_ascii=False)[:400]}") from None
        resp = Response(text=msg.get("content") or "", raw=msg, usage=data.get("usage") or {})
        for i, tc in enumerate(msg.get("tool_calls") or []):
            fn = tc.get("function") or {}
            resp.tool_calls.append(ToolCall(tc.get("id") or f"call_{i}", fn.get("name", ""), _as_args(fn.get("arguments")), tc))
        return resp

    def append_assistant(self, messages, resp):
        msg = {"role": "assistant", "content": resp.raw.get("content"), "tool_calls": resp.raw.get("tool_calls") or []}
        if "reasoning_content" in resp.raw:   # 有些接口要求原样带回推理内容
            msg["reasoning_content"] = resp.raw["reasoning_content"]
        messages.append(msg)

    def append_tool_results(self, messages, results):
        messages.extend({"role": "tool", "tool_call_id": c.id, "content": text} for c, text in results)


def make_llm(cfg: LLMConfig) -> LLM:
    cfg.validate()
    return AnthropicLLM(cfg) if cfg.api == "anthropic" else OpenAILLM(cfg)


def _response(step: Any) -> Response:
    if isinstance(step, Response):
        return step
    step = step() if callable(step) else step
    if isinstance(step, Response):
        return step
    resp = Response(text=step.get("text", ""))
    for i, c in enumerate(step.get("calls") or []):
        resp.tool_calls.append(ToolCall(c.get("id") or f"call_{i}", c["name"], c.get("args") or {}))
    return resp


class ScriptedLLM(LLM):
    """测试用：按剧本依次返回。剧本用完就让它结束。记下每次收到的上下文，方便断言。"""

    def __init__(self, steps: list | None = None):
        super().__init__(LLMConfig(base_url="http://scripted.invalid", model="scripted"))
        self.steps = list(steps or [])
        self.calls: list[dict] = []

    def chat(self, system, messages, tools):
        self.calls.append({"system": system, "messages": copy.deepcopy(messages), "tools": [t.name for t in tools]})
        if not self.steps:
            return Response(tool_calls=[ToolCall("call_end", "finish", {"outcome": "done", "summary": "剧本用完，自动结束。"})])
        return _response(self.steps.pop(0))

    def append_assistant(self, messages, resp):
        messages.append({"role": "assistant", "content": resp.text, "tool_calls": [{"id": c.id, "name": c.name, "args": c.args} for c in resp.tool_calls]})

    def append_tool_results(self, messages, results):
        messages.extend({"role": "tool", "tool_call_id": c.id, "content": text} for c, text in results)
