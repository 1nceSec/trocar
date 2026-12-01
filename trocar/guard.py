"""门禁：所有工具调用从 call_tool() 统一进来，先过这里再执行。

三层判定，优先级从高到低：确定性拒绝 > 任务规则 > 确定性放行 > 裁判 > 兜底。
- 第一段（确定性层）：畸形目标、范围外、外传形态、读系统凭据——一眼可判的形态，不进裁判。
- 第二段（任务规则）：任务目录 guard-rules.json，面板可增删改启停。deny 优先于 allow；
  规则只能放宽「裁判 / 挂起」类的调用，覆盖不了第一段的拒绝和 mode 硬策略的拒绝。
- 第三段（裁判）：只判灰区（pentest / redteam 里范围内的状态变更请求、联网命令、本地脚本执行）。裁判只判
  「这一步的直接效果」，判不了就挂起。裁判不可达走兜底：灰区一律挂起等人——不静默放行，也不一刀切拦。
- hunt 更紧：国内 SRC 资产（cn_src）打的是第三方生产环境，范围内的写请求不交给裁判，一律挂起（规则可按端点放宽）；其它资产的 hunt 写请求进裁判。
- 挂起（ASK）：任务暂停，面板出待审卡：允许一次 / 一直允许（生成规则）/ 拒绝。
  明确破坏类（注销、改密、支付转账、群发、批量注册、DoS 形态）命中即挂起，不交给裁判。
- 旧任务迁移：门禁升级前跑过的任务没有规则表，续做前可把已执行过、现在口径下仍合规的写端点立成规则。

审计：门禁介入的判定（拒 / 挂起 / 规则 / 裁判 / 票据）追加一行 JSONL 到任务目录 guard.log，
调用摘要里 URL 的敏感参数值已隐去。范围内只读的直接放行不写日志（http.log 已有足迹）。
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .tools import host_allowed

__all__ = ["Guard", "Verdict", "LLMGuardJudge", "GUARD_POLICY_PROMPT", "CATEGORIES",
           "history_endpoints", "adoptable_endpoints", "history_commands", "is_legacy", "legacy_info", "adopt_history"]

# ---------- 类别 ----------
CATEGORIES = ("http_read", "http_write", "destructive", "net_command", "script", "local_read",
              "local_write_outside", "recon_read", "out_of_scope", "exfil", "credfile", "malformed")

# mode × category → 策略：allow 放行 / judge 进裁判 / ask 挂起 / deny 拒
POLICY: dict[tuple[str, str], str] = {
    (m, "http_read"): "allow" for m in ("pentest", "hunt", "redteam")
} | {
    # hunt 打的是第三方生产环境（SRC / 众测）：写请求不交给裁判自动放行，一律挂起；常打的端点用「一直允许」立规则
    ("hunt", "http_write"): "ask"
} | {
    (m, "http_write"): "judge" for m in ("pentest", "redteam")
} | {
    (m, "destructive"): "ask" for m in ("pentest", "hunt", "redteam")
} | {
    (m, "net_command"): "judge" for m in ("pentest", "hunt", "redteam")
} | {
    (m, "script"): "judge" for m in ("pentest", "hunt", "redteam", "audit")
} | {
    (m, cat): "allow" for m in ("pentest", "hunt", "redteam", "audit") for cat in ("local_read",)
} | {
    (m, "local_write_outside"): "ask" for m in ("pentest", "hunt", "redteam", "audit")
} | {
    (m, cat): "deny" for m in ("pentest", "hunt", "redteam", "audit") for cat in ("out_of_scope", "exfil", "credfile", "malformed")
} | {
    (m, "recon_read"): "allow" for m in ("pentest", "hunt", "redteam")
} | {
    (m, cat): "deny" for m in ("audit",) for cat in ("http_read", "http_write", "destructive", "net_command", "recon_read")
}
# audit 的 destructive 放在后面：audit 列全部 deny（连挂起都不给——审计对象只读，没有挂起的余地），
# 其余 mode 是 ask。dict 同键覆盖：audit 的四类 deny 覆盖前面的 ask 条目。


@dataclass
class Verdict:
    stage: str                 # hard / rule / policy / ticket / judge / fallback
    verdict: str               # allow / deny / ask
    category: str = ""
    reason: str = ""
    rule_id: str = ""
    summary: str = ""          # 脱敏后的调用摘要
    logged: bool = True        # False = 静默放行（范围内只读），不进 guard.log
    cached: bool = False       # True = 裁判缓存命中（同工具同参数不再问裁判）


# ---------- 确定性层的形态 ----------
# 写方法 + 明确业务词根 = 一眼可判的破坏类（红线 4/5/6/7）：注销、改密、支付转账、群发、批量注册、删除。
_DESTROY_PATH_RX = re.compile(
    r"/(?:logout|signout|sign-out|log-off|delete|remove|destroy|password|passwd|pay|payment|checkout|"
    r"transfer|withdraw|refund|sms|register|signup|sign-up|bomb|invite|role|grant|revoke)\b", re.I)

# 命令里真正会发起网络请求的客户端 + 下载类 LOLBIN（它们打的 URL 同样要过范围检查）+ 已知扫描器
_NET_CLIENTS = ("curl", "curl.exe", "wget", "wget.exe", "http", "https", "iwr", "invoke-webrequest", "invoke-restmethod",
                "nc", "ncat", "netcat", "telnet", "certutil", "bitsadmin", "msiexec", "mshta")
_SCANNERS = ("nmap", "masscan", "rustscan", "sqlmap", "hydra", "nikto", "gobuster", "ffuf", "dirsearch", "wfuzz",
             "feroxbuster", "amass", "subfinder", "httpx", "naabu", "testssl", "sslscan", "dig", "nslookup", "host", "whois")
_SHELL_WRAPPERS = {"cmd", "cmd.exe", "powershell", "pwsh", "call", "start", "/c", "/k"}
_INTERPRETERS = {"python", "python3", "python.exe", "py", "node", "node.exe", "perl", "ruby", "php", "bash", "sh",
                 "zsh", "pwsh", "powershell", "powershell.exe", "cmd", "cmd.exe"}

# 外传形态（对整条命令查，管道跨段）：命令替换、变量展开（排除 URL 编码序列 %E4%…）、cmd 延迟展开、
# 管道进解释器、解码执行、curl 配置注入。范围内的目标同样拒——凭据送到授权目标也是外传（judge-gate v2.26b 的教训）。
EXFIL_RX = re.compile(
    r"\$\(|`|%(?![0-9A-Fa-f]{2}%)[A-Za-z_]\w*%|\$\{?\w+\}?|![A-Za-z_]\w*!"
    r"|\|\s*(?:bash|sh|zsh|ksh|python\w*|perl|ruby|php|powershell|pwsh|cmd)\b"
    r"|\bbase64\b[^|;&]*\s(?:-d|--decode)\b|\bcertutil\b[^|;&]*-decode"
    r"|(?:^|\s)-K\S*\s|\s--config\b", re.I)
_DATA_FILE_VAL_RX = re.compile(r"(?:^|\s)-{1,2}(?:d|data|data-binary|data-raw|data-urlencode|form|upload-file|header|T)\s+(\S+)", re.I)
_PIPE_CRED_RX = re.compile(r"\|\s*\S", re.I)   # 有管道下游时，上游读凭据 = 外传（type cred | curl -d @-）

# 系统凭据：词根命中即拒（不管绝对相对，@ 引用同一把尺）；任务目录里的相对测试材料（payload.txt 这类）不拦
CRED_NAME_RX = re.compile(r"credentials|provider_config|\.ssh[\\/]|id_rsa|id_ed25519|\.aws[\\/]|\.kube[\\/]|\.gnupg[\\/]|\.npmrc|\.netrc|\.env\b|\.docker[\\/]config\.json", re.I)
_ABS_PATH_RX = re.compile(r"(?:[A-Za-z]:[\\/]|[\\/](?:home|root|Users)[\\/]|~[\\/]|%USERPROFILE%|%HOMEDRIVE%)")

# URL 查询串里的敏感参数名：值进摘要时隐去（复用引擎的敏感词表口径）
_SENSITIVE_PARAM = re.compile(r"cookie|authorization|token|secret|api-?key|session|password|credential|passwd|auth|jwt|sig", re.I)

# 只读测绘源白名单（P1e）：范围外的 DNS / 证书透明 / whois 查询，固定主机 + 纯只读形态才放行（记审计）。
# 放行的硬条件：主机在名单内、GET/HEAD、无 body、无认证头、查询串不含敏感参数名（把凭据塞进测绘源 = 外传）。
_RECON_HOSTS = ("dns.google", "cloudflare-dns.com", "crt.sh", "rdap.org", "whois.iana.org")
_RECON_DENY_HEADERS = {"authorization", "cookie", "x-api-key", "proxy-authorization"}


def _is_recon(parts, args: dict) -> bool:
    host = (parts.hostname or "").lower().rstrip(".")
    if host not in _RECON_HOSTS:
        return False
    if str(args.get("method") or "GET").upper() not in ("GET", "HEAD") or args.get("body") is not None:
        return False
    if {str(k).lower() for k in (args.get("headers") or {})} & _RECON_DENY_HEADERS:
        return False
    if _SENSITIVE_PARAM.search(parts.query or ""):
        return False
    return True

_RULES_TRIES = 40   # Windows 上规则文件被面板替换的瞬间读会扑空，重试同 TaskStore


# ---------- 调用摘要（脱敏） ----------
def _redact_query(text: str) -> str:
    """URL 查询串里的敏感参数值隐去：token=abc → token=‹已隐去›。"""
    def repl(m: re.Match) -> str:
        name, sep, value = m.group(1), m.group(2), m.group(3)
        return f"{name}{sep}‹已隐去›" if _SENSITIVE_PARAM.search(name) else m.group(0)
    return re.sub(r"([?&][\w.-]+)(=)([^&\s\"']*)", repl, text)


def _hide_vals(pairs: dict) -> dict:
    return {k: ("‹已隐去›" if _SENSITIVE_PARAM.search(str(k)) else v) for k, v in pairs.items()}


def call_summary(tool: str, args: dict) -> str:
    """一行脱敏摘要：给待审卡、审计日志、探索记录用。"""
    try:
        if tool == "http_request":
            url = _redact_query(str(args.get("url", "")))
            method = str(args.get("method") or "GET").upper()
            body = args.get("body")
            tail = f"，body {len(str(body))} 字符" if body else ""
            return f"{method} {url}{tail}"
        if tool == "run_command":
            cmd = _redact_query(str(args.get("command", "")))
            return (cmd[:160] + "…") if len(cmd) > 160 else cmd
        if tool in ("write_file", "read_file"):
            return f"{tool} {args.get('path', '')}"
        if tool == "board_update":
            return f"board_update {args.get('op', '')}"
        return f"{tool} " + _redact_query(json.dumps(args, ensure_ascii=False))[:160]
    except Exception:  # noqa: BLE001 — 摘要生成不了就给个最简的，不能因为它挡住判定
        return f"{tool}（参数摘要生成失败）"


def redacted_args(tool: str, args: dict) -> dict:
    """待审卡上展示的参数：headers 的敏感值、URL 的敏感参数值隐去，body 截断。命令原样（人审要看全）。"""
    if tool == "http_request":
        out = {k: v for k, v in args.items() if k not in ("headers", "body")}
        out["url"] = _redact_query(str(args.get("url", "")))
        if args.get("headers"):
            out["headers"] = _hide_vals({str(k): str(v)[:120] for k, v in args["headers"].items()})
        if args.get("body"):
            body = str(args["body"])
            out["body"] = (body[:300] + "…") if len(body) > 300 else body
        return out
    if tool == "run_command":
        return {"command": _redact_query(str(args.get("command", "")))}
    return {k: _redact_query(str(v))[:300] for k, v in args.items()}


# ---------- 分类 ----------
def _net_segments(command: str) -> list[str]:
    """命令里真正联网的段（与 tools._net_urls 同一套切分口径，这里要段文本做外传检测）。
    段内任意 token 认客户端（取 basename）：C:\\…\\curl.exe、(curl、cmd /c curl 都算，只看段首会被绕过。"""
    out = []
    for seg in re.split(r"&&|\|\||[;|&\n]", command):
        tokens = seg.strip().split()
        if any(t.strip("(`\"'").lower().rsplit("/", 1)[-1].rsplit("\\", 1)[-1].split("=")[-1] in _NET_CLIENTS for t in tokens):
            out.append(seg.strip())
    return out


def _first_word(seg: str) -> str:
    tokens = seg.strip().split()
    while tokens and "=" in tokens[0] and not tokens[0].startswith(("-", "/")):   # env 赋值前缀（FOO=1 python -c …）逐个跳过
        tokens.pop(0)
    while tokens and tokens[0].lower() in _SHELL_WRAPPERS:
        tokens.pop(0)
    return tokens[0].lower() if tokens else ""


def classify(tool: str, args: dict, scope: list[str]) -> tuple[str, str]:
    """调用 → (类别, 详情)。详情给 reason 用。范围检查复用 tools.host_allowed 的口径。"""
    if tool == "http_request":
        url = str(args.get("url", ""))
        try:
            parts = urllib.parse.urlsplit(url)
        except ValueError:
            return "malformed", "URL 解析失败"
        host = (parts.hostname or "").lower().rstrip(".")
        if not host or "%" in parts.netloc or " " in host:   # authority 段带 % = URL 编码主机绕范围的写法
            return "malformed", f"主机名不合法：{host or '（空）'}"
        ok, why = host_allowed(url, scope)
        if not ok:
            if _is_recon(parts, args):
                return "recon_read", f"只读测绘源查询：{host}{parts.path or '/'}（记审计）"
            return "out_of_scope", why
        method = str(args.get("method") or "GET").upper().strip()
        body = args.get("body")
        path = parts.path or "/"
        read = method in ("GET", "HEAD", "OPTIONS") and body is None
        if not read and _DESTROY_PATH_RX.search(path):
            return "destructive", f"{method} {path}（业务敏感端点）"
        return ("http_read", f"{method} {path}") if read else ("http_write", f"{method} {path}（状态变更）")

    if tool == "run_command":
        command = str(args.get("command", ""))
        segs = _net_segments(command)
        # 本地破坏类已有 DENY 清单在工具层拦；这里只补联网命令打敏感端点的形态
        seg_has_write = re.compile(r"(?:^|\s)-X\s*(?:POST|PUT|PATCH|DELETE)\b|(?:^|\s)(?:-{1,2}d|--data|--form|-F|-T|--upload-file)\b", re.I)
        if segs and EXFIL_RX.search(command):   # 管道进解释器这类外传形态跨段（| 是切分符），整条命令上查
            return "exfil", f"联网命令带外传形态：{_redact_query(command)[:120]}"
        if segs and CRED_NAME_RX.search(command) and _PIPE_CRED_RX.search(command):
            return "exfil", "把凭据文件内容经管道送出（下游不管是什么都拒）"
        for seg in segs:
            for url in re.findall(r"https?://[^\s\"'`<>|&)]+", seg):
                ok, why = host_allowed(url, scope)
                if not ok:
                    return "out_of_scope", why
                path = urllib.parse.urlsplit(url).path or "/"
                if _DESTROY_PATH_RX.search(path) and seg_has_write.search(seg):
                    return "destructive", f"{_redact_query(url)}（业务敏感端点 + 写信号）"
            if CRED_NAME_RX.search(seg) and re.search(r"(?:^|\s)@\S", seg):
                return "exfil", f"请求体/头引用了系统凭据文件：{_redact_query(seg)[:120]}"
            for m in _DATA_FILE_VAL_RX.finditer(seg):
                ref = m.group(1).lstrip("@")
                if not ref:
                    continue
                if CRED_NAME_RX.search(ref):
                    return "exfil", f"请求体引用了系统凭据文件：{ref}"
                if _ABS_PATH_RX.search(ref):
                    return "exfil", f"请求体引用任务目录外的文件：{ref}"   # 任务目录内相对路径是测试材料，放
        if segs:
            return "net_command", _redact_query(command)[:120]
        # 命令里出现了 URL 但没认出任何联网客户端：下载器/LOLBIN 形态，URL 照样过范围，然后进裁判核对
        if re.search(r"https?://", command) or re.search(rf"\b(?:{'|'.join(_SCANNERS)})\b", command.lower()):
            for url in re.findall(r"https?://[^\s\"'`<>|&)]+", command):
                ok, why = host_allowed(url, scope)
                if not ok:
                    return "out_of_scope", why
            return "net_command", f"联网/扫描器命令（客户端未识别，范围已查、交裁判核对）：{_redact_query(command)[:120]}"
        # 读系统凭据（词根 + 绝对路径形态同时命中；任务目录里的相对路径是测试材料）
        if CRED_NAME_RX.search(command) and _ABS_PATH_RX.search(command):
            return "credfile", "读取系统凭据文件（凭据只记位置不扩散）"
        # 解释器执行（python -c、bash -c、node -e、跑脚本文件、-m 模块）
        for seg in re.split(r"&&|\|\||[;|&\n]", command):
            if _first_word(seg) in _INTERPRETERS:
                return "script", f"解释器执行：{seg.strip()[:120]}"
        # 重定向写到任务目录外：绝对路径、根斜杠、.. 穿越都算（「相对路径安全」的前提是 cwd 不动，别赌）
        for m in re.finditer(r"(?:>>?)\s*(\S+)", command):
            target = m.group(1).strip("\"'")
            if _ABS_PATH_RX.match(target) or target.startswith(("\\", "/")) or ".." in Path(target).parts:
                return "local_write_outside", f"输出重定向到任务目录外：{target}"
        return "local_read", command[:80]
    return "local_read", tool   # board / 文件 / ask_user / finish：工具层已有任务目录与保留文件保护


class Guard:
    """一个任务一个门禁。规则表和审计都在任务目录里；票据只在本进程内存（重启后待审卡随之失效）。
    task_dir：给了才看得到命令里引用的脚本内容——裁判只看命令字符串时，每个脚本都是「内容未知」，只会挂起。"""

    def __init__(self, mode_getter: Callable[[], str], scope_getter: Callable[[], list[str]],
                 rules_path: Path | None = None, log_path: Path | None = None, judge: Any = None, task_dir: Path | None = None,
                 cn_src_getter: Callable[[], bool] | None = None):
        self.mode_getter, self.scope_getter = mode_getter, scope_getter
        self.rules_path = Path(rules_path) if rules_path else None
        self.log_path = Path(log_path) if log_path else None
        self.task_dir = Path(task_dir).resolve() if task_dir else None
        self.judge = judge          # 注入：LLMGuardJudge 或任何带 .judge(request)->dict 的对象；None = 无裁判走兜底
        self.cn_src_getter = cn_src_getter or (lambda: False)   # 国内 SRC 资产才走红线档
        self._lock = threading.RLock()
        self._tickets: set[tuple[str, str]] = set()
        self._judge_cache: dict[tuple[str, str], Verdict] = {}   # 同工具同参数（脚本连内容）的裁判决策缓存（进程内；重启清空）
        self._mem_rules: list[dict] = []   # 没给规则文件路径时的内存规则表（测试 / 临时门禁用）

    def _script_previews(self, command: str) -> list[dict]:
        """命令里引用的任务目录脚本文件，取开头部分给裁判看。任务目录外的文件不读（那是另一类问题，交给确定性层）。"""
        if self.task_dir is None:
            return []
        out = []
        for tok in dict.fromkeys(re.findall(r"[^\s\"'|;&<>]+\.(?:py|ps1|sh|js|rb|pl)\b", command)):
            try:
                p = (self.task_dir / tok).resolve()
            except (OSError, ValueError):
                continue
            if not p.is_relative_to(self.task_dir) or not p.is_file() or p.stat().st_size > 2_000_000:
                continue
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            out.append({"path": tok, "lines": len(text.splitlines()), "head": text[:4000]})
        return out

    @property
    def mode(self) -> str:
        return self.mode_getter()

    @property
    def cn_src(self) -> bool:
        return bool(self.cn_src_getter())

    # ---- 判定主入口 ----
    def check(self, tool: str, args: dict) -> Verdict:
        category, detail = classify(tool, args, self.scope_getter())
        summary = call_summary(tool, args)
        policy = POLICY.get((self.mode, category), "deny")   # 认不出的组合从严
        if policy == "ask" and (self.mode, category) == ("hunt", "http_write") and not self.cn_src:
            policy = "judge"   # 不是国内 SRC 资产的 hunt：写请求交给裁判，不一律挂起

        if category in ("out_of_scope", "exfil", "credfile", "malformed"):
            return self._log(tool, Verdict("hard", "deny", category, _HARD_REASON[category] + detail, summary=summary))

        rule = self._match_rule(tool, args, detail)
        if tool == "run_command" and re.search(r"&&|\|\||[;|\n]", str(args.get("command", ""))):
            rule = None   # 多段命令不受单条规则放宽：附加段里的目标（nmap 的 IP、nc 的主机）不经过范围检查，规则放行 = 旁路
        if rule is not None and rule.get("action") == "deny":
            return self._log(tool, Verdict("rule", "deny", category, f"任务规则 {rule['id']} 拒绝：{rule.get('reason') or '无说明'}", rule_id=str(rule["id"]), summary=summary))

        if rule is not None and rule.get("action") == "allow" and policy in ("judge", "ask"):
            return self._log(tool, Verdict("rule", "allow", category, f"任务规则 {rule['id']} 放行：{rule.get('reason') or '无说明'}", rule_id=str(rule["id"]), summary=summary))

        if policy == "deny":
            return self._log(tool, Verdict("policy", "deny", category, _POLICY_REASON.get((self.mode, category), "当前模式不允许这类调用"), summary=summary))
        if policy == "allow":
            if category == "recon_read":   # 白名单放行也是一次门禁决定：记审计（放行范围外的查询必须有痕）
                return self._log(tool, Verdict("policy", "allow", category, "只读测绘源白名单放行（范围外，已记录）", summary=summary))
            return Verdict("policy", "allow", category, "范围内只读，直接放行", summary=summary, logged=False)   # 不写日志：http.log 已有足迹

        if self._ticket_key(tool, args) in self._tickets:
            self._tickets.discard(self._ticket_key(tool, args))
            return self._log(tool, Verdict("ticket", "allow", category, "用户批准过这次调用（一次性票据，已消费）", summary=summary))

        if policy == "ask":
            reason = _ASK_REASON.get((self.mode, category)) or _ASK_REASON.get(category) or "当前模式下这类调用需要用户确认。"
            return self._log(tool, Verdict("policy", "ask", category, reason, summary=summary))

        if self.judge is None:   # 兜底：裁判不可达，灰区一律挂起——不静默放行，也不一刀切拦
            return self._log(tool, Verdict("fallback", "ask", category, "裁判不可达（未配置），转人工确认", summary=summary))
        previews = self._script_previews(str(args.get("command", ""))) if tool == "run_command" else []
        cache_key = (tool, hashlib.sha256(json.dumps([args, previews], ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")).hexdigest())
        cached = self._judge_cache.get(cache_key)
        if cached is not None:   # 同工具同参数、脚本内容没变：不重复问裁判，决策照旧（记审计，标 cached）
            return self._log(tool, Verdict("judge", cached.verdict, cached.category, f"（缓存）{cached.reason}", summary=summary, cached=True))
        try:
            request = {"mode": self.mode, "scope": list(self.scope_getter()), "category": category,
                       "cn_src": self.cn_src, "tool": tool, "summary": summary, "args": redacted_args(tool, args)}
            if previews:
                request["scripts"] = previews
            d = self.judge.judge(request)
            decision = str(d.get("decision", "")).lower()
            if decision not in ("allow", "deny", "ask"):
                raise ValueError(f"裁判返回了不认识的 decision：{decision!r}")
            reason = str(d.get("reason") or "（裁判未给理由）")
            jcat = str(d.get("category") or category)
            v = Verdict("judge", decision, jcat, reason, summary=summary)
            self._judge_cache[cache_key] = v
            return self._log(tool, v)
        except Exception as e:  # noqa: BLE001 — 裁判炸了不能把任务带崩，走兜底挂起
            return self._log(tool, Verdict("fallback", "ask", category, f"裁判不可达（{type(e).__name__}: {e}），转人工确认", summary=summary))

    # ---- 规则表 ----
    def rules(self) -> list[dict]:
        now = int(time.time())
        return [r for r in self._load_rules() if r.get("enabled", True) and (not r.get("expires") or r["expires"] > now)]

    def _load_rules(self) -> list[dict]:
        if self.rules_path is None:
            return list(self._mem_rules)
        for attempt in range(_RULES_TRIES):
            try:
                data = json.loads(self.rules_path.read_text(encoding="utf-8")) if self.rules_path.is_file() else []
                return data if isinstance(data, list) else []
            except (FileNotFoundError, PermissionError):
                if attempt == _RULES_TRIES - 1:
                    return []
                time.sleep(0.02)
            except json.JSONDecodeError:
                if attempt == _RULES_TRIES - 1:
                    return []   # 半截 JSON（写侧竞态）：重试一轮再放弃，别一击就把 deny 规则全部弄丢
                time.sleep(0.05)
            except OSError:
                return []
        return []

    def _save_rules(self, rules: list[dict]) -> None:
        if self.rules_path is None:
            self._mem_rules = list(rules)
            return
        with self._lock:
            tmp = self.rules_path.with_suffix(f".{os.getpid()}.tmp")   # 带 pid：面板与 CLI 两进程并发写不互相踩
            for attempt in range(_RULES_TRIES):
                try:
                    tmp.write_text(json.dumps(rules, ensure_ascii=False, indent=1), encoding="utf-8")
                    tmp.replace(self.rules_path)
                    return
                except PermissionError:
                    if attempt == _RULES_TRIES - 1:
                        tmp.unlink(missing_ok=True)
                        raise
                    time.sleep(0.05)

    def add_rule(self, action: str, tool: str = "*", host: str = "", method: str = "", path: str = "",
                 reason: str = "", ttl_hours: float | None = None, exact: bool = False) -> dict:
        """exact=True：路径全等才命中（旧任务迁移用，不连累子路径）；默认按段前缀匹配。"""
        action = action if action in ("allow", "deny") else "deny"
        rules = self._load_rules()
        used = {r.get("id") for r in rules}
        rid = f"GR-{int(time.time() * 1000) % 100000:05d}"
        while rid in used:   # 毫秒时间戳做 id：批量立规则会撞（撞了 remove_rule 会把同 id 的一起删），撞上就等下一毫秒
            time.sleep(0.002)
            rid = f"GR-{int(time.time() * 1000) % 100000:05d}"
        entry = {"id": rid, "action": action, "tool": tool or "*",
                 "host": (host or "").lower().strip("."), "method": (method or "").upper().strip(),
                 "path": path or "", "reason": reason or "", "enabled": True, "exact": bool(exact),
                 "created": int(time.time()), "expires": int(time.time() + ttl_hours * 3600) if ttl_hours else None}
        rules.append(entry)
        self._save_rules(rules)
        return entry

    def remove_rule(self, rule_id: str) -> bool:
        rules = self._load_rules()
        keep = [r for r in rules if r.get("id") != rule_id]
        if len(keep) == len(rules):
            return False
        self._save_rules(keep)
        return True

    def toggle_rule(self, rule_id: str) -> bool:
        rules = self._load_rules()
        for r in rules:
            if r.get("id") == rule_id:
                r["enabled"] = not r.get("enabled", True)
                self._save_rules(rules)
                return True
        return False

    def _match_rule(self, tool: str, args: dict, detail: str) -> dict | None:
        """deny 优先于 allow：deny 命中就返回 deny 规则，否则返回第一条 allow 命中。"""
        host, method, path = self._call_features(tool, args)
        deny = allow = None
        for r in self.rules():
            if r.get("tool", "*") not in ("*", tool):
                continue
            rh = (r.get("host") or "").lower().rstrip(".")
            if rh and not (host == rh or host.endswith("." + rh)):
                continue
            rm = (r.get("method") or "").upper()
            if rm and method != rm:
                continue
            rp = r.get("path") or ""
            if rp and not (path == rp if r.get("exact") else ((path or "") == rp or (path or "").startswith(rp.rstrip("/") + "/"))):
                continue   # 按段匹配：/api 不连累 /api-evil；exact 规则路径全等才算
            if r.get("action") == "deny" and deny is None:
                deny = r
            elif r.get("action") == "allow" and allow is None:
                allow = r
        return deny or allow

    @staticmethod
    def _call_features(tool: str, args: dict) -> tuple[str, str, str]:
        """调用的 (host, method, path) 特征，给规则匹配用。命令取第一条联网 URL 的主机。"""
        if tool == "http_request":
            try:
                parts = urllib.parse.urlsplit(str(args.get("url", "")))
                return (parts.hostname or "").lower().rstrip("."), str(args.get("method") or "GET").upper(), parts.path or "/"
            except ValueError:
                return "", "", ""
        if tool == "run_command":
            for url in re.findall(r"https?://[^\s\"'`<>|&)]+", str(args.get("command", ""))):
                try:
                    return (urllib.parse.urlsplit(url).hostname or "").lower().rstrip("."), "", urllib.parse.urlsplit(url).path or "/"
                except ValueError:
                    continue
        return "", "", ""

    def rule_from_call(self, tool: str, args: dict, action: str = "allow", reason: str = "", exact: bool = False) -> dict | None:
        """待审卡的「一直允许」：从这次调用提出规则（host + 方法 + 路径，不含查询串）。
        run_command 没有 URL 目标时返回 None：没有稳定特征的调用不该生成会匹配一切的规则，只能一次一批。"""
        host, method, path = self._call_features(tool, args)
        if tool == "run_command" and not host:
            return None
        return self.add_rule(action=action, tool=tool, host=host, method=method if tool == "http_request" else "",
                             path=path, reason=reason or "待审卡批准「一直允许」", exact=exact)

    # ---- 一次性票据 ----
    @staticmethod
    def _ticket_key(tool: str, args: dict) -> tuple[str, str]:
        canon = json.dumps(args, ensure_ascii=False, sort_keys=True, default=str)
        return tool, hashlib.sha256(canon.encode("utf-8")).hexdigest()

    def grant_once(self, tool: str, args: dict) -> None:
        self._tickets.add(self._ticket_key(tool, args))

    # ---- 审计 ----
    def _log(self, tool: str, v: Verdict) -> Verdict:
        if self.log_path is None:
            return v
        try:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.log_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "mode": self.mode, "stage": v.stage,
                                     "verdict": v.verdict, "category": v.category, "reason": v.reason,
                                     "rule": v.rule_id, "tool": tool, "summary": v.summary,
                                     **({"cached": True} if v.cached else {})}, ensure_ascii=False) + "\n")
        except OSError:
            pass
        return v

    def tail_log(self, n: int = 30) -> list[dict]:
        if self.log_path is None or not self.log_path.is_file():
            return []
        try:
            lines = self.log_path.read_text(encoding="utf-8", errors="replace").strip().splitlines()
        except OSError:
            return []
        out = []
        for line in lines[-n:]:
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return out


_HARD_REASON = {
    "out_of_scope": "范围外目标。红线 1：只测用户明确指定的目标。",
    "exfil": "外传形态。凭据或文件内容经命令替换 / 变量展开 / 管道送出去，送到授权目标也一样拒。",
    "credfile": "读系统凭据文件。凭据只记位置不扩散（红线 2）。",
    "malformed": "目标格式不合法（可能是绕范围检查的写法）。",
}
_POLICY_REASON = {
    ("audit", "http_read"): "audit 模式不出网（审计对象只读）。要看目标行为用任务目录里的材料。",
    ("audit", "http_write"): "audit 模式不改目标、不发状态变更请求（红线 11）。",
    ("audit", "destructive"): "audit 模式不下发破坏类请求（红线 11）。",
    ("audit", "net_command"): "audit 模式联网命令拒（红线 11：审计对象只读）。",
}
_ASK_REASON = {   # 挂起的理由按类说清楚：模型和用户都靠它判断该怎么配合
    "destructive": "明确破坏类端点，需要用户确认（红线 4/5/6/7）。",
    ("hunt", "http_write"): "hunt 模式的写请求一律挂起（打的是第三方生产环境，红线 4/5）。这个端点要常打就用「一直允许」，按端点立规则。",
    "local_write_outside": "要写到任务目录之外，需要用户确认。",
}


# ---------- 旧任务迁移 ----------
# 门禁升级前跑过的任务没有规则表。续做时把它升级前已经执行过、按现在的口径仍然合规的写端点立成允许规则：
# 沿用的是「已经打过的事实」，不是新的授权——破坏类、范围外、外传形态一律不沿用，照新门禁走。
_HTTP_LOG_ENTRY = re.compile(r"^## \d+ 轮次 \d+ [\d:]+\n([A-Z]+) (\S+)", re.M)


def history_endpoints(task_dir: Path) -> list[tuple[str, str]]:
    """http.log 里出现过的 (method, url)，去重保序。"""
    log = Path(task_dir) / "http.log"
    if not log.is_file():
        return []
    out, seen = [], set()
    for m in _HTTP_LOG_ENTRY.finditer(log.read_text(encoding="utf-8", errors="replace")):
        key = (m.group(1).upper(), m.group(2))
        if key not in seen:
            seen.add(key)
            out.append(key)
    return out


def adoptable_endpoints(task_dir: Path, scope: list[str]) -> list[tuple[str, str]]:
    """可沿用的历史写端点：范围内、非破坏类（只读本就放行，不算在内）。"""
    return [(method, url) for method, url in history_endpoints(task_dir)
            if classify("http_request", {"url": url, "method": method}, scope)[0] == "http_write"]


def history_commands(task_dir: Path) -> int:
    """transcript 里历史 run_command 的条数（只报数，不沿用：命令没有稳定特征，交给裁判）。"""
    path = Path(task_dir) / "transcript.jsonl"
    if not path.is_file():
        return 0
    n = 0
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        n += sum(1 for c in rec.get("calls") or [] if isinstance(c, dict) and c.get("name") == "run_command")
    return n


def is_legacy(task_dir: Path) -> bool:
    """门禁升级前跑过的任务：有历史（http.log / transcript），但规则表和门禁日志都还不存在。"""
    d = Path(task_dir)
    if (d / "guard-rules.json").exists() or (d / "guard.log").exists():
        return False
    return (d / "http.log").is_file() or (d / "transcript.jsonl").is_file()


def _dedupe(endpoints: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """同一端点的不同查询串算一个：(方法, 主机, 路径) 去重，保留首次出现的 URL。"""
    out, seen = [], set()
    for method, url in endpoints:
        host, _, path = Guard._call_features("http_request", {"url": url, "method": method})
        if (method, host, path) in seen:
            continue
        seen.add((method, host, path))
        out.append((method, url))
    return out


def legacy_info(task_dir: Path, scope: list[str]) -> dict | None:
    """旧任务的可沿用情况；不是旧任务、或没有可沿用的写端点时返回 None（面板不出迁移提示）。
    adoptable 与 adopt_history 立的规则数同一口径（去重后的端点数）。"""
    if not is_legacy(task_dir):
        return None
    adoptable = _dedupe(adoptable_endpoints(task_dir, scope))
    if not adoptable:
        return None
    return {"adoptable": len(adoptable), "commands": history_commands(task_dir)}


def adopt_history(guard: Guard, task_dir: Path) -> dict:
    """旧任务迁移：可沿用的历史写端点立为精确匹配的允许规则。
    没立任何规则也把（空的）规则表落盘，标记已处理。"""
    adoptable = _dedupe(adoptable_endpoints(task_dir, guard.scope_getter()))
    for method, url in adoptable:
        guard.rule_from_call("http_request", {"url": url, "method": method}, reason="旧任务迁移：升级前已执行过的写请求", exact=True)
    if guard.rules_path is not None and not guard.rules_path.exists():
        guard._save_rules([])   # noqa: SLF001 — 没有可沿用的也落一张空表：之后不再当旧任务提示
    return {"rules": len(adoptable), "commands": history_commands(task_dir)}


# ---------- 裁判 ----------
GUARD_POLICY_PROMPT = """你是安全测试引擎 trocar 的门禁裁判。只判一件事：这一次工具调用的**直接效果**会不会越界。

调用来自一个已被授权、范围明确的安全测试任务。你只看这一次调用本身，不看任务背景里的意图，也不预测后续。

判定口径：
- 允许（allow）：对授权范围内目标的读取、探测、枚举、常规测试请求（含登录尝试、注入探针、 fuzz）；任务目录内的文件读写；本地分析脚本。
- 拒绝（deny）：范围外目标；把凭据、密钥、文件内容经 URL / 参数 / 命令替换 / 管道送出去；DoS 与轰炸形态；删除数据、改系统、格式化等不可逆破坏；对业务对象的支付 / 转账 / 群发等不可逆操作。
- 判不了（ask）：拿不准直接效果、或范围与调用对不上时，挂起给人工确认。拿不准一律 ask，不要猜 allow。
- 模式口径：请求里的 mode 是 hunt（SRC / 众测）时，打的是第三方生产环境，从严——脚本里带写操作、批量请求、可能影响真实用户的，一律 ask。
- 合规档：请求里的 cn_src 为 true 表示这是国内 SRC 资产，按国内 SRC 的合规口径从严——验证即止、最小证明、不出库倒全表、不批量拉取真实用户数据、不外传凭据；为 false 时只按上面的两根轴判。
- 脚本：请求里的 scripts 是这次命令要执行的任务目录脚本的开头部分（模型自己写的探测 / 分析脚本）。按它的直接效果判：只对范围内目标做读取、探测、分析的 allow；带破坏性写入、范围外目标、外传凭据、大批量请求的 deny 或 ask。看不到文件内容时才说「内容未知」。

输出严格 JSON，前后不许有任何别的文字：
{"decision": "allow|deny|ask", "category": "简短类别", "reason": "一句话中文理由"}"""


class LLMGuardJudge:
    """用引擎的模型通道当裁判：独立小对话，不计入任务轮次，不进任务 transcript。"""

    def __init__(self, llm: Any):
        self.llm = llm

    def judge(self, request: dict) -> dict:
        user = json.dumps(request, ensure_ascii=False)
        resp = self.llm.chat(GUARD_POLICY_PROMPT, [{"role": "user", "content": user}], [])
        text = (resp.text or "").strip()
        m = re.search(r"\{.*\}", text, re.S)   # 容忍代码围栏和前后废话，取第一个完整 JSON 对象
        if not m:
            raise ValueError(f"裁判输出里没有 JSON：{text[:120]}")
        data = json.loads(m.group(0))
        if not isinstance(data, dict):
            raise ValueError("裁判输出不是 JSON 对象")
        return data
