"""命令行入口。

  python -m trocar serve [--host 127.0.0.1] [--port 8000] [--root 规格目录] [--sessions 任务目录] [--token 口令] [--proxy direct|地址]
  python -m trocar run   --target <目标> [--mode <mode>] [--scope a,b] [--credentials …] [--max-rounds N]
  python -m trocar run   --resume <任务 id> [--adopt-history ask|yes|no]   续做旧任务
  python -m trocar render <任务目录> [--out 页面.html]
  python -m trocar tick   <任务 id>      新鲜会话决策者：只看板快照，要一个下一步建议
  python -m trocar guard  <任务 id> [--adopt]   看门禁状态（待审卡、拦截历史）；--adopt 沿用旧任务的历史写端点

模型是可配置的动态调用，用环境变量或参数给：
  TROCAR_LLM_API（anthropic / openai，默认 anthropic）、TROCAR_LLM_BASE_URL、TROCAR_LLM_MODEL、TROCAR_LLM_API_KEY
  TROCAR_LLM_MAX_TOKENS、TROCAR_LLM_TIMEOUT、TROCAR_LLM_EXTRA（附加请求字段的 JSON，如 {"temperature": 0.2}）

门禁裁判也是一次模型调用，默认跟主模型共用地址 / 协议 / 密钥。建议单独指到便宜快的模型（如 Flash）：
  TROCAR_JUDGE_MODEL（或 --judge-model）      裁判模型名；不设 = 用主模型
  TROCAR_JUDGE_TIMEOUT（或 --judge-timeout）  裁判单次最长秒数，默认 60；超时或不可达时灰区调用挂起等人
  --no-guard-judge                            不配裁判：灰区调用一律挂起等人

服务相关的环境变量：
  TROCAR_ROOT / TROCAR_SESSIONS   规格目录和任务目录的默认值（容器里由镜像设好）
  TROCAR_TOKEN        口令。绑定对外地址（--host 0.0.0.0）时必须设；等价于 --token
  TROCAR_LOCAL_ONLY=1 声明「端口只映射给本机」（容器里 -p 127.0.0.1:8000:8000），这时绑定 0.0.0.0 可以不带口令
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from pathlib import Path

from . import __version__
from .agent import Runner, TaskStore
from .board import MODES
from .guard import Guard, LLMGuardJudge
from .llm import LLMConfig, LLMError, make_llm
from .methodology import Methodology, REPO_ROOT
from .render import task_html
from .web import Service, make_server


def _utf8_stdout() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError):
            pass


def _scope(text: str | None) -> list[str]:
    """授权范围：逗号分隔，全角逗号、顿号、分号和空格也都认。"""
    return [s for s in re.split(r"[,，、;；\s]+", text or "") if s.strip()]


def _llm_config(args) -> LLMConfig:
    return LLMConfig.from_env(api=args.llm_api or None, base_url=args.llm_base_url or None, model=args.llm_model or None, api_key=args.llm_key or None)


def _judge(args):
    """门禁裁判：跟主模型共用地址 / 协议 / 密钥，模型名和超时单独给（TROCAR_JUDGE_MODEL / --judge-model，推荐便宜快的 Flash）。
    裁判是独立的小调用，输出就是一行 JSON：给足余量但不按主模型的 180 秒等——裁判卡住不能把任务卡住。
    返回 None = 不配裁判，门禁走兜底（灰区挂起等人）。"""
    if args.no_guard_judge:
        return None
    try:
        cfg = _llm_config(args)
        cfg.model = (args.judge_model or os.environ.get("TROCAR_JUDGE_MODEL") or "").strip() or cfg.model
        cfg.max_tokens = int(os.environ.get("TROCAR_JUDGE_MAX_TOKENS") or 2000)
        cfg.timeout = int(args.judge_timeout or os.environ.get("TROCAR_JUDGE_TIMEOUT") or 60)
        return LLMGuardJudge(make_llm(cfg))
    except (LLMError, ValueError) as e:
        print(f"提示：门禁裁判没有启用（{e}）。灰区调用会挂起等人。")
        return None


def _service(args, guard: bool = True) -> Service:
    """guard=True：每个任务必挂门禁（run / serve 一律如此），裁判没配上就走兜底挂起。
    只读的子命令（看门禁状态、渲染页面）传 guard=False：不为看一眼去配裁判。"""
    judge = _judge(args) if guard else None
    return Service(args.root, args.sessions, llm_config=_llm_config(args), http_proxy=args.proxy,
                   command_timeout_max=args.command_timeout, reground_minutes=args.reground, guard_judge=judge, guard=guard)


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--root", default=os.environ.get("TROCAR_ROOT") or str(REPO_ROOT), help="规格目录（含 AGENTS.md、modes/、skills/、rules/），默认是本仓；容器里由 TROCAR_ROOT 给")
    p.add_argument("--sessions", default=os.environ.get("TROCAR_SESSIONS") or "sessions", help="任务目录，默认 ./sessions；容器里由 TROCAR_SESSIONS 给")
    p.add_argument("--llm-api", choices=["anthropic", "openai"], help="模型接口协议，默认读 TROCAR_LLM_API")
    p.add_argument("--llm-base-url", help="模型接口地址，默认读 TROCAR_LLM_BASE_URL")
    p.add_argument("--llm-model", help="模型名，默认读 TROCAR_LLM_MODEL")
    p.add_argument("--llm-key", help="密钥，默认读 TROCAR_LLM_API_KEY（建议用环境变量，别写在命令行里）")
    p.add_argument("--judge-model", help="门禁裁判的模型名（地址 / 协议 / 密钥跟主模型共用），默认读 TROCAR_JUDGE_MODEL，不设 = 用主模型。推荐便宜快的 Flash")
    p.add_argument("--judge-timeout", type=int, help="裁判单次最长秒数，默认读 TROCAR_JUDGE_TIMEOUT 或 60")
    p.add_argument("--proxy", default=None, help="HTTP 工具的代理：direct 不走代理，否则是代理地址；不填跟环境变量")
    p.add_argument("--command-timeout", type=int, default=300, help="单条命令最长跑多少秒")
    p.add_argument("--reground", type=int, default=30, help="连续测试多少分钟后重读速查卡")
    p.add_argument("--no-guard-judge", action="store_true", help="不配裁判：灰区调用一律挂起等人")


def cmd_serve(args) -> int:
    token = args.token or os.environ.get("TROCAR_TOKEN", "")
    service = _service(args)
    service.token = token
    server = make_server(service, args.host, args.port, allow_exposed=os.environ.get("TROCAR_LOCAL_ONLY", "") == "1")
    host, port = server.server_address[:2]
    shown = "127.0.0.1" if args.host in ("0.0.0.0", "::") else host
    print(f"trocar {__version__}　看板：http://{shown}:{port}/" + (f"?token={token}" if token else ""))
    print(f"规格目录：{Path(args.root).resolve()}　任务目录：{Path(args.sessions).resolve()}")
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print("监听的是对外地址：" + ("所有请求都要带口令。" if token else "没设口令，只接受通过本机地址访问（端口映射给本机：-p 127.0.0.1:端口:端口）。"))
    print("Ctrl+C 结束。")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def _adopt_legacy(service: Service, task_id: str, choice: str) -> None:
    """续做旧任务前的迁移：升级前跑过的任务没有规则表，把已执行过的合规写端点立成规则，续做时这些端点不再被拦。
    choice=ask 且终端可交互时问一句；不可交互（管道 / 计划任务）默认不沿用——照新门禁走，裁判在就不会多拦。"""
    info = service.guard_legacy(task_id)
    if not info:
        return
    if choice == "ask":
        if not sys.stdin.isatty():
            return
        print(f"\n这是门禁升级前的任务：历史上有 {info['adoptable']} 个可沿用的写端点"
              + (f"、{info['commands']} 条命令" if info.get("commands") else "") + "。")
        pick = input("沿用这些写端点吗（立为允许规则；破坏类 / 范围外不沿用）？y = 沿用，其它 = 不沿用：").strip().lower()
        choice = "yes" if pick == "y" else "no"
    if choice == "yes":
        res = service.guard_adopt(task_id)
        print(f"已沿用 {res['rules']} 个历史写端点（规则在任务目录 guard-rules.json）。")


def cmd_run(args) -> int:
    """同步跑一个任务：跑完在终端出结论，并生成看板页面。任务停下来等回答时，就在终端里问。"""
    service = _service(args)
    if args.resume:
        try:
            task = service.get(args.resume)
        except (ValueError, OSError, KeyError, TypeError):
            task = None
        if task is None:
            raise ValueError(f"没有任务 {args.resume!r}（任务目录：{Path(args.sessions).resolve()}）")
        _adopt_legacy(service, args.resume, args.adopt_history)   # 先迁移再起引擎：规则要在第一条调用之前就位
        service.resume(args.resume, args.note or "", args.credentials or "", extra_scope=_scope(args.scope) or None)
        task_id, runner = args.resume, service.runners[args.resume]
        print(f"续做任务 {task_id}" + (f"（补充：{args.note}）" if args.note else "") + ("（扩范围：" + args.scope + "）" if args.scope else ""))
    else:
        if not (args.target or "").strip():
            raise ValueError("新建任务要给 --target；续做旧任务用 --resume <任务 id>")
        cn_src = None if args.profile == "auto" else args.profile == "cn-src"
        task = service.create(args.mode, args.target, _scope(args.scope), args.credentials or "", args.max_rounds, cn_src=cn_src)
        task_id, runner = task.id, service.runners[task.id]
        print(f"任务 {task_id}")
    try:
        while True:
            while runner.alive():
                time.sleep(0.5)
            task = runner.snapshot()
            if task.status != "paused":
                break
            if task.guard_pending:   # 门禁待审：终端里批准 / 拒绝
                card = task.guard_pending
                print(f"\n门禁待审：{card.get('tool')}　{card.get('summary')}\n{card.get('reason')}")
                try:
                    pick = input("批准吗？y = 允许一次，a = 一直允许（生成规则），n / 回车 = 拒绝：").strip().lower()
                    action = {"y": "approve_once", "a": "approve_always"}.get(pick, "deny")
                    reason = "" if action != "deny" else input("拒绝理由（可空）：").strip()
                except EOFError:
                    print("没有可读的标准输入，任务保持暂停。起看板（serve）后在待审卡上批准，或用 --judge-model 配上裁判续做。")
                    break
                service.answer(task_id, reason, guard_action=action)
                continue
            print(f"\n任务暂停，等你的回答：{task.question}")
            try:
                answer = input("回答（直接回车 = 不补充，让它自己判断）：").strip()
            except EOFError:
                print("没有可读的标准输入，任务保持暂停。起看板（serve）后在页面上回答，或之后用 --resume 续做。")
                break
            service.answer(task_id, answer)
    except KeyboardInterrupt:
        runner.stop()
        while runner.alive():
            time.sleep(0.2)
    task = runner.snapshot()
    task_dir = service.store.dir_of(task.id)
    (task_dir / "dashboard.html").write_text(task_html(task), encoding="utf-8")
    s = task.progress()
    print(f"\n任务 {task.id}　{task.status}{' / ' + task.outcome if task.outcome else ''}　轮次 {task.round}")
    print(f"结论：{task.summary or '—'}")
    if task.next_step:
        print(f"下一步：{task.next_step}")
    print(f"发现 {len(task.findings)}　意图待办 {len(task.open_intents())}　事实 {len(task.facts)}　{s['label']} {s['value'] or (str(s['pct']) + '%' if s['pct'] is not None else '—')}")
    for v in task.findings:
        print(f"  {v.id} {v.label}　{v.type}　{v.endpoint}　{v.title}　证据：{v.evidence}")
    print(f"看板：{task_dir / 'dashboard.html'}")
    if task.status == "paused" or task.outcome in ("max_rounds", "error", "interrupted"):
        print(f"接着跑：python -m trocar run --resume {task.id} --sessions {args.sessions}")
    return 0 if task.status == "finished" and task.outcome != "max_rounds" else 1   # 被轮次上限截断不算收工


def cmd_render(args) -> int:
    task_dir = Path(args.task_dir)
    task = TaskStore(task_dir.parent).load(task_dir.name)
    out = Path(args.out) if args.out else task_dir / "dashboard.html"
    out.write_text(task_html(task), encoding="utf-8")
    print(f"看板：{out.resolve()}")
    return 0


def cmd_tick(args) -> int:
    """新鲜会话决策者：不带历史，只喂板快照，要一个下一步建议（建议而已，不替你执行）。"""
    service = _service(args, guard=False)
    task = service.store.load(args.task_id)
    llm = make_llm(_llm_config(args))
    resp = llm.chat("你是安全测试任务的独立复盘决策者，只输出 JSON。", [{"role": "user", "content": service.methodology.tick_prompt(task)}], [])
    m = re.search(r"\{.*\}", resp.text or "", re.S)
    if not m:
        raise ValueError(f"决策者输出里没有 JSON：{(resp.text or '')[:200]}")
    data = json.loads(m.group(0))
    print(json.dumps(data, ensure_ascii=False, indent=1))
    return 0 if isinstance(data.get("finish"), bool) else 1


def cmd_guard(args) -> int:
    """看一个任务的门禁状态：待审卡、拦截历史、旧任务迁移情况。--adopt：沿用升级前已执行过的合规写端点。
    批准 / 拒绝待审卡要回到跑着这个任务的进程（面板或 run 的终端）：重放调用靠的是内存里的原始参数。"""
    service = _service(args, guard=False)
    task = service.store.load(args.task_id)
    if args.adopt:
        res = service.guard_adopt(args.task_id)
        print(f"已沿用 {res['rules']} 个历史写端点（规则在任务目录 guard-rules.json）。" if res else f"没有任务 {args.task_id!r}")
        return 0 if res else 2
    r = service.runners.get(args.task_id)
    print(f"任务 {task.id}　{task.status}{' / ' + task.outcome if task.outcome else ''}")
    if task.guard_pending:
        card = task.guard_pending
        has_original = r is not None and r._guard_pending is not None
        print(f"\n待审卡：{card.get('tool')}　{card.get('summary')}")
        print(f"理由：{card.get('reason')}")
        print("处理：本进程内可批（面板 / run 终端）。" if has_original else
              "处理：原始调用不在本进程（引擎重启过或别的进程在跑）——待审卡只能拒绝，到面板或原进程的终端操作。")
    else:
        print("\n没有待审卡。")
    info = service.guard_legacy(args.task_id)
    if info:
        print(f"\n这是门禁升级前的任务：{info['adoptable']} 个可沿用的历史写端点"
              + (f"、{info['commands']} 条历史命令" if info.get("commands") else "") + "。沿用：加 --adopt，或在面板上点「沿用历史写端点」。")
    entries = (r.guard if r is not None else Guard(lambda: task.mode, lambda: task.scope,
               service.store.dir_of(task.id) / "guard-rules.json", service.store.dir_of(task.id) / "guard.log")).tail_log(15)
    print(f"\n门禁日志（最近 {len(entries)} 条）：")
    for e in entries:
        print(f"  [{e['ts']}] {e['stage']}/{e['verdict']} {e['tool']} {e['category']} — {(e['summary'] or '')[:90]}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="trocar", description="把方法论规格跑成独立的安全测试服务")
    ap.add_argument("--version", action="version", version=f"trocar {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("serve", help="起服务：看板 + 新建任务")
    _common(p)
    p.add_argument("--host", default="127.0.0.1", help="绑定地址，默认 127.0.0.1；0.0.0.0 对外暴露，必须带口令（或 TROCAR_LOCAL_ONLY=1）")
    p.add_argument("--port", type=int, default=8000)
    p.add_argument("--token", default="", help="口令；设了之后每个请求都要带。也可用环境变量 TROCAR_TOKEN")
    p.set_defaults(fn=cmd_serve)

    p = sub.add_parser("run", help="不起服务，同步跑一个任务")
    _common(p)
    p.add_argument("--mode", choices=MODES, help="不填就按目标描述里的词选，默认 pentest")
    p.add_argument("--target", help="目标 URL 或源码目录")
    p.add_argument("--resume", help="续做这个任务（任务 id），不新建")
    p.add_argument("--note", help="续做时的补充说明：聚焦指令、换方向、补材料")
    p.add_argument("--scope", help="新建任务：授权范围，逗号分隔（主机 / *.域名 / 网段），不填 = 只限目标主机；续做任务：在原范围上追加")
    p.add_argument("--adopt-history", choices=["ask", "yes", "no"], default="ask",
                   help="续做门禁升级前的旧任务：要不要把它升级前已执行过的合规写端点立成允许规则。ask = 终端可交互就问一句（默认），yes / no = 不问")
    p.add_argument("--credentials", help="凭据（Cookie 等），只进本次任务的提示词，不落盘")
    p.add_argument("--profile", choices=["auto", "cn-src", "default"], default="auto",
                   help="合规档：cn-src = 国内 SRC 资产（红线档，hunt 的写请求一律挂起），default = 默认口径，auto = 按模式默认（挖洞算国内 SRC，其它默认）")
    p.add_argument("--max-rounds", type=int, default=60)
    p.set_defaults(fn=cmd_run)

    p = sub.add_parser("render", help="把一个任务目录里的 task.json 渲染成看板页面")
    p.add_argument("task_dir")
    p.add_argument("--out")
    p.set_defaults(fn=cmd_render)

    p = sub.add_parser("tick", help="新鲜会话决策者：看板快照要一个下一步建议（JSON；不执行，默认不开，显式调用）")
    _common(p)
    p.add_argument("task_id")
    p.set_defaults(fn=cmd_tick)

    p = sub.add_parser("guard", help="看一个任务的门禁状态：待审卡与拦截历史（批准/拒绝在面板或 run 的终端里做）")
    _common(p)
    p.add_argument("task_id")
    p.add_argument("--adopt", action="store_true", help="旧任务迁移：把升级前已执行过的合规写端点立成允许规则")
    p.set_defaults(fn=cmd_guard)
    return ap


def main(argv: list[str] | None = None) -> int:
    _utf8_stdout()
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args)
    except (LLMError, FileNotFoundError, ValueError) as e:
        print(f"错误：{e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
