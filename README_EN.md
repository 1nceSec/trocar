<div align="center">

# Trocar

**An engine that turns security-testing methodology into a standalone service**

[中文](README.md) | English

[![GitHub release](https://img.shields.io/github/v/release/1nceSec/trocar)](https://github.com/1nceSec/trocar/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

</div>

## What is this?

Trocar is a Python-standard-library engine that runs a security-testing **methodology** (Markdown spec files) as an autonomous task: the loop is owned by code, the board is the source of truth, every tool call passes a guard, and each task gets a visual dashboard. No third-party dependencies, no host framework, ships with a Dockerfile.

Four modes: `pentest` (coverage matrix), `hunt` (bug bounty, chain table), `redteam` (kill chain), `audit` (code audit, ledger + falsification).

**The methodology is pluggable.** The repo ships a sanitized **example spec** (`AGENTS.md`, `modes/`, `skills/trocar-core/SKILL.md`, `rules/boundaries.md`) that only describes how to record things on the board and how to cooperate with the guard — the playbook sections are placeholders. Replace them with your own methodology, or point `--root <spec dir>` at a directory outside the repo.

## Usage

```
TROCAR_LLM_API=anthropic|openai   TROCAR_LLM_BASE_URL=…   TROCAR_LLM_MODEL=…   TROCAR_LLM_API_KEY=…
```

```powershell
python -m trocar run --mode hunt --target https://target --scope "*.example.com,10.0.0.0/24"
python -m trocar serve --port 8000 --sessions sessions     # binds 127.0.0.1 by default
python -X utf8 -m unittest discover -s tests               # 211 tests, standard library only
```

```powershell
docker build -t trocar .
docker run --rm -p 127.0.0.1:8000:8000 -v trocar-data:/data -e TROCAR_LOCAL_ONLY=1 -e TROCAR_LLM_… trocar
```

## Guard

Every tool call goes through `trocar/guard.py` at the single entry point `call_tool()`:

1. **Deterministic layer** — out-of-scope targets, exfiltration shapes, reads of system credential files and malformed hosts are denied; destructive endpoints are held for a human.
2. **Task rules** — `guard-rules.json` in the task directory, editable from the dashboard; "always allow" on a pending card becomes a rule. Rules cannot override hard denies or mode policy.
3. **Judge** — gray-zone calls (in-scope state-changing requests, network commands, local scripts) go to an LLM judge that only decides the direct effect of this one call, returning strict JSON. When the judge is missing or unreachable, gray-zone calls are held for a human.

Set `TROCAR_JUDGE_MODEL` to use a cheap, fast model for the judge (same endpoint and key as the main model). The judge sees the head of scripts referenced by a command; its cache is keyed by command + script content. In `hunt` mode, in-scope write requests are always held (rules can relax per endpoint). `audit` mode never touches the network.

## Security model

- Binds to 127.0.0.1 by default; without a token the Host header is always validated (DNS-rebinding defence). Exposing the service requires a token.
- Write operations validate Origin / Sec-Fetch-Site.
- `http_request` only reaches in-scope hosts and re-checks scope on every redirect hop; sensitive header values are redacted in logs.
- File tools are confined to the task directory; board, transcript and guard files are reserved.
- Credentials only enter the task's prompt and are never persisted; one process per task (file lock).

## What changed in v2

v1 was a web application with a database and templates. v2 is a standard-library engine: state lives in the task directory, the loop / roadmap / guard are owned by code, and the methodology is a pluggable spec. The v1 code is preserved under the `v1.x` tags.
