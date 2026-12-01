# Trocar：把方法论规格跑成独立服务。引擎只用 Python 标准库，镜像里不装任何第三方包。
#
#   docker build -t trocar .
#
# 只给本机用（端口只映射到 127.0.0.1，可以不带口令）：
#   docker run --rm -p 127.0.0.1:8000:8000 -v trocar-data:/data -e TROCAR_LOCAL_ONLY=1 \
#     -e TROCAR_LLM_API=anthropic -e TROCAR_LLM_BASE_URL=… -e TROCAR_LLM_MODEL=… -e TROCAR_LLM_API_KEY=… trocar
#
# 给别的机器用（必须带口令，打开 http://主机:8000/?token=…）：
#   docker run --rm -p 8000:8000 -v trocar-data:/data -e TROCAR_TOKEN=一串口令 -e TROCAR_LLM_… trocar
#
# 容器里监听的是 0.0.0.0（否则端口映射不进来），暴不暴露由 -p 决定：不设 TROCAR_TOKEN 也不设 TROCAR_LOCAL_ONLY 时起不来。
# 任务数据（板、留痕、证据）在 /data，用卷挂着，容器删了也还在。命令行工具在容器里一样能用（覆盖 CMD 即可，路径由环境变量给）：
#   docker run --rm -it -v trocar-data:/data -e TROCAR_LLM_… trocar run --mode hunt --target https://目标

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TROCAR_ROOT=/app \
    TROCAR_SESSIONS=/data/sessions

WORKDIR /app

# 引擎自带内置提示词，镜像里不带任何方法论。要带自己的方法论：把 AGENTS.md、modes/、rules/ 放进仓库根目录，
# 再把下面三行 COPY 的注释去掉。skills/ 里放你自己的技能（每个子目录一份 SKILL.md）。
# tests/、sessions/、.venv 由 .dockerignore 挡在外面
COPY README.md ./
# COPY AGENTS.md ./
# COPY modes ./modes
# COPY rules ./rules
COPY skills ./skills
COPY trocar ./trocar

RUN useradd --system --uid 10001 --no-create-home trocar \
    && mkdir -p /data/sessions \
    && chown -R trocar:trocar /data

USER trocar
VOLUME ["/data"]
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)"]

ENTRYPOINT ["python", "-m", "trocar"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8000"]
