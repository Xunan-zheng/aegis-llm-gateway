#!/usr/bin/env bash
# Codespaces 启动后执行：装 uv、同步依赖、准备 .env
set -euo pipefail

python -m pip install --user uv
python -m uv sync --frozen

if [ ! -f .env ]; then
  if [ -n "${DEEPSEEK_API_KEY:-}" ]; then
    sed -e 's/^LLM_PROVIDER=.*/LLM_PROVIDER=deepseek/' \
        -e "s|^DEEPSEEK_API_KEY=.*|DEEPSEEK_API_KEY=${DEEPSEEK_API_KEY}|" \
        .env.example > .env
    echo "已根据 Codespaces Secret 生成 .env（deepseek 模式）"
  else
    cp .env.example .env
    echo "已生成 .env（mock 模式）。可添加 DEEPSEEK_API_KEY Secret 后重建容器，或直接编辑 .env。"
  fi
fi
