"""命令行流式聊天，用来验证 provider 层。

用法（在项目根目录）：
    uv run python scripts/chat.py
    LLM_PROVIDER=deepseek uv run python scripts/chat.py
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.config import get_settings  # noqa: E402
from app.providers import LLMClient  # noqa: E402


async def main() -> None:
    settings = get_settings()
    client = LLMClient(settings)
    print(f"[{client.provider} / {client.model}] 输入内容，Ctrl+C 退出\n")

    messages: list[dict[str, str]] = [
        {"role": "system", "content": "你是一个简洁、准确的助手。"}
    ]

    while True:
        try:
            user_input = input("你> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not user_input:
            continue

        messages.append({"role": "user", "content": user_input})
        print("AI> ", end="", flush=True)

        answer: list[str] = []
        async for event in client.stream_chat(messages):
            if event.type == "delta":
                print(event.text, end="", flush=True)
                answer.append(event.text)
            elif event.type == "reasoning":
                continue  # 想观察思考过程可以打印，这里保持输出干净
            elif event.type == "error":
                print(f"\n[错误] {event.text}")
        print("\n")

        if answer:
            messages.append({"role": "assistant", "content": "".join(answer)})


if __name__ == "__main__":
    asyncio.run(main())
