"""Thin adapter from the gateway to the existing provider abstraction."""

from __future__ import annotations

from collections.abc import AsyncIterator

from app.config import Settings
from app.providers import LLMClient, StreamEvent


class UpstreamError(RuntimeError):
    """The upstream model failed before or during the response."""


class Upstream:
    def __init__(self, settings: Settings) -> None:
        self.client = LLMClient(settings)

    @property
    def provider(self) -> str:
        return self.client.provider

    @property
    def model(self) -> str:
        return self.client.model

    async def stream(
        self,
        messages: list[dict[str, object]],
        *,
        temperature: float = 0.7,
        max_tokens: int | None = None,
    ) -> AsyncIterator[StreamEvent]:
        async for event in self.client.stream_chat(
            messages,
            temperature=temperature,
            max_tokens=max_tokens,
        ):
            if event.type == "error":
                raise UpstreamError(event.text)
            if event.type in {"delta", "done"}:
                yield event
