"""应用配置：全部来自环境变量 / .env，代码里不出现任何密钥。"""

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # deepseek | ollama | mock
    llm_provider: str = "deepseek"

    deepseek_api_key: str = ""
    deepseek_base_url: str = "https://api.deepseek.com"
    deepseek_model: str = "deepseek-chat"

    ollama_base_url: str = "http://localhost:11434/v1"
    ollama_model: str = "qwen3:4b"

    # 传进模型的 messages 最多约多少 token
    history_token_budget: int = 6000
    max_output_tokens: int = 2048
    agent_max_steps: int = 6


@lru_cache
def get_settings() -> Settings:
    return Settings()
