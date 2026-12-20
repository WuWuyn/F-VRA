from pathlib import Path
import os
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    repo_cache_dir: Path = Path.home() / ".fvra" / "repos"
    fvra_snapshot_root: Path = Field(
        default_factory=lambda: Path.home() / "rq3-snapshots",
        validation_alias="FVRA_SNAPSHOT_ROOT",
    )

    bm25_top_k: int = 100
    llm_top_k: int = 20
    llm_batch_size: int = 10
    embedding_batch_size: int = 16
    embedding_max_workers: int = Field(default=1, ge=1, le=8)
    local_llm_api_key: str = ""
    local_llm_base_url: str = ""
    local_llm_model: str = ""
    llm_provider: str = "auto"
    local_embedding_api_key: str = ""
    local_embedding_base_url: str = ""
    local_embedding_model: str = ""

    @property
    def llm_api_key(self) -> str:
        return self.local_llm_api_key

    @property
    def llm_base_url(self) -> str:
        return self.local_llm_base_url

    @property
    def llm_model(self) -> str:
        override = os.getenv("LLM_MODEL_OVERRIDE")
        if override:
            return override
        return self.local_llm_model

    @property
    def embedding_api_key(self) -> str:
        return self.local_embedding_api_key or self.local_llm_api_key

    @property
    def embedding_base_url(self) -> str:
        if self.embedding_api_key and self.local_embedding_base_url:
            return self.local_embedding_base_url
        return ""

    @property
    def embedding_model(self) -> str:
        override = os.getenv("EMBEDDING_MODEL_OVERRIDE")
        if override:
            return override
        if (self.local_embedding_api_key or self.local_llm_api_key) and self.local_embedding_model:
            return self.local_embedding_model
        return ""


settings = Settings()
