from functools import lru_cache

from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    database_url: str = "postgresql+psycopg://abl:abl@localhost:5432/abl"
    jwt_secret: str = "dev-only-insecure-secret"
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 480
    admin_email: str = "admin@example.com"
    admin_password: str = "admin-change-me"
    tenant_name: str = "Default Tenant"
    storage_dir: str = "./.data/documents"
    anthropic_api_key: str = ""
    anthropic_base_url: str = "https://api.anthropic.com"
    llm_model: str = "claude-sonnet-4-5"

    model_config = {"env_prefix": "ABL_"}


@lru_cache
def get_settings() -> Settings:
    return Settings()
