from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "Sentinel Auth"
    database_url: str
    sync_database_url: str
    token_secret_key: str = "dev-secret-change-me"
    access_token_expire_minutes: int = 60
    default_rate_limit_requests: int = 60
    default_rate_limit_window_seconds: int = 60

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = Settings()