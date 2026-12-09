"""Runtime configuration, read from environment variables prefixed ``GLASHAUS_``."""

from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="GLASHAUS_", env_file=".env", extra="ignore")

    # Storage. SQLite by default; any SQLAlchemy URL works (e.g. postgresql+psycopg://...).
    database_url: str = "sqlite:///data/glashaus.db"

    # Base64 (urlsafe) encoded 32-byte key. Encrypts the per-user server signing keys.
    # Generate with: glashaus genkey
    master_key: str = ""
    # Signs the session cookie.
    storage_secret: str = ""

    base_url: str = "http://localhost:8080"
    host: str = "0.0.0.0"
    port: int = 8080

    # OpenID Connect (Authentik). The issuer is the provider's discovery base, e.g.
    # https://auth.treibhausdonaufeld.at/application/o/glashaus/
    oidc_provider: str = "authentik"
    oidc_issuer: str = ""
    oidc_client_id: str = ""
    oidc_client_secret: str = ""
    oidc_scopes: str = "openid profile email"
    # Members of this group (from the ``groups`` claim) are Kassa-Team admins.
    admin_group: str = "glashaus-admins"

    # Local development only: a login form that lets you pick any name. Never enable in production.
    dev_login: bool = False

    # Default overdraft limits in cents (negative numbers). Copied into the seeded account
    # types on first start; afterwards they are edited per account type in the admin UI.
    member_overdraft_cents: int = Field(default=-10000, le=0)
    house_bank_overdraft_cents: int = Field(default=-50000, le=0)

    unit: str = "THC"

    @property
    def oidc_enabled(self) -> bool:
        return bool(self.oidc_issuer and self.oidc_client_id)


@lru_cache
def get_settings() -> Settings:
    return Settings()
