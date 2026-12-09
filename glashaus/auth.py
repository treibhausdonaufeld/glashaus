"""Login via Authentik (OpenID Connect), plus a development-only login.

The browser session (signed cookie) stores ``account_id`` and ``is_admin``. API clients can
instead send an Authentik-issued JWT as ``Authorization: Bearer ...``; it is checked against
the provider's JWKS.
"""

import logging
import time
from dataclasses import dataclass

import httpx
from authlib.integrations.starlette_client import OAuth, OAuthError
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import RedirectResponse
from joserfc import jwt
from joserfc.errors import JoseError
from joserfc.jwk import KeySet
from sqlalchemy.orm import Session

from glashaus.accounts import provision_user
from glashaus.config import Settings, get_settings
from glashaus.db import session_scope
from glashaus.models import Account

log = logging.getLogger(__name__)

router = APIRouter()
oauth = OAuth()
_registered = False


def _ensure_registered(settings: Settings) -> None:
    global _registered
    if _registered or not settings.oidc_enabled:
        return
    oauth.register(
        name=settings.oidc_provider,
        server_metadata_url=settings.oidc_issuer.rstrip("/") + "/.well-known/openid-configuration",
        client_id=settings.oidc_client_id,
        client_secret=settings.oidc_client_secret,
        client_kwargs={"scope": settings.oidc_scopes},
    )
    _registered = True


def is_admin_from_claims(claims: dict, settings: Settings) -> bool:
    groups = claims.get("groups") or []
    return settings.admin_group in groups


def _login_session(request: Request, account: Account, is_admin: bool) -> None:
    request.session["account_id"] = account.id
    request.session["is_admin"] = is_admin


def login_from_claims(session: Session, claims: dict, settings: Settings) -> tuple[Account, bool]:
    if not claims.get("sub"):
        raise HTTPException(400, "The identity provider sent no subject id.")
    name = claims.get("name") or claims.get("preferred_username") or claims.get("email") or ""
    account = provision_user(
        session,
        provider=settings.oidc_provider,
        user_uid=claims["sub"],
        display_name=name,
        email=claims.get("email"),
    )
    return account, is_admin_from_claims(claims, settings)


@router.get("/auth/login")
async def login(request: Request):
    settings = get_settings()
    if not settings.oidc_enabled:
        if settings.dev_login:
            return RedirectResponse("/login")
        raise HTTPException(503, "Login is not configured (GLASHAUS_OIDC_* settings).")
    _ensure_registered(settings)
    client = oauth.create_client(settings.oidc_provider)
    redirect_uri = settings.base_url.rstrip("/") + "/auth/callback"
    return await client.authorize_redirect(request, redirect_uri)


@router.get("/auth/callback")
async def callback(request: Request):
    settings = get_settings()
    _ensure_registered(settings)
    client = oauth.create_client(settings.oidc_provider)
    try:
        token = await client.authorize_access_token(request)
    except OAuthError as exc:
        log.warning("OIDC login failed: %s", exc.error)
        raise HTTPException(400, "Login failed.") from exc
    claims = dict(token.get("userinfo") or {})
    with session_scope() as session:
        account, is_admin = login_from_claims(session, claims, settings)
        _login_session(request, account, is_admin)
    return RedirectResponse("/")


@router.get("/auth/logout")
async def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/login")


@router.get("/auth/dev-login")
def dev_login(request: Request, name: str, admin: bool = False):
    """Development only: log in as any name (provisioned_by='dev')."""
    settings = get_settings()
    if not settings.dev_login:
        raise HTTPException(404)
    name = name.strip()[:100]
    if not name:
        return RedirectResponse("/login")
    uid = name.lower().replace(" ", "-")
    with session_scope() as session:
        account = provision_user(session, provider="dev", user_uid=uid, display_name=name)
        _login_session(request, account, admin)
    return RedirectResponse("/")


# --- Bearer tokens for API clients -------------------------------------------------------


@dataclass
class _JwksCache:
    keys: KeySet | None = None
    issuer: str = ""
    fetched_at: float = 0.0


_jwks = _JwksCache()
_JWKS_TTL = 3600


def _load_jwks(settings: Settings, force: bool = False) -> tuple[KeySet, str]:
    if not force and _jwks.keys is not None and time.time() - _jwks.fetched_at < _JWKS_TTL:
        return _jwks.keys, _jwks.issuer
    discovery_url = settings.oidc_issuer.rstrip("/") + "/.well-known/openid-configuration"
    metadata = httpx.get(discovery_url, timeout=10).raise_for_status().json()
    jwks = httpx.get(metadata["jwks_uri"], timeout=10).raise_for_status().json()
    _jwks.keys = KeySet.import_key_set(jwks)
    _jwks.issuer = metadata["issuer"]
    _jwks.fetched_at = time.time()
    return _jwks.keys, _jwks.issuer


def claims_from_bearer(token: str, settings: Settings) -> dict:
    """Validate an Authentik JWT (signature, issuer, audience, expiry) and return its claims."""
    if not settings.oidc_enabled:
        raise HTTPException(401, "Bearer tokens are not accepted: OIDC is not configured.")
    keys, issuer = _load_jwks(settings)
    registry = jwt.JWTClaimsRegistry(
        leeway=30,
        iss={"essential": True, "value": issuer},
        aud={"essential": True, "value": settings.oidc_client_id},
        sub={"essential": True},
        exp={"essential": True},
    )
    try:
        decoded = jwt.decode(token, keys, algorithms=["RS256", "ES256", "EdDSA"])
        registry.validate(decoded.claims)
    except (JoseError, ValueError) as exc:
        raise HTTPException(401, "Invalid token.") from exc
    return dict(decoded.claims)
