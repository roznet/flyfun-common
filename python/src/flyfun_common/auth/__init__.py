"""Auth utilities: JWT, OAuth, config."""

from flyfun_common.auth.app_ticket import (
    APP_TICKET_TTL_SECONDS,
    app_ticket_audiences,
)
from flyfun_common.auth.config import (
    COOKIE_NAME,
    COOKIE_DOMAIN,
    SUPPORTED_PROVIDERS,
    is_dev_mode,
    get_jwt_secret,
    get_jwt_secrets,
    get_registered_providers,
    create_oauth,
    email_url_for,
    get_public_base_url,
    apple_nonce_required,
    native_pkce_required,
    public_url_for,
)
from flyfun_common.auth.jwt_utils import (
    create_token,
    decode_session_token,
    decode_token,
    get_jwt_cookie_max_age,
    get_jwt_expiry_days,
    get_jwt_refresh_threshold_days,
)
from flyfun_common.auth.keys import (
    derive_secret,
    session_middleware_secret,
)
from flyfun_common.auth.magic_link import purge_expired_magic_link_tokens
from flyfun_common.auth.middleware import (
    SlidingSessionMiddleware,
    mark_session_authenticated,
)
from flyfun_common.auth.origin import OriginCheckMiddleware
from flyfun_common.auth.router import create_auth_router
from flyfun_common.auth.signup_guard import (
    SignupActivity,
    SignupRefusal,
    purge_old_signup_events,
    signup_activity,
)

__all__ = [
    "APP_TICKET_TTL_SECONDS",
    "app_ticket_audiences",
    "COOKIE_NAME",
    "COOKIE_DOMAIN",
    "SUPPORTED_PROVIDERS",
    "is_dev_mode",
    "get_jwt_secret",
    "get_jwt_secrets",
    "get_registered_providers",
    "create_oauth",
    "email_url_for",
    "get_public_base_url",
    "native_pkce_required",
    "apple_nonce_required",
    "public_url_for",
    "OriginCheckMiddleware",
    "create_token",
    "decode_token",
    "decode_session_token",
    "derive_secret",
    "session_middleware_secret",
    "get_jwt_cookie_max_age",
    "get_jwt_expiry_days",
    "get_jwt_refresh_threshold_days",
    "SlidingSessionMiddleware",
    "mark_session_authenticated",
    "create_auth_router",
    "purge_expired_magic_link_tokens",
    "SignupActivity",
    "SignupRefusal",
    "purge_old_signup_events",
    "signup_activity",
]
