"""Modular FastAPI routers for the AI-SPM connector API."""

from .setup_router import (
    configure_setup_router,
    enforce_loopback_origin,
    require_loopback_or_token,
    require_setup_auth,
    router as setup_router,
)

__all__ = [
    "configure_setup_router",
    "enforce_loopback_origin",
    "require_loopback_or_token",
    "require_setup_auth",
    "setup_router",
]
