"""Sign in with Keycloak, for a FastAPI app: add_sign_in(app), then a SignedIn parameter."""

import os
from typing import Annotated
from urllib.parse import urlencode

from authlib.integrations.starlette_client import OAuth
from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request
from fastapi.responses import RedirectResponse
from starlette.middleware.sessions import SessionMiddleware

APP_URL = os.environ["APP_URL"]
# A working day: a longer one would outlast a closed account.
SESSION_SECONDS = 8 * 60 * 60
SEE_OTHER = 303

keycloak = OAuth().register(
    "keycloak",
    client_id=os.environ["KEYCLOAK_CLIENT_ID"],
    client_secret=os.environ["KEYCLOAK_CLIENT_SECRET"],
    server_metadata_url=os.environ["KEYCLOAK_ISSUER_URL"] + "/.well-known/openid-configuration",
    client_kwargs={
        "scope": "openid email profile",
        "code_challenge_method": "S256",
        "token_endpoint_auth_method": "client_secret_basic",
    },
)
router = APIRouter(prefix="/auth")


def add_sign_in(app: FastAPI) -> None:
    app.add_middleware(
        SessionMiddleware,
        secret_key=os.environ["SESSION_SECRET"],
        max_age=SESSION_SECONDS,
        https_only=True,
        same_site="lax",
    )
    app.include_router(router)


@router.get("/login")
async def login(request: Request):
    return await keycloak.authorize_redirect(request, APP_URL + "/auth/callback")


@router.get("/callback")
async def callback(request: Request):
    # They pressed No on the consent page.
    if request.query_params.get("error") == "access_denied":
        return RedirectResponse("/")
    token = await keycloak.authorize_access_token(request)
    claims = token["userinfo"]
    wanted = request.session.get("wanted", "/")
    request.session.clear()
    # Key your own users by `sub`: names and emails change.
    request.session["user"] = {
        "sub": claims["sub"],
        "name": claims.get("name"),
        "email": claims.get("email"),
        "roles": claims.get("realm_access", {}).get("roles", []),
    }
    request.session["id_token"] = token["id_token"]
    return RedirectResponse(APP_URL + wanted)


@router.post("/logout")
async def logout(request: Request):
    id_token = request.session.get("id_token")
    request.session.clear()
    if not id_token:
        return RedirectResponse("/", SEE_OTHER)
    # Signs out of Keycloak too, or the next person at this computer is let in.
    end_session = (await keycloak.load_server_metadata())["end_session_endpoint"]
    query = urlencode({"id_token_hint": id_token, "post_logout_redirect_uri": APP_URL + "/"})
    return RedirectResponse(f"{end_session}?{query}", SEE_OTHER)


def signed_in(request: Request) -> dict:
    """The user; anyone else goes to Keycloak, and back to this page after."""
    if "user" in request.session:
        return request.session["user"]
    request.session["wanted"] = f"{request.url.path}?{request.url.query}".rstrip("?")
    raise HTTPException(SEE_OTHER, headers={"Location": "/auth/login"})


# Give every page that needs someone signed in a parameter of this type.
SignedIn = Annotated[dict, Depends(signed_in)]
