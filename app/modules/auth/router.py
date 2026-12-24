from fastapi import APIRouter, Depends, Request, Response

from app.modules.auth import sessions
from app.modules.auth.schemas import Login

COOKIE = "__Host-nm"
router = APIRouter(prefix="/api")


def user(request: Request):
    return sessions.authenticate(request.cookies.get(COOKIE, ""))


@router.post("/login")
def login(data: Login, response: Response):
    token, account = sessions.login(data.login, data.password)
    response.set_cookie(
        COOKIE, token, max_age=43200, secure=True, httponly=True, samesite="strict", path="/"
    )
    return account


@router.post("/logout")
def logout(request: Request, response: Response):
    sessions.logout(request.cookies.get(COOKIE, ""))
    response.delete_cookie(COOKIE, secure=True, httponly=True, samesite="strict")
    return {"ok": True}


@router.get("/me")
def me(account=Depends(user)):
    return account
