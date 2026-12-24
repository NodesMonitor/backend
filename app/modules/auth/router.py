from uuid import UUID

from fastapi import APIRouter, Depends, Request, Response

from app.modules.auth import sessions
from app.modules.auth.schemas import Login, PasswordChange, ProjectName

COOKIE = "__Host-nm"
router = APIRouter(prefix="/api")


def user(request: Request):
    return sessions.authenticate(request.cookies.get(COOKIE, ""))


@router.post("/login")
def login(data: Login, response: Response):
    token, account = sessions.login(data.login, data.password)
    set_session(response, token)
    return account


def set_session(response, token):
    response.set_cookie(
        COOKIE, token, max_age=43200, secure=True, httponly=True, samesite="strict", path="/"
    )


@router.post("/logout")
def logout(request: Request, response: Response):
    sessions.logout(request.cookies.get(COOKIE, ""))
    response.delete_cookie(COOKIE, secure=True, httponly=True, samesite="strict")
    return {"ok": True}


@router.get("/me")
def me(account=Depends(user)):
    return account


@router.get("/sessions")
def active(request: Request, account=Depends(user)):
    return sessions.active(account["user_id"], request.cookies[COOKIE])


@router.post("/sessions/{session}/close")
def close_other(session: UUID, request: Request, account=Depends(user)):
    return sessions.close_other(account["user_id"], request.cookies[COOKIE], session)


@router.post("/password")
def change_password(
    data: PasswordChange, request: Request, response: Response, account=Depends(user)
):
    set_session(response, sessions.change_password(account, request.cookies[COOKIE], data))
    return {"ok": True}


@router.post("/project")
def rename(data: ProjectName, account=Depends(user)):
    return sessions.rename(account, data.name)
