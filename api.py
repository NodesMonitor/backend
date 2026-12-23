import secrets
from contextlib import asynccontextmanager

from argon2.exceptions import VerifyMismatchError
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from psycopg_pool import PoolTimeout
from pydantic import BaseModel, Field

import incidents
import notifications
import rules
import updates
from access import serve
from app.core.security import digest, hasher
from app.database.migrations import migrate
from app.database.pool import connect, database
from app.modules.auth.sessions import current_user
from groups import routes as group_routes
from nodes import routes


@asynccontextmanager
async def services(app):
    migrate()
    rpc = serve()
    stop, worker = incidents.start()
    delivery = notifications.start(stop)
    try:
        yield
    finally:
        stop.set()
        worker.join(timeout=3)
        delivery.join(timeout=7)
        rpc.stop(3).wait()


@asynccontextmanager
async def lifespan(app):
    with database():
        async with services(app):
            yield

app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
COOKIE = "__Host-nm"


@app.middleware("http")
async def protect(request: Request, call_next):
    if request.method == "POST" and request.headers.get("x-nm-request") != "1":
        return Response(status_code=403)
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    return response


@app.exception_handler(PoolTimeout)
async def unavailable(request, exc):
    return JSONResponse({"detail": "База данных занята"}, status_code=503)

@app.exception_handler(RequestValidationError)
async def invalid(request, exc):
    return JSONResponse({"detail": "Проверьте поля формы"}, status_code=422)


def user(request: Request):
    with connect() as db:
        result = current_user(db, request.cookies.get(COOKIE, ""))
        if not result:
            raise HTTPException(401, "Войдите в панель")
        return result


class Login(BaseModel):
    login: str = Field(max_length=80)
    password: str = Field(max_length=256)


@app.get("/ready")
def ready():
    with connect() as db:
        db.execute("SELECT 1 FROM users LIMIT 1")
    return {"ok": True}


@app.post("/api/login")
def login(data: Login, response: Response):
    with connect() as db:
        account = db.execute("SELECT * FROM users WHERE login=%s", (data.login,)).fetchone()
        try:
            if not account or not hasher.verify(account["password_hash"], data.password):
                raise VerifyMismatchError
        except VerifyMismatchError:
            raise HTTPException(401, "Неверный логин или пароль") from None
        session = secrets.token_urlsafe(32)
        db.execute("DELETE FROM sessions WHERE expires_at<=now()")
        db.execute("INSERT INTO sessions VALUES (%s,%s,now()+interval '12 hours')",
                   (digest(session), account["id"]))
        response.set_cookie(COOKIE, session, max_age=43200, secure=True, httponly=True,
                            samesite="strict", path="/")
        return current_user(db, session)


@app.post("/api/logout")
def logout(request: Request, response: Response):
    with connect() as db:
        db.execute("DELETE FROM sessions WHERE digest=%s",
                   (digest(request.cookies.get(COOKIE, "")),))
    response.delete_cookie(COOKIE, secure=True, httponly=True, samesite="strict")
    return {"ok": True}


@app.get("/api/me")
def me(account=Depends(user)):
    return account


app.include_router(routes(user))
app.include_router(group_routes(user))
app.include_router(incidents.routes(user))
app.include_router(rules.routes(user))
app.include_router(notifications.routes(user))
app.include_router(updates.routes(user))
