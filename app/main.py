from contextlib import asynccontextmanager, nullcontext

from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from psycopg_pool import PoolTimeout

from app.core.config import embedded_workers
from app.core.errors import ServiceError
from app.database.migrations import migrate
from app.database.pool import connect, database
from app.integrations.access import serve
from app.modules.applications.router import router as applications_router
from app.modules.auth.router import router as auth_router
from app.modules.backups.router import router as backups_router
from app.modules.groups.router import router as groups_router
from app.modules.incidents.router import router as incidents_router
from app.modules.nodes.router import router as nodes_router
from app.modules.notifications.router import router as notifications_router
from app.modules.rules.router import router as rules_router
from app.modules.updates.router import router as updates_router
from app.workers.runtime import workers


@asynccontextmanager
async def lifespan(app):
    embedded = embedded_workers()
    with database():
        migrate()
        rpc = serve()
        try:
            with workers() if embedded else nullcontext():
                yield
        finally:
            rpc.stop(3).wait()


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)


@app.exception_handler(ServiceError)
async def service_error(request, exc):
    return JSONResponse({"detail": exc.detail}, status_code=exc.status)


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


@app.get("/ready")
def ready():
    with connect() as db:
        db.execute("SELECT 1 FROM users LIMIT 1")
    return {"ok": True}


app.include_router(auth_router)
app.include_router(backups_router)
app.include_router(nodes_router)
app.include_router(groups_router)
app.include_router(incidents_router)
app.include_router(rules_router)
app.include_router(notifications_router)
app.include_router(updates_router)
app.include_router(applications_router)
