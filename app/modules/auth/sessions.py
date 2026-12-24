import secrets

from argon2.exceptions import VerifyMismatchError

from app.core.errors import ServiceError
from app.core.security import digest, hasher
from app.database.pool import connect
from app.modules.auth import repository


def current_user(db, session):
    return repository.current_user(db, digest(session))


def authenticate(token: str):
    with connect() as db:
        result = current_user(db, token)
        if not result:
            raise ServiceError(401, "Войдите в панель")
        return result


def login(login: str, password: str):
    with connect() as db:
        account = repository.account(db, login)
        try:
            if not account or not hasher.verify(account["password_hash"], password):
                raise VerifyMismatchError
        except VerifyMismatchError:
            raise ServiceError(401, "Неверный логин или пароль") from None
        session = secrets.token_urlsafe(32)
        repository.expire_sessions(db)
        repository.start_session(db, digest(session), account["id"])
        return session, current_user(db, session)


def logout(token: str):
    with connect() as db:
        repository.end_session(db, digest(token))


def active(user, token):
    with connect() as db:
        return repository.list_sessions(db, user, digest(token))


def close_other(user, token, session):
    with connect() as db:
        if not repository.close_other(db, user, digest(token), session):
            raise ServiceError(404, "Сеанс недоступен")
    return {"ok": True}


def change_password(account, token, data):
    if data.password == data.current or not data.password.strip():
        raise ServiceError(400, "Задайте другой пароль")
    with connect() as db:
        user = repository.account(db, account["login"])
        if not user or not current_user(db, token):
            raise ServiceError(401, "Войдите в панель")
        try:
            hasher.verify(user["password_hash"], data.current)
        except VerifyMismatchError:
            raise ServiceError(400, "Текущий пароль неверен") from None
        session = secrets.token_urlsafe(32)
        repository.replace_password(db, user["id"], hasher.hash(data.password))
        repository.start_session(db, digest(session), user["id"])
    return session


def rename(account, name):
    if not name.strip():
        raise ServiceError(400, "Введите название проекта")
    with connect() as db:
        repository.rename(db, account["project_id"], name.strip())
    return {"project": name.strip()}
