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
