import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class DatabaseSettings:
    host: str = "db"
    database: str = "nodemonitor"
    user: str = "backend"
    password_file: Path = Path("/run/secrets/backend")
    max_connections: int = 12

    @classmethod
    def from_env(cls):
        size = int(os.getenv("BACKEND_POOL_SIZE", "12"))
        if not 1 <= size <= 100:
            raise ValueError("BACKEND_POOL_SIZE must be between 1 and 100")
        return cls(max_connections=size)
