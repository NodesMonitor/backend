"""HTTP and gRPC adapters must delegate persistence to services."""

import ast
from pathlib import Path


def test_transport_imports():
    root = Path(__file__).resolve().parents[1] / "app"
    adapters = [*root.glob("modules/*/router.py"), *root.glob("integrations/*.py")]
    assert adapters
    for path in adapters:
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(node, ast.Import | ast.ImportFrom):
                continue
            for alias in node.names:
                name = (
                    f"{node.module}.{alias.name}"
                    if isinstance(node, ast.ImportFrom)
                    else alias.name
                )
                assert name.split(".")[0] not in {"psycopg", "psycopg_pool"}, (path, name)
                assert not name.startswith("app.database"), (path, name)
                assert "repository" not in name.split("."), (path, name)
