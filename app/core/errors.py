class ServiceError(Exception):
    """Expected business error translated by the HTTP adapter."""

    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail
