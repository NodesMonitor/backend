"""Expire undelivered secrets even when the target agent stays offline."""

import logging

from app.modules.applications import service


def run(stop):
    while not stop.wait(30):
        try:
            service.expire()
        except Exception:
            logging.getLogger(__name__).exception("Application timeout cleanup failed")
