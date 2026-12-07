"""Sistema di logging centralizzato per il debug.

Scrive sempre su file (~/.sealionconsole/logs/sealion.log) e, se la
variabile d'ambiente SEALION_DEBUG=1 è attiva, mostra i log di debug
anche a terminale. Il logging non deve MAI bloccare il programma.
"""
from __future__ import annotations

import logging
import os

from core.paths import LOG_DIR

LOG_NAME = "sealion"
_configured = False


def setup_logging() -> logging.Logger:
    global _configured
    logger = logging.getLogger(LOG_NAME)
    if _configured:
        return logger

    logger.setLevel(logging.DEBUG)
    logger.propagate = False

    try:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        fh = logging.FileHandler(LOG_DIR / "sealion.log", encoding="utf-8")
        fh.setLevel(logging.DEBUG)
        fh.setFormatter(logging.Formatter(
            "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
        ))
        logger.addHandler(fh)
    except OSError:
        # Se non possiamo scrivere il log, il programma deve comunque partire.
        pass

    if os.environ.get("SEALION_DEBUG"):
        sh = logging.StreamHandler()
        sh.setLevel(logging.DEBUG)
        sh.setFormatter(logging.Formatter(
            "\033[90m[%(levelname)s] %(name)s: %(message)s\033[0m"
        ))
        logger.addHandler(sh)

    _configured = True
    logger.debug("Logging inizializzato (debug=%s)", bool(os.environ.get("SEALION_DEBUG")))
    return logger


def get_logger(name: str) -> logging.Logger:
    """Restituisce un logger figlio (es. get_logger(__name__))."""
    setup_logging()
    return logging.getLogger(f"{LOG_NAME}.{name}")
