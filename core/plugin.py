"""Classe base dei plugin e registry con isolamento degli errori.

Ogni comando della console è un plugin che eredita da `ConsolePlugin`.
Il crash di un plugin (eccezione non gestita) viene intercettato dal
registry, loggato con traceback completo e trasformato in un messaggio
d'errore: la console resta viva.
"""
from __future__ import annotations

import argparse
import importlib
import pkgutil
import sys
from abc import ABC, abstractmethod

from core.logging_setup import get_logger
from core.models import ConsoleState

log = get_logger("plugin")


class ConsolePlugin(ABC):
    """Classe base per tutti i comandi della console.

    Attributi:
        name: nome del comando (chiave del subparser).
        summary: descrizione breve mostrata nell'help.
        needs_state: se True il comando richiede la console interattiva.
    """

    name: str = ""
    summary: str = ""
    needs_state: bool = False

    def configure_parser(self, subparsers) -> argparse.ArgumentParser:
        """Registra il subparser per questo comando. Override per argomenti custom."""
        return subparsers.add_parser(self.name)

    @abstractmethod
    def run(self, args: argparse.Namespace, state: ConsoleState) -> int:
        """Esegue il comando. Deve restituire un exit code."""
        raise NotImplementedError


class PluginRegistry:
    """Raccoglie i plugin, costruisce il parser e dispaccia in modo sicuro."""

    def __init__(self) -> None:
        self._plugins: dict[str, ConsolePlugin] = {}

    def register(self, plugin: ConsolePlugin) -> None:
        if not plugin.name:
            log.warning("Plugin senza nome ignorato: %r", plugin)
            return
        if plugin.name in self._plugins:
            log.warning("Plugin duplicato '%s', sovrascritto", plugin.name)
        self._plugins[plugin.name] = plugin
        log.debug("Registrato plugin: %s", plugin.name)

    def names(self) -> set[str]:
        return set(self._plugins)

    def build_parser(self) -> argparse.ArgumentParser:
        parser = argparse.ArgumentParser(prog="slconsole", add_help=False)
        parser.add_argument("-h", "--help", action="store_true")
        parser.add_argument("--version", action="store_true")
        subparsers = parser.add_subparsers(dest="command")
        for plugin in sorted(self._plugins.values(), key=lambda p: p.name):
            try:
                plugin.configure_parser(subparsers)
            except Exception:
                log.exception("configure_parser fallita per plugin '%s'", plugin.name)
        return parser

    def dispatch(self, command: str, args: argparse.Namespace,
                 state: ConsoleState | None) -> int:
        """Esegue il plugin isolando l'eccezione: il crash non uccide la console."""
        plugin = self._plugins.get(command)
        if plugin is None:
            log.warning("Comando sconosciuto: %s", command)
            return 1
        if plugin.needs_state and state is None:
            print(f"Il comando '{plugin.name}' è disponibile solo nella console "
                  f"interattiva.", file=sys.stderr)
            return 1
        log.debug("Dispatch comando: %s", command)
        try:
            return int(plugin.run(args, state or ConsoleState()))
        except KeyboardInterrupt:
            raise  # gestito dal loop della console
        except Exception:
            log.exception("Crash nel plugin '%s'", plugin.name)
            print(f"\033[91mErrore nel modulo '{plugin.name}'. "
                  f"Dettagli nel log di debug. La console resta attiva.\033[0m",
                  file=sys.stderr)
            return 1


def load_plugins(registry: PluginRegistry) -> None:
    """Importa tutti i moduli in plugins/ e registra le loro classi PLUGINS.

    Un modulo che fallisce l'import viene loggato e saltato: gli altri
    comandi continuano a funzionare.
    """
    import plugins

    for mod_info in pkgutil.iter_modules(plugins.__path__):
        mod_name = f"plugins.{mod_info.name}"
        try:
            module = importlib.import_module(mod_name)
        except Exception:
            log.exception("Import fallito per il modulo plugin %s", mod_name)
            print(f"\033[93m[!] Modulo '{mod_info.name}' non caricato "
                  f"(vedi log di debug).\033[0m", file=sys.stderr)
            continue
        for plugin_cls in getattr(module, "PLUGINS", []):
            try:
                registry.register(plugin_cls())
            except Exception:
                log.exception("Registrazione fallita per %s in %s",
                              plugin_cls, mod_name)
