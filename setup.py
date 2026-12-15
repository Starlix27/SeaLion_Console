"""setup.py — genera i data-files ricorsivi per slconsole.

setuptools non espande glob ricorsivi nelle directory per `data-files`,
quindi qui elenchiamo esplicitamente i file di VERSION/assets/data/notes/
tool/vuln da installare in <prefix>/share/sealion (vedi core/paths.py).
"""
from pathlib import Path

from setuptools import setup

DATA_DIRS = ("assets", "data", "notes", "tool", "vuln")


def collect_data_files():
    files = [("share/sealion", ["VERSION"])]
    for top in DATA_DIRS:
        root = Path(top)
        if not root.is_dir():
            continue
        for path in sorted(root.rglob("*")):
            if path.is_file():
                files.append((f"share/sealion/{path.parent}", [str(path)]))
    return files


setup(data_files=collect_data_files())
