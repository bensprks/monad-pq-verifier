"""JSON with one record per line, for the committed files under results/.

A container that holds no other container (a record such as one table row,
or a list of numbers) goes on one line; containers of containers are
expanded, one entry per line. The output is ordinary JSON.
"""

from __future__ import annotations

import json


def _flat(obj) -> bool:
    values = obj.values() if isinstance(obj, dict) else obj
    return not any(isinstance(v, (dict, list)) for v in values)


def dumps(obj, level: int = 0) -> str:
    if not isinstance(obj, (dict, list)) or not obj or _flat(obj):
        return json.dumps(obj, ensure_ascii=False, separators=(", ", ": "))
    pad = " " * (level + 1)
    if isinstance(obj, dict):
        items = [f"{pad}{json.dumps(k, ensure_ascii=False)}: {dumps(v, level + 1)}" for k, v in obj.items()]
        return "{\n" + ",\n".join(items) + "\n" + " " * level + "}"
    return "[\n" + ",\n".join(pad + dumps(v, level + 1) for v in obj) + "\n" + " " * level + "]"


def write(path: str, obj) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(dumps(obj) + "\n")
