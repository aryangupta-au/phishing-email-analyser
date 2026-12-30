"""Bulk import helpers for directories of .eml files."""
from __future__ import annotations
import os
from .platform import Platform


def read_directory(directory: str) -> list[tuple[str, bytes]]:
    items = []
    for name in sorted(os.listdir(directory)):
        if name.lower().endswith(".eml"):
            with open(os.path.join(directory, name), "rb") as fh:
                items.append((name, fh.read()))
    return items


def import_directory(platform: Platform, directory: str,
                     actor: str = "analyst") -> dict:
    return platform.import_many(read_directory(directory), actor=actor)
