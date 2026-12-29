"""Cờ kiểm soát: mỗi kiểm soát an ninh là một biến môi trường (config/flags.<mode>.env)."""
import os


def on(name: str) -> bool:
    return os.environ.get(name, "false").strip().lower() == "true"
