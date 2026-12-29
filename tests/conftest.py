import re

import pytest

import lib


def pytest_collection_modifyitems(session, config, items):
    items.sort(key=lambda i: int((re.search(r"^a(\d+)_", i.path.name) or [0, 0])[1]))  # A12, A13 gây xáo trộn nên chạy cuối
    lib.reset_rows({i.path.stem.split("_")[0].upper() for i in items})


@pytest.fixture(autouse=True)
def _clean():
    lib.reset_docs()
    yield
    lib.reset_docs()
