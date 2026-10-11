"""Cho phép import package `sharelock_thesis` khi chạy pytest từ thư mục code/."""

import os
import sys
from pathlib import Path


def pytest_addoption(parser):
    parser.addoption("--no-llm", action="store_true", help="Skip model calls and availability probes")


def pytest_configure(config):
    if config.getoption("--no-llm"):
        os.environ["SHARELOCK_TEST_NO_LLM"] = "1"

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))
