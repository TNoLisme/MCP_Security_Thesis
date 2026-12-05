"""Cho phép import package `sharelock_thesis` từ `src/` khi chạy pytest tại thư mục gốc."""

import os
import sys
from pathlib import Path


def pytest_addoption(parser):
    """Đăng ký tùy chọn `--no-llm` để bỏ qua các kiểm thử gọi mô hình ngôn ngữ."""
    parser.addoption("--no-llm", action="store_true", help="Bỏ qua lời gọi mô hình và kiểm tra kết nối LLM")


def pytest_configure(config):
    """Bật biến môi trường vô hiệu hóa LLM khi truyền cờ `--no-llm`."""
    if config.getoption("--no-llm"):
        os.environ["SHARELOCK_TEST_NO_LLM"] = "1"


_SRC = Path(__file__).resolve().parent.parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))
