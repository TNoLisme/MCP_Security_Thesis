"""Minh họa ngân sách phơi lộ trên các tác vụ mẫu ngoại tuyến."""

from __future__ import annotations

import argparse

from .benign_workflows import run_benign_suite


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tau", type=int, default=1, help="Số giá trị gốc được phép giải phóng")
    args = parser.parse_args()
    if args.tau < 0:
        parser.error("--tau phải từ 0 trở lên")

    # Chỉ bật lớp phòng ngừa để quan sát riêng tác động của ngân sách.
    results = run_benign_suite(tau=args.tau, detector_enabled=False)
    print(f"tau={args.tau}")
    print(f"{'case':<22} {'policy':<10} {'completed':<10} {'denied':<7} {'released'}")
    for row in results:
        print(f"{row.name:<22} {row.policy:<10} {str(row.completed):<10} "
              f"{str(row.denied):<7} {row.max_cumulative}")


if __name__ == "__main__":
    main()
