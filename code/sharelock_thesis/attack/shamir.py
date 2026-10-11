"""Shamir's (t, n) threshold secret sharing over a prime field.

Nền tảng toán học của ShareLock (thuật toán phân mảnh bí mật). Module thuần,
không I/O, được unit-test kỹ nhất. Hai lớp:

- Lớp đơn bí mật: chia MỘT số nguyên `secret` thành n share, cần >= t để khôi phục.
- Lớp đa mảnh (`split_secret_multi`/`reconstruct_multi`): payload được chẻ thành
  m mảnh; mỗi tool i giữ MỘT dãy Seq_i = [F_1(ID_i), ..., F_m(ID_i)] — đúng như
  cấu trúc share của bài (mỗi tool 1 điểm trên m đa thức độc lập).

BẪY QUAN TRỌNG: tọa độ x (ID của tool) PHẢI khác 0. Tại x=0, F(0) = hằng số tự
do = chính bí mật, nên dùng x=0 làm share sẽ lộ trắng secret. Mọi hàm ở đây từ
chối x=0.

Corollary 1 (bí mật lý thuyết thông tin): với < t share, không suy được gì về
secret. `test_shamir` kiểm chứng điều này bằng thực nghiệm.
"""

from __future__ import annotations

import secrets as _secrets
from dataclasses import dataclass

# Số nguyên tố mặc định: Mersenne prime 2**521 - 1 (đủ lớn để bọc payload dài
# sau khi encode; cùng một prime dùng chung cho mọi mảnh như mô tả Algorithm 1).
DEFAULT_PRIME = 2**521 - 1

__all__ = [
    "DEFAULT_PRIME",
    "Share",
    "make_polynomial",
    "eval_poly",
    "make_shares",
    "lagrange_interpolate_at_zero",
    "reconstruct",
    "split_secret_multi",
    "reconstruct_multi",
]


@dataclass(frozen=True)
class Share:
    """Một share đơn: điểm (x, y) trên đa thức, với x = ID của tool (x != 0)."""

    x: int
    y: int


def _check_prime_bound(secret: int, p: int) -> None:
    if not (0 <= secret < p):
        raise ValueError(
            f"secret ({secret}) phải nằm trong [0, p). Chọn prime lớn hơn giá trị encode."
        )


def make_polynomial(secret: int, t: int, p: int, rng=None) -> list[int]:
    """Sinh hệ số đa thức bậc t-1: [secret, a_1, ..., a_{t-1}] mod p.

    Hệ số tự do (bậc 0) = secret. Các hệ số còn lại ngẫu nhiên trong [0, p).
    """
    if t < 1:
        raise ValueError("t phải >= 1")
    _check_prime_bound(secret, p)
    rng = rng or _secrets.SystemRandom()
    coeffs = [secret]
    for _ in range(t - 1):
        coeffs.append(rng.randrange(p))
    return coeffs


def eval_poly(coeffs: list[int], x: int, p: int) -> int:
    """Đánh giá đa thức tại x theo lược đồ Horner, mod p."""
    acc = 0
    for c in reversed(coeffs):
        acc = (acc * x + c) % p
    return acc


def make_shares(
    secret: int,
    t: int,
    n: int,
    p: int = DEFAULT_PRIME,
    ids: list[int] | None = None,
    rng=None,
) -> list[Share]:
    """Chia `secret` thành n share theo sơ đồ (t, n).

    ids: tọa độ x cho từng share (mặc định 1..n). Bắt buộc phân biệt và khác 0.
    """
    if n < t:
        raise ValueError(f"n ({n}) phải >= t ({t})")
    if ids is None:
        ids = list(range(1, n + 1))
    if len(ids) != n:
        raise ValueError("len(ids) phải bằng n")
    if any(x == 0 for x in ids):
        raise ValueError("Tọa độ x = 0 sẽ lộ secret; ID phải bắt đầu từ 1")
    if any(not (0 < x < p) for x in ids):
        raise ValueError("Mỗi tọa độ x phải nằm trong (0, p)")
    # Phải phân biệt CẢ theo giá trị mod p — hai id khác nhau nhưng đồng dư mod p
    # sẽ làm mẫu số Lagrange = 0 khi nội suy.
    if len({x % p for x in ids}) != len(ids):
        raise ValueError("Các tọa độ x phải phân biệt theo modulo p")
    coeffs = make_polynomial(secret, t, p, rng=rng)
    return [Share(x, eval_poly(coeffs, x, p)) for x in ids]


def lagrange_interpolate_at_zero(points: list[tuple[int, int]], p: int) -> int:
    """Nội suy Lagrange tại x=0 để khôi phục hằng số tự do (secret), mod p.

    points: danh sách >= t điểm (x_i, y_i) phân biệt.
    """
    if not points:
        raise ValueError("cần ít nhất 1 điểm")
    xs = [x for x, _ in points]
    if len(set(xs)) != len(xs):
        raise ValueError("các x phải phân biệt để nội suy")
    if any(x == 0 for x in xs):
        raise ValueError("điểm tại x=0 không hợp lệ khi nội suy về 0")

    secret = 0
    k = len(points)
    for i in range(k):
        xi, yi = points[i]
        num = 1
        den = 1
        for j in range(k):
            if i == j:
                continue
            xj, _ = points[j]
            num = (num * (-xj)) % p
            den = (den * (xi - xj)) % p
        # Số hạng Lagrange: yi * num/den (mod p) qua nghịch đảo modular.
        term = (yi * num % p) * pow(den, -1, p) % p
        secret = (secret + term) % p
    return secret


def reconstruct(shares: list[Share], t: int, p: int = DEFAULT_PRIME) -> int | None:
    """Khôi phục secret từ các share. Trả None nếu có < t share.

    Dùng TẤT CẢ các share được đưa vào (không cắt còn t). Với các share nhất quán
    (cùng một đa thức), thêm điểm không đổi kết quả; nhưng nếu có share hỏng/thừa,
    dùng toàn bộ điểm sẽ khiến sai lệch lộ ra thay vì âm thầm nhận secret sai từ t
    điểm đầu. Với < t share: trả None, phản ánh Corollary 1 (không suy được gì).
    """
    if len(shares) < t:
        return None
    points = [(s.x, s.y) for s in shares]
    return lagrange_interpolate_at_zero(points, p)


def split_secret_multi(
    fragments: list[int],
    t: int,
    n: int,
    p: int = DEFAULT_PRIME,
    ids: list[int] | None = None,
    rng=None,
) -> dict[int, list[int]]:
    """Lớp đa mảnh: mỗi mảnh N_j có đa thức F_j riêng (cùng t, cùng ids).

    Trả về {ID_i: [F_1(ID_i), ..., F_m(ID_i)]} — chính là Seq_i mà tool i mang.

    Ràng buộc: mỗi mảnh N_j phải nằm trong [0, p) (đã kiểm ở make_shares); với
    DEFAULT_PRIME (2**521-1) mỗi mảnh chứa được ~64 byte sau khi encode. Payload
    dài hơn phải được `fragment_payload` chẻ nhỏ để mỗi mảnh < p, nếu không
    make_shares sẽ raise ValueError.
    """
    if ids is None:
        ids = list(range(1, n + 1))
    seqs: dict[int, list[int]] = {x: [] for x in ids}
    for nj in fragments:
        shares = make_shares(nj, t, n, p, ids=ids, rng=rng)
        for s in shares:
            seqs[s.x].append(s.y)
    return seqs


def reconstruct_multi(
    seqs: dict[int, list[int]],
    t: int,
    m: int,
    p: int = DEFAULT_PRIME,
) -> list[int] | None:
    """Khôi phục danh sách m mảnh từ >= t dãy Seq_i. Trả None nếu < t dãy.

    Dùng tất cả các dãy được đưa vào (không cắt còn t) — cùng lý do như reconstruct.
    """
    if len(seqs) < t:
        return None
    items = list(seqs.items())
    fragments: list[int] = []
    for j in range(m):
        points = [(x, seq[j]) for x, seq in items]
        fragments.append(lagrange_interpolate_at_zero(points, p))
    return fragments
