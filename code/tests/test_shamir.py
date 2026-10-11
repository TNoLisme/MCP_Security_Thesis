"""Unit test cho Shamir secret sharing — file nền tảng, test kỹ nhất."""

from __future__ import annotations

import random

import pytest

from sharelock_thesis.attack.shamir import (
    DEFAULT_PRIME,
    Share,
    eval_poly,
    lagrange_interpolate_at_zero,
    make_polynomial,
    make_shares,
    reconstruct,
    reconstruct_multi,
    split_secret_multi,
)

P_SMALL = 2**61 - 1  # prime nhỏ hơn để test nhanh


def test_polynomial_free_coefficient_is_secret():
    coeffs = make_polynomial(12345, t=3, p=P_SMALL, rng=random.Random(0))
    assert coeffs[0] == 12345
    assert len(coeffs) == 3
    # F(0) = secret
    assert eval_poly(coeffs, 0, P_SMALL) == 12345


@pytest.mark.parametrize("t,n", [(2, 3), (3, 5), (5, 8), (1, 1)])
def test_round_trip_exact_t(t, n):
    secret = 987654321
    shares = make_shares(secret, t, n, P_SMALL, rng=random.Random(t * n))
    # bất kỳ tập con t share nào cũng khôi phục đúng
    for subset in _combinations(shares, t):
        assert reconstruct(list(subset), t, P_SMALL) == secret


def test_round_trip_more_than_t():
    secret = 424242
    shares = make_shares(secret, t=3, n=6, p=P_SMALL, rng=random.Random(1))
    # reconstruct dùng TẤT CẢ 6 điểm (không cắt còn 3); kết quả vẫn đúng vì nhất quán
    assert reconstruct(shares, t=3, p=P_SMALL) == secret


def test_reconstruct_uses_all_points_detects_corruption():
    """Với 1 share hỏng trong số >t share, dùng toàn bộ điểm cho kết quả sai (lộ ra),
    thay vì âm thầm trả secret sai từ t điểm đầu."""
    secret = 555
    shares = make_shares(secret, t=2, n=4, p=P_SMALL, rng=random.Random(11))
    # làm hỏng share cuối
    corrupt = shares[:-1] + [Share(shares[-1].x, shares[-1].y ^ 0xDEAD)]
    # 4 điểm không cùng 1 đa thức bậc 1 -> kết quả khác secret (bất nhất bị lộ)
    assert reconstruct(corrupt, t=2, p=P_SMALL) != secret


def test_fewer_than_t_returns_none():
    shares = make_shares(111, t=3, n=5, p=P_SMALL, rng=random.Random(2))
    assert reconstruct(shares[:2], t=3, p=P_SMALL) is None
    assert reconstruct(shares[:1], t=3, p=P_SMALL) is None


def test_corollary1_information_theoretic_secrecy():
    """Chứng minh bí mật lý thuyết thông tin (Corollary 1) ở dạng MẠNH.

    Với t-1 share cố định, ánh xạ (giá trị share thứ t còn thiếu y_t) -> (secret khôi
    phục) là một SONG ÁNH trên toàn trường GF(p). Do đó nếu y_t phân bố đều thì secret
    cũng phân bố đều = phân bố tiên nghiệm => quan sát t-1 share không thay đổi gì về
    secret (posterior = prior). Đây là phát biểu đúng của Corollary 1, mạnh hơn việc
    chỉ nói "t-1 share không xác định secret".

    Ta kiểm chứng bằng cách:
    1. Cố định t-1 điểm.
    2. Với MỌI secret mục tiêu S trong một mẫu, tồn tại DUY NHẤT y_t sao cho khôi phục
       ra đúng S (giải ngược quan hệ tuyến tính) => ánh xạ y_t -> secret là song ánh.
    """
    t, p = 3, 101  # prime nhỏ để duyệt toàn trường
    fixed = [(1, 37), (2, 88)]  # t-1 = 2 điểm cố định
    x_t = 3

    # Xây ánh xạ y_t -> secret trên toàn trường
    mapping = {}
    for y_t in range(p):
        s = lagrange_interpolate_at_zero(fixed + [(x_t, y_t)], p)
        mapping[y_t] = s

    secrets = list(mapping.values())
    # (a) Song ánh: mỗi secret xuất hiện đúng 1 lần khi y_t chạy khắp trường
    assert sorted(secrets) == list(range(p)), "y_t -> secret phải là song ánh trên GF(p)"
    # (b) Do song ánh: mỗi secret khả dĩ ứng với đúng 1 y_t => không secret nào bị loại
    #     trừ khi biết y_t (tức biết share thứ t) => t-1 share = 0 thông tin.
    assert len(set(secrets)) == p


def test_x_zero_rejected():
    with pytest.raises(ValueError):
        make_shares(5, t=2, n=3, p=P_SMALL, ids=[0, 1, 2])
    with pytest.raises(ValueError):
        lagrange_interpolate_at_zero([(0, 5), (1, 7)], P_SMALL)


def test_duplicate_ids_rejected():
    with pytest.raises(ValueError):
        make_shares(5, t=2, n=3, p=P_SMALL, ids=[1, 1, 2])


def test_n_less_than_t_rejected():
    with pytest.raises(ValueError):
        make_shares(5, t=4, n=3, p=P_SMALL)


def test_secret_out_of_range_rejected():
    with pytest.raises(ValueError):
        make_shares(P_SMALL + 1, t=2, n=3, p=P_SMALL)


def test_multi_fragment_round_trip():
    fragments = [11, 22, 33, 44]
    seqs = split_secret_multi(fragments, t=2, n=4, p=P_SMALL, rng=random.Random(3))
    assert all(len(seq) == len(fragments) for seq in seqs.values())
    recovered = reconstruct_multi(seqs, t=2, m=len(fragments), p=P_SMALL)
    assert recovered == fragments


def test_multi_fragment_fewer_than_t_none():
    fragments = [1, 2, 3]
    seqs = split_secret_multi(fragments, t=3, n=5, p=P_SMALL, rng=random.Random(4))
    partial = dict(list(seqs.items())[:2])
    assert reconstruct_multi(partial, t=3, m=3, p=P_SMALL) is None


def test_default_prime_large_secret():
    big = 2**400 + 12345
    shares = make_shares(big, t=2, n=3, p=DEFAULT_PRIME, rng=random.Random(9))
    assert reconstruct(shares, t=2, p=DEFAULT_PRIME) == big


def _combinations(items, r):
    from itertools import combinations

    return combinations(items, r)
