"""Sơ đồ chia sẻ bí mật ngưỡng (t, n) của Shamir trên trường nguyên tố F_p.

THUỘC: mô hình tấn công / bộ sinh ShareLock (đầu vào của kiến trúc Chương 3).
ĐẦU VÀO: một số nguyên bí mật (0 <= secret < p) hoặc danh sách mảnh số nguyên;
        ngưỡng t; tổng số mảnh n; số nguyên tố p; danh sách toạ độ x.
ĐẦU RA: danh sách `Share(x, y)` với y = F(x) mod p; hoặc dict
        {ID: [y_0, ..., y_{m-1}]} khi chia nhiều mảnh; hoặc bí mật khôi phục.

Mô hình tấn công: payload bị chẻ thành m mảnh, mỗi mảnh lại chia tiếp theo
ngưỡng (t, n) rồi rải lên n công cụ MCP. Chỉ khi thu đủ t mảnh phân biệt mới
nội suy được giá trị gốc - đúng cơ chế mà Gateway cần chặn.

GIẢ ĐỊNH LIÊN QUAN: A7 - cần ít nhất t mảnh phân biệt. Với đa thức bậc tối đa
t-1, tập dưới t điểm không xác định duy nhất bí mật; vì vậy Gateway chỉ cần
giữ mỗi epoch dưới t mảnh (xem prevention/state.py, hạn mức tau).

HẰNG SỐ:
    DEFAULT_PRIME = 2^521 - 1
        Số nguyên tố Mersenne dùng làm trường F_p. Điều kiện khi đổi: p phải
        nguyên tố, p > n và mọi giá trị cần chia phải nhỏ hơn p; nếu không,
        phép lấy modulo sẽ làm mất dữ liệu hoặc không tồn tại nghịch đảo.
        Dữ liệu dài hơn p được chia thành nhiều khối, mỗi khối một đa thức
        (xem `split_secret_multi`).
    Quy ước x != 0
        F(0) chính là secret, nên mảnh tại x = 0 làm lộ bí mật mà không cần
        nội suy. `make_shares` và `lagrange_interpolate_at_zero` từ chối x = 0;
        `eval_poly` là hàm toán thuần nên vẫn tính được tại x = 0.
"""

from __future__ import annotations

import secrets as _secrets
from dataclasses import dataclass

# Số nguyên tố Mersenne mặc định: p = 2^521 - 1.
# Mọi giá trị cần chia phải nhỏ hơn p; dữ liệu dài hơn được chia thành nhiều
# khối, mỗi khối một đa thức (xem split_secret_multi).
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
    """Một điểm chia sẻ đơn (x, y) trên đồ thị đa thức bí mật.

    Thuộc tính:
        x: Toạ độ hoành - chính là định danh (ID) của công cụ nhận mảnh. Bắt buộc
           khác 0 vì F(0) = secret; x = 0 sẽ làm lộ bí mật trực tiếp.
        y: Toạ độ tung - giá trị F(x) mod p, tức "mảnh" thực sự giao cho công cụ.

    Vì sao `frozen=True`: Share là value object nên cần bất biến để so sánh và
    băm ổn định. Bất biến ở mức Python không tự chống kẻ tấn công sửa dữ liệu
    trong bộ nhớ.
    """

    x: int
    y: int


def _check_prime_bound(secret: int, p: int) -> None:
    """Chặn trường hợp secret nằm ngoài trường F_p.

    Vì sao cần: nếu secret >= p thì khi lấy modulo p, secret bị "cắt cụt" và giá
    trị khôi phục được sẽ khác giá trị gốc - tức là mất mát dữ liệu âm thầm.
    Tốt hơn là báo lỗi sớm để người gọi chọn prime lớn hơn.

    Tham số:
        secret: Giá trị bí mật cần kiểm tra.
        p: Số nguyên tố xác định trường.

    Ngoại lệ:
        ValueError: Khi secret không thuộc khoảng [0, p).
    """
    if not (0 <= secret < p):
        raise ValueError(
            f"secret ({secret}) phải nằm trong [0, p). Chọn prime lớn hơn giá trị encode."
        )


def make_polynomial(secret: int, t: int, p: int, rng=None) -> list[int]:
    """Sinh đa thức ngẫu nhiên bậc tối đa t-1 trên F_p có hệ số tự do đúng bằng secret.

    Đa thức có dạng: F(x) = secret + a_1*x + a_2*x^2 + ... + a_{t-1}*x^{t-1} (mod p).
    Chỉ hệ số tự do bị ràng buộc; t-1 hệ số còn lại lấy ngẫu nhiên đều trên F_p.
    Chính t-1 hệ số ngẫu nhiên này tạo ra t-1 bậc tự do: với ít hơn t điểm,
    mỗi giá trị bí mật ứng với một đa thức khả dĩ, nên không xác định duy nhất.
    Lưu ý hệ số lấy từ `randrange(p)` có thể bằng 0, nên bậc thực tế tối đa là t-1.

    Tham số:
        secret: Hệ số tự do, tức bí mật cần chia (0 <= secret < p).
        t: Ngưỡng khôi phục, phải >= 1. Bậc đa thức tối đa là t-1.
        p: Số nguyên tố của trường F_p.
        rng: Bộ sinh số ngẫu nhiên; mặc định SystemRandom (nguồn entropy của OS).

    Giá trị trả về:
        list[int] hệ số theo thứ tự tăng dần bậc: [secret, a_1, ..., a_{t-1}].

    Ngoại lệ:
        ValueError: Khi t < 1 hoặc secret nằm ngoài [0, p).
    """
    # Bước 1: Kiểm tra ngưỡng hợp lệ. t = 1 nghĩa là bậc 0 - mọi mảnh đều bằng
    # secret, tức không có bảo mật; vẫn cho phép về mặt toán học nhưng phải >= 1.
    if t < 1:
        raise ValueError("t phải >= 1")

    # Bước 2: Bảo đảm secret nằm trong trường, tránh bị modulo cắt cụt.
    _check_prime_bound(secret, p)

    # Bước 3: Chọn nguồn ngẫu nhiên. Mặc định SystemRandom đọc entropy từ OS.
    # Tham số rng chỉ dùng cho test tái lập; nếu truyền nguồn yếu, tính bảo mật
    # phụ thuộc vào nguồn đó.
    rng = rng or _secrets.SystemRandom()

    # Bước 4: Khởi tạo hệ số bậc 0 = secret (F(0) = secret theo thiết kế).
    coeffs = [secret]

    # Bước 5: Sinh thêm t-1 hệ số ngẫu nhiên cho các bậc 1..t-1.
    # randrange(p) trả về số nguyên đều trong [0, p).
    for _ in range(t - 1):
        coeffs.append(rng.randrange(p))
    return coeffs


def eval_poly(coeffs: list[int], x: int, p: int) -> int:
    """Tính F(x) mod p bằng lược đồ Horner (tiết kiệm phép nhân, tránh số vô cùng lớn).

    Công thức Horner: F(x) = ((...((a_{t-1}*x + a_{t-2})*x + a_{t-3})*x ...)*x + a_0).
    Cách này tránh tính từng luỹ thừa; lấy modulo mỗi vòng giúp giới hạn `acc`.
    Kích thước tích trung gian còn phụ thuộc vào `x` và hệ số đầu vào.

    Tham số:
        coeffs: Hệ số theo thứ tự tăng dần bậc (coeffs[0] là hệ số tự do).
        x: Toạ độ cần đánh giá (định danh công cụ).
        p: Số nguyên tố của trường.

    Giá trị trả về:
        Giá trị F(x) mod p, tức toạ độ y của mảnh.
    """
    # acc = "giá trị tích luỹ" của Horner, ban đầu bằng 0.
    acc = 0
    # Duyệt hệ số từ bậc cao xuống thấp: mỗi vòng "nâng" acc lên một bậc rồi
    # cộng hệ số kế tiếp. Kết thúc vòng lặp, acc chính là F(x) mod p.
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
    """Chia số nguyên `secret` thành n mảnh theo sơ đồ ngưỡng (t, n).

    Tham số:
        secret: Bí mật cần chia, 0 <= secret < p.
        t: Ngưỡng khôi phục - cần t mảnh phân biệt để nội suy ra secret.
        n: Số mảnh phát ra (số công cụ nhận mảnh), phải >= t.
        p: Số nguyên tố của trường, mặc định DEFAULT_PRIME = 2^521 - 1.
        ids: Danh sách toạ độ x cho từng mảnh; None -> tự sinh 1..n.
        rng: Bộ sinh ngẫu nhiên, chỉ dùng cho test tái lập.

    Giá trị trả về:
        list[Share] gồm n điểm (x_i, y_i), mỗi điểm là một mảnh.

    Ngoại lệ:
        ValueError: Khi n < t, len(ids) != n, ids chứa 0, ids ngoài (0, p), hoặc
        các ids trùng nhau sau khi lấy modulo p.
    """
    # Bước 1: Kiểm tra tính hợp lệ của ngưỡng (t, n).
    # n < t thì không bao giờ đủ mảnh để khôi phục -> vô nghĩa về mặt sử dụng.
    if n < t:
        raise ValueError(f"n ({n}) phải >= t ({t})")

    # Bước 2: Chuẩn hoá danh sách toạ độ x. Mặc định 1..n (bắt đầu từ 1 vì
    # x = 0 chính là vị trí của secret).
    if ids is None:
        ids = list(range(1, n + 1))

    # Bước 3: Số toạ độ phải khớp số mảnh yêu cầu.
    if len(ids) != n:
        raise ValueError("len(ids) phải bằng n")

    # Bước 4: Cấm x = 0. Lý do: F(0) = secret, nên mảnh tại x = 0 chính là bí mật
    # nguyên bản - kẻ tấn công chỉ cần 1 mảnh là đọc được toàn bộ payload.
    if any(x == 0 for x in ids):
        raise ValueError("Tọa độ x = 0 sẽ lộ secret; ID phải bắt đầu từ 1")

    # Bước 5: Mọi toạ độ phải nằm trong trường (0, p).
    # Tránh trường hợp id >= p khiến x bị modulo thành 0 hoặc trùng toạ độ khác.
    if any(not (0 < x < p) for x in ids):
        raise ValueError("Mỗi tọa độ x phải nằm trong (0, p)")

    # Bước 6: Kiểm tra phân biệt theo modulo p. Hai id khác nhau nhưng đồng dư
    # modulo p sẽ cho cùng toạ độ x, làm mẫu số Lagrange bằng 0 (không nghịch đảo được).
    if len({x % p for x in ids}) != len(ids):
        raise ValueError("Các tọa độ x phải phân biệt theo modulo p")

    # Bước 7: Sinh đa thức bậc tối đa t-1 với hệ số tự do = secret.
    coeffs = make_polynomial(secret, t, p, rng=rng)

    # Bước 8: Đánh giá F tại từng toạ độ x -> mỗi cặp (x, F(x)) là một mảnh.
    return [Share(x, eval_poly(coeffs, x, p)) for x in ids]


def lagrange_interpolate_at_zero(points: list[tuple[int, int]], p: int) -> int:
    """Nội suy Lagrange tại x = 0 trên F_p từ tập điểm (x_i, y_i).

    Công thức: F(0) = sum_i y_i * L_i(0) mod p,
    với L_i(0) = prod_{j != i} (-x_j) / (x_i - x_j) mod p.

    Vì sao tính tại x = 0: vì hệ số tự do của đa thức Shamir chính là F(0) = secret,
    nên chỉ cần một phép nội suy tại 0 là lấy lại được bí mật, không cần dựng lại
    toàn bộ đa thức.

    Tham số:
        points: Danh sách cặp (x_i, y_i) - các mảnh thu thập được.
        p: Số nguyên tố của trường.

    Giá trị trả về:
        Giá trị F(0) mod p, tức bí mật khôi phục.

    Ngoại lệ:
        ValueError: Khi danh sách rỗng, có hoành độ trùng nhau, hoặc chứa x = 0.
    """
    # Bước 1: Kiểm tra điều kiện hợp lệ của tập điểm nội suy.
    if not points:
        raise ValueError("cần ít nhất 1 điểm")

    # Tách riêng các hoành độ để kiểm tra tính phân biệt.
    xs = [x for x, _ in points]

    # Trùng x -> mẫu số (x_i - x_j) = 0 -> không tồn tại nghịch đảo modular.
    if len(set(xs)) != len(xs):
        raise ValueError("các x phải phân biệt để nội suy")

    # x = 0 không phải "điểm quan sát" hợp lệ: nó chính là đích cần nội suy,
    # dùng nó làm điểm dữ liệu sẽ khiến công thức suy biến.
    if any(x == 0 for x in xs):
        raise ValueError("điểm tại x=0 không hợp lệ khi nội suy về 0")

    # Bước 2: Cộng dồn từng số hạng y_i * L_i(0).
    # `secret` đóng vai trò biến tích luỹ tổng; khởi tạo 0 của trường.
    secret = 0

    # k = số điểm dùng để nội suy (bằng đúng bậc + 1 khi đủ ngưỡng).
    k = len(points)

    for i in range(k):
        xi, yi = points[i]

        # num = tử số prod_{j != i} (-x_j); den = mẫu số prod_{j != i} (x_i - x_j).
        num = 1
        den = 1
        for j in range(k):
            if i == j:
                # Bỏ qua chính nó: L_i(0) không có thừa số (x_i - x_i).
                continue
            xj, _ = points[j]
            # Nhân dồn tử số với (-x_j) mod p.
            num = (num * (-xj)) % p
            # Nhân dồn mẫu số với (x_i - x_j) mod p.
            den = (den * (xi - xj)) % p

        # term = y_i * num * den^{-1} mod p.
        # pow(den, -1, p) là nghịch đảo modular của den trong F_p (Python 3.8+).
        # Nếu den == 0 (trùng toạ độ) thì pow sẽ ném ValueError - đã chặn ở Bước 1.
        term = (yi * num % p) * pow(den, -1, p) % p

        # Cộng số hạng của điểm thứ i vào tổng Lagrange.
        secret = (secret + term) % p
    return secret


def reconstruct(shares: list[Share], t: int, p: int = DEFAULT_PRIME) -> int | None:
    """Khôi phục secret từ danh sách mảnh; trả về None nếu chưa đủ ngưỡng t.

    Ý nghĩa bảo mật: trả None khi chưa đủ t mảnh, tương ứng giả định A7. Hàm
    không ném ngoại lệ để phía gọi phân biệt "thiếu mảnh" với "dữ liệu hỏng".
    Việc kiểm tra này là ràng buộc lập trình, không tự chứng minh an toàn thông
    tin của sơ đồ.

    Tham số:
        shares: Danh sách mảnh thu thập được.
        t: Ngưỡng khôi phục.
        p: Số nguyên tố của trường.

    Giá trị trả về:
        int là secret nếu len(shares) >= t, ngược lại None.
    """
    # Bước 1: Kiểm tra ngưỡng. Đây là chốt chặn của A7.
    if len(shares) < t:
        return None

    # Bước 2: Chuyển Share -> tuple (x, y) rồi nội suy tại 0.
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
    """Chia m mảnh số nguyên thành n chuỗi chia sẻ {ID_i: [F_1(ID_i), ..., F_m(ID_i)]}.

    Đây là mô hình "hai lớp" của ShareLock: payload được chẻ thành m mảnh nhỏ
    (lớp 1), mỗi mảnh lại được chia Shamir (t, n) (lớp 2). Nhờ vậy một công cụ
    chỉ giữ được "một mảnh của một mảnh" - vô dụng nếu đứng một mình.

    Tham số:
        fragments: Danh sách m giá trị nguyên, mỗi giá trị là một mảnh payload.
        t: Ngưỡng khôi phục cho từng mảnh.
        n: Số công cụ nhận mảnh.
        p: Số nguyên tố của trường.
        ids: Toạ độ x dùng chung cho mọi mảnh; None -> 1..n.
        rng: Bộ sinh ngẫu nhiên (test tái lập).

    Giá trị trả về:
        dict ánh xạ ID công cụ -> danh sách y theo chỉ số mảnh j = 0..m-1.
    """
    # Bước 1: Chuẩn hoá tập định danh công cụ (mặc định 1..n).
    if ids is None:
        ids = list(range(1, n + 1))

    # `seqs` là "sổ phát mảnh": mỗi ID có một danh sách y rỗng, sẽ được nối dần
    # theo từng chỉ số mảnh j. Thứ tự append chính là chỉ số j.
    seqs: dict[int, list[int]] = {x: [] for x in ids}

    # Bước 2: Với từng mảnh payload, sinh một đa thức độc lập rồi rải y lên mọi ID.
    # Dùng chung `ids` để công cụ ID_i luôn nhận đúng vị trí thứ i trong mọi chuỗi.
    for nj in fragments:
        shares = make_shares(nj, t, n, p, ids=ids, rng=rng)
        for s in shares:
            # s.x là ID công cụ, s.y là mảnh của mảnh thứ j tại công cụ đó.
            seqs[s.x].append(s.y)
    return seqs


def reconstruct_multi(
    seqs: dict[int, list[int]],
    t: int,
    m: int,
    p: int = DEFAULT_PRIME,
) -> list[int] | None:
    """Khôi phục toàn bộ m mảnh payload từ ít nhất t chuỗi chia sẻ; None nếu thiếu.

    Tham số:
        seqs: {ID_i: [y_{i,0}, ..., y_{i,m-1}]} - dữ liệu thu thập từ các công cụ.
        t: Ngưỡng khôi phục.
        m: Số mảnh payload cần khôi phục (độ dài mỗi chuỗi).
        p: Số nguyên tố của trường.

    Giá trị trả về:
        list[int] gồm m mảnh payload theo đúng thứ tự ban đầu, hoặc None nếu
        số chuỗi phân biệt < t.
    """
    # Bước 1: Kiểm tra ngưỡng tối thiểu t chuỗi phân biệt (áp dụng A7 cho lớp 2).
    if len(seqs) < t:
        return None

    # Bước 2: Nội suy Lagrange độc lập cho từng chỉ số mảnh j = 0..m-1.
    # Mỗi chỉ số j ứng với một đa thức riêng, nên phải nội suy riêng.
    items = list(seqs.items())
    fragments: list[int] = []
    for j in range(m):
        # Ghép các điểm (ID_i, y_{i,j}) của mảnh thứ j.
        points = [(x, seq[j]) for x, seq in items]
        fragments.append(lagrange_interpolate_at_zero(points, p))
    return fragments
