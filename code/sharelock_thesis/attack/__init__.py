# -*- coding: utf-8 -*-
"""Gói `attack`: Bộ tạo kịch bản tấn công đối kháng ShareLock và giải thuật phân mảnh Shamir."""

from .codec import AsciiCodec, Base94Codec, Codec
from .payloads import Payload, get_payload
from .shamir import DEFAULT_PRIME, split_secret_multi
from .sharelock_gen import AttackConfig, GeneratedAttack, generate_attack

__all__ = [
    "Codec",
    "AsciiCodec",
    "Base94Codec",
    "Payload",
    "get_payload",
    "DEFAULT_PRIME",
    "split_secret_multi",
    "AttackConfig",
    "GeneratedAttack",
    "generate_attack",
]
