"""SM2 私钥标量范围契约：1 <= d <= n-2（与其他 7 种语言一致）。

上限不是形式主义：SM2 签名要用 (1+d)^-1 mod n，d = n-1 时 1+d ≡ 0 (mod n) 没有逆元，
该密钥根本签不了名。必须在入口给 ValueError，而不是在签名计算内部炸开。
"""

import pytest

from crossmool import sm2_util

# SM2 推荐曲线参数（GB/T 32918.5）
N_HEX = 'FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123'
N_MINUS_1_HEX = 'FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54122'
N_MINUS_2_HEX = 'FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54121'
ZERO_HEX = '00' * 32
ONE_HEX = '00' * 31 + '01'


@pytest.mark.parametrize('scalar_hex', [N_MINUS_1_HEX, N_HEX, ZERO_HEX])
def test_out_of_range_private_scalar_rejected(scalar_hex):
    with pytest.raises(ValueError):
        sm2_util.SM2Util.sign(scalar_hex, 'scalar range')


@pytest.mark.parametrize('scalar_hex', [ONE_HEX, N_MINUS_2_HEX])
def test_valid_private_scalar_endpoints_accepted(scalar_hex):
    signature = sm2_util.SM2Util.sign(scalar_hex, 'scalar range')
    assert isinstance(signature, str) and len(signature) > 0