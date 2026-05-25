"""
SM3 密码杂凑算法 — 纯 Python 实现（无第三方密码库依赖）
参考标准：GB/T 32905-2016

输出 256-bit (32 字节) 杂凑值
用于密钥派生 (KDF)
"""

# ===================== 常量 =====================
_IV = [
    0x7380166F, 0x4914B2B9, 0x172442D7, 0xDA8A0600,
    0xA96F30BC, 0x163138AA, 0xE38DEE4D, 0xB0FB0E4E,
]

_T = [0x79CC4519] * 16 + [0x7A879D8A] * 48


# ===================== 布尔函数 =====================
def _ff(x, y, z, j):
    if j < 16:
        return x ^ y ^ z
    else:
        return (x & y) | (x & z) | (y & z)


def _gg(x, y, z, j):
    if j < 16:
        return x ^ y ^ z
    else:
        return (x & y) | ((~x) & z)


# ===================== 置换函数 =====================
def _p0(x):
    return x ^ _rotl(x, 9) ^ _rotl(x, 17)


def _p1(x):
    return x ^ _rotl(x, 15) ^ _rotl(x, 23)


def _rotl(x, n):
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


# ===================== 消息填充 =====================
def _pad_msg(msg: bytes) -> bytes:
    m = bytearray(msg)
    mlen = len(m)
    m.append(0x80)
    while (len(m) % 64) != 56:
        m.append(0x00)
    m += (mlen * 8).to_bytes(8, 'big')
    return bytes(m)


# ===================== 消息扩展 =====================
def _expand(w16):
    w = list(w16)
    for j in range(16, 68):
        w.append(_p1(w[j-16] ^ w[j-9] ^ _rotl(w[j-3], 15)) ^ _rotl(w[j-13], 7) ^ w[j-6])
    wp = [w[j] ^ w[j+4] for j in range(64)]
    return w, wp


# ===================== 压缩函数 =====================
def _cf(v, b):
    w, wp = _expand([int.from_bytes(b[i*4:(i+1)*4], 'big') for i in range(16)])
    a, b0, c, d, e, f, g, h = v
    for j in range(64):
        ss1 = _rotl((_rotl(a, 12) + e + _rotl(_T[j], j % 32)) & 0xFFFFFFFF, 7)
        ss2 = ss1 ^ _rotl(a, 12)
        tt1 = (_ff(a, b0, c, j) + d + ss2 + wp[j]) & 0xFFFFFFFF
        tt2 = (_gg(e, f, g, j) + h + ss1 + w[j]) & 0xFFFFFFFF
        d = c
        c = _rotl(b0, 9)
        b0 = a
        a = tt1
        h = g
        g = _rotl(f, 19)
        f = e
        e = _p0(tt2)
    return [x ^ y for x, y in zip([a, b0, c, d, e, f, g, h], v)]


# ===================== SM3 主函数 =====================
def sm3_hash(msg: bytes) -> bytes:
    """计算 SM3 杂凑值"""
    padded = _pad_msg(msg)
    v = list(_IV)
    for i in range(0, len(padded), 64):
        v = _cf(v, padded[i:i+64])
    return b''.join(x.to_bytes(4, 'big') for x in v)


# ===================== KDF (密钥派生) =====================
def sm3_kdf(seed: bytes, key_len: int) -> bytes:
    """
    SM3 密钥派生函数
    seed: 种子密钥
    key_len: 所需密钥字节数
    """
    result = b''
    ct = 1
    while len(result) < key_len:
        result += sm3_hash(seed + ct.to_bytes(4, 'big'))
        ct += 1
    return result[:key_len]


# ===================== HMAC-SM3 =====================
def sm3_hmac(key: bytes, msg: bytes) -> bytes:
    """
    HMAC 使用 SM3 作为底层杂凑函数
    """
    block_size = 64  # SM3 的块大小
    if len(key) > block_size:
        key = sm3_hash(key)
    if len(key) < block_size:
        key = key + b'\x00' * (block_size - len(key))

    ipad = bytes(x ^ 0x36 for x in key)
    opad = bytes(x ^ 0x5C for x in key)
    inner = sm3_hash(ipad + msg)
    return sm3_hash(opad + inner)


# ===================== 自测 =====================
_TEST_VECTORS = [
    # ("abc" = 0x616263)
    ("616263", "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"),
    # 64 bytes of "abcd" repeating
    ("61626364" * 16,
     "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732"),
]


def self_test():
    for msg_hex, expected_hex in _TEST_VECTORS:
        msg = bytes.fromhex(msg_hex)
        expected = bytes.fromhex(expected_hex)
        result = sm3_hash(msg)
        assert result == expected, f"SM3 测试失败\n  输入: {msg_hex!r}\n  期望: {expected_hex}\n  实际: {result.hex()}"

    # HMAC-SM3 自测
    _hmac_test_key = bytes.fromhex("0123456789ABCDEF" * 2)
    _hmac_test_msg = b"SM3 HMAC Test Message"
    hmac_result = sm3_hmac(_hmac_test_key, _hmac_test_msg)
    assert len(hmac_result) == 32, "HMAC 输出长度错误"

    # KDF 自测
    kdf_result = sm3_kdf(b"test-seed", 16)
    assert len(kdf_result) == 16, "KDF 输出长度错误"

    print("[OK] SM3 自测通过 (杂凑 + HMAC + KDF)")
    return True


if __name__ == '__main__':
    self_test()
