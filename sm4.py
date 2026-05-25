"""
SM4 国密分组密码算法 — 纯 Python 实现（无第三方密码库依赖）
参考标准：GB/T 32907-2016

分组长度 128 bit, 密钥长度 128 bit, 32 轮迭代
"""

# ===================== S 盒 =====================
_SBOX = [
    0xD6, 0x90, 0xE9, 0xFE, 0xCC, 0xE1, 0x3D, 0xB7, 0x16, 0xB6, 0x14, 0xC2, 0x28, 0xFB, 0x2C, 0x05,
    0x2B, 0x67, 0x9A, 0x76, 0x2A, 0xBE, 0x04, 0xC3, 0xAA, 0x44, 0x13, 0x26, 0x49, 0x86, 0x06, 0x99,
    0x9C, 0x42, 0x50, 0xF4, 0x91, 0xEF, 0x98, 0x7A, 0x33, 0x54, 0x0B, 0x43, 0xED, 0xCF, 0xAC, 0x62,
    0xE4, 0xB3, 0x1C, 0xA9, 0xC9, 0x08, 0xE8, 0x95, 0x80, 0xDF, 0x94, 0xFA, 0x75, 0x8F, 0x3F, 0xA6,
    0x47, 0x07, 0xA7, 0xFC, 0xF3, 0x73, 0x17, 0xBA, 0x83, 0x59, 0x3C, 0x19, 0xE6, 0x85, 0x4F, 0xA8,
    0x68, 0x6B, 0x81, 0xB2, 0x71, 0x64, 0xDA, 0x8B, 0xF8, 0xEB, 0x0F, 0x4B, 0x70, 0x56, 0x9D, 0x35,
    0x1E, 0x24, 0x0E, 0x5E, 0x63, 0x58, 0xD1, 0xA2, 0x25, 0x22, 0x7C, 0x3B, 0x01, 0x21, 0x78, 0x87,
    0xD4, 0x00, 0x46, 0x57, 0x9F, 0xD3, 0x27, 0x52, 0x4C, 0x36, 0x02, 0xE7, 0xA0, 0xC4, 0xC8, 0x9E,
    0xEA, 0xBF, 0x8A, 0xD2, 0x40, 0xC7, 0x38, 0xB5, 0xA3, 0xF7, 0xF2, 0xCE, 0xF9, 0x61, 0x15, 0xA1,
    0xE0, 0xAE, 0x5D, 0xA4, 0x9B, 0x34, 0x1A, 0x55, 0xAD, 0x93, 0x32, 0x30, 0xF5, 0x8C, 0xB1, 0xE3,
    0x1D, 0xF6, 0xE2, 0x2E, 0x82, 0x66, 0xCA, 0x60, 0xC0, 0x29, 0x23, 0xAB, 0x0D, 0x53, 0x4E, 0x6F,
    0xD5, 0xDB, 0x37, 0x45, 0xDE, 0xFD, 0x8E, 0x2F, 0x03, 0xFF, 0x6A, 0x72, 0x6D, 0x6C, 0x5B, 0x51,
    0x8D, 0x1B, 0xAF, 0x92, 0xBB, 0xDD, 0xBC, 0x7F, 0x11, 0xD9, 0x5C, 0x41, 0x1F, 0x10, 0x5A, 0xD8,
    0x0A, 0xC1, 0x31, 0x88, 0xA5, 0xCD, 0x7B, 0xBD, 0x2D, 0x74, 0xD0, 0x12, 0xB8, 0xE5, 0xB4, 0xB0,
    0x89, 0x69, 0x97, 0x4A, 0x0C, 0x96, 0x77, 0x7E, 0x65, 0xB9, 0xF1, 0x09, 0xC5, 0x6E, 0xC6, 0x84,
    0x18, 0xF0, 0x7D, 0xEC, 0x3A, 0xDC, 0x4D, 0x20, 0x79, 0xEE, 0x5F, 0x3E, 0xD7, 0xCB, 0x39, 0x48,
]

# ===================== 系统参数 FK =====================
_FK = [0xA3B1BAC6, 0x56AA3350, 0x677D9197, 0xB27022DC]

# ===================== 固定参数 CK =====================
_CK = []
for i in range(32):
    val = 0
    for j in range(4):
        t = ((4 * i + j) * 7) % 256
        val = (val << 8) | t
    _CK.append(val)


# ===================== 基本运算 =====================

def _rotl(x, n):
    """32-bit 循环左移"""
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def _s_box(a):
    """S盒替换: 输入32位 -> 输出32位"""
    return (
        (_SBOX[(a >> 24) & 0xFF] << 24) |
        (_SBOX[(a >> 16) & 0xFF] << 16) |
        (_SBOX[(a >> 8) & 0xFF] << 8) |
        (_SBOX[a & 0xFF])
    )


def _l(b):
    """线性变换 L (用于加密轮函数)"""
    return b ^ _rotl(b, 2) ^ _rotl(b, 10) ^ _rotl(b, 18) ^ _rotl(b, 24)


def _l_prime(b):
    """线性变换 L' (用于密钥扩展)"""
    return b ^ _rotl(b, 13) ^ _rotl(b, 23)


def _t(x, mode='enc'):
    """合成置换 T = L(S(x))"""
    s = _s_box(x)
    if mode == 'enc':
        return _l(s)
    else:
        return _l_prime(s)


# ===================== 密钥扩展 =====================

def _key_expansion(mk: bytes):
    """
    SM4 密钥扩展
    mk: 16 bytes 密钥
    返回: 32 个 32-bit 轮密钥
    """
    K = [0] * 36
    rk = [0] * 32

    # 将密钥拆为 4 个 32-bit 字
    MK = [int.from_bytes(mk[i*4:(i+1)*4], 'big') for i in range(4)]
    for i in range(4):
        K[i] = MK[i] ^ _FK[i]

    for i in range(32):
        K[i+4] = K[i] ^ _t(K[i+1] ^ K[i+2] ^ K[i+3] ^ _CK[i], mode='key')
        rk[i] = K[i+4]

    return rk


# ===================== 加解密 =====================

class SM4:
    """SM4 加密器"""

    def __init__(self, key: bytes):
        assert len(key) == 16, f"SM4 密钥长度必须为 16 字节, 当前 {len(key)} 字节"
        self._rk = _key_expansion(key)
        # 解密时逆序使用轮密钥
        self._rk_dec = self._rk[::-1]

    def _process_block(self, block: bytes, rk: list) -> bytes:
        """处理一个 16 字节块"""
        X = [int.from_bytes(block[i*4:(i+1)*4], 'big') for i in range(4)]

        for i in range(32):
            X.append(X[i] ^ _t(X[i+1] ^ X[i+2] ^ X[i+3] ^ rk[i], mode='enc'))

        # 最后一轮的反序变换: (Y0, Y1, Y2, Y3) = (X35, X34, X33, X32)
        result = b''
        for i in range(4):
            result += X[-1 - i].to_bytes(4, 'big')
        return result

    def encrypt_block(self, block: bytes) -> bytes:
        """加密一个 16 字节块"""
        assert len(block) == 16
        return self._process_block(block, self._rk)

    def decrypt_block(self, block: bytes) -> bytes:
        """解密一个 16 字节块"""
        assert len(block) == 16
        return self._process_block(block, self._rk_dec)

    def _xor_bytes(self, a: bytes, b: bytes) -> bytes:
        return bytes(x ^ y for x, y in zip(a, b))

    # ===================== ECB 模式 =====================
    def encrypt_ecb(self, plaintext: bytes) -> bytes:
        """ECB 模式加密"""
        blocks = self._pad(plaintext)
        return b''.join(self.encrypt_block(blocks[i:i+16]) for i in range(0, len(blocks), 16))

    def decrypt_ecb(self, ciphertext: bytes) -> bytes:
        """ECB 模式解密"""
        assert len(ciphertext) % 16 == 0
        padded = b''.join(self.decrypt_block(ciphertext[i:i+16]) for i in range(0, len(ciphertext), 16))
        return self._unpad(padded)

    # ===================== CBC 模式 =====================
    def encrypt_cbc(self, plaintext: bytes, iv: bytes) -> bytes:
        """CBC 模式加密"""
        assert len(iv) == 16
        blocks = self._pad(plaintext)
        prev = iv
        result = b''
        for i in range(0, len(blocks), 16):
            block = blocks[i:i+16]
            xored = self._xor_bytes(block, prev)
            encrypted = self.encrypt_block(xored)
            result += encrypted
            prev = encrypted
        return result

    def decrypt_cbc(self, ciphertext: bytes, iv: bytes) -> bytes:
        """CBC 模式解密"""
        assert len(ciphertext) % 16 == 0 and len(iv) == 16
        prev = iv
        result = b''
        for i in range(0, len(ciphertext), 16):
            ct_block = ciphertext[i:i+16]
            decrypted = self.decrypt_block(ct_block)
            result += self._xor_bytes(decrypted, prev)
            prev = ct_block
        return self._unpad(result)

    # ===================== PKCS7 填充 =====================
    @staticmethod
    def _pad(data: bytes, block_size: int = 16) -> bytes:
        pad_len = block_size - (len(data) % block_size)
        return data + bytes([pad_len] * pad_len)

    @staticmethod
    def _unpad(data: bytes) -> bytes:
        pad_len = data[-1]
        if pad_len < 1 or pad_len > 16:
            raise ValueError("无效的填充")
        if data[-pad_len:] != bytes([pad_len] * pad_len):
            raise ValueError("填充校验失败")
        return data[:-pad_len]


# ===================== 自测向量 =====================

_TEST_KEY = bytes([
    0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
    0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10,
])

_TEST_PLAIN = bytes([
    0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
    0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10,
])

_TEST_CIPHER = bytes([
    0x68, 0x1E, 0xDF, 0x34, 0xD2, 0x06, 0x96, 0x5E,
    0x86, 0xB3, 0xE9, 0x4F, 0x53, 0x6E, 0x42, 0x46,
])


def self_test():
    """SM4 正确性自测"""
    cipher = SM4(_TEST_KEY)
    enc = cipher.encrypt_block(_TEST_PLAIN)
    dec = cipher.decrypt_block(_TEST_CIPHER)
    assert enc == _TEST_CIPHER, f"加密测试失败:\n  期望: {_TEST_CIPHER.hex()}\n  实际: {enc.hex()}"
    assert dec == _TEST_PLAIN, f"解密测试失败:\n  期望: {_TEST_PLAIN.hex()}\n  实际: {dec.hex()}"

    # CBC 模式自测
    iv = bytes(16)  # 全零 IV 用于测试
    long_data = b"SM4 Self-Test Data for CBC Mode @2026" * 10
    enc_cbc = cipher.encrypt_cbc(long_data, iv)
    dec_cbc = cipher.decrypt_cbc(enc_cbc, iv)
    assert dec_cbc == long_data, "CBC 模式加解密不一致"

    print("[OK] SM4 自测通过 (ECB + CBC)")
    return True


if __name__ == '__main__':
    self_test()
    print(f"SM4 实现加载成功")
