"""
密钥管理器 — 生成、存储、派生密钥

密钥策略：
- 主密钥 (master key): 用户口令通过 SM3-KDF 派生，存储在本地（经加密保护）
- 文件密钥 (file key): 每个文件使用独立的密钥
  - 文件加密密钥 = SM3-KDF(主密钥 || 文件名 || 文件元数据)
  - 这样只要记住主密钥，可随时重新派生任意文件密钥
  - 无需额外存储每个文件的密钥

抗攻击分析详见 report.md
"""

import os
import json
import base64
from pathlib import Path

from sm3 import sm3_kdf, sm3_hash, sm3_hmac


KEY_DIR = Path.home() / ".guomi_vault"
KEY_FILE = KEY_DIR / "master_key.enc"
META_FILE = KEY_DIR / "vault_meta.json"


def derive_master_key(password: str, salt: bytes = None) -> tuple:
    """
    从口令派生主密钥
    使用 PBKDF2-like 方式: SM3-KDF(salt || password, 32)
    salt 用于防止彩虹表攻击
    """
    if salt is None:
        salt = os.urandom(16)
    seed = salt + password.encode('utf-8')
    mk = sm3_kdf(seed, 32)
    return mk, salt


def derive_file_key(master_key: bytes, filename: str, file_id: str = None) -> bytes:
    """
    从主密钥派生文件加密密钥
    每个文件使用独立的子密钥，派生因子 = filename + file_id
    """
    ctx = filename.encode('utf-8')
    if file_id:
        ctx += b"||" + file_id.encode('utf-8')
    # 再加一点"主密钥版本"信息，方便以后轮换
    version = b"\x01"
    return sm3_kdf(master_key + version + ctx, 16)  # SM4 需要 16 字节密钥


def derive_file_iv(master_key: bytes, filename: str, file_id: str = None) -> bytes:
    """派生文件加密 IV (CBC 模式需要 16 字节)"""
    ctx = b"IV:" + filename.encode('utf-8')
    if file_id:
        ctx += b"||" + file_id.encode('utf-8')
    return sm3_kdf(master_key + ctx, 16)


def save_master_key(password: str) -> dict:
    """
    保存主密钥（加密存储）
    实际存储的是 salt + 口令验证标记, 不存储主密钥原文
    """
    KEY_DIR.mkdir(parents=True, exist_ok=True)

    mk, salt = derive_master_key(password)

    # 口令验证标记：用于验证口令是否正确
    verify_token = sm3_hash(b"GUOMI_VAULT_VERIFY:" + mk)[:8]

    # 存储：salt + verify_token（不是主密钥原文！）
    stored = {
        "salt": base64.b64encode(salt).decode(),
        "verify": base64.b64encode(verify_token).decode(),
        "created": str(__import__('datetime').datetime.now()),
        "algorithm": "SM4-CBC with per-file key derivation",
    }

    with open(KEY_FILE, 'w') as f:
        json.dump(stored, f, indent=2)

    # 初始化元数据文件
    if not META_FILE.exists():
        save_meta({})

    print(f"[OK] 主密钥已创建 (口令验证文件: {KEY_FILE})")
    return stored


def load_master_key(password: str) -> bytes:
    """
    加载主密钥（恢复主密钥原文）
    返回 master_key bytes
    """
    if not KEY_FILE.exists():
        raise FileNotFoundError(f"主密钥文件不存在: {KEY_FILE}\n请先运行 'python vault.py init' 初始化")

    with open(KEY_FILE) as f:
        stored = json.load(f)

    salt = base64.b64decode(stored["salt"])
    expected_verify = base64.b64decode(stored["verify"])

    mk, _ = derive_master_key(password, salt)
    actual_verify = sm3_hash(b"GUOMI_VAULT_VERIFY:" + mk)[:8]

    if actual_verify != expected_verify:
        raise PermissionError("❌ 口令错误！")

    return mk


def save_meta(meta: dict):
    """保存文件库元数据"""
    KEY_DIR.mkdir(parents=True, exist_ok=True)
    with open(META_FILE, 'w') as f:
        json.dump(meta, f, indent=2)


def load_meta() -> dict:
    """加载文件库元数据"""
    if not META_FILE.exists():
        return {}
    with open(META_FILE) as f:
        return json.load(f)


def is_initialized() -> bool:
    """检查是否已初始化"""
    return KEY_FILE.exists()


def change_password(old_password: str, new_password: str):
    """修改口令"""
    mk = load_master_key(old_password)
    # 重新用新口令保存
    # 先读取原元数据
    meta = load_meta()

    # 重设主密钥（重新派生）
    save_master_key(new_password)

    # 恢复元数据
    save_meta(meta)
    print("[OK] 口令已修改")
