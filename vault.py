#!/usr/bin/env python3
"""
保密文件库工具 — CLI 版本
基于国密 SM4-CBC 的保密文件库

用法:
  python vault.py init              # 初始化文件库（设置口令）
  python vault.py list              # 列出文件库中的文件
  python vault.py add <filepath>    # 将文件加入文件库（加密存储）
  python vault.py extract <name>    # 从文件库提取文件（解密）
  python vault.py remove <name>     # 从文件库删除文件
  python vault.py change-pwd        # 修改口令
"""

import os
import sys
import json
import shutil
import getpass
from pathlib import Path

from sm4 import SM4
from key_manager import (
    load_master_key, save_master_key, load_meta, save_meta,
    is_initialized, derive_file_key, derive_file_iv, change_password,
)

# ===================== 路径 =====================
VAULT_DIR = Path.home() / ".guomi_vault" / "files"


def _ensure_vault():
    """确保文件库目录存在"""
    VAULT_DIR.mkdir(parents=True, exist_ok=True)


def _get_password(prompt="请输入文件库口令: ") -> str:
    """交互式获取口令"""
    pwd = getpass.getpass(prompt)
    return pwd


# ===================== 命令实现 =====================

def cmd_init():
    """初始化文件库"""
    if is_initialized():
        print("[!] 文件库已初始化。如需重新初始化，请先删除 ~/.guomi_vault/")
        yn = input("是否继续？这将删除所有已存储的文件！(y/N): ")
        if yn.lower() != 'y':
            print("已取消")
            return

    print("=" * 50)
    print("   国密保密文件库 - 初始化")
    print("=" * 50)

    while True:
        pwd = _get_password("设置文件库口令: ")
        if len(pwd) < 6:
            print("[!] 口令长度至少 6 位，请重新输入")
            continue
        pwd2 = _get_password("确认文件库口令: ")
        if pwd != pwd2:
            print("[!] 两次输入不一致，请重新设置")
            continue
        break

    save_master_key(pwd)
    _ensure_vault()
    print(f"\n[OK] 文件库已初始化!")
    print(f"    - 文件存储目录: {VAULT_DIR}")
    print(f"    - 密钥存储: ~/.guomi_vault/")
    print("    - 密钥策略: 每个文件使用独立派生密钥 (SM3-KDF)")
    print("    - 加密算法: SM4-CBC")


def cmd_list():
    """列出文件库中的文件"""
    if not is_initialized():
        print("[!] 文件库未初始化，请先运行 'python vault.py init'")
        return

    meta = load_meta()
    if not meta:
        print("[!] 文件库为空")
        return

    print(f"{'文件名':<30} {'大小':<12} {'加密时间':<25} {'状态'}")
    print("-" * 80)
    for name, info in sorted(meta.items()):
        fsize = info.get('original_size', '?')
        ctime = info.get('encrypted_at', '?')
        # 检查文件是否存在
        enc_path = VAULT_DIR / f"{name}.enc"
        status = "✅" if enc_path.exists() else "⚠️ 文件缺失"
        print(f"{name:<30} {str(fsize)+'B':<12} {ctime:<25} {status}")
    print(f"\n共 {len(meta)} 个文件")


def cmd_add(filepath: str):
    """将文件加入文件库"""
    src = Path(filepath)
    if not src.exists() or not src.is_file():
        print(f"[!] 文件不存在: {filepath}")
        return

    password = _get_password()
    try:
        mk = load_master_key(password)
    except (FileNotFoundError, PermissionError) as e:
        print(e)
        return

    filename = src.name
    print(f"\n正在加密: {filename}...", end=" ", flush=True)

    # 生成独立文件密钥
    file_key = derive_file_key(mk, filename)
    file_iv = derive_file_iv(mk, filename)

    # 读取文件
    with open(src, 'rb') as f:
        plaintext = f.read()

    # 加密
    cipher = SM4(file_key)
    ciphertext = cipher.encrypt_cbc(plaintext, file_iv)

    # 存储加密文件
    _ensure_vault()
    enc_path = VAULT_DIR / f"{filename}.enc"
    with open(enc_path, 'wb') as f:
        f.write(ciphertext)

    # 更新元数据
    meta = load_meta()
    meta[filename] = {
        "encrypted_at": str(__import__('datetime').datetime.now()),
        "original_size": len(plaintext),
        "encrypted_size": len(ciphertext),
        "algorithm": "SM4-CBC",
        "key_derivation": "SM3-KDF(master_key || filename)",
    }
    save_meta(meta)

    print(f"完成!")
    print(f"    - 原文大小: {len(plaintext)} bytes")
    print(f"    - 密文大小: {len(ciphertext)} bytes")
    print(f"    - 加密比例: {len(ciphertext)/len(plaintext):.2f}x")
    print(f"    - 存储位置: {enc_path}")


def cmd_extract(name: str):
    """从文件库提取文件"""
    password = _get_password()
    try:
        mk = load_master_key(password)
    except (FileNotFoundError, PermissionError) as e:
        print(e)
        return

    meta = load_meta()
    if name not in meta:
        print(f"[!] 文件库中未找到: {name}")
        show_similar(name, meta)
        return

    enc_path = VAULT_DIR / f"{name}.enc"
    if not enc_path.exists():
        print(f"[!] 加密文件缺失: {enc_path}")
        return

    print(f"正在解密: {name}...", end=" ", flush=True)

    # 派生密钥
    file_key = derive_file_key(mk, name)
    file_iv = derive_file_iv(mk, name)

    # 读取密文
    with open(enc_path, 'rb') as f:
        ciphertext = f.read()

    # 解密
    cipher = SM4(file_key)
    try:
        plaintext = cipher.decrypt_cbc(ciphertext, file_iv)
    except ValueError as e:
        print(f"\n[!] 解密失败: {e}")
        print("    - 可能是口令错误或文件已损坏")
        return

    # 写到当前目录
    out_path = Path.cwd() / f"{name}"
    with open(out_path, 'wb') as f:
        f.write(plaintext)

    print("完成!")
    print(f"    - 输出: {out_path}")
    print(f"    - 大小: {len(plaintext)} bytes")


def cmd_remove(name: str):
    """从文件库删除文件"""
    password = _get_password()
    try:
        mk = load_master_key(password)
    except (FileNotFoundError, PermissionError) as e:
        print(e)
        return

    meta = load_meta()
    if name not in meta:
        print(f"[!] 文件库中未找到: {name}")
        show_similar(name, meta)
        return

    enc_path = VAULT_DIR / f"{name}.enc"
    if enc_path.exists():
        # 安全删除：用随机数据覆盖后再删
        with open(enc_path, 'r+b') as f:
            f.write(os.urandom(os.path.getsize(enc_path)))
        os.remove(enc_path)

    # 从元数据删除
    del meta[name]
    save_meta(meta)

    print(f"[OK] 已从文件库移除: {name}")


def cmd_change_pwd():
    """修改口令"""
    if not is_initialized():
        print("[!] 文件库未初始化")
        return

    try:
        old_pwd = _get_password("当前口令: ")
        mk = load_master_key(old_pwd)
    except (FileNotFoundError, PermissionError) as e:
        print(e)
        return

    while True:
        new_pwd = _get_password("新口令: ")
        if len(new_pwd) < 6:
            print("[!] 口令长度至少 6 位")
            continue
        new_pwd2 = _get_password("确认新口令: ")
        if new_pwd != new_pwd2:
            print("[!] 两次输入不一致")
            continue
        break

    change_password(old_pwd, new_pwd)


def show_similar(name: str, meta: dict):
    """显示相似文件名"""
    similar = [f for f in meta if name.lower() in f.lower()]
    if similar:
        print(f"    - 相近文件: {', '.join(similar)}")


# ===================== 性能测试 =====================
def cmd_benchmark():
    """加解密性能测试"""
    from sm4 import SM4, self_test as sm4_test
    from sm3 import sm3_hash, self_test as sm3_test
    import time

    print("=" * 50)
    print("   国密算法性能测试")
    print("=" * 50)

    # SM4 正确性
    print("\n▶ SM4 正确性测试...")
    sm4_test()

    # SM3 正确性
    print("\n▶ SM3 正确性测试...")
    sm3_test()

    # SM4 ECB 性能
    key = bytes(16)
    sm4 = SM4(key)

    for size, label in [(1024, "1 KB"), (10240, "10 KB"), (102400, "100 KB"), (1048576, "1 MB")]:
        data = os.urandom(size)
        # ECB 加密
        start = time.perf_counter()
        ct = sm4.encrypt_ecb(data)
        enc_time = time.perf_counter() - start

        # ECB 解密
        start = time.perf_counter()
        pt = sm4.decrypt_ecb(ct)
        dec_time = time.perf_counter() - start

        assert pt == data
        speed_enc = size / enc_time / 1024 / 1024
        speed_dec = size / dec_time / 1024 / 1024
        print(f"  SM4-ECB {label:>8}: 加密={enc_time*1000:.1f}ms ({speed_enc:.2f} MB/s), 解密={dec_time*1000:.1f}ms ({speed_dec:.2f} MB/s)")

    # SM3 性能
    print()
    for size, label in [(1024, "1 KB"), (10240, "10 KB"), (102400, "100 KB"), (1048576, "1 MB")]:
        data = os.urandom(size)
        start = time.perf_counter()
        h = sm3_hash(data)
        t = time.perf_counter() - start
        speed = size / t / 1024 / 1024
        print(f"  SM3 {label:>8}: {t*1000:.1f}ms ({speed:.2f} MB/s)")


# ===================== 主入口 =====================
def print_banner():
    print("""
╔══════════════════════════════════════╗
║      国密保密文件库 v1.0             ║
║    SM4-CBC + SM3-KDF + 逐文件密钥     ║
╚══════════════════════════════════════╝
    """)


def main():
    if len(sys.argv) < 2:
        print_banner()
        print("用法:")
        print("  python vault.py init              # 初始化文件库")
        print("  python vault.py list              # 列出文件")
        print("  python vault.py add <文件路径>     # 添加文件")
        print("  python vault.py extract <文件名>   # 提取文件")
        print("  python vault.py remove <文件名>    # 删除文件")
        print("  python vault.py change-pwd         # 修改口令")
        print("  python vault.py benchmark          # 性能测试")
        return

    cmd = sys.argv[1]
    if cmd == 'init':
        cmd_init()
    elif cmd == 'list':
        cmd_list()
    elif cmd == 'add':
        if len(sys.argv) < 3:
            print("用法: python vault.py add <文件路径>")
            return
        cmd_add(sys.argv[2])
    elif cmd == 'extract':
        if len(sys.argv) < 3:
            print("用法: python vault.py extract <文件名>")
            return
        cmd_extract(sys.argv[2])
    elif cmd == 'remove':
        if len(sys.argv) < 3:
            print("用法: python vault.py remove <文件名>")
            return
        cmd_remove(sys.argv[2])
    elif cmd == 'change-pwd':
        cmd_change_pwd()
    elif cmd == 'benchmark':
        cmd_benchmark()
    else:
        print(f"未知命令: {cmd}")
        sys.exit(1)


if __name__ == '__main__':
    main()
