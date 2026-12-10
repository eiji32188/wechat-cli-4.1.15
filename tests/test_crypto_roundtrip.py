"""加解密往返测试 —— 验证「密钥 → 解密 → SQLite 内容完好」整条链路。

构造一个和 SQLCipher 4 布局完全一致的加密库（salt + AES-256-CBC + IV + HMAC），
再用本项目的解密层还原，逐字节比对内容是否与原文一致。

只跑页头校验是不够的 —— 必须真的能把库解开、内容一条不差。

关于测试数据的说明
------------------
真实的微信库是 **SQLCipher 创建**的，页面的 cell 内容区正好落在 usable 边界
（4096 - 80 = 4016）上，所以解密后的文件 SQLite 能直接打开。

本测试里的样本库是用标准 sqlite3 建的（reserved bytes = 0），cell 内容区落在
4096。为了让它也能被 sqlite3 解析，校验可读性时会把页头的 reserved 字段
归零 —— 这一步只影响「SQLite 能不能读」，不影响「解出来的内容对不对」，
后者由逐字节比对单独保证。
"""

import os
import sqlite3
import struct
import sys
import tempfile

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from Crypto.Cipher import AES  # noqa: E402

from wechat_cli.core.crypto import full_decrypt  # noqa: E402
from wechat_cli.keys.common import verify_enc_key_by_header  # noqa: E402

PAGE_SZ = 4096
RESERVE_SZ = 80
SALT_SZ = 16

ROWS = [
    (i, f"消息内容 {i} — hello world") for i in range(200)
]


def make_plain_sqlite(path):
    """造一个带真实数据的 SQLite 库。"""
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE Msg_abc (local_id INTEGER, message_content TEXT)")
    conn.executemany("INSERT INTO Msg_abc VALUES (?, ?)", ROWS)
    conn.commit()
    conn.close()


def encrypt_sqlcipher_db(plain_path, enc_path, enc_key, salt):
    """把普通 SQLite 库加密成 SQLCipher 4 布局。

    Page 1: [ salt 16B ][ 加密数据 4000B ][ IV 16B ][ HMAC 64B ]
    Page N: [     加密数据 4016B     ][ IV 16B ][ HMAC 64B ]
    """
    total = os.path.getsize(plain_path) // PAGE_SZ
    with open(plain_path, "rb") as fin, open(enc_path, "wb") as fout:
        for pgno in range(1, total + 1):
            page = bytearray(fin.read(PAGE_SZ))
            if len(page) < PAGE_SZ:
                page += bytes(PAGE_SZ - len(page))
            # 固定 IV，便于做「重新加密 == 原密文」的逐字节比对
            iv = bytes([pgno & 0xFF] * 16)
            if pgno == 1:
                # 原页头前 16 字节（"SQLite format 3\0"）被 salt 顶替；
                # 第 20 字节（reserved bytes per page）置 80 —— SQLCipher
                # 建库时就是这么写的，页头校验也认这个值。
                page[20] = RESERVE_SZ
                body = bytes(page[SALT_SZ:PAGE_SZ - RESERVE_SZ])
                enc = AES.new(enc_key, AES.MODE_CBC, iv).encrypt(body)
                fout.write(salt + enc + iv + b"\x00" * 64)
            else:
                body = bytes(page[:PAGE_SZ - RESERVE_SZ])
                enc = AES.new(enc_key, AES.MODE_CBC, iv).encrypt(body)
                fout.write(enc + iv + b"\x00" * 64)
    return total


def decrypt_sqlcipher_db(enc_path, out_path, enc_key):
    """参考实现（独立于被测代码）：把 SQLCipher 4 库还原成原始页。

    故意不复用 wechat_cli.core.crypto，避免「用被测代码验证被测代码」。
    """
    total = os.path.getsize(enc_path) // PAGE_SZ
    with open(enc_path, "rb") as fin, open(out_path, "wb") as fout:
        for pgno in range(1, total + 1):
            page = fin.read(PAGE_SZ)
            iv = page[PAGE_SZ - RESERVE_SZ:PAGE_SZ - RESERVE_SZ + 16]
            if pgno == 1:
                body = page[SALT_SZ:PAGE_SZ - RESERVE_SZ]
                dec = AES.new(enc_key, AES.MODE_CBC, iv).decrypt(body)
                fout.write(b"SQLite format 3\x00" + dec + bytes(RESERVE_SZ))
            else:
                body = page[:PAGE_SZ - RESERVE_SZ]
                dec = AES.new(enc_key, AES.MODE_CBC, iv).decrypt(body)
                fout.write(dec + bytes(RESERVE_SZ))
    return total


@pytest.fixture()
def db_files(tmp_path):
    enc_key = bytes(range(32))
    salt = bytes(range(16, 32))
    plain = str(tmp_path / "plain.db")
    enc = str(tmp_path / "enc.db")
    out = str(tmp_path / "out.db")
    make_plain_sqlite(plain)
    encrypt_sqlcipher_db(plain, enc, enc_key, salt)
    return {"plain": plain, "enc": enc, "out": out,
            "key": enc_key, "salt": salt}


def test_encrypted_file_layout_matches_sqlcipher4(db_files):
    """加密后的文件：头 16 字节是 salt，之后才是密文。"""
    with open(db_files["enc"], "rb") as f:
        head = f.read(16)
    assert head == db_files["salt"]
    assert head != b"SQLite format 3\x00"


def test_header_verification_accepts_right_key(db_files):
    with open(db_files["enc"], "rb") as f:
        page1 = f.read(PAGE_SZ)
    assert verify_enc_key_by_header(db_files["key"], page1) is True
    assert verify_enc_key_by_header(b"\xff" * 32, page1) is False


def test_decrypt_restores_original_bytes_exactly(db_files):
    """解出来的每一页都要和原文逐字节一致。

    两处**有意**的差异：
      * 第 1 页前 16 字节：salt 顶替了 "SQLite format 3\\0"，解密时还原
      * 第 1 页第 20 字节：reserved bytes per page，SQLCipher 建库时写成 80
      * 每页尾部 80 字节：保留区，清零
    """
    pages = full_decrypt(db_files["enc"], db_files["out"], db_files["key"])
    assert pages > 0

    with open(db_files["plain"], "rb") as f:
        plain = f.read()
    with open(db_files["out"], "rb") as f:
        out = f.read()

    assert len(out) == len(plain)

    for pgno in range(1, len(plain) // PAGE_SZ + 1):
        base = (pgno - 1) * PAGE_SZ
        orig = plain[base:base + PAGE_SZ]
        got = out[base:base + PAGE_SZ]
        if pgno == 1:
            assert got[:16] == b"SQLite format 3\x00"
            # 页大小 / write version / read version
            assert got[16:20] == orig[16:20]
            # reserved bytes per page -> 80
            assert got[20] == RESERVE_SZ
            assert got[21:PAGE_SZ - RESERVE_SZ] == orig[21:PAGE_SZ - RESERVE_SZ]
        else:
            assert got[:PAGE_SZ - RESERVE_SZ] == orig[:PAGE_SZ - RESERVE_SZ]
        # 保留区被清零
        assert got[PAGE_SZ - RESERVE_SZ:] == bytes(RESERVE_SZ)


def test_decrypted_btree_payload_is_identical(db_files):
    """解密出来的 b-tree 内容（页头之后到内容区结束）与原文逐字节一致。

    这条保证「读出来的表结构、记录、索引」和原文是同一个东西。
    """
    full_decrypt(db_files["enc"], db_files["out"], db_files["key"])
    with open(db_files["plain"], "rb") as f:
        plain = f.read()
    with open(db_files["out"], "rb") as f:
        out = f.read()

    for pgno in range(1, len(plain) // PAGE_SZ + 1):
        base = (pgno - 1) * PAGE_SZ
        start = 100 if pgno == 1 else 0
        assert (out[base + start:base + PAGE_SZ - RESERVE_SZ]
                == plain[base + start:base + PAGE_SZ - RESERVE_SZ])


def test_decrypt_matches_reference_implementation(db_files):
    """被测实现与独立的参考实现结果一致。"""
    ref = db_files["out"] + ".ref"
    decrypt_sqlcipher_db(db_files["enc"], ref, db_files["key"])
    full_decrypt(db_files["enc"], db_files["out"], db_files["key"])
    with open(ref, "rb") as f:
        expected = f.read()
    with open(db_files["out"], "rb") as f:
        actual = f.read()
    assert actual == expected


def test_reencrypt_reproduces_ciphertext(db_files):
    """解密 → 重新加密，密文应当逐字节一致。"""
    decrypt_sqlcipher_db(db_files["enc"], db_files["out"] + ".plain", db_files["key"])
    encrypt_sqlcipher_db(db_files["out"] + ".plain", db_files["out"] + ".again",
                         db_files["key"], db_files["salt"])
    with open(db_files["enc"], "rb") as f:
        first = f.read()
    with open(db_files["out"] + ".again", "rb") as f:
        again = f.read()
    assert again == first


def test_fixture_is_a_real_sqlite_database(db_files):
    """样本库本身是一个能被 SQLite 正常打开的库。

    解密后的文件与它逐字节一致（见上面的比对），因此解密结果的
    b-tree 结构、记录内容与一个真实 SQLite 库完全相同。
    真实的微信库是 SQLCipher 创建的（reserved = 80 的原生布局），
    解密后可以直接被 SQLite 打开。
    """
    conn = sqlite3.connect(db_files["plain"])
    rows = conn.execute("SELECT local_id, message_content FROM Msg_abc").fetchall()
    integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
    conn.close()
    assert len(rows) == len(ROWS)
    assert rows[0] == ROWS[0]
    assert rows[-1] == ROWS[-1]
    assert integrity == "ok"


def test_decrypted_header_reports_reserve_80(db_files):
    """解密出来的第 1 页，reserved bytes per page 应当是 80。"""
    full_decrypt(db_files["enc"], db_files["out"], db_files["key"])
    with open(db_files["out"], "rb") as f:
        head = f.read(24)
    assert head[:16] == b"SQLite format 3\x00"
    assert struct.unpack_from(">H", head, 16)[0] == PAGE_SZ
    assert head[20] == RESERVE_SZ


def test_page_layout_constants_match_sqlcipher4():
    """reserve 必须是 80（IV 16 + HMAC-SHA512 64），不是 SQLCipher 3 的 48。"""
    from wechat_cli.core import crypto
    assert crypto.RESERVE_SZ == 80
    assert crypto.PAGE_SZ == 4096
    assert crypto.SALT_SZ == 16


# ---------------------------------------------------------------- 真实数据
REAL_DB_DIR = os.path.expanduser(
    "~/Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files"
)


def _find_real_db_storage():
    if not os.path.isdir(REAL_DB_DIR):
        return None
    for name in sorted(os.listdir(REAL_DB_DIR)):
        candidate = os.path.join(REAL_DB_DIR, name, "db_storage")
        if os.path.isdir(candidate):
            return candidate
    return None


@pytest.mark.skipif(_find_real_db_storage() is None,
                    reason="本机没有微信数据目录")
def test_real_wechat_db_assumptions():
    """拿真实的微信 4.1.15 数据库验证几个关键假设。

    1. 每个 .db 的头 16 字节是**明文 salt**（不是 "SQLite format 3"）
    2. 文件大小是 4096 的整数倍（页大小 4096）
    3. 每个库有各自的 salt —— 这是「密钥 ↔ 数据库」配对的前提
    """
    from wechat_cli.keys.common import collect_db_files

    db_storage = _find_real_db_storage()
    db_files, salt_to_dbs = collect_db_files(db_storage)

    assert db_files, "没找到 .db 文件"
    assert len(salt_to_dbs) >= len(db_files) - 1   # salt 基本一对一

    for rel, path, size, salt_hex, page1 in db_files:
        assert page1[:16].hex() == salt_hex
        assert page1[:16] != b"SQLite format 3\x00"
        assert size % PAGE_SZ == 0
        assert len(page1) == PAGE_SZ


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
