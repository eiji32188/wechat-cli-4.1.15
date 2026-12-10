"""密钥提取核心逻辑的单元测试。

覆盖 4.1.15 支持所依赖的几块：
  * XOR 混淆的编解码
  * 用已知 salt 反推掩码
  * 在二进制里搜索缺失的掩码字节
  * Config.Cipher 对象的定位（用假的内存镜像模拟）
  * AES 首页校验（含「偏移前移 16」这个关键细节）

运行：python3 -m pytest tests/ -v
"""

import os
import struct
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wechat_cli.keys import cipher_config as cc  # noqa: E402
from wechat_cli.keys.common import (  # noqa: E402
    verify_enc_key, verify_enc_key_any, verify_enc_key_by_header,
)

KEY_HEX = "cf771ba084a747d0c1176bd4eaa89128f9a234451ddf79654e13e4b9447904f1"
SALT_HEX = "d6d9466e7755b7640a5ce9e82df93555"

PAGE_SZ = 4096
RESERVE_SZ = 80
SALT_SZ = 16


# ---------------------------------------------------------------- 工具
def make_literal(key_hex=KEY_HEX, salt_hex=SALT_HEX):
    """构造 x'<key><salt>' 字面量。"""
    return b"x'" + key_hex.encode() + salt_hex.encode() + b"'"


def make_page1(enc_key, salt=None, page_size=4096):
    """构造一个「加密后的」首页，结构与 SQLCipher 4 一致。

    [ salt 16B ][ 加密数据 4000B ][ IV 16B ][ HMAC 64B ]
    """
    from Crypto.Cipher import AES

    salt = salt or bytes(range(16))
    iv = bytes(range(16, 32))
    # 解密出来的内容对应原页 offset 16 起，页头字段从下标 0 开始
    # （原页 0..15 是明文 salt，"SQLite format 3\0" 由解密端补回）
    plain = bytearray(page_size - RESERVE_SZ - SALT_SZ)
    plain[0] = 0x10             # page size 4096（大端高字节）
    plain[1] = 0x00
    plain[2] = 1                # write version
    plain[3] = 1                # read version
    plain[4] = RESERVE_SZ       # reserved bytes per page
    plain[5] = 64
    plain[6] = 32
    plain[7] = 32
    enc = AES.new(enc_key, AES.MODE_CBC, iv).encrypt(bytes(plain))
    return salt + enc + iv + b"\x00" * 64


class FakeReader:
    """假的内存读取器：模拟「区域 → 数据」的映射。"""

    def __init__(self, regions):
        # regions: [(base, bytes), ...]
        self.regions = regions
        self.map = {}
        for base, data in regions:
            for i in range(len(data)):
                self.map[base + i] = data[i]

    def region_list(self):
        return [(base, len(data)) for base, data in self.regions]

    def read(self, addr, size):
        out = bytearray()
        for i in range(size):
            b = self.map.get(addr + i)
            if b is None:
                break
            out.append(b)
        return bytes(out)

    def close(self):
        pass


def build_fake_process(mask, key_hex=KEY_HEX, salt_hex=SALT_HEX):
    """构造一个假的微信进程内存，里面藏着被 XOR 混淆的 Config.Cipher。

    布局按微信 4.1.x 的真实结构摆：
      - 区域 A：类名字符串 + (指针, 长度) 二元组 + 对象节点
      - 区域 B：Config 对象，其中某个字段是 QByteArray 的 (指针, 长度)
      - 区域 C：QByteArray 的内容（被 XOR 混淆的字面量）
    """
    # --- 区域 A ---
    # 区域 A: [0x100000, 0x104000)
    #   0x100  : 类名字符串
    #   0x2000 : (指针, 长度) 二元组
    #   0x1FF0 : 对象节点（二元组地址 - 0x10）
    cipher_name = cc.CIPHER_NAME
    region_a_base = 0x100000
    off_name = 0x100
    off_pair = 0x2000
    off_node = off_pair - cc.NODE_SELF_PTR_OFF
    name_addr = region_a_base + off_name
    pair_addr = region_a_base + off_pair

    region_a = bytearray(0x4000)
    region_a[off_name:off_name + len(cipher_name)] = cipher_name
    struct.pack_into("<Q", region_a, off_pair, name_addr)
    struct.pack_into("<Q", region_a, off_pair + 8, len(cipher_name))
    # 对象节点
    struct.pack_into("<Q", region_a, off_node + cc.NODE_SELF_PTR_OFF, name_addr)
    struct.pack_into("<Q", region_a, off_node + cc.NODE_LEN_OFF, len(cipher_name))

    # --- 区域 B：Config 对象 ---
    config_addr = 0x200000
    blob_addr = 0x300000
    blob = cc.xor_decode(make_literal(key_hex, salt_hex), mask)
    region_b = bytearray(0x1000)
    struct.pack_into("<Q", region_a, off_node + cc.NODE_CONFIG_PTR_OFF, config_addr)
    # QByteArray 放在 config + 0x88（真实微信就是这里）
    struct.pack_into("<Q", region_b, 0x88 + cc.QBYTEARRAY_DATA_OFF, blob_addr)
    struct.pack_into("<Q", region_b, 0x88 + cc.QBYTEARRAY_LEN_OFF, len(blob))

    # --- 区域 C：blob ---
    region_c = bytearray(0x1000)
    region_c[0:len(blob)] = blob

    return FakeReader([
        (0x100000, bytes(region_a)),
        (0x200000, bytes(region_b)),
        (0x300000, bytes(region_c)),
    ]), blob_addr, blob


# ---------------------------------------------------------------- XOR
def test_xor_decode_roundtrip():
    mask = cc.KNOWN_MASKS["win-x64-4.1.11+"]
    data = bytes(range(256)) * 3
    assert cc.xor_decode(cc.xor_decode(data, mask), mask) == data


def test_xor_decode_is_repeating_key():
    mask = b"\x01\x02\x03"
    assert cc.xor_decode(b"\x00\x00\x00\x00", mask) == b"\x01\x02\x03\x01"


def test_parse_key_literals():
    pairs = cc.parse_key_literals(make_literal())
    assert pairs == [(KEY_HEX, SALT_HEX)]


def test_parse_key_literals_ignores_garbage():
    assert cc.parse_key_literals(b"no key here") == []


# ---------------------------------------------------------------- 掩码推导
def test_derive_mask_complete_for_mask_len_32():
    """掩码长度 32 时，32 个 salt 字符正好覆盖全部 32 个字节。"""
    mask = b"\xAA" * 32
    blob = cc.xor_decode(make_literal(), mask)
    derived, complete = cc.derive_mask_from_salt(blob, SALT_HEX, 32)
    assert complete is True
    assert derived == mask


def test_known_windows_mask_is_32_bytes():
    """方法文档写「40 字节」，但其给出的 64 个 hex 字符实际是 32 字节。

    长度 32 是个关键性质：salt 的 32 个字符刚好覆盖掩码全部字节，
    于是掩码可以纯靠「密文 + 已知 salt」反推，与平台/架构无关。
    """
    mask = cc.KNOWN_MASKS["win-x64-4.1.11+"]
    assert len(mask) == 32


def test_windows_mask_fully_derivable_from_salt():
    """Windows 那个已知掩码，必须能原样从密文 + salt 反推出来。"""
    mask = cc.KNOWN_MASKS["win-x64-4.1.11+"]
    blob = cc.xor_decode(make_literal(), mask)
    derived, complete = cc.derive_mask_from_salt(blob, SALT_HEX, len(mask))
    assert complete is True
    assert derived == mask
    # 反推出来的掩码解出的明文必须是合法密钥字面量
    assert cc.parse_key_literals(cc.xor_decode(blob, derived)) == [(KEY_HEX, SALT_HEX)]


def test_derive_mask_partial_for_mask_len_40():
    """掩码长度 40 时，salt 只能确定 33 个字节，剩下 7 个要靠二进制搜索。"""
    mask = bytes(range(40))
    blob = cc.xor_decode(make_literal(), mask)
    derived, complete = cc.derive_mask_from_salt(blob, SALT_HEX, 40)
    assert complete is False
    assert derived is not None
    # 已知的字节必须与原掩码一致
    filled = cc._filled_map(40, blob, SALT_HEX)
    for r in range(40):
        if filled[r]:
            assert derived[r] == mask[r]
    # 未知字节数应为 7
    assert sum(1 for r in range(40) if not filled[r]) == 7


def test_derive_mask_rejects_wrong_salt():
    mask = b"\xAA" * 40
    blob = cc.xor_decode(make_literal(), mask)
    wrong = "00" * 16
    derived, complete = cc.derive_mask_from_salt(blob, wrong, 40)
    assert derived is None or not complete


def test_find_mask_in_binary():
    """把掩码塞进一段二进制，应该能把它找回来。"""
    mask = bytes(range(40))
    filler = bytes(1000)
    binary = filler + b"\xDE\xAD\xBE\xEF" + mask + filler
    blob = cc.xor_decode(make_literal(), mask)

    derived, complete = cc.derive_mask_from_salt(blob, SALT_HEX, 40)
    assert not complete
    filled = cc._filled_map(40, blob, SALT_HEX)
    found = cc.find_mask_in_binary(binary, derived, filled, 40)
    assert mask in found


def test_find_mask_in_binary_requires_full_match():
    mask = bytes(range(40))
    binary = bytes(2000) + b"\x00" * 40
    blob = cc.xor_decode(make_literal(), mask)
    derived, _ = cc.derive_mask_from_salt(blob, SALT_HEX, 40)
    filled = cc._filled_map(40, blob, SALT_HEX)
    found = cc.find_mask_in_binary(binary, derived, filled, 40)
    assert mask not in found


# ---------------------------------------------------------------- 对象定位
def test_find_cipher_blobs_locates_qbytearray():
    mask = bytes(range(40))
    reader, blob_addr, blob = build_fake_process(mask)
    blobs = cc.find_cipher_blobs(reader, reader.region_list())
    assert blob in blobs


def test_decode_blobs_plaintext():
    """明文 blob（掩码为空）也能解出来。"""
    blob = make_literal()
    found = cc.decode_blobs([blob], {SALT_HEX})
    assert (KEY_HEX, SALT_HEX) in found


def test_decode_blobs_with_known_mask():
    mask = cc.KNOWN_MASKS["win-x64-4.1.11+"]
    blob = cc.xor_decode(make_literal(), mask)
    found = cc.decode_blobs([blob], {SALT_HEX})
    assert (KEY_HEX, SALT_HEX) in found


def test_decode_blobs_with_derived_mask():
    """掩码长度 32，salt 能完全反推出掩码。"""
    mask = bytes((i * 7 + 3) % 256 for i in range(32))
    blob = cc.xor_decode(make_literal(), mask)
    found = cc.decode_blobs([blob], {SALT_HEX})
    assert (KEY_HEX, SALT_HEX) in found


def test_end_to_end_fake_process():
    """假进程 → 找对象 → 解混淆 → 拿到密钥。"""
    mask = bytes((i * 11 + 5) % 256 for i in range(32))
    reader, _addr, _blob = build_fake_process(mask)
    regions = reader.region_list()
    blobs = cc.find_cipher_blobs(reader, regions)
    assert blobs
    found = cc.decode_blobs(blobs, {SALT_HEX})
    assert (KEY_HEX, SALT_HEX) in found


# ---------------------------------------------------------------- 校验
def test_verify_enc_key_by_header_accepts_correct_key():
    enc_key = bytes.fromhex(KEY_HEX)
    page1 = make_page1(enc_key)
    assert verify_enc_key_by_header(enc_key, page1) is True


def test_verify_enc_key_by_header_rejects_wrong_key():
    enc_key = bytes.fromhex(KEY_HEX)
    page1 = make_page1(enc_key)
    assert verify_enc_key_by_header(b"\x00" * 32, page1) is False


def test_verify_enc_key_by_header_offset_trap():
    """回归测试：按「完整页」偏移判断会失败，按前移 16 的偏移才对。

    这正是多数现成脚本 0 命中的原因 —— 页头字段在解密结果里下标要前移 16。
    """
    from Crypto.Cipher import AES

    enc_key = bytes.fromhex(KEY_HEX)
    page1 = make_page1(enc_key)
    iv = page1[PAGE_SZ - RESERVE_SZ: PAGE_SZ - RESERVE_SZ + 16]
    enc = page1[16: PAGE_SZ - RESERVE_SZ]
    dec = AES.new(enc_key, AES.MODE_CBC, iv).decrypt(enc)

    # 正确：相对解密结果的偏移
    assert dec[4] == RESERVE_SZ
    # 错误：按原页偏移取，拿到的是别的东西
    assert dec[18] != RESERVE_SZ


def test_verify_enc_key_any_accepts_header_path():
    enc_key = bytes.fromhex(KEY_HEX)
    page1 = make_page1(enc_key)
    # 构造的 page1 没有填真实 HMAC，HMAC 路应当失败，但 header 路应通过
    assert verify_enc_key(enc_key, page1) is False
    assert verify_enc_key_any(enc_key, page1) is True


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
