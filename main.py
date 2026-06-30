#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import sys
import json
import argparse
import shlex
import subprocess
import tempfile
import shutil
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Optional, List, Tuple, Sequence, Union

Command = Union[str, Sequence[object]]
AesKey = Union[int, str, bytes, bytearray]

AES_MAGIC = b"ASMF_AES1"
AES_BLOCK_SIZE = 16
DEFAULT_AES_KEY = b"ApkShellAESKey16"

S_BOX = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
]

INV_S_BOX = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
]

RCON = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]

class Utils:
    @staticmethod
    def run_command(cmd: Command, silent: bool = False) -> Tuple[bool, str]:
        if isinstance(cmd, str):
            args = shlex.split(cmd)
            display_cmd = cmd
        else:
            args = [str(arg) for arg in cmd]
            display_cmd = shlex.join(args)

        if not args:
            return False, "empty command"

        if not silent:
            print(f"[CMD] 执行: {display_cmd}")

        try:
            result = subprocess.run(
                args,
                shell=False,
                capture_output=True,
                text=True,
                encoding='utf-8',
                errors='replace'
            )
            output = result.stdout + result.stderr
            if result.returncode == 0:
                return True, output
            else:
                print(f"[ERROR] 命令执行失败: {output}")
                return False, output
        except Exception as e:
            print(f"[ERROR] 命令执行异常: {str(e)}")
            return False, str(e)

    @staticmethod
    def read_file(filepath: str) -> Optional[bytes]:
        try:
            with open(filepath, 'rb') as f:
                return f.read()
        except Exception as e:
            print(f"[ERROR] 读取文件失败 {filepath}: {str(e)}")
            return None

    @staticmethod
    def write_file(filepath: str, data: bytes) -> bool:
        try:
            parent_dir = os.path.dirname(filepath)
            if parent_dir:
                os.makedirs(parent_dir, exist_ok=True)
            with open(filepath, 'wb') as f:
                f.write(data)
            return True
        except Exception as e:
            print(f"[ERROR] 写入文件失败 {filepath}: {str(e)}")
            return False

    @staticmethod
    def encrypt(data: bytes, key: AesKey = DEFAULT_AES_KEY) -> bytes:
        aes_key = Utils._normalize_aes_key(key)
        iv = os.urandom(AES_BLOCK_SIZE)
        round_keys = Utils._expand_key(aes_key)
        padded = Utils._pkcs7_pad(data)
        encrypted = bytearray()
        previous = iv

        for block in Utils._chunks(padded, AES_BLOCK_SIZE):
            mixed = bytes(a ^ b for a, b in zip(block, previous))
            cipher_block = Utils._encrypt_block(mixed, round_keys)
            encrypted.extend(cipher_block)
            previous = cipher_block

        return AES_MAGIC + iv + bytes(encrypted)

    @staticmethod
    def decrypt(data: bytes, key: AesKey = DEFAULT_AES_KEY) -> bytes:
        if not data.startswith(AES_MAGIC):
            raise ValueError("unsupported encrypted data format")

        offset = len(AES_MAGIC)
        iv = data[offset:offset + AES_BLOCK_SIZE]
        ciphertext = data[offset + AES_BLOCK_SIZE:]
        if len(iv) != AES_BLOCK_SIZE or len(ciphertext) % AES_BLOCK_SIZE != 0:
            raise ValueError("invalid encrypted data length")

        aes_key = Utils._normalize_aes_key(key)
        round_keys = Utils._expand_key(aes_key)
        decrypted = bytearray()
        previous = iv

        for block in Utils._chunks(ciphertext, AES_BLOCK_SIZE):
            plain_block = Utils._decrypt_block(block, round_keys)
            decrypted.extend(a ^ b for a, b in zip(plain_block, previous))
            previous = block

        return Utils._pkcs7_unpad(bytes(decrypted))

    @staticmethod
    def _normalize_aes_key(key: AesKey) -> bytes:
        if isinstance(key, int):
            key_bytes = bytes([key & 0xff]) * AES_BLOCK_SIZE
        elif isinstance(key, str):
            key_bytes = key.encode("utf-8")
        else:
            key_bytes = bytes(key)

        if len(key_bytes) != AES_BLOCK_SIZE:
            raise ValueError("AES-128 key must be exactly 16 bytes")
        return key_bytes

    @staticmethod
    def _chunks(data: bytes, size: int):
        for offset in range(0, len(data), size):
            yield data[offset:offset + size]

    @staticmethod
    def _pkcs7_pad(data: bytes) -> bytes:
        padding_len = AES_BLOCK_SIZE - (len(data) % AES_BLOCK_SIZE)
        return data + bytes([padding_len]) * padding_len

    @staticmethod
    def _pkcs7_unpad(data: bytes) -> bytes:
        if not data:
            raise ValueError("empty padded data")
        padding_len = data[-1]
        if padding_len < 1 or padding_len > AES_BLOCK_SIZE:
            raise ValueError("invalid padding")
        if data[-padding_len:] != bytes([padding_len]) * padding_len:
            raise ValueError("invalid padding bytes")
        return data[:-padding_len]

    @staticmethod
    def _expand_key(key: bytes) -> List[int]:
        expanded = list(key)
        bytes_generated = AES_BLOCK_SIZE
        rcon_index = 1

        while bytes_generated < 176:
            temp = expanded[-4:]

            if bytes_generated % AES_BLOCK_SIZE == 0:
                temp = temp[1:] + temp[:1]
                temp = [S_BOX[b] for b in temp]
                temp[0] ^= RCON[rcon_index]
                rcon_index += 1

            for value in temp:
                expanded.append(expanded[bytes_generated - AES_BLOCK_SIZE] ^ value)
                bytes_generated += 1

        return expanded

    @staticmethod
    def _encrypt_block(block: bytes, round_keys: List[int]) -> bytes:
        state = list(block)
        Utils._add_round_key(state, round_keys, 0)

        for round_index in range(1, 10):
            Utils._sub_bytes(state)
            Utils._shift_rows(state)
            Utils._mix_columns(state)
            Utils._add_round_key(state, round_keys, round_index)

        Utils._sub_bytes(state)
        Utils._shift_rows(state)
        Utils._add_round_key(state, round_keys, 10)
        return bytes(state)

    @staticmethod
    def _decrypt_block(block: bytes, round_keys: List[int]) -> bytes:
        state = list(block)
        Utils._add_round_key(state, round_keys, 10)
        Utils._inv_shift_rows(state)
        Utils._inv_sub_bytes(state)

        for round_index in range(9, 0, -1):
            Utils._add_round_key(state, round_keys, round_index)
            Utils._inv_mix_columns(state)
            Utils._inv_shift_rows(state)
            Utils._inv_sub_bytes(state)

        Utils._add_round_key(state, round_keys, 0)
        return bytes(state)

    @staticmethod
    def _add_round_key(state: List[int], round_keys: List[int], round_index: int) -> None:
        offset = round_index * AES_BLOCK_SIZE
        for i in range(AES_BLOCK_SIZE):
            state[i] ^= round_keys[offset + i]

    @staticmethod
    def _sub_bytes(state: List[int]) -> None:
        for i, value in enumerate(state):
            state[i] = S_BOX[value]

    @staticmethod
    def _inv_sub_bytes(state: List[int]) -> None:
        for i, value in enumerate(state):
            state[i] = INV_S_BOX[value]

    @staticmethod
    def _shift_rows(state: List[int]) -> None:
        state[1], state[5], state[9], state[13] = state[5], state[9], state[13], state[1]
        state[2], state[6], state[10], state[14] = state[10], state[14], state[2], state[6]
        state[3], state[7], state[11], state[15] = state[15], state[3], state[7], state[11]

    @staticmethod
    def _inv_shift_rows(state: List[int]) -> None:
        state[1], state[5], state[9], state[13] = state[13], state[1], state[5], state[9]
        state[2], state[6], state[10], state[14] = state[10], state[14], state[2], state[6]
        state[3], state[7], state[11], state[15] = state[7], state[11], state[15], state[3]

    @staticmethod
    def _xtime(value: int) -> int:
        value <<= 1
        if value & 0x100:
            value ^= 0x11b
        return value & 0xff

    @staticmethod
    def _gmul(a: int, b: int) -> int:
        result = 0
        for _ in range(8):
            if b & 1:
                result ^= a
            high_bit = a & 0x80
            a = (a << 1) & 0xff
            if high_bit:
                a ^= 0x1b
            b >>= 1
        return result

    @staticmethod
    def _mix_columns(state: List[int]) -> None:
        for column in range(4):
            i = column * 4
            a0, a1, a2, a3 = state[i:i + 4]
            state[i] = Utils._gmul(a0, 2) ^ Utils._gmul(a1, 3) ^ a2 ^ a3
            state[i + 1] = a0 ^ Utils._gmul(a1, 2) ^ Utils._gmul(a2, 3) ^ a3
            state[i + 2] = a0 ^ a1 ^ Utils._gmul(a2, 2) ^ Utils._gmul(a3, 3)
            state[i + 3] = Utils._gmul(a0, 3) ^ a1 ^ a2 ^ Utils._gmul(a3, 2)

    @staticmethod
    def _inv_mix_columns(state: List[int]) -> None:
        for column in range(4):
            i = column * 4
            a0, a1, a2, a3 = state[i:i + 4]
            state[i] = Utils._gmul(a0, 14) ^ Utils._gmul(a1, 11) ^ Utils._gmul(a2, 13) ^ Utils._gmul(a3, 9)
            state[i + 1] = Utils._gmul(a0, 9) ^ Utils._gmul(a1, 14) ^ Utils._gmul(a2, 11) ^ Utils._gmul(a3, 13)
            state[i + 2] = Utils._gmul(a0, 13) ^ Utils._gmul(a1, 9) ^ Utils._gmul(a2, 14) ^ Utils._gmul(a3, 11)
            state[i + 3] = Utils._gmul(a0, 11) ^ Utils._gmul(a1, 13) ^ Utils._gmul(a2, 9) ^ Utils._gmul(a3, 14)

    @staticmethod
    def copy_file(src: str, dst: str, overwrite: bool = True) -> bool:
        try:
            if not os.path.exists(src):
                print(f"[ERROR] 源文件不存在: {src}")
                return False

            parent_dir = os.path.dirname(dst)
            if parent_dir:
                os.makedirs(parent_dir, exist_ok=True)

            if overwrite or not os.path.exists(dst):
                shutil.copy2(src, dst)
                return True
            return False
        except Exception as e:
            print(f"[ERROR] 复制文件失败: {str(e)}")
            return False

    @staticmethod
    def copy_dir(src: str, dst: str, overwrite: bool = True) -> bool:
        try:
            if not os.path.exists(src):
                print(f"[ERROR] 源目录不存在: {src}")
                return False

            if overwrite and os.path.exists(dst):
                shutil.rmtree(dst)

            shutil.copytree(src, dst)
            return True
        except Exception as e:
            print(f"[ERROR] 复制目录失败: {str(e)}")
            return False

    @staticmethod
    def remove_path(path: str) -> bool:
        try:
            if not path or path in ('.', './'):
                print(f"[ERROR] 拒绝删除当前目录: {path}")
                return False
            resolved = os.path.abspath(path)
            cwd = os.path.abspath(os.getcwd())
            if resolved == cwd:
                print(f"[ERROR] 拒绝删除当前工作目录: {path}")
                return False
            if os.path.exists(path):
                if os.path.isfile(path):
                    os.remove(path)
                else:
                    # 保护项目根目录：不删除包含 main.py 的目录
                    script_dir = os.path.dirname(os.path.abspath(__file__))
                    if resolved == script_dir:
                        print(f"[ERROR] 拒绝删除项目根目录: {path}")
                        return False
                    shutil.rmtree(path)
            return True
        except Exception as e:
            print(f"[ERROR] 删除失败 {path}: {str(e)}")
            return False

    @staticmethod
    def make_dir(dirpath: str) -> bool:
        try:
            os.makedirs(dirpath, exist_ok=True)
            return True
        except Exception as e:
            print(f"[ERROR] 创建目录失败 {dirpath}: {str(e)}")
            return False

    @staticmethod
    def find_files(directory: str, pattern: str = "*.dex") -> List[str]:
        return [str(p) for p in Path(directory).rglob(pattern)]

    @staticmethod
    def strip_private_resources(res_dir: str) -> bool:
        """清除 XML 资源文件中对 @android:color/* 等私有 framework 资源的引用，避免 apktool 回编译报错。"""
        import re

        PUBLIC_ANDROID_COLORS = {
            'black',
            'transparent',
            'white',
        }

        def replace_android_color(match: re.Match) -> str:
            color_name = match.group(1)
            if color_name in PUBLIC_ANDROID_COLORS:
                return match.group(0)
            return '#FF000000'

        PRIVATE_PATTERNS = [
            (re.compile(r'@android:color/([A-Za-z0-9_]+)'), replace_android_color),
            (re.compile(r'@android:drawable/[A-Za-z0-9_]+'), '@null'),
        ]
        try:
            if not os.path.isdir(res_dir):
                return True
            for filepath in Path(res_dir).rglob('*.xml'):
                with open(filepath, 'r', encoding='utf-8', errors='replace') as f:
                    content = f.read()
                modified = content
                for pattern, replacement in PRIVATE_PATTERNS:
                    if pattern.search(modified):
                        modified = pattern.sub(replacement, modified)
                if modified != content:
                    with open(filepath, 'w', encoding='utf-8') as f:
                        f.write(modified)
                    relpath = os.path.relpath(filepath, res_dir)
                    print(f"[*] 已清洗私有资源: {relpath}")
            return True
        except Exception as e:
            print(f"[WARN] 清洗私有资源失败: {e}")
            return False


PROXY_APP_NAME = "com.example.protect.StubApplication"
META_KEY = "APPLICATION_CLASS_NAME"


def first_existing(candidates):
    for path in candidates:
        if path and os.path.exists(path):
            return path
    return candidates[0]


class ManifestEditor:

    def __init__(self, xml_path: str):
        self.xml_path = xml_path
        self.ns = {'android': 'http://schemas.android.com/apk/res/android'}
        ET.register_namespace('android', self.ns['android'])

    def _find_app(self, root: ET.Element) -> Optional[ET.Element]:
        for child in root:
            if child.tag == 'application':
                return child
        return None

    def _get(self, elem: ET.Element, attr: str) -> str:
        return elem.get(f'{{{self.ns["android"]}}}{attr}', '')

    def _set(self, elem: ET.Element, attr: str, value: str):
        elem.set(f'{{{self.ns["android"]}}}{attr}', value)

    def modify(self, proxy_app_name: str = None, meta_key: str = None) -> bool:
        proxy_app_name = proxy_app_name or PROXY_APP_NAME
        meta_key = meta_key or META_KEY
        try:
            tree = ET.parse(self.xml_path)
            root = tree.getroot()
            app_node = self._find_app(root)
            if app_node is None:
                print("[ERROR] 未找到application节点")
                return False

            old_app_name = self._get(app_node, 'name')
            if not old_app_name:
                old_app_name = 'android.app.Application'
                print(f"[WARN] 未找到android:name，使用默认值: {old_app_name}")

            print(f"[*] 原始Application: {old_app_name}")
            self._set(app_node, 'name', proxy_app_name)
            print(f"[*] 修改为壳Application: {proxy_app_name}")

            if old_app_name:
                for child in app_node:
                    if child.tag == 'meta-data' and self._get(child, 'name') == meta_key:
                        self._set(child, 'value', old_app_name)
                        print(f"[*] 更新已有meta-data: {meta_key}={old_app_name}")
                        break
                else:
                    meta = ET.Element('meta-data')
                    self._set(meta, 'name', meta_key)
                    self._set(meta, 'value', old_app_name)
                    app_node.insert(0, meta)
                    print(f"[*] 添加meta-data: {meta_key}={old_app_name}")

            tree.write(self.xml_path, encoding='utf-8', xml_declaration=True)
            print("[+] AndroidManifest.xml 修改完成")
            return True
        except ET.ParseError as e:
            print(f"[ERROR] XML解析错误: {e}")
            return False
        except Exception as e:
            print(f"[ERROR] 修改AndroidManifest.xml失败: {e}")
            return False

    @staticmethod
    def add_debuggable(xml_path: str, enable: bool = True) -> bool:
        try:
            tree = ET.parse(xml_path)
            root = tree.getroot()
            app_node = None
            for child in root:
                if child.tag == 'application':
                    app_node = child
                    break
            if app_node is None:
                return False
            ns = 'http://schemas.android.com/apk/res/android'
            app_node.set(f'{{{ns}}}debuggable', str(enable).lower())
            tree.write(xml_path, encoding='utf-8', xml_declaration=True)
            return True
        except Exception as e:
            print(f"[ERROR] 添加debuggable失败: {e}")
            return False


class APKSigner:

    def __init__(self,
                 keystore_path: str = None,
                 keystore_password: str = "123456",
                 key_alias: str = "mykey",
                 key_password: str = "123456"):
        self.keystore_path = keystore_path
        self.keystore_password = keystore_password
        self.key_alias = key_alias
        self.key_password = key_password

    def generate_keystore(self, keystore_path: str, validity: int = 10000) -> bool:
        cmd = [
            "keytool", "-genkeypair", "-v",
            "-keystore", keystore_path,
            "-keyalg", "RSA",
            "-keysize", "2048",
            "-validity", str(validity),
            "-alias", self.key_alias,
            "-storepass", self.keystore_password,
            "-keypass", self.key_password,
            "-dname", "CN=Android, OU=Android, O=Android, L=Android, ST=Android, C=CN",
        ]
        return Utils.run_command(cmd)[0]

    def sign(self, apk_path: str, output_path: str = None,
             uber_jar: str = "uber-apk-signer.jar") -> bool:
        if not os.path.exists(uber_jar):
            print(f"[ERROR] uber-apk-signer 不存在: {uber_jar}")
            return False
        if output_path is None:
            output_path = apk_path

        target_dir = os.path.dirname(output_path) or os.getcwd()
        os.makedirs(target_dir, exist_ok=True)

        with tempfile.TemporaryDirectory(prefix="apk_sign_") as tmp_dir:
            staged = os.path.join(tmp_dir, os.path.basename(apk_path))
            signed_dir = os.path.join(tmp_dir, "signed")
            os.makedirs(signed_dir, exist_ok=True)
            if not Utils.copy_file(apk_path, staged):
                return False

            cmd = ["java", "-jar", uber_jar, "-a", staged, "-o", signed_dir]
            if self.keystore_path and os.path.exists(self.keystore_path):
                cmd.extend([
                    "--ks", self.keystore_path,
                    "--ksAlias", self.key_alias,
                    "--ksPass", self.keystore_password,
                    "--ksKeyPass", self.key_password,
                ])

            success, _ = Utils.run_command(cmd)
            if not success:
                return False

            signed_apks = sorted(Path(signed_dir).glob("*.apk"))
            if not signed_apks:
                print(f"[ERROR] 未找到签名输出: {signed_dir}")
                return False
            if len(signed_apks) > 1:
                print(f"[WARN] 多个签名输出，使用第一个: {signed_apks[0]}")

            if os.path.exists(output_path):
                Utils.remove_path(output_path)
            shutil.move(str(signed_apks[0]), output_path)
        return True

    def verify(self, apk_path: str, uber_jar: str = "uber-apk-signer.jar") -> bool:
        if not os.path.exists(uber_jar):
            print(f"[ERROR] uber-apk-signer 不存在: {uber_jar}")
            return False
        cmd = ["java", "-jar", uber_jar, "-a", apk_path, "-y"]
        success, output = Utils.run_command(cmd)
        if success:
            print("[+] APK 签名验证通过")
        else:
            print(f"[-] APK 签名验证失败: {output}")
        return success


class APKProtector:
    def __init__(self, config: dict):
        self.config = {
            'apktool_jar': first_existing(['apktool.jar', './apktool_2.12.1.jar']),
            'signer_jar': first_existing(['apksigner.jar', './uber-apk-signer-1.3.0.jar']),
            'shell_dex': 'shell_files/classes.dex',
            'shell_libs': 'shell_files/libs',
            'temp_dir': 'apkDecompile',
            'keystore_path': 'my-release-key.jks',
            'keystore_password': '123456',
            'key_alias': 'my-key-alias',
            'key_password': '123456',
            'proxy_app_name': PROXY_APP_NAME,
            'meta_key': META_KEY,
            'sign_apk': True,
            **config
        }

        self.utils = Utils()
        self.signer = APKSigner(
            keystore_path=self.config['keystore_path'],
            keystore_password=self.config['keystore_password'],
            key_alias=self.config['key_alias'],
            key_password=self.config['key_password']
        )

    def check_environment(self) -> bool:
        print("[*] 检查环境依赖...")
        if not os.path.exists(self.config['apktool_jar']):
            print(f"[ERROR] apktool工具不存在: {self.config['apktool_jar']}")
            return False
        if not os.path.exists(self.config['shell_dex']):
            print(f"[ERROR] 壳代码不存在: {self.config['shell_dex']}")
            return False
        if self.config.get('sign_apk', True) and not os.path.exists(self.config['signer_jar']):
            print(f"[ERROR] 签名工具不存在: {self.config['signer_jar']}")
            return False
        success, _ = Utils.run_command("java -version", silent=True)
        if not success:
            print("[ERROR] Java环境不存在，请安装JDK")
            return False
        print("[+] 环境检查通过")
        return True

    def protect(self, input_apk: str, output_apk: str = None) -> bool:
        if not os.path.exists(input_apk):
            print(f"[ERROR] 输入APK不存在: {input_apk}")
            return False

        if output_apk is None:
            base_name = os.path.splitext(input_apk)[0]
            output_apk = f"{base_name}_protected.apk"

        # 安全检查：output_apk 不能是目录
        if os.path.isdir(output_apk) or output_apk.endswith(os.sep) or output_apk in ('.', './'):
            print(f"[ERROR] 输出路径不能是目录: {output_apk}")
            print("[提示] 请使用文件路径，例如: -o app_protected.apk")
            return False

        temp_dir = self.config['temp_dir']
        print(f"\n{'='*60}")
        print(f"开始加壳: {input_apk}")
        print(f"输出路径: {output_apk}")
        print(f"{'='*60}\n")

        print("[Step 1/7] 清理临时目录...")
        Utils.remove_path(temp_dir)
        Utils.remove_path(output_apk)

        print("[Step 2/7] 反编译APK...")
        cmd = ["java", "-jar", self.config["apktool_jar"], "d", "-s", input_apk, "-o", temp_dir, "-f"]
        success, _ = Utils.run_command(cmd)
        if not success:
            print("[ERROR] 反编译失败")
            return False
        print("[+] 反编译完成")

        print("[Step 3/7] 加密原始dex...")
        dex_files = sorted(Utils.find_files(temp_dir, "classes*.dex"))
        if not dex_files:
            print(f"[ERROR] 未找到dex文件: {temp_dir}")
            return False

        assets_dir = os.path.join(temp_dir, 'assets')
        Utils.make_dir(assets_dir)
        for dex_path in dex_files:
            dex_data = Utils.read_file(dex_path)
            if dex_data is None:
                return False
            encrypted_data = Utils.encrypt(dex_data)
            enc_dex = os.path.join(assets_dir, os.path.basename(dex_path))
            if not Utils.write_file(enc_dex, encrypted_data):
                return False
            Utils.remove_path(dex_path)
            print(f"[+] 加密并移除: {dex_path} -> {enc_dex}")
        src_dex = os.path.join(temp_dir, 'classes.dex')

        print("[Step 4/7] 植入壳代码...")
        if not Utils.copy_file(self.config['shell_dex'], src_dex):
            return False
        print(f"[+] 壳代码植入完成: {src_dex}")

        if os.path.exists(self.config['shell_libs']):
            lib_dir = os.path.join(temp_dir, 'lib')
            Utils.copy_dir(self.config['shell_libs'], lib_dir)
            print(f"[+] 复制SO库: {self.config['shell_libs']}")

        print("[Step 5/7] 修改AndroidManifest.xml...")
        manifest_path = os.path.join(temp_dir, 'AndroidManifest.xml')
        editor = ManifestEditor(manifest_path)
        if not editor.modify(
            proxy_app_name=self.config['proxy_app_name'],
            meta_key=self.config['meta_key'],
        ):
            return False

        if self.config.get('debug', False):
            if ManifestEditor.add_debuggable(manifest_path, True):
                print("[+] 已启用 debuggable")

        res_dir = os.path.join(temp_dir, 'res')
        if os.path.isdir(res_dir):
            Utils.strip_private_resources(res_dir)

        print("[Step 6/7] 回编译APK...")
        cmd = ["java", "-jar", self.config["apktool_jar"], "b", temp_dir, "-o", output_apk]
        success, _ = Utils.run_command(cmd)
        if not success:
            print("[ERROR] 回编译失败")
            return False
        print(f"[+] 回编译完成: {output_apk}")

        print("[Step 7/7] 签名APK...")
        if not self.config.get('sign_apk', True):
            print("[*] 已跳过签名")
        else:
            if not os.path.exists(self.config['keystore_path']):
                print("[*] keystore不存在，自动生成...")
                if not self.signer.generate_keystore(self.config['keystore_path']):
                    print("[WARN] keystore生成失败，跳过签名")
                    print(f"[+] 加壳完成（未签名）: {output_apk}")
                    return True

            signed_apk = output_apk.replace('.apk', '_signed.apk')
            success = self.signer.sign(output_apk, signed_apk, self.config['signer_jar'])
            if success:
                print(f"[+] 签名完成: {signed_apk}")
                if self.config.get('verify', True):
                    self.signer.verify(signed_apk, self.config['signer_jar'])
                output_apk = signed_apk
            else:
                print("[WARN] 签名失败，请手动签名")

        if self.config.get('clean_temp', True):
            print("[*] 清理临时文件...")
            Utils.remove_path(temp_dir)

        print(f"\n{'='*60}")
        print(f"[+] 加壳完成! 输出文件: {output_apk}")
        print(f"{'='*60}\n")
        return True


def main():
    parser = argparse.ArgumentParser(description='Android APK加壳工具')
    parser.add_argument('-i', '--input', help='输入APK路径')
    parser.add_argument('-o', '--output', help='输出APK路径')
    parser.add_argument('--keystore', help='keystore路径')
    parser.add_argument('--keypass', help='keystore密码')
    parser.add_argument('--alias', help='密钥别名')
    parser.add_argument('--shell-dex', help='壳dex路径')
    parser.add_argument('--shell-libs', help='壳SO库目录')
    parser.add_argument('--meta-key', help='保存原始Application名的meta-data key')
    parser.add_argument('--no-sign', action='store_true', help='跳过签名')
    parser.add_argument('--debug', action='store_true', help='开启调试模式')

    args = parser.parse_args()

    config = {}
    config_path = "config.json"
    if os.path.exists(config_path):
        try:
            with open(config_path, 'r', encoding='utf-8') as f:
                config = json.load(f)
        except (json.JSONDecodeError, IOError) as e:
            print(f"[WARN] 加载配置文件失败 {config_path}: {e}")
    else:
        print(f"[WARN] 配置文件不存在: {config_path}")

    overrides = {
        'keystore_path': args.keystore,
        'keystore_password': args.keypass,
        'key_alias': args.alias,
        'key_password': args.keypass,
        'shell_dex': args.shell_dex,
        'shell_libs': args.shell_libs,
        'meta_key': args.meta_key,
    }
    for k, v in overrides.items():
        if v is not None:
            config[k] = v

    if not args.input:
        parser.print_help()
        print("\n[ERROR] 请提供输入APK路径")
        sys.exit(1)

    protector = APKProtector(config)
    if not protector.check_environment():
        sys.exit(1)

    success = protector.protect(args.input, args.output)
    sys.exit(0 if success else 1)


if __name__ == '__main__':
    main()
