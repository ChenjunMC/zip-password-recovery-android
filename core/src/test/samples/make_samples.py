# -*- coding: utf-8 -*-
"""生成测试样本:已知密码的 ZipCrypto / AES 加密 ZIP。

ZipCrypto 样本用系统 zip 命令生成(Python zipfile 不支持写加密 ZIP);
AES 样本用 pyzipper 生成(需 pip install pyzipper)。

用法: python make_samples.py
输出到 ../resources/samples/
"""
import os
import subprocess
import tempfile

import pyzipper

OUT = os.path.join(os.path.dirname(__file__), "..", "resources", "samples")
PAYLOAD = "WorkBuddy Android 版测试样本内容\n" * 20

os.makedirs(OUT, exist_ok=True)


def make_zipcrypto(name: str, password: str) -> None:
    """用系统 zip 命令生成传统 ZipCrypto 加密样本。"""
    path = os.path.abspath(os.path.join(OUT, name))
    with tempfile.TemporaryDirectory() as tmp:
        payload = os.path.join(tmp, "hello.txt")
        with open(payload, "w", encoding="utf-8") as f:
            f.write(PAYLOAD)
        if os.path.exists(path):
            os.remove(path)
        subprocess.run(
            ["zip", "-P", password, "-j", path, payload],
            check=True, capture_output=True,
        )
    print("made", path, "pwd=", password)


def make_zipcrypto_empty(name: str, password: str) -> None:
    """空文件的 ZipCrypto 样本:加密条目无数据可校验,引擎应拒绝而不是误报。"""
    path = os.path.abspath(os.path.join(OUT, name))
    with tempfile.TemporaryDirectory() as tmp:
        payload = os.path.join(tmp, "empty.txt")
        with open(payload, "w", encoding="utf-8"):
            pass
        if os.path.exists(path):
            os.remove(path)
        subprocess.run(
            ["zip", "-P", password, "-j", path, payload],
            check=True, capture_output=True,
        )
    print("made", path)


def make_aes(name: str, password: str, strength: int) -> None:
    path = os.path.abspath(os.path.join(OUT, name))
    with pyzipper.AESZipFile(path, "w", compression=pyzipper.ZIP_DEFLATED,
                             encryption=pyzipper.WZ_AES) as zf:
        zf.setpassword(password.encode())
        zf.setencryption(pyzipper.WZ_AES, nbits=strength)
        zf.writestr("hello.txt", PAYLOAD)
    print("made", path, "pwd=", password)


if __name__ == "__main__":
    make_zipcrypto("sample_zipcrypto.zip", "abc123")
    make_zipcrypto_empty("sample_empty.zip", "abc123")
    make_aes("sample_aes128.zip", "hello1", 128)
    make_aes("sample_aes256.zip", "xk9m2", 256)
