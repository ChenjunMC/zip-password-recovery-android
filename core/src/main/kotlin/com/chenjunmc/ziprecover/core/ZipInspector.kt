package com.chenjunmc.ziprecover.core

import java.io.File

/**
 * 读取 ZIP 结构,挑出验证代价最小的加密条目。
 *
 * 选择策略:
 *  1. 优先 deflate 条目 —— 拿到候选密码后可以先用 Inflater 试解一段,
 *     把 ZipCrypto 1/256 的误判再筛掉两个数量级,避免反复解整包。
 *  2. 同等条件下选压缩后体积最小的 —— 完整校验(CRC/HMAC)读的就是这么多字节。
 *  3. 空文件条目没有可校验的数据,必须排除,否则任何密码都会被判为正确。
 */
object ZipInspector {

    fun inspect(file: File): ZipTarget {
        val entries = ZipLayoutReader.readEntries(file)
        val files = entries.filter { !it.isDirectory }
        if (files.isEmpty()) throw ZipFormatException("压缩包内没有文件")

        val encrypted = files.filter { it.isEncrypted }
        if (encrypted.isEmpty()) {
            val first = files.first()
            return ZipTarget(file, first.name, EncryptionKind.NONE, first.uncompressedSize, first)
        }
        // 空的加密条目没有可校验的数据,任何密码都会被误判为正确,必须排除
        val usable = encrypted.filter { it.cipherLen > 0 && it.uncompressedSize > 0 }
        if (usable.isEmpty()) {
            throw ZipFormatException("压缩包内的加密条目都是空文件,无法校验密码")
        }

        val best = usable.minWithOrNull(
            compareBy({ if (it.actualMethod == DEFLATE) 0 else 1 }, { it.compressedSize }),
        ) ?: usable.first()

        ZipLayoutReader.resolveDataOffset(file, best)
        return ZipTarget(file, best.name, best.encryption, best.uncompressedSize, best)
    }

    private const val DEFLATE = 8
}
