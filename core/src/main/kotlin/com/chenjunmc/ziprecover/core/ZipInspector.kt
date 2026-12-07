package com.chenjunmc.ziprecover.core

import net.lingala.zip4j.ZipFile
import net.lingala.zip4j.model.enums.AesKeyStrength
import net.lingala.zip4j.model.enums.EncryptionMethod
import java.io.File

/** 读取 ZIP 结构,挑出最合适的待破解条目(体积最小的加密文件)。 */
object ZipInspector {

    fun inspect(file: File): ZipTarget {
        ZipFile(file).use { zf ->
            require(zf.isValidZipFile) { "不是有效的 ZIP 文件" }
            val headers = zf.fileHeaders
            require(headers.isNotEmpty()) { "压缩包内没有文件" }

            val encrypted = headers.filter { it.isEncrypted && !it.isDirectory }
            if (encrypted.isEmpty()) {
                val first = headers.first()
                return ZipTarget(file, first.fileName, EncryptionKind.NONE, first.uncompressedSize)
            }

            val best = encrypted.minByOrNull { it.uncompressedSize }!!
            val kind = when (best.encryptionMethod) {
                EncryptionMethod.ZIP_STANDARD -> EncryptionKind.ZIP_CRYPTO
                EncryptionMethod.AES -> when (best.aesExtraDataRecord?.aesKeyStrength) {
                    AesKeyStrength.KEY_STRENGTH_128 -> EncryptionKind.AES_128
                    AesKeyStrength.KEY_STRENGTH_192 -> EncryptionKind.AES_192
                    AesKeyStrength.KEY_STRENGTH_256 -> EncryptionKind.AES_256
                    else -> EncryptionKind.AES_256
                }
                EncryptionMethod.ZIP_STANDARD_VARIANT_STRONG -> EncryptionKind.STRONG
                else -> EncryptionKind.UNKNOWN
            }
            return ZipTarget(file, best.fileName, kind, best.uncompressedSize)
        }
    }
}
