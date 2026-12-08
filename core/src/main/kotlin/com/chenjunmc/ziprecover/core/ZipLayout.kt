package com.chenjunmc.ziprecover.core

import java.io.File
import java.io.IOException
import java.io.RandomAccessFile

/** ZIP 结构解析失败。 */
class ZipFormatException(message: String) : IOException(message)

/** 是否为 WinZip AES 系列加密。 */
val EncryptionKind.isAes: Boolean
    get() = this == EncryptionKind.AES_128 || this == EncryptionKind.AES_192 ||
        this == EncryptionKind.AES_256

/** AES 密钥长度(字节);非 AES 返回 0。 */
val EncryptionKind.aesKeyLen: Int
    get() = when (this) {
        EncryptionKind.AES_128 -> 16
        EncryptionKind.AES_192 -> 24
        EncryptionKind.AES_256 -> 32
        else -> 0
    }

/** AES 的 salt 长度(字节)。 */
val EncryptionKind.aesSaltLen: Int
    get() = when (this) {
        EncryptionKind.AES_128 -> 8
        EncryptionKind.AES_192 -> 12
        EncryptionKind.AES_256 -> 16
        else -> 0
    }

/**
 * 单个 ZIP 条目的结构信息,从中央目录解析一次后在热路径上反复使用。
 *
 * 旧实现每试一个密码都要交给 zip4j 重新定位、重新构造解密流,单次开销
 * 数百微秒且伴随大量临时对象;这里把结构信息一次算好,配合
 * [FastChecker] 的零分配热路径,吞吐量提升一个数量级。
 */
data class ZipEntryLayout(
    val name: String,
    /** 中央目录里声明的压缩方法:0=store 8=deflate 99=AES(真实方法见 [actualMethod]) */
    val method: Int,
    /** AES 条目内部真实的压缩方法;非 AES 时等于 [method] */
    val actualMethod: Int,
    val flags: Int,
    /** 中央目录记录的明文 CRC32(0..0xFFFFFFFF) */
    val crc32: Long,
    /** 压缩后长度;加密条目含 salt/验证码/12 字节头等所有附加数据 */
    val compressedSize: Long,
    val uncompressedSize: Long,
    val localHeaderOffset: Long,
    val encryption: EncryptionKind,
    /** 1=AES-128 2=AES-192 3=AES-256 0=非 AES */
    val aesStrength: Int,
    val dosTime: Int,
) {
    val isDirectory: Boolean get() = name.endsWith('/') || name.endsWith('\\')
    val isEncrypted: Boolean get() = encryption != EncryptionKind.NONE

    /** bit 3:CRC 与长度写在其后的数据描述符里,ZipCrypto 校验字节改用时间戳 */
    val hasDataDescriptor: Boolean get() = (flags and 0x0008) != 0

    /** 加密附加数据的长度:ZipCrypto 12 字节头,AES 为 salt+2 字节验证码(+尾部 10 字节 HMAC) */
    val encPrefixLen: Int
        get() = when {
            encryption.isAes -> encryption.aesSaltLen + 2
            encryption == EncryptionKind.ZIP_CRYPTO -> 12
            else -> 0
        }

    /** AES 尾部 10 字节认证码 */
    val encTailLen: Int get() = if (encryption.isAes) 10 else 0

    /** 纯密文长度(不含加密头/验证码/HMAC) */
    val cipherLen: Long get() = (compressedSize - encPrefixLen - encTailLen).coerceAtLeast(0)

    /** 本地文件头结束、密文开始处的绝对偏移,由 [ZipLayoutReader.resolveDataOffset] 填充 */
    internal var rawDataOffset: Long = -1
}

/**
 * 直接解析 ZIP 中央目录,不依赖 zip4j。
 *
 * 只读结构不读数据,整个压缩包最多扫描一遍尾部 64KB + 中央目录本身。
 */
object ZipLayoutReader {

    private const val SIG_LOCAL = 0x04034b50L
    private const val SIG_CD = 0x02014b50L
    private const val SIG_EOCD = 0x06054b50L
    private const val SIG_EOCD64 = 0x06064b50L
    private const val SIG_EOCD64_LOCATOR = 0x07064b50L

    /** 读取全部条目结构。损坏时抛 [ZipFormatException]。 */
    fun readEntries(file: File): List<ZipEntryLayout> {
        RandomAccessFile(file, "r").use { raf ->
            val fileLen = raf.length()
            if (fileLen < 22) throw ZipFormatException("文件太小,不是有效的 ZIP")
            val cdOffset: Long
            val cdSize: Long
            run {
                val pair = locateCentralDirectory(raf, fileLen)
                cdOffset = pair[0]
                cdSize = pair[1]
            }
            if (cdSize <= 0 || cdOffset < 0 || cdOffset + cdSize > fileLen) {
                throw ZipFormatException("中央目录位置非法(文件可能被截断)")
            }
            if (cdSize > MAX_CD_BYTES) throw ZipFormatException("中央目录过大")
            val cd = ByteArray(cdSize.toInt())
            raf.seek(cdOffset)
            raf.readFully(cd)

            val out = ArrayList<ZipEntryLayout>()
            var p = 0
            while (p + 46 <= cd.size) {
                if (u32(cd, p) != SIG_CD) break
                val flags = u16(cd, p + 8)
                val method = u16(cd, p + 10)
                val dosTime = u16(cd, p + 12)
                val crc = u32(cd, p + 16)
                val compSize = u32(cd, p + 20)
                val uncompSize = u32(cd, p + 24)
                val nameLen = u16(cd, p + 28)
                val extraLen = u16(cd, p + 30)
                val commentLen = u16(cd, p + 32)
                var localOff = u32(cd, p + 42)

                val nameEnd = p + 46 + nameLen
                if (nameEnd > cd.size) break
                val name = String(cd, p + 46, nameLen, Charsets.UTF_8)

                // 扫描 extra 字段:0x9901 = WinZip AES,0x0001 = ZIP64
                var aesStrength = 0
                var actualMethod = method
                var e = nameEnd
                val extraEnd = minOf(nameEnd + extraLen, cd.size)
                while (e + 4 <= extraEnd) {
                    val id = u16(cd, e)
                    val sz = u16(cd, e + 2)
                    if (id == 0x9901 && sz >= 7 && e + 11 <= cd.size) {
                        aesStrength = cd[e + 8].toInt() and 0xFF
                        actualMethod = u16(cd, e + 9)
                    } else if (id == 0x0001) {
                        // ZIP64:按需依次覆盖 uncompressed/compressed/offset
                        var q = e + 4
                        val qEnd = minOf(e + 4 + sz, cd.size)
                        if (uncompSize == 0xFFFFFFFFL && q + 8 <= qEnd) {
                            // 仅用于体积判断,这里不做完整 ZIP64 重写
                            q += 8
                        }
                        if (compSize == 0xFFFFFFFFL && q + 8 <= qEnd) {
                            q += 8
                        }
                        if (localOff == 0xFFFFFFFFL && q + 8 <= qEnd) {
                            localOff = u64(cd, q)
                        }
                    }
                    e += 4 + sz
                }

                val kind = when {
                    method == 99 -> when (aesStrength) {
                        1 -> EncryptionKind.AES_128
                        2 -> EncryptionKind.AES_192
                        3 -> EncryptionKind.AES_256
                        else -> EncryptionKind.AES_256
                    }
                    (flags and 0x0001) == 0 -> EncryptionKind.NONE
                    method == 99 -> EncryptionKind.AES_256
                    else -> EncryptionKind.ZIP_CRYPTO
                }

                // ZIP64 的 0xFFFFFFFF 占位无法直接使用,标记为未知大小以免误选
                val comp = if (compSize == 0xFFFFFFFFL) Long.MAX_VALUE / 4 else compSize

                out.add(
                    ZipEntryLayout(
                        name = name,
                        method = method,
                        actualMethod = actualMethod,
                        flags = flags,
                        crc32 = crc,
                        compressedSize = comp,
                        uncompressedSize = uncompSize,
                        localHeaderOffset = localOff,
                        encryption = kind,
                        aesStrength = aesStrength,
                        dosTime = dosTime,
                    ),
                )
                p += 46 + nameLen + extraLen + commentLen
            }
            if (out.isEmpty()) throw ZipFormatException("压缩包内没有可用条目")
            return out
        }
    }

    /**
     * 定位条目密文的绝对偏移:读本地文件头拿到文件名/扩展域长度,
     * 跳过 30 字节固定头 + 文件名 + 扩展域,即为加密附加数据起点。
     */
    fun resolveDataOffset(file: File, entry: ZipEntryLayout) {
        if (entry.rawDataOffset >= 0) return
        RandomAccessFile(file, "r").use { raf ->
            if (entry.localHeaderOffset < 0 || entry.localHeaderOffset + 30 > raf.length()) {
                throw ZipFormatException("本地文件头偏移越界:${entry.name}")
            }
            raf.seek(entry.localHeaderOffset)
            val hdr = ByteArray(30)
            raf.readFully(hdr)
            if (u32(hdr, 0) != SIG_LOCAL) throw ZipFormatException("本地文件头损坏:${entry.name}")
            val nameLen = u16(hdr, 26)
            val extraLen = u16(hdr, 28)
            entry.rawDataOffset = entry.localHeaderOffset + 30 + nameLen + extraLen
        }
    }

    /** 在文件尾部找 EOCD,必要时跟随 ZIP64 定位器。返回 [中央目录偏移, 长度]。 */
    private fun locateCentralDirectory(raf: RandomAccessFile, fileLen: Long): LongArray {
        val tailLen = minOf(fileLen, 66L * 1024L).toInt()
        val tail = ByteArray(tailLen)
        raf.seek(fileLen - tailLen)
        raf.readFully(tail)
        for (i in tailLen - 22 downTo 0) {
            if (u32(tail, i) != SIG_EOCD) continue
            var cdSize = u32(tail, i + 12)
            var cdOffset = u32(tail, i + 16)
            val total = u16(tail, i + 10)
            if (cdOffset == 0xFFFFFFFFL || cdSize == 0xFFFFFFFFL || total == 0xFFFF) {
                val locOff = i - 20
                if (locOff >= 0 && u32(tail, locOff) == SIG_EOCD64_LOCATOR) {
                    val z64Off = u64(tail, locOff + 8)
                    if (z64Off > 0 && z64Off + 56 <= fileLen) {
                        val rec = ByteArray(56)
                        raf.seek(z64Off)
                        raf.readFully(rec)
                        if (u32(rec, 0) == SIG_EOCD64) {
                            cdSize = u64(rec, 40)
                            cdOffset = u64(rec, 48)
                        }
                    }
                }
            }
            return longArrayOf(cdOffset, cdSize)
        }
        throw ZipFormatException("找不到 ZIP 结尾记录(不是有效的 ZIP,或文件被截断)")
    }

    private const val MAX_CD_BYTES = 64L * 1024L * 1024L

    private fun u16(b: ByteArray, o: Int): Int =
        (b[o].toInt() and 0xFF) or ((b[o + 1].toInt() and 0xFF) shl 8)

    private fun u32(b: ByteArray, o: Int): Long =
        ((b[o].toInt() and 0xFF).toLong()) or
            ((b[o + 1].toInt() and 0xFF).toLong() shl 8) or
            ((b[o + 2].toInt() and 0xFF).toLong() shl 16) or
            ((b[o + 3].toInt() and 0xFF).toLong() shl 24)

    private fun u64(b: ByteArray, o: Int): Long {
        var v = 0L
        for (k in 7 downTo 0) v = (v shl 8) or (b[o + k].toLong() and 0xFF)
        return v
    }
}
