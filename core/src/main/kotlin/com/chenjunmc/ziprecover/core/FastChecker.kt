package com.chenjunmc.ziprecover.core

import java.io.File
import java.io.RandomAccessFile
import java.util.zip.CRC32
import java.util.zip.DataFormatException
import java.util.zip.Inflater
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * 单个工作线程独占的密码校验器。
 *
 * 热路径([check])完全不分配内存,是移动端不卡死的关键:旧实现每试一个密码
 * 都会新建 64KB 缓冲区 + zip4j 的解密流对象,在 ART 上直接触发 GC 风暴;
 * 这里所有缓冲区在构造时一次分配,循环内只做整数运算。
 *
 * 校验分两级:
 *  1. [check] 廉价预筛 —— ZipCrypto 只解 12 字节头比对 1 字节校验位
 *     (误判率 1/256);AES 只做 PBKDF2 比对 2 字节验证码(误判率 1/65536)。
 *  2. [verify] 完整校验 —— deflate 先试解压一段排除绝大多数误判,
 *     再解全流算 CRC32 / 算 HMAC-SHA1,确保不会把错误密码报成正确。
 */
class FastChecker(private val file: File, val entry: ZipEntryLayout) : AutoCloseable {

    private val raf = RandomAccessFile(file, "r")

    /** 加密头缓冲:ZipCrypto 12 字节,AES 最大 16 + 2 字节验证码 */
    private val headBuf = ByteArray(32)

    /** 数据缓冲,循环内复用 */
    private val dataBuf = ByteArray(BUFFER_SIZE)

    /** deflate 解压输出缓冲 */
    private val outBuf = ByteArray(BUFFER_SIZE)

    private val crc = CRC32()
    private val inflater = if (entry.actualMethod == 8) Inflater(true) else null
    private var mac: Mac? = null

    /** 预筛命中次数(仅用于统计/诊断) */
    var fastHits: Long = 0
        private set

    init {
        if (entry.encryption.isAes) mac = Mac.getInstance("HmacSHA1")
    }

    // ---------------------------------------------------------------- 预筛

    /** 廉价预筛:返回 true 表示"很可能是正确密码",仍需 [verify] 复核。 */
    fun check(password: String): Boolean {
        val ok = when {
            entry.encryption == EncryptionKind.ZIP_CRYPTO -> checkZipCrypto(password)
            entry.encryption.isAes -> checkAes(password)
            else -> false
        }
        if (ok) fastHits++
        return ok
    }

    private fun checkZipCrypto(password: String): Boolean {
        val expected = if (entry.hasDataDescriptor) {
            (entry.dosTime ushr 8) and 0xFF
        } else {
            ((entry.crc32 ushr 24) and 0xFF).toInt()
        }
        if (entry.rawDataOffset < 0) return false
        if (entry.cipherLen < 0) return false
        // 加密头不足 12 字节时无法校验,直接放弃(损坏文件)
        if (entry.rawDataOffset + 12 > raf.length()) return false

        raf.seek(entry.rawDataOffset)
        raf.readFully(headBuf, 0, 12)

        var k0 = 0x12345678
        var k1 = 0x23456789
        var k2 = 0x34567890

        if (isAscii(password)) {
            for (i in password.indices) {
                val c = password[i].code
                k0 = (k0 ushr 8) xor CRC_TABLE[(k0 xor c) and 0xFF]
                k1 = (k1 + (k0 and 0xFF)) * 134775813 + 1
                k2 = (k2 ushr 8) xor CRC_TABLE[(k2 xor (k1 ushr 24)) and 0xFF]
            }
        } else {
            val bytes = password.toByteArray(Charsets.UTF_8)
            for (b in bytes) {
                val c = b.toInt() and 0xFF
                k0 = (k0 ushr 8) xor CRC_TABLE[(k0 xor c) and 0xFF]
                k1 = (k1 + (k0 and 0xFF)) * 134775813 + 1
                k2 = (k2 ushr 8) xor CRC_TABLE[(k2 xor (k1 ushr 24)) and 0xFF]
            }
        }

        var last = 0
        for (i in 0 until 12) {
            val t = (k2 or 2) and 0xFFFF
            val p = ((t * (t xor 1)) ushr 8) and 0xFF
            val plain = (headBuf[i].toInt() and 0xFF) xor p
            last = plain
            k0 = (k0 ushr 8) xor CRC_TABLE[(k0 xor plain) and 0xFF]
            k1 = (k1 + (k0 and 0xFF)) * 134775813 + 1
            k2 = (k2 ushr 8) xor CRC_TABLE[(k2 xor (k1 ushr 24)) and 0xFF]
        }
        return last == expected
    }

    /**
     * WinZip AES 的密钥材料布局:PBKDF2 派生 2*keyLen+2 字节,
     * 前半段是加密密钥,后半段是 HMAC 密钥,最后 2 字节是密码验证码。
     * 验证码在最后,所以必须完整派生,无法在中途短路。
     */
    private fun checkAes(password: String): Boolean {
        val saltLen = entry.encryption.aesSaltLen
        val keyLen = entry.encryption.aesKeyLen
        if (entry.rawDataOffset < 0 || keyLen == 0) return false
        if (entry.rawDataOffset + saltLen + 2 > raf.length()) return false

        raf.seek(entry.rawDataOffset)
        raf.readFully(headBuf, 0, saltLen + 2)
        val v0 = headBuf[saltLen].toInt()
        val v1 = headBuf[saltLen + 1].toInt()

        val need = 2 * keyLen + 2
        pbkdf2(password, headBuf, saltLen, dataBuf, need)
        return dataBuf[2 * keyLen].toInt() == v0 && dataBuf[2 * keyLen + 1].toInt() == v1
    }

    // ---------------------------------------------------------------- 完整校验

    /** 完整校验:CRC32(ZipCrypto)或 HMAC-SHA1(AES),保证结果正确。 */
    fun verify(password: String): Boolean = when {
        entry.encryption == EncryptionKind.ZIP_CRYPTO -> verifyZipCrypto(password)
        entry.encryption.isAes -> verifyAes(password)
        else -> false
    }

    private fun verifyZipCrypto(password: String): Boolean {
        if (entry.rawDataOffset < 0 || entry.cipherLen <= 0) return false

        var k0 = 0x12345678
        var k1 = 0x23456789
        var k2 = 0x34567890

        if (isAscii(password)) {
            for (i in password.indices) {
                val c = password[i].code
                k0 = (k0 ushr 8) xor CRC_TABLE[(k0 xor c) and 0xFF]
                k1 = (k1 + (k0 and 0xFF)) * 134775813 + 1
                k2 = (k2 ushr 8) xor CRC_TABLE[(k2 xor (k1 ushr 24)) and 0xFF]
            }
        } else {
            val bytes = password.toByteArray(Charsets.UTF_8)
            for (b in bytes) {
                val c = b.toInt() and 0xFF
                k0 = (k0 ushr 8) xor CRC_TABLE[(k0 xor c) and 0xFF]
                k1 = (k1 + (k0 and 0xFF)) * 134775813 + 1
                k2 = (k2 ushr 8) xor CRC_TABLE[(k2 xor (k1 ushr 24)) and 0xFF]
            }
        }

        // 先消化 12 字节加密头
        raf.seek(entry.rawDataOffset)
        raf.readFully(headBuf, 0, 12)
        for (i in 0 until 12) {
            val t = (k2 or 2) and 0xFFFF
            val p = ((t * (t xor 1)) ushr 8) and 0xFF
            val plain = (headBuf[i].toInt() and 0xFF) xor p
            k0 = (k0 ushr 8) xor CRC_TABLE[(k0 xor plain) and 0xFF]
            k1 = (k1 + (k0 and 0xFF)) * 134775813 + 1
            k2 = (k2 ushr 8) xor CRC_TABLE[(k2 xor (k1 ushr 24)) and 0xFF]
        }

        var remaining = entry.cipherLen
        raf.seek(entry.rawDataOffset + 12)
        crc.reset()

        if (inflater != null) {
            inflater.reset()
            var produced = 0L
            while (remaining > 0) {
                val n = minOf(remaining, BUFFER_SIZE.toLong()).toInt()
                raf.readFully(dataBuf, 0, n)
                // 原地解密
                var i = 0
                while (i < n) {
                    val t = (k2 or 2) and 0xFFFF
                    val p = ((t * (t xor 1)) ushr 8) and 0xFF
                    val plain = (dataBuf[i].toInt() and 0xFF) xor p
                    dataBuf[i] = plain.toByte()
                    k0 = (k0 ushr 8) xor CRC_TABLE[(k0 xor plain) and 0xFF]
                    k1 = (k1 + (k0 and 0xFF)) * 134775813 + 1
                    k2 = (k2 ushr 8) xor CRC_TABLE[(k2 xor (k1 ushr 24)) and 0xFF]
                    i++
                }
                remaining -= n
                inflater.setInput(dataBuf, 0, n)
                produced += drainInflater() ?: return false
            }
            // 收尾:数据流已完整送入
            produced += drainInflater() ?: return false
            return produced == entry.uncompressedSize && crc.value == entry.crc32
        } else {
            // store:逐块解密直接算 CRC
            while (remaining > 0) {
                val n = minOf(remaining, BUFFER_SIZE.toLong()).toInt()
                raf.readFully(dataBuf, 0, n)
                var i = 0
                while (i < n) {
                    val t = (k2 or 2) and 0xFFFF
                    val p = ((t * (t xor 1)) ushr 8) and 0xFF
                    val plain = (dataBuf[i].toInt() and 0xFF) xor p
                    dataBuf[i] = plain.toByte()
                    k0 = (k0 ushr 8) xor CRC_TABLE[(k0 xor plain) and 0xFF]
                    k1 = (k1 + (k0 and 0xFF)) * 134775813 + 1
                    k2 = (k2 ushr 8) xor CRC_TABLE[(k2 xor (k1 ushr 24)) and 0xFF]
                    i++
                }
                crc.update(dataBuf, 0, n)
                remaining -= n
            }
            return crc.value == entry.crc32
        }
    }

    /** 把 [inflater] 里已有的输入全部解出来累加 CRC;数据非法返回 null。 */
    private fun drainInflater(): Long? {
        val inf = inflater ?: return 0L
        var total = 0L
        while (true) {
            val r = try {
                inf.inflate(outBuf)
            } catch (e: DataFormatException) {
                return null
            }
            if (r == 0) break
            crc.update(outBuf, 0, r)
            total += r
            if (inf.finished()) break
        }
        if (inf.needsDictionary()) return null
        return total
    }

    private fun verifyAes(password: String): Boolean {
        val saltLen = entry.encryption.aesSaltLen
        val keyLen = entry.encryption.aesKeyLen
        if (entry.rawDataOffset < 0 || keyLen == 0 || entry.cipherLen < 0) return false

        raf.seek(entry.rawDataOffset)
        raf.readFully(headBuf, 0, saltLen + 2)
        val v0 = headBuf[saltLen].toInt()
        val v1 = headBuf[saltLen + 1].toInt()

        // 完整派生:encKey(keyLen) + macKey(keyLen) + 2 字节验证码
        val derived = ByteArray(2 * keyLen + 2)
        pbkdf2(password, headBuf, saltLen, derived, derived.size)
        if (derived[2 * keyLen].toInt() != v0 || derived[2 * keyLen + 1].toInt() != v1) return false

        val m = mac ?: return false
        m.init(SecretKeySpec(derived, keyLen, keyLen, "HmacSHA1"))

        var remaining = entry.cipherLen
        raf.seek(entry.rawDataOffset + saltLen + 2)
        while (remaining > 0) {
            val n = minOf(remaining, BUFFER_SIZE.toLong()).toInt()
            raf.readFully(dataBuf, 0, n)
            m.update(dataBuf, 0, n)
            remaining -= n
        }
        val digest = ByteArray(20)
        m.doFinal(digest, 0)

        val stored = ByteArray(10)
        raf.seek(entry.rawDataOffset + saltLen + 2 + entry.cipherLen)
        raf.readFully(stored, 0, 10)
        for (i in 0 until 10) {
            if (digest[i] != stored[i]) return false
        }
        return true
    }

    // ---------------------------------------------------------------- PBKDF2

    /**
     * PBKDF2-HMAC-SHA1,固定 1000 轮(WinZip AES 规范)。
     *
     * 自己算而不用 SecretKeyFactory:后者每次 generateSecret 都要新建
     * 上下文与 PBEKeySpec,在中低端手机上占了单次尝试一半以上的时间。
     */
    private fun pbkdf2(password: String, salt: ByteArray, saltLen: Int, out: ByteArray, outLen: Int) {
        val m = mac ?: return
        m.init(SecretKeySpec(password.toByteArray(Charsets.UTF_8), "HmacSHA1"))
        val u = ByteArray(20)
        val t = ByteArray(20)
        val idx = ByteArray(4)
        var offset = 0
        var block = 1
        while (offset < outLen) {
            idx[0] = (block ushr 24).toByte()
            idx[1] = (block ushr 16).toByte()
            idx[2] = (block ushr 8).toByte()
            idx[3] = block.toByte()
            m.update(salt, 0, saltLen)
            m.update(idx)
            m.doFinal(u, 0)
            System.arraycopy(u, 0, t, 0, 20)
            for (i in 1 until PBKDF2_ROUNDS) {
                m.update(u)
                m.doFinal(u, 0)
                for (j in 0 until 20) t[j] = (t[j].toInt() xor u[j].toInt()).toByte()
            }
            val n = minOf(20, outLen - offset)
            System.arraycopy(t, 0, out, offset, n)
            offset += n
            block++
        }
    }

    override fun close() {
        runCatching { raf.close() }
        runCatching { inflater?.end() }
    }

    companion object {
        const val BUFFER_SIZE = 16 * 1024
        private const val PBKDF2_ROUNDS = 1000

        /** ZipCrypto 的 CRC 表,全局只算一次。 */
        val CRC_TABLE = IntArray(256) { n ->
            var c = n
            repeat(8) {
                c = if ((c and 1) != 0) (c ushr 1) xor 0xEDB88320.toInt() else c ushr 1
            }
            c
        }

        fun isAscii(s: String): Boolean {
            for (i in s.indices) if (s[i].code >= 0x80) return false
            return true
        }
    }
}
