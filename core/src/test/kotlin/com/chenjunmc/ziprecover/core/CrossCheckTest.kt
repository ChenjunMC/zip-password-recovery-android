package com.chenjunmc.ziprecover.core

import net.lingala.zip4j.ZipFile
import java.io.File
import java.io.InputStream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * 自实现校验器与 zip4j 的交叉验证。
 *
 * 自实现部分(ZipCrypto 的 CRC、AES 的 PBKDF2/HMAC)一旦算错,最常见的结果
 * 不是崩溃而是"永远找不到密码"或"把错误密码报成正确",这比崩还难发现。
 * 所以这里用成熟库当参照系,逐条比对结论。
 */
class CrossCheckTest {

    private val samples = File("src/test/resources/samples")

    private fun zip4jAccepts(file: File, password: String): Boolean {
        return try {
            ZipFile(file).use { zf ->
                val fh = zf.fileHeaders.first { !it.isDirectory }
                zf.setPassword(password.toCharArray())
                zf.getInputStream(fh).use { ins: InputStream ->
                    val buf = ByteArray(8192)
                    while (ins.read(buf) != -1) Unit
                }
            }
            true
        } catch (e: Exception) {
            false
        }
    }

    private fun crossCheck(name: String, password: String) {
        val file = File(samples, name)
        val target = ZipInspector.inspect(file)
        val entry = target.layout ?: error("$name 未解析出条目")

        FastChecker(file, entry).use { checker ->
            // 正确密码:预筛必须命中,完整校验必须通过,且与 zip4j 一致
            assertTrue(checker.check(password), "$name 预筛漏掉了正确密码")
            assertTrue(checker.verify(password), "$name 完整校验拒绝了正确密码")
            assertEquals(zip4jAccepts(file, password), true, "$name zip4j 拒绝了正确密码")

            // 错误密码:完整校验必须拒绝,且与 zip4j 一致
            val wrong = password + "x"
            assertFalse(checker.verify(wrong), "$name 完整校验误接受了错误密码")
            assertEquals(zip4jAccepts(file, wrong), false, "$name zip4j 接受了错误密码")
        }
    }

    @Test
    fun zipCryptoMatchesZip4j() = crossCheck("sample_zipcrypto.zip", "abc123")

    @Test
    fun aes128MatchesZip4j() = crossCheck("sample_aes128.zip", "hello1")

    @Test
    fun aes256MatchesZip4j() = crossCheck("sample_aes256.zip", "xk9m2")

    /** 预筛的误判必须能被完整校验兜住,不能把错误密码报成正确。 */
    @Test
    fun falsePositivesAreRejected() {
        val file = File(samples, "sample_zipcrypto.zip")
        val entry = ZipInspector.inspect(file).layout!!
        FastChecker(file, entry).use { checker ->
            var fastHits = 0
            for (i in 0 until 5000) {
                val cand = "wrong$i"
                if (checker.check(cand)) {
                    fastHits++
                    assertFalse(checker.verify(cand), "误判 $cand 被完整校验接受")
                }
            }
            // 1/256 的误判率下,5000 次至少会有若干次命中;若一次都没有,
            // 说明预筛根本没在工作(比如校验字节取错),测试同样应该失败。
            assertTrue(fastHits > 0, "预筛从未命中,校验字节可能取错")
        }
    }

    /** 空的加密条目没有可校验的数据,必须明确拒绝而不是随便报个密码。 */
    @Test
    fun emptyEncryptedEntryIsRejected() {
        val f = File(samples, "sample_empty.zip")
        if (!f.exists()) return
        assertFailsWith<ZipFormatException> { ZipInspector.inspect(f) }
    }

    /** 全量字典扫描:除了正确密码外不允许出现第二个"通过完整校验"的候选。 */
    @Test
    fun dictionaryScanHasSingleAnswer() {
        val file = File(samples, "sample_zipcrypto.zip")
        val entry = ZipInspector.inspect(file).layout!!
        val hits = mutableListOf<String>()
        FastChecker(file, entry).use { checker ->
            for (i in 0 until 20000) {
                val cand = "pwd$i"
                if (checker.check(cand) && checker.verify(cand)) hits.add(cand)
            }
            if (checker.check("abc123") && checker.verify("abc123")) hits.add("abc123")
        }
        assertEquals(listOf("abc123"), hits)
    }
}
