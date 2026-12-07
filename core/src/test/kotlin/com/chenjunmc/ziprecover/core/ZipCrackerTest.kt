package com.chenjunmc.ziprecover.core

import kotlinx.coroutines.runBlocking
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.test.assertNull

class ZipCrackerTest {

    private fun sample(name: String): File {
        val url = javaClass.getResource("/samples/$name")
            ?: error("样本不存在: $name,先运行 src/test/samples/make_samples.py")
        return File(url.toURI())
    }

    // ---------- ZipInspector ----------

    @Test
    fun `detect ZipCrypto`() {
        val target = ZipInspector.inspect(sample("sample_zipcrypto.zip"))
        assertEquals(EncryptionKind.ZIP_CRYPTO, target.encryption)
        assertEquals("hello.txt", target.entryName)
    }

    @Test
    fun `detect AES 128`() {
        val target = ZipInspector.inspect(sample("sample_aes128.zip"))
        assertEquals(EncryptionKind.AES_128, target.encryption)
    }

    @Test
    fun `detect AES 256`() {
        val target = ZipInspector.inspect(sample("sample_aes256.zip"))
        assertEquals(EncryptionKind.AES_256, target.encryption)
    }

    // ---------- BruteForceProducer ----------

    @Test
    fun `brute force total count`() {
        val gen = BruteForceProducer("ab", 1, 2)
        assertEquals(2 + 4, gen.total)
    }

    @Test
    fun `brute force index mapping`() {
        val gen = BruteForceProducer("ab", 1, 2)
        assertEquals("a", gen.passwordAt(0))
        assertEquals("b", gen.passwordAt(1))
        assertEquals("aa", gen.passwordAt(2))
        assertEquals("ab", gen.passwordAt(3))
        assertEquals("ba", gen.passwordAt(4))
        assertEquals("bb", gen.passwordAt(5))
    }

    @Test
    fun `brute force length jump`() {
        val gen = BruteForceProducer(Charsetes.DIGITS_3, 1, 3)
        // 长度 1:10 个,长度 2:100 个 → 下标 110 是长度 3 的第一个
        assertEquals("000", gen.passwordAt(110))
        assertEquals("999", gen.passwordAt(110 + 999))
        assertEquals(10 + 100 + 1000, gen.total)
    }

    // ---------- ZipCracker ----------

    @Test
    fun `crack zipcrypto with builtin dictionary`() = runBlocking {
        val events = mutableListOf<CrackEvent>()
        ZipCracker(
            CrackConfig(
                targetFile = sample("sample_zipcrypto.zip"),
                useBuiltinDict = true,   // 内置字典含 abc123
                threads = 4,
            )
        ).crack { events.add(it) }

        val found = events.filterIsInstance<CrackEvent.Found>().firstOrNull()
            ?: error("应找到密码,事件: $events")
        assertEquals("abc123", found.password)
        Unit
    }

    @Test
    fun `crack aes128 with custom dictionary file`() = runBlocking {
        val dict = File.createTempFile("dict", ".txt").apply {
            writeText("wrong1\nwrong2 hello1 wrong3\n")
            deleteOnExit()
        }
        val events = mutableListOf<CrackEvent>()
        ZipCracker(
            CrackConfig(
                targetFile = sample("sample_aes128.zip"),
                useBuiltinDict = false,
                dictionaryPaths = listOf(dict),
                threads = 2,
            )
        ).crack { events.add(it) }

        val found = events.filterIsInstance<CrackEvent.Found>().firstOrNull()
            ?: error("应找到密码,事件: $events")
        assertEquals("hello1", found.password)
        Unit
    }

    @Test
    fun `crack aes256 with brute force`() = runBlocking {
        // 密码 xk9m2:小写+数字,长度 5。缩小搜索空间:自定义字符集
        val charset = CharsetPresets.build(
            digits = true, lower = false, upper = false, symbols = false,
            custom = "xkm",
        )
        val events = mutableListOf<CrackEvent>()
        ZipCracker(
            CrackConfig(
                targetFile = sample("sample_aes256.zip"),
                useBuiltinDict = false,
                bruteForce = BruteForceConfig(charset, minLength = 5, maxLength = 5),
                threads = 4,
            )
        ).crack { events.add(it) }

        val found = events.filterIsInstance<CrackEvent.Found>().firstOrNull()
            ?: error("应找到密码,事件: $events")
        assertEquals("xk9m2", found.password)
        Unit
    }

    @Test
    fun `not found finishes gracefully`() = runBlocking {
        val dict = File.createTempFile("dict", ".txt").apply {
            writeText("nope1\nnope2\n")
            deleteOnExit()
        }
        val events = mutableListOf<CrackEvent>()
        ZipCracker(
            CrackConfig(
                targetFile = sample("sample_zipcrypto.zip"),
                useBuiltinDict = false,
                dictionaryPaths = listOf(dict),
                threads = 2,
            )
        ).crack { events.add(it) }

        assertTrue(events.filterIsInstance<CrackEvent.Found>().isEmpty())
        assertIs<CrackEvent.Finished>(events.last())
        Unit
    }

    @Test
    fun `unencrypted zip reports error`() = runBlocking {
        val plain = File.createTempFile("plain", ".zip")
        java.util.zip.ZipOutputStream(plain.outputStream()).use { zos ->
            zos.putNextEntry(java.util.zip.ZipEntry("a.txt"))
            zos.write("hi".toByteArray())
            zos.closeEntry()
        }
        val events = mutableListOf<CrackEvent>()
        ZipCracker(
            CrackConfig(targetFile = plain, threads = 1)
        ).crack { events.add(it) }

        assertIs<CrackEvent.Error>(events.last())
        Unit
    }

    private object Charsetes {
        const val DIGITS_3 = "0123456789"
    }
}
