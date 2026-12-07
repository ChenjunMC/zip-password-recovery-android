package com.chenjunmc.ziprecover.core

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import net.lingala.zip4j.ZipFile
import net.lingala.zip4j.exception.ZipException
import net.lingala.zip4j.model.FileHeader
import java.io.BufferedReader
import java.io.File
import java.io.IOException
import java.io.InputStreamReader
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * 破解引擎:字典攻击 / 暴力破解,多线程并行。
 *
 * 与桌面版 (zip_recover.py) 逻辑对齐:
 *  - 每个工作线程持有独立的 ZipFile 实例(zip4j 非线程安全)
 *  - 生产者按块 (chunk) 投喂候选密码,阻塞队列背压,内存占用恒定
 *  - 找到即停;周期性回调进度事件
 */
class ZipCracker(private val config: CrackConfig) {

    private val foundFlag = AtomicBoolean(false)
    private val foundPassword = AtomicReference<String?>(null)
    private val tried = AtomicLong(0)
    private val currentCandidate = AtomicReference("")
    private val producerDone = AtomicBoolean(false)

    /** 挂起函数:执行破解,事件通过 [onEvent] 回调。可被协程取消。 */
    suspend fun crack(onEvent: suspend (CrackEvent) -> Unit) = coroutineScope {
        val startedAt = System.currentTimeMillis()
        try {
            val target = ZipInspector.inspect(config.targetFile)
            if (target.encryption == EncryptionKind.NONE) {
                onEvent(CrackEvent.Error("该压缩包未加密,无需破解"))
                return@coroutineScope
            }
            if (target.encryption == EncryptionKind.STRONG || target.encryption == EncryptionKind.UNKNOWN) {
                onEvent(CrackEvent.Error("暂不支持 ${target.encryption.displayName}"))
                return@coroutineScope
            }

            val brute = config.bruteForce
            val total: Long? = brute?.let { BruteForceProducer(it.charset, it.minLength, it.maxLength).total }

            // 有界阻塞队列:生产者按块投喂,消费者(工作线程)取块试密码
            val queue = ArrayBlockingQueue<List<String>>(QUEUE_CAPACITY)

            val producer = launch(Dispatchers.IO) {
                try {
                    if (brute != null) produceBruteForce(brute, queue)
                    else produceDictionary(queue)
                } finally {
                    producerDone.set(true)
                }
            }

            val workers = (1..config.threads.coerceIn(1, 32)).map {
                launch(Dispatchers.IO) { workerLoop(queue) }
            }

            // 进度上报
            val reporter = launch {
                while (isActive && !producerDone.get()) {
                    delay(PROGRESS_INTERVAL_MS)
                    onEvent(progressEvent(startedAt, total))
                }
            }

            joinAll(producer)
            joinAll(*workers.toTypedArray())
            reporter.cancel()

            val elapsed = System.currentTimeMillis() - startedAt
            val pwd = foundPassword.get()
            if (pwd != null) onEvent(CrackEvent.Found(pwd, tried.get(), elapsed))
            else onEvent(CrackEvent.Finished(tried.get(), elapsed))
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e   // 取消必须向上传播,不能吞掉
        } catch (e: Exception) {
            onEvent(CrackEvent.Error(e.message ?: e.javaClass.simpleName))
        }
    }

    private fun progressEvent(startedAt: Long, total: Long?): CrackEvent.Progress {
        val elapsed = System.currentTimeMillis() - startedAt
        val t = tried.get()
        val speed = if (elapsed > 0) t * 1000.0 / elapsed else 0.0
        return CrackEvent.Progress(t, total, speed, elapsed, currentCandidate.get())
    }

    // ---------------- 生产者 ----------------

    private suspend fun produceDictionary(queue: ArrayBlockingQueue<List<String>>) {
        val chunk = ArrayList<String>(CHUNK_SIZE)

        suspend fun addWord(word: String) {
            chunk.add(word)
            if (chunk.size >= CHUNK_SIZE) {
                putChunk(queue, chunk.toList())
                chunk.clear()
            }
        }

        suspend fun feedLine(line: String) {
            for (word in line.split(WHITESPACE)) {
                if (word.isNotEmpty()) addWord(word)
            }
        }

        if (config.useBuiltinDict) {
            for (line in resourceLines(BUILTIN_DICT_RESOURCE)) {
                if (foundFlag.get()) break
                feedLine(line)
            }
        }
        for (path in config.dictionaryPaths) {
            if (foundFlag.get()) break
            path.bufferedReader().use { reader ->
                val iter = reader.lineSequence().iterator()
                while (iter.hasNext()) {
                    if (foundFlag.get()) break
                    feedLine(iter.next())
                }
            }
        }
        if (chunk.isNotEmpty() && !foundFlag.get()) putChunk(queue, chunk.toList())
    }

    private suspend fun produceBruteForce(brute: BruteForceConfig, queue: ArrayBlockingQueue<List<String>>) {
        val gen = BruteForceProducer(brute.charset, brute.minLength, brute.maxLength)
        var index = 0L
        while (index < gen.total && !foundFlag.get()) {
            val end = minOf(index + CHUNK_SIZE, gen.total)
            val chunk = ArrayList<String>((end - index).toInt())
            for (i in index until end) chunk.add(gen.passwordAt(i))
            putChunk(queue, chunk)
            index = end
        }
    }

    /** 阻塞式放入队列;找到密码或协程被取消时提前退出。 */
    private suspend fun putChunk(queue: ArrayBlockingQueue<List<String>>, chunk: List<String>) {
        while (!foundFlag.get() && kotlinx.coroutines.currentCoroutineContext().isActive) {
            if (queue.offer(chunk, POLL_MS, java.util.concurrent.TimeUnit.MILLISECONDS)) return
        }
    }

    // ---------------- 消费者 ----------------

    private fun workerLoop(queue: ArrayBlockingQueue<List<String>>) {
        // zip4j 的 ZipFile 非线程安全,每个工作线程独立实例
        val zf = ZipFile(config.targetFile)
        val fh: FileHeader = zf.getFileHeader(ZipInspector.inspect(config.targetFile).entryName) ?: return

        while (!foundFlag.get() && !Thread.currentThread().isInterrupted) {
            val chunk = queue.poll(POLL_MS, java.util.concurrent.TimeUnit.MILLISECONDS)
            if (chunk == null) {
                if (producerDone.get() && queue.isEmpty()) return
                continue
            }
            for (pwd in chunk) {
                if (foundFlag.get()) return
                currentCandidate.set(pwd)
                if (tryPassword(zf, fh, pwd)) {
                    foundPassword.set(pwd)
                    foundFlag.set(true)
                    return
                }
                tried.incrementAndGet()
            }
        }
    }

    /**
     * 试一个密码。zip4j 在密码错误时会快速抛 ZipException:
     *  - ZipCrypto:12 字节加密头的校验位不符(误判率 1/256,随后 CRC 校验兜底)
     *  - AES:PBKDF2 派生密钥的 2 字节验证码不符(误判率 1/65536,随后 HMAC 兜底)
     * 完整读流成功 = 通过 CRC / HMAC 校验,密码正确。
     */
    private fun tryPassword(zf: ZipFile, fh: FileHeader, password: String): Boolean {
        return try {
            zf.setPassword(password.toCharArray())
            zf.getInputStream(fh).use { ins ->
                val buf = ByteArray(64 * 1024)
                while (ins.read(buf) != -1) {
                    if (foundFlag.get()) return false
                }
            }
            true
        } catch (e: ZipException) {
            false
        } catch (e: IOException) {
            false
        }
    }

    companion object {
        private const val BUILTIN_DICT_RESOURCE = "/builtin_common.txt"
        private const val CHUNK_SIZE = 2_000
        private const val QUEUE_CAPACITY = 8
        private const val POLL_MS = 100L
        private const val PROGRESS_INTERVAL_MS = 200L
        private val WHITESPACE = Regex("\\s+")

        private fun resourceLines(resource: String): List<String> {
            val stream = ZipCracker::class.java.getResourceAsStream(resource) ?: return emptyList()
            return BufferedReader(
                InputStreamReader(stream, java.nio.charset.StandardCharsets.UTF_8),
            ).use { it.readLines() }
        }
    }
}
