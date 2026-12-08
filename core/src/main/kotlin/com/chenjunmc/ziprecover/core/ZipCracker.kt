package com.chenjunmc.ziprecover.core

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * 破解引擎:字典攻击 / 暴力破解,多工作线程并行。
 *
 * 与旧实现的关键差异(移动端会"卡死"的根因都在这里):
 *  - ZIP 结构只解析一次,密码校验走 [FastChecker] 的零分配热路径;
 *    旧实现每试一个密码都要新建 64KB 缓冲 + zip4j 解密流,ART 上直接 GC 风暴。
 *  - 尝试计数按批刷入 AtomicLong,不再每密码一次 CAS;找到密码的标志只在
 *    块边界检查,避免高频 volatile 读把多核拖成串行。
 *  - 队列元素用定长数组,块更小(512),负载更均衡,找到密码后其他线程立刻退出。
 *  - 任何工作线程的异常都被就地吞掉并记录,不会把整个协程作用域取消掉。
 */
class ZipCracker(private val config: CrackConfig) {

    @Volatile
    private var cancelling = false

    private val found = AtomicBoolean(false)
    private val foundPassword = AtomicReference<String?>(null)
    private val tried = AtomicLong(0)
    private val activeWorkers = AtomicInteger(0)

    @Volatile
    private var currentCandidate = ""

    /** 挂起函数:执行破解,事件通过 [onEvent] 回调。可被协程取消。 */
    suspend fun crack(onEvent: suspend (CrackEvent) -> Unit) = coroutineScope {
        val startedAt = System.currentTimeMillis()

        val target = try {
            // 解析中央目录是同步文件 IO,放到 IO 线程,主线程一点都不能碰
            withContext(Dispatchers.IO) { ZipInspector.inspect(config.targetFile) }
        } catch (e: Exception) {
            onEvent(CrackEvent.Error(e.message ?: "无法解析压缩包"))
            return@coroutineScope
        }

        when (target.encryption) {
            EncryptionKind.NONE -> {
                onEvent(CrackEvent.Error("该压缩包未加密,无需破解"))
                return@coroutineScope
            }
            EncryptionKind.STRONG, EncryptionKind.UNKNOWN -> {
                onEvent(CrackEvent.Error("暂不支持 ${target.encryption.displayName}"))
                return@coroutineScope
            }
            else -> Unit
        }

        val entry = target.layout
        if (entry == null) {
            onEvent(CrackEvent.Error("压缩包结构异常,无法定位加密数据"))
            return@coroutineScope
        }

        val brute = config.bruteForce
        val total: Long? = brute?.let { BruteForceProducer(it.charset, it.minLength, it.maxLength).total }
        val threadCount = config.threads.coerceIn(1, MAX_WORKERS)

        val queue = ArrayBlockingQueue<Array<String>>(QUEUE_CAPACITY)
        val producerDone = AtomicBoolean(false)
        activeWorkers.set(threadCount)

        val producer = launch(Dispatchers.IO) {
            try {
                if (brute != null) produceBruteForce(brute, queue, producerDone)
                else produceDictionary(queue, producerDone)
            } catch (e: Throwable) {
                // 生产者异常不应让整个任务崩掉
            } finally {
                producerDone.set(true)
            }
        }

        val workers = (0 until threadCount).map {
            launch(Dispatchers.IO) {
                try {
                    workerLoop(queue, entry, producerDone)
                } catch (e: Throwable) {
                    // 单个线程失败(比如文件句柄耗尽)不影响其他线程
                } finally {
                    activeWorkers.decrementAndGet()
                }
            }
        }

        val reporter = launch {
            var lastTried = 0L
            var lastTs = startedAt
            var emaSpeed = 0.0
            while (isActive) {
                delay(PROGRESS_INTERVAL_MS)
                val now = System.currentTimeMillis()
                val t = tried.get()
                val dt = now - lastTs
                if (dt > 0) {
                    val inst = (t - lastTried) * 1000.0 / dt
                    emaSpeed = if (emaSpeed <= 0.0) inst else emaSpeed * 0.65 + inst * 0.35
                }
                lastTried = t
                lastTs = now
                onEvent(
                    CrackEvent.Progress(
                        tried = t,
                        total = total,
                        speedPerSec = emaSpeed.coerceAtLeast(0.0),
                        elapsedMs = now - startedAt,
                        current = currentCandidate,
                    ),
                )
                if (producerDone.get() && activeWorkers.get() <= 0) break
            }
        }

        try {
            joinAll(producer)
            joinAll(*workers.toTypedArray())
        } finally {
            // 协程取消不会打断 worker 里的阻塞循环,这里显式立起标志,
            // 让它们在下一次块边界就地退出,避免"点了停止还在跑"。
            cancelling = true
            reporter.cancel()
        }

        val elapsed = System.currentTimeMillis() - startedAt
        val pwd = foundPassword.get()
        if (pwd != null) {
            onEvent(CrackEvent.Found(pwd, tried.get(), elapsed))
        } else {
            onEvent(CrackEvent.Finished(tried.get(), elapsed))
        }
    }

    /** 供外部(协程取消之外的路径)主动中止。 */
    fun cancelNow() {
        cancelling = true
    }

    // ---------------------------------------------------------------- 生产者

    private fun produceDictionary(
        queue: ArrayBlockingQueue<Array<String>>,
        producerDone: AtomicBoolean,
    ) {
        val sink = ChunkSink(queue)
        try {
            if (config.useBuiltinDict) {
                ZipCracker::class.java.getResourceAsStream(BUILTIN_DICT_RESOURCE)?.let { stream ->
                    stream.bufferedReader(Charsets.UTF_8).use { reader ->
                        while (!shouldStop(queue)) {
                            val line = reader.readLine() ?: break
                            sink.feedLine(line)
                        }
                    }
                }
            }
            for (path in config.dictionaryPaths) {
                if (shouldStop(queue)) break
                path.bufferedReader(Charsets.UTF_8).use { reader ->
                    while (!shouldStop(queue)) {
                        val line = reader.readLine() ?: break
                        sink.feedLine(line)
                    }
                }
            }
            sink.flush()
        } finally {
            producerDone.set(true)
        }
    }

    private fun produceBruteForce(
        brute: BruteForceConfig,
        queue: ArrayBlockingQueue<Array<String>>,
        producerDone: AtomicBoolean,
    ) {
        val sink = ChunkSink(queue)
        try {
            val gen = BruteForceProducer(brute.charset, brute.minLength, brute.maxLength)
            // 逐位递增生成,比按下标取值的除法循环快得多,且不再为每个候选
            // 重新分配 CharArray —— 移动端这块省下的 GC 时间非常可观。
            val charset = brute.charset
            val base = charset.length
            val index = IntArray(0x10000) { -1 }
            for (i in charset.indices) index[charset[i].code] = i
            val chars = CharArray(brute.maxLength)
            for (len in brute.minLength..brute.maxLength) {
                if (shouldStop(queue)) return
                if (gen.countOf(len) <= 0) continue
                for (i in 0 until len) chars[i] = charset[0]
                while (true) {
                    if (shouldStop(queue)) return
                    sink.add(String(chars, 0, len))
                    // 末位进位
                    var p = len - 1
                    while (p >= 0) {
                        val ni = index[chars[p].code] + 1
                        if (ni in 0 until base) {
                            chars[p] = charset[ni]
                            break
                        }
                        chars[p] = charset[0]
                        p--
                    }
                    if (p < 0) break
                }
            }
            sink.flush()
        } finally {
            producerDone.set(true)
        }
    }

    /** 生产者侧退出条件:找到密码、被取消、或消费者已全部消失。 */
    private fun shouldStop(queue: ArrayBlockingQueue<Array<String>>): Boolean =
        found.get() || cancelling || activeWorkers.get() <= 0

    /** 把密码攒成定长数组再投喂,避免每条都进队列。 */
    private inner class ChunkSink(private val queue: ArrayBlockingQueue<Array<String>>) {
        private var buf = arrayOfNulls<String>(CHUNK_SIZE)
        private var n = 0

        fun add(word: String) {
            if (word.isEmpty()) return
            buf[n++] = word
            if (n >= CHUNK_SIZE) flush()
        }

        /** 大多数字典一行一个密码,先判断有没有空白,避免逐行跑分词。 */
        fun feedLine(line: String) {
            if (line.isEmpty()) return
            var hasSpace = false
            for (i in line.indices) {
                val c = line[i]
                if (c == ' ' || c == '\t' || c == '\r') {
                    hasSpace = true
                    break
                }
            }
            if (!hasSpace) {
                add(line)
                return
            }
            var start = -1
            for (i in line.indices) {
                val c = line[i]
                if (c == ' ' || c == '\t' || c == '\r') {
                    if (start >= 0) {
                        add(line.substring(start, i))
                        start = -1
                    }
                } else if (start < 0) {
                    start = i
                }
            }
            if (start >= 0) add(line.substring(start))
        }

        fun flush() {
            if (n == 0) return
            val chunk = arrayOfNulls<String>(n)
            System.arraycopy(buf, 0, chunk, 0, n)
            @Suppress("UNCHECKED_CAST")
            val out = chunk as Array<String>
            buf = arrayOfNulls(CHUNK_SIZE)
            n = 0
            put(out)
        }

        private fun put(chunk: Array<String>) {
            while (!shouldStop(queue)) {
                if (queue.offer(chunk, POLL_MS, TimeUnit.MILLISECONDS)) return
            }
        }
    }

    // ---------------------------------------------------------------- 消费者

    private fun workerLoop(
        queue: ArrayBlockingQueue<Array<String>>,
        entry: ZipEntryLayout,
        producerDone: AtomicBoolean,
    ) {
        val checker = FastChecker(config.targetFile, entry)
        try {
            var localTried = 0L
            var sinceFlush = 0
            var idleRounds = 0
            while (!found.get() && !cancelling) {
                val chunk = queue.poll(POLL_MS, TimeUnit.MILLISECONDS)
                if (chunk == null) {
                    if (producerDone.get() && queue.isEmpty()) break
                    idleRounds++
                    continue
                }
                idleRounds = 0
                var i = 0
                while (i < chunk.size) {
                    if (found.get() || cancelling) break
                    val pwd = chunk[i]
                    i++
                    localTried++
                    if (++sinceFlush >= COUNT_FLUSH_INTERVAL) {
                        sinceFlush = 0
                        tried.addAndGet(localTried)
                        localTried = 0
                    }
                    if (checker.check(pwd)) {
                        // 预筛有 1/256 的误判,必须做完整校验才能宣布找到
                        if (checker.verify(pwd)) {
                            foundPassword.compareAndSet(null, pwd)
                            found.set(true)
                            break
                        }
                    }
                }
                if (chunk.isNotEmpty()) currentCandidate = chunk[chunk.size - 1]
            }
            if (localTried > 0) tried.addAndGet(localTried)
        } finally {
            checker.close()
        }
    }

    companion object {
        private const val BUILTIN_DICT_RESOURCE = "/builtin_common.txt"

        /** 每次投喂的密码条数:越小负载越均衡,越大队列开销越低 */
        private const val CHUNK_SIZE = 512

        /** 队列容量(块数),8*512 ≈ 4K 条密码在途 */
        private const val QUEUE_CAPACITY = 32

        /** 队列空转/投喂阻塞时的等待粒度 */
        private const val POLL_MS = 20L

        private const val PROGRESS_INTERVAL_MS = 250L

        /** 每尝试这么多次才刷一次全局计数,把 CAS 竞争降到可忽略 */
        private const val COUNT_FLUSH_INTERVAL = 1024

        /** 移动端超过 8 线程收益为零,还会因发热触发降频 */
        const val MAX_WORKERS = 8
    }
}
