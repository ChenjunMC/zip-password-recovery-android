package com.chenjunmc.ziprecover.core

/**
 * 暴力破解候选生成器:把 [0, total) 的整数一一映射为密码,
 * 支持任意下标直接取密码,便于按块分发给多个工作线程。
 */
class BruteForceProducer(
    val charset: String,
    val minLength: Int,
    val maxLength: Int,
) {
    init {
        require(charset.isNotEmpty()) { "字符集不能为空" }
        require(minLength >= 1) { "最小长度至少为 1" }
        require(maxLength >= minLength) { "最大长度不能小于最小长度" }
    }

    private val base = charset.length.toLong()

    /** 每种长度的组合数(溢出时饱和到 Long.MAX_VALUE)。 */
    private val countByLength: LongArray = LongArray(maxLength + 1) { len ->
        if (len == 0) 0L else powSaturated(base, len)
    }

    /** 长度小于 len 的组合总数(用于定位某个下标落在哪个长度段)。 */
    private val cumulative: LongArray = LongArray(maxLength + 2).also { acc ->
        var sum = 0L
        for (len in minLength..maxLength) {
            acc[len] = sum
            sum = saturateAdd(sum, countByLength[len])
        }
        acc[maxLength + 1] = sum
    }

    val total: Long get() = cumulative[maxLength + 1]

    /** 指定长度的候选数量;长度不在 [minLength, maxLength] 内返回 0。 */
    fun countOf(len: Int): Long =
        if (len in minLength..maxLength) countByLength[len] else 0L

    /** 把全局下标映射为密码。index 必须在 [0, total) 内。 */
    fun passwordAt(index: Long): String {
        var i = index
        var len = minLength
        while (len < maxLength && i >= cumulative[len + 1]) len++
        i -= cumulative[len]

        val chars = CharArray(len)
        for (pos in len - 1 downTo 0) {
            chars[pos] = charset[(i % base).toInt()]
            i /= base
        }
        return String(chars)
    }

    private fun powSaturated(b: Long, n: Int): Long {
        var r = 1L
        repeat(n) {
            if (r > Long.MAX_VALUE / b) return Long.MAX_VALUE
            r *= b
        }
        return r
    }

    private fun saturateAdd(a: Long, b: Long): Long =
        if (Long.MAX_VALUE - a < b) Long.MAX_VALUE else a + b
}
