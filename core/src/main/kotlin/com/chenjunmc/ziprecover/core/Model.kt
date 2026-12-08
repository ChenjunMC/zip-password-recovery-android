package com.chenjunmc.ziprecover.core

import java.io.File

/** ZIP 条目的加密类型。 */
enum class EncryptionKind(val displayName: String) {
    NONE("未加密"),
    ZIP_CRYPTO("ZipCrypto 传统加密"),
    AES_128("WinZip AES-128"),
    AES_192("WinZip AES-192"),
    AES_256("WinZip AES-256"),
    STRONG("强加密"),
    UNKNOWN("未知加密"),
}

/** 待破解的目标:取压缩包内验证代价最小的加密条目。 */
data class ZipTarget(
    val file: File,
    val entryName: String,
    val encryption: EncryptionKind,
    val uncompressedSize: Long,
    /** 已解析好的条目结构,引擎据此直接定位密文,不再重复解析 ZIP */
    val layout: ZipEntryLayout? = null,
)

/** 暴力破解参数。 */
data class BruteForceConfig(
    val charset: String,   // 去重后的候选字符集
    val minLength: Int,
    val maxLength: Int,
)

/** 一次破解任务的完整配置。dictionaryPaths 与 bruteForce 二选一(UI 层保证)。 */
data class CrackConfig(
    val targetFile: File,
    val useBuiltinDict: Boolean = true,
    val dictionaryPaths: List<File> = emptyList(),
    val bruteForce: BruteForceConfig? = null,
    val threads: Int = 4,
)

/** 破解过程事件,通过回调推给 UI。 */
sealed class CrackEvent {
    /** total 为 null 表示总量未知(字典模式)。 */
    data class Progress(
        val tried: Long,
        val total: Long?,
        val speedPerSec: Double,
        val elapsedMs: Long,
        val current: String,
    ) : CrackEvent()

    data class Found(val password: String, val tried: Long, val elapsedMs: Long) : CrackEvent()
    data class Finished(val tried: Long, val elapsedMs: Long) : CrackEvent()
    data class Error(val message: String) : CrackEvent()
}

/** 常用字符集预设,与桌面版保持一致。 */
object CharsetPresets {
    const val DIGITS = "0123456789"
    const val LOWER = "abcdefghijklmnopqrstuvwxyz"
    const val UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    const val SYMBOLS = "!@#$%^&*()-_=+[]{};:,.<>?/\\|`~\"'"

    fun build(
        digits: Boolean, lower: Boolean, upper: Boolean, symbols: Boolean, custom: String,
    ): String {
        val sb = StringBuilder()
        if (digits) sb.append(DIGITS)
        if (lower) sb.append(LOWER)
        if (upper) sb.append(UPPER)
        if (symbols) sb.append(SYMBOLS)
        sb.append(custom)
        return sb.toList().distinct().joinToString("")
    }
}
