package com.chenjunmc.ziprecover

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.net.Uri
import android.os.Bundle
import android.provider.OpenableColumns
import android.view.View
import android.widget.ArrayAdapter
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.chenjunmc.ziprecover.core.BruteForceConfig
import com.chenjunmc.ziprecover.core.CharsetPresets
import com.chenjunmc.ziprecover.core.CrackConfig
import com.chenjunmc.ziprecover.core.CrackEvent
import com.chenjunmc.ziprecover.core.ZipCracker
import com.chenjunmc.ziprecover.core.ZipInspector
import com.chenjunmc.ziprecover.databinding.ActivityMainBinding
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.util.Locale

class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private var zipFile: File? = null
    private val dictFiles = mutableListOf<File>()
    private var crackJob: Job? = null

    /** 在线公开字典(SecLists / OWASP 安全行业通用资源),与桌面版一致 */
    private val onlineDicts = listOf(
        OnlineDict(
            "常见密码 Top 1000",
            "https://raw.githubusercontent.com/danielmiessler/SecLists/master/" +
                "Passwords/Common-Credentials/10-million-password-list-top-1000.txt",
        ),
        OnlineDict(
            "常见密码 Top 10000",
            "https://raw.githubusercontent.com/danielmiessler/SecLists/master/" +
                "Passwords/Common-Credentials/10-million-password-list-top-10000.txt",
        ),
        OnlineDict(
            "John the Ripper 默认字典",
            "https://raw.githubusercontent.com/danielmiessler/SecLists/master/" +
                "Passwords/Software/john-the-ripper.txt",
        ),
    )

    private data class OnlineDict(val name: String, val url: String)

    private val pickZip =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            uri?.let { onZipPicked(it) }
        }

    private val pickDict =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            uri?.let { onDictPicked(it) }
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        showLegalDialogIfNeeded()
        setupViews()
    }

    private fun setupViews() {
        binding.btnPickZip.setOnClickListener {
            pickZip.launch(
                arrayOf(
                    "application/zip",
                    "application/x-zip-compressed",
                    "application/octet-stream",
                ),
            )
        }
        binding.btnPickDict.setOnClickListener { pickDict.launch(arrayOf("*/*")) }

        binding.rgMode.setOnCheckedChangeListener { _, checkedId ->
            val dict = checkedId == R.id.rbDict
            binding.panelDict.visibility = if (dict) View.VISIBLE else View.GONE
            binding.panelBrute.visibility = if (dict) View.GONE else View.VISIBLE
        }

        // 手机的大核通常只有 2-4 个,线程开多了只会互相抢核、发热降频,
        // 实测 4 线程已能跑满;再多反而更慢。
        val cores = Runtime.getRuntime().availableProcessors().coerceIn(1, ZipCracker.MAX_WORKERS)
        val recommended = minOf(cores, 4)
        binding.sliderThreads.value = recommended.toFloat()
        binding.tvThreads.text = getString(R.string.threads, recommended)
        binding.sliderThreads.addOnChangeListener { _, value, _ ->
            binding.tvThreads.text = getString(R.string.threads, value.toInt())
        }

        // 在线字典下拉框
        binding.spOnlineDict.adapter = ArrayAdapter(
            this,
            android.R.layout.simple_spinner_dropdown_item,
            onlineDicts.map { it.name },
        )
        binding.btnDownloadDict.setOnClickListener { downloadOnlineDict() }

        binding.btnStart.setOnClickListener {
            if (crackJob != null) stopCrack() else startCrack()
        }
    }

    // ---------------- 文件选择 ----------------

    private fun onZipPicked(uri: Uri) {
        val name = queryDisplayName(uri) ?: "picked.zip"
        lifecycleScope.launch {
            val local = withContext(Dispatchers.IO) { copyToCache(uri, "target.zip") }
            if (local == null) {
                toast("读取文件失败")
                return@launch
            }
            zipFile = local
            val info = withContext(Dispatchers.IO) {
                runCatching { ZipInspector.inspect(local) }.getOrNull()
            }
            binding.tvFileInfo.text = if (info != null) {
                "$name  |  ${info.encryption.displayName}  |  待破解条目: ${info.entryName}"
            } else {
                "$name  |  无法解析,可能不是有效的 ZIP"
            }
        }
    }

    private fun onDictPicked(uri: Uri) {
        val name = queryDisplayName(uri) ?: "dict.txt"
        lifecycleScope.launch {
            val local = withContext(Dispatchers.IO) {
                copyToCache(uri, "dict_${System.currentTimeMillis()}.txt", subDir = "wordlists")
            }
            if (local != null) {
                dictFiles.add(local)
                refreshDictInfo()
            } else {
                toast("读取字典失败")
            }
        }
    }

    private fun queryDisplayName(uri: Uri): String? =
        contentResolver.query(uri, null, null, null, null)?.use { cursor ->
            val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
            if (idx >= 0 && cursor.moveToFirst()) cursor.getString(idx) else null
        }

    private fun copyToCache(uri: Uri, name: String, subDir: String = "incoming"): File? =
        runCatching {
            val dir = File(cacheDir, subDir).apply { mkdirs() }
            val out = File(dir, name)
            contentResolver.openInputStream(uri)?.use { input ->
                out.outputStream().use { input.copyTo(it) }
            } ?: return null
            out
        }.getOrNull()

    private fun refreshDictInfo() {
        binding.tvDictInfo.text = if (dictFiles.isEmpty()) {
            ""
        } else {
            "已加载字典:${dictFiles.joinToString("、") { it.name }}"
        }
    }

    // ---------------- 在线字典 ----------------

    private fun downloadOnlineDict() {
        val dict = onlineDicts[binding.spOnlineDict.selectedItemPosition]
        binding.btnDownloadDict.isEnabled = false
        binding.tvDictInfo.text = getString(R.string.dict_downloading)
        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val dir = File(filesDir, "wordlists").apply { mkdirs() }
                    val out = File(dir, dict.name.replace(Regex("[^\\w\\u4e00-\\u9fa5]+"), "_") + ".txt")
                    val conn = URL(dict.url).openConnection() as HttpURLConnection
                    conn.connectTimeout = 15_000
                    conn.readTimeout = 60_000
                    conn.inputStream.use { input ->
                        out.outputStream().use { input.copyTo(it) }
                    }
                    conn.disconnect()
                    out
                }
            }
            binding.btnDownloadDict.isEnabled = true
            result.onSuccess {
                dictFiles.add(it)
                binding.tvDictInfo.text = getString(R.string.dict_download_ok) + ":" + it.name
                refreshDictInfo()
            }.onFailure {
                binding.tvDictInfo.text = getString(R.string.dict_download_fail, it.message)
            }
        }
    }

    // ---------------- 破解 ----------------

    private fun startCrack() {
        val target = zipFile
        if (target == null) {
            toast(getString(R.string.no_file))
            return
        }

        val isDictMode = binding.rbDict.isChecked
        val brute: BruteForceConfig?
        val dictPaths: List<File>
        var useBuiltin = false

        if (isDictMode) {
            brute = null
            useBuiltin = binding.cbBuiltin.isChecked
            dictPaths = dictFiles.toList()
            if (!useBuiltin && dictPaths.isEmpty()) {
                toast("请勾选内置字典或选择字典文件")
                return
            }
        } else {
            val charset = CharsetPresets.build(
                digits = binding.cbDigits.isChecked,
                lower = binding.cbLower.isChecked,
                upper = binding.cbUpper.isChecked,
                symbols = binding.cbSymbols.isChecked,
                custom = binding.etCustom.text?.toString().orEmpty(),
            )
            val minLen = binding.etMin.text?.toString()?.toIntOrNull() ?: 1
            val maxLen = binding.etMax.text?.toString()?.toIntOrNull() ?: 6
            if (charset.isEmpty()) {
                toast("请至少选择一种字符集")
                return
            }
            if (minLen < 1 || maxLen < minLen || maxLen > 12) {
                toast("长度范围不合法(1-12,且最大≥最小)")
                return
            }
            brute = BruteForceConfig(charset, minLen, maxLen)
            dictPaths = emptyList()
        }

        val config = CrackConfig(
            targetFile = target,
            useBuiltinDict = useBuiltin,
            dictionaryPaths = dictPaths,
            bruteForce = brute,
            threads = binding.sliderThreads.value.toInt(),
        )

        setRunning(true)
        binding.tvStats.text = getString(R.string.stats_preparing)
        binding.tvCurrent.text = ""
        binding.progress.isIndeterminate = true
        if (brute != null) {
            binding.progress.max = PROGRESS_MAX
            binding.progress.progress = 0
        }
        window.addFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        // 挂前台服务:切到别的 App 也继续跑,不会被系统回收
        CrackKeepAliveService.start(this, getString(R.string.notif_running))

        crackJob = lifecycleScope.launch {
            try {
                ZipCracker(config).crack { event -> render(event) }
            } finally {
                setRunning(false)
                CrackKeepAliveService.stop(this@MainActivity)
            }
        }
    }

    private fun stopCrack() {
        val job = crackJob
        if (job == null) {
            // 任务刚好在点按前一瞬结束,按钮已经复位,这里再兜一次
            setRunning(false)
            binding.tvStats.text = getString(R.string.stats_idle)
            return
        }
        // 立刻给反馈,真正的收尾在协程的 finally 里
        binding.btnStart.isEnabled = false
        binding.tvStats.text = getString(R.string.stats_stopping)
        job.cancel()
    }

    private fun setRunning(running: Boolean) {
        binding.btnStart.text = getString(if (running) R.string.stop else R.string.start)
        binding.btnStart.isEnabled = true
        binding.btnPickZip.isEnabled = !running
        binding.rgMode.isEnabled = !running
        if (!running) {
            crackJob = null
            binding.progress.isIndeterminate = false
            window.clearFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        }
    }

    private fun render(event: CrackEvent) {
        when (event) {
            is CrackEvent.Progress -> {
                binding.tvStats.text = getString(
                    R.string.stats_running,
                    formatCount(event.tried),
                    formatCount(event.speedPerSec.toLong()),
                    formatElapsed(event.elapsedMs),
                ) + (event.total?.let { "  |  " + getString(R.string.stats_total, formatCount(it)) } ?: "")
                binding.tvCurrent.text = if (event.current.isEmpty()) {
                    ""
                } else {
                    getString(R.string.stats_current, event.current)
                }
                event.total?.let { total ->
                    if (total > 0) {
                        binding.progress.isIndeterminate = false
                        binding.progress.max = PROGRESS_MAX
                        binding.progress.progress =
                            (event.tried.toDouble() / total * PROGRESS_MAX).toInt()
                                .coerceIn(0, PROGRESS_MAX)
                    }
                }
            }

            is CrackEvent.Found -> {
                binding.progress.progress = binding.progress.max
                showFoundDialog(event)
            }

            is CrackEvent.Finished -> {
                binding.tvStats.text = getString(R.string.not_found, formatCount(event.tried))
                binding.tvCurrent.text = ""
            }

            is CrackEvent.Error -> {
                toast(event.message)
                binding.tvStats.text = event.message
            }
        }
    }

    private fun showFoundDialog(event: CrackEvent.Found) {
        AlertDialog.Builder(this)
            .setTitle(R.string.found_title)
            .setMessage(
                getString(
                    R.string.found_msg,
                    event.password,
                    formatCount(event.tried),
                    formatElapsed(event.elapsedMs),
                ),
            )
            .setPositiveButton(R.string.copy) { _, _ ->
                val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                cm.setPrimaryClip(ClipData.newPlainText("password", event.password))
                toast(getString(R.string.copied))
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    // ---------------- 其他 ----------------

    private fun showLegalDialogIfNeeded() {
        val prefs = getPreferences(Context.MODE_PRIVATE)
        if (prefs.getBoolean(KEY_AGREED, false)) return
        AlertDialog.Builder(this)
            .setTitle(R.string.legal_title)
            .setMessage(R.string.legal_msg)
            .setCancelable(false)
            .setPositiveButton(R.string.legal_agree) { _, _ ->
                prefs.edit().putBoolean(KEY_AGREED, true).apply()
            }
            .show()
    }

    private fun toast(msg: String) = Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()

    override fun onDestroy() {
        crackJob?.cancel()
        CrackKeepAliveService.stop(this)
        super.onDestroy()
    }

    companion object {
        private const val KEY_AGREED = "legal_agreed"
        private const val PROGRESS_MAX = 10_000

        fun formatCount(n: Long): String = String.format(Locale.CHINA, "%,d", n)

        fun formatElapsed(ms: Long): String {
            val s = ms / 1000
            return when {
                s < 60 -> "${s}s"
                s < 3600 -> "${s / 60}m${s % 60}s"
                else -> "${s / 3600}h${s % 3600 / 60}m"
            }
        }
    }
}
