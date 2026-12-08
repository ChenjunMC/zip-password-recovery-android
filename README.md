# 压缩包密码恢复工具 · Android 版

by ChenjunMC and WorkBuddy

桌面版 [zip-password-recovery](https://github.com/ChenjunMC/zip-password-recovery) 的 Android 移植：
在手机上恢复 ZIP 压缩包密码，支持字典攻击与多线程暴力破解。

> ⚠️ **合法使用声明**：本工具仅用于恢复您本人拥有、或已获得明确合法授权的压缩包密码。
> 未经授权破解他人文件可能违反法律，使用者需自行承担全部责任。

## 功能

- 支持 ZIP 传统加密（ZipCrypto）与 WinZip AES-128/192/256 加密
- 自动识别加密类型，并智能选取校验代价最小的加密条目做验证，速度最快
- **字典攻击**：内置常用密码字典、自选本地字典文件、一键下载 SecLists 公开字典
- **暴力破解**：自定义字符集（数字/小写/大写/符号/自定义）与长度范围
- 多线程加速（1–8 线程，默认 `min(核数, 4)`），实时显示进度、速度与用时
- **前台服务保活**：切到别的应用也继续跑，不会被系统直接回收
- 找回密码一键复制；首次启动展示合法使用声明

## v1.1 更新：性能重写

v1.0 在手机上跑大字典会「卡死」，根因不在 CPU 而在内存分配：旧实现每试一个
密码都要新建 64KB 缓冲区并交给 zip4j 重建解密流，ART 上直接触发 GC 风暴，
主线程被拖到没有响应。v1.1 把整条热路径重写成零分配：

- **自解析 ZIP 中央目录**：结构只读一次，不再依赖 zip4j（连带省掉约 600KB 依赖）
- **零分配预筛**：ZipCrypto 只解 12 字节加密头比对校验位，AES 只做 PBKDF2 比对
  2 字节验证码；缓冲区在构造时一次分配，循环内只做整数运算
- **两级校验**：预筛命中后，deflate 先用 `Inflater` 试解一段（把 1/256 的误判再
  筛掉三个数量级），再解全流算 CRC32；AES 用 HMAC-SHA1 复核
- **计数按批刷入**：尝试数每 1024 次才写一次 `AtomicLong`，不再每个密码一次 CAS
- **暴力生成改逐位进位**：省掉每个候选一次除法与 `CharArray` 分配
- **字典流式读取**：去掉 `readLines()` 全量载入与逐行正则分词

JVM 实测（5 核，纯引擎，非手机）：

| 场景 | v1.0（zip4j） | v1.1（自实现） |
|------|---------------|----------------|
| ZipCrypto · 10MB 包（20 万条） | 1.0 秒 | 0.31 秒 |
| ZipCrypto · 2KB 小包（20 万条） | 约 1 秒 | 0.18 秒 |
| AES-256 · 10MB（2 万条） | 4.5 秒 | 4.0 秒 |

AES 受 1000 轮 PBKDF2 限制，提速空间天然有限；ZipCrypto 快一个数量级。

## 下载安装

直接到 [Releases](https://github.com/ChenjunMC/zip-password-recovery-android/releases/latest) 下载
`zip-password-recovery-android-v1.1.1.apk`（约 5.5 MB），传到手机上安装即可（需允许「安装未知来源应用」）。

也可以从 [Actions](https://github.com/ChenjunMC/zip-password-recovery-android/actions/workflows/android.yml)
的最新构建里，在页面底部 **Artifacts** 下载 `zip-recover-apk`。

> 当前产物为 debug 签名，仅供自用测试；如需上架请自行配置正式签名。

## 构建

需要 JDK 17 与 Android SDK（API 34）：

```bash
./gradlew :app:assembleDebug
```

APK 输出在 `app/build/outputs/apk/debug/app-debug.apk`。

也可以直接使用 GitHub Actions：每次推送自动构建，在 Actions 运行产物中下载 APK。

## 测试

核心破解引擎（`:core` 模块）不依赖 Android，可在任意 JVM 上运行单元测试：

```bash
pip install pyzipper
python core/src/test/samples/make_samples.py   # 生成已知密码的测试样本
./gradlew :core:test
```

共 17 个用例：11 个引擎用例覆盖三种加密下的字典命中、暴力破解命中、未命中收敛与候选分发完整性；
6 个交叉验证用例拿自实现的 CRC/HMAC 结论与 zip4j 逐条比对，并检查 1/256 预筛误判能否被完整校验兜住，
以及空加密条目会被明确拒绝。

## 技术说明

| 模块 | 说明 |
|------|------|
| `:core` | 纯 Kotlin 破解引擎：ZIP 结构解析、ZipCrypto / AES 密码校验、字典/暴力候选生产、多线程调度。零第三方依赖，不依赖 Android |
| `:app` | Android 界面（Material 3 + ViewBinding），SAF 选文件，协程驱动引擎 |

验证原理：

- **ZipCrypto**：自实现密钥流，只解 12 字节加密头比对校验位（误判率 1/256）；
  命中后 deflate 条目先用 `Inflater` 试解，能连续解出 64 字节以上才定案，
  否则整包解压算 CRC-32 兜底
- **AES**：自实现 PBKDF2-HMAC-SHA1（1000 轮，复用 `Mac` 实例）派生
  `2×keyLen+2` 字节密钥材料，比对末尾 2 字节验证码（误判率 1/65536），
  再由 HMAC-SHA1-80 复核
- 候选密码按块（512 个/块）经有界队列分发给工作线程；工作线程各自持有
  独立的 `RandomAccessFile` 与 16KB 复用缓冲，内存占用恒定，找到即停

## 与桌面版对比

| | Android 版 | 桌面版 |
|---|---|---|
| 语言 / 框架 | Kotlin + Material 3 | Python + tkinter |
| 字典攻击 | ✅ 内置 / 本地 / 在线下载 | ✅ 内置 / 本地 / 在线下载 |
| 暴力破解 | ✅ 字符集 + 长度 1–12 | ✅ 字符集 + 长度 1–20 |
| 线程数 | 1–8（默认 min(核数, 4)） | 1–32 |
| 选文件方式 | 系统文件选择器（SAF） | 文件对话框 |
| 适用场景 | 手机随手破解 | 长时间跑大字典 |

> 手机 CPU 与散热限制明显，长时间跑大规模暴力破解建议用桌面版；Android 版更适合跑几万到几十万条的字典。

## 常见问题

**Q：为什么选不了 ZIP 文件？**
A：部分文件管理器把 ZIP 上报成 `application/octet-stream`，本应用已一并支持；若仍选不到，可先在文件管理器里「用其他应用打开」再选择本应用。

**Q：破解到一半退到后台会中断吗？**
A：不会。破解期间会挂一个前台服务（通知栏显示「正在恢复密码」），进程优先级足够高，切出去再回来任务还在。息屏时也会保持屏幕常亮。

**Q：速度比电脑慢很多？**
A：正常。手机单核性能与持续散热能力都弱于 PC，AES 每候选还要做 1000 轮 PBKDF2（这部分无法绕过），优先用字典而不是暴力破解。

**Q：为什么线程数最多只有 8，默认才 4？**
A：手机的大核通常只有 2–4 个，线程开多了只会互相抢核、发热降频，实测反而更慢。默认 `min(核数, 4)` 已经能跑满。

**Q：安装时提示「应用未安装」？**
A：多为重复包名或系统拦截，先卸载旧版本再安装；debug 包与正式包签名不同，不能覆盖安装。

## 许可证

仅供学习与合法密码恢复用途。
