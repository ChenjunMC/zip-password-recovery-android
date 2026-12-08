# 压缩包密码恢复工具 · Android 版

by ChenjunMC and WorkBuddy

桌面版 [zip-password-recovery](https://github.com/ChenjunMC/zip-password-recovery) 的 Android 移植：
在手机上恢复 ZIP 压缩包密码，支持字典攻击与多线程暴力破解。

> ⚠️ **合法使用声明**：本工具仅用于恢复您本人拥有、或已获得明确合法授权的压缩包密码。
> 未经授权破解他人文件可能违反法律，使用者需自行承担全部责任。

## 功能

- 支持 ZIP 传统加密（ZipCrypto）与 WinZip AES-128/192/256 加密
- 自动识别加密类型，并智能选取体积最小的加密条目做验证，速度最快
- **字典攻击**：内置常用密码字典、自选本地字典文件、一键下载 SecLists 公开字典
- **暴力破解**：自定义字符集（数字/小写/大写/符号/自定义）与长度范围
- 多线程加速（1–32 线程，默认 CPU 核数），实时显示进度、速度与用时
- 找回密码一键复制；首次启动展示合法使用声明

## 下载安装

1. 打开 [Actions](https://github.com/ChenjunMC/zip-password-recovery-android/actions/workflows/android.yml) 页面，点进最新一次成功的构建
2. 在页面底部的 **Artifacts** 里下载 `zip-recover-apk`
3. 解压得到 `.apk`，传到手机上安装（需允许「安装未知来源应用」）

> 打 `v*` 标签时也会自动创建 [Release](https://github.com/ChenjunMC/zip-password-recovery-android/releases) 并附上 APK。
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

共 11 个用例，覆盖 ZipCrypto / AES-128 / AES-256 三种加密下的字典命中、暴力破解命中、未命中收敛，以及候选分发的完整性与取消行为。

## 技术说明

| 模块 | 说明 |
|------|------|
| `:core` | 纯 Kotlin 破解引擎：加密识别、字典/暴力候选生产、多线程调度，基于 [zip4j](https://github.com/srikanth-lingala/zip4j) 做密码验证 |
| `:app` | Android 界面（Material 3 + ViewBinding），SAF 选文件，协程驱动引擎 |

验证原理：

- **ZipCrypto**：错误密码在 12 字节加密头校验位即被拒绝（误判率 1/256，由 CRC-32 兜底）
- **AES**：PBKDF2-HMAC-SHA1（1000 轮）派生密钥的 2 字节验证码先行过滤（误判率 1/65536，由 HMAC-SHA1-80 兜底）
- 候选密码按块（2000 个/块）经有界队列分发给工作线程，内存占用恒定，找到即停

## 与桌面版对比

| | Android 版 | 桌面版 |
|---|---|---|
| 语言 / 框架 | Kotlin + Material 3 | Python + tkinter |
| 字典攻击 | ✅ 内置 / 本地 / 在线下载 | ✅ 内置 / 本地 / 在线下载 |
| 暴力破解 | ✅ 字符集 + 长度 1–12 | ✅ 字符集 + 长度 1–20 |
| 线程数 | 1–32 | 1–32 |
| 选文件方式 | 系统文件选择器（SAF） | 文件对话框 |
| 适用场景 | 手机随手破解 | 长时间跑大字典 |

> 手机 CPU 与散热限制明显，长时间跑大规模暴力破解建议用桌面版；Android 版更适合跑几万到几十万条的字典。

## 常见问题

**Q：为什么选不了 ZIP 文件？**
A：部分文件管理器把 ZIP 上报成 `application/octet-stream`，本应用已一并支持；若仍选不到，可先在文件管理器里「用其他应用打开」再选择本应用。

**Q：破解到一半退到后台会中断吗？**
A：前台运行时持有唤醒锁（`FLAG_KEEP_SCREEN_ON`），锁屏或切后台可能被系统限制，建议保持应用在前台。

**Q：速度比电脑慢很多？**
A：正常。手机单核性能与持续散热能力都弱于 PC，AES 每候选还要做 1000 轮 PBKDF2，优先用字典而不是暴力破解。

**Q：安装时提示「应用未安装」？**
A：多为重复包名或系统拦截，先卸载旧版本再安装；debug 包与正式包签名不同，不能覆盖安装。

## 许可证

仅供学习与合法密码恢复用途。
