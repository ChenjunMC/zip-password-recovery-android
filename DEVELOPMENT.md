# 开发文档

面向修改代码、构建 APK 的人。只想用工具的话看 [README.md](README.md)。

## 环境

JDK 17、Android SDK Platform 34 与 Build-Tools 34.0.0。Gradle 走仓库自带的 wrapper，无需本机预装。

`minSdk 26`（Android 8.0）/ `targetSdk 34` / `compileSdk 34`，Kotlin + JVM target 17。

## 构建

```bash
./gradlew :app:assembleDebug
```

产物在 `app/build/outputs/apk/debug/app-debug.apk`。

`release` 变体已开 R8（`isMinifyEnabled` + `isShrinkResources`）：

```bash
./gradlew :app:assembleRelease
```

但仓库没有配置正式签名，release 产物需要自行补 `signingConfig` 才能安装，当前发布用的是 debug 包。

## 模块

| 模块 | 说明 |
|------|------|
| `:core` | 纯 Kotlin 破解引擎，只依赖 `kotlinx-coroutines-core`，不依赖 Android，可直接在 JVM 上跑测试 |
| `:app` | Material 3 界面（ViewBinding），SAF 选文件，协程驱动引擎，前台服务保活 |

`:core` 主要文件：

| 文件 | 职责 |
|------|------|
| `ZipLayout.kt` | 解析 EOCD / EOCD64 与中央目录，产出 `ZipEntryLayout`（数据偏移、压缩方式、加密类型、CRC、尺寸） |
| `ZipInspector.kt` | 判定加密类型，挑选校验代价最小的条目；优先 deflate 条目，全为空加密条目时抛 `ZipFormatException` |
| `FastChecker.kt` | 校验热路径：ZipCrypto 密钥流与 AES PBKDF2 均为自实现，缓冲区构造时一次分配 |
| `ZipCracker.kt` | 线程池与块分发、进度节流上报、取消与结果收敛 |
| `BruteForceProducer.kt` | 暴力候选生成，逐位进位，不产生中间 `CharArray` |
| `Model.kt` | `ZipTarget` / `DictConfig` / `BruteForceConfig` / 进度与结果数据类 |

## 验证原理

- **ZipCrypto**：自实现密钥流（3 个 32 位寄存器 + CRC 查表），只解 12 字节加密头比对最后一字节校验位，
  误判率 1/256；命中后若目标条目是 deflate，先用 `Inflater` 试解，连续解出 64 字节以上才定案，
  否则退回整包解压算 CRC-32
- **AES**：自实现 PBKDF2-HMAC-SHA1（1000 轮，复用 `Mac` 实例）派生 `2×keyLen+2` 字节密钥材料，
  比对末尾 2 字节验证码，误判率 1/65536，再由 HMAC-SHA1-80 复核
- **调度**：候选按 512 个一块，经容量 32 的 `ArrayBlockingQueue` 分发给工作线程；
  每个工作线程持有独立的 `RandomAccessFile` 与 16KB 复用缓冲，内存占用与包大小无关
- **速度上限**：ZipCrypto 单次尝试约 1.5µs，线程增加收益有限；AES 受 1000 轮 PBKDF2 限制，
  每候选固定开销无法绕过，线程数才是主要旋钮

## 测试

`:core` 的测试需要真实加密样本，先生成：

```bash
pip install pyzipper
python core/src/test/samples/make_samples.py
./gradlew :core:test
```

共 17 个用例：

- `ZipCrackerTest`（11 个）：三种加密下的字典命中、暴力破解命中、未命中收敛、候选分发完整性
- `CrossCheckTest`（6 个）：用 zip4j 交叉验证自实现的 CRC-32 / HMAC-SHA1-80 结论，
  检查 1/256 预筛误判能否被完整校验兜住，以及空加密条目会被明确拒绝

`zip4j` 仅存在于 `testImplementation`，运行时不带这个依赖（省约 600KB）。

## 性能演进

### v1.1：消除卡死

v1.0 的症状是跑大字典时界面「卡死」。根因不在 CPU 而在内存分配：每试一个密码都要新建 64KB 缓冲区，
并交给 zip4j 重建解密流，在 ART 上直接触发 GC 风暴，主线程被拖到无响应。

改法：

| 改动 | 效果 |
|------|------|
| 自解析中央目录，运行时移除 zip4j | 结构只读一次，省掉约 600KB 依赖与每候选的对象分配 |
| 零分配预筛 | ZipCrypto 只解 12 字节头；AES 只做 PBKDF2 比对 2 字节验证码；缓冲区一次分配、循环内只做整数运算 |
| 两级校验 | 预筛命中后 deflate 先试解一段（把 1/256 再筛掉三个数量级），再解全流算 CRC；AES 用 HMAC 复核 |
| 计数按批刷入 | 尝试数每 1024 次写一次 `AtomicLong`，不再每密码一次 CAS |
| 暴力生成逐位进位 | 省掉每候选一次除法与 `CharArray` 分配 |
| 字典流式读取 | 去掉 `readLines()` 全量载入与逐行正则分词 |

JVM 实测（5 核，纯引擎，非手机）：

| 场景 | v1.0（zip4j） | v1.1（自实现） |
|------|---------------|----------------|
| ZipCrypto · 10MB 包（20 万条） | 1.0 秒 | 0.31 秒 |
| ZipCrypto · 2KB 小包（20 万条） | 约 1 秒 | 0.18 秒 |
| AES-256 · 10MB（2 万条） | 4.5 秒 | 4.0 秒 |

### 已知的边界

- **AES 无法再快**：1000 轮 PBKDF2 是格式规定，每候选的固定开销绕不过去
- **手机散热与大核数量**：线程上限设 8、默认 `min(核数, 4)`，再高只会互相抢核并触发降频
- **单一 STORE 大包**：1/256 的误判没有压缩冗余可排除，只能整包算 CRC，速度明显下降
- **空加密条目**：包内所有加密条目都是 0 字节时没有任何可校验的数据，引擎会明确报错而不是误判为未加密

## 发布流程

推送 `v*` 标签触发 [`.github/workflows/android.yml`](.github/workflows/android.yml)：

```bash
git tag -a v1.2 -m "v1.2" && git push origin v1.2
```

工作流依次：装 JDK 17 → 配置 SDK（platform 34 / build-tools 34.0.0）→ 生成测试样本 →
`:core:test` → `:app:assembleDebug` → 重命名 APK → 用 `aapt2 dump badging` 打印包信息、
`apksigner verify --print-certs` 校验签名 → 上传 Artifacts → tag 触发时创建 Release。

发版前同步这几处版本号：

- `app/build.gradle.kts` 的 `versionCode` / `versionName`
- README 的「当前版本」、下载文件名与更新记录
- Release 说明（当前由 `generate_release_notes` 自动生成，可按需改为手写）

> 踩过的坑：不要用 `android-actions/setup-android`。它自带的 cmdline-tools 16.0 移除了 `tools` 包，
> 安装阶段直接失败。现在改为复用 runner 预装的 SDK，再用 `sdkmanager` 补齐 platform 与 build-tools。

## 签名

当前 APK 用 **debug 签名**（Gradle 自动生成的调试密钥），只能自用与测试：

- 不同机器、不同 Android Gradle Plugin 版本生成的调试密钥不同，升级后可能无法覆盖安装
- 调试密钥有有效期，长期分发不可靠
- 不能上架任何应用商店

长期分发或上架时自建 keystore：

```bash
keytool -genkeypair -v -keystore release.jks -alias ziprecover \
  -keyalg RSA -keysize 2048 -validity 10000
```

`app/build.gradle.kts` 中补：

```kotlin
android {
    signingConfigs {
        create("release") {
            storeFile = file(System.getenv("ZR_KEYSTORE") ?: "release.jks")
            storePassword = System.getenv("ZR_STORE_PASSWORD")
            keyAlias = "ziprecover"
            keyPassword = System.getenv("ZR_KEY_PASSWORD")
        }
    }
    buildTypes {
        release {
            signingConfig = signingConfigs.getByName("release")
        }
    }
}
```

CI 上把 keystore 转 base64 存进 Secrets，构建前还原成文件即可。**keystore 与密码不要提交进仓库。**

需要说明的是，Android 侧载与 Windows 不同：自签名 APK 不需要证书信任链，安装时不会因为「签名不受信任」
被拦；Play 保护机制提示的是「来源不明 / 未在商店登记」，与证书本身无关，换正式签名也不会消除这条提示。
