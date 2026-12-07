# 压缩包密码恢复工具 · Android 版

by ChenjunMC and WorkBuddy

桌面版 [zip-password-recovery](https://github.com/ChenjunMC/zip-password-recovery) 的 Android 移植:
在手机上恢复 ZIP 压缩包密码,支持字典攻击与多线程暴力破解。

> ⚠️ **合法使用声明**:本工具仅用于恢复您本人拥有、或已获得明确合法授权的压缩包密码。
> 未经授权破解他人文件可能违反法律,使用者需自行承担全部责任。

## 功能

- 支持 ZIP 传统加密(ZipCrypto)与 WinZip AES-128/192/256 加密
- 自动识别加密类型,并智能选取体积最小的加密条目做验证,速度最快
- **字典攻击**:内置常用密码字典、自选本地字典文件、一键下载 SecLists 公开字典
- **暴力破解**:自定义字符集(数字/小写/大写/符号/自定义)与长度范围
- 多线程加速(1–32 线程,默认 CPU 核数),实时显示进度、速度与用时
- 找回密码一键复制;首次启动展示合法使用声明

## 构建

需要 JDK 17 与 Android SDK(API 34):

```bash
./gradlew :app:assembleDebug
```

APK 输出在 `app/build/outputs/apk/debug/app-debug.apk`。

也可以直接使用 GitHub Actions:每次推送自动构建,在 Actions 运行产物中下载 APK。

## 测试

核心破解引擎(`:core` 模块)不依赖 Android,可在任意 JVM 上运行单元测试:

```bash
pip install pyzipper
python core/src/test/samples/make_samples.py   # 生成已知密码的测试样本
./gradlew :core:test
```

## 技术说明

| 模块 | 说明 |
|------|------|
| `:core` | 纯 Kotlin 破解引擎:加密识别、字典/暴力候选生产、多线程调度,基于 [zip4j](https://github.com/srikanth-lingala/zip4j) 做密码验证 |
| `:app` | Android 界面(Material 3 + ViewBinding),SAF 选文件,协程驱动引擎 |

验证原理:

- **ZipCrypto**:错误密码在 12 字节加密头校验位即被拒绝(误判率 1/256,由 CRC-32 兜底)
- **AES**:PBKDF2-HMAC-SHA1(1000 轮)派生密钥的 2 字节验证码先行过滤(误判率 1/65536,由 HMAC-SHA1-80 兜底)
- 候选密码按块(2000 个/块)经有界队列分发给工作线程,内存占用恒定,找到即停

## 许可证

仅供学习与合法密码恢复用途。
