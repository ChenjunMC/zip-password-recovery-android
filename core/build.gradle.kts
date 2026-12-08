plugins {
    kotlin("jvm")
}

dependencies {
    // 运行时不再依赖 zip4j:ZIP 结构解析与密码校验都走自实现,
    // 省掉约 600KB 体积和一大堆临时对象分配。
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.9.0")

    testImplementation(kotlin("test"))
    // 仅测试期用来交叉验证自实现的 CRC/HMAC 与成熟库结论一致
    testImplementation("net.lingala.zip4j:zip4j:2.11.5")
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

tasks.test {
    useJUnitPlatform()
    testLogging {
        events("passed", "failed", "skipped")
        showStandardStreams = true
    }
}
