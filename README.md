# D-Soter Zygisk Forge

> Break the chain. Forge the trust. Make broken Soter look alive again.

**D-Soter** 是一个面向 `com.tencent.soter.soterserver` 的 Zygisk 原生模块，用于在 Soter 服务进程内接管 Tencent Soter AIDL 通信链路，直接伪造健康的 Soter/ASK 响应，解决部分设备在 BL 解锁、TEE/ASK 损坏、厂商 Soter TA 异常后出现的 **TEE 环境不可信** 检测问题。

它不是隐藏包名、冻结服务、伪装不存在，也不是粗暴屏蔽检测点。D-Soter 选择在更靠近真实调用链的位置工作：

```text
App -> com.tencent.soter.soterserver.ISoterService -> vendor Soter HAL -> TEE
```

D-Soter 将链路改写为：

```text
App -> com.tencent.soter.soterserver.ISoterService -> D-Soter Forge -> healthy Soter response
```

## Features

- Zygisk 注入 `com.tencent.soter.soterserver`
- 进程内 hook Binder read path
- 精准匹配 `com.tencent.soter.soterserver.ISoterService` descriptor
- Forge Soter AIDL transaction `1..13`
- 伪造 ASK / AuthKey / Session / Signature / DeviceId 等健康返回
- 避免请求继续落入真实 `vendor.qti.hardware.soter-service`
- 避免 `check ASK send failed` / `Generate ASK send failed` 暴露真实 TEE 异常

## Why

部分 Android 设备在解锁、刷机、系统迁移或厂商密钥状态异常后，Soter TA 中的 ASK 状态会损坏。典型表现：

```text
check ASK send cmd failed
rsp->status: -5

Generate ASK send cmd failed
rsp->status: -20
```

这类问题通常不在 Java 层，也不在 KeyMint attestation 层，而是在厂商 Soter HAL / TEE TA 路径上。传统 root daemon 方案需要从外部 bind `SoterService`，但在 Android 16 / OPlus 等系统上可能被 AMS 拒绝：

```text
Unable to find app for caller ... when binding service
```

D-Soter 避开外部 bind：直接进入 `soterserver` 进程内部，在 Binder 事务到达服务实现前完成伪造。

## Target

```text
package: com.tencent.soter.soterserver
service: com.tencent.soter.soterserver.SoterService
descriptor: com.tencent.soter.soterserver.ISoterService
```

## Build

环境：

- Android SDK
- Android NDK 27.3.13750724
- JDK 21
- Gradle Wrapper

构建：

```powershell
cd D:\develop\soter\D-soter
$env:JAVA_HOME='C:\Program Files\Eclipse Adoptium\jdk-21.0.11.10-hotspot'
$env:PATH="$env:JAVA_HOME\bin;$env:PATH"
.\gradlew.bat :module:assembleRelease
```

打包产物位于：

```text
dist/D-Soter-Zygisk-0.1.2.zip
```

## Install

```sh
adb push dist/D-Soter-Zygisk-0.1.2.zip /data/local/tmp/
adb shell su -c 'ksud module install /data/local/tmp/D-Soter-Zygisk-0.1.2.zip'
adb reboot
```

## Verify

启动目标检测 App 后查看：

```sh
adb shell su -c "logcat -d -v time | grep -Ei 'D-Soter|hijacked Soter|forged Soter|check ASK|Generate ASK|rsp->status'"
```

成功时应看到：

```text
D-Soter: loaded in com.tencent.soter.soterserver
D-Soter: Soter Zygisk forge installed on libbinder
D-Soter: hijacked Soter tx ... code=3
D-Soter: forged Soter tx code=3
D-Soter: forged Soter tx code=2
D-Soter: forged Soter tx code=4
```

并且不应再看到：

```text
check ASK send cmd failed
Generate ASK send cmd failed
rsp->status: -5
rsp->status: -20
```

## Design

D-Soter 在 `com.tencent.soter.soterserver` 中 hook `ioctl(BINDER_WRITE_READ)`，解析 Binder driver 返回的 `BR_TRANSACTION / BR_TRANSACTION_SEC_CTX`，并仅在满足以下条件时接管：

1. transaction code 位于 Soter AIDL `1..13`
2. parcel 中包含 `com.tencent.soter.soterserver.ISoterService`

命中后将 transaction target 改写到模块内的 forge stub，由 stub 按 Tencent Soter AIDL 返回结构生成健康响应。

## Author

**ajfkdk**

## Status

Experimental but sharp.

Built for the devices where the TEE is broken, the detector is loud, and the usual tricks are too boring.
