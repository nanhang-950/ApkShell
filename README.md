# ApkShell

Android APP 不落地加载壳自动加壳工具实现。 

## 原理

```
原始 APK
  │
  ├─ 1. apktool 反编译
  ├─ 2. AES-128-CBC 加密所有 classes*.dex → assets/
  ├─ 3. 植入壳 DEX (StubApplication)
  ├─ 4. 修改 AndroidManifest.xml (劫持 Application)
  ├─ 5. apktool 回编译
  └─ 6. 签名

运行时:
  StubApplication.onCreate()
    → 从 assets 读取加密 DEX
    → AES 解密 (内存中, 不落地)
    → InMemoryDexClassLoader 加载
    → 反射实例化原始 Application
    → 控制权移交
```

## 使用

### 加壳

```bash
# 基本用法
python3 main.py -i app.apk -o app_protected.apk

# 开启调试
python3 main.py -i app.apk --debug

# 跳过签名
python3 main.py -i app.apk --no-sign
```

### 依赖

| 工具 | 用途 |
|------|------|
| `apktool.jar` | APK 反编译/回编译 |
| `uber-apk-signer.jar` | APK 签名 |
| `keytool` | 生成签名证书 |

## 配置

命令行参数或 `config.json`:

| 参数 | 默认值 | 说明 |
|------|--------|------|
| `apktool_jar` | `apktool.jar` | apktool 路径 |
| `signer_jar` | `apksigner.jar` | 签名工具路径 |
| `shell_dex` | `shell_files/classes.dex` | 壳 DEX 路径 |
| `shell_libs` | `shell_files/libs` | 壳 SO 库目录 |
| `temp_dir` | `apkDecompile` | 临时反编译目录 |
| `keystore_path` | `my-release-key.jks` | 签名证书 |
| `keystore_password` | `123456` | 证书密码 |
| `key_alias` | `my-key-alias` | 密钥别名 |
| `proxy_app_name` | `com.example.protect.StubApplication` | 壳 Application 类名 |
| `meta_key` | `APPLICATION_CLASS_NAME` | meta-data key |
| `sign_apk` | `true` | 是否签名 |
| `debug` | `false` | 是否开启 debuggable |

