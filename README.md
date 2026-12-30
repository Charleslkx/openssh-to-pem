# openssh-to-pem

将 OpenSSH 格式私钥（`-----BEGIN OPENSSH PRIVATE KEY-----`）转换为标准 PEM 格式（PKCS#8 或传统 OpenSSL PEM）的 Python 命令行工具。

---

## 1. 特性与支持矩阵

- **零依赖运行**：Python 3.9+ 标准库即可直接转换未加密私钥；处理加密私钥时自动优先使用已安装的 `cryptography` 库，未安装时无缝回退至系统 `ssh-keygen` 与 `openssl`（通过 `SSH_ASKPASS` 与环境变量传密，避免密码暴露在进程参数中）。
- **安全默认**：默认写入新文件（`<原文件名>.pem`），不修改原私钥；原子写入并强制设置 `0600` 权限；加密私钥默认保留原密码重新加密，需显式 `--decrypt` 才输出明文 PEM。
- **批量与管道**：支持目录扫描、递归转换、标准输入输出（`-` / `--stdout`）以及仅查看元数据（`--inspect`）。

| 算法 | PKCS#8（`--format pkcs8`，默认） | 传统 PEM（`--format traditional`） |
|---|---|---|
| RSA（`ssh-rsa`） | `BEGIN PRIVATE KEY` / `BEGIN ENCRYPTED PRIVATE KEY` | `BEGIN RSA PRIVATE KEY` |
| ECDSA（P-256 / P-384 / P-521） | `BEGIN PRIVATE KEY` / `BEGIN ENCRYPTED PRIVATE KEY` | `BEGIN EC PRIVATE KEY` |
| Ed25519（`ssh-ed25519`） | `BEGIN PRIVATE KEY` / `BEGIN ENCRYPTED PRIVATE KEY` | 不适用（协议无传统 PEM 格式） |
| DSA（`ssh-dss`） | `BEGIN PRIVATE KEY` / `BEGIN ENCRYPTED PRIVATE KEY` | `BEGIN DSA PRIVATE KEY` |

---

## 2. 安装与运行

### 2.1. 直接运行（无需安装依赖）

```bash
python3 openssh_to_pem.py ~/.ssh/id_ed25519
# 或
./openssh_to_pem.py ~/.ssh/id_ed25519
# 或以模块方式运行
python3 -m openssh_to_pem ~/.ssh/id_ed25519
```

### 2.2. 安装为全局命令行工具（可选）

```bash
# 仅使用标准库
uv tool install .

# 启用 cryptography 纯内存加解密后端（不依赖外部 ssh-keygen / openssl）
uv tool install ".[crypto]"
```

---

## 3. 常用示例

### 3.1. 基础转换

```bash
# 默认生成 ~/.ssh/id_ed25519.pem（PKCS#8 格式，0600 权限）
python3 openssh_to_pem.py ~/.ssh/id_ed25519

# 指定输出路径与传统 PEM 头（适用于仅认 BEGIN RSA PRIVATE KEY 的旧客户端）
python3 openssh_to_pem.py ~/.ssh/id_rsa -m traditional -o ./id_rsa_legacy.pem

# 标准输入输出管道
cat ~/.ssh/id_ed25519 | python3 openssh_to_pem.py - --stdout
```

### 3.2. 带密码私钥处理

```bash
# 默认保留原密码重新加密输出 PEM（交互式输入密码）
python3 openssh_to_pem.py ~/.ssh/id_rsa

# 从环境变量读取原密码，并导出为明文 PEM
KEY_PASS="old-pass" python3 openssh_to_pem.py ~/.ssh/id_rsa --passphrase-env KEY_PASS --decrypt

# 解密后用新密码重新加密（支持 --encrypt 交互输入或 --new-passphrase-file）
KEY_PASS="old-pass" NEW_PASS="new-pass" python3 openssh_to_pem.py ~/.ssh/id_ed25519 \
  --passphrase-env KEY_PASS --new-passphrase-env NEW_PASS -o ./id_ed25519_enc.pem
```

### 3.3. 批量转换与信息检查

批量转换前会检查路径冲突。多个输入指向同一输出，或输出会覆盖输入时，整批停止，`--force` 也不会跳过检查。原地转换需显式使用 `--in-place`。指定的新密码为空时停止转换。

```bash
# 扫描目录中的 OpenSSH 私钥（自动跳过 .pub、known_hosts、config 等非私钥文件）
python3 openssh_to_pem.py ~/.ssh --out-dir ./exported_pem

# 递归扫描子目录
python3 openssh_to_pem.py ./keys -r --out-dir ./exported_pem

# 仅查看密钥算法、加密状态、支持格式与注释
python3 openssh_to_pem.py ~/.ssh/id_ed25519 --inspect
python3 openssh_to_pem.py ~/.ssh --inspect --json
```

---

## 4. 退出码

| 退出码 | 含义 |
|---|---|
| `0` | 全部成功 |
| `1` | 转换失败（部分或全部文件失败、密码错误、目标已存在未加 `--force` 等） |
| `2` | 命令行参数组合非法 |
| `130` | 用户中断（Ctrl-C） |

---

## 5. 运行测试

```bash
python3 -m unittest discover -s tests -v
```

测试套件会通过 `ssh-keygen` 生成真实密钥（RSA / ECDSA P-256·384·521 / Ed25519，含明文与加密态），转换后使用 `openssl pkey`、`openssl rsa/ec -check` 与原公钥文件进行逐比特交叉验证。
