# Security Indication 用户面安全指示服务

## 1. 概述

Security Indication 服务提供 Web UI 界面，用于配置 N3/N9 接口的完整性保护和机密性保护需求。用户选择 IP 地址并配置安全指示后，系统自动生成并应用 IPsec (strongSwan) 配置，实现用户面数据的安全保护。

### 1.1 协议依据

- **3GPP TS 29.244** - Interface between the Control Plane and the User Plane nodes
- **Clause 8.2.219** - Security Indication IE 定义

### 1.2 功能特性

| 特性 | 描述 |
|------|------|
| IP 自动枚举 | 自动检测本机所有可用 IP 地址 |
| 安全指示配置 | 支持 required/preferred/not-needed 三种安全级别 |
| 安全级别判定 | 自动计算 High/Medium/Low 安全级别 |
| IPsec 生成 | 自动生成 strongSwan ipsec.conf 和 ipsec.secrets |
| 一键应用 | 写入配置并重载 IPsec，立即启用安全保护 |

---

## 2. 快速启动

### 2.1 编译

```bash
cd securityIndicationService
go build -o security-indicator ./cmd/server
```

### 2.2 启动服务

```bash
# 默认端口 8080
./security-indicator server

# 指定端口
./security-indicator server --port 8888

# 禁用自动重载 IPsec
./security-indicator server --no-reload
```

启动后显示：

```
🚀 Security Indication UI 正在启动...
   监听端口: :8080

   访问地址:
     http://10.18.1.87:8080
     http://192.168.11.14:8080
     ...
```

### 2.3 访问 Web UI

打开浏览器访问 `http://<服务器IP>:8080`

---

## 3. 协议规范

### 3.1 IE 编码格式

```
                     Bits
Octets   8   7   6   5   4   3   2   1
  1-2              Type = 32766 (0x7FFE)
  3-4              Length = n
  5      Spare | Integrity  | Confidentiality | Spare
               | Protection | Protection      |
               | Indication | Indication      |
         x x   |  bit7 bit6 |   bit5 bit4     | x x
```

### 3.2 指示值定义

| 值 | 二进制 | 完整性保护含义 | 机密性保护含义 |
|----|--------|----------------|----------------|
| 0 | 00 | 不需要 (not needed) | 不需要 (not needed) |
| 1 | 01 | 必需 (required) | 必需 (required) |
| 2 | 10 | 首选 (preferred) | 首选 (preferred) |

### 3.3 语义说明

**完整性保护指示 (Integrity Protection Indication)**
- `00 (not needed)`: 用户平面可以使用或不使用完整性保护
- `01 (required)`: 用户平面**必须**使用完整性保护
- `10 (preferred)`: 用户平面**应优先**使用完整性保护

**机密性保护指示 (Confidentiality Protection Indication)**
- `00 (not needed)`: 用户平面可以使用或不使用机密性保护
- `01 (required)`: 用户平面**必须**使用机密性保护
- `10 (preferred)`: 用户平面**应优先**使用机密性保护

---

## 4. Web UI 使用指南

### 4.1 界面概览

```
┌─────────────────────────────────────────────────────────┐
│  🛡️ Security Indication                                 │
│  用户面安全指示服务 - 3GPP TS 29.244 Clause 8.2.219      │
│                                                         │
│  ┌─────────┐  ┌─────────┐  ┌─────────┐                 │
│  │可用 IP  │  │安全级别  │  │协议规范  │                 │
│  │   11    │  │  High   │  │TS 29.244│                 │
│  └─────────┘  └─────────┘  └─────────┘                 │
├─────────────────────────────────────────────────────────┤
│  ⚙️ 配置 N3/N9 安全指示                                  │
│                                                         │
│  🔐 Security Indication IE (Type = 32766)               │
│  ┌──────────────────────┬──────────────────────┐       │
│  │ Integrity Protection │ Confidentiality      │       │
│  │ [required ▼]         │ [required ▼]         │       │
│  └──────────────────────┴──────────────────────┘       │
│                                                         │
│  🖥️ 本地 IP          🌐 对端 IP                         │
│  [10.18.1.87 ▼]      [________________]                │
│                                                         │
│  📡 N3 子网           🔗 N9 子网                         │
│  [________________]  [________________]                 │
│                                                         │
│  🔑 IPsec 配置                                          │
│  PSK | 连接名称 | IKE 算法 | ESP 算法 | 输出目录         │
│                                                         │
│  [📋 预览配置] [⬇️ 下载 JSON] [🚀 应用配置并启用安全保护] │
├─────────────────────────────────────────────────────────┤
│  📄 生成的配置                                           │
│  - Security Indication JSON                             │
│  - strongSwan ipsec.conf                                │
│  - strongSwan ipsec.secrets                             │
└─────────────────────────────────────────────────────────┘
```

### 4.2 配置步骤

1. **选择安全指示**
   - Integrity Protection: 选择完整性保护级别
   - Confidentiality Protection: 选择机密性保护级别
   - 页面顶部会自动显示计算出的安全级别 (High/Medium/Low)

2. **配置 IP 地址**
   - 本地 IP: 从下拉列表选择本机 IP（自动枚举）
   - 对端 IP: 输入 IPsec 隧道对端地址
   - N3/N9 子网: 可选，指定需要保护的子网

3. **配置 IPsec 参数**
   - PSK: 预共享密钥（必填，用于 IKEv2 认证）
   - 连接名称: 默认 `n3n9-security`
   - IKE/ESP 算法: 使用默认值或自定义

4. **应用配置**
   - 点击「预览配置」查看生成的配置
   - 点击「应用配置并启用安全保护」写入配置并启用 IPsec

### 4.3 安全级别判定

| 安全级别 | 条件 | 说明 |
|---------|------|------|
| **High** | integrity=required AND confidentiality=required | 最高安全，必须启用完整性和加密 |
| **Medium** | 任一为 required 或 preferred | 中等安全，优先启用保护 |
| **Low** | 两者都为 not-needed | 低安全，可不启用保护 |

---

## 5. 完整性保护与机密性保护详解

### 5.1 完整性保护 (Integrity Protection)

**目的**: 防止用户面数据在传输过程中被篡改

**实现方式**:
- 使用消息认证码 (MAC) 对数据进行完整性校验
- 算法: NIA1 (128-EEA1), NIA2 (128-EEA2), NIA3 (128-EEA3)

**工作原理**:
```
发送方:
┌──────────┐     ┌──────────┐     ┌──────────────────┐
│ 用户数据  │ ──► │ MAC 计算  │ ──► │ 数据 + MAC 标签   │
└──────────┘     └──────────┘     └──────────────────┘
                      ▲
                      │
                 完整性密钥 (KUPint)

接收方:
┌──────────────────┐     ┌──────────┐     ┌──────────┐
│ 数据 + MAC 标签   │ ──► │ MAC 验证  │ ──► │ 验证结果  │
└──────────────────┘     └──────────┘     └──────────┘
                              ▲
                              │
                         完整性密钥 (KUPint)
```

### 5.2 机密性保护 (Confidentiality Protection)

**目的**: 防止用户面数据在传输过程中被窃听

**实现方式**:
- 使用加密算法对数据进行加密
- 算法: NEA1 (128-EEA1), NEA2 (128-EEA2), NEA3 (128-EEA3)

**工作原理**:
```
发送方:
┌──────────┐     ┌──────────┐     ┌──────────┐
│ 明文数据  │ ──► │   加密    │ ──► │ 密文数据  │
└──────────┘     └──────────┘     └──────────┘
                      ▲
                      │
                 加密密钥 (KUPenc)

接收方:
┌──────────┐     ┌──────────┐     ┌──────────┐
│ 密文数据  │ ──► │   解密    │ ──► │ 明文数据  │
└──────────┘     └──────────┘     └──────────┘
                      ▲
                      │
                 加密密钥 (KUPenc)
```

### 5.3 N3/N9 接口安全实现

在 UPF 层面，安全保护通过 IPsec 实现:

```
                    ┌─────────────────────────────────┐
                    │            UPF                  │
                    │  ┌─────────────────────────┐    │
                    │  │    Security Gateway     │    │
                    │  │   (IPsec Termination)   │    │
                    │  └───────────┬─────────────┘    │
                    │              │                  │
                    │   ┌──────────┴──────────┐       │
                    │   │                     │       │
                    │   ▼                     ▼       │
                    │ ┌────────┐         ┌────────┐   │
                    │ │Secure  │         │NonSecure│  │
                    │ │N3 Port │         │N3 Port │   │
                    │ │y.y.y.1 │         │x.x.x.1 │   │
                    │ └────┬───┘         └────┬───┘   │
                    └──────┼──────────────────┼───────┘
                           │                  │
                     IPsec Tunnel        Plain GTP-U
                           │                  │
                           ▼                  ▼
                    ┌──────────┐        ┌──────────┐
                    │ gNB with │        │ gNB w/o  │
                    │ IPsec    │        │ IPsec    │
                    └──────────┘        └──────────┘
```

---

## 6. API 接口

### 6.1 获取本机网卡 IP

```
GET /api/interfaces
```

响应示例：

```json
[
  {
    "name": "ens33",
    "addresses": ["10.18.1.87", "192.168.11.14"]
  },
  {
    "name": "docker0",
    "addresses": ["172.17.0.1"]
  }
]
```

### 6.2 生成并应用配置

```
POST /api/generate
Content-Type: application/json
```

请求体：

```json
{
  "localIp": "10.18.1.87",
  "remoteIp": "10.18.1.100",
  "n3Ip": "10.0.0.0/24",
  "n9Ip": "10.0.1.0/24",
  "integrity": "required",
  "confidentiality": "required",
  "psk": "mySecretKey123",
  "connectionName": "n3n9-security",
  "ike": "aes256-sha256-modp2048",
  "esp": "aes256-sha256",
  "outputDir": "/etc/ipsec.d",
  "apply": true
}
```

响应示例：

```json
{
  "config": { ... },
  "strongswanConf": "config setup\n    uniqueids=no\n\nconn n3n9-security\n    ...",
  "strongswanPsk": "10.18.1.87 10.18.1.100 : PSK \"mySecretKey123\"\n",
  "applied": true,
  "appliedConfPath": "/etc/ipsec.d/ipsec.conf",
  "appliedPskPath": "/etc/ipsec.d/ipsec.secrets",
  "reloadAttempted": true,
  "reloadSucceeded": true,
  "reloadMessage": "ipsec restart triggered"
}
```

---

## 7. 生成的 strongSwan 配置示例

### 7.1 ipsec.conf

```
config setup
    uniqueids=no

conn n3n9-security
    keyexchange=ikev2
    auto=add
    type=tunnel
    authby=psk
    left=10.18.1.87
    right=10.18.1.100
    leftid=10.18.1.87
    rightid=10.18.1.100
    leftsubnet=10.0.0.0/24
    rightsubnet=10.0.1.0/24
    ike=aes256-sha256-modp2048
    esp=aes256-sha256
    leftauth=psk
    rightauth=psk
```

### 7.2 ipsec.secrets

```
10.18.1.87 10.18.1.100 : PSK "mySecretKey123"
```

---

## 8. 手动部署

如需手动部署生成的配置：

```bash
# 复制配置文件
sudo cp ./output/ipsec/ipsec.conf /etc/ipsec.conf
sudo cp ./output/ipsec/ipsec.secrets /etc/ipsec.secrets

# 设置权限
sudo chmod 600 /etc/ipsec.secrets

# 重启 strongSwan
sudo ipsec restart

# 查看状态
sudo ipsec statusall

# 查看 SA 信息
sudo ipsec status
```

---

## 9. 项目结构

```
securityIndicationService/
├── cmd/
│   └── server/
│       └── main.go          # 入口，启动 banner
├── internal/
│   └── server/
│       └── server.go        # API 处理逻辑
├── web/
│   └── index.html           # Web UI
├── go.mod
├── security-indicator       # 编译后的可执行文件
└── README.md                # 本文档
```

---

## 10. 命令行参数

| 参数 | 默认值 | 说明 |
|------|--------|------|
| `--port` | 8080 | 监听端口 |
| `--static` | web | 静态文件目录 |
| `--no-reload` | false | 写入配置后不执行 `ipsec restart` |

---

## 11. 依赖

- Go 1.22+
- strongSwan（如需自动应用 IPsec 配置）

---

## 12. 参考文档

1. **3GPP TS 29.244** - Interface between the Control Plane and the User Plane nodes (Clause 8.2.219)
2. **3GPP TS 33.501** - Security architecture and procedures for 5G System
3. **3GPP TS 23.502** - Procedures for the 5G System (5GS)
4. **strongSwan Documentation** - https://wiki.strongswan.org/

---

## 13. 许可证

MIT License
