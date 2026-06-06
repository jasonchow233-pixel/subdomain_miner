# 🔍 Subdomain Miner / 子域挖掘机

**A powerful subdomain enumeration tool with ICP filing query support.**

**一款强大的子域名枚举工具，支持 ICP 备案查询。**

[![Python](https://img.shields.io/badge/Python-3.8+-blue.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Wordlist](https://img.shields.io/badge/Wordlist-15K%2B-orange.svg)](subdomains.txt)

---

## 🇨🇳 中文文档

### 简介

子域挖掘机是一款基于 Python 的子域名扫描工具，结合被动信息收集（证书透明度、DNS 区域传送）和主动暴力破解（15000+ 高质量字典），全面发现目标域名的子域名。同时支持 ICP 备案查询和企业工商信息查询。

### 功能特性

- 🎯 **多阶段扫描** - 证书透明度查询、DNS 区域传送、字典暴力破解、HTTP 状态探测
- 🎨 **颜色高亮** - 不同 HTTP 状态码用不同颜色显示（2xx 绿/3xx 黄/4xx 红/5xx 蓝）
- ⚡ **多线程并发** - DNS 和 HTTP 阶段独立线程数配置，支持高速扫描
- 📝 **实时输出** - 扫描结果实时写入文件，文件名自动包含域名和时间戳
- 🏢 **备案查询** - 查询域名 ICP 备案信息、企业法人、注册资本、联系方式等
- 📖 **大字典** - 内置 15000+ 高质量子域名字典，来自多源数据整合
- 📊 **结果导出** - 自动生成 TXT 和 JSON 格式结果文件

### 安装

```bash
# 克隆仓库
git clone https://github.com/YOUR_USERNAME/subdomain-miner.git
cd subdomain-miner

# 安装依赖
pip3 install -r requirements.txt
```

### 快速开始

```bash
# 基本扫描
python3 subdomain_miner.py example.com

# 高速扫描
python3 subdomain_miner.py example.com -t 100

# 查询域名备案信息
python3 subdomain_miner.py example.com --icp

# 查询备案企业详细信息（法人/注册资本/联系方式）
python3 subdomain_miner.py example.com --icp --company

# 仅查备案（跳过扫描）
python3 subdomain_miner.py example.com --icp --no-brute --no-crtsh --no-zone --no-http
```

### 参数说明

| 参数 | 说明 | 默认值 |
|------|------|--------|
| `domain` | 目标域名 | 必填 |
| `-w, --wordlist` | 子域名字典路径 | `subdomains.txt` |
| `-t, --threads` | 全局线程数 | 50/20 |
| `--dns-threads` | DNS 暴力破解线程数 | 50 |
| `--http-threads` | HTTP 探测线程数 | 20 |
| `--timeout` | HTTP 请求超时（秒） | 5 |
| `--dns-timeout` | DNS 解析超时（秒） | 3 |
| `--no-crtsh` | 跳过证书透明度查询 | - |
| `--no-zone` | 跳过 DNS 区域传送 | - |
| `--no-http` | 跳过 HTTP 探测 | - |
| `--no-brute` | 跳过字典暴力破解 | - |
| `-o, --output` | 结果输出目录 | `output` |
| `--icp` | 查询 ICP 备案信息 | - |
| `--company` | 查询企业工商信息 | - |

### 字典来源

| 来源 | 说明 |
|------|------|
| SecLists top 5000 | GitHub 最常用子域名排名 |
| SecLists namelist | 补充更多真实子域名前缀 |
| 基础设施/网络 | DNS/VPN/代理/监控/数据库等 |
| DevOps/CI/CD | Jenkins/GitLab/K8s/构建部署等 |
| CMS/开源系统 | WordPress/DedeCMS/Discuz/Shopify 等 |
| 安全/漏洞 | phpMyAdmin/Elasticsearch/子域名接管等 |
| 中文拼音 | 城市/行业/系统/业务等 400+ 条 |
| 英文常见词 | 自然/动物/神话/城市/科技等 |
| 编号变体 | api-dev/cn-api/web1 等组合变体 |
| 云服务/SaaS | AWS/Azure/阿里云/腾讯云等 |

### 输出示例

```
╔══════════════════════════════════════════════╗
║         子 域 挖 掘 机  v1.0                ║
║       Subdomain Miner / Enumerator          ║
╚══════════════════════════════════════════════╝

[*] 目标域名: example.com
[*] 线程配置: DNS=50, HTTP=20
[*] 超时配置: DNS=3s, HTTP=5s

  [✓] 实时结果文件: output/example_com_20260606_120000.txt

[1] 证书透明度查询...
  [+] 发现: www.example.com
  [+] 发现: mail.example.com
  [+] 发现: api.example.com

[2] DNS 区域传送...
  [!] 区域传送失败: 拒绝

[3] 字典暴力破解 (15043 个条目)...
  进度: [████████████████████████████████████████████████████] 100% (15043/15043)

======================================================================
  扫描结果汇总 - example.com
======================================================================

  --- HTTP 200 (5个) ---
  [✓] www.example.com  (93.184.216.34)  [HTTP 200]
  [✓] mail.example.com  (93.184.216.35)  [HTTP 200]
```

### 注意事项

- 备案查询使用接口盒子免费 API，公共 KEY 有频次限制
- 如需高频使用，请到 [接口盒子](https://cn.apihz.cn) 注册获取独立 ID/KEY
- 获取独立 KEY 后，修改 `subdomain_miner.py` 中的 `88888888` 为你的 ID 和 KEY

---

## 🇺🇸 English Documentation

### Introduction

Subdomain Miner is a Python-based subdomain enumeration tool that combines passive information gathering (Certificate Transparency, DNS Zone Transfer) with active brute-force (15000+ high-quality wordlist) to comprehensively discover subdomains of a target domain. It also supports ICP filing query and enterprise business information lookup.

### Features

- 🎯 **Multi-stage scanning** - Certificate Transparency, DNS Zone Transfer, Dictionary Brute-force, HTTP Status Detection
- 🎨 **Color-coded output** - Different HTTP status codes displayed in different colors (2xx Green/3xx Yellow/4xx Red/5xx Blue)
- ⚡ **Multi-threaded** - Independent thread configuration for DNS and HTTP stages, supports high-speed scanning
- 📝 **Real-time output** - Results written to files in real-time, filenames include domain and timestamp
- 🏢 **ICP Filing Query** - Query domain ICP filing info, corporate legal person, registered capital, contact details
- 📖 **Large wordlist** - Built-in 15000+ high-quality subdomain dictionary from multi-source data integration
- 📊 **Result export** - Automatically generates TXT and JSON result files

### Installation

```bash
# Clone the repository
git clone https://github.com/YOUR_USERNAME/subdomain-miner.git
cd subdomain-miner

# Install dependencies
pip3 install -r requirements.txt
```

### Quick Start

```bash
# Basic scan
python3 subdomain_miner.py example.com

# High-speed scan
python3 subdomain_miner.py example.com -t 100

# Query ICP filing info
python3 subdomain_miner.py example.com --icp

# Query enterprise details (legal person / registered capital / contacts)
python3 subdomain_miner.py example.com --icp --company

# Query filing only (skip scanning)
python3 subdomain_miner.py example.com --icp --no-brute --no-crtsh --no-zone --no-http
```

### Arguments

| Argument | Description | Default |
|----------|-------------|---------|
| `domain` | Target domain | Required |
| `-w, --wordlist` | Wordlist file path | `subdomains.txt` |
| `-t, --threads` | Global thread count | 50/20 |
| `--dns-threads` | DNS brute-force threads | 50 |
| `--http-threads` | HTTP probe threads | 20 |
| `--timeout` | HTTP request timeout (seconds) | 5 |
| `--dns-timeout` | DNS resolve timeout (seconds) | 3 |
| `--no-crtsh` | Skip Certificate Transparency | - |
| `--no-zone` | Skip DNS Zone Transfer | - |
| `--no-http` | Skip HTTP probing | - |
| `--no-brute` | Skip dictionary brute-force | - |
| `-o, --output` | Output directory | `output` |
| `--icp` | Query ICP filing info | - |
| `--company` | Query enterprise info | - |

### Wordlist Sources

| Source | Description |
|--------|-------------|
| SecLists top 5000 | GitHub's most common subdomain ranking |
| SecLists namelist | Additional real-world subdomain prefixes |
| Infrastructure/Network | DNS/VPN/Proxy/Monitoring/Database etc. |
| DevOps/CI/CD | Jenkins/GitLab/K8s/Build/Deploy etc. |
| CMS/Open Source | WordPress/DedeCMS/Discuz/Shopify etc. |
| Security/Vulnerability | phpMyAdmin/Elasticsearch/Subdomain Takeover etc. |
| Chinese Pinyin | Cities/Industries/Systems/Business 400+ entries |
| Common English Words | Nature/Animals/Mythology/Cities/Tech etc. |
| Numbered Variants | api-dev/cn-api/web1 combinations |
| Cloud/SaaS | AWS/Azure/Alibaba Cloud/Tencent Cloud etc. |

### Output Example

```
╔══════════════════════════════════════════════╗
║         Subdomain Miner  v1.0               ║
║       Subdomain Miner / Enumerator          ║
╚══════════════════════════════════════════════╝

[*] Target: example.com
[*] Thread config: DNS=50, HTTP=20
[*] Timeout config: DNS=3s, HTTP=5s

  [✓] Real-time file: output/example_com_20260606_120000.txt

[1] Certificate Transparency...
  [+] Found: www.example.com
  [+] Found: mail.example.com
  [+] Found: api.example.com

[2] DNS Zone Transfer...
  [!] Zone transfer failed: Refused

[3] Dictionary Brute-force (15043 entries)...
  Progress: [████████████████████████████████████████████████████] 100% (15043/15043)
```

### Notes

- ICP filing query uses the free API from apihz.cn with rate-limited public keys
- For high-frequency usage, register at [apihz.cn](https://cn.apihz.cn) to get your own ID/KEY
- After getting your own KEY, replace `88888888` in `subdomain_miner.py` with your ID and KEY

---

## License

MIT License
