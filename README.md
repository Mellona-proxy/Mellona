# Mellona

Mellona 是一个更轻量、更全面的边缘反向代理基础设施，专为现代云原生环境设计。

## 核心特性

### 基础流量引擎

- **反向代理 (Reverse Proxy)**：高性能 HTTP/HTTPS 流量转发，支持 WebSocket 及 gRPC。
- **重定向 (Redirect)**：灵活的 URL 重写与状态码重定向规则。
- **流转发 (Stream Forwarding)**：支持 TCP/UDP 四层协议的透明代理与转发。
- **自定义页面**：内置模板引擎，轻松定制 404、502、维护中等业务错误页。

### 高级调度与网络

- **负载均衡 (Load Balancing)**：支持轮询、加权、IP Hash 等多种后端节点调度算法。
- **动态域名解析 (DDNS)**：自动同步域名 IP，完美适配家庭宽带或动态公网 IP 环境。
- **访问控制列表 (ACL)**：基于 IP、地理位置、User-Agent 等多维度的精细化黑白名单拦截。
- **规则组 (Rule Groups)**：将 ACL 规则封装为可复用组，一键绑定到任意路由。

### 安全与可观测性

- **SSL/TLS 自动管理**：内置 ACME 客户端，支持 Let's Encrypt HTTP-01 / DNS-01 挑战，自动申请、续期、部署证书。
- **全量审计日志 (Audit Logs)**：100% 覆盖所有配置变更、用户登录及敏感操作，确保每一次修改都有迹可循，满足企业级合规要求。

### 全球化与扩展

- **多语言前端**：开箱即支持中文 / 英文界面无缝切换。
- **便捷的 i18n 扩展**：提供标准化的国际化开发接口与目录结构，开发者可快速接入日语、法语等任意第三方语言包，无需修改核心代码。

## 快速开始

### Docker（推荐）

**标准模式**（所有平台通用）：

```bash
docker run -d \
  --name mellona \
  --restart=always \
  -p 80:80 \
  -p 443:443 \
  -p 9000:9000 \
  -v /etc/mellona/data:/app/data \
  -v /etc/mellona/certs:/etc/certs \
  mellona/mellona:latest
```

**高性能模式**（仅限 Linux，四层转发无 NAT 损耗）：

```bash
docker run -d \
  --name mellona \
  --network=host \
  --restart=always \
  -v /etc/mellona/data:/app/data \
  -v /etc/mellona/certs:/etc/certs \
  mellona/mellona:latest
```

启动后访问 `http://<IP>:9000` 进入管理控制台，首次运行请留意容器日志获取初始管理员凭证。

| 端口 | 说明 |
|------|------|
| 80 | HTTP 入口 |
| 443 | HTTPS 入口 |
| 9000 | 管理控制台 & REST API |

### Docker Compose

```yaml
services:
  mellona:
    image: mellona/mellona:latest
    container_name: mellona
    restart: always
    ports:
      - "80:80"
      - "443:443"
      - "9000:9000"
    volumes:
      - /etc/mellona/data:/app/data
      - /etc/mellona/certs:/etc/certs
```

### 数据卷说明

| 宿主机路径 | 容器路径 | 说明 |
|------------|----------|------|
| `/etc/mellona/data` | `/app/data` | 持久化存储数据库、配置文件及审计日志 |
| `/etc/mellona/certs` | `/etc/certs` | SSL/TLS 证书挂载目录 |

## 配置

Mellona 可通过环境变量进行配置：

| 变量 | 默认值 | 说明 |
|------|--------|------|
| `MELLONA_DATA_DIR` | `/app/data` | 数据存储目录 |
| `MELLONA_DB_PATH` | `{data_dir}/mellona.db` | SQLite 数据库文件路径 |
| `MELLONA_API_ADDR` | `0.0.0.0:9000` | 管理 API 监听地址 |
| `MELLONA_HTTP_ADDR` | `0.0.0.0:80` | HTTP 监听地址 |
| `MELLONA_HTTPS_ADDR` | `0.0.0.0:443` | HTTPS 监听地址 |
| `MELLONA_LOG_LEVEL` | `info` | 日志级别：trace / debug / info / warn / error |
| `MELLONA_LOG_JSON` | `false` | 启用 JSON 结构化日志 |
| `MELLONA_AES_KEY` | — | AES 加密密钥（数据迁移时使用） |
| `CORS_ORIGINS` | — | 允许的 CORS 来源（逗号分隔） |

## 从源码构建

### 前置要求

- Rust 1.85+
- Node.js 20+
- cmake, clang, pkg-config, libssl-dev

### 构建

```bash
# 构建前端
cd frontend
npm ci
npm run build

# 构建后端
cd ..
cargo build --release
```

编译后的二进制位于 `target/release/mellona`，前端静态资源应放置于二进制同级目录的 `./dist/` 中。

### 运行

```bash
./target/release/mellona
```

## 项目结构

```
.
├── crates/
│   ├── core/     # 核心逻辑（代理、加密、负载均衡、规则）
│   ├── db/       # 数据库层（SQLite + DAO）
│   ├── proxy/    # HTTP/反向代理引擎（Pingora）
│   ├── stream/   # TCP/UDP 流代理
│   ├── acme/     # ACME 证书管理
│   ├── ddns/     # 动态 DNS 客户端
│   ├── api/      # REST API 处理器（Axum）
│   └── server/   # 服务入口与编排
├── frontend/     # React 管理界面
├── Dockerfile
└── Cargo.toml
```

## 参与贡献

我们欢迎任何形式的贡献！如果你希望为 Mellona 添加新的语言包，请在 `frontend/src/i18n` 目录下参考现有结构新增语言文件。

## License

本项目采用 [GNU Affero General Public License v3.0](LICENSE) 开源协议。
