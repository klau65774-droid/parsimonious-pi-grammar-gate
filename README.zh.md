# parsimonious-pi-grammar-gate

[English](README.md) · [简体中文](README.zh.md) · [使用指南](docs/USAGE_GUIDE.md) · [API 契约](docs/API_CONTRACT.md) · [数据集说明](datasets/README.md) · [选题提案](docs/01_TOPIC_PROPOSAL.md) · [独立审计报告](docs/AUDIT_AND_TEST_REPORT.md)

**面向 Raspberry Pi 4B（4 GB RAM，Cortex-A72 ARM64）的纯 CPU 局部加固 PEG 文法门控、受限 SLM 工具调用与流式前缀校验引擎及 Apple HIG 控制台**——基于未修改的原版 [`erikrose/parsimonious`](https://github.com/erikrose/parsimonious) v0.11.0（`commit eb79639859a9`，MIT 协议）构建。

```mermaid
flowchart LR
    In["输入载荷 / SLM 流式 Token"] --> Adm["1. 准入防火墙<br/>反 Pickle + 严格 RFC-8259"]
    Adm --> Red["2. 15 类 OOD 凭证脱敏<br/>全跨度精准掩码"]
    Red --> Gov["3. Pi 4B 资源与温控守卫<br/>4 GB 上限 + 75°C/80°C 保护"]
    Gov --> VM["4. 迭代显式栈 PEG VM<br/>有界 LRU + 正则超时护栏"]
    Gov -.-> Base["未修改上游基线<br/>同屏对比回放"]
    VM --> WAL["5. SQLite WAL 持久审计<br/>journal_mode=WAL, synchronous=FULL"]
```

---

## 三层基准验证结果（`10/10` CI 门控全通过）

在仓库外部独立目录对 `1,387` 个 SHA-256 校验的开源数据集文件（`nst/JSONTestSuite` MIT、`toml-lang/toml-test` MIT、`ShishirPatil/gorilla` BFCL v4 Apache-2.0）进行校验和抽样评测，完整溯源哈希与源码指纹保存在 [docs/test_metrics.json](docs/test_metrics.json)。

时延来自本机 CPU。温控与内存阈值通过模拟输入验证，尚未在树莓派实机测量。JSONTestSuite 时延覆盖整个语法测试集。TOML-Lite 只支持部分 TOML 语法。

| 层级 | 测试基准 / 检查项 | 未修改上游基线 (`parsimonious`) | 加固 Pi Gate 引擎 | 核心结论 |
| :--- | :--- | :--- | :--- | :--- |
| **Tier 1** | `nst/JSONTestSuite` 合法集 (`n=95`) | `95/95` (`0.106 ms` P95) | **`95/95` (`100.00%`)**，`0` 崩溃 (`0.3052 ms` P95 / `0.5749 ms` P99) | 合法 RFC-8259 边界用例零回归 |
| **Tier 1** | `nst/JSONTestSuite` 非法集 (`n=188`) | `186/188`（`3` 次 `RecursionError` 崩溃） | **`188/188` (`100.00%`)**，**`0` 次崩溃** | 彻底消除上游对抗深嵌套引起的栈溢出崩溃 |
| **Tier 1** | `ShishirPatil/gorilla` BFCL v4 (`n=300`) | `300/300` | **`300/300` (`100.00%`)** (`27.1675 ms` P95) | 100% 兼容真实 LLM 工具调用结构化载荷 |
| **Tier 1** | `toml-lang/toml-test` (`120` 合法 / `120` 非法) | — | 扁平键值 DSL 匹配 `30/120`，非法拒绝 `106/120`，`0` 崩溃 | 安全拒绝畸形配置且零崩溃 |
| **Tier 2** | 400 层深度嵌套数组 | **`CRASHED`** (`RecursionError`) | **`PASSED`**（`6,010` 步迭代求值，零递归） | 显式栈 PEG VM 消除 Python 调用栈深度限制 |
| **Tier 2** | 合成流式前缀校验 | 未测量 | **`194/194` (`100.00%`)** 前缀识别，**`3/3`** 完整闭合，**`3/3`** 语法错误拦截 | 精准区分可继续生成的 `PARTIAL_VALID` 与坏前缀 |
| **Tier 2** | 反 Pickle 与严格 RFC-8259 防火墙 | 无准入拦截 | **`3/3`** Pickle 拦截，**`4/4`** `NaN`/重复键/BOM 拦截 | 拒绝所列特征，检测时不反序列化输入 |
| **Tier 2** | Pi 4B 4 GB / 75°C / 80°C 与 WAL | 无 | **`NORMAL` / `THROTTLED` / `SHED`** + WAL `synchronous=FULL` `ok` | `75°C` 自动缩容缓存，`80°C`/`4096 MB` 拒绝过载，事务回滚完整 |
| **Tier 3** | 15 类 OOD 凭证脱敏与良性误报 | `ParseError` 原文片段未脱敏 | **`15/15` (`100.0%`)** 全跨度召回，**`0/18` (`0.0%`)** 误报（`4.2207 ms` / `82,949` 字符） | UUID4、SHA-256、ISO 日期与普通 `Bearer` 文案零误伤 |

---

## 实时控制台截图（Apple macOS Sequoia / iOS 18 HIG）

| 桌面浅色模式 — 差分对比实验室 | 桌面深色模式 — Apple 深色层级表面 |
| :---: | :---: |
| ![桌面浅色对比](docs/screenshots/01_desktop_light_gate.png) | ![桌面深色对比](docs/screenshots/02_desktop_dark_gate.png) |

| SLM 流式前缀探针 (`PARTIAL_VALID` -> `COMPLETE`) | 15 类凭证防火墙与 SQLite WAL 文法注册表 |
| :---: | :---: |
| ![流式前缀探针](docs/screenshots/03_desktop_light_stream.png) | ![安全与注册表](docs/screenshots/04_desktop_light_guard.png) |

| 三层密封基准与 10/10 CI 门控 | `768px` 平板单行流水线与 `375px` 移动端双行顶栏 |
| :---: | :---: |
| ![基准测试](docs/screenshots/05_desktop_light_bench.png) | ![平板端 768px](docs/screenshots/06_tablet_768_light.png) ![移动端 375px](docs/screenshots/07_mobile_375_dark.png) |

---

## FastAPI 8 路由接口摘要

完整契约见 [docs/API_CONTRACT.md](docs/API_CONTRACT.md) 与字节级一致的 [backend/docs/openapi.json](backend/docs/openapi.json)。

| 方法与路径 | 功能说明 |
| :--- | :--- |
| `GET /health` | 服务健康检查与固定上游版本号（`0.11.0`） |
| `GET /api/v1/system/telemetry` | 查询 Pi 4B 4 GB 内存、75°C/80°C 温控状态、SQLite WAL 状态与基线完整性 |
| `GET /api/v1/grammars` | 列出内置及 SQLite WAL 持久化自定义 PEG 文法 |
| `POST /api/v1/grammars` | 校验并持久化注册自定义 PEG 文法（`synchronous=FULL`） |
| `POST /api/v1/parse/compare` | 同屏对比未修改上游基线与加固 PEG 引擎（含准入拦截与 15 类脱敏） |
| `POST /api/v1/parse/stream-probe` | SLM 逐块流式前缀有效性与语法断点实时检测 |
| `POST /api/v1/redact/scan` | 独立 15 类 OOD 凭证全跨度脱敏及反 Pickle/RFC-8259 检查 |
| `GET /api/v1/benchmarks/latest` | 返回经过溯源校验的三层基准报告 `docs/test_metrics.json` |

---

## 三步快速启动（100% 纯 CPU 本地运行）

1. **安装并启动 FastAPI 后端（`:8000`）**：
   ```bash
   uv venv .venv --python 3.12
   uv pip install --python .venv/Scripts/python.exe -e .
   python -B -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
   ```
2. **构建并预览 Apple HIG React 19 前端（`:5173`）**：
   ```bash
   cd frontend
   npm install
   npm run build
   npx vite preview --host 127.0.0.1 --port 5173
   ```
3. **运行静态检查、单测与契约验证**：
   ```bash
   ruff check backend/app benchmarks tests/backend
   mypy --strict backend/app benchmarks tests/backend
   python -B benchmarks/run_sealed_benchmarks.py --sealed-dir "<SEALED_BENCHMARK_DIR>"
   python -B -m pytest tests/backend
   cd frontend && npx vitest --run && npx tsc --noEmit && npx vite build && npm audit
   ```

---

## 开源许可与上游致谢

- 本项目基于未修改的 [`erikrose/parsimonious`](https://github.com/erikrose/parsimonious)（`commit eb79639859a9697a86c0992a045174a8856b5fb0`，MIT 协议）构建，上游版权声明完整保留于 [LICENSE](LICENSE) 与 `backend/upstream_baseline/LICENSE`。
- 外部基准数据集均遵循各自 MIT（`nst/JSONTestSuite`、`toml-lang/toml-test`）与 Apache-2.0（`ShishirPatil/gorilla` BFCL）协议，详见 [datasets/README.md](datasets/README.md)。
