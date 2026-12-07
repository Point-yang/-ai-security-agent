# 知盾 · 智能体驱动的 AI 安全知识情报系统

安全公告会随时间修订。同一组件昨天还没有修复版本，今天可能已经有了。知盾把公开公告及其历史版本保存在一起，让使用者既能查到修复信息，也能回到当时的原文核对答案。

**项目演示**　[项目介绍（PDF）](docs/showcase/project-overview.pdf) · [28 秒离线运行回放（MP4）](docs/showcase/offline-demo.mp4)

仓库自带一组虚构公告。按下方步骤导入后，可以对比 `example-ai-demo` 的两次修订。第一版没有给出修复版本，第二版补上了 `1.2.0`。这个例子可以在本机复现，无需配置模型密钥。

项目用 FastAPI 和 SQLAlchemy 实现采集与查询，用 SQLite 或 PostgreSQL 保存来源和修订记录。研究工作台可按来源检索原文，启用模型后可对照引用核查问答结果。[系统架构](docs/submission/ARCHITECTURE.md) · [评测方法与局限](docs/submission/EVALUATION.md) · [运行配置与凭证](docs/repository-security.md)

决赛版还处理跨来源的中文提问。例如，使用者想知道两份公告是否给出了相同的修复版本。系统先把问题拆开，用中英文检索词找回相关公告，再从对应修订的原文读取版本范围，由程序计算交集。生成答案后，系统复核引文与原文是否一致，读者可以回到出处核对。

公开版收录了决赛版的两项实现。采集 GitHub 公告时，分页会沿用最初的组件和时间筛选条件，避免下一页混入其他结果。正文提取模块可从 HTML 中提取正文，也可按页提取 PDF 文字，保留核查出处所需的页码。[公告采集](src/zhidu/collector.py) · [正文提取](src/zhidu/content_extract.py)

## 快速启动

使用 Python 3.12，在克隆后的项目根目录执行。以下最小启动无需模型 API 密钥，也不下载语义模型：

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.lock
.venv/bin/python -m pip install --no-deps -e .
cp .env.example .env
.venv/bin/python -m zhidu init-db
.venv/bin/python -m zhidu import-json examples/ghsa-demo-v1.json
.venv/bin/python -m zhidu import-json examples/ghsa-demo-v2.json
.venv/bin/python -m zhidu enrich
.venv/bin/python -m zhidu index-sync
.venv/bin/python -m zhidu serve --host 127.0.0.1 --port 8010
```

已有 `.env` 时保留它，不重复执行复制。Windows 对应使用 `.venv\Scripts\python.exe`。首次安装 Python 依赖需要网络。示例中的 `CVE-2099-0001` 是虚构漏洞，两次导入用于展示公告版本变化。

浏览器打开 [研究工作台](http://127.0.0.1:8010/workspace)，不要直接打开 HTML 文件。另有 [采集工作台](http://127.0.0.1:8010/)、[资产研判](http://127.0.0.1:8010/assets) 和 [API 文档](http://127.0.0.1:8010/docs)。

首次启动会在本地创建 `data/`。此时可浏览示例、版本及词法检索；语义检索需要额外准备本地模型，云端生成需要自行配置供应商。管理员密钥留空时 HTTP 写接口禁用，CLI 导入仍可使用。

## 使用模型与多角色 Agent

需要语义检索或多角色 Agent 时，先安装对应依赖：

```sh
.venv/bin/python -m pip install -r requirements-semantic.lock -r requirements-agent.lock
# 显式联网下载本地 embedding 模型，并生成模型清单
.venv/bin/python scripts/prepare_week6_model.py
.venv/bin/python -m zhidu.rag_cli semantic-sync --output data/semantic-sync.json
```

新模型问答需在本地 `.env` 填写自己的配置。仓库中的 `.env.example` 仅提供空白模板：

```dotenv
ZHIDU_ADMIN_KEY=填写自行生成的管理员访问密钥
ZHIDU_LLM_PROVIDER=deepseek
ZHIDU_DEEPSEEK_API_KEY=填写自己的供应商密钥
```

重启服务后，在工作台授权区填写 **管理员访问密钥**。选择“多角色规划、补查与引用核验（实验）”启用 `team`；默认 `workflow` 为固定工作流。模型供应商密钥只保存在服务端本地配置中，不应写入源码、文档或示例。云端生成会发送问题和检索到的公开证据片段，可能产生供应商费用。

技术栈为 FastAPI、SQLAlchemy、SQLite/PostgreSQL、FastEmbed、LangChain `create_agent`、LangGraph 和 DeepSeek/标准兼容模型接口。规划、研究、生成、核验通过状态图协作；研究角色包含真实工具循环，其余角色是受限模型节点。详见 [架构及边界](docs/submission/ARCHITECTURE.md)。

## 采集、检索与数据维护

```sh
# 持续采集，并在每轮后同步已有本地模型的向量
.venv/bin/python -m zhidu monitor --sync-semantic
# 单轮采集
.venv/bin/python -m zhidu monitor --once
# 显式重建派生状态
.venv/bin/python -m zhidu enrich
.venv/bin/python -m zhidu index-sync
.venv/bin/python -m zhidu.rag_cli semantic-sync --output data/semantic-sync.json
```

采集目标在 `config/sources.json`。启动监测需要外网；GitHub Token 可选。不要同时启动多个相同数据库的采集器。在项目根目录运行命令，使配置和模型清单的相对路径保持有效。

## 验证与部署

```sh
# 完整回归测试需要语义和 Agent 依赖
.venv/bin/python -m pip install -r requirements-semantic.lock -r requirements-agent.lock
.venv/bin/pytest -q
node --test tests/*.test.mjs
.venv/bin/ruff check src tests scripts
```

前端测试需要 Node.js 22。2026-10-23 在不含本地 `.env`、数据库、模型及历史输出的源码导出目录中验证：1019项Python通过、4项历史快照测试跳过、56项前端测试通过，Ruff检查和格式检查通过。4个跳过项需要另行准备旧实验数据库。工程测试通过数不能作为问答准确率。

自动检查配置保留为 [CI 模板](docs/ci/verify.yml)，本次发布尚未启用 GitHub Actions。需要启用时，可在 GitHub 网页中将模板内容保存到 `.github/workflows/verify.yml`。

`scripts/verify_submission.py` 专用于包含 `data/SNAPSHOT.json`、数据快照和模型的独立导出运行包，不能直接用于只有源码的克隆目录。

Docker Compose 使用独立 PostgreSQL 和数据卷。设置本地 `.env` 中的 `POSTGRES_PASSWORD` 后执行 `docker compose up --build -d`；`docker compose --profile monitoring up -d` 启用采集容器。首次启动使用空数据库，不导入历史演示快照。

## 评测口径

2026-10-09 冻结 test 富化回归为24条、99项来源事实，精确率和召回率均100%；该成绩不能等同总体问答准确率。最近完整6题复杂对照中，普通 RAG 严格通过0/6、固定工作流2/6、团队0/6；团队必答事实召回43.48%，尚不能宣称 Agent 已证明整体增益。最新版仍有规划超时和复杂问题漏答记录。

完整方法、对应版本和局限见 [评测与已知问题](docs/submission/EVALUATION.md)。页面通过只读 `/api/v1/release/evidence` 展示配置中的冻结评测摘要，区分AI审核方法、富化回归和复杂问答；摘要引用的导出包 `evidence/` 原始产物不随本源码仓库提供。本次整理没有新增付费模型效果评测。
