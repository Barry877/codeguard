# CodeGuard — Multi-Agent AI Code Security & Quality Guardian

**CodeGuard** 是一个基于多 Agent 协作的 AI 代码审查系统。它同时运行三个专项 Agent（安全审计、代码质量、性能分析），通过**长链推理交叉验证**对代码库进行深度审计。

## 核心架构

```
                     ┌──────────────────┐
                     │   Orchestrator   │
                     │  (Cross-Validate) │
                     └──────┬───────────┘
              ┌─────────────┼─────────────┐
              ▼             ▼             ▼
     ┌────────────┐ ┌────────────┐ ┌────────────┐
     │  Security  │ │  Quality   │ │Performance │
     │   Agent    │ │   Agent    │ │   Agent    │
     └─────┬──────┘ └─────┬──────┘ └─────┬──────┘
           │              │              │
           └──────────────┼──────────────┘
                          ▼
                 ┌────────────────┐
                 │  LLM Backend   │
                 │ (OpenAI/MiMo/  │
                 │  Anthropic/    │
                 │  Custom)       │
                 └────────────────┘
```

### 三阶段分析流程

| 阶段 | 名称 | 描述 |
|------|------|------|
| Phase 1 | **并行扫描** | Security、Quality、Performance 三个 Agent 并发分析每个代码块 |
| Phase 2 | **交叉验证** | Orchestrator 对多 Agent 发现进行去重、升级严重性、解决冲突、综合评分 |
| Phase 3 | **报告生成** | 输出 HTML / Markdown / SARIF 格式的审计报告，含风险热力图 |

## 功能特性

- **多 Agent 协作**：安全 + 质量 + 性能三个维度并行审查
- **交叉验证推理**：自动合并重复发现，多 Agent 一致性自动升级风险等级
- **多后端支持**：OpenAI / Anthropic / Xiaomi MiMo / 自定义兼容 API
- **Token 用量追踪**：按 Agent 维度统计 Token 消耗和成本估算
- **SARIF 输出**：标准格式可直连 GitHub Code Scanning / GitLab SAST
- **风险热力图**：按文件级别可视化代码风险分布

## 快速开始

### 安装

```bash
pip install -r requirements.txt
```

### 配置

```bash
cp .env.example .env
# 编辑 .env，填入你的 API Key
```

支持的后端：
| 后端 | 环境变量 |
|------|---------|
| OpenAI | `OPENAI_API_KEY` |
| Anthropic | `ANTHROPIC_API_KEY` |
| Xiaomi MiMo | `MIMO_API_KEY` + `MIMO_BASE_URL` |
| 自定义 | `CUSTOM_API_KEY` + `CUSTOM_BASE_URL` |

### 使用

```bash
# 扫描项目并生成报告
python -m codeguard.cli scan ./your-project -o ./report

# 运行内置 demo
python -m codeguard.cli scan ./demo -o ./demo-report
```

### 配置选项

```bash
# 环境变量
CODEGUARD_BACKEND=openai        # 后端选择
CODEGUARD_MAX_TOKENS_PER_AGENT=8000  # 每次调用最大 Token
CODEGUARD_TEMPERATURE=0.1       # 模型温度
CODEGUARD_CONCURRENT_AGENTS=3   # 并发 Agent 数
```

## 项目结构

```
CodeGuard/
├── src/codeguard/
│   ├── agents/
│   │   ├── base.py          # Agent 基类 + LLM 客户端抽象
│   │   ├── security.py      # 安全漏洞检测 Agent
│   │   ├── quality.py       # 代码质量检测 Agent
│   │   └── performance.py   # 性能问题检测 Agent
│   ├── orchestrator.py      # 多 Agent 协调器（3 阶段管线）
│   ├── scanner.py           # 仓库扫描 + 代码分块
│   ├── reporter.py          # HTML/Markdown/SARIF 报告生成
│   ├── token_tracker.py     # Token 消耗追踪
│   └── cli.py               # CLI 入口
├── tests/                   # 单元测试
├── demo/
│   └── sample_target.py     # 含故意漏洞的演示代码
├── pyproject.toml
└── requirements.txt
```

## 检测能力

### Security Agent (安全)
- OWASP Top 10 (2021): 注入、访问控制、加密缺陷、SSRF 等
- CWE Top 25: SQL注入、XSS、命令注入、路径遍历等
- 安全反模式: eval() 使用、不安全的反序列化、硬编码凭据、弱加密算法

### Quality Agent (质量)
- 代码坏味道: 上帝类、长方法、重复代码、魔法数字
- 复杂度问题: 深层嵌套、过多参数
- 设计问题: SOLID 违反、紧耦合、资源泄漏
- 错误处理: 裸 except、吞噬异常

### Performance Agent (性能)
- 算法复杂度: O(n²) 嵌套循环、冗余计算
- 内存问题: 内存泄漏、大对象分配
- I/O 效率: N+1 查询、同步阻塞
- 数据结构: 低效集合类型、字符串拼接循环
- 缓存缺失: 重复的昂贵操作

## License

MIT
