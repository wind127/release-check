[English](README.md) · [简体中文](README.zh-CN.md)

# Release Check · 交付包隐私检查

交付软件前，先离线扫描压缩包，找出嵌套文件中的疑似凭据、本机路径和个人信息。脱敏报告标出每处敏感信息的位置，省去命中原文。

下面是两份合成 ZIP 的实际检查结果。第一份在嵌套 ZIP 的配置第 2 行用了本机路径，第二份改用了相对路径。检查器只读两份文件。

[![离线演示报告，第一份检出一处路径，第二份为零](docs/demo.png)](#快速开始)

## 快速开始

需要 Python 3.10 及以上版本和用于克隆的 Git。无需安装第三方包、配置服务密钥或调用付费接口。报告和 Windows 提示使用简体中文。

```text
请按 https://github.com/wind127/release-check 的快速开始在全新目录中运行合成演示，仅验证演示样本，返回验证结果与本地报告路径。
```

```shell
git clone https://github.com/wind127/release-check.git
cd release-check
python -I -B -X utf8 check.py --demo
```

成功时终端显示 **Demo OK** 和 `reports/` 下的报告路径。同一目录包含 `before.zip`、`after.zip`、`report.html` 和 `report.json`。演示会核对唯一命中是否位于第一份配置的第 2 行，符合预期时返回 0。

**接下来可以直接[检查自己的文件](#检查自己的文件)。** 单次检查无需安装下面的 Codex 技能或 Git 钩子。

命令行会用中英文说明检查结果和下一步操作。离线 HTML 报告提供双语状态和英文处置提示，详细命中说明仍为中文。

## Codex 的 GitHub 发布前检查

可选的 [GitHub Preflight Skill](skills/github-preflight/SKILL.md) 检查暂存内容、提交说明、Git 署名、待推历史、分支名和附注标签。Gitleaks 或文本规则发现凭据、私人邮箱、本机路径等敏感信息，或核心检查失败时，返回 **BLOCK** 并拦截操作。公开仓库可[登记已审核基线](skills/github-preflight/references/workflow.md#公开历史复用)，避免重复检查已审核的祖先提交。

发布 Release 时默认检查标签、标题、说明和文本附件。**二进制附件默认只核对文件名与内容摘要。** 默认流程不解包、不分析 EXE、不解码媒体，也不要求重新构建。独立的 Release Check 仍可照常检查压缩包。

两种模式都能识别限定语法，例如类型声明和 Fetch 的凭据发送模式。对测试样例或公开署名，按[文本复核流程](skills/github-preflight/references/workflow.md#文本复核)核对全部命中行。同一仓库可以复用两种模式共有的文本证据。深查工具仍会独立检测。升级时，安装器将旧全局清单归档到本机并从生效配置移除。Gitleaks 命中、身份异常及检查失败仍会阻止操作。

**轻量安装。** 从审阅过的源码安装，需 Python 3.10+、Git 和已核验的 Gitleaks 可执行文件。按实际位置调整下方路径，Windows 使用 `gitleaks.exe`。安装器会在本机固定该文件的摘要。临时目录应放在仓库外，仅供本机使用。

~~~shell
python -I -B -X utf8 skills/github-preflight/scripts/install.py --gitleaks ../tools/gitleaks --scratch ../scratch --git-hooks
~~~

`--git-hooks` 会注册三个用户级 Git 钩子，保留项目原有钩子，需支持配置式钩子的 Git（已用 2.56 测试）。只安装 Skill 时省略该选项。若 Codex 尚未发现新技能，重启后用 `$github-preflight` 调用。[发布流程](skills/github-preflight/references/workflow.md)通过 GitHub CLI 修改仓库可见性或创建 Release。本地钩子无法控制 GitHub 网页上的操作。

**按需深查。** 完整安装需要一份可信的 JSON 清单，将 Gitleaks、lychee、actionlint 和 zizmor 四个可执行文件放在清单旁。清单使用数组，每项写入可执行文件名 `file` 和已核实的 `sha256`。升级已有安装时加 `--update`。

~~~shell
python -I -B -X utf8 skills/github-preflight/scripts/install.py --tools ../tools/verified-tools.json --scratch ../scratch --fetch-rules --git-hooks
~~~

安装器从 GitHub 下载两个固定版本的规则文件并核验摘要。离线安装可用 `--guard` 和 `--guardian` 指定文件，替代 `--fetch-rules`。深查指定文件时，在子命令前加 `--deep`，例如 `preflight.py --deep files build.zip`。深查支持 [EXE 静态分析与构建来源核验](skills/github-preflight/references/workflow.md#程序与构建来源)和[本机 MP4 与多帧 GIF 复核](skills/github-preflight/references/workflow.md#媒体复核)。媒体检查使用 PyAV、Pillow、NumPy、OpenCV 与 Windows OCR。**REVIEW** 仅暂停待复核的操作。只有 **PASS** 且退出码为 0 才可在授权范围内继续。

## 检查自己的文件

Windows 双击 **check.cmd** 可多选文件并打开报告，此模式依赖 tkinter。命令行按输入顺序检查明确指定的文件，不遍历目录。

```shell
python -I -B -X utf8 check.py build.zip package.tgz
python -I -B -X utf8 check.py --no-ocr release.bundle
python -I -B -X utf8 check.py --json build.zip
```

明确指定文件时可加 `--json`，输出一条 JSON 汇总，包含输入数量、各类发现的组数、退出码和相对 `check.py` 的 HTML 报告路径。汇总中不含输入文件名和命中原文。完整报告请妥善保管。

展开 **P01** 等编号可查看文件的 SHA-256、条目序号和行号。每层 **#** 按归档原顺序从 1 开始给不同名称编号，含目录。同名条目可能共享编号，另有重复项提示。**›** 分隔不同压缩层，历史文件以 Git 对象号前缀定位。将文件拖入报告即可在浏览器本地比对 SHA-256，不会重新扫描。

| 退出码 | 指定文件时的含义 |
|---|---|
| 0 | 在已检查范围内没有待复核项或已知覆盖缺口 |
| 1 | 隐私或打包问题待复核 |
| 2 | 疑似凭据或校验值不符 |
| 3 | 存在未覆盖内容 |
| 4 | 参数错误或运行未完成 |

退出码按 4、2、3、1、0 的顺序取优先级，JSON 保留全部类别。取消 Windows 选取窗口会返回 0 且不生成报告，自动化调用使用显式文件参数。

## 覆盖范围与限制

- 在内存中读取常见 ZIP 变体、Office Open XML、TAR、TGZ、gzip、bzip2、xz 和可独立读取的 Git bundle。检查文件名、文本和元数据中的常见格式，含中文联系方式。支持将包内 SHA-256 清单与成员比对。Git 检查只覆盖输入包，使用隐私邮箱时署名仍可能可见。
- PNG、JPEG 和 WebP 支持部分元数据检查。Windows OCR 使用 Windows PowerShell 和本机已安装的识别语言。关闭或无法使用 OCR 时，图片会标明覆盖缺口。SVG 只查源码，不做渲染。OCR 可能漏字，不判断人脸、二维码内容、任意二进制格式或音视频。
- 单份输入上限 128 MiB，单成员或压缩流展开上限 64 MiB，累计解包上限 256 MiB，最多 12,000 个成员和 6 层容器。每项文本上限 8 MiB。超限、加密、损坏或不支持的内容可能未读到。不可信输入宜在隔离环境中处理。
- 工具不联网验证凭据，不修复原件、不发布结果，也不自动限制发布动作。报告不保留命中原文或输入文件原名，但含文件指纹、位置与数量，仅供本地核对。未命中无法证明内容已获公开授权或排除全部泄露风险。

## 测试

```shell
python -B -X utf8 -m unittest discover
```

测试使用合成数据。OCR 通信测试使用模拟响应，不衡量识别准确率。
