[English](README.md) · [简体中文](README.zh-CN.md)

# Release Check · 交付包隐私检查

发布前，维护者可以离线找出压缩包深处的本机路径、疑似凭据和个人信息。报告标出位置，省去命中原文。

下面是两份合成 ZIP 的实际检查结果。第一份在嵌套 ZIP 的配置第 2 行用了本机路径，第二份改用了相对路径。检查器只读两份文件。

[![离线演示报告，第一份检出一处路径，第二份为零](docs/demo.png)](#快速开始)

## 快速开始

需要 Python 3.10 及以上版本和用于克隆的 Git。仓库为私有时，需使用有访问权限的 GitHub 账号。无需安装第三方包、配置服务密钥或调用付费接口。报告和 Windows 提示使用简体中文。

```text
请按 https://github.com/wind127/release-check 的快速开始在全新目录中运行合成演示，仅验证演示样本，返回验证结果与本地报告路径。
```

```shell
git clone https://github.com/wind127/release-check.git
cd release-check
python -I -B -X utf8 check.py --demo
```

成功时终端显示 **Demo OK** 和 `reports/` 下的报告路径。同一目录包含 `before.zip`、`after.zip`、`report.html` 和 `report.json`。演示会核对唯一命中是否位于第一份配置的第 2 行，符合预期时返回 0。

## Codex 的 GitHub 发布前检查

可选的 [GitHub Preflight Skill](skills/github-preflight/SKILL.md) 检查实际暂存区、待推历史、分支名、附注标签署名、发布说明和待上传文件。敏感命中、工具失败或关键检查不完整时停止操作。PR、旧下载和 Actions 日志等平台内容另按[发布清单](skills/github-preflight/references/workflow.md)复核。

检查结果分为 **PASS 通过、REVIEW 待复核、BLOCK 拦截**。简单几何图形和已核实的纯色图片可自动通过，证据不足仅暂停相关操作，隐私、凭据或校验错误强制拦截。已有公开仓库可[登记已审核基线](skills/github-preflight/references/workflow.md#公开历史复用)，后续仍检查新增历史、标签和实际交付内容。Windows 程序采用静态检查，发布时[核对构建来源和附件摘要](skills/github-preflight/references/workflow.md#程序与构建来源)。

MP4 和多帧 GIF 会在本机逐帧检查文字、二维码、字幕和元数据，非静音音轨需听审。[媒体复核](skills/github-preflight/references/workflow.md#媒体复核)可复用相同文件的核验结果。仅已确认的私库普通开发分支可以延后复杂画面提示，真实泄露始终拦截。媒体检查使用 PyAV、Pillow、NumPy、OpenCV 与 Windows OCR，素材不会上传到外部服务分析。

从审阅过的源码安装。需要 Python 3.10+、支持配置式钩子的 Git（已用 2.56 测试）和可信工具清单。清单使用 JSON 数组，每项写入可执行文件名 `file` 和已核实的 `sha256`。将 Gitleaks、lychee、actionlint 和 zizmor 四个可执行文件放在清单旁。示例假定仓库旁有 tools 目录及仅供本机使用的 scratch 临时目录。

~~~shell
python -I -B -X utf8 skills/github-preflight/scripts/install.py --tools ../tools/verified-tools.json --scratch ../scratch --fetch-rules --git-hooks
~~~

安装器从 GitHub 下载两个固定版本的规则文件并核验摘要。离线安装可用 `--guard` 和 `--guardian` 指定文件，替代 `--fetch-rules`。默认安装到用户技能目录，加 `--git-hooks` 会额外注册三个用户级 Git 钩子，保留项目原有钩子。只安装 Skill 时省略这个选项。若 Codex 尚未发现新技能，重启后用 `$github-preflight` 调用。可选的端到端测试需使用隔离安装。仓库转公和发布 Release 需使用 GitHub CLI 和受检查的 Codex 流程。本地检查无法控制 GitHub 网页上的手动操作。

## 检查自己的文件

Windows 双击 **check.cmd** 可多选文件并打开报告，此模式依赖 tkinter。命令行按输入顺序检查明确指定的文件，不遍历目录。

```shell
python -I -B -X utf8 check.py build.zip package.tgz
python -I -B -X utf8 check.py --no-ocr release.bundle
```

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
