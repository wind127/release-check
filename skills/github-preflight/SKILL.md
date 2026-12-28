---
name: github-preflight
description: 在 GitHub 提交、推送、公开仓库、创建或更新 Release、上传附件和软件包前核对目标与授权，检查 Git 身份、文本隐私和凭据。默认轻量运行。仅在明确需要时对特定文件或发布执行深度检查。
---

# GitHub 发布前检查

只要求检查时不发布。使用已安装的脚本，在目标仓库根目录执行。先核对账号、仓库、可见范围、实际引用及授权。若已安装 $repo-finish-check，仓库收尾时用它核对工作区和上游。只报告脱敏类别和位置。

## 默认流程

- 提交前看暂存差异。正常 Git 提交由 pre-commit 和 commit-msg 检查真实索引、作者、提交者与最终消息。推送由 pre-push 检查实际目标引用、附注标签及新增历史，包含中途删除的版本。已启用的钩子负责执行，无需手工重复跑同一检查。禁止跳过钩子。
- 普通推送以远端实际旧对象为界。新引用可复用同一目标已登记、仍公开可达的已审祖先，无法证明则扫描可达历史。无需每次登记或刷新基线。首次公开和私转公检查全部可见历史，并核对即将公开的平台内容。
- 检查 Gitleaks、文本隐私、文件名和署名。发现密钥、令牌、私人邮箱、本机路径等风险或核心检查失败时暂停相关外发。确认误报只针对具体内容，不得整类放行。仅 PASS 且退出码为 0 可在授权内继续。成功的 Git 钩子静默退出。
- 二进制附件默认只核对文件名与内容摘要。默认不分析 EXE、不解包、不做 OCR、逐帧检查、听审或媒体缓存复核，不要求重建和构建凭据。通过仅代表所查范围。已知泄露一律阻止。

## 写入前与误报复核

- 示例优先用相对路径、环境变量、保留示例域名和回环地址。测试需覆盖拒绝行为时使用明确的合成数据，保留原断言。保留第三方许可及真实公开署名。
- 两种模式均可识别限定语法。遇到 REVIEW 时，按[文本复核](references/workflow.md#文本复核)核实每个对象的来源、全部命中行、参与规则和用途。已获本机复核授权时，明确误报可直接逐项登记并重跑原检查，无需重复请示。
- 仅复用同一仓库、路径、规则版本和对应内容的本机证据。合并展示的规则仍要分别核实。旧全局清单已停用。禁止直接编辑记录、把报告自动转成批准参数、整类放行或上传本机配置及证据。真实隐私、凭据、身份异常、Gitleaks 命中和工具错误必须拦截。

## 命令

将 SCRIPT 和 PUBLISH 分别替换为本技能 scripts/preflight.py 和 scripts/publish.py 的绝对路径。仅做检查、缺少对应钩子或采用其他发布入口时，按需选一条。新引用省略 --base。

~~~shell
python -I -B -X utf8 SCRIPT commit
python -I -B -X utf8 SCRIPT hook-message MESSAGE_FILE
python -I -B -X utf8 SCRIPT push --tip LOCAL_REF --base REMOTE_OID
python -I -B -X utf8 SCRIPT public
python -I -B -X utf8 SCRIPT files FILE
python -I -B -X utf8 SCRIPT release --tag TAG --notes NOTES --asset FILE
~~~

私转公和基于既有远端标签创建 Release 时直接使用下列只读预检，按实际情况重复 --asset 或改用 --source-only。有自定义标题时传 --title。核对标签指向、版本、说明和所有附件。预检已检查相同内容，无需再跑一遍 SCRIPT。

~~~shell
python -I -B -X utf8 PUBLISH --repo OWNER/REPO public
python -I -B -X utf8 PUBLISH --repo OWNER/REPO release --tag TAG --notes NOTES --asset FILE
~~~

确认发布授权、测试和目标后，才可在同一命令子命令前加 --reviewed SCOPE --apply。SCOPE 取自同一模式的只读预检。输入变化须重新检查。完成后回查远端。更新现有 Release 或软件包时核实实际变更和上传件。

## 按需深查

Release Check 继续作为独立隐私扫描工具。用户要求或有具体风险线索时，优先仅查涉及的文件。正式发版需要核实 EXE 来源时才启用完整深查。不得仅因格式触发深查、修改技能或变更交付形态。

~~~shell
python -I -B -X utf8 SCRIPT --deep files FILE
~~~

轻量安装可用 --update 和完整工具清单升级。完整深查、媒体复核、构建记录与可选基线见[按需操作](references/workflow.md)。深查的 REVIEW 只暂停尚有具体疑点的操作。保留本机记录，不上传。
