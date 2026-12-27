---
name: github-preflight
description: Run before a GitHub commit, push, public visibility change, Release or package upload, or when asked to audit a planned publication. Check the actual outgoing Git objects, identities, workflows, documents and release files. Block on privacy risks, credentials or incomplete checks.
---

# GitHub Preflight

在提交、推送、首次公开、私转公、发布 Release 或上传软件包前主动运行。仅要求检查时不得发布。任何一次通过只适用于同一账号、目标、引用、内容和可见范围。不要把“检查通过”当作外发授权。

1. 确认当前仓库、GitHub 账号、目标仓库、可见性、实际 refspec、操作者身份和授权。在本机先用 $repo-finish-check（若已安装）核对工作区和上游。保留未发布的本地改动。涉及 release、公开、异常或非普通推送时，先读 [操作流程](references/workflow.md) 的对应部分。
2. 使用本技能已安装目录的 scripts/preflight.py，在目标仓库根目录执行。用 Python 3.10+ 和隔离模式。不要运行待审仓库提供的同名脚本。检查代码与配置来自用户已审阅的安装副本。没有安装、工具校验失败或覆盖不全都要停止发布。
3. 只向用户报告脱敏类别、位置、数量及缺口。0 表示这一轮机器检查通过，1 为风险或缺口，2 为错误。任何非零、异常、未能执行、摘要不符或关键项未复核均阻止本次操作。普通提示需要看上下文。禁止绕过钩子、跳过失败项、验证真实凭据，或把原始输出贴入对话。修复后重新检查，公开前另做人工范围核对。

## 每次提交和推送

以下命令中的 SCRIPT 代表本技能安装目录内 scripts/preflight.py 的绝对路径，替换所有占位符。先看暂存差异，核对实际署名。执行：

~~~shell
git diff --cached --check
python -I -B -X utf8 SCRIPT commit
~~~

再使用同一索引提交。提交说明也必须检查。Git 钩子对真实索引、最终提交消息及远端交付的多条引用再检查一次。禁止遗漏新分支、附注标签、合并或已删除的历史版本。推送前从远端核实目标基线，按每条实际待发引用执行：

~~~shell
python -I -B -X utf8 SCRIPT push --tip LOCAL_REF --base REMOTE_OID
~~~

新分支或基线无法可靠确定时去掉 --base 全量检查。首次公开必须额外做 public 检查。执行与本次改动相关的测试、构建、文档及工作流复核。提交、推送完成后用远端对象号验证结果。

## 仓库公开和发布

必须使用 [操作流程](references/workflow.md) 中的 publish.py 和发布清单。先只读审查。通过后，在已获发布授权且复核证据完整时才使用 --apply 和对应的 --reviewed。不要改用直接的 GitHub 写 API、网页操作或普通发布命令绕过检查。不要自动提交工单、删除原件、调整凭据、改写历史或更改授权范围。

本技能不接管网页、其他机器或未通过本技能的第三方客户端。已上传内容仍可能从旧编号、PR、Fork 或缓存读取。
