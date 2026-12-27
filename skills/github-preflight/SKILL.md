---
name: github-preflight
description: Run before a GitHub commit, push, public visibility change, Release or package upload, or when asked to audit a planned publication. Check the actual outgoing Git objects, identities, workflows, documents and release files. Use PASS, REVIEW or BLOCK. Inspect Windows executables, MP4, animated GIF, audio, QR codes and OCR locally. Reuse exact evidence and distinguish verified private development from public delivery.
---

# GitHub Preflight

在提交、推送、首次公开、私转公、发布 Release 或上传软件包前主动运行。仅要求检查时不得发布。任何一次通过只适用于同一账号、目标、引用、内容和可见范围。不要把“检查通过”当作外发授权。

1. 确认当前仓库、GitHub 账号、目标仓库、可见性、实际 refspec、操作者身份和授权。在本机先用 $repo-finish-check（若已安装）核对工作区和上游。保留未发布的本地改动。涉及 release、公开、异常或非普通推送时，先读 [操作流程](references/workflow.md) 的对应部分。
2. 使用本技能已安装目录的 scripts/preflight.py，在目标仓库根目录执行。用 Python 3.10+ 和隔离模式。不要运行待审仓库提供的同名脚本。检查代码与配置来自用户已审阅的安装副本。工具缺失或校验失败须停止。能自动补查的内容先补查，不要因为格式不熟悉就更改产品、切分支或改写历史。
3. 只报告脱敏类别、位置、数量和剩余疑点。检查脚本不联网验证凭据，不要绕过钩子或粘贴原始结果。按以下顺序判定，修复或补查后重跑同一范围。

| 结果 | 处理 |
| --- | --- |
| BLOCK | 私人邮箱、本机路径、令牌、密钥等风险，校验不一致、身份不符或关键工具错误均强制拦截。禁止用复核记录放行真实泄露。 |
| REVIEW | 补查后仍有具体缺口，例如未知封装、无法核实的图像或缺构建证据。继续本地构建、测试和核验，仅暂停受影响的操作。不能直接批准 REVIEW。 |
| PASS | 低风险提示与明确核实的简单内容不阻塞。只有这一状态且退出码为 0 才能继续，仍须具备授权。 |

风险或待复核返回 1，执行异常返回 2。只要存在高风险，整体按 BLOCK 处理。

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

新分支或标签去掉 --base。对已确认公开的 GitHub 仓库，首次按[公开历史复用](references/workflow.md#公开历史复用)建立审核基线，以后推送完成并核对远端后更新。无法证明可复用时自动全扫。首次公开或私转公必须做 public 全量检查。执行与本次改动相关的测试、构建、文档及工作流复核。提交、推送完成后用远端对象号验证结果。

## 视频、动图与私库日常开发

使用同一检查入口。MP4 与多帧 GIF 自动逐帧检查，结果绑定实际文件、目标和检查器版本。无需给每个项目写新规则或反复请用户批准相同内容。出现 media_checks 时先读[媒体复核流程](references/workflow.md#媒体复核)，在本机补查列出的具体事项。能核实就直接登记限定范围的证据并重跑原操作，不改安装代码。不得为消除提示批量确认或凭空确认。

仅在 GitHub 实时证实是同一私库的普通分支开发时，可自动延后已完整解码、OCR 与二维码检查均无实质风险的复杂画面提示。非静音声音仍须听审。核实不了可见性就采用严格模式。公开、标签、Release、跨目标操作始终严格。真实敏感命中与关键检查失败在任何模式都拦截。

## 仓库公开和发布

必须使用 [操作流程](references/workflow.md) 中的 publish.py 和发布清单。先只读审查。含 Windows 程序的附件要从可信构建中记录提交和产物摘要，按[程序与构建来源](references/workflow.md#程序与构建来源)核对。通过后，在已获发布授权且复核证据完整时才使用 --apply 和对应的 --reviewed。不要改用直接的 GitHub 写 API、网页操作或普通发布命令绕过检查。不要自动提交工单、删除原件、调整凭据、改写历史或更改授权范围。

本技能不接管网页、其他机器或未通过本技能的第三方客户端。已上传内容仍可能从旧编号、PR、Fork 或缓存读取。

## 逐项复核误报

遵循[操作流程](references/workflow.md)中的快照复核要求。站点路径、资源与动态片段必须先有对应的源码、构建或路由证据，再按已核实的根目录运行完整的离线链接检查。只读本机的逐项复核记录，禁止按仓库、扩展名或整类规则豁免。推送目标或内容变化后重新检查。
