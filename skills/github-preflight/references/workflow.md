# 操作流程

## 首次公开和私转公

按 [Trail of Bits 开源清单](https://github.com/trailofbits/skills/blob/main/plugins/open-sourcing/skills/open-sourcing/SKILL.md) 复核许可、依赖、署名、素材来源、版本、发布说明、测试和维护边界。先检查本地提交和文件，再发往获准的目标。禁止为检查而擅自上传。已有私库的本地检查和远程只读预检分开执行。

~~~shell
python -I -B -X utf8 SCRIPT public
python -I -B -X utf8 PUBLISH --repo OWNER/REPO public
~~~

SCRIPT 和 PUBLISH 分别代表已安装的 scripts/preflight.py 与 scripts/publish.py。后者需要 GitHub CLI 已登录且有对应权限。只支持 github.com，origin 和目标必须匹配。全量扫描分支、标签、远程跟踪和已取回的 PR 引用。浅仓或缺对象时停止。在隔离审计副本中取齐服务端将公开的分支、标签和 PR 引用，核对默认分支、仓库简介、主页及 Topics。不要用获取远程引用的操作覆盖未推送工作。

私转公还要逐项检查 Issues、PR、评论、Wiki、Discussions、Actions 日志及产物、历史 Releases、说明、附件、Pages 和可追溯的旧提交。脚本只核对目标与 Git 引用，不能代替这些检查。任何敏感疑点、平台内容未查、真实凭据或无法确认的旧暴露均要停止。检查首屏、双语说明、演示及公开外链，仅对已确认安全的公开地址做联网验证。在干净环境实际验证 Quick Start 和待发包。新建仓库应先做本地 public 检查，若需先建立私库应确认已有该授权，不能擅自改变目标。

## Release 和文件

选定现有本地标签，核对远端同名对象、指向、版本、签名和实际构建来源。检查产物、解包内容、OCR、压缩包、文档属性、隐藏文件、嵌入资源、二进制、校验清单和许可证。视频、图片的非文字内容及二维码需单独复核。不要把自动生成的发布说明当作已审阅文本。

~~~shell
python -I -B -X utf8 SCRIPT files FILE1 FILE2
python -I -B -X utf8 SCRIPT release --tag TAG --notes NOTES_FILE --asset FILE1 --asset FILE2
python -I -B -X utf8 PUBLISH --repo OWNER/REPO release --tag TAG --notes NOTES_FILE --asset FILE1 --asset FILE2
~~~

每件手动上传的附件都列入 --asset。没有附件时才使用 --source-only。自定义标题使用 --title。发布前读取并检查每个实际文件，禁止通配符误传。软件包上传、替换附件或更新已有发布时，复核全部变更和实际待上传文件，用 files、release 模式检查并在外发前重算摘要。发布工具仅实现已有标签的新 Release 和已有私库转公，其他操作须另按实际目标执行等效审查。

## 审查和执行

核对原始风险位置时只在本地查看，报告中的 object 是 Git 对象或文件摘要前缀，line 为可用行号。仅确认具体样例或已获准公开的署名属于误报后，才能将该项 reviewable 为真的完整 id 写进安装目录 local.json 的 reviewed 数组。记录只对应确切路径、内容及规则类别。任何修改都会使原记录失效。禁止按文件类型、测试目录、整类或整仓库豁免。不可放行工具错误、缺口、真实泄露、未经审阅的署名或 Gitleaks 命中。

publish.py 不带 --apply 只读检查。人工清单、实际目标、账号、权限和发布授权全部确认后，才可在同一命令 --repo 参数后、子命令之前加入 --apply --reviewed SCOPE。SCOPE 必须来自刚刚通过的同一预检。执行前程序再次检查并对照范围，发布时使用已检查的附件副本。发布后匿名回查可见性、分支、标签、说明和每份附件的服务端摘要，区分发布失败、校验失败与未覆盖项。网络异常先核实状态，避免重复发布。

## 工具与限制

- [Gitleaks](https://github.com/gitleaks/gitleaks) 用默认规则检测暂存、历史、导出和解包内容。只接收去敏类别，禁止捕获真实密钥。异常或超限要复核。
- [Release Check](https://github.com/wind127/release-check) 的本地引擎检查容器、历史、文件名、联系方式和媒体，受格式与资源上限约束。Windows OCR 依赖系统组件。无有效文字、超限和不支持的格式不表示安全。
- [RepoPrivacyGuardian](https://github.com/Okavango-SAS/RepoPrivacyGuardian) 与 [find-private-info-before-publishing](https://github.com/jenny-gecglr/find-private-info-before-publishing) 仅复用已固定并校验的扫描规则。不要启动它们的改写、发布或外传功能。
- 按快照检查文档及工作流，使用 [lychee](https://github.com/lycheeverse/lychee)、[actionlint](https://github.com/rhysd/actionlint)、[zizmor](https://github.com/zizmorcore/zizmor)。新增或删除目标页面时还需检查其他文档指向它的链接。
- Git 钩子仅覆盖正常执行钩子的本机 Git 操作。没有远端时也检查初次提交。明确仅指向其他平台的仓库不自动启用。签名提交、非标准推送和特殊文件若无法完整核查，应暂停并说明。
