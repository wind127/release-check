# 按需操作

默认流程见 [SKILL.md](../SKILL.md)。基线可在轻量安装中单独使用。其余深查流程需要完整安装。若出现 DeepInstallRequired，请用原安装目录、--update、--tools 和规则文件升级。下文程序、媒体、构建凭据和其他扩展要求只适用于所选深查范围。深度预检与正式执行都要在子命令之前保留 --deep。

SCRIPT 和 PUBLISH 分别代表已安装的 scripts/preflight.py 与 scripts/publish.py。只检查单个 EXE、压缩包或演示素材时使用 SCRIPT --deep files FILE。不要为一次素材检查触发整仓深查。

## 文本复核

轻量和深查均要求唯一、匹配的 GitHub origin。使用相同索引或推送范围执行只读 commit、push 或 public 检查。需要深查时保留 --deep。身份、提交消息、文件名、附件、嵌套内容和未识别的敏感值不能使用文本记录放行。

用报告中的 object 在本机定位文件版本。只处理同时含有 reason 和 id 的复核项。逐一核对 codes 中所有规则和 lines 中所有行，包括同一行的多个值。不要将原文复制到报告中。遇到未知来源、疑似真实信息或检查缺口时停止登记。

- code-expression 核实类型、引用、表单或注释确实不含明文。不能凭变量名认定安全。
- scanner-fixture、desktop-fixture 和 test-argument 核实测试构造、拒绝断言、模拟路径和命令行参数。排除真实用户目录和联系方式。
- loopback-test、mock-authorization 和 synthetic-secret 核实服务只接收合成值。检查来源、模拟端点、请求去向和断言。回环地址本身不能证明安全。
- rejection-case 和 mock-install 核实负向测试不会访问真实内网或个人路径。
- upstream-notice 需要对照上游原始许可证核实公开署名。

每一项都已有证据且获得本机登记授权时，按该次报告中各项的 reason 和 id 组合参数。仅对已逐项核实的完整集合重复 --confirm，置于子命令前。不得把命令输出自动转成批准参数。下例中 SCRIPT 是已安装的 scripts/preflight.py。新引用省略 --base。

~~~shell
python -I -B -X utf8 SCRIPT --confirm REASON:ID commit
python -I -B -X utf8 SCRIPT --confirm REASON:ID push --tip LOCAL_REF --base REMOTE_OID
~~~

脚本会复验完整范围。确认缺失、重复、内容改变、其他未解决问题或 Gitleaks 命中都会阻止写入。登记不会执行外发。重新运行原检查，只有 PASS 才能继续已授权操作。

text-reviews.json 只存本机摘要。两种模式共享对应规则的证据。深查补充规则另行绑定工具版本。测试和代码表达式绑定整个文件，公开署名和限定拒绝样例绑定命中行及相邻上下文。新增位置、改名、换仓库或规则变化需要重验。撤销证据会使依赖它的历史基线失效。

升级时，安装器将 local.json 内的旧 reviewed 清单另存为 .preflight-retired- 开头的本机归档。新代码不会读取旧清单放行。不要把配置、归档或证据文件放入仓库。已安装深查组件时请使用完整工具清单升级。

## 公开历史复用

仅在需要减少新分支或标签的历史重复检查时，对已确认公开的仓库登记。使用本地已有的完整默认分支对象。深查需要独立基线时在 baseline 前加 --deep。两种模式的记录相互隔离。

~~~shell
python -I -B -X utf8 SCRIPT baseline --repo OWNER/REPO
~~~

仅已登记且目标相同的新引用会匿名查询 GitHub 公开引用。要求默认分支、规则和已审祖先仍匹配。失败则回退至完整可达历史。已有分支按实际旧对象增量检查。首次公开和私转公都不复用基线。

## 首次公开和私转公

按 [Trail of Bits 开源清单](https://github.com/trailofbits/skills/blob/main/plugins/open-sourcing/skills/open-sourcing/SKILL.md) 复核许可、依赖、署名、素材来源、版本、发布说明、测试和维护边界。先检查本地提交和文件，再发往获准的目标。禁止为检查而擅自上传。私转公直接用 PUBLISH 只读预检，无需再运行本地 public。

~~~shell
python -I -B -X utf8 SCRIPT --deep public
python -I -B -X utf8 PUBLISH --deep --repo OWNER/REPO public
~~~

SCRIPT 和 PUBLISH 分别代表已安装的 scripts/preflight.py 与 scripts/publish.py。后者需要 GitHub CLI 已登录且有对应权限。只支持 github.com，origin 和目标必须匹配。全量扫描分支、标签、远程跟踪和已取回的 PR 引用。浅仓或缺对象时停止。在隔离审计副本中取齐服务端将公开的分支、标签和 PR 引用，核对默认分支、仓库简介、主页及 Topics。不要用获取远程引用的操作覆盖未推送工作。

私转公还要逐项检查 Issues、PR、评论、Wiki、Discussions、Actions 日志及产物、历史 Releases、说明、附件、Pages 和可追溯的旧提交。脚本只核对目标与 Git 引用，不能代替这些检查。任何敏感疑点、平台内容未查、真实凭据或无法确认的旧暴露均要停止。检查首屏、双语说明、演示及公开外链，仅对已确认安全的公开地址做联网验证。在干净环境实际验证 Quick Start 和待发包。新建仓库应先做本地 public 检查，若需先建立私库应确认已有该授权，不能擅自改变目标。

## Release 和文件

选定现有本地标签，核对远端同名对象、指向、版本、签名和实际构建来源。检查产物、解包内容、OCR、压缩包、文档属性、隐藏文件、嵌入资源、二进制、校验清单和许可证。视频、图片的非文字内容及二维码需单独复核。不要把自动生成的发布说明当作已审阅文本。

~~~shell
python -I -B -X utf8 SCRIPT --deep files FILE1 FILE2
python -I -B -X utf8 SCRIPT --deep release --tag TAG --notes NOTES_FILE --asset FILE1 --asset FILE2
python -I -B -X utf8 PUBLISH --deep --repo OWNER/REPO release --tag TAG --notes NOTES_FILE --asset FILE1 --asset FILE2
~~~

每件手动上传的附件都列入 --asset。没有附件时才使用 --source-only。自定义标题使用 --title。发布前读取并检查每个实际文件，禁止通配符误传。软件包上传、替换附件或更新已有发布时，复核全部变更和实际待上传文件，用 files、release 模式检查并在外发前重算摘要。发布工具仅实现已有标签的新 Release 和已有私库转公，其他操作须另按实际目标执行等效审查。

## 媒体复核

在已安装技能的目录使用 scripts/preflight.py。仅 --deep 和显式 media-review 进入媒体检查。深查首次遇到素材时，启动本机隔离进程，逐帧解码并检查可见文字、二维码、容器元数据、字幕与音轨。重复画面按精确像素摘要去重，纯色画面校验像素后直接通过。GIF 会合成局部帧、透明背景与不同的帧处置方式。不要执行附件、打开二维码链接或把画面和音轨发送给外部服务。

- 当前使用 Python 3.10+ 的 PyAV、NumPy、Pillow、OpenCV 与 Windows OCR。MP4 检查器接受受支持的本地 MP4、M4V 与 MOV，限制 128 MiB、300 秒、12000 帧和 40 亿总像素。多帧 GIF 限制 64 MiB、1800 帧和 6 亿画布像素。另有尺寸、解码时间及展开上限。缺依赖、超限、损坏、未覆盖轨道、无法完整读取的字幕或二维码，均不能凭已有记录放行。不得将工具故障报成已确认隐私泄露。
- 只有 motion-audio 和 motion-visual 提供人工复核入口。前者要求完整听审非静音音轨，核实没有私下对话、个人身份或其他未授权录音。后者提示复杂画面 OCR 无文字，查看全部相关画面，包括通知、账号、背景、人脸和短暂出现的文字。没有完成相应检查时保留 REVIEW。成功识别文字也不能证明没有其他视觉隐私。
- 私库日常开发仅限已验证的唯一 GitHub origin 和普通分支提交、单一分支推送。仅为判断待复核事项才查询 GitHub 可见性，无法确认时保持严格。只有 motion-visual 可延后。公开前仍须核实。敏感命中、非静音音轨、无法解码等都不在此范围。私库核验不允许跳过真正的隐私命中。
- 复核记录只存于安装目录 motion-evidence，不存原文、媒体、仓库地址或音轨。采用目标、字节摘要、解码器和检测规则版本校验。机器结果可以复用，路径、提交身份、目标和其余文件仍按原流程检查。私库的人工结论不得用于公开。新目标、媒体改动、规则变化或记录损坏时重查。没有唯一目标时仍可离线检查，不登记也不复用。
- 首先针对原始媒体执行以下第一条命令。若在压缩包内，取出待复核的原始成员字节单独检查，最后复验完整压缩包。选择 public 适用于公开、标签和 Release，private 只用于已确认的私库开发。只在实际完成整份素材列出的所有检查后执行第二条命令。将 ID 换为本次 media_reviews 返回的完整编号，仅保留实际列出的 --checked 项。

~~~shell
python -I -B -X utf8 SCRIPT media-review FILE --audience public
python -I -B -X utf8 SCRIPT media-review FILE --audience public --reviewed ID --checked audio --checked visual
~~~

确认后重跑最初的操作，检查 motion-cache、motion-reviewed、private-visual-deferred 等脱敏计数。登记仅用于已完成的核验，不能替代提交、推送、公开或发布的授权。无需请用户为每一项正常的本机检查重新授权。无法独立核实声音、人物或素材授权时，只询问尚缺的事实。

## 程序与构建来源

先在受信任、干净且与目标标签一致的源码环境构建并记录实际产物。查依赖、版本、构建日志、签名或可重复构建结果，确认产物来自该源码。执行以下命令中的 receipt 只记录结果，不能独立证明构建过程可信。只对本次已核实的构建输出使用，不能事后用待审下载件给自己背书。

~~~shell
python -I -B -X utf8 SCRIPT receipt --output PRIVATE_RECORD PORTABLE_ZIP APP_EXE
python -I -B -X utf8 PUBLISH --deep --repo OWNER/REPO release --tag TAG --notes NOTES_FILE --asset PORTABLE_ZIP --asset APP_EXE --build-record PRIVATE_RECORD
~~~

PRIVATE_RECORD 必须是仓库外的新文件。receipt 记录干净工作树的 HEAD 和 SHA-256，传入所有含 PE 的实际上传件，ZIP 内有程序时传外层 ZIP。按实际文件删减参数。记录只留本机，不能当作附件。发布器把记录与标签所指的提交和实际待发副本逐项比对，记录不符会阻断。具有独立逐成员构建证明的包仍按原有专用核验处理。

- 检查器不运行输入的 EXE。它检查 PE 结构、可读字符串、调试路径、资源、附加数据、嵌套 ZIP 及支持的 PyInstaller 数据。证书表的结构检查不能证明签名可信。未识别的加壳、PYZ 或图像资源等需补查。核验构建来源不能消除其他风险。
- 简单 SVG 只有受限几何与属性可以自动确认。纯色 PNG 须校验全部像素及区块。其他图片按 OCR、元数据与人工证据逐项检查。核验低风险格式时同样扫描文本、名称、嵌套成员和元数据。无须为了通过检查更改软件形态。
- 仅 PASS 且退出码 0 表示本轮通过。REVIEW 标识仍需复核的内容，BLOCK 表示具体风险或严重错误。两者都不会推送或发布。不要将未知格式描述为已确认泄露。

## 审查和执行

图片、程序和快照证据继续按各自的核验流程处理。旧全局清单不能替代这些证据。

publish.py 不带 --apply 只读检查。人工清单、实际目标、账号、权限和发布授权全部确认后，才可在同一命令 --repo 参数后、子命令之前加入 --apply --reviewed SCOPE。SCOPE 必须来自刚刚通过的同一预检。执行前程序再次检查并对照范围，发布时使用已检查的附件副本。发布后匿名回查可见性、分支、标签、说明和每份附件的服务端摘要，区分发布失败、校验失败与未覆盖项。网络异常先核实状态，避免重复发布。

## 工具与限制

- [Gitleaks](https://github.com/gitleaks/gitleaks) 用默认规则检测暂存、历史、导出和解包内容。只接收去敏类别，禁止捕获真实密钥。异常或超限要复核。
- [Release Check](https://github.com/wind127/release-check) 的本地引擎检查容器、历史、文件名、联系方式和媒体，受格式与资源上限约束。Windows OCR 依赖系统组件。无有效文字、超限和不支持的格式不表示安全。
- [RepoPrivacyGuardian](https://github.com/Okavango-SAS/RepoPrivacyGuardian) 与 [find-private-info-before-publishing](https://github.com/jenny-gecglr/find-private-info-before-publishing) 仅复用已固定并校验的扫描规则。不要启动它们的改写、发布或外传功能。
- 按快照检查文档及工作流，使用 [lychee](https://github.com/lycheeverse/lychee)、[actionlint](https://github.com/rhysd/actionlint)、[zizmor](https://github.com/zizmorcore/zizmor)。新增或删除目标页面时还需检查其他文档指向它的链接。
- Git 钩子仅覆盖正常执行钩子的本机 Git 操作。没有远端时也检查初次提交。明确仅指向其他平台的仓库不自动启用。签名提交、非标准推送和特殊文件若无法完整核查，应暂停并说明。

## 快照复核

- 单一 origin 目标的提交与推送可使用安装目录下的 snapshot-reviews.json。仅在核对实际目标、逐项人工复核后登记。远端地址摘要和清单摘要必须同时匹配。清单由完整快照中所有相对路径与原始字节的 SHA-256 排序生成，不读取项目提供的审批。远端、文件或路径有变，原记录不再适用，执行常规检查并重新核实任何命中。
- 对可复核的隐私告警，先定位每一条命中，核实不存在真实敏感数据。同一内容同类命中必须能唯一定位到登记行。按 verified_sites.scope_id 绑定目标、快照、路径与内容对应的命中编号、类别和确切行号。不要把快照记录转存为通用批准。身份、附件、Gitleaks、工具异常和覆盖缺口不能这样确认。只记录脱敏位置和摘要。
- 对前端入口，先验证真实站点目录、静态服务或打包输出。依赖资源还要核实锁文件、安装来源和产物一致性。动态片段须核实导航、唯一视图、路由及实际行为。每页完整登记路径、出现次数和逐项资源摘要。只在隔离副本映射已验证的文件或把动态视图显式表示为同名片段。保留原始 URL 和所有片段检查，不修改上传内容，不执行项目代码。缺失资源、异常、错误片段或链接检查失败均阻止发布。
- 复核后使用相同输入重新运行对应模式。检查新增的 reviewed-scoped 和 verified-site 计数，核实与实际清单一致。发布附件、首次公开或多目标推送不能套用本次单目标复核。

## 逐帧与二进制复验

- 静态 PNG 校验区块、元数据、压缩流和像素行。ICO 检查 PNG 帧，单帧 GIF 核对数据子块、LZW 结束码和注释。简单纯色证据充分时不依赖 OCR。其他图像无文字时须先成功执行 OCR，再人工复核浅色和深色背景、去透明层原色、二维码与画面。只有明确无隐私疑点才可用 evidence.image_record 在安装目录 visual-reviews.json 登记。记录绑定对象、路径、帧位置、原始字节和像素。逐帧复核需 Pillow、NumPy 和 OpenCV。无法完成时保留待复核状态。
- 安装目录若有专用 references/local-verification.md，在核验对应构建前先读它。专用复核器和本机记录不随公共安装包提供。仅逐件登记并独立复现的构建才可调用本机 scripts/runtime_proof.py。运行时按具体附件、嵌套路径、摘要、来源、类别和行号验证。缺少证据、输入不符或有新命中时不能继续。不得从待审项目导入验证器或批量接受风险。
- 可在安装目录运行 python -I -B -X utf8 tests/test_visual_evidence.py 验证逐帧复核。构建来源记录不能替代对实际程序、源码、导出常量和嵌套内容的隐私检查。
