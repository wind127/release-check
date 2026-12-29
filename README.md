[English](README.md) · [简体中文](README.zh-CN.md)

# Release Check

Before you share a build, scan release archives offline for sensitive information, including possible credentials, local paths and personal details. The report points to each finding and omits the matched text.

The demo checks two synthetic ZIPs. The first contains a machine-specific path on line 2 inside a nested ZIP. The second uses a relative path. Release Check reads both files without changing them.

[![Actual local report for the synthetic demo showing one path finding before and zero after](docs/demo.png)](#quick-start)

## Quick start

The demo needs Python 3.10+ and Git for cloning. No package installation, service keys or paid APIs are required. The CLI explains outcomes and next steps in Chinese and English. The offline HTML report includes English status labels and guidance for each risk level. Detailed findings and some Windows prompts remain in Simplified Chinese.

```text
Follow the Quick Start at https://github.com/wind127/release-check in a fresh directory, run the synthetic demo only, and return its verification result and local report path.
```

```shell
git clone https://github.com/wind127/release-check.git
cd release-check
python -I -B -X utf8 check.py --demo
```

Success prints **Demo OK** and a path under `reports/`. The same folder contains `before.zip`, `after.zip`, `report.html` and `report.json`. The demo checks that the only finding points to line 2 of the first configuration. Its exit code is 0 when this expectation holds.

**[Check your own files](#check-your-own-files)** with the same script. You can skip the optional Codex skill and Git hooks below for a one-time scan.

## GitHub preflight for Codex

The optional [GitHub Preflight skill](skills/github-preflight/SKILL.md) checks staged changes, commit messages, Git identities, outgoing history, branch names and annotated tags. It returns **BLOCK** if Gitleaks or the text rules flag credentials, private email addresses or local paths, or if a core check fails. Public repositories can [register a verified baseline](skills/github-preflight/references/workflow.md#公开历史复用) to avoid rechecking previously reviewed ancestors.

For a Release, the default check covers the tag, title, notes and text attachments. **Binary attachments are checked by name and digest only.** The default workflow skips unpacking archives, inspecting EXEs, decoding media and requesting rebuilds. Standalone Release Check still scans archives as before.

Both modes recognize narrow syntax patterns such as typed parameters and Fetch credential modes. For a possible fixture or public credit, [verify every flagged line](skills/github-preflight/references/workflow.md#文本复核). Both modes can reuse the same repository-scoped text evidence. Deep detectors retain their own checks. The installer archives legacy global approvals locally and removes them from the active configuration. Gitleaks findings, invalid identities and incomplete checks still block the operation.

**Core installation.** From a reviewed checkout, use Python 3.10+, Git and a verified Gitleaks executable. Adjust the executable path below (`gitleaks.exe` on Windows). The installer pins its digest locally. Use a private scratch directory outside the checkout.

~~~shell
python -I -B -X utf8 skills/github-preflight/scripts/install.py --gitleaks ../tools/gitleaks --scratch ../scratch --git-hooks
~~~

`--git-hooks` adds three user-level Git hooks alongside existing project hooks and requires Git with configuration-based hooks (tested on 2.56). Omit it for skill-only use. Restart Codex if needed and invoke `$github-preflight`. The [publication workflow](skills/github-preflight/references/workflow.md) uses GitHub CLI to change visibility or create a Release. Local hooks cannot control actions in GitHub's web UI.

**Optional deep checks.** For the full installation, place Gitleaks, lychee, actionlint and zizmor beside a trusted JSON manifest. Use an array with each executable's basename in `file` and its verified hash in `sha256`. Add `--update` if upgrading an existing installation.

~~~shell
python -I -B -X utf8 skills/github-preflight/scripts/install.py --tools ../tools/verified-tools.json --scratch ../scratch --fetch-rules --git-hooks
~~~

The installer verifies two pinned rule files from GitHub. For offline installation, replace `--fetch-rules` with `--guard` and `--guardian` file paths. To inspect selected files, put `--deep` before the subcommand, as in `preflight.py --deep files build.zip`. Deep checks support [static EXE inspection and build verification](skills/github-preflight/references/workflow.md#程序与构建来源) and [local MP4 and animated GIF review](skills/github-preflight/references/workflow.md#媒体复核). Media checks use PyAV, Pillow, NumPy, OpenCV and Windows OCR. **REVIEW** pauses the affected operation pending further checks. Only **PASS** with exit code 0 allows an authorized action to proceed.

## Check your own files

On Windows, double-click **check.cmd** to select one or more files and open the report. This mode requires tkinter. The CLI accepts explicit files, in order, and does not walk directories.

```shell
python -I -B -X utf8 check.py build.zip package.tgz
python -I -B -X utf8 check.py --no-ocr release.bundle
python -I -B -X utf8 check.py --json build.zip
```

With explicit files, `--json` prints a single JSON summary with input and finding counts, the exit code and the HTML report path relative to `check.py`. Input names and matched text stay out of this summary. Keep the full reports private.

Expand an input such as **P01** to see its SHA-256, entry numbers and lines. Each **#** counts distinct names in archive order from 1, including directory entries. Duplicate names can share an index and are flagged separately. **›** separates archive levels. Historical files use Git object prefixes. Drop a file onto the report to compare its bytes by SHA-256 in the browser. This does not rerun the checks.

| Exit | Meaning for explicit file inputs |
|---|---|
| 0 | No findings requiring review or known coverage gaps within the checks performed |
| 1 | Review a privacy or packaging finding |
| 2 | Possible credential or checksum mismatch |
| 3 | At least one coverage gap |
| 4 | Invalid invocation or incomplete run |

Priority is 4, 2, 3, 1, 0. The JSON report retains all categories. Cancelling the Windows picker returns 0 without a report, so use explicit file inputs for automation.

## Coverage and limits

- Reads common ZIP variants, Office Open XML, TAR, TGZ, gzip, bzip2, xz and standalone Git bundles in memory. Checks common patterns in names, text and metadata, including Chinese contact details, and compares supported SHA-256 lists against members. Git checks cover only the supplied bundle. Display names can remain visible even with privacy email addresses.
- PNG, JPEG and WebP checks cover selected metadata. Windows OCR uses Windows PowerShell and a locally installed recognition language. With OCR disabled or unavailable, images have a coverage gap. SVG source is scanned without rendering. OCR can miss text. Faces, QR content, arbitrary binary formats and audiovisual content are outside the checks.
- Limits per input include 128 MiB of input, 64 MiB per expanded member or stream, 256 MiB of archive expansion, 12,000 entries and six archive levels. Text checks are limited to 8 MiB per item. Oversized, encrypted, damaged or unsupported data can remain unread. Use an isolated environment for untrusted inputs.
- The tool does not validate credentials online, repair files, publish results or enforce a release policy. Reports omit matched text and original input names but retain file fingerprints, locations and counts. Keep them local. A clean result cannot establish permission to publish or rule out all sensitive data.

## Tests

```shell
python -B -X utf8 -m unittest discover
```

Tests use synthetic data. The OCR protocol tests use mocks and do not measure recognition accuracy.
