[English](README.md) · [简体中文](README.zh-CN.md)

# Release Check

Before sharing a build, maintainers can find local paths, possible credentials and personal details buried in release archives, with an offline report that leaves out the matched text.

The demo checks two synthetic ZIPs. The first contains a machine-specific path on line 2 inside a nested ZIP. The second uses a relative path. Release Check reads both files without changing them.

[![Actual local report for the synthetic demo showing one path finding before and zero after](docs/demo.png)](#quick-start)

## Quick start

The demo needs Python 3.10+ and Git for cloning. Use a GitHub account with repository access if the repository is private. No package installation, service keys or paid APIs are required. Reports and Windows prompts are in Simplified Chinese.

```text
Follow the Quick Start at https://github.com/wind127/release-check in a fresh directory, run the synthetic demo only, and return its verification result and local report path.
```

```shell
git clone https://github.com/wind127/release-check.git
cd release-check
python -I -B -X utf8 check.py --demo
```

Success prints **Demo OK** and a path under `reports/`. The same folder contains `before.zip`, `after.zip`, `report.html` and `report.json`. The demo checks that the only finding points to line 2 of the first configuration. Its exit code is 0 when this expectation holds.

## GitHub preflight for Codex

The optional [GitHub Preflight skill](skills/github-preflight/SKILL.md) checks the Git index, outgoing history, branch names, annotated tag identities, release notes and actual upload files. A blocking finding, tool failure or incomplete scan stops the operation. Run [the publication checklist](skills/github-preflight/references/workflow.md) for GitHub-only surfaces such as PRs, old downloads and Actions logs.

The gate returns **PASS**, **REVIEW** or **BLOCK**. Basic shapes and verified single-color images can pass automatically. Incomplete evidence pauses the affected operation. Private data, credentials and integrity failures block it. For existing public repositories, [register a verified baseline](skills/github-preflight/references/workflow.md#公开历史复用) to reuse audited ancestors while checking new commits, tags and deliverables. The scanner inspects PE files without running them. [Capture the source revision and artifact hashes](skills/github-preflight/references/workflow.md#程序与构建来源) at build time for a Windows release.

MP4 and animated GIF checks run locally. The scanner inspects frames, QR codes, text, subtitles and metadata, and flags non-silent audio for listening. [Scoped media review](skills/github-preflight/references/workflow.md#媒体复核) reuses the same verified bytes. Only a verified private development branch may defer a visual complexity warning. Sensitive content remains blocked on all targets. Media checks use PyAV, Pillow, NumPy, OpenCV and Windows OCR. They never upload media for analysis.

Install from a reviewed checkout with Python 3.10+, a recent Git with configuration-based hooks (tested on 2.56), and a trusted local tool manifest. Supply a JSON array with one object per executable. Each object needs a `file` basename and its verified `sha256`. Put the four binaries (Gitleaks, lychee, actionlint and zizmor) beside that manifest. The example assumes a sibling `tools` directory and a private scratch directory outside this checkout.

~~~shell
python -I -B -X utf8 skills/github-preflight/scripts/install.py --tools ../tools/verified-tools.json --scratch ../scratch --fetch-rules --git-hooks
~~~

The installer fetches two pinned rule files from GitHub and verifies their hashes. Offline installs can supply `--guard` and `--guardian` file paths instead of `--fetch-rules`. It installs a user skill and, with `--git-hooks`, adds three user Git hooks without replacing project hooks. Omit that flag for skill-only use. Restart Codex if needed and invoke `$github-preflight`. Use an isolated installation for the optional end-to-end test. GitHub visibility and Release operations require GitHub CLI and the guarded Codex workflow. These local checks do not control clicks in GitHub's web UI.

## Check your own files

On Windows, double-click **check.cmd** to select one or more files and open the report. This mode requires tkinter. The CLI accepts explicit files, in order, and does not walk directories.

```shell
python -I -B -X utf8 check.py build.zip package.tgz
python -I -B -X utf8 check.py --no-ocr release.bundle
```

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
