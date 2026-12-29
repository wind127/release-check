"""Run with python -I -B -X utf8 check.py <files...> or --pick."""
import argparse
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
import json
import os
import sys

BASE = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE))
from audit import Audit


def build_report(paths, *, ocr=True):
    if not paths:
        raise ValueError()
    runner = Audit(ocr=ocr)
    for path in paths:
        runner.add(path)
    report = runner.finish()
    report['time'] = datetime.now(timezone(timedelta(hours=8))).strftime('%Y-%m-%d %H:%M')
    report['format'] = 1
    report['ocr'] = ocr
    report['levels'] = Counter(g['level'] for g in report['groups'])
    return report


def render(report):
    template = (BASE / 'report.html.in').read_text('utf-8')
    value = json.dumps(report, ensure_ascii=False, separators=(',', ':'))
    return template.replace('@@REPORT@@', value.replace('<', '\\u003c').replace('>', '\\u003e').replace('&','\\u0026'))


def status(report):
    levels = report['levels']
    if levels.get('stop'):
        return 2
    if levels.get('gap'):
        return 3
    return 1 if levels.get('review') else 0


def new_folder():
    parent = BASE / 'reports'
    parent.mkdir(exist_ok=True)
    stamp = datetime.now().strftime('%Y%m%d-%H%M%S-%f')
    folder = parent / stamp
    folder.mkdir()
    return folder


def save(report, folder):
    html = folder / 'report.html'
    with (folder / 'report.json').open('x', encoding='utf-8') as out:
        json.dump(report, out, ensure_ascii=False, indent=2)
    with html.open('x', encoding='utf-8') as out:
        out.write(render(report))
    return html


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(4, '参数有误，使用 --help 查看用法。 Invalid arguments. Run with --help for usage.\n')


def main():
    ap = Parser(description='只读检查指定本地文件，不递归搜索目录。 Read local files without changing them or scanning folders.')
    ap.add_argument('--no-ocr', action='store_true', help='不调用本机 OCR，图片会标明未读取。 Skip OCR and flag unread images.')
    select = ap.add_mutually_exclusive_group()
    select.add_argument('--json', action='store_true', help='以 JSON 输出汇总。 Print a JSON summary for explicit files.')
    select.add_argument('--pick', action='store_true', help='手动选择本地文件，检查后打开报告。 Select files and open the report on Windows.')
    select.add_argument('--demo', action='store_true', help='检查两份合成 ZIP 样例，验证扫描结果。 Check two synthetic ZIP files.')
    ap.add_argument('files', type=Path, nargs='*', help='一份或多份文件的路径。 Paths to one or more files.')
    args = ap.parse_args()
    if args.files and (args.pick or args.demo):
        ap.error('')
    paths = args.files
    if args.pick:
        if os.name != 'nt':
            ap.error('')
        from tkinter import Tk, filedialog
        window = Tk()
        window.withdraw()
        try:
            paths = [Path(p) for p in filedialog.askopenfilenames(parent=window, initialdir=BASE.parent,
                        title='选择要核对的交付文件，可多选。仅在本机处理 Choose files for local review')]
        finally:
            window.destroy()
        if not paths:
            return 0
    if args.demo:
        from demo import run_demo
        folder = new_folder()
        report = run_demo(folder, build_report)
        html = save(report, folder)
        print("Demo OK: 1 local path before, 0 after / 合成样例通过，本机路径命中从 1 处降至 0 处。")
        print(html.relative_to(BASE).as_posix())
        return 0
    if not paths:
        ap.error('')
    if not args.json:
        print('正在本机检查文件和元数据，含图片时会尝试本机文字识别。' if not args.no_ocr else '正在本机检查文件和元数据。', flush=True)
        print('Checking files and metadata locally.' if args.no_ocr else 'Checking files and metadata locally, including OCR where available.', flush=True)
    report = build_report(paths, ocr=not args.no_ocr)
    html = save(report, new_folder())
    c = report['levels']
    if args.json:
        print(json.dumps(dict(inputs=len(report['packages']), stop=c['stop'], review=c['review'],
                              gap=c['gap'], exit_code=status(report), report=html.relative_to(BASE).as_posix())))
        return status(report)
    print(f"已读入 {len(report['packages'])} 个输入项。需暂停 {c['stop']} 组，需复核 {c['review']} 组，覆盖缺口 {c['gap']} 组。")
    print(f"Inputs {len(report['packages'])} | High risk {c['stop']} | Review {c['review']} | Coverage gaps {c['gap']}")
    if c['stop']:
        print("Pause sharing. Inspect the flagged locations and resolve high-risk findings before retrying.")
    if c['review']:
        print("Review the flagged content and confirm permission to share it.")
    if c['gap']:
        print("Some content was not fully checked. Inspect it separately or retry with readable input.")
    if not status(report):
        print("No risks detected within the checks performed. Confirm the intended recipients before sharing.")
    print(html.relative_to(BASE).as_posix())
    if args.pick:
        try:
            os.startfile(str(html))
        except OSError:
            print('报告已保存，系统未能自动打开。 The report was saved. Open the path printed above.')
            return 4
    return status(report)


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (KeyboardInterrupt, Exception):
        print('检查未完成。输入、工具或样例有变动，或报告目录不可写。未给出通过结论。 Check incomplete. Verify the inputs, tools and report folder permissions, then retry before sharing.', file=sys.stderr)
        sys.exit(4)
