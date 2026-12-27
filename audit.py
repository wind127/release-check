"""Local release inspection. Report objects never hold raw findings or member names."""
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import islice
from pathlib import PurePosixPath
import re
import stat
import struct
import unicodedata

from archives import ISSUES, MAX_INPUT, walk
from bundle import read_bundle
from media import MEDIA_RULES, inspect_media
from rules import RULES, scan_text
from icon_frames import unpack_ico, check_gif

MIB = 1 << 20
CHECKS = {**RULES, **ISSUES, **MEDIA_RULES,
    'unreadable': ('gap', '文件未读完', '文件不可读、发生变化、超限或解析中断。'),
    'link': ('gap', '未读链接或特殊文件', '只接受普通文件，不跟随链接或重解析点。'),
    'env': ('review', '私有配置或工作记录', '文件名对应环境配置、身份资料、历史、缓存或本地数据库。'),
    'hidden': ('review', '隐藏工作目录', '文件名指向版本库、编辑器或助手的本地工作目录。'),
    'binary': ('gap', '二进制或未知编码', '未能按受支持的文本或媒体格式解析，未判断正文。'),
    'simple_svg': ('note', '简单矢量图', '已核对受限几何元素、属性与源码。'),
    'uniform_png': ('note', '单色 PNG', '核对了像素、压缩数据、透明层与区块。'),
    'verified_binary': ('note', '二进制复验完成', '包、构建、来源和逐成员证据一致。'),
    'verified_nested': ('note', '已逐行复核', '包、嵌套路径、成员摘要、行号和命中类别均已核对。'),
    'limited': ('gap', '已达到处理上限', '本项超出文本、图片或命中数量上限。'),
    'bundle': ('gap', 'Git 包未完整读取', '损坏、过大、增量或不支持的 Git bundle，未访问包外仓库。'),
    'embedded': ('gap', '历史中的其他容器', 'Git 对象中另有归档或嵌入数据，没有继续解包。'),
    'ocr_off': ('gap', '图片文字未读取', 'OCR 不可用、运行失败、超限或本次未启用。'),
    'ocr_empty': ('gap', '图片未识别出文字', '本机 OCR 未返回文字。图像内容仍未确认。'),
    'ocr_ok': ('note', '图片已做文字识别', '仅扫描 OCR 返回的文字。图像中的人脸、二维码和识别遗漏仍需视觉核对。'),
    'verified_visual': ('note', '逐帧复核完成', 'OCR 成功，人工已核实图形、文字、透明层与二维码。'),
    'checksum': ('stop', '文件校验不一致', '清单中记录的 SHA-256 与同包对应成员不一致。'),
    'checksum_gap': ('gap', '清单未核完', '清单格式不支持、对应成员缺失或成员不唯一。'),
    'svg': ('gap', '图形外观未核对', '已扫描 SVG 源码，未渲染矢量图、外部链接或嵌入资源。'),
    'inline': ('gap', '内嵌数据', '发现较长的内嵌编码内容，文本规则无法核实其内部信息。'),
    'author': ('review', '提交署名需核对', '作者、提交者或标签署名未使用可识别的 GitHub 隐私邮箱。'),
    'name_only': ('note', 'Git 署名仍可见', '邮箱符合 GitHub 隐私邮箱格式。作者名与账号仍可见，未判断公开授权。'),
}
EXT = set('md txt html css json toml yaml yml xml ts tsx js jsx py ps1 sh bat cmd jpg jpeg png svg gif webp zip tgz gz tar bundle docx pptx xlsx log pdf ini env sql mjs'.split())
PRIVATE_FILES = {'.npmrc', '.pypirc', '.netrc', '.git-credentials', 'credentials', 'id_rsa',
                 'id_ed25519', 'cookies', 'cookies.txt', 'cookies.json', 'auth.json', '.bash_history',
                 '.ds_store', 'thumbs.db', 'desktop.ini', '.env', 'secrets.json', 'credentials.json'}
TEST_FILE = re.compile(r'(^|[/_.-])(tests?|specs?|fixtures?|__tests__)([/_.-]|$)', re.I)
EMBEDDED = re.compile(r'(?i)(?:;base64,|base64\s*[:=]\s*["\x27]?)[a-z\d+/=\r\n]{128}')


def digest(raw):
    return sha256(raw).hexdigest()


def file_hash(path):
    h = sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(MIB), b''):
            h.update(chunk)
    return h.hexdigest()


def filetype(name):
    ext = name.lower().split('.')[-1]
    return ext.upper() if ext in EXT else '文件'


def decode(raw):
    if raw.startswith((b'\xff\xfe\0\0', b'\0\0\xfe\xff')):
        return raw.decode('utf-32')
    if raw.startswith((b'\xff\xfe', b'\xfe\xff')):
        return raw.decode('utf-16')
    if b'\0' in raw:
        return None
    try:
        return raw.decode('utf-8-sig')
    except UnicodeError:
        return raw.decode('gb18030')


def filename_rules(name):
    s = name.replace('\\', '/').lower().strip('/')
    leaf = s.split('/')[-1]
    if (leaf in PRIVATE_FILES or leaf.startswith('.env.') and leaf not in {'.env.example', '.env.template', '.env.sample'}
            or leaf.endswith(('.sqlite', '.sqlite3', '.db', '.pem', '.key', '.pfx', '.p12', '.kdbx', '.log', '.har', '.bak'))):
        yield 'env'
    if any(p in {'.git', '.svn', '.idea', '.codex', '.claude', '.history', '.ssh', '.aws', '__macosx'} for p in s.split('/')):
        yield 'hidden'


def get_findings(text):
    # No excerpts, values or user-provided strings cross the reporting boundary.
    results = list(islice(scan_text(text), 1001))
    if len(results) > 1000:
        results[-1] = ('limited', 0)
    if EMBEDDED.search(text):
        results.append(('inline', 0))
    return results


class Audit:
    def __init__(self, ocr=True, evidence=None):
        self.ocr = ocr
        self.evidence = evidence
        self.packages = []
        self.cache = {}
        self.images = {}
        self.media_locations = defaultdict(list)
        self.groups = {}
        self.bytes_queued = 0
        self.seen = set()
        self.totals = Counter()
        self.n_events = 0

    def hit(self, loc, code, source, line=0):
        pkg, place, key, is_test = loc
        if self.n_events >= 40000 and code != 'limited':
            if not pkg.get('truncated'):
                pkg['truncated'] = True
                self.hit(loc, 'limited', '检查上限')
            return
        self.n_events += 1
        # Only aggregate identical content, category and context. Keep every package.
        group_key = (key, code, source, is_test)
        item = self.groups.setdefault(group_key, dict(code=code, source=source, test=is_test, lines=set(), locations=set()))
        item['locations'].add((pkg['id'], place))
        if line:
            item['lines'].add(line)

    def text(self, loc, text, source, cache=False, chain=()):
        key = loc[2]
        if cache and key in self.cache:
            hits = self.cache[key]
        else:
            hits = get_findings(text)
            if cache and len(self.cache) < 30000 and len(hits) < 200:
                self.cache[key] = hits
        for code, line in hits:
            reviewed = (chain and source == '正文' and self.evidence is not None and
                        self.evidence.reviewed(loc[0].get('_key'), chain, key, code, line, 'zip'))
            self.hit(loc, 'verified_nested' if reviewed else code, source, line)

    def name(self, loc, name):
        safe = (loc[0], loc[1], digest(name.encode('utf-8', 'surrogatepass')), loc[3])
        for code in filename_rules(name):
            self.hit(safe, code, '名称')
        self.text(safe, unicodedata.normalize('NFKC', name), '名称')

    def content(self, loc, name, raw, source, chain=()):
        pkg, place, key, test = loc
        self.seen.add(key)
        if raw.startswith((b'# v2 git bundle', b'# v3 git bundle')):
            if source == '历史文件':
                self.hit(loc, 'embedded', source)
            else:
                self.git(loc, raw)
            return
        if name.lower().endswith('.bundle'):
            self.hit(loc, 'bundle', source)
        if self.evidence is not None and self.evidence.executable is not None and (
                raw.startswith(b'MZ') or name.lower().endswith(('.exe', '.dll', '.pyd', '.scr', '.sys', '.ocx'))):
            verified = bool(chain and source == '正文' and
                            self.evidence.binary(pkg.get('_key'), chain, key))
            self.evidence.executable(pkg['_key'], raw, verified)
            if verified:
                self.hit(loc, 'verified_binary', source)
            return
        if name.lower().endswith('.ico') or raw.startswith(b'\x00\x00\x01\x00'):
            try:
                frames = unpack_ico(raw)
            except (ValueError, IndexError, OverflowError, struct.error):
                self.hit(loc, 'media_unknown', 'ICO')
            else:
                for i, frame in enumerate(frames):
                    slot = f'{place} / ICO {i+1} of {len(frames)}'
                    self.content((pkg, slot, digest(frame), test), 'frame.png', frame, source)
                return
        if raw.startswith((b'GIF87a', b'GIF89a')):
            try:
                is_image, codes, strings = True, [], check_gif(raw)
            except Exception:
                self.hit(loc, 'media_partial', 'GIF')
                is_image, codes, strings = inspect_media(name, raw)
        else:
            is_image, codes, strings = inspect_media(name, raw)
        for code in codes:
            self.hit(loc, code, '元数据')
        for text in strings:
            self.text(loc, text, '图片元数据')
        if is_image and 'media_unknown' in codes and not raw.startswith((b'GIF8', b'II*\0', b'MM\0*')):
            # A mislabelled plaintext file must not escape the text rules.
            if b'\0' not in raw and len(raw) <= 8 * MIB:
                self.text(loc, raw.decode('utf-8', 'replace'), source, True)
        if is_image:
            pkg['counts']['images'] += 1
            if self.evidence is not None and not codes and self.evidence.uniform_png(raw):
                self.hit(loc, 'uniform_png', '图片')
                return
            self.media_locations[key].append(loc)
            if self.ocr and key not in self.images and len(raw) <= 12*MIB and self.bytes_queued + len(raw) <= 96*MIB and len(self.images) < 256:
                self.images[key] = raw
                self.bytes_queued += len(raw)
            return
        if len(raw) > 8*MIB:
            self.hit(loc, 'limited', source)
            return
        if raw.startswith((b'PK\x03\x04', b'\x1f\x8b', b'7z\xbc\xaf', b'Rar!')) or raw[257:262] == b'ustar':
            self.hit(loc, 'embedded', source)
            return
        if name.lower().endswith('.svg') or b'<svg' in raw[:500].lower():
            simple = self.evidence is not None and self.evidence.simple_svg(raw)
            self.hit(loc, 'simple_svg' if simple else 'svg', source)
        try:
            t = decode(raw)
        except UnicodeError:
            t = None
        if t is None or raw.startswith((b'%PDF', b'MZ\x90', b'\x7fELF')):
            verified = (chain and source == '正文' and self.evidence is not None and
                        self.evidence.binary(pkg.get('_key'), chain, key))
            if not verified and self.evidence is not None and self.evidence.opaque is not None:
                self.evidence.opaque(pkg['_key'], raw)
            self.hit(loc, 'verified_binary' if verified else 'binary', source)
            return
        pkg['counts']['text'] += 1
        self.text(loc, t, source, True, chain)

    def git(self, loc, raw):
        pkg, place, key, _ = loc
        try:
            if pkg['counts']['bundles'] >= 3:
                raise ValueError()
            pkg['counts']['bundles'] += 1
            header, objects, names = read_bundle(raw)
            def utf8(value):
                try:
                    return value.decode('utf-8')
                except UnicodeError:
                    self.hit(loc, 'bundle', '字符编码')
                    return value.decode('utf-8', 'replace')
            self.text(loc, utf8(header), 'Git 引用')
            pkg['counts']['refs'] += sum(1 for x in header.splitlines()[1:] if not x.startswith(b'@'))
            for oid, (kind, body) in objects.items():
                pkg['counts'][kind] += 1
                obj = (pkg, f'{place} › {kind} {oid[:12]}', digest(body), False)
                aliases = sorted(utf8(n) for n in names[oid])
                for name in aliases:
                    self.name(obj, name)
                if kind == 'tree':
                    continue
                if kind == 'blob':
                    alias = aliases[0] if aliases else ''
                    test = bool(aliases) and all(TEST_FILE.search(n) for n in aliases)
                    self.content((*obj[:3], test), alias, body, '历史文件')
                else:
                    content = utf8(body)
                    self.text(obj, content, '提交与标签')
                    for line, s in enumerate(content.partition('\n\n')[0].splitlines(), 1):
                        if s.startswith(('author ', 'committer ', 'tagger ')):
                            pkg['counts']['signatures'] += 1
                            if not re.search(r'<[^<>\s@]+@users\.noreply\.github\.com> \d+ [+-]\d{4}$', s, re.I):
                                self.hit(obj, 'author', '提交与标签', line)
                            else:
                                self.hit(obj, 'name_only', '提交与标签', line)
        except Exception:
            self.hit(loc, 'bundle', 'Git 包')

    def manifests(self, hashes, lists):
        for loc, path, content in lists:
            try:
                lines = content.decode('utf-8-sig').splitlines()
                if not lines or len(lines) > 20000:
                    raise ValueError()
                for i, entry in enumerate(lines, 1):
                    match = re.fullmatch(r'([a-fA-F0-9]{64}) [ *](.+)', entry)
                    if not match:
                        self.hit(loc, 'checksum_gap', '校验清单', i)
                        continue
                    target = PurePosixPath(path[-1]).parent / match[2]
                    actual = hashes.get((*path[:-1], str(target)), [])
                    if len(actual) != 1 or '..' in target.parts or target.is_absolute():
                        self.hit(loc, 'checksum_gap', '校验清单', i)
                    elif actual[0] != match[1].lower():
                        self.hit(loc, 'checksum', '校验清单', i)
                    else:
                        loc[0]['counts']['checksums'] += 1
            except (ValueError, UnicodeError):
                self.hit(loc, 'checksum_gap', '校验清单')

    def add(self, path, object_key=None):
        pid = f'P{len(self.packages) + 1:02d}'
        pkg = dict(id=pid, name=filetype(path.name), sha='', size=0, counts=Counter())
        if object_key is not None:
            pkg['_key'] = object_key
        self.packages.append(pkg)
        fallback = (pkg, '外层文件', pid, False)
        try:
            st = path.lstat()
            if not stat.S_ISREG(st.st_mode) or getattr(st, 'st_file_attributes', 0) & 1024:
                self.hit(fallback, 'link', '输入')
                return
            if st.st_size > MAX_INPUT:
                self.hit(fallback, 'limited', '输入')
                return
            with path.open('rb') as stream:
                raw = stream.read(MAX_INPUT + 1)
            if len(raw) != st.st_size or path.stat().st_mtime_ns != st.st_mtime_ns:
                self.hit(fallback, 'unreadable', '输入')
                return
            key = digest(raw)
            pkg.update(size=len(raw), sha=key)
            hashes, lists, places, indexes = defaultdict(list), [], {}, Counter()
            for chain, kind, data in walk(path.name, raw):
                name = chain[-1]
                first = chain not in places
                if first:
                    if len(chain) == 1:
                        place = '外层文件'
                    else:
                        parent = chain[:-1]
                        indexes[parent] += 1
                        prefix = '' if len(chain) == 2 else places[parent] + ' › '
                        place = prefix + f'#{indexes[parent]} {filetype(name)}'
                    places[chain] = place
                place = places[chain]
                fingerprint = digest(data) if kind in ('file','archive','meta') else pid + place
                loc = (pkg, place, fingerprint, bool(TEST_FILE.search(name)))
                if first:
                    self.name(loc, name)
                if kind.startswith('issue:'):
                    self.hit(loc, kind[6:], '容器')
                elif kind == 'meta':
                    try:
                        self.text(loc, decode(data) or data.decode('utf-8'), '包内元数据', True)
                    except UnicodeError:
                        if self.evidence is not None and self.evidence.opaque is not None:
                            self.evidence.opaque(pkg['_key'], data)
                        self.hit(loc, 'binary', '包内元数据')
                elif kind in ('file', 'archive'):
                    hashes[chain].append(fingerprint)
                    pkg['counts'][kind] += 1
                    if kind == 'file':
                        if name.lower().split('/')[-1].endswith(('.sha256', 'sha256sums', 'sha256sums.txt')):
                            if len(data) < MIB:
                                lists.append((loc, chain, data))
                            else:
                                self.hit(loc, 'checksum_gap', '校验清单')
                        self.content(loc, name, data, '正文', chain[1:] if object_key else ())
            self.manifests(hashes, lists)
            if path.stat().st_size != len(raw) or path.stat().st_mtime_ns != st.st_mtime_ns or file_hash(path) != key:
                self.hit(fallback, 'unreadable', '输入')
        except Exception:
            self.hit(fallback, 'unreadable', '输入')

    def finish(self):
        ocr_text = {}
        if self.images:
            try:
                from winocr import recognize
                ocr_text = dict(zip(self.images, recognize(list(self.images.values()))))
            except Exception:
                pass
        for key, locations in self.media_locations.items():
            text = ocr_text.get(key)
            code = 'ocr_off' if text is None else ('ocr_empty' if not text.strip() else 'ocr_ok')
            self.totals[code] += 1
            results = set()
            if text:
                results.update(get_findings(text))
                compact = re.sub(r'(?<=[a-zA-Z0-9_.@:/\\+-]) +(?=[a-zA-Z0-9_.@:/\\+-])', '', text)
                if compact != text:
                    results.update(get_findings(compact))
            for loc in locations:
                verified = (code == 'ocr_empty' and self.evidence is not None
                            and self.evidence.image(loc, self.images[key]))
                self.hit(loc, 'verified_visual' if verified else code, '图片')
                if text:
                    for check, line in sorted(results):
                        self.hit(loc, check, '图片文字', line)
        self.images.clear()
        self.totals.update(unique=len(self.seen), unique_images=len(self.media_locations))
        for pkg in self.packages:
            self.totals.update(pkg['counts'])
        rows = []
        for group in self.groups.values():
            code = group["code"]
            level, title, detail = CHECKS[code]
            rows.append(dict(**{k: v for k, v in group.items() if k not in ('locations', 'lines')},
                             locations=sorted(group['locations']), lines=sorted(group['lines']),
                             level=level, title=title, detail=detail))
        return dict(packages=self.packages, totals=self.totals, groups=rows)
