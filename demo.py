"""Deterministic synthetic archives for the offline, self-checking demo."""
from io import BytesIO
from zipfile import ZipFile, ZipInfo


def _zip(name, contents):
    output = BytesIO()
    with ZipFile(output, 'w') as archive:
        archive.writestr(ZipInfo(name), contents)
    return output.getvalue()


def examples():
    for name, directory in [('before.zip', 'X:/DemoWorkspace/output'), ('after.zip', './output')]:
        settings = ('[build]\noutput = "' + directory + '"\n').encode('ascii')
        yield name, _zip('package.zip', _zip('settings.toml', settings))


def run_demo(folder, scan):
    paths = []
    for name, data in examples():
        path = folder / name
        with path.open('xb') as output:
            output.write(data)
        paths.append(path)
    report = scan(paths, ocr=False)
    findings = report['groups']
    if (len(findings) != 1 or findings[0]['code'] != 'local_path'
            or findings[0]['level'] != 'review' or findings[0]['lines'] != [2]
            or findings[0]['locations'] != [('P01', '#1 ZIP › #1 TOML')]
            or [item['counts']['file'] for item in report['packages']] != [1, 1]):
        raise ValueError('unexpected demo results')
    report['demo'] = True
    for item, path in zip(report['packages'], paths):
        item['name'] = path.name
    return report
