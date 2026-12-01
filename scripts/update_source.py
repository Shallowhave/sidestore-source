#!/usr/bin/env python3
"""Update the source using newer, matching iPhone IPAs from GitHub Releases."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import struct
import subprocess
from tempfile import TemporaryDirectory
from urllib.parse import unquote, urlsplit
from urllib.request import Request, urlopen
from zipfile import BadZipFile, ZipFile

TARGET_IOS = (27, 0, 1)
MAX_IPA_BYTES = 2 * 1024**3
MAX_METADATA_BYTES = 1024**2
MAX_EXECUTABLE_BYTES = 192 * 1024**2
APP_INFO = re.compile(r'Payload/[^/]+\.app/Info\.plist')
PERMISSIONS_EXCLUDED = {'application-identifier', 'com.apple.developer.team-identifier'}
REPO_NAME = re.compile(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+')
BUNDLE_VERSION = re.compile(r'[0-9]+(?:\.[0-9]+){0,7}')
PRERELEASE_TRACKS = {
    'ish-app/ish': re.compile(r'builds/[0-9]+'),
    'yattee/yattee': re.compile(r'[0-9.]+-beta\.[0-9]+'),
    'kuscholar/ideck': re.compile(r'v[0-9.]+-alpha\.[0-9]+'),
}


def numeric_version(value):
    if not isinstance(value, str) or not BUNDLE_VERSION.fullmatch(value):
        raise ValueError('unsupported version format')
    return tuple(int(part) for part in value.split('.')) + (0,) * (8 - len(value.split('.')))


def version_key(record):
    return numeric_version(record['version']), numeric_version(record['buildVersion'])


def release_url(url):
    parsed = urlsplit(url)
    parts = parsed.path.strip('/').split('/')
    if parsed.scheme != 'https' or parsed.netloc != 'github.com' or parsed.query or parsed.fragment:
        raise ValueError('expected an HTTPS GitHub release asset URL')
    repo = '/'.join(parts[:2])
    if len(parts) < 6 or parts[2:4] != ['releases', 'download'] or not REPO_NAME.fullmatch(repo):
        raise ValueError('unexpected GitHub release asset path')
    return repo, unquote('/'.join(parts[4:-1])), unquote(parts[-1])


def filename_family(filename):
    # Keep platform and package-variant words. Ignore only delimited release/build numbers.
    return re.sub(r'(?<![a-z0-9])v?\d+(?:[.+-]\d+)*', '#', filename.casefold())


def release_candidates(releases, repo, current, old_urls):
    _, current_tag, current_file = release_url(current['downloadURL'])
    track = PRERELEASE_TRACKS.get(repo.lower())
    baseline = datetime.fromisoformat(current['date'])
    for release in sorted((r for r in releases if r.get('published_at')),
                          key=lambda r: r['published_at'], reverse=True):
        tag = release['tag_name']
        if release['draft'] or datetime.fromisoformat(release['published_at']) <= baseline:
            continue
        if tag.lower() in {'nightly', 'latest', 'alpha', 'beta', 'dev', 'continuous'}:
            continue
        if track and track.fullmatch(current_tag):
            if not track.fullmatch(tag):
                continue
        elif release['prerelease']:
            continue
        matches = []
        for asset in release['assets']:
            if asset['state'] != 'uploaded' or not asset['name'].lower().endswith('.ipa'):
                continue
            if filename_family(asset['name']) != filename_family(current_file):
                continue
            url = asset['browser_download_url']
            asset_repo, asset_tag, filename = release_url(url)
            if asset_repo.lower() == repo.lower() and asset_tag == tag and filename == asset['name']:
                matches.append(asset)
        if len(matches) == 1 and matches[0]['browser_download_url'] not in old_urls:
            yield release, matches[0]


def list_releases(repo):
    headers = {'Accept': 'application/vnd.github+json', 'User-Agent': 'sidestore-source-updater'}
    if token := os.environ.get('GH_TOKEN'):
        headers['Authorization'] = f'Bearer {token}'
    request = Request(f'https://api.github.com/repos/{repo}/releases?per_page=20', headers=headers)
    with urlopen(request, timeout=25) as response:
        return json.load(response)


def download_ipa(asset, target):
    size = asset['size']
    if not 0 < size <= MAX_IPA_BYTES:
        raise ValueError('IPA exceeds the download limit')
    subprocess.run(['curl', '--silent', '--show-error', '--fail', '--location',
                    '--proto', '=https', '--proto-redir', '=https', '--retry', '1',
                    '--retry-max-time', '110', '--max-time', '100', '--connect-timeout', '15',
                    '--max-filesize', str(size), '--output', str(target), '--',
                    asset['browser_download_url']], check=True, capture_output=True)
    if target.stat().st_size != size:
        raise ValueError('IPA length differs from GitHub release metadata')
    if digest := asset.get('digest'):
        algorithm, _, expected = digest.partition(':')
        if algorithm != 'sha256':
            raise ValueError('unsupported GitHub digest algorithm')
        with target.open('rb') as handle:
            if hashlib.file_digest(handle, 'sha256').hexdigest() != expected:
                raise ValueError('IPA SHA-256 differs from GitHub release metadata')


def macho_slices(executable):
    magic = executable[:4]
    if magic in (b'\xca\xfe\xba\xbe', b'\xca\xfe\xba\xbf'):
        wide = magic[-1] == 0xbf
        count, = struct.unpack_from('>I', executable, 4)
        if not 0 < count <= 32:
            raise ValueError('invalid universal Mach-O')
        for index in range(count):
            pos = 8 + index * (32 if wide else 20) + 8
            offset, size = struct.unpack_from('>QQ' if wide else '>II', executable, pos)
            if not size or offset + size > len(executable):
                raise ValueError('invalid Mach-O slice')
            yield memoryview(executable)[offset:offset+size]
    else:
        yield memoryview(executable)


def executable_permissions(executable):
    permissions = set()
    arm64 = False
    for binary in macho_slices(executable):
        magic = bytes(binary[:4])
        if magic not in (b'\xcf\xfa\xed\xfe', b'\xce\xfa\xed\xfe'):
            raise ValueError('unsupported Mach-O format')
        cpu, = struct.unpack_from('<I', binary, 4)
        arm64 |= cpu == 0x0100000c
        count, command_bytes = struct.unpack_from('<II', binary, 16)
        start = 32 if magic[0] == 0xcf else 28
        end = start + command_bytes
        if end > len(binary) or count > command_bytes // 8:
            raise ValueError('invalid Mach-O load commands')
        for _ in range(count):
            command, length = struct.unpack_from('<II', binary, start)
            if length < 8 or start + length > end:
                raise ValueError('invalid Mach-O command length')
            if command in (0x21, 0x2c) and struct.unpack_from('<I', binary, start+16)[0]:
                raise ValueError('encrypted Mach-O')
            if command == 0x1d:
                offset, size = struct.unpack_from('<II', binary, start+8)
                permissions.update(signature_permissions(binary[offset:offset+size]))
            start += length
    if not arm64:
        raise ValueError('IPA executable lacks an arm64 slice')
    return permissions


def signature_permissions(signature):
    magic, size, slots = struct.unpack_from('>III', signature)
    if magic != 0xfade0cc0 or size > len(signature) or slots > (size-12)//8:
        raise ValueError('invalid Mach-O embedded signature')
    for index in range(slots):
        slot, offset = struct.unpack_from('>II', signature, 12+8*index)
        if slot != 5:
            continue
        magic, length = struct.unpack_from('>II', signature, offset)
        if magic != 0xfade7171 or length < 8 or length > MAX_METADATA_BYTES or offset+length > size:
            raise ValueError('invalid Mach-O entitlement blob')
        return set(plistlib.loads(bytes(signature[offset+8:offset+length]).rstrip(b'\0')))
    return set()


def zip_read(archive, name, limit):
    entry = archive.getinfo(name)
    if entry.file_size > limit:
        raise ValueError('IPA metadata exceeds the inspection limit')
    return archive.read(entry)


def inspect_ipa(path, expected_identifier):
    with ZipFile(path) as archive:
        primary, = [name for name in archive.namelist() if APP_INFO.fullmatch(name)]
        info = plistlib.loads(zip_read(archive, primary, MAX_METADATA_BYTES))
        if info['CFBundleIdentifier'] != expected_identifier:
            raise ValueError('bundle identifier changed')
        if 'iPhoneOS' not in info.get('CFBundleSupportedPlatforms', []) or 1 not in info.get('UIDeviceFamily', []):
            raise ValueError('IPA does not declare iPhone support')
        minimum = info['MinimumOSVersion']
        if numeric_version(minimum) > numeric_version('.'.join(map(str, TARGET_IOS))):
            raise ValueError(f'IPA requires iOS {minimum}')
        prefix = primary.rsplit('/',1)[0]
        extensions = [name for name in archive.namelist() if name.startswith(prefix+'/PlugIns/') and
                      re.fullmatch(r'[^/]+\.appex/Info\.plist', name[len(prefix+'/PlugIns/'):])]
        entitlements, privacy = set(), {}
        for entry in [primary, *extensions]:
            metadata = info if entry == primary else plistlib.loads(zip_read(archive, entry, MAX_METADATA_BYTES))
            executable = metadata['CFBundleExecutable']
            if '/' in executable or '\\' in executable:
                raise ValueError('invalid IPA executable name')
            entitlements.update(executable_permissions(zip_read(archive, entry.rsplit('/',1)[0]+'/'+executable,
                                                                MAX_EXECUTABLE_BYTES)))
            for key, value in metadata.items():
                if re.fullmatch(r'NS.+UsageDescription', key) and isinstance(value,str):
                    privacy.setdefault(key,value)
    return {'version': str(info['CFBundleShortVersionString']), 'buildVersion': str(info['CFBundleVersion']),
            'minOSVersion': minimum}, entitlements - PERMISSIONS_EXCLUDED, privacy


def update_app(app):
    current = app['versions'][0]
    repo, _, _ = release_url(current['downloadURL'])
    known = {version['downloadURL'] for version in app['versions']}
    errors = []
    for release, asset in release_candidates(list_releases(repo), repo, current, known):
        try:
            with TemporaryDirectory() as scratch:
                ipa = Path(scratch)/'candidate.ipa'
                download_ipa(asset, ipa)
                version, entitlements, privacy = inspect_ipa(ipa, app['bundleIdentifier'])
            if version_key(version) <= version_key(current):
                continue
            version.update({'date': release['published_at'], 'size': asset['size'],
                            'downloadURL': asset['browser_download_url']})
            app['versions'].insert(0, version)
            app.update({key:version[key] for key in ('version','buildVersion','size','minOSVersion','downloadURL')})
            app['versionDate'] = version['date']
            permissions = app.setdefault('appPermissions', {})
            permissions['entitlements'] = sorted(set(permissions.get('entitlements', [])) | entitlements)
            permissions['privacy'] = permissions.get('privacy', {}) | privacy
            return version, errors
        except (OSError, ValueError, KeyError, TypeError, BadZipFile, struct.error, subprocess.SubprocessError) as exc:
            errors.append(f'{release["tag_name"]}: {exc}')
            # Keep the current version when the newest matching package cannot be verified.
            break
    return None, errors


def check(app):
    try:
        version, errors = update_app(app)
        return app['name'], version, errors, False
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return app['name'], None, [str(exc)], True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manifest', type=Path, default=Path('apps.json'))
    parser.add_argument('--check', action='store_true', help='inspect without writing')
    args = parser.parse_args()
    source = json.loads(args.manifest.read_bytes())
    apps = source['apps']
    if not apps or len({app['bundleIdentifier'] for app in apps}) != len(apps):
        raise SystemExit('source app IDs are empty or duplicated')
    with ThreadPoolExecutor(max_workers=4) as workers:
        results = list(workers.map(check, apps))
    changed = 0
    for name, version, errors, _ in results:
        for error in errors:
            print(f'Skipped {name}: {error!r}')
        if version:
            print(f'Update {name}: {version["version"]} ({version["buildVersion"]})')
            changed += 1
    failed = sum(result[3] for result in results)
    print(f'Checked {len(apps)} apps. Verified updates: {changed}. Upstream check failures: {failed}.')
    if failed == len(apps):
        raise SystemExit('All upstream checks failed')
    if changed and not args.check:
        temporary = args.manifest.with_suffix('.json.tmp')
        temporary.write_text(json.dumps(source, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
        temporary.replace(args.manifest)


if __name__ == '__main__':
    main()
