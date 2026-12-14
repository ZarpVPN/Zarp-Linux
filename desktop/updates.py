"""Check the public release metadata for the packaged Linux client."""

import json
import re
from urllib.request import Request, urlopen

REPOSITORY = 'ZarpVPN/Zarp-Linux'
RESPONSE_LIMIT = 1024 * 1024
STABLE_TAG = re.compile(r'v?([0-9]+\.[0-9]+\.[0-9]+)')
INSTALLED_VERSION = re.compile(r'v?([0-9]+\.[0-9]+\.[0-9]+)(-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?')


def newer_release(installed, tag):
    current = INSTALLED_VERSION.fullmatch(installed)
    latest = STABLE_TAG.fullmatch(tag)
    if not current or not latest:
        return None
    current_parts = tuple(map(int, current[1].split('.')))
    latest_parts = tuple(map(int, latest[1].split('.')))
    if latest_parts > current_parts or (latest_parts == current_parts and current[2]):
        return latest[1], f'https://github.com/{REPOSITORY}/releases/tag/{tag}'
    return None


def check_latest(installed):
    if not INSTALLED_VERSION.fullmatch(installed):
        return None
    request = Request(f'https://api.github.com/repos/{REPOSITORY}/releases/latest', headers={
        'Accept': 'application/vnd.github+json',
        'User-Agent': 'Zarp-Linux',
    })
    try:
        with urlopen(request, timeout=8) as response:
            data = response.read(RESPONSE_LIMIT + 1)
        if len(data) > RESPONSE_LIMIT:
            return None
        release = json.loads(data)
        if not isinstance(release, dict) or release.get('draft') is not False or release.get('prerelease') is not False:
            return None
        tag = release.get('tag_name')
        return newer_release(installed, tag) if isinstance(tag, str) else None
    except (OSError, ValueError):
        return None
