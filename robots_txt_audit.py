"""Offline syntax audit for robots.txt records; no origin is contacted."""
from __future__ import annotations
import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from urllib.parse import urlsplit

DIRECTIVE_RE = re.compile(r'^([^:]+)[ \t]*:[ \t]*(.*?)[ \t]*$')
AGENT_RE = re.compile(r'^(?:\*|[A-Za-z_-]+)$', re.ASCII)
BAD_PERCENT = re.compile(r'%(?![0-9A-Fa-f]{2})')

@dataclass
class Issue:
    line: int
    code: str

@dataclass
class Report:
    groups: int
    rules: int
    sitemaps: int
    issues: list[Issue]

def _strip_comment(line: str) -> str:
    return line.split('#', 1)[0].strip(' \t')

def _valid_sitemap_url(value: str) -> bool:
    if BAD_PERCENT.search(value):
        return False
    try:
        parts = urlsplit(value)
        _ = parts.port
    except ValueError:
        return False
    return parts.scheme.lower() in {'http', 'https'} and bool(parts.hostname) and not any(c.isspace() for c in value)

def audit_text(text: str) -> Report:
    issues: list[Issue] = []
    groups = rules = sitemaps = 0
    active_agents: list[str] = []
    active_group_has_rule = False
    for line_number, raw in enumerate(re.split(r'\r\n|\r|\n', text.lstrip('\ufeff')), 1):
        line = _strip_comment(raw)
        if not line:
            continue
        match = DIRECTIVE_RE.fullmatch(line)
        if not match:
            issues.append(Issue(line_number, 'malformed_line'))
            continue
        raw_key, value = match.groups()
        if any(char.isspace() and char not in ' \t' for char in raw_key):
            issues.append(Issue(line_number, 'malformed_line'))
            continue
        key = raw_key.strip(' \t').casefold()
        if key == 'user-agent':
            if not AGENT_RE.fullmatch(value):
                issues.append(Issue(line_number, 'invalid_user_agent'))
                active_agents = []
                active_group_has_rule = False
                continue
            if not active_agents or active_group_has_rule:
                groups += 1
                active_agents = []
                active_group_has_rule = False
            active_agents.append(value.casefold())
            continue
        if key in {'allow', 'disallow'}:
            if not active_agents:
                issues.append(Issue(line_number, 'rule_without_user_agent'))
                continue
            if value and (not value.startswith(('/', '*')) or BAD_PERCENT.search(value) or any(ord(c) < 0x21 or ord(c) == 0x7f for c in value)):
                issues.append(Issue(line_number, 'invalid_path_pattern'))
                continue
            rules += 1
            active_group_has_rule = True
            continue
        if key == 'sitemap':
            if not _valid_sitemap_url(value):
                issues.append(Issue(line_number, 'invalid_sitemap_url'))
            else:
                sitemaps += 1
            continue
        # Other extension records (such as Crawl-delay) are intentionally left to crawlers.
    return Report(groups, rules, sitemaps, issues)

def audit_file(path: Path) -> Report:
    return audit_text(path.read_text(encoding='utf-8-sig', errors='strict'))

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description='Audit local robots.txt syntax without fetching sitemaps or origin URLs.')
    parser.add_argument('file', type=Path)
    args = parser.parse_args(argv)
    try:
        report = audit_file(args.file)
    except UnicodeError:
        print(json.dumps(asdict(Report(0, 0, 0, [Issue(0, 'invalid_utf8')]))))
        return 2
    except OSError as exc:
        print(f'error: cannot read input ({exc.__class__.__name__})', file=sys.stderr)
        return 2
    print(json.dumps(asdict(report), ensure_ascii=False, indent=2))
    return 1 if report.issues else 0

if __name__ == '__main__':
    raise SystemExit(main())
