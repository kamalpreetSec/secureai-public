"""Run source-only checks and emit sanitized, commit-bound evidence."""
import argparse
import ast
from datetime import datetime, timezone
import hashlib
import inspect
from importlib.metadata import version
import json
import os
import re
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
BASELINE = ROOT / '.secrets.baseline'
LOCK = ROOT / 'ci/requirements-source-checks.txt'


def now():
    return datetime.now(timezone.utc).isoformat()


def run(args, timeout=180):
    return subprocess.run(args, cwd=ROOT, capture_output=True, text=True,
                          timeout=timeout, check=False)


def tracked_files():
    result = run(['git', 'ls-files', '-z'])
    if result.returncode:
        raise ValueError('Cannot enumerate tracked files')
    paths = sorted(p for p in result.stdout.split('\0') if p)
    if not paths:
        raise ValueError('Empty tracked source scope')
    for relative in paths:
        path = ROOT / relative
        if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(ROOT):
            raise ValueError('Unsupported tracked file')
    return paths


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def syntax_check(paths):
    errors = []
    selected = [p for p in paths if p.endswith('.py')]
    for relative in selected:
        try:
            ast.parse((ROOT / relative).read_bytes(), filename=relative)
        except SyntaxError as exc:
            errors.append({'file': relative, 'line': exc.lineno, 'code': 'SYNTAX_ERROR'})
    return {'status': 'FAIL' if errors else 'PASS', 'files_checked': len(selected),
            'method': 'AST parse; no application imports', 'errors': errors}



def bandit_doc_excerpt(document, test_id):
    """Read introductory upstream prose without rendering/executing reST."""
    if not isinstance(document, str) or not document.strip():
        return None, None, False
    heading = None
    prose = []
    for raw in inspect.cleandoc(document).splitlines():
        line = raw.strip()
        plain = line.strip('*_ ')
        if re.fullmatch(r'[=~^*#-]{3,}', line):
            continue
        match = re.match(r'^(B[0-9]{3}):\s*(.+)$', plain)
        if match:
            if match.group(1) != test_id:
                break
            if heading is None:
                heading = match.group(2)
                continue
            break
        if (re.match(r'^(?:config(?:uration)? options|examples?|see also|references?|usage|options)\s*:', plain, re.I)
                or line.startswith(('.. ', ':Example:', ':Examples:', '>>>'))):
            break
        if raw.startswith(('    ', '\t')) and line:
            break
        prose.append(line)
    value = '\n'.join(prose).strip() or None
    truncated = value is not None and len(value) > 4096
    return heading, value[:4096] if value else None, truncated


def bandit_rule_details(test_id, test_name=None):
    """Look up the installed scanner's metadata; ignore finding-derived text."""
    if not isinstance(test_id, str) or not re.fullmatch(r'B[0-9]{3}', test_id):
        raise ValueError('Invalid Bandit rule identifier')
    from bandit.core import extension_loader, docs_utils
    manager = extension_loader.MANAGER
    scanner_version = version('bandit')
    plugin = manager.plugins_by_id.get(test_id)
    blacklist = manager.blacklist_by_id.get(test_id)
    name = None
    description = None
    source_kind = 'unavailable'
    origin = None
    original_doc = None
    title = None
    truncated = False
    if plugin is not None:
        function = plugin.plugin
        name = function.__name__
        module = inspect.getmodule(function)
        original_doc = inspect.getdoc(function)
        source_kind = 'plugin_function_docstring'
        origin = function.__module__ + '.' + name
        if not original_doc:
            original_doc = inspect.getdoc(module) if module is not None else None
            source_kind = 'plugin_module_docstring'
            origin = function.__module__
        title, description, truncated = bandit_doc_excerpt(original_doc, test_id)
    elif blacklist is not None:
        # Bandit's URL helper mutates blacklist names; snapshot before calling it.
        information = dict(blacklist)
        name = information.get('name')
        message = information.get('message')
        description = message if isinstance(message, str) and message else None
        source_kind = 'blacklist_registry_message'
        origin = 'bandit.core.extension_loader.MANAGER.blacklist_by_id'
        original_doc = description
        if description and len(description) > 4096:
            description, truncated = description[:4096], True
    if isinstance(name, str) and re.fullmatch(r'[a-zA-Z][a-zA-Z0-9_-]{0,149}', name):
        name = name.replace('-', '_')
    else:
        name = None
    documentation = docs_utils.get_url(test_id)
    if not isinstance(documentation, str) or not documentation.startswith('https://bandit.readthedocs.io/en/'):
        raise ValueError('Unexpected upstream documentation URL')
    return {
        'rule_name': name,
        'title': title or (name.replace('_', ' ').capitalize() if name else 'Bandit rule ' + test_id),
        'title_source': 'upstream_docstring_heading' if title else 'upstream_registry_name' if name else 'rule_identifier',
        'description': description,
        'description_source': 'bandit_installed_package' if description else 'not_available',
        'description_truncated': truncated,
        'documentation_url': documentation,
        'upstream_guidance': description,
        'guidance_source': source_kind if description else 'not_available',
        'guidance_note': 'Upstream rule prose or message template; not structured remediation. Placeholders are not filled with source values.',
        'recommendation': None,
        'recommendation_status': 'not_provided_as_structured_metadata',
        'recommendation_source': None,
        'recommendation_reference': documentation,
        'recommendation_scope': 'consult_upstream_rule_documentation',
        'metadata_provenance': {
            'provider': 'bandit', 'version': scanner_version, 'rule_id': test_id,
            'source_kind': source_kind, 'origin': origin,
            'upstream_text_sha256': hashlib.sha256(original_doc.encode()).hexdigest() if original_doc else None,
        },
    }


def bandit_check(paths):
    selected = [p for p in paths if p.endswith('.py')]
    if not selected:
        raise ValueError('No Python source for Bandit')
    result = run([sys.executable, '-B', '-m', 'bandit', '--format', 'json', *selected])
    if result.returncode not in (0, 1):
        raise ValueError('Bandit execution failed')
    data = json.loads(result.stdout)
    if not isinstance(data.get('results'), list) or not isinstance(data.get('errors'), list):
        raise ValueError('Unexpected Bandit output')
    findings = []
    for item in data['results']:
        path = Path(item['filename'])
        if path.is_absolute():
            path = path.relative_to(ROOT)
        findings.append({'file': str(path), 'line': item.get('line_number'),
                         'test_id': item.get('test_id'), 'severity': item.get('issue_severity'),
                         'confidence': item.get('issue_confidence'), 'cwe': item.get('issue_cwe'),
                         **bandit_rule_details(item.get('test_id'), item.get('test_name'))})
    errors = [{'file': item.get('filename'), 'code': 'BANDIT_FILE_ERROR'} for item in data['errors']]
    blocking = sum(f['severity'] in ('MEDIUM', 'HIGH') for f in findings)
    metrics = data.get('metrics', {}).get('_totals', {})
    return {'status': 'ERROR' if errors else 'FAIL' if blocking else 'PASS',
            'tool': 'bandit', 'version': version('bandit'),
            'gate': 'Any MEDIUM or HIGH severity finding, at any confidence, blocks',
            'blocking_findings': blocking, 'findings': findings, 'errors': errors,
            'inline_nosec_count': metrics.get('nosec'),
            'skipped_tests_count': metrics.get('skipped_tests'),
            'source_snippets_included': False, 'raw_issue_text_included': False,
            'description_policy': 'Installed Bandit metadata only; no hardcoded per-rule prose or source-derived issue messages'}


def secret_check(paths):
    baseline = json.loads(BASELINE.read_text())
    # Use the standard detect-secrets baseline; only audited false positives are accepted.
    accepted = set()
    for filename, entries in baseline['results'].items():
        for entry in entries:
            if entry.get('is_secret') is not False:
                raise ValueError('Secret baseline has unreviewed or confirmed secrets')
            accepted.add((filename, entry['type'], entry['hashed_secret']))
    selected = [p for p in paths if p != '.secrets.baseline']
    result = run([sys.executable, '-B', '-m', 'detect_secrets', 'scan',
                  '--all-files', '--no-verify', *selected])
    if result.returncode:
        raise ValueError('Secret scanner execution failed')
    current = json.loads(result.stdout)
    if current.get('plugins_used') != baseline.get('plugins_used') or current.get('filters_used') != baseline.get('filters_used'):
        raise ValueError('Secret scanner settings differ from reviewed baseline')
    findings = []
    reviewed = 0
    for filename, entries in current['results'].items():
        for entry in entries:
            key = (filename, entry['type'], entry['hashed_secret'])
            if key in accepted:
                reviewed += 1
            else:
                findings.append({'file': filename, 'line': entry['line_number'],
                                 'type': entry['type'], 'code': 'NEW_SECRET_CANDIDATE'})
    return {'status': 'FAIL' if findings else 'PASS', 'tool': 'detect-secrets',
            'version': version('detect-secrets'), 'files_scanned': len(selected),
            'reviewed_false_positive_matches': reviewed,
            'new_or_unreviewed_findings': findings, 'baseline_sha256': sha(BASELINE),
            'network_verification': False, 'secret_values_or_fingerprints_included': False}


def write_report(directory, filename, data):
    path = directory / filename
    with path.open('x', encoding='utf-8') as stream:
        json.dump(data, stream, indent=2)
        stream.write('\n')
    os.chmod(path, 0o600)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report-dir', required=True)
    args = parser.parse_args()
    os.umask(0o077)
    report_dir = Path(args.report_dir).absolute()
    allowed = Path(os.environ['RUNNER_TEMP']).resolve(strict=True)
    if not report_dir.is_relative_to(allowed) or report_dir == allowed or report_dir.exists():
        raise ValueError('Reports require a new directory under RUNNER_TEMP')
    report_dir.mkdir(mode=0o700)
    started = now()
    results = {}
    source = {}
    try:
        head = run(['git', 'rev-parse', 'HEAD'])
        dirty = run(['git', 'status', '--porcelain'])
        if head.returncode or dirty.returncode or dirty.stdout:
            raise ValueError('Source identity requires a clean checkout')
        commit = head.stdout.strip()
        if commit != os.environ['GITHUB_SHA']:
            raise ValueError('Checkout differs from workflow source commit')
        paths = tracked_files()
        source = {'repository': os.environ['GITHUB_REPOSITORY'], 'commit': commit,
                  'run_id': os.environ['GITHUB_RUN_ID'], 'run_attempt': os.environ['GITHUB_RUN_ATTEMPT'],
                  'runner_name': os.environ['RUNNER_NAME'], 'runner_arch': os.environ['RUNNER_ARCH'],
                  'workflow_ref': os.environ.get('GITHUB_WORKFLOW_REF'),
                  'files': [{'path': p, 'sha256': sha(ROOT / p)} for p in paths],
                  'tool_lock_sha256': sha(LOCK), 'python_version': sys.version.split()[0]}
        for name, operation in [('syntax', syntax_check), ('bandit', bandit_check), ('secrets', secret_check)]:
            try:
                results[name] = operation(paths)
            except Exception as exc:
                results[name] = {'status': 'ERROR', 'error_type': type(exc).__name__,
                                 'code': 'CHECK_EXECUTION_ERROR'}
    except Exception as exc:
        results['preflight'] = {'status': 'ERROR', 'error_type': type(exc).__name__,
                                'code': 'SOURCE_IDENTITY_OR_SCOPE_ERROR'}
    for name in ('syntax', 'bandit', 'secrets'):
        data = results.get(name, {'status': 'NOT_RUN'})
        write_report(report_dir, name + '.json', data)
    status = 'ERROR' if any(v['status'] == 'ERROR' for v in results.values()) else 'FAIL' if any(v['status'] == 'FAIL' for v in results.values()) else 'PASS'
    summary = {'schema_version': 1, 'scope': 'Source checks only', 'status': status,
               'started_at_utc': started, 'finished_at_utc': now(), 'source': source,
               'checks': {k: v['status'] for k, v in results.items()},
               'application_executed': False, 'runtime_evaluation_performed': False,
               'release_built': False, 'attestation_generated': False}
    write_report(report_dir, 'source-checks.json', summary)
    print(json.dumps({'status': status, 'checks': summary['checks'], 'reports': str(report_dir)}))
    return 0 if status == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
