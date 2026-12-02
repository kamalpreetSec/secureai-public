"""Bounded Ollama package checks against a reviewed consumer contract.
PASS covers named static checks, not native templates or full intake.
"""
import argparse
import ast
from contextlib import contextmanager
import json
import math
import os
from pathlib import Path
import re
import stat
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from assurance import loader_validation as base

PROFILE_ID = 'qwen3-ollama0.40.13-consumer-static-v1'
VERSION = '0.40.13'
COMMIT = '04088e7c9d41cba5d33bafbf788d87a465c79d5b'
SOURCES = {'server/images.go', 'server/routes.go', 'types/model/config.go',
           'types/model/generation.go', 'template/template.go', 'api/types.go',
           'envconfig/config.go', 'manifest/manifest.go', 'manifest/layer.go',
           'manifest/paths.go', 'go.mod', 'fs/gguf/gguf.go'}
ARTIFACTS = {'manifest': ('ollama_manifest', 'json'), 'config': ('model_configuration', 'json'),
             'weights': ('model_weights', 'gguf'), 'template': ('prompt_template', 'text'),
             'license': ('license_evidence', 'text'), 'parameters': ('inference_parameters', 'json')}
FORMATS = {0: 'B', 1: 'b', 2: 'H', 3: 'h', 4: 'I', 5: 'i', 6: 'f',
           7: 'B', 10: 'Q', 11: 'q', 12: 'd'}
APP_PATHS = {'answer': '/opt/secureai/orchestrator/main.py',
             'proposal': '/opt/secureai/orchestrator/tool_proposal.py'}


def require(condition, message):
    if not condition:
        raise base.InvalidInput(message)


def validate_schema(value, schema, definition):
    from jsonschema import Draft202012Validator, FormatChecker
    selected = {'$schema': schema['$schema'], '$defs': schema['$defs'], '$ref': '#/$defs/' + definition}
    Draft202012Validator.check_schema(selected)
    messages = []
    for error in Draft202012Validator(selected, format_checker=FormatChecker()).iter_errors(value):
        messages.append(str(list(error.absolute_path))[:120] + ': ' + error.message[:180])
        if len(messages) == 5:
            break
    return messages


def add(checks, name, okay, message):
    checks.append(base.check(name, bool(okay), message))
    return bool(okay)


def successful(checks):
    return bool(checks) and all(c['outcome'] == 'PASS' for c in checks)


@contextmanager
def open_regular(root, relative):
    root = base.root_path(root)
    parts = base.safe_path(relative).parts
    parent = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in parts[:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            os.close(parent)
            parent = child
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(fd, 'rb') as stream:
            before = os.fstat(stream.fileno())
            require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
                    'Metadata source must be an unlinked regular file')
            yield stream
            after = os.fstat(stream.fileno())
            require((before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
                    (after.st_size, after.st_mtime_ns, after.st_ctime_ns), 'Metadata source changed during inspection')
    finally:
        os.close(parent)


class MetadataReader:
    """Parse bounded GGUF v3 metadata, never tensor descriptors/data."""
    def __init__(self, stream, limits):
        self.stream, self.limits, self.nodes = stream, limits, 0

    def read(self, length):
        require(length >= 0 and self.stream.tell() + length <= self.limits['max_metadata_bytes'],
                'GGUF metadata byte limit exceeded')
        data = self.stream.read(length)
        require(len(data) == length, 'Truncated GGUF metadata')
        return data

    def number(self, fmt):
        return struct.unpack('<' + fmt, self.read(struct.calcsize('<' + fmt)))[0]

    def string(self):
        length = self.number('Q')
        require(length <= self.limits['max_string_bytes'], 'GGUF string byte limit exceeded')
        try:
            return self.read(length).decode('utf-8')
        except UnicodeDecodeError as exc:
            raise base.InvalidInput('GGUF metadata string is not UTF-8') from exc

    def value(self, kind, allow_array=True):
        self.nodes += 1
        require(self.nodes <= self.limits['max_value_nodes'], 'GGUF value count exceeded')
        if kind == 8:
            return self.string()
        if kind == 9:
            require(allow_array, 'Nested GGUF arrays are outside the reviewed profile')
            subtype, count = self.number('I'), self.number('Q')
            require(subtype in FORMATS or subtype == 8, 'Unsupported GGUF array element type')
            require(count <= self.limits['max_array_elements'], 'GGUF array element limit exceeded')
            for _ in range(count):
                self.value(subtype, False)
            return {'element_type': subtype, 'count': count}
        require(kind in FORMATS, 'Unsupported GGUF metadata type')
        result = self.number(FORMATS[kind])
        if kind == 7:
            require(result in (0, 1), 'Invalid GGUF boolean encoding')
            return bool(result)
        if isinstance(result, float):
            require(math.isfinite(result), 'Nonfinite GGUF number')
        return result

    def parse(self):
        require(self.read(4) == b'GGUF', 'Expected little-endian GGUF magic')
        version, tensors, count = self.number('I'), self.number('Q'), self.number('Q')
        require(version == 3, 'Unsupported GGUF version')
        require(0 < tensors <= self.limits['max_tensor_count'], 'GGUF tensor count exceeds profile bound')
        require(0 < count <= self.limits['max_metadata_keys'], 'GGUF metadata key count exceeds profile bound')
        metadata = {}
        for _ in range(count):
            key = self.string()
            require(re.fullmatch(r'[A-Za-z0-9_.-]{1,128}', key) is not None, 'Invalid GGUF metadata key')
            require(key not in metadata, 'Duplicate GGUF metadata key')
            kind = self.number('I')
            value = self.value(kind)
            metadata[key] = {'type': kind, **value} if kind == 9 else {'type': kind, 'value': value}
        return {'version': version, 'tensor_count': tensors, 'metadata': metadata,
                'metadata_end': self.stream.tell()}


def inspect_gguf(root, relative, limits):
    with open_regular(root, relative) as stream:
        return MetadataReader(stream, limits).parse()


def text_artifact(raw, limit):
    require(len(raw) <= limit and bool(raw), 'Empty or oversized text artifact')
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError as exc:
        raise base.InvalidInput('Text artifact is not UTF-8') from exc
    require(all(ord(c) >= 32 and ord(c) != 127 or c in '\t\r\n' for c in text),
            'Text artifact contains forbidden control characters')
    return text


def application_settings(raw, expected, role):
    tree = ast.parse(raw)
    constants = {}
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    try:
                        constants[target.id] = ast.literal_eval(node.value)
                    except (ValueError, TypeError):
                        pass
    matches = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Dict):
            continue
        fields = {k.value: v for k, v in zip(node.keys, node.values)
                  if isinstance(k, ast.Constant) and isinstance(k.value, str)}
        if 'options' not in fields or not isinstance(fields['options'], ast.Dict):
            continue
        try:
            if ast.literal_eval(fields['options']) != expected['options']:
                continue
            if ast.literal_eval(fields['stream']) is not False or ast.literal_eval(fields['think']) is not False:
                continue
            model = fields['model']
            name = constants.get(model.id) if isinstance(model, ast.Name) else ast.literal_eval(model)
            if name != expected['model']:
                continue
            if role == 'proposal':
                fmt = fields.get('format')
                if not isinstance(fmt, ast.Name) or fmt.id != expected['format_schema_symbol']:
                    continue
                require(fmt.id in constants and isinstance(constants[fmt.id], dict),
                        'Expected a literal application proposal schema')
            elif 'format' in fields:
                continue
            matches.append(fields)
        except (ValueError, TypeError, KeyError):
            continue
    require(len(matches) == 1, 'Expected one reviewed ' + role + ' request payload')
    require(constants.get('OLLAMA_URL') == expected['endpoint'], 'Application endpoint changed')


def verify_runtime(profile, schema, reference_root, profile_digest, checks, installed=False):
    require(not validate_schema(profile, schema, 'runtime_contract'), 'Runtime contract schema violation')
    require(profile['profile_id'] == PROFILE_ID and profile['runtime']['version'] == VERSION
            and profile['runtime']['upstream']['commit'] == COMMIT, 'Unsupported consumer version/commit/profile')
    require(profile['runtime']['upstream']['tag'] == 'v' + VERSION, 'Runtime tag/version mismatch')
    sources = profile['source_files']
    require(len(sources) == len(SOURCES) and {s['path'] for s in sources} == SOURCES,
            'Runtime source inventory is incomplete or duplicated')
    add(checks, 'supported_consumer_contract', True, 'Reviewed consumer version, commit and source inventory')
    reference_root = base.root_path(reference_root)
    receipt = base.load_json(reference_root / 'receipt.json')
    require(not validate_schema(receipt, schema, 'reference_receipt'), 'Reference receipt schema violation')
    require(receipt == {'profile_id': PROFILE_ID, 'runtime_profile_sha256': profile_digest,
                       'runtime_version': VERSION, 'runtime_binary': profile['runtime']['binary'],
                       'observed_environment': profile['environment']['variables']},
            'Reference receipt does not bind the reviewed runtime observations')
    add(checks, 'reference_receipt_binding', True, 'Offline receipt binds the profile and recorded observations')
    for item in sources:
        base.safe_path(item['path'])
        require(item['url'] == 'https://raw.githubusercontent.com/ollama/ollama/' + COMMIT + '/' + item['path'],
                'Source URL/commit/path mismatch')
        _, actual = base.read_file(reference_root, 'upstream/' + item['path'], 2097152, False)
        add(checks, 'source_' + item['path'].replace('/', '_').replace('.', '_'),
            actual == {'size_bytes': item['size_bytes'], 'sha256': item['sha256']},
            'Offline source identity; observed SHA-256 ' + actual['sha256'])
    require(successful(checks), 'Runtime source identity failure')
    for role, expected in profile['application_requests'].items():
        require(expected['source_path'] == APP_PATHS[role], 'Unreviewed application source path')
        require(expected['options'] == {'temperature': 0, 'num_predict': 256 if role == 'answer' else 512},
                'Unreviewed application request options')
        relative = 'application/' + str(Path(APP_PATHS[role]).relative_to('/opt/secureai'))
        raw, actual = base.read_file(reference_root, relative, 2097152)
        require(actual['sha256'] == expected['source_sha256'], 'Application reference source identity failure')
        application_settings(raw, expected, role)
        add(checks, role + '_application_contract', True, 'Hashed application source and literal request settings agree')
        if installed:
            path = Path(APP_PATHS[role])
            _, observed = base.read_file(path.parent, path.name, 2097152, False)
            require(observed['sha256'] == expected['source_sha256'], 'Installed application source changed')
    if installed:
        require(profile['runtime']['binary']['path'] == '/usr/local/bin/ollama', 'Unreviewed Ollama binary path')
        path = Path(profile['runtime']['binary']['path'])
        _, actual = base.read_file(path.parent, path.name, 268435456, False)
        require(actual['sha256'] == profile['runtime']['binary']['sha256']
                and actual['size_bytes'] == profile['runtime']['binary']['size_bytes'],
                'Installed Ollama binary identity changed')
        add(checks, 'installed_binary_application_binding', True, 'Installed binary and application sources match')


def validate_documents(documents, model, schema):
    checks = []
    contract = model['ollama_contract']
    for role, definition in [('manifest', 'manifest'), ('config', 'configuration'), ('parameters', 'parameters')]:
        errors = validate_schema(documents[role], schema, definition)
        add(checks, role + '_structure', not errors, '; '.join(errors) or 'Closed document structure')
    if not successful(checks):
        return checks
    manifest = documents['manifest']
    by_id = {a['artifact_id']: a for a in model['artifacts']}
    def descriptor(identity, media):
        item = by_id[identity]
        return {'mediaType': media, 'digest': 'sha256:' + item['sha256'], 'size': item['size_bytes']}
    add(checks, 'manifest_type_version', manifest['schemaVersion'] == contract['manifest_schema_version']
        and manifest['mediaType'] == contract['manifest_media_type'], 'Reviewed single-manifest type and version')
    add(checks, 'manifest_config_descriptor', manifest['config'] == descriptor('config', contract['config_media_type']),
        'Config descriptor binds the correct catalogue blob')
    expected = [descriptor(k, contract['layer_media_types'][k]) for k in contract['layer_order']]
    add(checks, 'manifest_layer_descriptors', manifest['layers'] == expected,
        'Exact ordered model/template/license/parameters descriptors; no extra layers')
    add(checks, 'configuration_values', documents['config'] == contract['configuration_expected'],
        'Reviewed config and legacy metadata; rootfs entries are not fetched or substituted')
    add(checks, 'parameter_values', documents['parameters'] == contract['parameters_expected'],
        'Reviewed parameter values, finite numeric types and stop tokens')
    license_text = text_artifact(documents['license'], contract['limits']['max_text_bytes'])
    add(checks, 'license_text', model['expected_license'] == 'Apache-2.0'
        and all(marker in license_text for marker in contract['license_markers']),
        'Identity-bound UTF-8 license text contains the reviewed declaration markers')
    template_text = text_artifact(documents['template'], contract['limits']['max_text_bytes'])
    add(checks, 'go_template_text', bool(template_text.strip()),
        'Identity-bound bounded UTF-8 template text; native syntax/render checks are separate')
    return checks


def metadata_constraints(observed, contract):
    expected, checks = contract['gguf'], []
    add(checks, 'gguf_version_tensor_count', observed['version'] == expected['version']
        and observed['tensor_count'] == expected['tensor_count'], 'Reviewed GGUF version and declared tensor count')
    values = observed['metadata']
    add(checks, 'gguf_metadata_inventory', set(values) == set(expected['metadata']), 'Exact reviewed metadata key set')
    details = {}
    for key, wanted in expected['metadata'].items():
        actual = values.get(key)
        if 'sha256' in wanted and actual is not None and actual.get('type') == 8:
            text = text_artifact(actual['value'].encode('utf-8'), contract['limits']['max_text_bytes'])
            encoded = text.encode('utf-8')
            actual = {'type': 8, 'size_bytes': len(encoded), 'sha256': base.digest(encoded)}
        details[key] = actual == wanted
    add(checks, 'gguf_metadata_values_types', all(details.values()),
        'Reviewed scalar types/values, array types/counts and embedded-template identity')
    tokens = values.get('tokenizer.ggml.tokens', {}).get('count', 0)
    okay = tokens > 0
    for key in ['tokenizer.ggml.eos_token_id', 'tokenizer.ggml.padding_token_id', 'tokenizer.ggml.bos_token_id']:
        value = values.get(key, {}).get('value')
        okay = okay and type(value) is int and 0 <= value < tokens
    add(checks, 'gguf_special_id_ranges', okay, 'Declared special IDs fall within the declared vocabulary array')
    summary = {'version': observed['version'], 'tensor_count': observed['tensor_count'],
               'metadata_count': len(values), 'metadata_end': observed['metadata_end']}
    if successful(checks):
        summary['architecture'] = values['general.architecture']['value']
        summary['embedded_template'] = expected['metadata']['tokenizer.chat_template']
        summary['vocabulary_count'] = tokens
    return checks, summary


def validate_model(root, model, schema, report):
    checks = report['checks']
    contract = model.get('ollama_contract', {})
    require(not validate_schema(contract, schema, 'package_contract'), 'Package contract schema violation')
    require(contract['runtime_profile_id'] == PROFILE_ID, 'Package consumer profile mismatch')
    artifacts = model['artifacts']
    ids, paths = [a['artifact_id'] for a in artifacts], [a['path'] for a in artifacts]
    require(len(ids) == 6 and set(ids) == set(ARTIFACTS) and len(set(paths)) == 6, 'Expected six unique artifacts')
    for item in artifacts:
        key = item['artifact_id']
        require(re.fullmatch('[0-9a-f]{64}', item['sha256']) is not None, 'Invalid artifact SHA-256')
        require(type(item['size_bytes']) is int and 0 < item['size_bytes'] <= contract['limits']['max_blob_bytes'],
                'Invalid or oversized declared artifact')
        require((item['role'], item['expected_format']) == ARTIFACTS[key], 'Artifact role/format mismatch')
        require(item['path'] == ('manifest.json' if key == 'manifest' else 'blobs/sha256-' + item['sha256']),
                'Unexpected consumer artifact path')
    by_id = {a['artifact_id']: a for a in artifacts}
    require(model['source']['immutable_manifest_sha256'] == by_id['manifest']['sha256'], 'Canonical manifest mismatch')
    require(model['runtime_contract']['runtime'] == 'Ollama' and model['expected_weight_format'] == 'gguf'
            and model['runtime_contract']['model_name'] == 'qwen3:1.7b'
            and model['runtime_contract']['quantization'] == 'Q4_K_M', 'Unsupported model runtime contract')
    relationships = [{'from_artifact': 'manifest', 'to_artifact': k,
                      'relation': 'config_descriptor' if k == 'config' else 'layer_descriptor'}
                     for k in ['config', 'weights', 'template', 'license', 'parameters']]
    require(model['relationships'] == relationships, 'Catalogue descriptor relationships changed')
    inventory = base.scan_inventory(root)
    require(inventory == set(paths), 'Package inventory differs from exact catalogue')
    for directory, dirs, _ in os.walk(root):
        for name in dirs:
            require((Path(directory) / name).relative_to(root).as_posix() == 'blobs', 'Unexpected package directory')
    add(checks, 'package_catalogue_inventory', True, 'Exact paths, roles, formats, relationships and regular-file inventory')
    docs = {}
    for item in artifacts:
        key = item['artifact_id']
        role_limit = contract['limits']['max_json_bytes'] if key in ('manifest', 'config', 'parameters') else contract['limits']['max_text_bytes']
        bound = item['size_bytes'] if key == 'weights' else min(item['size_bytes'], role_limit)
        raw, actual = base.read_file(root, item['path'], bound, key != 'weights')
        match = actual['sha256'] == item['sha256'] and actual['size_bytes'] == item['size_bytes']
        report['artifact_observations'].append({'artifact_id': key, 'path': item['path'], **actual, 'identity_matches': match})
        if key != 'weights':
            docs[key] = base.parse_json(raw, contract['limits']) if key in ('manifest', 'config', 'parameters') else raw
    add(checks, 'artifact_identities', all(a['identity_matches'] for a in report['artifact_observations']),
        'All six artifact sizes and SHA-256 values match the catalogue')
    if not successful(checks):
        return {}
    checks.extend(validate_documents(docs, model, schema))
    if not successful(checks):
        return {}
    observed = inspect_gguf(root, by_id['weights']['path'], contract['limits'])
    meta_checks, metadata = metadata_constraints(observed, contract)
    checks.extend(meta_checks)
    unchanged = base.scan_inventory(root) == inventory
    for item, previous in zip(artifacts, report['artifact_observations']):
        _, actual = base.read_file(root, item['path'], item['size_bytes'], False)
        unchanged = unchanged and actual['sha256'] == previous['sha256'] and actual['size_bytes'] == previous['size_bytes']
    add(checks, 'package_unchanged', unchanged, 'Package inventory and bytes remained unchanged across inspection')
    return {'gguf': metadata, 'go_template': {'size_bytes': by_id['template']['size_bytes'],
            'sha256': by_id['template']['sha256']}, 'package_parameters': docs['parameters']}


def initial_report():
    return {'schema_version': '1.0', 'scope': 'ollama_package_static_configuration',
            'started_at': base.now(), 'checks': [], 'configuration_bindings': {}, 'artifact_observations': [],
            'limitations': ['PASS applies only to identified files and named static package checks; native template parsing, active-path selection/rendering and full intake are separate gates.',
                            'GGUF inspection covers bounded metadata and declared counts, not tensor descriptors/data, tokenizer execution or native inference behavior.']}


def build_report(args, report=None):
    report = initial_report() if report is None else report
    for key, path in [('runtime_profile', args.runtime_profile), ('inputs', args.inputs), ('schema', args.schema),
                      ('validator', Path(__file__)), ('base_helpers', Path(base.__file__))]:
        report['configuration_bindings'][key + '_sha256'] = base.digest(Path(path).read_bytes())
    profile, schema, data = base.load_json(args.runtime_profile), base.load_json(args.schema), base.load_json(args.inputs)
    require(profile['catalogue']['sha256'] == report['configuration_bindings']['inputs_sha256'], 'Model catalogue binding changed')
    report.update(runtime_profile_id=profile['profile_id'], runtime_profile_status=profile['status'])
    receipt_path = args.reference_root / 'receipt.json'
    _, receipt_identity = base.read_file(receipt_path.parent, receipt_path.name, 2097152, False)
    report['configuration_bindings']['reference_receipt_sha256'] = receipt_identity['sha256']
    verify_runtime(profile, schema, args.reference_root, report['configuration_bindings']['runtime_profile_sha256'],
                   report['checks'], getattr(args, 'installed_runtime', False))
    models = [m for m in data['model_inputs']['models'] if m['model_id'] == args.model_id]
    require(len(models) == 1 and args.model_id == 'qwen3-1.7b-ollama', 'Expected one reviewed Qwen candidate')
    report.update(model_id=args.model_id, model_inputs_status=data['model_inputs']['status'])
    effective = validate_model(base.root_path(args.model_root), models[0], schema, report)
    if effective:
        effective['application_options'] = {role: {**effective['package_parameters'], **item['options']}
                                           for role, item in profile['application_requests'].items()}
    report.update(effective_configuration=effective, outcome='PASS' if successful(report['checks']) else 'FAIL',
                  finished_at=base.now())
    require(not validate_schema(report, schema, 'report'), 'Generated report violates schema')
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['runtime-profile', 'inputs', 'schema', 'model-root', 'reference-root']:
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--installed-runtime', action='store_true')
    parser.add_argument('--model-id', default='qwen3-1.7b-ollama')
    args = parser.parse_args(argv)
    report = initial_report()
    try:
        report = build_report(args, report)
    except Exception as exc:
        report.update(outcome='ERROR', error_type=type(exc).__name__, message=str(exc)[:1500], finished_at=base.now())
    sys.stdout.write(json.dumps(report, indent=2, ensure_ascii=True, allow_nan=False) + '\n')
    return {'PASS': 0, 'FAIL': 1, 'ERROR': 2}[report['outcome']]


if __name__ == '__main__':
    raise SystemExit(main())
