"""Read-only detector validation. No shell, VM, network, or PoC execution.

Run as python -m tools.validate_rundll32_rules --output NEW_DIRECTORY.
PyYAML is needed only for this development audit, not detector runtime.
"""

import argparse
import ast
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import uuid

import yaml

from detector.detect import detect, read_jsonl
from detector.evaluate import evaluate, read_jsonl_results


ROOT = Path(__file__).resolve().parents[1]
NEW_RULES = {'R4', 'R5', 'R6', 'R7', 'R8', 'R9'}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fixture_event(command, guid='{FIXTURE}'):
    return {'EventID': 1, 'UtcTime': '2026-11-14 00:00:00.000', 'Computer': 'FIXTURE',
            'Image': r'C:\Windows\System32\rundll32.exe', 'OriginalFileName': 'RUNDLL32.EXE',
            'CommandLine': command, 'ProcessGuid': guid, 'ParentProcessGuid': '{PARENT}',
            'ParentImage': r'C:\Windows\System32\cmd.exe', 'ParentCommandLine': 'cmd.exe'}


def nested(row, field):
    for part in field.split('.'):
        row = row.get(part) if isinstance(row, dict) else None
    return row


def selector_matches(selector, row):
    # Small explicit subset used by R4-R9; this is not a Sigma backend.
    for key, expected in selector.items():
        field, _, modifier = key.partition('|')
        actual = nested(row, field)
        if modifier == 're':
            matched = isinstance(actual, str) and bool(re.search(expected, actual))
        elif modifier:
            raise ValueError(f'Unsupported selector modifier: {modifier}')
        else:
            values = expected if isinstance(expected, list) else [expected]
            matched = actual in values
        if not matched:
            return False
    return True


def reference_matches(rule, row):
    selectors = {k: selector_matches(v, row) for k, v in rule['detection'].items() if k != 'condition'}
    tree = ast.parse(rule['detection']['condition'], mode='eval')

    def check(node):
        if isinstance(node, ast.Name):
            return selectors[node.id]
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return not check(node.operand)
        if isinstance(node, ast.BoolOp) and isinstance(node.op, (ast.And, ast.Or)):
            values = [check(n) for n in node.values]
            return all(values) if isinstance(node.op, ast.And) else any(values)
        raise ValueError('Unsupported reference condition')

    return check(tree.body)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error('Output directory must be new; existing audits are immutable.')
    before_path = ROOT / 'reports/audits/rundll32-executable-proxy-2026-11-14/detect-after.py'
    assert digest(before_path) == 'fc33379173f7816918de1bc5465f2cfdcb46ec89cc7053714f4b6b70b5dbb3e6'
    spec = importlib.util.spec_from_file_location('detector_before_handlers', before_path)
    before = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(before)
    fixture_path = ROOT / 'tests/fixtures/rundll32-atomic-16-commands.json'
    fixture = json.loads(fixture_path.read_text(encoding='utf-8'))
    report = {'evidence_kind': 'offline fixtures and development replay; no PoC or VM execution',
              'source_commit': fixture['source_commit'], 'detector_sha256': digest(ROOT / 'detector/detect.py'),
              'before_detector_sha256': digest(before_path), 'fixture_sha256': digest(fixture_path)}
    matrix, selector_rows = [], []
    yaml_paths = sorted((ROOT / 'rules').glob('*.yml'))
    docs = [yaml.safe_load(p.read_text(encoding='utf-8')) for p in yaml_paths]
    ids = [str(uuid.UUID(d['id'])) for d in docs]
    assert len(ids) == len(set(ids))
    references = {p.name[:2].upper(): d for p, d in zip(yaml_paths, docs) if p.name[:2].upper() in NEW_RULES}
    assert references.keys() == NEW_RULES

    def check_selectors(command, row):
        actual = {a['rule_id'] for a in row['alerts']} & NEW_RULES
        selected = {rid for rid, rule in references.items() if reference_matches(rule, row)}
        assert actual == selected, command
        selector_rows.append({'command': command, 'python': sorted(actual), 'reference': sorted(selected)})

    for c in fixture['cases']:
        row = detect([fixture_event(c['command_line'])])[0]
        actual = sorted(a['rule_id'] for a in row['alerts'])
        assert actual == c['expected_rule_ids'], c
        matrix.append(dict(c, actual_rule_ids=actual, features=row['features']))
        check_selectors(c['command_line'], row)
    controls = [
        ('advpack.dll,LaunchINFSection "C:\\Lab Files\\arbitrary.inf",Section,1,', ['R4']),
        ('ieadvpack.dll,LaunchINFSection example.inf.txt', []),
        ('setupapi.dll,InstallHinfSection DefaultInstall 128 C:\\Windows\\INF\\approved.inf', ['R4']),
        ('syssetup.dll,SetupInfObjectInstallAction Section invalid example.inf', []),
        ('setupapi.dll,InstallHinfSection example.inf', []),
        ('advpack.dll,LaunchINFSection ""', []),
        ('advpack.dll,LaunchINFSection "   "', []),
        ('advpack.dll,LaunchINFSection "unclosed.inf', []),
        ('advpack.dll,LaunchINFSection "example.inf"suffix', []),
        ('advpack.dll,LaunchINFSection readme.txt,example.inf', []),
        ('url.dll,OpenURL arbitrary.hta', ['R5']),
        ('url.dll,FileProtocolHandler utility.exe', ['R5']),
        ('url.dll,FileProtocolHandler https://example.invalid/tool.exe', []),
        ('url.dll,FileProtocolHandler file:///C:/Lab/script.vbs', ['R5']),
        ('url.dll,FileProtocolHandler http://example.invalid/page.hta', ['R5']),
        ('ieframe.dll,OpenURL C:\\Users\\Public\\link.url', ['R5']),
        ('ieframe.dll,OpenURL C:\\Users\\Student\\Desktop\\link.url', []),
        ('url.dll,OpenURL readme.txt script.vbs', []),
        ('url.dll,OpenURL "script.vbs"suffix', []),
        ('url.dll,OpenURL ""', []),
        ('url.dll,OpenURL "   "', []),
        ('shell32.dll,Control_RunDLL timedate.cpl,,0', []),
        ('shell32.dll,Control_RunDLL C:\\Windows\\System32\\desk.cpl', []),
        ('shell32.dll,Control_RunDLL C:\\Users\\Student\\example.cpl', ['R6']),
        ('shell32.dll,Control_RunDLLAsUser \\\\lab\\share\\example.cpl', ['R6']),
        ('shell32.dll,Control_RunDLL "C:\\Lab Files\\payload.data",@0,1', ['R6']),
        ('shell32.dll,Control_RunDLL name.', ['R6']),
        ('shell32.dll,Control_RunDLL "payload.dll"suffix', []),
        ('other.dll,Launch shell32.dll,Control_RunDLL payload.dll', []),
        ('desk.cpl,InstallScreenSaver C:\\Windows\\System32\\approved.scr', ['R7']),
        ('desk.cpl,InstallScreenSaver example.scr.txt', []),
        ('desk.cpl,InstallScreenSaver readme.txt example.scr', []),
        ('other.dll,InstallScreenSaver example.scr', []),
        ('comsvcs.dll,MiniDump 1234 out.dmp full', ['R8']),
        ('comsvcs.dll,#24 1234 out.dmp full', ['R8']),
        ('comsvcs.dll,MiniDump', []),
        ('dfshim.dll,ShOpenVerbApplication https://example.invalid/a.application', ['R9']),
        ('dfshim.dll,ShOpenVerbShortcut C:\\Users\\Student\\Start\\a.appref-ms', []),
    ]
    for tail, expected in controls:
        command = 'rundll32.exe ' + tail
        row = detect([fixture_event(command)])[0]
        assert sorted(a['rule_id'] for a in row['alerts'] if a['rule_id'] in NEW_RULES) == expected, command
        check_selectors(command, row)
    history = []
    input_hashes = {}
    for journal_path in sorted((ROOT / 'reports/runs').glob('*/*-journal.jsonl')):
        run = journal_path.parent.name
        raw_path = ROOT / f'raw/runs/{run}/{run}-sysmon.jsonl'
        events, journal = read_jsonl(raw_path), read_jsonl_results(journal_path)
        previous, current = before.detect(events), detect(events)
        for old, new in zip(previous, current):
            assert old['alerts'] == [a for a in new['alerts'] if a['rule_id'] not in NEW_RULES]
        a, b = evaluate(previous, journal), evaluate(current, journal)
        history.append({'run_id': run, 'before': a, 'after': b, 'changed': a != b})
        for p in (journal_path, raw_path): input_hashes[p.relative_to(ROOT).as_posix()] = digest(p)
    benign = []
    for path in sorted((ROOT / 'dataset_benign_rundll32/logs').glob('*.jsonl')):
        events = read_jsonl(path)
        current, previous = detect(events), before.detect(events)
        eligible = {rid: 0 for rid in NEW_RULES}
        examples = []
        for row, old in zip(current, previous):
            assert old['alerts'] == [a for a in row['alerts'] if a['rule_id'] not in NEW_RULES]
            kind = row['features']['rundll_handler_kind']
            rid = {'inf':'R4', 'file':'R5', 'control_panel':'R6', 'screensaver':'R7',
                   'memory_dump':'R8', 'clickonce':'R9'}.get(kind)
            if rid: eligible[rid] += 1
            new_alerts = [a for a in row['alerts'] if a['rule_id'] in NEW_RULES]
            if new_alerts: examples.append({'ProcessGuid':row['ProcessGuid'], 'CommandLine':row['CommandLine'], 'rule_ids':[a['rule_id'] for a in new_alerts]})
            check_selectors(row['CommandLine'], row)
        benign.append({'file':path.name, 'events':len(events), 'process_records':len(current),
                       'eligible_handler_pairs':eligible, 'new_alerted_processes':examples})
        input_hashes[path.relative_to(ROOT).as_posix()] = digest(path)
    report.update({'matrix': matrix, 'historical_replay': history, 'public_benign': benign,
                   'changed_historical_runs':[r['run_id'] for r in history if r['changed']],
                   'public_benign_summary':{'files':len(benign), 'events':sum(b['events'] for b in benign),
                       'process_records':sum(b['process_records'] for b in benign),
                       'new_alerted_processes':sum(len(b['new_alerted_processes']) for b in benign),
                       'eligible_handler_pairs':{rid:sum(b['eligible_handler_pairs'][rid] for b in benign) for rid in sorted(NEW_RULES)},
                       'limitation':'Source-labelled public corpus; duplicates, missing fields and same-API representation limit FPR inference.'},
                   'yaml_validation':{'files_parsed':len(docs), 'unique_uuids':True,
                       'selector_cases':len(selector_rows), 'limitation':'Restricted normalized-selector harness, not Sigma conversion/backend execution.'},
                   'input_hashes':input_hashes})
    args.output.mkdir(parents=True)
    def save(name, data):
        (args.output / name).write_text(json.dumps(data, ensure_ascii=False, indent=2)+'\n',encoding='utf-8')
    save('validation.json',report)
    save('selector-validation.json',selector_rows)
    for p in [ROOT/'detector/detect.py', ROOT/'tools/validate_rundll32_rules.py', fixture_path] + yaml_paths:
        (args.output/p.name).write_bytes(p.read_bytes())
    print(json.dumps({'fixture_commands':len(matrix), 'fixture_tests':len({c['test_number'] for c in matrix}),
                      'changed_historical_runs':report['changed_historical_runs'],
                      'benign':report['public_benign_summary'], 'yaml':report['yaml_validation']},ensure_ascii=False))


if __name__ == '__main__':
    main()
