"""Handler targets, ordinary controls and source-derived fixtures; no execution."""

import json
from pathlib import Path
import unittest

from detector.detect import detect
from test_executable_proxy import event


def rules(command):
    row = detect([event(command)])[0]
    return {a['rule_id'] for a in row['alerts']}, row


class Rundll32HandlersTest(unittest.TestCase):
    def test_all_pinned_atomic_root_commands_have_expected_rule(self):
        fixture = json.loads((Path(__file__).parent / 'fixtures/rundll32-atomic-16-commands.json').read_text(encoding='utf-8'))
        self.assertEqual(len(fixture['cases']), 17)
        self.assertEqual({c['test_number'] for c in fixture['cases']}, set(range(1, 17)))
        for case in fixture['cases']:
            with self.subTest(test=case['test_number'], subcase=case['subcase']):
                actual, _ = rules(case['command_line'])
                self.assertEqual(actual, set(case['expected_rule_ids']))

    def test_inf_position_for_all_four_pairs(self):
        commands = (
            r'rundll32.exe advpack.dll,LaunchINFSection "C:\Lab Files\example.inf",DifferentSection,1,',
            r'rundll32.exe "C:\Windows\System32\IEADVPACK.DLL",launchinfsection C:\Lab\other.INF,DefaultInstall,1',
            r'rundll32.exe syssetup.dll,SetupInfObjectInstallAction AlternateSection 128 "C:\Lab Files\example.inf"',
            r'rundll32.exe setupapi.dll,InstallHinfSection AlternateSection 132 \\lab\share\driver.inf',
        )
        for command in commands:
            with self.subTest(command=command):
                ids, row = rules(command)
                self.assertIn('R4', ids)
                self.assertEqual(row['features']['rundll_handler_target_extension'], '.inf')
                self.assertEqual(row['features']['rundll_handler_kind'], 'inf')

    def test_inf_missing_wrong_position_and_decoys(self):
        commands = (
            'rundll32.exe advpack.dll,LaunchINFSection',
            'rundll32.exe advpack.dll,LaunchINFSection ""',
            'rundll32.exe advpack.dll,LaunchINFSection "   "',
            'rundll32.exe advpack.dll,LaunchINFSection "unclosed.inf',
            'rundll32.exe advpack.dll,LaunchINFSection "example.inf"suffix',
            'rundll32.exe advpack.dll,LaunchINFSection readme.txt,example.inf',
            'rundll32.exe advpack.dll,LaunchINFSection example.inf.txt',
            'rundll32.exe setupapi.dll,InstallHinfSection example.inf',
            'rundll32.exe syssetup.dll,SetupInfObjectInstallAction DefaultInstall invalid example.inf',
            'rundll32.exe setupapi.dll,InstallHinfSection DefaultInstall 128 readme.txt example.inf',
            'rundll32.exe setupapi.dll,SetupInfObjectInstallAction DefaultInstall 128 example.inf',
            'rundll32.exe eviladvpack.dll,LaunchINFSection example.inf',
        )
        for command in commands:
            with self.subTest(command=command):
                ids, _ = rules(command)
                self.assertNotIn('R4', ids)

    def test_authorized_inf_and_screensaver_calls_are_recorded(self):
        commands = (
            (r'rundll32.exe setupapi.dll,InstallHinfSection DefaultInstall 128 C:\Windows\INF\approved.inf', 'R4'),
            (r'rundll32.exe desk.cpl,InstallScreenSaver C:\Windows\System32\approved.scr', 'R7'),
        )
        for command, expected in commands:
            results = []
            for label in ('benign', 'simulated_abuse'):
                row = detect([dict(event(command), label=label, run_id=label)])[0]
                self.assertIn(expected, {a['rule_id'] for a in row['alerts'] + row.get('low_signals', [])})
                results.append(row)
            self.assertEqual(results[0], results[1])

    def test_file_handlers_classify_the_actual_first_target(self):
        for export in ('OpenURL', 'FileProtocolHandler'):
            for target in ('example.HTA', 'another.vbs', 'agent.exe', 'run.cmd', 'page.js', 'tool.scr'):
                with self.subTest(export=export, target=target):
                    ids, row = rules(f'rundll32.exe URL.dll,{export} "C:\\Lab Files\\{target}" --option')
                    self.assertIn('R5', ids)
                    self.assertEqual(row['features']['rundll_handler_target'], 'C:\\Lab Files\\' + target)

    def test_web_links_documents_and_later_argument_do_not_trigger_r5(self):
        targets = (
            'https://example.invalid/tool.exe', 'https://example.com', 'https://example.invalid/a.html?x=b.hta',
            'mailto:person@example.invalid', 'file:///C:/Lab/readme.txt',
            'report.txt', 'report.pdf', 'report.docx', 'image.png', 'example.vbs.txt',
            'readme.txt --script example.vbs', '""', '"   "', '"unclosed.vbs',
            '"example.vbs"suffix', '',
        )
        for target in targets:
            with self.subTest(target=target):
                ids, _ = rules('rundll32.exe url.dll,FileProtocolHandler ' + target)
                self.assertNotIn('R5', ids)

    def test_control_panel_separates_module_target_and_comma_selectors(self):
        cases = (
            (r'rundll32.exe shell32.dll,Control_RunDLL "C:\Lab Files\payload.data",@0,1', 'C:\\Lab Files\\payload.data'),
            (r'rundll32.exe shell32.dll,Control_RunDLL C:\Users\Student\example.cpl,@0,1', 'C:\\Users\\Student\\example.cpl'),
            (r'rundll32.exe SHELL32.dll,Control_RunDLLAsUser \\lab\share\example.cpl', '\\\\lab\\share\\example.cpl'),
        )
        for command, target in cases:
            with self.subTest(command=command):
                ids, row = rules(command)
                self.assertEqual(ids, {'R6'})
                self.assertEqual(row['features']['target_path'], 'SHELL32.dll' if 'SHELL32' in command else 'shell32.dll')
                self.assertEqual(row['features']['rundll_handler_target'], target)

    def test_normal_control_panels_and_decoys_remain_unmatched(self):
        commands = (
            r'rundll32.exe shell32.dll,Control_RunDLL',
            r'rundll32.exe shell32.dll,Control_RunDLL timedate.cpl,,0',
            r'rundll32.exe shell32.dll,Control_RunDLL "C:\Windows\System32\desk.cpl",@0,1',
            r'rundll32.exe shell32.dll,Control_RunDLL "C:\Program Files\Vendor\panel.cpl"',
            r'rundll32.exe shell32.dll,Control_RunDLL timedate.cpl,payload.dll',
            r'rundll32.exe othershell32.dll,Control_RunDLL payload.dll',
            r'rundll32.exe shell32.dll,Control_RunDLLExtra payload.dll',
            r'rundll32.exe shell32.dll,Control_RunDLL "payload.dll"suffix',
        )
        for command in commands:
            with self.subTest(command=command):
                ids, _ = rules(command)
                self.assertFalse(ids)

    def test_screensaver_is_a_specific_pair_and_actual_scr_target(self):
        for command in (
            'rundll32.exe desk.cpl,InstallScreenSaver example.scr',
            'rundll32.exe "C:\\Windows\\System32\\DESK.CPL",installscreensaver "C:\\Lab Files\\example.SCR"',
        ):
            self.assertIn('R7', rules(command)[0])
        for command in (
            'rundll32.exe desk.cpl,InstallScreenSaver',
            'rundll32.exe desk.cpl,InstallScreenSaver example.scr.txt',
            'rundll32.exe desk.cpl,InstallScreenSaver readme.txt example.scr',
            'rundll32.exe other.dll,InstallScreenSaver example.scr',
            'rundll32.exe desk.cpl,OtherExport example.scr',
        ):
            with self.subTest(command=command):
                self.assertNotIn('R7', rules(command)[0])

    def test_nested_api_text_does_not_change_handler(self):
        for command in (
            'rundll32.exe other.dll,Launch advpack.dll,LaunchINFSection example.inf',
            'rundll32.exe other.dll,Launch url.dll,OpenURL example.hta',
            'rundll32.exe other.dll,Launch shell32.dll,Control_RunDLL example.dll',
            'rundll32.exe other.dll,Launch desk.cpl,InstallScreenSaver example.scr',
        ):
            with self.subTest(command=command):
                ids, row = rules(command)
                self.assertFalse(ids)
                self.assertIsNone(row['features']['rundll_handler_kind'])

    def test_renamed_binary_and_incomplete_telemetry_keep_existing_contract(self):
        record = event('renamed.exe url.dll,OpenURL example.hta', image=r'C:\Lab\renamed.exe')
        record.pop('ParentCommandLine')
        row = detect([record])[0]
        self.assertEqual(row['status'], 'alert')
        self.assertIn('ParentCommandLine', row['missing_fields'])
        self.assertIn('R5', {a['rule_id'] for a in row['alerts']})


if __name__ == '__main__':
    unittest.main()
