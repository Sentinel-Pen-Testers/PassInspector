import subprocess
import sys
from pathlib import Path
from contextlib import redirect_stdout
from io import StringIO
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from zipfile import ZipFile

ROOT_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT_DIR / "tests" / "data"
PASSINSPECTOR = ROOT_DIR / "passinspector" / "passinspector.py"

from passinspector import export_xlsx
from passinspector.passinspector import (
    add_cleartext_creds,
    count_pass_repeat,
    create_user_database,
    filter_cleartext,
    perform_password_search,
    show_results,
    testNeo4jConnectivity as check_neo4j_connectivity,
)

BASE_ARGS = [sys.executable, str(PASSINSPECTOR),
             "-d", str(DATA_DIR / "dcsync.txt"),
             "-p", str(DATA_DIR / "cracked.txt"),
             "-fp", "test", "--no-neo4j"]


def run(args):
    return subprocess.run(BASE_ARGS + args, cwd=ROOT_DIR,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


class PassInspectorTests(unittest.TestCase):
    def test_direct_script_help_imports_package(self):
        result = subprocess.run(
            [sys.executable, str(PASSINSPECTOR), '--help'], cwd=ROOT_DIR,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.assertEqual(result.returncode, 0, msg=result.stdout)
        self.assertIn('--roadrecon-db', result.stdout)

    @unittest.skipUnless(export_xlsx._supports_parallel_export(), "requires supported XlsxWriter")
    def test_parallel_workbook_matches_serial_export(self):
        user = SimpleNamespace(
            domain="EXAMPLE", username="José", rid="1101", lmhash="", nthash="", password="test",
            cracked=True, has_lm=False, blank_password=False, enabled=True, is_admin=False,
            kerberoastable=False, student=False, local_pass_repeat=2, pass_repeat=3,
            pass_repeat_accounts=["x" * 33_000], spray_user=False, spray_password=True,
            notable_password=["Common Term"], email=None, job_title="",
            description="https://example.invalid/profile", lacks_aes=True,
        )
        plain = SimpleNamespace(**vars(user))
        plain.username = "plain"
        plain.rid = "1102"
        plain.description = ""
        plain.pass_repeat_accounts = []
        users = [user] + [plain] * export_xlsx.MIN_PARALLEL_ROWS
        privileged_roles = {('example\\josé', 1101): 'Global Administrator'}

        workbook_type = export_xlsx.xlsxwriter.Workbook
        worker_counts = []

        class ObservedWorksheet(export_xlsx._ParallelWorksheet):
            def _write_rows(self):
                worker_counts.append(self.report_threads)
                super()._write_rows()

        with TemporaryDirectory() as dirname, redirect_stdout(StringIO()):
            directory = Path(dirname)
            def workbook_in_temp(name, options):
                return workbook_type(directory / name, options)

            with patch.object(export_xlsx.xlsxwriter, "Workbook", side_effect=workbook_in_temp), \
                 patch.object(export_xlsx, "_ParallelWorksheet", ObservedWorksheet):
                export_xlsx.write_xlsx("serial", users, privileged_roles=privileged_roles)
                export_xlsx.write_xlsx("parallel", users, threads=4,
                                       privileged_roles=privileged_roles)

            self.assertEqual(worker_counts, [4])
            with ZipFile(directory / "passinspector_results_serial.xlsx") as serial, \
                 ZipFile(directory / "passinspector_results_parallel.xlsx") as parallel:
                self.assertEqual(serial.namelist(), parallel.namelist())
                for part in serial.namelist():
                    if part != "docProps/core.xml":
                        self.assertEqual(serial.read(part), parallel.read(part), part)

    def test_blank_neo4j_password_skips_driver_import(self):
        args = SimpleNamespace(neo4j_password="")
        with patch.dict(sys.modules, {"neo4j": None}):
            returned_args, connected = check_neo4j_connectivity(args)

        self.assertIs(returned_args, args)
        self.assertFalse(connected)

    def test_excel_privileged_roles_match_account_and_rid(self):
        lm_hash = 'aad3b435b51404eeaad3b435b51404ee'
        hashes = ['a' * 32, 'b' * 32]
        dcsync = [f'EXAMPLE\\alice:{rid}:{lm_hash}:{nt_hash}:::'
                  for rid, nt_hash in zip(('1101', '1102'), hashes)]
        users = create_user_database(dcsync, [], [f'{nt_hash}:Synthetic!'
                                                  for nt_hash in hashes])
        privileged_roles = {('example\\alice', 1101):
                            'Global Administrator; Application Administrator'}
        headers = export_xlsx.get_headers(users, include_privileged_roles=True)
        data, _, _, _ = export_xlsx.prepare_data(users, headers, privileged_roles)
        role_column = headers.index('PRIVILEGED_ENTRA_ROLES')
        self.assertNotIn('PRIVILEGED_ENTRA_ROLES', export_xlsx.get_headers(users))
        self.assertEqual([row[role_column] for row in data],
                         ['Global Administrator; Application Administrator', ''])

        workbook_type = export_xlsx.xlsxwriter.Workbook
        with TemporaryDirectory() as dirname, redirect_stdout(StringIO()):
            directory = Path(dirname)
            with patch.object(export_xlsx.xlsxwriter, 'Workbook',
                              side_effect=lambda name, options: workbook_type(directory / name, options)):
                export_xlsx.write_xlsx('roles', users, privileged_roles=privileged_roles)
            with ZipFile(directory / 'passinspector_results_roles.xlsx') as workbook:
                strings = workbook.read('xl/sharedStrings.xml')
        self.assertIn(b'PRIVILEGED_ENTRA_ROLES', strings)
        self.assertIn(b'Global Administrator; Application Administrator', strings)

    def test_count_pass_repeat_adds_matching_account_list(self):
        def user(domain, username, nthash):
            return SimpleNamespace(domain=domain, username=username, nthash=nthash)

        user_database = [
            user("DOMAIN", "user1", "same_hash"),
            user("DOMAIN", "user2", "same_hash"),
            user("DOMAIN", "user3", "other_hash"),
        ]

        with redirect_stdout(StringIO()):
            count_pass_repeat(user_database, threads=1)

        self.assertEqual(user_database[0].pass_repeat, 2)
        self.assertEqual(user_database[0].pass_repeat_accounts, ["DOMAIN\\user2"])
        self.assertEqual(user_database[1].pass_repeat_accounts, ["DOMAIN\\user1"])
        self.assertEqual(user_database[2].pass_repeat_accounts, [])

    def test_count_pass_repeat_excludes_the_same_object_not_matching_names(self):
        first = SimpleNamespace(domain="DOMAIN", username="same", nthash="shared")
        second = SimpleNamespace(domain="DOMAIN", username="same", nthash="shared")
        users = [first, second, first]

        with redirect_stdout(StringIO()):
            self.assertIs(count_pass_repeat(users, threads=8), users)

        self.assertEqual(first.pass_repeat, 3)
        self.assertEqual(first.pass_repeat_accounts, ["DOMAIN\\same"])
        self.assertEqual(second.pass_repeat_accounts, ["DOMAIN\\same", "DOMAIN\\same"])

    def test_custom_search_preserves_term_order_and_repeated_matches(self):
        plain = SimpleNamespace(password="Sample!", enabled=True)
        leet = SimpleNamespace(password="S@mpl3!", enabled=False)
        users = [leet, plain]

        message, matches = perform_password_search(users, ["SAMPLE", "sample"])
        self.assertEqual(matches, [plain, leet, plain, leet])
        self.assertEqual(
            message,
            "There were 4 result(s) for the custom search terms SAMPLE, sample"
            " (1 contained leetspeech). 2 of these belonged to enabled users.",
        )
        self.assertEqual(perform_password_search(users, []), ("", []))

    def test_cleartext_import_preserves_input_order_and_existing_passwords(self):
        lines = [
            r"DOMAIN\first:0:lm:nt:::",
            r"DOMAIN\first:CLEARTEXT:",
            r"DOMAIN\first:CLEARTEXT:earliest",
            r"DOMAIN\first:CLEARTEXT:later",
            r"DOMAIN\second:CLEARTEXT:ignored",
            r"DOMAIN\third:0:lm:nt:::",
        ]
        with redirect_stdout(StringIO()):
            filtered, credentials = filter_cleartext(lines)
        self.assertIs(filtered, lines)
        self.assertEqual(lines, [r"DOMAIN\first:0:lm:nt:::", r"DOMAIN\third:0:lm:nt:::"])

        users = [
            SimpleNamespace(domain="DOMAIN", username="first", password="", cracked=False),
            SimpleNamespace(domain="DOMAIN", username="first", password="", cracked=False),
            SimpleNamespace(domain="DOMAIN", username="second", password="existing", cracked=True),
            SimpleNamespace(domain="DOMAIN", username="third", password="", cracked=False),
        ]
        self.assertIs(add_cleartext_creds(users, credentials), users)
        self.assertEqual([(user.password, user.cracked) for user in users],
                         [("earliest", False), ("earliest", False), ("existing", True), ("", False)])

    def test_password_import_preserves_first_exact_match_and_password_parsing(self):
        hashes = ["hash", "HASH", "empty", "absent"]
        dcsync = [f"DOMAIN\\user{i}:0:lm:{nthash}:::" for i, nthash in enumerate(hashes)]
        passwords = ["malformed", "hash:$HEX[613a62]", "hash:repeated", "HASH:UP:PER", "empty:"]

        users = create_user_database(dcsync, [], passwords)

        self.assertEqual(
            [(user.password, user.cracked) for user in users],
            [("a:b", True), ("UP:PER", True), ("", True), ("", False)],
        )

    def test_aes_summary_counts_enabled_accounts_only(self):
        def user(username, enabled, lacks_aes):
            return SimpleNamespace(
                domain="test.local",
                username=username,
                nthash=username,
                password="Password1",
                cracked=True,
                student=False,
                enabled=enabled,
                is_admin=False,
                local_pass_repeat=0,
                lacks_aes=lacks_aes,
            )

        user_database = [
            user("enabled-no-aes", True, True),
            user("disabled-no-aes", False, True),
            user("enabled-with-aes", True, False),
        ]

        with redirect_stdout(StringIO()):
            results = show_results(9, 9, 9, 9, "", "", "", "", 123456, 123456, user_database)

        self.assertIn("Enabled accounts lacking AES hashes: 1", results)
        self.assertNotIn("Accounts lacking AES hashes:", results)

    def test_results_include_roadrecon_role_counts(self):
        user = SimpleNamespace(
            domain='EXAMPLE', username='alice', nthash='a' * 32,
            password='Synthetic!', cracked=True, student=False, enabled=True,
            is_admin=False, local_pass_repeat=0, lacks_aes=False)
        counts = {
            'privileged_cracked_accounts': 1,
            'cracked_dcsync_accounts': 2,
            'role_counts': {'Global Administrator': 1,
                            'Application Administrator': 1},
        }
        output = StringIO()
        with redirect_stdout(output):
            results = show_results(10, 10, 10, 10, '', '', '', '',
                                   123456, 123456, [user], roadrecon_counts=counts)
        for line in (
                'Cracked synced accounts with active Entra roles: 1/2',
                'Cracked synced accounts in Global Administrator role: 1',
                'Cracked synced accounts in Privileged Role Administrator role: 0',
                'Cracked synced accounts in Privileged Authentication Administrator role: 0',
                'Cracked synced accounts in Application Administrator role: 1'):
            self.assertIn(line, results)
            self.assertIn(line, output.getvalue())

    def test_basic(self):
        result = run([])
        self.assertEqual(result.returncode, 0, msg=result.stdout)
        self.assertIn('Calculating statistics: complete', result.stdout)
        self.assertNotIn('?it/s', result.stdout)

    def test_option_variations(self):
        options = [
            ("-a", "tests/data/admins.txt"),
            ("-k", "tests/data/kerberoastable.txt"),
            ("-e", "tests/data/enabled.txt"),
            ("-cs", "tests/data/credstuff.txt"),
            ("-su", "tests/data/spray_users.txt"),
            ("-sp", "tests/data/spray_passwords.txt"),
            ("-lh", "tests/data/local_hashes.txt"),
            ("-s", "tests/data/students.txt"),
            ("-c", "testword"),
        ]

        for flag, value in options:
            result = run([flag, value])
            self.assertEqual(result.returncode, 0, msg=f"{flag}: {result.stdout}")

    def test_json_students_file(self):
        result = run(["-s", "tests/data/students.json"])
        self.assertEqual(result.returncode, 0, msg=result.stdout)
        self.assertIn("Student accounts cracked: 1/1", result.stdout)

    def test_all_option_output(self):
        args = [
            "-a", "tests/data/admins.txt",
            "-k", "tests/data/kerberoastable.txt",
            "-e", "tests/data/enabled.txt",
            "-cs", "tests/data/credstuff.txt",
            "-su", "tests/data/spray_users.txt",
            "-sp", "tests/data/spray_passwords.txt",
            "-lh", "tests/data/local_hashes.txt",
            "-s", "tests/data/students.txt",
            "-c", "testword",
            "--debug",
        ]
        result = run(args)
        self.assertEqual(result.returncode, 0, msg=result.stdout)

        output = result.stdout
        self.assertIn("Total accounts cracked: 10/20", output)
        self.assertIn("There were 1 instance(s) of an administrative user sharing a password", output)
        self.assertIn("Enabled employee accounts cracked: 10/15", output)
        self.assertIn("There were 1 valid credential stuffing password(s)", output)
        self.assertIn("Number of Spray Matches (Enabled Username + Password): 1", output)
        self.assertIn("Number Enabled Accounts with Sprayable Passwords: 1", output)
        self.assertIn("There was 1 account found with a password hash matching a local account", output)
        self.assertIn("Student accounts cracked: 1/1", output)

        import re, ast
        match = re.search(r"^DEBUG: Externally found users\n(\[.*\])$", output, re.M)
        self.assertIsNotNone(match, "Spray user debug data missing")
        users = ast.literal_eval(match.group(1))
        self.assertEqual(len(users), 5)

    def test_prepare_hashes(self):
        result = run(["-ph"])
        self.assertEqual(result.returncode, 0, msg=result.stdout)


if __name__ == "__main__":
    unittest.main()
