import io
import unittest
from unittest.mock import MagicMock, patch
from pathlib import Path
from contextlib import redirect_stdout
from passinspector import utils
from passinspector.pass_inspector_args import PassInspectorArgs

DATA_DIR = Path(__file__).resolve().parent / "data"


class InputDiscoveryTests(unittest.TestCase):
    def test_discovery_uses_one_walk_and_preserves_first_matches(self):
        args = PassInspectorArgs.__new__(PassInspectorArgs)
        args.file_prefix = "Case"
        args.dcsync_filename = None
        args.cracked_hash_filename = None
        args.local_hash_filename = "explicit.txt"
        args.spray_users_filename = None
        args.spray_passwords_filename = None
        files = []
        for name in ("case-allcracked.txt", "CASE-dcsync.txt", "case-dcsync-later.txt",
                     "case-cracked.txt", "case-lsass.txt", "case-userlist.txt", "case-passwords.txt"):
            path = MagicMock(spec=Path)
            path.__str__.return_value = name
            path.is_file.return_value = True
            files.append(path)

        with patch("passinspector.pass_inspector_args.Path") as path_type, redirect_stdout(io.StringIO()):
            path_type.return_value.rglob.return_value = iter(files)
            args.get_filenames()
            path_type.return_value.rglob.assert_called_once_with("*")

        self.assertEqual(args.dcsync_filename, "CASE-dcsync.txt")
        self.assertEqual(args.cracked_hash_filename, "case-cracked.txt")
        self.assertEqual(args.local_hash_filename, "explicit.txt")
        self.assertEqual(args.spray_users_filename, "case-userlist.txt")
        self.assertEqual(args.spray_passwords_filename, "case-passwords.txt")


class UtilsJsonTests(unittest.TestCase):
    def test_file_to_userlist_json_variants(self):
        json_file = DATA_DIR / "students.json"
        users = utils.file_to_userlist(str(json_file))
        # The file contains one null entry which should be skipped
        self.assertEqual(len(users), 4)
        usernames = {u["USERNAME"] for u in users}
        self.assertIn("user01", usernames)
        self.assertIn("astudentaccount", usernames)
        self.assertIn("jsmith", usernames)
        self.assertIn("standalone", usernames)

    def test_file_to_userlist_text_emails(self):
        txt_file = DATA_DIR / "emails-unverified.txt"
        buf = io.StringIO()
        with redirect_stdout(buf):
            users = utils.file_to_userlist(str(txt_file))

        self.assertEqual(buf.getvalue(), "")
        self.assertEqual(len(users), 3)
        first = users[0]
        self.assertEqual(first["USERNAME"], "20benjamin.wise")
        self.assertEqual(first["DOMAIN"], "example.com")


if __name__ == "__main__":
    unittest.main()
