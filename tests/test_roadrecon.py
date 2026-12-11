import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from passinspector import roadrecon
from passinspector.passinspector import create_user_database


SCHEMA = """
CREATE TABLE Users (objectId TEXT, userPrincipalName TEXT,
    onPremisesSecurityIdentifier TEXT, dirSyncEnabled INTEGER, accountEnabled INTEGER);
CREATE TABLE DirectoryRoles (objectId TEXT, displayName TEXT, roleDisabled INTEGER,
    roleTemplateId TEXT);
CREATE TABLE RoleDefinitions (objectId TEXT, displayName TEXT, isEnabled INTEGER,
    templateId TEXT);
CREATE TABLE RoleAssignments (principalId TEXT, roleDefinitionId TEXT, resourceScopes TEXT);
CREATE TABLE lnk_role_member_user (DirectoryRole TEXT, User TEXT);
CREATE TABLE lnk_role_member_group (DirectoryRole TEXT, "Group" TEXT);
CREATE TABLE lnk_group_member_user ("Group" TEXT, User TEXT);
CREATE TABLE lnk_group_member_group ("Group" TEXT, childGroup TEXT);
"""
SID = 'S-1-5-21-100-200-300-1101'


def ad_user(name='alice', domain='corp.example', rid='1101', cracked=True):
    return SimpleNamespace(username=name, domain=domain, rid=rid,
                           cracked=cracked, password='CrackedPassword!')


class RoadreconTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(':memory:')
        self.db.executescript(SCHEMA)
        self.db.execute('INSERT INTO Users VALUES (?,?,?,?,?)',
                        ('entra-1', 'different.upn@example.com', SID, 1, 1))
        self.identities = {('corp.example', 'alice'): {SID}}

    def tearDown(self):
        self.db.close()

    def test_direct_role_and_assignment_use_sid_even_when_upn_differs(self):
        self.db.execute('INSERT INTO DirectoryRoles VALUES (?,?,?,?)',
                        ('role-1', 'Global Administrator', 0, None))
        self.db.execute('INSERT INTO lnk_role_member_user VALUES (?,?)', ('role-1', 'entra-1'))
        self.db.execute('INSERT INTO RoleDefinitions VALUES (?,?,?,?)',
                        ('definition-1', 'Custom Administrator', 1, None))
        self.db.execute('INSERT INTO RoleAssignments VALUES (?,?,?)',
                        ('entra-1', 'definition-1', '["/"]'))
        matches, counts = roadrecon.compare(self.db, [ad_user()], self.identities)
        self.assertEqual(counts['privileged_cracked_accounts'], 1)
        self.assertEqual(matches[0]['entra_upn'], 'different.upn@example.com')
        self.assertEqual(matches[0]['password'], 'CrackedPassword!')
        self.assertEqual({role['name'] for role in matches[0]['roles']},
                         {'Global Administrator', 'Custom Administrator'})

    def test_bloodhound_sid_query_uses_cracked_sam_names(self):
        session = MagicMock()
        session.run.return_value = [
            {'domain': 'CORP.EXAMPLE', 'sam': 'Alice', 'sid': SID.lower()}]
        driver = MagicMock()
        driver.__enter__.return_value = driver
        driver.session.return_value.__enter__.return_value = session
        graph = SimpleNamespace(driver=MagicMock(return_value=driver))
        with patch.dict(sys.modules, {'neo4j': SimpleNamespace(GraphDatabase=graph)}):
            identities = roadrecon._bloodhound_sids(
                [ad_user(), ad_user()], 'bolt://localhost', 'neo4j', 'pw')
        self.assertEqual(identities[('corp.example', 'alice')], {SID})
        self.assertEqual(session.run.call_args.kwargs['names'], ['alice'])

    def test_direct_group_role_but_not_nested_membership(self):
        self.db.execute('INSERT INTO DirectoryRoles VALUES (?,?,?,?)',
                        ('role-1', 'Privileged Role Administrator', 0, None))
        self.db.execute('INSERT INTO lnk_group_member_user VALUES (?,?)', ('group-child', 'entra-1'))
        self.db.execute('INSERT INTO lnk_group_member_group VALUES (?,?)', ('group-parent', 'group-child'))
        self.db.execute('INSERT INTO lnk_role_member_group VALUES (?,?)', ('role-1', 'group-parent'))
        matches, _ = roadrecon.compare(self.db, [ad_user()], self.identities)
        self.assertEqual(matches, [])
        self.db.execute('INSERT INTO lnk_group_member_user VALUES (?,?)', ('group-parent', 'entra-1'))
        matches, _ = roadrecon.compare(self.db, [ad_user()], self.identities)
        self.assertEqual(matches[0]['roles'][0]['source'], 'group directory role')

    def test_bulk_role_lookup_matches_original_query(self):
        self.db.execute('INSERT INTO DirectoryRoles VALUES (?,?,?,?)',
                        ('directory-role', 'Global Administrator', 0, None))
        self.db.execute('INSERT INTO DirectoryRoles VALUES (?,?,?,?)',
                        ('disabled-role', 'Disabled Administrator', 1, None))
        self.db.execute('INSERT INTO RoleDefinitions VALUES (?,?,?,?)',
                        ('definition', 'Application Administrator', 1, None))
        self.db.execute('INSERT INTO lnk_role_member_user VALUES (?,?)',
                        ('directory-role', 'entra-1'))
        self.db.execute('INSERT INTO lnk_role_member_user VALUES (?,?)',
                        ('disabled-role', 'entra-1'))
        self.db.execute('INSERT INTO lnk_group_member_user VALUES (?,?)',
                        ('group-1', 'entra-1'))
        self.db.execute('INSERT INTO lnk_role_member_group VALUES (?,?)',
                        ('directory-role', 'group-1'))
        self.db.execute('INSERT INTO RoleAssignments VALUES (?,?,?)',
                        ('entra-1', 'definition', '["/"]'))
        self.db.execute('INSERT INTO RoleAssignments VALUES (?,?,?)',
                        ('group-1', 'definition', '["/"]'))

        expected = [dict(name=name or '(unnamed role)', source=source, scope=scope)
                    for name, source, scope in self.db.execute(
                        roadrecon.ROLE_QUERY, ('entra-1',) * 4)]
        actual = roadrecon._active_roles_by_user(self.db, {'entra-1'})['entra-1']
        self.assertEqual(actual, expected)
        self.assertEqual(len(actual), 4)

    def test_no_false_match_for_missing_or_mismatched_identity(self):
        self.db.execute('INSERT INTO DirectoryRoles VALUES (?,?,?,?)',
                        ('role-1', 'Global Administrator', 0, None))
        self.db.execute('INSERT INTO lnk_role_member_user VALUES (?,?)', ('role-1', 'entra-1'))
        cases = [
            (ad_user(domain='other.example'), self.identities),
            (ad_user(rid='1102'), self.identities),
            (ad_user(cracked=False), self.identities),
            (ad_user(), {('corp.example', 'alice'): {SID, 'S-1-5-21-9-9-9-1101'}}),
        ]
        for user, identities in cases:
            with self.subTest(user=user, identities=identities):
                matches, _ = roadrecon.compare(self.db, [user], identities)
                self.assertEqual(matches, [])

    def test_duplicate_synced_sid_remains_ambiguous(self):
        self.db.execute('INSERT INTO DirectoryRoles VALUES (?,?,?,?)',
                        ('role-1', 'Global Administrator', 0, None))
        self.db.execute('INSERT INTO lnk_role_member_user VALUES (?,?)',
                        ('role-1', 'entra-1'))
        self.db.execute('INSERT INTO Users VALUES (?,?,?,?,?)',
                        ('entra-duplicate', 'duplicate@example.com', SID, 1, 1))

        matches, counts = roadrecon.compare(self.db, [ad_user()], self.identities)
        self.assertEqual(matches, [])
        self.assertEqual(counts['roadrecon_missing_or_ambiguous_synced'], 1)

    def test_cloud_only_and_disabled_role_are_excluded(self):
        self.db.execute('UPDATE Users SET dirSyncEnabled = 0')
        self.db.execute('INSERT INTO DirectoryRoles VALUES (?,?,?,?)',
                        ('role-1', 'Global Administrator', 1, None))
        self.db.execute('INSERT INTO lnk_role_member_user VALUES (?,?)', ('role-1', 'entra-1'))
        matches, counts = roadrecon.compare(self.db, [ad_user()], self.identities)
        self.assertEqual(matches, [])
        self.assertEqual(counts['roadrecon_missing_or_ambiguous_synced'], 1)
        self.db.execute('UPDATE Users SET dirSyncEnabled = 1')
        matches, counts = roadrecon.compare(self.db, [ad_user()], self.identities)
        self.assertEqual(matches, [])
        self.assertEqual(counts['synced_without_active_role'], 1)

    def test_implicit_user_role_is_not_privileged(self):
        self.db.execute('INSERT INTO DirectoryRoles VALUES (?,?,?,?)',
                        ('default-role', 'User', 0, 'a0b1b346-4d3e-4e8b-98f8-753987be4970'))
        self.db.execute('INSERT INTO lnk_role_member_user VALUES (?,?)',
                        ('default-role', 'entra-1'))
        matches, counts = roadrecon.compare(self.db, [ad_user()], self.identities)
        self.assertEqual(matches, [])
        self.assertEqual(counts['synced_without_active_role'], 1)

    def test_analyze_writes_local_json_report(self):
        self.db.execute('INSERT INTO DirectoryRoles VALUES (?,?,?,?)',
                        ('role-1', 'Global Administrator', 0, None))
        self.db.execute('INSERT INTO lnk_role_member_user VALUES (?,?)', ('role-1', 'entra-1'))
        with tempfile.TemporaryDirectory() as directory:
            db_path = Path(directory) / 'roadrecon.db'
            output = Path(directory) / 'passinspector_roadrecon_sample.json'
            disk = sqlite3.connect(db_path)
            self.db.commit()
            self.db.backup(disk)
            disk.close()
            with patch.object(roadrecon, '_bloodhound_sids', return_value=self.identities):
                # Exercise the real SQLite path and compare; write within the temp directory.
                old = Path.cwd()
                import os
                try:
                    os.chdir(directory)
                    summary, returned_report = roadrecon.analyze(
                        db_path, [ad_user()], 'bolt://localhost', 'neo4j', 'pw',
                        'sample', return_report=True)
                finally:
                    os.chdir(old)
            report = json.loads(output.read_text(encoding='utf-8'))
            self.assertEqual(returned_report, report)
            self.assertIn('1 cracked', summary)
            self.assertIn('Global Administrator: 1', summary)
            self.assertNotIn('corp.example\\alice', summary)
            self.assertNotIn('different.upn@example.com', summary)
            self.assertEqual(report['matches'][0]['ad_sid'], SID)
            self.assertEqual(report['summary']['role_counts']['Global Administrator'], 1)
            self.assertEqual(report['role_statistics'][0]['users'][0]['ad_account'],
                             'corp.example\\alice')
            self.assertEqual(roadrecon.roles_by_ad_account(returned_report['matches']),
                             {('corp.example\\alice', 1101): 'Global Administrator'})

    def test_optimized_dcsync_import_feeds_role_comparison(self):
        nt_hash = 'abcdef0123456789abcdef0123456789'
        dcsync = [
            'corp.example\\alice:1101:aad3b435b51404eeaad3b435b51404ee:'
            + nt_hash + ':::'
        ]
        users = create_user_database(dcsync, [], [nt_hash + ':CrackedPassword!'])
        self.assertEqual(users[0].rid, '1101')
        self.assertTrue(users[0].cracked)
        self.db.execute('INSERT INTO DirectoryRoles VALUES (?,?,?,?)',
                        ('role-1', 'Global Administrator', 0, None))
        self.db.execute('INSERT INTO lnk_role_member_user VALUES (?,?)',
                        ('role-1', 'entra-1'))

        matches, counts = roadrecon.compare(self.db, users, self.identities)
        self.assertEqual(counts['privileged_cracked_accounts'], 1)
        self.assertEqual(matches[0]['password'], 'CrackedPassword!')

    def test_role_statistics_deduplicate_user_per_role_and_keep_paths(self):
        matches = [
            {'entra_object_id': 'entra-1', 'ad_account': 'CORP\\alice',
             'entra_upn': 'alice@example.com', 'roles': [
                 {'name': 'Company Administrator', 'source': 'direct directory role', 'scope': None},
                 {'name': 'global administrator', 'source': 'direct role assignment', 'scope': '["/"]'},
                 {'name': 'Application Administrator', 'source': 'group directory role', 'scope': None},
             ]},
            {'entra_object_id': 'entra-2', 'ad_account': 'CORP\\bob',
             'entra_upn': 'bob@example.com', 'roles': [
                 {'name': 'Global Administrator', 'source': 'direct directory role', 'scope': None},
             ]},
        ]
        statistics = roadrecon.role_statistics(matches)
        self.assertEqual([entry['role'] for entry in statistics[:4]],
                         list(roadrecon.PRIORITY_ROLES))
        self.assertEqual(statistics[0]['account_count'], 2)
        self.assertEqual(len(statistics[0]['users'][0]['assignment_paths']), 2)
        self.assertEqual(statistics[1]['account_count'], 0)
        self.assertEqual(statistics[3]['account_count'], 1)

    def test_excel_role_names_are_canonical_and_deduplicated(self):
        matches = [{
            'ad_account': 'CORP\\alice', 'ad_sid': SID,
            'roles': [
                {'name': 'Company Administrator'},
                {'name': 'global administrator'},
                {'name': 'Application Administrator'},
            ],
        }]
        self.assertEqual(roadrecon.roles_by_ad_account(matches), {
            ('corp\\alice', 1101): 'Global Administrator; Application Administrator',
        })

    def test_analyze_rejects_zero_cracked_dcsync_accounts(self):
        with tempfile.TemporaryDirectory() as directory:
            db_path = Path(directory) / 'roadrecon.db'
            disk = sqlite3.connect(db_path)
            self.db.commit()
            self.db.backup(disk)
            disk.close()
            with self.assertRaisesRegex(roadrecon.RoadreconError, 'No DCSync accounts matched'):
                roadrecon.analyze(db_path, [ad_user(cracked=False)],
                                  'bolt://localhost', 'neo4j', 'pw', 'sample')

    def test_roadrecon_recovers_hash_case_without_changing_core_user(self):
        hashed = 'ABCDEF0123456789ABCDEF0123456789'
        original = ad_user(cracked=False)
        original.nthash = hashed
        lines = [hashed.lower() + ':RecoveredPassword!']
        self.assertEqual(roadrecon.hash_overlap([
            'CORP\\alice:1101:aad3b435b51404eeaad3b435b51404ee:' + hashed + ':::'
        ], lines), (1, 1, 1))
        candidates, recovered = roadrecon._cracked_candidates([original], lines)
        self.assertEqual(recovered, 1)
        self.assertFalse(original.cracked)
        self.assertEqual(candidates[0].password, 'RecoveredPassword!')
        self.db.execute('INSERT INTO DirectoryRoles VALUES (?,?,?,?)',
                        ('role-1', 'Global Administrator', 0, None))
        self.db.execute('INSERT INTO lnk_role_member_user VALUES (?,?)', ('role-1', 'entra-1'))
        matches, counts = roadrecon.compare(self.db, candidates, self.identities)
        self.assertEqual(counts['privileged_cracked_accounts'], 1)
        self.assertEqual(matches[0]['password'], 'RecoveredPassword!')


if __name__ == '__main__':
    unittest.main()
