"""Correlate cracked AD accounts with active Entra directory roles in ROADRecon."""

import json
import re
import sqlite3
from collections import defaultdict
from contextlib import closing
from copy import copy
from pathlib import Path

from passinspector import dehexify

class RoadreconError(Exception):
    """The requested comparison cannot be completed reliably."""


NT_HASH = re.compile(r'^[0-9a-fA-F]{32}$')
PRIORITY_ROLES = (
    'Global Administrator',
    'Privileged Role Administrator',
    'Privileged Authentication Administrator',
    'Application Administrator',
)
ROLE_ALIASES = {
    'company administrator': 'Global Administrator',
}
ROLE_CANONICAL = {name.casefold(): name for name in PRIORITY_ROLES}
IMPLICIT_ROLE_IDS = (
    'a0b1b346-4d3e-4e8b-98f8-753987be4970',
    '10dae51f-b6af-4016-8d66-8c2a99b929b3',
    '2af84b1e-32c8-42b7-82bc-daa82404023b',
)


def _hash_index(lines):
    indexed = {}
    for line in sorted(lines):
        hash_value, separator, plaintext = line.partition(':')
        hash_value = hash_value.strip()
        if not separator or not NT_HASH.fullmatch(hash_value):
            continue
        key = hash_value.lower()
        if key in indexed and indexed[key] != plaintext:
            raise RoadreconError('Conflicting plaintexts for one cracked NT hash')
        indexed[key] = plaintext
    return indexed


def hash_overlap(dcsync_lines, cracked_lines):
    """Return input counts without revealing customer hashes or passwords."""
    indexed = _hash_index(cracked_lines)
    dcsync_hashes = set()
    for line in dcsync_lines:
        fields = line.split(':', 4)
        if len(fields) >= 4 and NT_HASH.fullmatch(fields[3].strip()):
            dcsync_hashes.add(fields[3].strip().lower())
    return len(indexed), len(dcsync_hashes), len(dcsync_hashes.intersection(indexed))


def _cracked_candidates(users, cracked_lines):
    """Recover hash matches for this comparison without changing User objects."""
    indexed = _hash_index(cracked_lines)
    candidates = []
    recovered = 0
    for user in users:
        if user.cracked:
            candidates.append(user)
            continue
        password = indexed.get(getattr(user, 'nthash', '').strip().lower())
        if password is None:
            continue
        candidate = copy(user)
        candidate.cracked = True
        candidate.password = dehexify.dehexify(password) if '$HEX[' in password else password
        candidates.append(candidate)
        recovered += 1
    return candidates, recovered


NEO4J_QUERY = (
    "MATCH (u:User) "
    "WHERE toLower(u.samaccountname) IN $names "
    "AND u.objectid STARTS WITH 'S-1-' "
    "RETURN u.domain AS domain, u.samaccountname AS sam, u.objectid AS sid"
)

ROLE_QUERY = """
SELECT r.displayName, 'direct directory role' AS source, NULL AS scope
FROM lnk_role_member_user AS link
JOIN DirectoryRoles AS r ON r.objectId = link."DirectoryRole"
WHERE link."User" = ? AND COALESCE(r.roleDisabled, 0) = 0
  AND LOWER(COALESCE(r.roleTemplateId, r.objectId)) NOT IN
    ('a0b1b346-4d3e-4e8b-98f8-753987be4970',
     '10dae51f-b6af-4016-8d66-8c2a99b929b3',
     '2af84b1e-32c8-42b7-82bc-daa82404023b')
UNION
SELECT d.displayName, 'direct role assignment', a.resourceScopes
FROM RoleAssignments AS a
JOIN RoleDefinitions AS d ON d.objectId = a.roleDefinitionId
WHERE a.principalId = ? AND COALESCE(d.isEnabled, 1) = 1
  AND LOWER(COALESCE(d.templateId, d.objectId)) NOT IN
    ('a0b1b346-4d3e-4e8b-98f8-753987be4970',
     '10dae51f-b6af-4016-8d66-8c2a99b929b3',
     '2af84b1e-32c8-42b7-82bc-daa82404023b')
UNION
SELECT r.displayName, 'group directory role', NULL
FROM lnk_role_member_group AS link
JOIN DirectoryRoles AS r ON r.objectId = link."DirectoryRole"
WHERE link."Group" IN (SELECT "Group" FROM lnk_group_member_user WHERE "User" = ?)
  AND COALESCE(r.roleDisabled, 0) = 0
  AND LOWER(COALESCE(r.roleTemplateId, r.objectId)) NOT IN
    ('a0b1b346-4d3e-4e8b-98f8-753987be4970',
     '10dae51f-b6af-4016-8d66-8c2a99b929b3',
     '2af84b1e-32c8-42b7-82bc-daa82404023b')
UNION
SELECT d.displayName, 'group role assignment', a.resourceScopes
FROM RoleAssignments AS a
JOIN RoleDefinitions AS d ON d.objectId = a.roleDefinitionId
WHERE a.principalId IN (SELECT "Group" FROM lnk_group_member_user WHERE "User" = ?)
  AND COALESCE(d.isEnabled, 1) = 1
  AND LOWER(COALESCE(d.templateId, d.objectId)) NOT IN
    ('a0b1b346-4d3e-4e8b-98f8-753987be4970',
     '10dae51f-b6af-4016-8d66-8c2a99b929b3',
     '2af84b1e-32c8-42b7-82bc-daa82404023b')
ORDER BY 1, 2, 3
"""

REQUIRED = {
    'Users': {'objectId', 'userPrincipalName', 'onPremisesSecurityIdentifier',
              'dirSyncEnabled', 'accountEnabled'},
    'DirectoryRoles': {'objectId', 'displayName', 'roleDisabled', 'roleTemplateId'},
    'RoleDefinitions': {'objectId', 'displayName', 'isEnabled', 'templateId'},
    'RoleAssignments': {'principalId', 'roleDefinitionId', 'resourceScopes'},
    'lnk_role_member_user': {'DirectoryRole', 'User'},
    'lnk_role_member_group': {'DirectoryRole', 'Group'},
    'lnk_group_member_user': {'Group', 'User'},
}


def _validate_schema(connection):
    tables = {row[0] for row in connection.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table'")}
    for table, required_columns in REQUIRED.items():
        if table not in tables:
            raise RoadreconError('ROADRecon database is missing table ' + table)
        columns = {row[1] for row in connection.execute('PRAGMA table_info("' + table + '")')}
        missing = required_columns - columns
        if missing:
            raise RoadreconError('ROADRecon table {} is missing {}'.format(
                table, ', '.join(sorted(missing))))


def _bloodhound_sids(users, uri, username, password):
    from neo4j import GraphDatabase

    names = sorted({user.username.casefold() for user in users})
    if not names:
        return {}
    identities = defaultdict(set)
    try:
        with GraphDatabase.driver(uri, auth=(username, password)) as driver:
            with driver.session() as session:
                for record in session.run(NEO4J_QUERY, names=names):
                    domain, sam, sid = (record.get(field) for field in ('domain', 'sam', 'sid'))
                    if domain and sam and sid:
                        identities[(domain.casefold(), sam.casefold())].add(sid.upper())
    except Exception as exc:
        raise RoadreconError('BloodHound SID query failed: ' + str(exc)) from exc
    return identities


def _active_roles_by_user(connection, wanted_ids):
    """Read role edges once and retain assignments for matched Entra users."""
    placeholders = ', '.join('?' for _ in IMPLICIT_ROLE_IDS)
    directory_roles = defaultdict(list)
    for role_id, name in connection.execute(
            'SELECT objectId, displayName FROM DirectoryRoles '
            'WHERE COALESCE(roleDisabled, 0) = 0 '
            f'AND LOWER(COALESCE(roleTemplateId, objectId)) NOT IN ({placeholders})',
            IMPLICIT_ROLE_IDS):
        if role_id is not None:
            directory_roles[role_id].append(name)

    definitions = defaultdict(list)
    for role_id, name in connection.execute(
            'SELECT objectId, displayName FROM RoleDefinitions '
            'WHERE COALESCE(isEnabled, 1) = 1 '
            f'AND LOWER(COALESCE(templateId, objectId)) NOT IN ({placeholders})',
            IMPLICIT_ROLE_IDS):
        if role_id is not None:
            definitions[role_id].append(name)

    group_members = defaultdict(set)
    for group_id, user_id in connection.execute(
            'SELECT "Group", "User" FROM lnk_group_member_user'):
        if group_id is not None and user_id in wanted_ids:
            group_members[group_id].add(user_id)

    roles = defaultdict(set)
    for role_id, user_id in connection.execute(
            'SELECT "DirectoryRole", "User" FROM lnk_role_member_user'):
        if user_id in wanted_ids:
            roles[user_id].update((name, 'direct directory role', None)
                                  for name in directory_roles.get(role_id, ()))

    for role_id, group_id in connection.execute(
            'SELECT "DirectoryRole", "Group" FROM lnk_role_member_group'):
        if group_id in group_members:
            for user_id in group_members[group_id]:
                roles[user_id].update((name, 'group directory role', None)
                                      for name in directory_roles.get(role_id, ()))

    for principal_id, role_id, scope in connection.execute(
            'SELECT principalId, roleDefinitionId, resourceScopes FROM RoleAssignments'):
        names = definitions.get(role_id, ())
        if principal_id in wanted_ids:
            roles[principal_id].update((name, 'direct role assignment', scope)
                                       for name in names)
        if principal_id in group_members:
            for user_id in group_members[principal_id]:
                roles[user_id].update((name, 'group role assignment', scope)
                                      for name in names)

    def sql_order(value):
        return (value is not None, value or '')

    return {
        user_id: [dict(name=name or '(unnamed role)', source=source, scope=scope)
                  for name, source, scope in sorted(entries,
                      key=lambda row: tuple(sql_order(value) for value in row))]
        for user_id, entries in roles.items()
    }


def compare(connection, users, identities):
    """Return confirmed matches and counts; never infer identity from a UPN."""
    _validate_schema(connection)
    matches = []
    counts = {key: 0 for key in (
        'cracked_dcsync_accounts', 'bloodhound_missing_or_ambiguous',
        'rid_mismatch', 'roadrecon_missing_or_ambiguous_synced',
        'synced_without_active_role', 'privileged_cracked_accounts')}
    synced_by_sid = defaultdict(list)
    for sid, cloud_id, upn, account_enabled in connection.execute(
            'SELECT UPPER(onPremisesSecurityIdentifier), objectId, '
            'userPrincipalName, accountEnabled FROM Users WHERE dirSyncEnabled = 1'):
        synced_by_sid[sid].append((cloud_id, upn, account_enabled))

    candidates = []
    for user in users:
        if not user.cracked:
            continue
        counts['cracked_dcsync_accounts'] += 1
        sids = identities.get((user.domain.casefold(), user.username.casefold()), set())
        if len(sids) != 1:
            counts['bloodhound_missing_or_ambiguous'] += 1
            continue
        sid = next(iter(sids))
        if not str(user.rid).isdigit() or not sid.rsplit('-', 1)[-1].isdigit() or \
                int(sid.rsplit('-', 1)[-1]) != int(user.rid):
            counts['rid_mismatch'] += 1
            continue
        road_user = synced_by_sid.get(sid, ())
        if len(road_user) != 1:
            counts['roadrecon_missing_or_ambiguous_synced'] += 1
            continue
        cloud_id, upn, account_enabled = road_user[0]
        candidates.append((user, sid, cloud_id, upn, account_enabled))

    wanted_ids = {row[2] for row in candidates if row[2] is not None}
    roles_by_user = _active_roles_by_user(connection, wanted_ids) if wanted_ids else {}
    for user, sid, cloud_id, upn, account_enabled in candidates:
        roles = roles_by_user.get(cloud_id, ())
        if not roles:
            counts['synced_without_active_role'] += 1
            continue
        counts['privileged_cracked_accounts'] += 1
        matches.append({
            'ad_account': '{}\\{}'.format(user.domain, user.username),
            'ad_sid': sid,
            'entra_object_id': cloud_id,
            'entra_upn': upn,
            'entra_account_enabled': bool(account_enabled) if account_enabled is not None else None,
            'password': user.password,
            'roles': roles,
        })
    return matches, counts


def role_statistics(matches):
    """Group unique cracked Entra users by active role and assignment path."""
    by_role = defaultdict(dict)
    display_names = {}
    for match in matches:
        user_id = match['entra_object_id']
        for role in match['roles']:
            reported_name = role['name'].strip()
            key = reported_name.casefold()
            if key in ROLE_ALIASES:
                name = ROLE_ALIASES[key]
            elif key in ROLE_CANONICAL:
                name = ROLE_CANONICAL[key]
            else:
                name = display_names.setdefault(key, reported_name)
            users = by_role[name]
            if user_id not in users:
                users[user_id] = {
                    'ad_account': match['ad_account'],
                    'entra_upn': match['entra_upn'],
                    'assignment_paths': [],
                }
            path = {'source': role['source'], 'scope': role['scope']}
            if path not in users[user_id]['assignment_paths']:
                users[user_id]['assignment_paths'].append(path)
    ordered = list(PRIORITY_ROLES) + sorted(
        (name for name in by_role if name not in PRIORITY_ROLES), key=str.casefold)
    return [
        {
            'role': name,
            'account_count': len(by_role[name]),
            'users': sorted(by_role[name].values(),
                            key=lambda user: user['ad_account'].casefold()),
        }
        for name in ordered
    ]


def roles_by_ad_account(matches):
    """Map confirmed AD account and RID pairs to their Entra role names."""
    names_by_account = defaultdict(dict)
    for match in matches:
        sid_rid = match['ad_sid'].rsplit('-', 1)[-1]
        key = (match['ad_account'].casefold(), int(sid_rid))
        for role in match['roles']:
            reported = role['name'].strip()
            folded = reported.casefold()
            name = ROLE_ALIASES.get(folded, ROLE_CANONICAL.get(folded, reported))
            names_by_account[key].setdefault(name.casefold(), name)

    priority = {name: index for index, name in enumerate(PRIORITY_ROLES)}
    return {
        key: '; '.join(sorted(names.values(),
                              key=lambda name: (priority.get(name, len(priority)), name.casefold())))
        for key, names in names_by_account.items()
    }


def _format_role_statistics(statistics):
    lines = ['ROADRecon active role statistics (unique cracked synced accounts):']
    for role in statistics:
        lines.append('{}: {}'.format(role['role'], role['account_count']))
        for user in role['users']:
            paths = ', '.join(sorted({path['source'] for path in user['assignment_paths']}))
            lines.append('  {} | {} | {}'.format(
                user['ad_account'], user['entra_upn'] or '(no Entra UPN)', paths))
    return '\n'.join(lines)


def analyze(db_path, users, uri, username, password, prefix, cracked_hash_lines=(),
            return_report=False):
    path = Path(db_path).resolve()
    if not path.is_file():
        raise RoadreconError('ROADRecon database not found: ' + str(path))
    cracked, recovered = _cracked_candidates(users, cracked_hash_lines)
    if not cracked:
        raise RoadreconError(
            'No DCSync accounts matched a cracked NT hash. Check the printed '
            'overlap counts and confirm that -d and -p are from the same assessment.')
    print('ROADRecon: retrieving AD SIDs from BloodHound...', flush=True)
    identities = _bloodhound_sids(cracked, uri, username, password)
    print('ROADRecon: comparing synced accounts and roles...', flush=True)
    try:
        with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True)) as connection:
            matches, counts = compare(connection, cracked, identities)
            counts['roadrecon_only_hash_matches'] = recovered
    except sqlite3.DatabaseError as exc:
        raise RoadreconError('Could not read ROADRecon SQLite data: ' + str(exc)) from exc
    statistics = role_statistics(matches)
    counts['role_counts'] = {entry['role']: entry['account_count'] for entry in statistics}
    output = Path('passinspector_roadrecon_{}.json'.format(prefix))
    report = {'summary': counts, 'role_statistics': statistics, 'matches': matches}
    output.write_text(json.dumps(report, indent=2) + '\n',
                      encoding='utf-8')
    overview = ('ROADRecon: {privileged_cracked_accounts} cracked synced account(s) with active '
            'Entra roles, from {cracked_dcsync_accounts} cracked DCSync account(s) '
            '({roadrecon_only_hash_matches} hash match(es) recovered by ROADRecon normalization). '
            'Unresolved: {bloodhound_missing_or_ambiguous} BloodHound identity, '
            '{rid_mismatch} RID mismatch, {roadrecon_missing_or_ambiguous_synced} '
            'ROADRecon synced identity. Details: {output}').format(output=output, **counts)
    summary = overview + '\n' + _format_role_statistics(statistics)
    return (summary, report) if return_report else summary
