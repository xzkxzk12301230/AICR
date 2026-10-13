#!/usr/bin/env python3
"""Export fix pairs from a CVEfixes SQLite database as AICR fix_pairs_csv.

CVEfixes (https://github.com/secureIT-project/CVEfixes) stores CVE fix commits
in the tables fixes(cve_id, hash, repo_url), commits(hash, repo_url, parents,
...), file_change(file_change_id, hash, old_path, new_path, diff_parsed,
programming_language, ...) and cwe_classification(cve_id, cwe_id). One output
row is written per changed file: the vulnerable side is the fix commit's first
parent at old_path, the fixed side is the fix commit at new_path, and the line
is the first deleted line in the parsed diff.

Scan each repository at the vulnerable revision (and optionally at the fixed
revision) and import the CSV with format fix_pairs_csv, or pass it to
cmd/evalgate with -labels-format fix_pairs_csv.

Column names follow the published schema; check them against your copy of the
database (`sqlite3 CVEfixes.db .schema`) before relying on the export.
"""
import argparse
import ast
import csv
import json
import sqlite3
import sys


def first_deleted_line(diff_parsed):
    if not diff_parsed:
        return ""
    try:
        parsed = json.loads(diff_parsed)
    except ValueError:
        try:
            parsed = ast.literal_eval(diff_parsed)
        except (ValueError, SyntaxError):
            return ""
    deleted = parsed.get("deleted") if isinstance(parsed, dict) else None
    if deleted:
        first = deleted[0]
        if isinstance(first, (list, tuple)) and first:
            return str(first[0])
    return ""


def first_parent(parents):
    if not parents:
        return ""
    try:
        value = ast.literal_eval(parents)
    except (ValueError, SyntaxError):
        value = parents
    if isinstance(value, (list, tuple)):
        return str(value[0]) if value else ""
    return str(value).split(",")[0].strip(" []'\"")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("database", help="CVEfixes SQLite database")
    parser.add_argument("--repo", help="only this repository URL")
    parser.add_argument("--language", help="only this programming_language (e.g. Java, Python)")
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--dataset", default="cvefixes")
    args = parser.parse_args()

    query = """
        SELECT f.cve_id, COALESCE(cc.cwe_id, ''), c.parents, f.hash, fc.old_path, fc.new_path, fc.diff_parsed, f.repo_url
        FROM fixes f
        JOIN commits c ON c.hash = f.hash AND c.repo_url = f.repo_url
        JOIN file_change fc ON fc.hash = f.hash
        LEFT JOIN cwe_classification cc ON cc.cve_id = f.cve_id
        WHERE fc.old_path IS NOT NULL AND fc.old_path <> 'None'
    """
    params = []
    if args.repo:
        query += " AND f.repo_url = ?"
        params.append(args.repo)
    if args.language:
        query += " AND fc.programming_language = ?"
        params.append(args.language)
    if args.limit:
        query += " LIMIT ?"
        params.append(args.limit)

    writer = csv.writer(sys.stdout)
    writer.writerow(["id", "dataset", "cwe", "vulnerable_revision", "fixed_revision", "file_path", "fixed_file_path", "line", "notes"])
    with sqlite3.connect(args.database) as connection:
        for index, (cve, cwe, parents, fix, old_path, new_path, diff_parsed, repo) in enumerate(connection.execute(query, params)):
            line = first_deleted_line(diff_parsed)
            if not line:
                continue
            cwe = cwe if cwe.upper().startswith("CWE-") else ("CWE-" + cwe if cwe and cwe[0].isdigit() else "")
            writer.writerow([f"{cve}-{index}", args.dataset, cwe, first_parent(parents), fix, old_path, new_path or old_path, line, repo])


if __name__ == "__main__":
    main()
