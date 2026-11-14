"""Count latest business-chain gaps offline, without loading whole exports.

Read the original tar.gz on case-insensitive filesystems: CRMEB and crmeb are
different tasks in the 1022 archive. No extraction or model requests are needed.
"""
import argparse
import codecs
import collections
import json
from pathlib import Path
import tarfile

from analyze_scan_warnings import array_items


class ArchiveStream:
    def __init__(self, stream):
        self.stream = stream

    def open(self, **_kwargs):
        return codecs.getreader("utf-8-sig")(self.stream)


def gap_codes(gaps):
    codes = set()
    for gap in gaps:
        code = gap.strip().split(":", 1)[0]
        while code.startswith(("chain_plan_", "chain_repair_")):
            code = code.removeprefix("chain_plan_").removeprefix("chain_repair_")
        if code:
            codes.add(code)
    return codes


def summarize(rows):
    latest = {}
    for sequence, row in enumerate(rows):
        if row.get("phase") != "business_chain_state":
            continue
        state = row.get("state_json") or {}
        if isinstance(state, str):
            state = json.loads(state)
        result = state.get("result") or {}
        job = result.get("job_id")
        if not job:
            continue
        stamp = (row.get("updated_at") or row.get("created_at") or "", sequence)
        if job in latest and stamp < latest[job][0]:
            continue
        gaps = list(result.get("gaps") or [])
        # source_lookup_reviews is the persisted BusinessChainResult JSON key.
        # Accept the older offline fixture name for backwards compatibility.
        reviews = (result.get("source_lookup_reviews") or result.get("lookup_reviews")
                   or result.get("recovery_steps") or [])
        if reviews:
            review = reviews[-1]
            gaps.extend(review.get("missing") or [])
            for status in review.get("request_statuses") or []:
                gaps.extend(status.get("missing") or [])
        steps = result.get("recovery_steps") or []
        if steps:
            gaps.extend(steps[-1].get("input_gaps") or [])
        # Retain only small diagnostics, never packet/source or model payloads.
        latest[job] = (stamp, result.get("status"), gap_codes(gaps), gap_codes(result.get("gaps") or []))
    counts, no_new = collections.Counter(), collections.Counter()
    incomplete = 0
    for _, status, codes, terminal in latest.values():
        if status == "completed":
            continue
        incomplete += 1
        counts.update(codes)
        if "no_new_chain_source" in terminal:
            no_new.update(codes)
    return {"jobs": len(latest), "incomplete": incomplete,
            "counting_basis": "latest job only; each gap code counts once per incomplete job; categories overlap and must not be summed",
            "gap_job_counts": dict(sorted(counts.items())),
            "no_new_gap_job_counts": dict(sorted(no_new.items()))}


def reports(source):
    if source.is_dir():
        for checkpoint in sorted(source.rglob("agent_checkpoints.json")):
            yield {"export": checkpoint.parent.as_posix(), **summarize(array_items(checkpoint))}
    else:
        with tarfile.open(source, "r|gz") as archive:
            for member in archive:
                if member.isfile() and member.name.endswith("/agent_checkpoints.json"):
                    rows = array_items(ArchiveStream(archive.extractfile(member)))
                    yield {"export": member.name.rsplit("/", 1)[0], **summarize(rows)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="original tar.gz or export directory")
    parser.add_argument("--output", type=Path, help="save JSON report instead of stdout")
    args = parser.parse_args()
    result = list(reports(args.source))
    data = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.write_text(data, encoding="utf-8")
    else:
        print(data, end="")
