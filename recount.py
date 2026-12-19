"""P7. Read only the named sealed Graph2Edits archives, report aggregate counts only."""
from collections import Counter, defaultdict
from contextlib import ExitStack
import csv
from datetime import datetime, timezone
import fcntl
import gzip
import hashlib
from itertools import islice
import json
import math
import os
from pathlib import Path
import re
import resource
import signal
import socket
import sys
import time


ROOT = Path("/home/data/lulei/graph2edit-theory1")
WORK = ROOT / "records/P7/server"
P1 = ROOT / "p1log.506GXZ/lg_compat"
PRE = P1 / "runs/prepare-0709e83f15fda2a2-001"
PAR = P1 / "runs/parity-e83d79b9af819939-001"
VAL = P1 / "runs/valid-8563b3c323ad456b-001"
P2 = ROOT / "records/P2/valid_20261219T124108Z"
P3 = ROOT / "records/P3/runs/p3_f1c21d9783336359a4c21aaa"
AUD = ROOT / "records/P3_Audit/jobs/audit_20554ef3fcca4b36c0c79608"
COMMIT = "b12e97391c378e46e79e617d80017e95b21bba65"
PROTOCOL = "935a08f4420be2098cf201b8db0bda78b5337b297b6bda579d18f1f67d125d27"
RULE = "17753ef055ccb03cdc327213f060213c55dadfe2af83c430ee660f87cb768fdc"
ANCHORS = {
    "P1_manifest": "99a442db0318fc9f90bd24a79e7141766cefb9c59c8aa0b8c5f313e7267f3588",
    "P1_summary": "0c1f68ff1b44b712c0767efbbc4163ec50fa6c7114258769dab3b58f303b8598",
    "P2": "7440c950634c6c5140dd6b72431f400d2e06d4f0c72eedecb9be30c4052767c6",
    "P3": "820c6934ef9960fc80206d34806f586e008566ee79b105be6f176959ca819ee8",
    "P3_Audit": "8a2cbb8171a6dbaf118c8eb7e4305772b86c7d5402c3a557ee254f6b7c67adac",
}
P2_CODE = "eaf6489cca414ffa07c913f55aeabf6aea26bf9d00507b41262beb190168460d"
P3_CODE = "1ccca5bdb11da6448400b30be7a67df3fe9cf64baf9e9679702673da3ce78860"
AUD_CODE = "77e4dcf428fc5d01315fc5d574f6ac0618357677bfecf092ad5b59cdbcdbcdf4"
AUD_LOCK = "a10395d53155252c090907545ddc3e8a59efda1c272639ff0b23485d11e966e8"
WEIGHTS = "e82cdff19ac1285755d4667ba6bc78e802053add8de6661eee0ba5323e44bcbe"
SIZES = {"train": 39985, "valid": 4998}
RAW = {"train": 40008, "valid": 5001}
BLOCK = 64
KEYS = "split reaction_id source_row cluster_id oov overlong n_edits".split()
GROUPS = ("strict", "proxy", "dynamic")
STATES = {"1": "confirmed", "0": "excluded", "?": "unknown"}
TOP = ("top1", "top3", "top5", "top10")
FLAGS = ("oov", "overlong", "truncated", "replayable", "failure_reason", "invalid", "duplicates")
SCOPES = {"valid": "全部", "valid_matched": "排除参考集合不一致"}
P7_FILES = {"recount.py", "test_recount.py", "README.md"}
_AUTHORIZED_PID = None


class Refused(Exception):
    """Exceptions of this class contain only static, non-identifying check labels."""


def require(ok, label):
    if not ok:
        raise Refused(label)


def encode(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(",", ":"))


def digest(text):
    return hashlib.sha256(text.encode("utf8")).hexdigest()


def check(expected, got, label):
    """Exact types for counts and flags. Floats only occur in saved estimates."""
    if isinstance(expected, dict):
        require(isinstance(got, dict) and expected.keys() <= got.keys(), label)
        for key, value in expected.items():
            check(value, got[key], label)
    elif isinstance(expected, float):
        require(type(got) in (float, int) and math.isclose(expected, got, abs_tol=1e-12, rel_tol=1e-12), label)
    else:
        require(type(expected) is type(got) and expected == got, label)


def physical(path):
    if ROOT in path.parents and WORK not in path.parents:
        require(_AUTHORIZED_PID == os.getpid(), "not an authorized P7 process")
    require(path.is_absolute() and path.resolve(strict=True) == path and path.is_file(), "missing or indirect input")
    return path


def sha(path):
    h = hashlib.sha256()
    with physical(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def read(path):
    return json.loads(physical(path).read_bytes())


def index(path, members, pinned=None):
    """Construct paths only from an exact allow-list, never from untrusted index entries."""
    text = physical(path).read_bytes()
    if pinned:
        require(hashlib.sha256(text).hexdigest() == pinned, "wrong archive index")
    found = {}
    for line in text.decode("utf8").splitlines():
        key, sep, name = line.partition("  ")
        require(sep and re.fullmatch("[0-9a-f]{64}", key) and name in members and name not in found,
                "invalid or repeated index member")
        found[name] = key
    require(found.keys() == members.keys() and found, "incomplete index")
    for name, file in members.items():
        require(sha(file) == found[name], "artifact hash mismatch")
    return found


def sealed(root, names, pin, prefix="results/"):
    folder = root / prefix
    require(physical(folder / "COMPLETE").read_bytes() == f"{pin}  {prefix}SHA256SUMS\n".encode(),
            "missing or incorrect completion record")
    return index(folder / "SHA256SUMS", {k: root / k for k in names}, pin)


def inventories():
    two = set(("inputs.sha256 shards.sha256 first_error.csv step_diagnostics.csv mismatches.jsonl integrity.json "
               "coverage.csv metrics.csv failure_atlas.md examples.md HANDOFF.md").split())
    three = set(("binding.json CODE.sha256 group_rules.lock.json full_started/meta.json "
                 "prepare/receipt.json prepare/train_reference.jsonl").split())
    three.update("results/" + f for f in ("HANDOFF.md P3_REPORT.md analysis.json association.json diagnostics.csv "
                                         "gate.json manifest.json opportunity.csv opportunity.json").split())
    audit = set("identity.json full.json references/index.json references/train.jsonl references/valid.jsonl references/labels.json".split())
    audit.update("results/" + f for f in (
        "manifest.json AUDIT_REPORT.md differences.jsonl.gz comparisons.json p2_counts.json p2_first.csv "
        "p2_steps.csv p2_coverage.csv p2_metrics.csv train_strata.csv valid_strata.csv candidate_review.csv.gz "
        "uncertainty.csv.gz coverage.json sensitivity.json joint.json gate_comparison.json opportunity.json "
        "numerical.json numerical_diagnostics.csv").split())
    for panel in (*SIZES, "valid_matched"):
        three.update(f"results/{panel}/coverage.{ext}" for ext in ("csv", "json"))
    for split, size in SIZES.items():
        three.update(f"results/{split}/{t}.csv" for t in ("strata", "steps"))
        for i in range((size + BLOCK - 1) // BLOCK):
            three.update(f"chunks/{split}/{i:06d}/{f}" for f in ("receipt.json", "cases.jsonl.gz"))
            audit.update(f"segments/{split}/{i:06d}/{f}" for f in ("index.json", "audit.jsonl.gz"))
    return two, three, audit


def authenticate():
    two, three, audit = inventories()
    sealed(P2, two, ANCHORS["P2"], "")
    check({"verified": True, "script": P2_CODE, "run": VAL.name}, read(P2 / "integrity.json"), "P2 identity")
    files = {
        PRE: "eligibility.jsonl valid.jsonl vocab.json data_manifest.json data_flow.csv",
        PAR: "parity.json hand_checks.json failure_index.csv",
        VAL: "trace/reference.jsonl trace/outcomes.jsonl trace/beam.jsonl valid_summary.json failure_index.csv baseline_valid.md",
    }
    inputs = [p / f for p, keys in files.items() for f in ("manifest.json", "COMPLETE", *keys.split())]
    inputs.extend(P1 / "logs" / f for f in ("valid.audit", "valid.audit.rc", "valid.time"))
    hashes = index(P2 / "inputs.sha256", {str(p): p for p in inputs})
    shards = [VAL / f"parts/{i:06d}.json" for i in range(SIZES["valid"])]
    index(P2 / "shards.sha256", {str(p): p for p in shards})
    jobs = {}
    for path, outputs in files.items():
        job = jobs[path] = read(path / "manifest.json")
        ident = job["identity"]
        action, short, _ = path.name.split("-")
        check(dict(run_id=path.name, state="COMPLETE", action=action, backbone="Graph2Edits", stage="P1"), job, "P1 identity")
        check(dict(protocol_sha256=PROTOCOL, upstream_commit=COMMIT, settings=dict(class_known=False, split="valid")),
              ident, "P1 protocol")
        require(digest(encode(ident))[:16] == short and
                read(path / "COMPLETE")["manifest_sha256"] == hashes[str(path / "manifest.json")] and
                job["outputs"] == {f: hashes[str(path / f)] for f in outputs.split()}, "P1 manifest")
    require(hashes[str(VAL / "manifest.json")] == ANCHORS["P1_manifest"] and
            hashes[str(VAL / "valid_summary.json")] == ANCHORS["P1_summary"] and
            jobs[VAL]["summary"] == read(VAL / "valid_summary.json"), "P1 summary")
    check(dict(prepare_run=PRE.name, prepared=jobs[PRE]["outputs"], parity_run=PAR.name, model="Bpub",
               parity_sha256=jobs[PAR]["outputs"]["parity.json"], inputs={"epoch_123.pt": WEIGHTS}),
          jobs[VAL]["identity"], "P1 provenance")
    check({"gate": {"passed": True, "count": 32, "failed_ids": []}, "run_id": PAR.name},
          read(PAR / "parity.json"), "parity receipt")
    manifest = sealed(P3, three, ANCHORS["P3"])
    sealed(AUD, audit, ANCHORS["P3_Audit"])
    require(manifest["CODE.sha256"] == P3_CODE and manifest["group_rules.lock.json"] == RULE and
            sha(AUD.parents[1] / "audit.lock.json") == AUD_LOCK, "rule lock")
    m = read(P3 / "results/manifest.json")
    a = read(AUD / "results/manifest.json")
    b = read(P3 / "binding.json")
    ab = read(AUD / "identity.json")
    check(dict(code_index=P3_CODE, rule_sha256=RULE, chunk=BLOCK, expected=SIZES), b, "P3 binding")
    check(dict(code=AUD_CODE, inputs=dict(p1=VAL.name, p2=P2.name, p3=P3.name)), ab, "audit binding")
    for meta, binding, root, prefix in ((m, b, P3, "p3_"), (a, ab, AUD, "audit_")):
        require(digest(encode(binding)) == meta["identity"] and root.name == prefix + meta["identity"][:24],
                "run binding")
        check(dict(model_forward=False, trained=False, test_access=False, next_stage_started=False), meta, "scope")
    check(dict(run_id=P3.name, complete=True, rule_sha256=RULE, p3_coverage_targets=SIZES, gate_split="valid",
               inputs=dict(p1=VAL.name, p2=P2.name), optional_negative_diagnostics="not_evaluated"), m, "P3 scope")
    check(dict(job=AUD.name, source_rule=RULE, stage="P3_Audit"), a, "audit scope")
    return m, a


def lines(path):
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(physical(path), "rb") as stream:
        for line in stream:
            require(line.endswith(b"\n"), "truncated JSONL")
            yield json.loads(line)


def table(path):
    with physical(path).open("r", encoding="utf8", newline="") as stream:
        reader = csv.DictReader(stream, strict=True)
        require(reader.fieldnames and len(set(reader.fieldnames)) == len(reader.fieldnames), "CSV header")
        for row in reader:
            require(None not in row and None not in row.values(), "CSV shape")
            yield row


def cell(value):
    if value is None:
        return ""
    return encode(value) if isinstance(value, (list, dict)) else str(value)


def csv_check(fields, row, label):
    for key, value in fields.items():
        actual = row[key]
        if isinstance(value, float):
            require(math.isclose(value, float(actual), abs_tol=1e-9, rel_tol=1e-10), label)
        else:
            require(cell(value) == actual, label)


def exhausted(*streams):
    for stream in streams:
        require(next(stream, None) is None, "unexpected extra records")


def project(row, keys):
    return {k: row[k] for k in keys}


def source_records():
    """P1 eligibility ledger in source order, including every excluded row."""
    incoming = lines(PRE / "eligibility.jsonl")
    flows = table(PRE / "data_flow.csv")
    eligible, data = {}, {}
    for split, n in RAW.items():
        kept, excluded = [], Counter()
        for number in range(1, n + 1):
            row = next(incoming)
            rid = f"uspto_50k@{COMMIT}:{split}:{number}"
            check(dict(reaction_id=rid, source_row=number, split=split), row, "source order")
            if row["include_official"] is False:
                require(row["reason"] in ("product_atoms", "add_bond"), "unexpected exclusion")
                excluded[row["reason"]] += 1
                continue
            require(row["include_official"] is True and row["reason"] is None and
                    row["product_key"] and digest(row["product_key"]) == row["cluster_id"] and
                    re.fullmatch("[0-9a-f]{64}", row["reaction_key"]), "eligibility or cluster key")
            kept.append(project(row, KEYS + ["reference_sha256", "product_key", "reaction_key"]))
        require(len(kept) == SIZES[split], "eligible count")
        eligible[split] = kept
        data[split] = dict(rows=n, included=len(kept), exclusions=dict(excluded), oov=sum(r["oov"] for r in kept),
                           overlong=sum(r["overlong"] for r in kept), shared_product=0, shared_reaction=0)
        csv_check(dict(split=split, source_rows=n, official_eligible=len(kept), oov=data[split]["oov"],
                       overlong=data[split]["overlong"], product_atoms=excluded["product_atoms"],
                       add_bond=excluded["add_bond"]), next(flows), "P1 data flow")
    exhausted(incoming, flows)
    for k, output in (("cluster_id", "shared_product"), ("reaction_key", "shared_reaction")):
        train = {r[k] for r in eligible["train"]}
        data["valid"][output] = sum(r[k] in train for r in eligible["valid"])
    ids = [r["reaction_id"] for r in eligible["valid"]]
    require(sorted(ids, key=digest)[:32] == read(VAL / "manifest.json")["identity"]["panel_ids"], "parity panel")
    return eligible, data


def partition_records(split, eligible, p3_id, audit_id):
    gold = lines(PRE / "valid.jsonl" if split == "valid" else P3 / "prepare/train_reference.jsonl")
    audited_gold = lines(AUD / f"references/{split}.jsonl")
    for pos in range(0, len(eligible), BLOCK):
        i = pos // BLOCK
        source = eligible[pos:pos + BLOCK]
        refs = list(islice(gold, len(source)))
        batch = list(islice(audited_gold, len(source)))
        require(len(refs) == len(batch) == len(source), "missing references")
        p = P3 / f"chunks/{split}/{i:06d}"
        a = AUD / f"segments/{split}/{i:06d}"
        primary = p / "cases.jsonl.gz"
        independent = a / "audit.jsonl.gz"
        key = dict(run=p3_id, split=split, index=i, length=len(source), records=digest(encode(refs)))
        job = dict(job=audit_id, split=split, index=i, rows=len(source), source_sha256=digest(encode(batch)))
        check(dict(key=key, rows=len(source), sha256=sha(primary)), read(p / "receipt.json"), "P3 partition")
        check(dict(identity=job, count=len(source), sha256=sha(independent)), read(a / "index.json"), "audit partition")
        left, right = lines(primary), lines(independent)
        for src, ref, saved in zip(source, refs, batch):
            check(project(src, KEYS), ref, "reference key")
            require(saved == dict(reference=ref, product_key=src["product_key"]) and
                    (split == "train" or digest(encode(ref)) == src["reference_sha256"]) and
                    len(ref["edits"]) == ref["n_edits"] == len(ref["edits_atom"]) + 1 and
                    ref["edits"][-1] == "Terminate" and "Terminate" not in ref["edits"][:-1] and
                    ref["overlong"] is (ref["n_edits"] > 9), "reference binding")
            yield src, ref, next(left), next(right)
        exhausted(left, right)
    exhausted(gold, audited_gold)


def outcome_counts(row, ref):
    """Re-bin the *saved* first exact rank. Do not re-canonicalize any molecule."""
    check(dict(project(ref, ["reaction_id", "cluster_id", "oov", "overlong"]), run_id=VAL.name,
               model="Bpub", seed=None, done=True, replayable=True, replay_failure=None), row, "outcome identity")
    rank, slots = row["first_correct_rank"], row["paths"]
    require(type(row["reference_set_match"]) is bool and type(row["truncated"]) is bool and
            isinstance(slots, list) and len(slots) <= 10 and
            (rank is None or type(rank) is int and 1 <= rank <= len(slots)), "rank bounds")
    invalid = duplicates = 0
    seen = set()
    for j, slot in enumerate(slots, 1):
        smi = slot["final_smi"]
        require(isinstance(smi, str), "path format")
        if smi in ("final_smi_unmapped", ""):
            require(rank != j, "invalid path marked correct")
            invalid += 1
            continue
        key = frozenset(smi.split("."))
        require("" not in key and (rank != j or key not in seen), "invalid first occurrence")
        duplicates += key in seen
        seen.add(key)
    hits = {k: int(rank is not None and rank <= int(k[3:])) for k in TOP}
    reason = "no_finished_path" if not slots else "all_invalid" if not seen else None
    check(dict(hits, invalid=invalid, duplicates=duplicates, returned=len(slots), failure_reason=reason,
               duplicate_rate=duplicates / len(slots) if slots else 0.), row, "outcome counts")
    return hits


def actions(step, vocab):
    """Decode the unmasked argmax already stored in P1, with step-local layout."""
    a, b = step["atom_maps"], step["bond_maps"]
    nb, na = len(vocab["bond"]), len(vocab["atom"])
    offset = len(b) * nb
    stop = offset + len(a) * na
    code = step["joint_argmax"]
    require(step["scored"] is True and type(code) is int and 0 <= code <= stop and step["width"] == stop + 1,
            "argmax layout")
    gold = step["gold_edit"]
    kind = "STOP" if gold == "Terminate" else gold[0]
    h = {"Delete Bond": "bond", "Change Bond": "bond", "Change Atom": "atom",
         "Attaching LG": "atom", "STOP": "stop"}[kind]
    site = lab = None
    flat = stop
    if h != "stop":
        loc = step["edit_atom"]
        site = [sorted(x) for x in b].index(sorted(loc)) if h == "bond" else a.index(loc)
        if gold in vocab[h]:
            lab = vocab[h].index(gold)
            flat = (offset if h == "atom" else 0) + site * len(vocab[h]) + lab
        else:
            flat = None
    check(dict(gold_head=h, gold_site=site, gold_label=lab, gold_flat_idx=flat, representable=flat is not None),
          step, "reference layout")
    ph = "stop" if code == stop else "atom" if code >= offset else "bond"
    ps = pl = mapped = None
    if ph != "stop":
        ps, pl = divmod(code - (offset if ph == "atom" else 0), len(vocab[ph]))
        mapped = a[ps] if ph == "atom" else sorted(b[ps])
    if flat is None:
        error = "oov"
    elif h != ph:
        error = "early_stop" if ph == "stop" else "missing_stop" if h == "stop" else h + "_to_" + ph
    elif site != ps:
        error = h + "_site"
    elif lab != pl:
        error = "bond_label" if h == "bond" else "lg_label" if kind == "Attaching LG" else "atom_property_label"
    else:
        error = "correct"
    return dict(gold_head=h, gold_family=kind, gold_site=site, gold_label=lab, gold_flat_idx=flat,
                pred_head=ph, pred_site=ps, pred_label=pl, pred_map=mapped, error=error,
                pred_family="STOP" if ph == "stop" else vocab[ph][pl][0], joint_argmax=code)


def trace_rows(stream, seal, rid, size, keep=True):
    require(seal["n"] == size > 0, "trace length")
    h = hashlib.sha256()
    out = []
    for _ in range(size):
        line = next(stream)
        h.update(line)
        if keep:
            row = json.loads(line)
            check(dict(reaction_id=rid, run_id=VAL.name), row, "trace order")
            out.append(row)
    # Audit stored each reaction's ordered hash over the P1 shard with its IDs.
    require(h.hexdigest() == seal["sha256"], "P1 trace block vs sealed audit")
    return out


def dual_csv(expected, p2, audit):
    """P2 serializes bond map tuples as '(x, y)'. Audit writes JSON '[x,y]'."""
    require(expected.keys() == p2.keys() == audit.keys(), "P2 fields")
    csv_check(expected, audit, "audit step or first error")
    original = {k: tuple(v) if k in ("gold_map", "pred_map") and isinstance(v, list) else v for k, v in expected.items()}
    csv_check(original, p2, "P2 step or first error")


METRICS = ("joint_nll", "site_nll", "site_credit", "fixed_credit", "label_ok")


def validation_case(ref, item, vocab, traces, tables):
    rid = ref["reaction_id"]
    signatures = item["streams"]
    refs = trace_rows(traces["reference"], signatures["reference"], rid, ref["n_edits"])
    o, = trace_rows(traces["outcomes"], signatures["outcomes"], rid, 1)
    trace_rows(traces["beam"], signatures["beam"], rid, signatures["beam"]["n"], keep=False)
    hits = outcome_counts(o, ref)
    check(dict(candidates=signatures["beam"]["n"], returned=o["returned"]), o["search_stats"], "beam counts")
    require(o["truncated"] is bool(o["search_stats"]["unfinished"]), "truncation flag")
    first, saved = None, item["p2"]
    diagnostics = item["diagnostics"]
    require(len(diagnostics) == len(refs), "P2 step coverage")
    for j, (step, diag) in enumerate(zip(refs, diagnostics), 1):
        check(dict(step=j, gold_edit=ref["edits"][j-1], edit_atom=(ref["edits_atom"] + [None])[j-1]), step, "edit alignment")
        derived = actions(step, vocab)
        is_first = first is None and derived["error"] != "correct"
        check(dict(derived, reaction_id=rid, cluster_id=ref["cluster_id"], run_id=VAL.name, step=j,
                   state_key=step["state_key"], first_error=is_first), diag, "step diagnosis")
        p2 = next(tables["step"])
        dual_csv(diag, p2, next(tables["audit_step"]))
        # Preserve P2 point estimates, after checking the independent audit cell.
        for key in METRICS:
            diag[key] = float(p2[key]) if p2[key] else None
        if is_first:
            first = diag
    chosen = dict(first_error=first["error"] if first else "all_correct", first_step=first["step"] if first else None,
                  group="top1" if hits["top1"] else "2-10" if hits["top10"] else "miss",
                  source_row=ref["source_row"], has_bond=any(d["gold_head"] == "bond" for d in diagnostics),
                  alias=any(d["alias"] for d in diagnostics))
    for k in ("pred_site", "pred_map", "pred_label", "gold_family", "pred_family"):
        chosen[k] = first[k] if first else None
    check(chosen, saved, "first error")
    check(project(o, [*TOP, *FLAGS, "reaction_id", "cluster_id", "run_id", "first_correct_rank",
                      "reference_set_match", "returned"]), saved, "P2 vs P1")
    dual_csv(saved, next(tables["first"]), next(tables["audit_first"]))
    for key, marker in (("loss_step", "loss_reason"), ("exact_step", "exact_reason")):
        require((saved[key] is None) == (saved[marker] == "survived") and
                (saved[key] is None or type(saved[key]) is int and 1 <= saved[key] <= 9), "prefix outcome")
    return refs, saved, diagnostics


def p1_totals(rows):
    hits = {k: sum(r[k] for r in rows) for k in TOP}
    counts = {k: sum(bool(r[k]) for r in rows) for k in FLAGS}
    summary = dict(count=len(rows), hits=hits, reactions_with=counts)
    check(summary, read(VAL / "valid_summary.json"), "P1 report")
    failures = Counter()
    for r in rows:
        reasons = [key for key in ("oov", "overlong", "truncated", "invalid", "duplicates") if r[key]]
        if r["failure_reason"]:
            reasons.append(r["failure_reason"])
        if not r["top1"]:
            reasons.append("top1_miss")
        if not r["reference_set_match"]:
            reasons.append("reference_set_mismatch")
        failures.update((r["reaction_id"], reason) for reason in reasons)
    require(failures == Counter((r["reaction_id"], r["reason"]) for r in table(VAL / "failure_index.csv")),
            "failure index")
    summary.update(accuracy_pct={k: 100 * v / len(rows) for k, v in hits.items()},
                   first_rank=Counter(str(r["first_correct_rank"] or "miss") for r in rows),
                   slots={k: sum(r[k] for r in rows) for k in ("returned", "invalid", "duplicates")},
                   reference_mismatch=sum(not r["reference_set_match"] for r in rows),
                   mismatch_with_top10=sum(r["top10"] for r in rows if not r["reference_set_match"]),
                   mismatch_with_alias=sum(r["alias"] for r in rows if not r["reference_set_match"]))
    return summary


def cross_tabs(rows):
    out = defaultdict(dict)
    for r in rows:
        fields = project(r, ["first_error", "loss_reason", "exact_reason"])
        fields.update(by_family=f'{r["first_error"]} / {r["gold_family"]}',
                      family_pair=f'{r["gold_family"]} → {r["pred_family"]}' if r["first_step"] else r["first_error"],
                      loss_change=f'{r["exact_reason"]} → {r["loss_reason"]}')
        for axis, category in fields.items():
            bins = out[axis].setdefault(category, dict.fromkeys(("top1", "2-10", "miss"), 0))
            bins[r["group"]] += 1
    return dict(out)


def atlas_check(cross):
    cells = {}
    for title, axes in cross.items():
        for axis, classes in axes.items():
            totals = [0] * 5
            for kind, bins in classes.items():
                a, b, c = (bins[k] for k in ("top1", "2-10", "miss"))
                record = [a, b, c, b+c, a+b+c]
                cells[title, axis, kind] = record
                totals = [x+y for x, y in zip(totals, record)]
            cells[title, axis, "合计"] = totals
    scope = axis = None
    for line in physical(P2 / "failure_atlas.md").read_text(encoding="utf8").splitlines():
        if line.startswith("## "):
            scope, axis = line[3:].strip(), None
        elif line.startswith("### "):
            axis = line[4:].strip()
        elif axis in cross.get(scope, {}) and line.startswith("|"):
            kind, *values = line.strip("|").split("|")
            if kind not in ("类别", "---"):
                require(cells.pop((scope, axis, kind), None) == list(map(int, values)), "P2 atlas table")
    require(not cells, "incomplete atlas")


def p2_report(rows, diagnostics, beams, sources):
    saved = read(AUD / "results/p2_counts.json")
    coverage, means, cross, panels = {}, {}, {}, {}

    def count(scope, item, n, base):
        coverage[scope, item] = dict(count=n, denominator=base, ratio=n / base if base else None)

    for key, n in (("valid", sources["rows"]), ("add_bond", sources["exclusions"]["add_bond"]), ("eligible", len(rows))):
        count("source", key, n, sources["rows"])
    total_steps = sum(map(len, diagnostics.values()))
    for key, n in (("outcomes", len(rows)), ("reference_rows", total_steps), ("beam_rows", beams)):
        count("trace", key, n, n)
    for name, title in SCOPES.items():
        cohort = [r for r in rows if name == "valid" or r["reference_set_match"]]
        cross[title] = cross_tabs(cohort)
        misses = [r for r in cohort if not r["top1"]]
        joint = [r for r in misses if r["first_error"] == "bond_site"]
        count(title, "bond_site_and_miss", len(joint), len(cohort))
        count(title, "bond_site_among_misses", len(joint), len(misses))
        for key in ("oov", "alias", "invalid", "duplicates", "truncated", "failure_reason", "replayable", "has_bond", *TOP):
            count(title, key, sum(bool(r[key]) for r in cohort), len(cohort))
        changes = sum((r["exact_step"], r["exact_reason"]) != (r["loss_step"], r["loss_reason"]) for r in cohort)
        count(title, "changed_prefix_diagnosis", changes, len(cohort))
        for key in ("first_error", "first_step", "loss_step", "loss_reason", "exact_reason", "reference_set_match"):
            for value, size in Counter(str(r[key]) for r in cohort).items():
                count(title, key + "=" + value, size, len(cohort))
        panels[name] = dict(eligible=len(cohort), top1_misses=len(misses), bond_site_and_miss=len(joint),
                            joint_path=Counter(r["loss_reason"] for r in joint), changed_prefix_diagnosis=changes,
                            first_step=Counter(str(r["first_step"]) for r in cohort),
                            loss_step=Counter(str(r["loss_step"]) for r in cohort),
                            alias=sum(r["alias"] for r in cohort), metrics={})
        if name == "valid":
            bond = [d for r in cohort for d in diagnostics[r["reaction_id"]] if d["gold_head"] == "bond"]
            initial = [next((d for d in diagnostics[r["reaction_id"]] if d["gold_head"] == "bond"), None)
                       for r in misses]
            panels[name].update(nonreference_top1=sum(r["top1"] for r in cohort if r["first_step"] is not None),
                                label_first_miss=sum(r["first_error"].endswith("_label") for r in misses),
                                initial_bond_site_correct_miss=sum(d["pred_head"] == "bond" and
                                    d["gold_site"] == d["pred_site"] for d in initial if d is not None),
                                site_rank_min={str(j): sum(d["rank_min"] == j for d in bond) for j in range(1, 6)})
        subsets = dict(all=cohort, miss=misses, bond=[r for r in cohort if r["has_bond"]],
                       alias=[r for r in cohort if r["alias"]], replayable=[r for r in cohort if r["replayable"]])
        for subset, records in subsets.items():
            scope = title + "/" + subset
            steps = [step for r in records for step in diagnostics[r["reaction_id"]]]
            count(scope, "reactions", len(records), len(cohort))
            count(scope, "scored", sum(d["scored"] for d in steps), len(steps))
            for value, size in Counter(r["first_error"] for r in records).items():
                count(scope, "first=" + value, size, len(records))
            for value, size in Counter(d["reason"] for d in steps if d["reason"]).items():
                count(scope, "reason=" + value, size, len(steps))
            for head in ("all", "bond", "atom", "stop", "Attaching LG", "Change Atom"):
                relevant = [d for d in steps if head in ("all", d["gold_head"], d["gold_family"])]
                for metric in METRICS:
                    vals = [d[metric] for d in relevant if d[metric] is not None]
                    value = dict(steps=len(relevant), denominator=len(vals), mean=math.fsum(vals) / len(vals) if vals else None)
                    means[scope, head, metric] = value
                    if subset == "all":
                        panels[name]["metrics"][head + "/" + metric] = value
    counts = dict(eligible=len(rows), reference_steps=total_steps, beam_events=beams, cross=cross,
                  topk={k[3:]: sum(r[k] for r in rows) for k in TOP})
    require(saved == counts, "audit P2 counts")
    atlas_check(cross)
    for label, expected, keys in (("coverage", coverage, ("scope", "item")), ("metrics", means, ("scope", "head", "metric"))):
        for file in (P2 / (label + ".csv"), AUD / "results" / ("p2_" + label + ".csv")):
            pending = expected.copy()
            for cell_row in table(file):
                csv_check(pending.pop(tuple(cell_row[k] for k in keys)), cell_row, "P2 report cell")
            require(not pending, "missing P2 cells")
    return dict(counts, panels=panels, coverage_cells=len(coverage), metric_cells=len(means))


def combine(flags):
    present = set(flags)
    require(present <= STATES.keys(), "unknown membership label")
    return "1" if "1" in present else "?" if "?" in present else "0"


def classify(pair):
    execute, same = pair["executable"], pair["equivalent"]
    require(all(x is None or type(x) is bool for x in (execute, same)) and
            (same is None or execute is True), "candidate verdict")
    status = "0" if execute is False or same else "1" if execute is True and same is False else "?"
    if not pair["joint_diff"]:
        return "0", "0"
    if pair["same_t2"]:
        return status, "0"
    return "0", status if pair["same_bond"] and pair["same_onehop"] else "0"


def alternatives(step, audit_step, counts, audited, extras):
    gold, maps = step["gold_site"], step["bond_maps"]
    indices = [i for i in range(len(maps)) if i != gold]
    require(0 <= gold < len(maps) and [c["site"] for c in step["candidates"]] == indices and
            [c["site"] for c in audit_step["candidates"]] == indices, "site order")
    for primary, other in zip(step["candidates"], audit_step["candidates"]):
        fields = ("site", "map_pair", "before", "same_bond", "same_onehop", "same_t2", "joint_diff", "strict", "proxy")
        require(all(primary[k] == other[k] for k in fields) and primary["before"] == step["state_key"] and
                primary["map_pair"] == sorted(maps[primary["site"]]), "candidate linkage")
        for c, tally in ((primary, counts), (other, audited)):
            a, b = classify(c)
            require((a, b) == (c["strict"], c["proxy"]), "candidate membership")
            tally["examined"] += 1
            tally["executable"] += c["executable"] is True
            tally["equivalent"] += c["equivalent"] is True
            tally["distinct"] += c["equivalent"] is False
            tally["unresolved"] += c["executable"] is None or (c["executable"] and c["equivalent"] is None)
            tally["A"] += a == "1"
            tally["B"] += b == "1"
            tally["A_pending"] += a == "?"
            tally["B_pending"] += b == "?"
        # Only contrasts already printed by the sealed audit. No newly computed signatures.
        extras["examined"] += 1
        extras["topology_tie_broken"] += other["topology_tied"] and not other["same_t2"]
        if other["same_t2"]:
            extras["same_t2"] += 1
            extras["tied/" + {True: "equivalent", False: "distinct", None: "unknown"}[other["equivalent"]]] += 1
        if other["equivalent"] is False and other["margin_no_endpoints_same"] and other["joint_no_endpoints_diff"]:
            extras["same_margins_changed_joint_without_endpoints"] += 1
    for g in GROUPS[:2]:
        require(step[g] == combine(c[g] for c in step["candidates"]), "candidate to step reduction")


def step_status(step, prior_kind):
    if step["head"] != "bond":
        require(not step["candidates"] and all(step[g] == "0" for g in GROUPS), "nonbond trigger")
        return
    require(step["label"] is not None and step["after_delete"] is (prior_kind == "Delete Bond"),
            "bond eligibility")
    delta = step.get("delta")
    value = "0"
    if step["after_delete"]:
        value = "?" if not delta else str(int(bool(delta["added"] or delta["removed"])))
    require(step["dynamic"] == value, "dynamic trigger")


def overlays(steps, first):
    j = first["first_step"]
    trigger = steps[j-1] if j is not None else None
    fields = {g + "_first": trigger[g] if trigger else "0" for g in GROUPS}
    fields.update(strict_direct="0", proxy_direct="0", predicted_label_matches=None)
    fields.update(project(first, [*TOP, "group", "first_error", "first_step", "loss_reason"]))
    if first["first_error"] == "bond_site":
        require(trigger and trigger["head"] == "bond", "first error not on a bond")
        site = first["pred_site"]
        matches = [c for c in trigger["candidates"] if c["site"] == site]
        require(len(matches) == 1 and matches[0]["map_pair"] == first["pred_map"] and
                site != trigger["gold_site"], "direct competitor map")
        fields.update(strict_direct=matches[0]["strict"], proxy_direct=matches[0]["proxy"],
                      predicted_label_matches=first["pred_label"] == trigger["label"])
        fields.update(project(first, ["pred_site", "pred_map", "pred_label"]))
    return fields


def structure_case(src, ref, original, audit, steps_table, first=None, traces=None):
    """Rebuild group membership from sealed discrete predicates, not molecular graphs."""
    expected = project(ref, KEYS)
    valid = src["split"] == "valid"
    require(valid == (first is not None) and valid == (traces is not None), "split or prediction scope")
    for item in (original, audit):
        check(dict(expected, replayable=True, product_key=src["product_key"]), item["row"], "structural row identity")
        require(len(item["steps"]) == ref["n_edits"], "structural step count")
        if not valid:
            require(not ({"top1", "first_error", "pred_site"} & item["row"].keys()) and "p2" not in item,
                    "unexpected train predictions")
    steps = original["steps"]
    counters = defaultdict(Counter)
    fp_max = None
    prior = None
    for j, (s, a, edit) in enumerate(zip(steps, audit["steps"], ref["edits"]), 1):
        kind = "Terminate" if edit == "Terminate" else edit[0]
        head = "bond" if kind in ("Change Bond", "Delete Bond") else "stop" if kind == "Terminate" else "atom"
        check(dict(step=j, kind=kind, head=head), s, "reference sequence")
        common = project(s, ["step", "kind", "head", "state_key", "atom_maps", "bond_maps", "gold_site",
                             "label", "after_delete", *GROUPS])
        require(s["state_key"] and common == project(a, common), "structural state linkage")
        if valid:
            check(dict(project(s, ["state_key", "atom_maps", "bond_maps", "gold_site"]),
                       gold_label=s["label"], gold_head=head), traces[j-1], "P1 state linkage")
        csv_row = next(steps_table)
        csv_check(dict(project(s, ["step", "kind", "head", "state_key", "gold_site", "label", "after_delete", *GROUPS]),
                       **project(src, ["reaction_id", "cluster_id", "split"]), rule_sha256=RULE,
                       alternatives=len(s["candidates"])), csv_row, "P3 steps CSV")
        step_status(s, prior)
        step_status(a, prior)
        prior = kind
        if head != "bond":
            continue
        require(sorted(s["bond_maps"][s["gold_site"]]) == sorted(ref["edits_atom"][j-1]), "bond map")
        alternatives(s, a, counters["candidates"], counters["audit_candidates"], counters["audit_pairs"])
        counters["bond_steps"].update([g + "/" + s[g] for g in GROUPS])
        counters["bond_steps"].update(total=1, after_delete=int(s["after_delete"]),
                                      after_delete_confirmed_D=int(s["dynamic"] == "1"))
        ch = s["channel_stats"]
        counters["channels"].update(nonempty=ch["channels"], multi=ch["multi"], both_vary=ch["both_vary"])
        if valid:
            fp = a["fp32"]
            gaps = [c["saved_gap"] for c in a["candidates"] if c["same_t2"]]
            check(dict(pairs=len(gaps), equal=gaps.count(0.), max_abs=max(gaps, default=None)), fp, "FP32 pair count")
            csv_check({"fp32_" + k: v for k, v in fp.items()}, csv_row, "saved FP32 comparison")
            counters["fp32"].update(project(fp, ["pairs", "equal", "within_tolerance"]))
            if gaps:
                fp_max = max(fp_max or 0., max(gaps))
    bonds = [s for s in steps if s["head"] == "bond"]
    match = original["row"]["reference_set_match"]
    require(type(match) is bool and (not valid or first["reference_set_match"] is match), "terminal comparison")
    expected.update(replayable=True, reference_set_match=match, observed_steps=len(steps), bond_steps=len(bonds),
                    observed_bond_steps=len(bonds), assessable_bond_steps=len(bonds),
                    first_bond_step=bonds[0]["step"] if bonds else None)
    for g in GROUPS:
        expected[g] = combine(s[g] for s in bonds)
        for suffix, status in (("_steps", "1"), ("_unknown_steps", "?")):
            expected[g + suffix] = [s["step"] for s in bonds if s[g] == status]
    check(expected, original["row"], "P3 group reduction")
    if valid:
        expected.update(overlays(steps, first))
    check(expected, audit["row"], "audit group reduction")
    counters["reference_steps"].update(total=len(steps), observed=len(steps))
    counters["reactions"].update(total=1, has_bond=int(bool(bonds)), assessable_bond=int(bool(bonds)),
                                 replayable=1, oov=int(ref["oov"]), overlong=int(ref["overlong"]),
                                 reference_mismatch=int(not match))
    counters["reactions"].update(g + "/" + expected[g] for g in GROUPS)
    if valid and first["first_error"] == "bond_site" and not first["top1"]:
        side = ("same" if expected["predicted_label_matches"] else "different") + "_predicted_label"
        counters["bond_site_misses"][side] += 1
        counters["bond_site_misses"].update(g + "/" + side + "/" + expected[g + "_direct"] for g in GROUPS[:2])
    return expected, counters, fp_max


def joint(rows):
    pool = [r for r in rows if r["first_error"] == "bond_site" and r["top1"] == 0]
    cells = {"total": len(pool)}
    for g in GROUPS:
        levels = {"any": g, "first": g + "_first"}
        if g != "dynamic":
            levels["direct"] = g + "_direct"
        for label, col in levels.items():
            dist = Counter(r[col] for r in pool)
            require(dist.keys() <= STATES.keys(), "intersection status")
            cells.update({f"{g}/{label}/{s}": dist[s] for s in STATES})
    return cells


def opportunity(rows):
    require(len(rows) == SIZES["valid"] == len({r["reaction_id"] for r in rows}) and
            all(r["split"] == "valid" and type(r["top1"]) is int and r["top1"] in (0, 1)
                and all(r[g] in STATES for g in GROUPS) for r in rows), "full valid only")
    n = len(rows)
    groups = {}
    for g in GROUPS:
        counts = Counter(r[g] for r in rows)
        losses = Counter(r[g] for r in rows if not r["top1"])
        group = groups[g] = {}
        for s, category in STATES.items():
            size, missed = counts[s], losses[s]
            group[category] = dict(reactions=size, frequency_pct=100 * size / n, misses_across_seeds=missed,
                                   conditional_miss_pct=100 * missed / size if size else None)
        group.update(lower_ceiling_pp=100 * losses["1"] / n, upper_ceiling_pp=100 * (losses["1"] + losses["?"]) / n)
    return dict(seeds=[0], reactions_per_seed=n, baseline_miss_pct=100 * sum(not r["top1"] for r in rows) / n,
                groups=groups)


def gate(rows):
    op = opportunity(rows)
    n = len(rows)
    checks, breakdown = {}, {}
    for code, g in (("A", "strict"), ("B", "proxy")):
        counts = op["groups"][g]
        checks[code] = {}
        k = m = 0
        for label, category in (("lower", "confirmed"), ("upper", "unknown")):
            k += counts[category]["reactions"]
            m += counts[category]["misses_across_seeds"]
            checks[code][label] = threshold(k, m, n)
        missed = [r for r in rows if r[g] == "1" and not r["top1"]]
        direct = Counter(r[g + "_direct"] for r in missed if r["first_error"] == "bond_site")
        other = Counter(r["first_error"] for r in missed if r["first_error"] != "bond_site")
        breakdown[code] = dict(confirmed_misses=len(missed), bond_site_direct={s: direct[s] for s in STATES},
                               other_first_error=dict(other),
                               most_common_other=sorted(k for k in other if other[k] == max(other.values())))
    passed = next((k for k in "AB" if checks[k]["lower"]["passed"]), None)
    decision = passed or ("HOLD" if any(checks[k]["upper"]["passed"] for k in "AB") else "STOP")
    return op, dict(decision=decision, checks=checks, miss_breakdown=breakdown, p4_target=passed,
                    dynamic_eligible=False, next_stage_started=False,
                    thresholds=dict(min_confirmed=100, min_misses=30, min_pp=1, n=n,
                                    split="valid", priority=["strict", "proxy"]))


def threshold(k, m, n):
    require(type(k) is type(m) is type(n) is int and 0 <= m <= k <= n and n > 0, "invalid gate counts")
    return dict(reactions=k, misses=m, ceiling_pp=100 * m / n,
                passed=k >= 100 and m >= 30 and 100 * m >= n)


class Panel:
    def __init__(self):
        self.clusters = Counter()
        self.units = defaultdict(Counter)
        self.fp_max = None

    def add(self, row, counts, gap):
        self.clusters[row["cluster_id"]] += 1
        for unit, values in counts.items():
            self.units[unit].update(values)
        if gap is not None:
            self.fp_max = max(gap, self.fp_max or 0.)

    def finish(self, name, prior, audited, pairs):
        primary = read(P3 / f"results/{name}/coverage.json")
        u = self.units
        for unit in ("reactions", "bond_steps"):
            for g in GROUPS:
                for state in STATES:
                    u[unit].setdefault(g + "/" + state, 0)
                require(sum(u[unit][g + "/" + s] for s in STATES) == u[unit]["total"], "three-state accounting")
        u["assessable_bond_steps"] = u["bond_steps"].copy()
        for field in ("same_t2", "tied/distinct", "tied/equivalent", "tied/unknown", "topology_tie_broken",
                      "same_margins_changed_joint_without_endpoints"):
            u["audit_pairs"].setdefault(field, 0)
        for unit, cells in u.items():
            for key, count in cells.items():
                if unit == "audit_pairs":
                    expected = (pairs.get(key, 0),)
                elif unit == "audit_candidates":
                    expected = (audited["counts"]["candidates"].get(key, 0),)
                elif unit == "candidates":
                    expected = (primary["counts"]["candidates"].get(key, 0),)
                else:
                    expected = tuple(doc["counts"].get(unit, {}).get(key, 0) for doc in (primary, audited))
                require(all(count == value for value in expected), "coverage reconciliation")
        for doc in (primary, audited):
            check({"fp32_max_abs": self.fp_max}, doc, "FP32 maximum")
        rx = u["reactions"]
        result = dict(eligible=rx["total"], clusters=len(self.clusters), has_bond=rx["has_bond"],
                      replayable=rx["replayable"], overlong=rx["overlong"],
                      groups={g: {s: rx[g + "/" + s] for s in STATES} for g in GROUPS})
        if name == "train":
            result["model_metrics"] = "not_computed"
        check(result, prior, "P3 summary")
        return dict(result, counts=dict(u), fp32_max_abs=self.fp_max)


def rates(name, table_rows, cells):
    """Compare the stored point estimates and their denominators, excluding any resampling."""
    require(name in ("train", "valid", "valid_matched") and all(
        row["split"] == ("train" if name == "train" else "valid") and
        (name != "train" or not ({"top1", "first_error"} & row.keys())) and
        (name != "valid_matched" or row["reference_set_match"] is True)
        for row in table_rows), "rate panel selection")
    results = {}

    def rate(key, n, d):
        estimate = 100 * n / d if d else None
        term, = cells[key]["terms"]
        require(term["numerator"] == n and term["denominator"] == d, "rate denominator")
        check(estimate, cells[key]["estimate"], "rate point estimate")
        results[key] = dict(numerator=n, denominator=d, pct=estimate)

    for g in GROUPS:
        for s in STATES:
            sub = [r for r in table_rows if r[g] == s]
            prefix = g + "/" + s
            rate(prefix, len(sub), len(table_rows))
            if name != "train":
                rate(prefix + "/hit", sum(r["top1"] for r in sub), len(sub))
                rate(prefix + "/miss", sum(not r["top1"] for r in sub), len(sub))
                rate(prefix + "/first/bond_site", sum(r["first_error"] == "bond_site" for r in sub), len(sub))
    return results


def reconcile(panels, rows):
    analysis = read(P3 / "results/analysis.json")
    review = read(AUD / "results/coverage.json")
    sensitivity = read(AUD / "results/sensitivity.json")
    check(dict(exploratory_only=True, affects_decision=False), sensitivity, "audit sensitivity scope")
    report = {}
    valid = rows["valid"]
    matched = [r for r in valid if r["reference_set_match"]]
    omitted = [r for r in valid if not r["reference_set_match"]]
    left, right = panels["train"].clusters, panels["valid"].clusters
    shared = left.keys() & right.keys()
    cross = dict(shared_clusters=len(shared), shared_train_rows=sum(left[c] for c in shared),
                 shared_valid_rows=sum(right[c] for c in shared))
    excluded = dict(eligible=len(omitted), hits=sum(r["top1"] for r in omitted),
                    first_error=dict(Counter(r["first_error"] for r in omitted)),
                    groups={g: dict(Counter(r[g] for r in omitted)) for g in GROUPS})
    comparisons = dict(cross_split=cross, valid_mismatch=excluded)
    for name, group in [*rows.items(), ("valid_matched", matched)]:
        panel = panels[name].finish(name, analysis["summary"][name], review[name],
                                    sensitivity["panels"][name]["pairs"])
        require(panel["eligible"] == len(group), "panel denominator")
        panel["rates"] = rates(name, group, analysis["intervals"][name])
        if name != "train":
            panel["joint"] = joint(group)
            comparisons[name] = dict(joint=panel["joint"])
        report[name] = panel
    check(comparisons, analysis["summary"], "P3 intersections")
    require(comparisons == read(AUD / "results/joint.json"), "audit intersections")
    op, result = gate(valid)
    for root in (P3, AUD):
        check(op, read(root / "results/opportunity.json"), "opportunity")
    original = read(P3 / "results/gate.json")
    check(result, original, "prior gate")
    check(result, analysis["summary"]["gate"], "analysis gate")
    audit = read(AUD / "results/gate_comparison.json")
    check(dict(changed=False, prior=original, audit=result), audit, "audit gate")
    require(result["decision"] == "STOP", "review unexpected gate")
    return dict(panels=report, cross_split=cross, valid_mismatch=excluded, opportunity=op, gate=result)


def audit_differences(meta, actual):
    """Recount the discrepancy ledger, not individual chemistry calculations or fits."""
    counts, severity = Counter(), Counter()
    for entry in lines(AUD / "results/differences.jsonl.gz"):
        require(entry["severity"] in ("core", "evidence"), "unrecognized discrepancy severity")
        field = entry["scope"] + "/" + entry["field"]
        counts[field] += 1
        severity[entry["severity"]] += 1
        if field == "P3.candidate/equivalent":
            key = tuple(entry["key"])
            require(actual.pop(key, None) == (entry["prior"], entry["audit"]), "equivalence discrepancy")
    require(not actual, "unlogged equivalence discrepancy")
    saved = read(AUD / "results/comparisons.json")
    numbers = read(AUD / "results/numerical.json")
    require(dict(counts) == saved["counts"] and all(severity[k] == saved[k] for k in ("core", "evidence"))
            and saved["numerical"] == numbers["summary"] and
            len(numbers["differences"]) == saved["numerical"]["differences"], "audit discrepancy totals")
    n = len(numbers["differences"])
    verdict = "REVIEW" if severity["core"] or n else "EVIDENCE_DIFF" if severity["evidence"] else "MATCH"
    require(verdict == meta["status"] == "REVIEW", "audit status")
    return dict(status=verdict, counts=dict(counts), core=severity["core"], evidence=severity["evidence"],
                numerical_discrepancies_logged=n, refit_or_resampling_performed=False)


def collect():
    require(_AUTHORIZED_PID == os.getpid(), "server authorization")
    m, a = authenticate()
    sources, flows = source_records()
    require(a["reextracted"] == flows and m["overlap"] == dict(product_rows=flows["valid"]["shared_product"],
            reaction_rows=flows["valid"]["shared_reaction"]), "population reconciliation")
    vocab = read(PRE / "vocab.json")
    require(vocab == read(AUD / "references/labels.json") and len(vocab["atom"]) == 152 and len(vocab["bond"]) == 6,
            "vocabulary")
    panels = {name: Panel() for name in (*SIZES, "valid_matched")}
    rows, firsts, diagnostics, differences = defaultdict(list), [], {}, {}
    beams = 0
    with ExitStack() as stack:
        traces = {name: stack.enter_context(physical(VAL / f"trace/{name}.jsonl").open("rb"))
                  for name in ("reference", "beam", "outcomes")}
        tables = {k: table(path) for k, path in {
            "step": P2 / "step_diagnostics.csv", "first": P2 / "first_error.csv",
            "audit_step": AUD / "results/p2_steps.csv", "audit_first": AUD / "results/p2_first.csv",
            "op": P3 / "results/opportunity.csv"}.items()}
        for split in SIZES:
            steps = table(P3 / f"results/{split}/steps.csv")
            strata = table(P3 / f"results/{split}/strata.csv")
            other = table(AUD / f"results/{split}_strata.csv")
            for src, ref, original, audit in partition_records(split, sources[split], m["identity"], a["identity"]):
                first = frames = None
                if split == "valid":
                    frames, first, diag = validation_case(ref, audit, vocab, traces, tables)
                    beams += audit["streams"]["beam"]["n"]
                    firsts.append(first)
                    diagnostics[ref["reaction_id"]] = diag
                row, units, gap = structure_case(src, ref, original, audit, steps, first, frames)
                for p, q in zip(original["steps"], audit["steps"]):
                    for old, new in zip(p["candidates"], q["candidates"]):
                        if old["equivalent"] is not new["equivalent"]:
                            differences[row["reaction_id"], p["step"], old["site"]] = (old["equivalent"], new["equivalent"])
                csv_check(dict(row, rule_sha256=RULE), next(strata), "P3 strata CSV")
                csv_check(row, next(other), "audit strata CSV")
                panels[split].add(row, units, gap)
                if split == "valid":
                    csv_check(dict(project(row, ["reaction_id", *GROUPS]), seed=0, baseline_hit=row["top1"]),
                              next(tables["op"]), "opportunity membership")
                    if row["reference_set_match"]:
                        panels["valid_matched"].add(row, units, gap)
                rows[split].append(project(row, [*GROUPS, "split", "reaction_id", "reference_set_match"] +
                    (["first_error", "top1", "strict_direct", "proxy_direct", *[g + "_first" for g in GROUPS]]
                     if first else [])))
            exhausted(steps, strata, other)
            require(len(rows[split]) == SIZES[split], "missing partition")
            print("Checked", split, "eligible", len(rows[split]), flush=True)
        exhausted(*traces.values(), *tables.values())
    p1 = p1_totals(firsts)
    p2 = p2_report(firsts, diagnostics, beams, flows["valid"])
    p3 = reconcile(panels, rows)
    audit = audit_differences(a, differences)
    require(m["gate"] == p3["gate"]["decision"] == a["gate"] and
            a["totals"]["p2_steps"] == p2["reference_steps"] and a["totals"]["beam_events"] == beams, "final totals")
    return dict(scope="Graph2Edits Bpub P7 sealed counts only", sources=flows, p1=p1, p2=p2, p3=p3,
                audit=audit, not_recomputed=["chemical judgments", "molecule canonicalization", "logits",
                "beam replay", "intervals", "fitted associations", "runtime benchmarks"])


def utc():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def deadline(*_):
    raise Refused("time limit")


def validate_environment(mode, host, cwd, script, prefix, flags, cpus, env, now):
    require(host == ("linux", "lhu-supgpu02") and prefix == "/home/chenrq/miniforge3/envs/gnn270",
            "server and Python prefix")
    require(cwd == WORK and script == WORK / "recount.py" and all(flags) and len(cpus) == 1, "execution boundary")
    require(mode in ("run", "verify") and env.get("P7_SCOPE") == "SEALED_RECOUNT_NO_COST"
            and env.get("P7_JOBS_CHECKED") == "yes", "authorization and prior jobs")
    until = env.get("P7_DEADLINE_EPOCH", "")
    require(re.fullmatch(r"[1-9][0-9]{0,10}", until) and int(until) > now, "absolute deadline")
    return int(until)


def save(file, text):
    require(file.resolve() == file and not file.exists() and not file.is_symlink(), "indirect or existing output")
    with file.open("x", encoding="utf8") as stream:
        stream.write(text)
        stream.flush()
        os.fsync(stream.fileno())


def output_status(folder, code):
    require(folder.resolve(strict=True) == folder and {p.name for p in folder.iterdir()} ==
            {"summary.json", "receipt.json", "SHA256SUMS", "COMPLETE"}, "output inventory")
    pin = sha(folder / "SHA256SUMS")
    sealed(folder, ("summary.json", "receipt.json"), pin, "")
    receipt = read(folder / "receipt.json")
    check(dict(code=code, anchors=ANCHORS, status="RECOUNTED", stage="P7", mode="run",
               test_access=False, model_forward=False, host="lhu-supgpu02"), receipt, "receipt")
    summary = read(folder / "summary.json")
    check(dict(p1=dict(count=SIZES["valid"]), p2=dict(eligible=SIZES["valid"]),
               p3=dict(gate=dict(decision="STOP"), panels={k: dict(eligible=n) for k, n in SIZES.items()}),
               audit=dict(status="REVIEW")), summary, "recorded statuses")
    return pin


def revalidate(code, until):
    """Re-read all sealed archive hashes and lineage before committing any result."""
    require(time.time() < until, "time limit")
    authenticate()
    index(WORK / "CODE.sha256", {k: WORK / k for k in P7_FILES}, code)
    require(time.time() < until, "time limit")


def publish(folder, summary, receipt):
    save(folder / "summary.json", encode(summary) + "\n")
    save(folder / "receipt.json", encode(receipt) + "\n")
    save(folder / "SHA256SUMS", "".join(f"{sha(folder / f)}  {f}\n" for f in ("receipt.json", "summary.json")))
    marker = sha(folder / "SHA256SUMS") + "  SHA256SUMS\n"
    require(time.time() < receipt["deadline_epoch"], "time limit")
    save(folder / "COMPLETE", marker)


def main():
    global _AUTHORIZED_PID
    require(sys.platform == "linux" and socket.gethostname() == "lhu-supgpu02", "authorized server only")
    require(len(sys.argv) == 2, "use run or verify")
    mode = sys.argv[1]
    cpus = sorted(os.sched_getaffinity(0))
    flags = (sys.flags.isolated, sys.flags.no_site, sys.dont_write_bytecode)
    until = validate_environment(mode, (sys.platform, socket.gethostname()), Path.cwd(),
                                 Path(__file__).resolve(strict=True), sys.prefix, flags, cpus, os.environ, time.time())
    require(WORK.resolve(strict=True) == WORK and Path(__file__).absolute() == WORK / "recount.py", "entry location")
    signal.signal(signal.SIGALRM, deadline)
    signal.setitimer(signal.ITIMER_REAL, max(.001, until - time.time()))
    os.umask(0o077)
    output = WORK / "output"
    with ExitStack() as stack:
        # Linux directory lock also makes verify read-only. mkdir is a second, lasting duplicate guard.
        fd = os.open(WORK, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
        stack.callback(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        _AUTHORIZED_PID = os.getpid()
        stack.callback(globals().__setitem__, "_AUTHORIZED_PID", None)
        code = sha(WORK / "CODE.sha256")
        index(WORK / "CODE.sha256", {k: WORK / k for k in P7_FILES}, code)
        if mode == "run":
            require(not output.exists() and not output.is_symlink(), "prior output or interrupted run")
            output.mkdir(mode=0o700)
            started = time.monotonic()
            info = dict(stage="P7", mode=mode, code=code, anchors=ANCHORS, host=socket.gethostname(),
                        pid=os.getpid(), started=utc(), deadline_epoch=until, cpu=cpus, python=sys.version.split()[0],
                        command=[sys.executable, "-I", "-B", "-S", "recount.py", mode],
                        runs=[PRE.name, PAR.name, VAL.name, P2.name, P3.name, AUD.name],
                        test_access=False, model_forward=False, archive_rule=RULE, audit_lock=AUD_LOCK)
            print("P7 run", info["started"], "pid", info["pid"], flush=True)
            try:
                summary = collect()
                revalidate(code, until)
                info.update(status="RECOUNTED", ended=utc(), elapsed_seconds=time.monotonic()-started,
                            peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
                publish(output, summary, info)
            except BaseException as error:
                if not (output / "COMPLETE").exists():
                    save(output / "failure.json", encode(dict(info, status="INCOMPLETE", ended=utc(),
                         error=type(error).__name__)) + "\n")
                raise
        pin = output_status(output, code)
        print("P7", "RECOUNTED" if mode == "run" else "OUTPUT_VERIFIED", "index_sha256", pin)


if __name__ == "__main__":
    try:
        main()
    except BaseException as exc:
        print("P7 INCOMPLETE", str(exc) if isinstance(exc, Refused) else type(exc).__name__, file=sys.stderr)
        sys.exit(2)

