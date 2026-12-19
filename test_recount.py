"""Tiny fictional records only. Never invoke the server entry or read an archive."""
from copy import deepcopy
import gzip
import importlib.util
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("recount", HERE / "recount.py")
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)


def fake_case():
    rid, cid = "toy:R", r.digest("toy:product")
    keys = dict(reaction_id=rid, cluster_id=cid)
    edit = ["Delete Bond", "toy"]
    ref = dict(keys, split="valid", source_row=1, n_edits=2, oov=False, overlong=False,
               edits=[edit, "Terminate"], edits_atom=[[10, 20]])
    src = dict(ref, product_key="toy:product", reference_sha256=r.digest(r.encode(ref)))
    vocab = dict(bond=[edit], atom=[["Change Atom", "toy"]])
    pair = dict(site=1, before="s1", map_pair=[20, 30], same_bond=True, same_onehop=True, same_t2=False,
                joint_diff=True, equivalent=False, executable=True, strict="0", proxy="1")
    s1 = dict(step=1, kind="Delete Bond", head="bond", state_key="s1", atom_maps=[10, 20, 30],
              bond_maps=[[10, 20], [30, 20]], gold_site=0, label=0, after_delete=False,
              strict="0", proxy="1", dynamic="0", candidates=[pair], channel_stats=dict(channels=2, multi=1, both_vary=1))
    s2 = dict(step=2, kind="Terminate", head="stop", state_key="s2", atom_maps=[10, 20, 30],
              bond_maps=[[30, 20]], gold_site=None, label=None, after_delete=True,
              strict="0", proxy="0", dynamic="0", candidates=[])
    row = dict(r.project(src, r.KEYS), product_key=src["product_key"], replayable=True, reference_set_match=True,
               observed_steps=2, bond_steps=1, observed_bond_steps=1, assessable_bond_steps=1, first_bond_step=1,
               strict="0", proxy="1", dynamic="0", strict_steps=[], proxy_steps=[1], dynamic_steps=[],
               strict_unknown_steps=[], proxy_unknown_steps=[], dynamic_unknown_steps=[])
    original = dict(row=row, steps=[s1, s2])
    audit = deepcopy(original)
    audit["steps"][0]["candidates"][0].update(topology_tied=True, margin_no_endpoints_same=False,
                                             joint_no_endpoints_diff=True)
    audit["steps"][0].update(fp32=dict(pairs=0, equal=0, within_tolerance=0, max_abs=None))
    steps, traces, diags = [], [], []
    for j, s in enumerate((s1, s2)):
        csv = dict(s, **keys, rule_sha256=r.RULE, split="valid", alternatives=1-j)
        if not j:
            csv.update(fp32_pairs=0, fp32_equal=0, fp32_within_tolerance=0, fp32_max_abs=None)
        steps.append({k: r.cell(v) for k, v in csv.items()})
        traces.append(dict(r.project(s, ["step", "state_key", "atom_maps", "bond_maps", "gold_site"]),
                           reaction_id=rid, run_id=r.VAL.name, gold_head=s["head"], gold_label=s["label"],
                           gold_edit=ref["edits"][j], edit_atom=None if j else [10, 20], representable=True,
                           scored=True, joint_argmax=4 if j else 1, width=5 if j else 6, gold_flat_idx=4 if j else 0))
        family = "STOP" if j else "Delete Bond"
        diags.append(dict(keys, run_id=r.VAL.name, state_key=s["state_key"], step=j+1,
                          first_error=not j, error="correct" if j else "bond_site", scored=True, alias=False, reason=None,
                          gold_head=s["head"], gold_site=s["gold_site"], gold_label=s["label"], gold_family=family,
                          gold_flat_idx=4 if j else 0, pred_head=s["head"], pred_site=None if j else 1,
                          pred_label=s["label"], pred_family=family, pred_map=None if j else [20, 30],
                          joint_argmax=4 if j else 1, joint_nll=.25, label_ok=None if j else 1,
                          site_nll=None if j else .25, site_credit=None if j else 0., fixed_credit=None if j else 0.))
    paths = [dict(final_smi=s) for s in ("toy:X.toy:Y", "toy:Y.toy:X", "final_smi_unmapped", "toy:Z")]
    o = dict(keys, run_id=r.VAL.name, model="Bpub", seed=None, done=True, oov=False, overlong=False, truncated=False,
             replayable=True, replay_failure=None, reference_set_match=True, failure_reason=None, paths=paths,
             first_correct_rank=4, invalid=1, duplicates=1, returned=4, duplicate_rate=.25, top1=0, top3=0, top5=1, top10=1,
             search_stats=dict(candidates=10, returned=4, unfinished=0))
    first = dict(r.project(o, [*r.TOP, *r.FLAGS, "reaction_id", "cluster_id", "run_id", "first_correct_rank",
                              "reference_set_match", "returned"]), first_error="bond_site", first_step=1,
                 loss_step=1, loss_reason="global_prune", exact_step=1, exact_reason="global_prune", group="2-10",
                 source_row=1, has_bond=True, alias=False, pred_site=1, pred_map=[20, 30], pred_label=0,
                 gold_family="Delete Bond", pred_family="Delete Bond")
    audit["row"].update(first, strict_first="0", proxy_first="1", dynamic_first="0",
                        strict_direct="0", proxy_direct="1", predicted_label_matches=True)
    audit.update(p2=first, diagnostics=diags, streams={})
    streams = {}
    events = [dict(reaction_id=rid, path_id=i) for i in range(10)]
    for name, rows in (("reference", traces), ("outcomes", [o]), ("beam", events)):
        text = "".join(r.encode(x) + "\n" for x in rows)
        streams[name] = io.BytesIO(text.encode())
        audit["streams"][name] = dict(n=len(rows), sha256=r.digest(text))
    tables = {}
    for name, rows in (("step", diags), ("first", [first])):
        cells = [{k: r.cell(v) for k, v in x.items()} for x in rows]
        tables["audit_" + name] = iter(deepcopy(cells))
        cells[0]["pred_map"] = "(20, 30)"
        tables[name] = iter(cells)
    return src, ref, vocab, original, audit, streams, tables, steps, o


class Checks(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=HERE)
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)

    def test_sealed_index_and_marker(self):
        target = self.work / "results"
        target.mkdir()
        data = target / "counts.json"
        r.save(data, "{}\n")
        sums = target / "SHA256SUMS"
        r.save(sums, r.sha(data) + "  results/counts.json\n")
        seal = r.sha(sums)
        r.save(target / "COMPLETE", seal + "  results/SHA256SUMS\n")
        r.sealed(self.work, ["results/counts.json"], seal)
        with self.assertRaises(r.Refused):
            r.sealed(self.work, ["results/counts.json"], "0"*64)
        with self.assertRaises(r.Refused):
            r.sealed(self.work, ["results/other.json"], seal)
        data.write_text("changed")
        with self.assertRaises(r.Refused):
            r.sealed(self.work, ["results/counts.json"], seal)

    def test_duplicate_or_indirect(self):
        target = self.work / "toy"
        r.save(target, "abc")
        idx = self.work / "index"
        r.save(idx, (r.sha(target) + "  toy\n") * 2)
        with self.assertRaises(r.Refused):
            r.index(idx, {"toy": target})
        alias = self.work / "alias"
        alias.symlink_to(target)
        with self.assertRaises(r.Refused):
            r.sha(alias)
        with self.assertRaises(r.Refused):
            r.save(target, "second")

    def test_fixture(self):
        src, ref, vocab, old, audit, traces, tables, steps, _ = fake_case()
        pre, p3, au = (self.work / name for name in ("pre", "p3", "review"))
        pre.mkdir()
        (au / "references").mkdir(parents=True)
        entry = dict(reference=ref, product_key=src["product_key"])
        r.save(pre / "valid.jsonl", r.encode(ref) + "\n")
        r.save(au / "references/valid.jsonl", r.encode(entry) + "\n")
        key = dict(run="p", split="valid", index=0, length=1, records=r.digest(r.encode([ref])))
        job = dict(job="a", split="valid", index=0, rows=1, source_sha256=r.digest(r.encode([entry])))
        for root, file, member, item, header in (
                (p3 / "chunks", "cases.jsonl.gz", "receipt.json", old, dict(key=key, rows=1)),
                (au / "segments", "audit.jsonl.gz", "index.json", audit, dict(identity=job, count=1))):
            folder = root / "valid/000000"
            folder.mkdir(parents=True)
            with gzip.open(folder / file, "xt") as stream:
                stream.write(r.encode(item) + "\n")
            r.save(folder / member, r.encode(dict(header, sha256=r.sha(folder / file))))
        with patch.multiple(r, PRE=pre, P3=p3, AUD=au):
            (_, _, primary, other), = r.partition_records("valid", [src], "p", "a")
            with self.assertRaises(r.Refused):
                list(r.partition_records("valid", [src], "wrong", "a"))
        frames, first, _ = r.validation_case(ref, other, vocab, traces, tables)
        row, counts, gap = r.structure_case(src, ref, primary, other, iter(steps), first, frames)
        self.assertEqual((counts["candidates"]["B"], row["proxy"], gap), (1, "1", None))
        self.assertEqual(r.joint([row])["proxy/direct/1"], 1)
        self.assertEqual(r.cross_tabs([first])["loss_reason"]["global_prune"]["2-10"], 1)
        with self.assertRaises(r.Refused):
            r.overlays(primary["steps"], dict(first, pred_map=[10, 30]))

    def test_trace_identity(self):
        _, ref, vocab, _, audit, traces, tables, _, _ = fake_case()
        with self.assertRaises(r.Refused):
            r.validation_case(dict(ref, reaction_id="different"), audit, vocab, traces, tables)
        with self.assertRaises(r.Refused):
            r.exhausted(iter([1]))

    def test_source_ledger(self):
        pre, val = self.work / "source", self.work / "valid"
        pre.mkdir()
        val.mkdir()
        prefix = "uspto_50k@" + r.COMMIT
        common = dict(source_row=1, n_edits=1, include_official=True, reason=None, oov=False,
                      overlong=False, reaction_key=r.digest("rxn"), product_key="toy:product",
                      cluster_id=r.digest("toy:product"), reference_sha256=None)
        rows = [dict(common, split=s, reaction_id=prefix + ":" + s + ":1") for s in ("train", "valid")]
        rows.append(dict(split="valid", source_row=2, reaction_id=prefix + ":valid:2",
                         include_official=False, reason="add_bond"))
        r.save(pre / "eligibility.jsonl", "".join(r.encode(v) + "\n" for v in rows))
        r.save(pre / "data_flow.csv", "split,source_rows,official_eligible,oov,overlong,product_atoms,add_bond\n"
               "train,1,1,0,0,0,0\nvalid,2,1,0,0,0,1\n")
        r.save(val / "manifest.json", r.encode({"identity": {"panel_ids": [rows[1]["reaction_id"]]}}))
        with patch.multiple(r, PRE=pre, VAL=val, RAW={"train": 1, "valid": 2}, SIZES={"train": 1, "valid": 1}):
            _, flow = r.source_records()
            self.assertEqual(flow["valid"]["shared_product"], 1)
            self.assertEqual(flow["valid"]["exclusions"], {"add_bond": 1})
            rows[1]["cluster_id"] = r.digest("wrong")
            (pre / "eligibility.jsonl").write_text("".join(r.encode(v) + "\n" for v in rows))
            with self.assertRaises(r.Refused):
                r.source_records()

    def test_differences(self):
        out = self.work / "results"
        out.mkdir()
        loc = ("fiction", 1, 1)
        discrepancy = dict(scope="P3.candidate", field="equivalent", severity="core", key=loc, prior=False, audit=None)
        with gzip.open(out / "differences.jsonl.gz", "xt") as stream:
            stream.write(r.encode(discrepancy) + "\n")
        numeric = dict(differences=0)
        r.save(out / "comparisons.json", r.encode(dict(core=1, evidence=0, numerical=numeric,
               counts={"P3.candidate/equivalent": 1})))
        r.save(out / "numerical.json", r.encode(dict(summary=numeric, differences=[])))
        with patch.object(r, "AUD", self.work):
            report = r.audit_differences(dict(status="REVIEW"), {loc: (False, None)})
            self.assertEqual(report["core"], 1)
            self.assertNotIn("fiction", r.encode(report))
            with self.assertRaises(r.Refused):
                r.audit_differences(dict(status="REVIEW"), {loc: (None, False)})

    def test_ranks(self):
        _, ref, *_, o = fake_case()
        self.assertEqual(r.outcome_counts(o, ref)["top3"], 0)
        for change in (dict(done=False), dict(cluster_id="wrong"), dict(first_correct_rank=3), dict(top5=0),
                       dict(duplicates=0), dict(first_correct_rank=True), dict(first_correct_rank=5)):
            with self.assertRaises(r.Refused):
                r.outcome_counts(dict(o, **change), ref)
        empty = dict(o, paths=[], returned=0, duplicates=0, duplicate_rate=0., invalid=0, first_correct_rank=None,
                     failure_reason="no_finished_path", top5=0, top10=0)
        self.assertEqual(r.outcome_counts(empty, ref), dict.fromkeys(r.TOP, 0))

    def test_three_states(self):
        pair = fake_case()[3]["steps"][0]["candidates"][0]
        self.assertEqual(r.classify(dict(pair, same_t2=True, equivalent=None)), ("?", "0"))
        self.assertEqual(r.classify(dict(pair, same_t2=True, joint_diff=False, equivalent=None)), ("0", "0"))
        self.assertEqual(r.classify(dict(pair, equivalent=True)), ("0", "0"))
        self.assertEqual([r.combine(seq) for seq in ("", "0?", "?1")], ["0", "?", "1"])
        with self.assertRaises(r.Refused):
            r.combine(["unknown"])

    def test_dynamic(self):
        s = dict(head="bond", label=0, after_delete=True, delta=dict(added=[], removed=["k"]), dynamic="1")
        r.step_status(s, "Delete Bond")
        with self.assertRaises(r.Refused):
            r.step_status(dict(s, dynamic="0"), "Delete Bond")

    def test_opportunity(self):
        row = dict(split="valid", reaction_id="A", top1=0, first_error="bond_site",
                   strict="0", proxy="1", dynamic="1", proxy_direct="?")
        rows = [row, dict(row, reaction_id="B", proxy="?"), dict(row, reaction_id="C", top1=1, proxy="0")]
        with patch.object(r, "SIZES", {"valid": 3}):
            op, decision = r.gate(rows)
            self.assertEqual(decision["decision"], "STOP")
            self.assertEqual(decision["checks"]["B"]["upper"]["misses"], 2)
            self.assertIsNone(op["groups"]["strict"]["confirmed"]["conditional_miss_pct"])
            self.assertAlmostEqual(op["groups"]["proxy"]["lower_ceiling_pp"], 100/3)
            for wrong in (rows[:-1], [row]*3, [*rows[:2], dict(rows[2], split="train")]):
                with self.assertRaises(r.Refused):
                    r.gate(wrong)
        self.assertFalse(r.threshold(100, 31, 3101)["passed"])
        self.assertTrue(r.threshold(100, 31, 3100)["passed"])
        self.assertFalse(r.threshold(99, 31, 3100)["passed"])
        self.assertFalse(r.threshold(100, 29, 1000)["passed"])

    def test_float_policy(self):
        r.csv_check({"m": .1}, {"m": ".10000000001"}, "toy")
        for value in ("", "NaN", ".11"):
            with self.assertRaises((r.Refused, ValueError)):
                r.csv_check({"m": .1}, {"m": value}, "toy")

    def test_output_and_review(self):
        with patch.object(r, "SIZES", dict(valid=1, train=1)):
            summary = dict(p1=dict(count=1), p2=dict(eligible=1), p3=dict(gate=dict(decision="STOP"),
                           panels=dict(train=dict(eligible=1), valid=dict(eligible=1))), audit=dict(status="REVIEW"))
            receipt = dict(code="toy", anchors=r.ANCHORS, status="RECOUNTED", stage="P7", mode="run", deadline_epoch=9999999999,
                           test_access=False, model_forward=False, host="lhu-supgpu02")
            r.publish(self.work, summary, receipt)
            self.assertEqual(r.output_status(self.work, "toy"), r.sha(self.work / "SHA256SUMS"))
            with self.assertRaises(r.Refused):
                r.output_status(self.work, "wrong")
            with self.assertRaises(r.Refused):
                r.publish(self.work, summary, receipt)

    def test_prepublication_drift(self):
        for name in r.P7_FILES:
            r.save(self.work / name, "toy")
        code = self.work / "CODE.sha256"
        r.save(code, "".join(r.sha(self.work / name) + "  " + name + "\n" for name in r.P7_FILES))
        pin = r.sha(code)
        with patch.object(r, "WORK", self.work), patch.object(r, "authenticate", return_value=None) as mock:
            r.revalidate(pin, 9999999999)
            mock.assert_called_once_with()
            (self.work / "README.md").write_text("drift")
            with self.assertRaises(r.Refused):
                r.revalidate(pin, 9999999999)
            mock.side_effect = r.Refused("source drift")
            with self.assertRaisesRegex(r.Refused, "source drift"):
                r.revalidate(pin, 9999999999)
        with self.assertRaisesRegex(r.Refused, "time limit"):
            r.publish(self.work, {}, {"deadline_epoch": 0})
        self.assertFalse((self.work / "COMPLETE").exists())

    def test_panels_and_empty_rates(self):
        row = dict(split="train", cluster_id="toy", strict="0", proxy="0", dynamic="0")
        labels = {"strict/0": 1, "proxy/0": 1, "dynamic/0": 1}
        rx = dict(labels, total=1, has_bond=1, replayable=1, overlong=0)
        steps = dict(labels, total=1)
        primary = dict(reactions=rx, bond_steps=steps, assessable_bond_steps=steps,
                       candidates=dict(examined=1, distinct=1))
        audit = dict(primary, candidates=dict(examined=1, unresolved=1))
        panel = r.Panel()
        panel.add(row, dict(primary, audit_candidates=audit["candidates"], audit_pairs=dict(examined=1)), None)
        doc = self.work / "results/train"
        doc.mkdir(parents=True)
        r.save(doc / "coverage.json", r.encode(dict(counts=primary, fp32_max_abs=None)))
        short = dict(eligible=1, clusters=1, has_bond=1, replayable=1, overlong=0, model_metrics="not_computed",
                     groups={key: {"0": 1, "1": 0, "?": 0} for key in r.GROUPS})
        with patch.object(r, "P3", self.work):
            out = panel.finish("train", short, dict(counts=audit, fp32_max_abs=None), {"examined": 1})
            self.assertEqual(out["counts"]["candidates"]["distinct"], 1)
            self.assertEqual(out["counts"]["audit_candidates"]["unresolved"], 1)
            self.assertEqual(out["model_metrics"], "not_computed")
            with self.assertRaises(r.Refused):
                panel.finish("train", short, dict(counts=primary, fp32_max_abs=None), {"examined": 1})
        cells = {}
        for key in r.GROUPS:
            for status in r.STATES:
                n = int(status == "0")
                prefix = key + "/" + status
                cells[prefix] = dict(estimate=100. * n, terms=[dict(numerator=n, denominator=1)])
                for suffix in ("/hit", "/miss", "/first/bond_site"):
                    count = n if suffix == "/hit" else 0
                    cells[prefix + suffix] = dict(estimate=100. * count if n else None,
                                                  terms=[dict(numerator=count, denominator=n)])
        self.assertEqual(len(r.rates("train", [row], cells)), 9)
        with self.assertRaises(r.Refused):
            r.rates("train", [dict(row, top1=1)], cells)
        result = r.rates("valid", [dict(row, split="valid", top1=1, first_error="all_correct")], cells)
        self.assertIsNone(result["strict/1/hit"]["pct"])
        self.assertEqual(result["strict/1/hit"]["denominator"], 0)

    def test_environment(self):
        env = dict(P7_SCOPE="SEALED_RECOUNT_NO_COST", P7_JOBS_CHECKED="yes", P7_DEADLINE_EPOCH="123")
        args = dict(mode="verify", host=("linux", "lhu-supgpu02"), cwd=r.WORK, script=r.WORK / "recount.py",
                    prefix="/home/chenrq/miniforge3/envs/gnn270", flags=(1, 1, 1), cpus=[42], env=env, now=10)
        self.assertEqual(r.validate_environment(**args), 123)
        for change in (dict(mode="train"), dict(cpus=[1, 2]), dict(host=("darwin", "toy")), dict(env={}),
                       dict(cwd=self.work), dict(now=123), dict(env=dict(env, P7_JOBS_CHECKED="no"))):
            with self.assertRaises(r.Refused):
                r.validate_environment(**dict(args, **change))


if __name__ == "__main__":
    unittest.main()

