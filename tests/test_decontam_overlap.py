"""Synthetic regression cases for issue #43. No models or network needed."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import decontam as dc  # noqa: E402


LONG = " ".join(f"word{i}" for i in range(13))
SHORT = "one two three four"


def dataset(role, *rows, **kwargs):
    return dc.DataSet(
        id=role, role=role, path=None,
        rows=[{"text": r} if isinstance(r, str) else r for r in rows], **kwargs,
    )


def compare(train, heldout, embedder=None):
    return dc.run_decontam(
        [dataset("train", train)], [dataset("heldout", heldout)],
        embedder=embedder or dc.discover_embedder(mode="off"),
    )


def test_fences_keep_prose_and_chat_in_order_for_both_methods():
    seen = []

    def embed(texts):
        seen.extend(texts)
        return [[0.0] for _ in texts]

    row = {"messages": [
        {"role": "system", "content": "system context"},
        {"role": "user", "content": f"before\n```lean\nimport Mathlib\nalpha\n```\n{LONG}"},
        {"role": "assistant", "content": "```python\nbeta\n```\nafter"},
    ]}
    v = compare(row, LONG, dc.CallableEmbedder(embed))
    assert v["totals"]["hits_13gram_content"] == 1
    assert v["totals"]["hits_embedding"] == 0
    assert dc.ws_norm(seen[0]) == f"before alpha {LONG} beta after"
    assert "```lean" in dc.extract_ngram_text(row, strip=False)


@pytest.mark.parametrize("key", ["answer", "output", "solution", "target"])
@pytest.mark.parametrize("metadata", [True, False])
def test_response_fields_are_scanned_even_with_prompt(key, metadata):
    response = {key: LONG}
    row = {"prompt": "unrelated prompt", **({"metadata": response} if metadata else response)}
    assert compare(row, LONG)["totals"]["hits_13gram_content"] == 1


@pytest.mark.parametrize("keyword", ["import", "open", "namespace", "section", "end", "prelude"])
def test_probes_starting_with_header_keywords_survive(keyword):
    probe = f"{keyword} the next example and explain the reasoning behind each of these steps"
    assert compare(probe, probe)["totals"]["hits_13gram_content"] == 1


def test_real_headers_still_strip_without_consuming_adjacent_lines():
    headers = (
        "prelude\r\n  import Mathlib.Data.Nat.Basic\r\nopen Nat Int\n"
        "open scoped BigOperators\nnamespace Demo\nsection\nend\nend Demo"
    )
    assert dc.ws_norm(dc.strip_boilerplate(f"before\n{headers}\nafter")) == "before after"
    assert compare(headers, headers)["verdict"] == "PASS"


def test_generic_guid_and_excluded_messages_do_not_become_content_or_canaries():
    row = {"guid": "ordinary-marker", "metadata": {"guid": "other-marker", "internal": LONG},
           "messages": [{"role": role, "content": LONG} for role in ("system", "developer")]}
    v = compare(f"ordinary-marker other-marker {LONG}", row)
    assert not dc.extract_ngram_text(row).strip()
    assert v["verdict"] == "PASS"
    assert v["methods"]["canary"]["status"] == "SKIPPED"


@pytest.mark.parametrize("heldout", [{"canary_guid": "a.b"}, {"metadata": {"canary": "a.b"}}])
def test_explicit_canaries_are_literal_raw_markers_with_boundaries(heldout):
    v = compare("xa.b a.b2 a.b-more axb", heldout)
    assert v["verdict"] == "PASS"
    assert v["methods"]["canary"]["n_canaries_checked"] == 1
    system = {"messages": [{"role": "system", "content": "(a.b)"}]}
    v = compare(system, heldout)
    assert v["verdict"] == "FAIL"
    assert v["totals"]["hits_canary"] == 1


def test_set_canary_still_scans_raw_train_text():
    v = dc.run_decontam(
        [dataset("train", "mark")], [dataset("eval_only", "distinct", canary_guid="mark")],
        embedder=dc.discover_embedder(mode="off"),
    )
    assert v["totals"]["hits_canary"] == 1


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("short,longer", [
    (SHORT, f"prefix ONE  two\nthree FOUR {LONG}"),
    (SHORT, f"{SHORT} suffix"),
    ("café two three four", "prefix cafe\u0301 two three four"),
    (" ".join(LONG.split()[1:]), LONG),
])
def test_whole_short_row_containment_in_both_directions(short, longer, reverse):
    v = compare(longer, short) if reverse else compare(short, longer)
    assert v["verdict"] == "FAIL"
    assert v["n"] == 13
    assert v["totals"]["hits_short_exact"] == 1
    assert v["totals"]["hits_13gram_content"] == 0
    assert v["per_heldout"][0]["content_vs_boilerplate"]["content_rows"] == 1
    assert "contiguous" in v["methods"]["ngram"]["short_row_policy"]
    assert "UNKNOWN" in v["methods"]["ngram"]["short_row_policy"]
    assert v["rotation_verdict"] == "CONTAMINATED"
    summary = dc.build_rotation_summary(v, "0" * 64, None)
    assert summary["sets"][0]["decontam_verdict"] == "CONTAMINATED"


@pytest.mark.parametrize("left,right", [
    ("", ""),
    ("one two three", SHORT),
    (SHORT, "one two extra three four"),
    (SHORT, "someone two three four"),
    (SHORT, "one two three fourteen"),
    (f"left {SHORT}", f"right {SHORT}"),
    (f"{LONG} train", f"{LONG.upper()} heldout"),
])
def test_partial_or_noncontiguous_overlap_does_not_lower_n(left, right):
    v = compare(left, right)
    assert v["verdict"] == "PASS"
    assert v["totals"]["hits_short_exact"] == 0


def test_whole_row_equality_below_four_still_fails():
    assert compare("one", "ONE")["totals"]["hits_short_exact"] == 1


def test_repeated_matches_count_each_train_row_once_per_pair():
    repeated = f"{SHORT} {SHORT}"
    v = dc.run_decontam(
        [dataset("train", SHORT, repeated, repeated)],
        [dataset("heldout", SHORT, SHORT, repeated)],
        embedder=dc.discover_embedder(mode="off"),
    )
    assert v["totals"]["hits_short_exact"] == 3
    assert v["per_heldout"][0]["content_vs_boilerplate"]["content_rows"] == 3


def test_totals_count_each_set_once_and_keep_pair_sizes():
    v = dc.run_decontam(
        [dataset("train", "a", LONG), dataset("train", "b", "c")],
        [dataset("heldout", "d", "e", "f"), dataset("eval_only", "g")],
        embedder=dc.discover_embedder(mode="off"),
    )
    assert v["verdict"] == "PASS"
    assert v["totals"]["n_short_train_rows"] == 3
    assert v["totals"]["n_short_heldout_rows"] == 4
    sizes = [(p["n_short_train_rows"], p["n_short_heldout_rows"]) for p in v["per_heldout"]]
    assert sizes == [(1, 3), (2, 3), (1, 1), (2, 1)]


def test_lowercase_directives_strip_without_swallowing_open_prose():
    headers = (
        "import mylib.basic\nnamespace lowercase\nsection basics\n"
        "open lowercase\nopen scoped mylib.ops\nend basics\nend lowercase"
    )
    assert compare(headers, headers)["verdict"] == "PASS"
    assert dc.ws_norm(dc.strip_boilerplate(headers + "\nopen the next example")) == "open the next example"


@pytest.mark.parametrize("key", ["answer", "output", "solution", "target"])
@pytest.mark.parametrize("nested", [True, False])
def test_response_keeps_unstructured_content_for_both_methods(key, nested):
    seen = []

    def embed(texts):
        seen.extend(texts)
        return [[0.0] for _ in texts]

    response = {key: "yes"}
    row = {"context": LONG, "guid": "excluded-marker",
           **({"metadata": response} if nested else response)}
    verdict = compare(row, LONG, dc.CallableEmbedder(embed))
    assert verdict["totals"]["hits_13gram_content"] == 1
    assert dc.ws_norm(seen[0]) == f"{LONG} yes"


def test_unstructured_answer_is_not_duplicated_or_filtered_out():
    assert dc.ws_norm(dc.extract_ngram_text({"answer": LONG})) == LONG
    assert dc.ws_norm(dc.extract_ngram_text({"answer": [LONG]})) == LONG
