"""Every outcome the video and the exercises rely on, asserted on the seeded data."""
import ipaddress
import json

import pandas as pd
import pytest

from conftest import opts
from soc import feedback, generate, respond, summarize
from soc.common import CONFIG, DATA, POLICY, load_events

ATTACKS = {"f.greco", "s.ferri"}


def ueba(out):
    return pd.read_csv(out / "ueba.csv").set_index("user")


def p_attack(out):
    return pd.read_csv(out / "scored.csv").set_index("users").p_attack


# --- stage 2: the four UEBA outcomes -------------------------------------------------------------
def test_hijacked_account_flagged_by_self_and_peer(shift):
    u = ueba(shift).loc["f.greco"]
    assert u.self_flag and u.peer_flag


def test_insider_caught_by_peer_missed_by_self(shift):
    u = ueba(shift).loc["s.ferri"]
    assert u.peer_flag and not u.self_flag


def test_role_change_flagged_by_peer_only(shift):
    u = ueba(shift).loc["a.costa"]
    assert u.peer_flag and not u.self_flag and u.risk >= CONFIG["ueba"]["alert_risk"]


def test_backup_account_normal_for_itself(shift):
    assert not ueba(shift).loc["svc-backup"].self_flag


# --- stage 1 + 3: alert volume, dedup, one incident per seeded case ---------------------------------
def test_dedup_and_incident_counts(shift):
    raw = len(pd.read_csv(shift / "alerts_raw.csv")) + len(pd.read_csv(shift / "alerts_ueba.csv"))
    alerts, incidents = pd.read_csv(shift / "alerts.csv"), pd.read_csv(shift / "incidents.csv")
    assert (raw, len(alerts), len(incidents)) == (35, 12, 6)
    truth = set(pd.read_csv(DATA / "ground_truth.csv").entity)
    assert set(incidents.users) == truth                     # one incident per seeded case, nothing else


def test_hijack_incident_includes_the_backup_server(shift):
    hijack = pd.read_csv(shift / "incidents.csv").set_index("users").loc["f.greco"]
    assert "nv-bkp-01" in hijack.hosts


# --- stage 5 + 7: confidence and the threshold trade-off --------------------------------------------
def test_real_attacks_above_default_threshold(shift):
    p = p_attack(shift)
    assert all(p[a] >= POLICY["auto_close_below"] for a in ATTACKS)


@pytest.mark.parametrize("threshold, missed", [(None, 0), (0.6, 1)])
def test_threshold_change_misses_the_insider(shift, threshold, missed):
    scored = pd.read_csv(shift / "scored.csv")
    decisions = respond.decide(scored, threshold or POLICY["auto_close_below"])
    truth = set(pd.read_csv(DATA / "ground_truth.csv").query("is_attack == 1").entity)
    assert respond.summary(decisions, truth)["real attacks missed"] == missed


# --- stage 8: feedback, narrow and broad -------------------------------------------------------------
def test_narrow_feedback_drops_backup_below_threshold(shift):
    feedback.run(opts())
    p = p_attack(shift)
    assert p["svc-backup"] < POLICY["auto_close_below"]
    assert all(p[a] >= POLICY["auto_close_below"] for a in ATTACKS)


def test_broad_suppression_hides_the_hijack(shift):
    feedback.run(opts(broad=True))
    p = p_attack(shift)
    assert p["f.greco"] < POLICY["auto_close_below"]
    feedback.run(opts())                                     # leave the narrow state for any later test


# --- stage 6: the citation validator ---------------------------------------------------------------
def test_validator_catches_invented_and_unsupported_citations():
    events = load_events()
    mine = events[events.event_id.isin(["EV-012457", "EV-012550"])]
    report = {"claims": [
        {"text": "f.greco failed to sign in from 203.0.113.45", "entity": "f.greco", "event_ids": ["EV-012457"]},
        {"text": "f.greco logged in", "entity": "f.greco", "event_ids": ["EV-999999"]},
        {"text": "f.greco reached nv-bkp-01", "entity": "f.greco", "event_ids": ["EV-012457"]},
    ]}
    verdicts = [c["verdict"] for c in summarize.validate(report, mine, events)]
    assert verdicts[0] == "verified"
    assert "invented" in verdicts[1]
    assert "nv-bkp-01 not in cited events" in verdicts[2]


def test_committed_summary_has_unverified_claims(shift):
    s = json.loads((shift / "summary.json").read_text())
    assert any(c["verdict"] != "verified" for c in s["checks"])


# --- stage 0: reproducible, and fictional by construction ----------------------------------------
def test_generator_reproduces_the_committed_data():
    tables = generate.generate(CONFIG["seed"])
    for name in ("signins", "processes", "proxy", "history_incidents"):
        committed = pd.read_csv(DATA / f"{name}.csv")
        pd.testing.assert_frame_equal(pd.read_csv(pd.io.common.StringIO(tables[name].to_csv(index=False))), committed)


def test_only_documentation_ips_asns_and_domains():
    events = load_events()
    docs = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
    ips = set(events.src_ip.dropna()) | set(events.dest_ip.dropna())
    assert all(any(ipaddress.ip_address(ip) in n for n in docs) for ip in ips)
    assert all(64496 <= int(a[2:]) <= 64511 for a in events.asn.dropna().unique())
    assert all(d.endswith(".example") for d in events.dest_domain.dropna().unique())


# --- the storyline: what each layer adds (scorecard) -------------------------------------------------
@pytest.mark.parametrize("layer, caught, false_alarms", [
    ("rules", {"f.greco"}, {"svc-backup", "m.rossi", "g.bruno"}),
    ("self", {"f.greco"}, {"m.rossi"}),
    ("peer", {"f.greco", "s.ferri"}, {"a.costa"}),
    ("Isolation Forest", {"f.greco"}, {"svc-backup"}),
    ("rules + UEBA", {"f.greco", "s.ferri"}, {"svc-backup", "m.rossi", "g.bruno", "a.costa"}),
])
def test_scorecard_layers(shift, layer, caught, false_alarms):
    from soc import scorecard
    truth = pd.read_csv(DATA / "ground_truth.csv")
    found = scorecard.layers()[layer]
    assert found & set(truth.entity) == caught | false_alarms


# --- investigation: notes are complete, evidence is in the raw logs ------------------------------------
@pytest.mark.parametrize("account", ["f.greco", "s.ferri", "a.costa", "svc-backup", "m.rossi", "g.bruno"])
def test_analyst_notes_fill_every_number(shift, account):
    import yaml
    from soc import investigate
    from soc.ueba import compute
    events, _, feats, scores = compute()
    facts = investigate.facts(account, events, feats, scores)
    note = yaml.safe_load((DATA / "analyst_notes.yaml").read_text())[account]
    for text in [note["why"], note["conclusion"], *note["questions"], *note["evidence"]]:
        text.format_map(facts)                               # raises KeyError on an unknown {placeholder}


def test_investigation_finds_the_exfiltration_lines(shift):
    from soc import investigate
    from soc.ueba import compute
    events, _, _, scores = compute()
    greco = investigate.evidence_rows("f.greco", events, scores, limit=14)
    assert "rclone.exe" in set(greco.process.dropna())
    assert "files-drop.example" in set(greco.dest_domain.dropna())
    ferri = investigate.history_rows("s.ferri", events)
    assert (ferri.dest_domain == "cloudbox.example").all() and ferri.bytes_out.is_monotonic_increasing


def test_logs_filter():
    from soc.logs import select
    rows = select(load_events(), user="f.greco", source="signin", day="shift")
    assert (rows.user == "f.greco").all() and (rows.source == "signin").all()
    assert (rows.result == "failure").sum() == 8
