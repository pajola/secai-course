"""Stage 0 · generate: 30 working days of Northvale's logs plus one shift day, from the seed in config.yaml.

Everything is synthetic: people, hosts, IPs (RFC 5737), ASNs (RFC 5398) and domains (.example).
The shift day hides six cases: two real attacks and four look-alikes."""
import base64

import numpy as np
import pandas as pd

from soc.common import CONFIG, DATA, console, headline, stage_header

SHIFT_DAY = pd.Timestamp("2026-03-17")
HISTORY = list(pd.bdate_range(end=SHIFT_DAY - pd.Timedelta(days=1), periods=30))
DAYS = HISTORY + [SHIFT_DAY]

PEOPLE = {
    "Loans": ["f.greco", "l.marino", "c.bianchi", "p.romano", "e.colombo", "d.ricci", "s.gallo", "v.conti"],
    "Customer Service": ["a.costa", "m.rossi", "g.fontana", "r.moretti", "b.barbieri", "t.lombardi", "n.giordano", "i.rinaldi"],
    "Finance": ["s.ferri", "o.caruso", "k.mancini", "z.leone", "u.longo", "h.gentile", "y.martini", "w.vitale"],
    "IT Ops": ["g.bruno", "j.serra", "q.ferrara", "x.santoro", "r.marchetti", "l.villa", "m.cattaneo", "d.parisi"],
}
SERVICE_ACCOUNTS = ["svc-backup", "svc-monitor", "svc-reports"]
MANAGERS = {"Loans": "c.bianchi", "Customer Service": "g.fontana", "Finance": "o.caruso", "IT Ops": "j.serra"}

# The six seeded cases
HIJACKED, INSIDER, ROLE_CHANGE, VPN_USER, ADMIN = "f.greco", "s.ferri", "a.costa", "m.rossi", "g.bruno"
ROLE_CHANGE_DAYS = 18      # a.costa has worked in IT Ops for the last 18 working days; HR still says Customer Service
INSIDER_RAMP_DAYS = 21     # s.ferri's uploads grow a little every day for the last 21 working days

# Normal behaviour per group: first sign-in hour, hosts per day, resources per day, MB sent out per day
PROFILE = {
    "Loans": dict(hour=8.6, hosts=(1, 2), res=(4, 8), mb=30, app="crm.northvale.example/customers/C-",
                  servers=["nv-files-01"], procs=["outlook.exe", "excel.exe", "chrome.exe", "acrord32.exe"]),
    "Customer Service": dict(hour=8.0, hosts=(1, 1), res=(6, 10), mb=15, app="tickets.northvale.example/T-",
                             servers=[], procs=["outlook.exe", "chrome.exe", "teams.exe"]),
    "Finance": dict(hour=8.8, hosts=(1, 2), res=(3, 6), mb=40, app="erp.northvale.example/ledger/L-",
                    servers=["nv-fin-01"], procs=["outlook.exe", "excel.exe", "chrome.exe"]),
    "IT Ops": dict(hour=7.4, hosts=(3, 6), res=(4, 8), mb=60, app="monitor.northvale.example/host/H-",
                   servers=["nv-dc-01", "nv-files-01", "nv-fin-01", "nv-app-01", "nv-mail-01", "nv-web-01"],
                   procs=["powershell.exe", "mmc.exe", "ssh.exe", "chrome.exe"]),
}
EXTERNAL = [("news.example", "198.51.100.11"), ("cdn.example", "198.51.100.12"), ("mail.example", "198.51.100.13")]
OFFICE = dict(asn="AS64500", country="IT")          # Northvale's office ISP
VPN = dict(asn="AS64505", country="DE")             # Northvale's corporate VPN provider: exits in Germany
ATTACKER = dict(asn="AS64510", country="NL", ip="203.0.113.45")
EXFIL = ("files-drop.example", "203.0.113.80")
BACKUP_DEST = ("offsite-backup.example", "198.51.100.20")
CLOUDBOX = ("cloudbox.example", "198.51.100.60")

ASSETS = [  # host, type, criticality (1-4), owner
    ("nv-dc-01", "domain controller", 4, "IT Ops"), ("nv-bkp-01", "backup server", 4, "IT Ops"),
    ("nv-files-01", "customer file server", 4, "Loans"), ("nv-fin-01", "finance server", 3, "Finance"),
    ("nv-app-01", "application server", 3, "IT Ops"), ("nv-mail-01", "mail relay", 2, "IT Ops"),
    ("nv-web-01", "intranet web server", 2, "IT Ops"),
]
THREAT_INTEL = [  # indicator, type, verdict, source, note
    (EXFIL[0], "domain", "malicious", "local TI list", "file-drop service seen in 2025 data-theft cases"),
    (EXFIL[1], "ip", "malicious", "local TI list", "hosts files-drop.example"),
    (ATTACKER["ip"], "ip", "suspicious", "local TI list", "VPS range used for credential stuffing"),
    (VPN["asn"], "asn", "benign", "IT Ops", "Northvale corporate VPN egress (Frankfurt)"),
    (BACKUP_DEST[0], "domain", "benign", "IT Ops", "contracted off-site backup provider"),
]

ATTACK = [  # technique id, name, tactic: as listed in MITRE ATT&CK Enterprise (checked against v20.1, Nov 2026)
    ("T1110.001", "Brute Force: Password Guessing", "Credential Access"),
    ("T1078", "Valid Accounts", "Initial Access, Persistence, Privilege Escalation, Stealth"),
    ("T1059.001", "Command and Scripting Interpreter: PowerShell", "Execution"),
    ("T1071.001", "Application Layer Protocol: Web Protocols", "Command and Control"),
    ("T1567", "Exfiltration Over Web Service", "Exfiltration"),
]


class Log:
    """Collects events from the three sources."""
    def __init__(self):
        self.signins, self.processes, self.proxy = [], [], []

    def signin(self, ts, user, host, ip, net, result="success", mfa="passed", session=""):
        self.signins.append(dict(ts=ts, source="signin", user=user, host=host, src_ip=ip, asn=net["asn"],
                                 country=net["country"], result=result, mfa=mfa, session_id=session))

    def process(self, ts, user, host, process, cmdline=""):
        self.processes.append(dict(ts=ts, source="process", user=user, host=host, process=process,
                                   cmdline=cmdline or process))

    def web(self, ts, user, host, url, dest_ip, mb):
        domain = url.split("/")[0]
        self.proxy.append(dict(ts=ts, source="proxy", user=user, host=host, dest_domain=domain, url=url,
                               dest_ip=dest_ip, bytes_out=int(mb * 1_000_000)))


def at(day, hour):
    return day + pd.Timedelta(hours=float(hour))


def workstations():
    ws = {}
    for group, users in PEOPLE.items():
        code = {"Loans": "LN", "Customer Service": "CS", "Finance": "FN", "IT Ops": "IT"}[group]
        for i, u in enumerate(users, 1):
            ws[u] = (f"WS-{code}-{i:02d}", f"192.0.2.{10 + len(ws)}")
    return ws


def encoded(script: str) -> str:
    return base64.b64encode(script.encode("utf-16-le")).decode()


MAINTENANCE = "powershell.exe -NoProfile -EncodedCommand " + encoded("Invoke-Maintenance -Cleanup -Patch")


def user_day(log, rng, user, group, day, d, ws):
    """One ordinary working day for one person."""
    p = PROFILE[group]
    host, ip = ws[user]
    session = f"sess-{rng.integers(16**6):06x}"
    t = p["hour"] + rng.normal(0, 0.3)
    remote = user != VPN_USER and rng.random() < 0.05          # some people use the VPN now and then
    if remote:
        log.signin(at(day, t), user, host, f"198.51.100.{rng.integers(50, 99)}", VPN, session=session)
    else:
        log.signin(at(day, t), user, host, ip, OFFICE, session=session)
    n_hosts = rng.integers(p["hosts"][0], p["hosts"][1] + 1)
    for server in rng.choice(p["servers"], size=min(n_hosts - 1, len(p["servers"])), replace=False) if p["servers"] else []:
        log.signin(at(day, t + rng.uniform(0.5, 6)), user, server, ip, OFFICE, session=session)
    for proc in rng.choice(p["procs"], size=3, replace=False):
        cmd = "powershell.exe -Command Get-Service | Where Status -eq Stopped" if proc == "powershell.exe" else proc
        log.process(at(day, t + rng.uniform(0.1, 8)), user, host, proc, cmd)
    mb = p["mb"] * rng.lognormal(0, 0.25)
    if user == INSIDER and d >= len(DAYS) - INSIDER_RAMP_DAYS:   # slow and low: a bit more every day
        step = (d - (len(DAYS) - INSIDER_RAMP_DAYS) + 1) / INSIDER_RAMP_DAYS
        log.web(at(day, t + rng.uniform(4, 8)), user, host, f"{CLOUDBOX[0]}/upload", CLOUDBOX[1], 360 * step)
    n_res = rng.integers(p["res"][0], p["res"][1] + 1)
    for _ in range(n_res):
        log.web(at(day, t + rng.uniform(0.1, 8)), user, host, f"{p['app']}{rng.integers(10000, 99999)}",
                "192.0.2.240", mb * 0.6 / n_res)
    dom, dest = EXTERNAL[rng.integers(len(EXTERNAL))]
    log.web(at(day, t + rng.uniform(0.1, 8)), user, host, f"{dom}/", dest, mb * 0.4)


def service_day(log, rng, day):
    """The three service accounts: same thing every night / hour."""
    for i, minutes in enumerate([4, 11, 18, 25]):               # nightly backup in four ~5 GB chunks
        log.web(at(day, 2 + minutes / 60), "svc-backup", "nv-bkp-01", f"{BACKUP_DEST[0]}/vault/chunk-{i}",
                BACKUP_DEST[1], 5000 * rng.lognormal(0, 0.05))
    log.signin(at(day, 2), "svc-backup", "nv-bkp-01", "192.0.2.250", OFFICE, mfa="n/a (service)")
    log.process(at(day, 2.01), "svc-backup", "nv-bkp-01", "backup-agent.exe", "backup-agent.exe --nightly")
    for h in range(8, 18, 2):
        server = ASSETS[rng.integers(len(ASSETS))][0]
        log.signin(at(day, h + rng.uniform(0, 0.2)), "svc-monitor", server, "192.0.2.251", OFFICE, mfa="n/a (service)")
    log.web(at(day, 6), "svc-reports", "nv-fin-01", "reports.northvale.example/daily", "192.0.2.240", 150 * rng.lognormal(0, 0.1))
    log.signin(at(day, 6), "svc-reports", "nv-fin-01", "192.0.2.252", OFFICE, mfa="n/a (service)")


def admin_script(log, day):
    """IT Ops' weekly maintenance script: encoded PowerShell on four servers, every Tuesday."""
    for i, server in enumerate(["nv-dc-01", "nv-files-01", "nv-fin-01", "nv-app-01"]):
        log.process(at(day, 10.25 + i * 0.03), ADMIN, server, "powershell.exe", MAINTENANCE)
    log.process(at(day, 10.27), ADMIN, "nv-dc-01", "powershell.exe", MAINTENANCE)   # retried once on the DC


def shift_day_cases(log, rng, day, ws):
    """The cases planted on the shift day (the ordinary activity is generated as on any other day)."""
    # 1. Hijacked account: password guessing, then the session token is replayed from a new ASN,
    #    customer files are pulled in bulk, staged on the backup server and sent out from there.
    host, ip = ws[HIJACKED]
    session = "sess-7f3a21"
    log.signin(at(day, 13.52), HIJACKED, host, ip, OFFICE, session=session)          # back from lunch
    for k in range(8):
        log.signin(at(day, 13.80 + k * 0.012), HIJACKED, host, ATTACKER["ip"], ATTACKER, result="failure", mfa="-")
    token = dict(mfa="not prompted (session token)", session=session)
    log.signin(at(day, 14.08), HIJACKED, host, ATTACKER["ip"], ATTACKER, **token)
    for k in range(60):
        log.web(at(day, 14.12 + k * 0.006), HIJACKED, ATTACKER["ip"], f"crm.northvale.example/customers/C-{20000 + k}",
                "192.0.2.240", 4)
    log.signin(at(day, 14.55), HIJACKED, "nv-bkp-01", ATTACKER["ip"], ATTACKER, **token)
    log.process(at(day, 14.58), HIJACKED, "nv-bkp-01", "rclone.exe",
                "rclone.exe copy D:\\staging\\customers drop:incoming --transfers 8")
    for k in range(3):
        log.web(at(day, 14.63 + k * 0.11), HIJACKED, "nv-bkp-01", f"{EXFIL[0]}/incoming/part-{k}", EXFIL[1], 800)

    # 5. VPN exit node: an office sign-in, then the corporate VPN (exits in Germany) 20 minutes later.
    host, ip = ws[VPN_USER]
    log.signin(at(day, 9.33), VPN_USER, host, ip, OFFICE, session="sess-0c11d2")
    log.signin(at(day, 9.67), VPN_USER, host, "198.51.100.77", VPN, session="sess-0c11d2")


def historical_incidents(rng, n=300) -> pd.DataFrame:
    """Labelled incidents from past months: the classifier's training data (see stage 5).
    The large-transfer rule went live this month, so no nightly backup was ever labelled: the classifier has never seen one."""
    kinds = [  # name, share, is_attack, feature generator
        ("account takeover", 0.12, 1, lambda: dict(ueba_risk=rng.uniform(55, 95), n_alerts=rng.integers(3, 8), n_techniques=rng.integers(2, 4),
                                                   ti_hit=rng.random() < 0.6, new_asn=1, known_vpn=0, off_hours=rng.random() < 0.3,
                                                   service_account=0, backup_server=rng.random() < 0.15, max_criticality=rng.integers(2, 5),
                                                   gb_out=rng.uniform(0, 3))),
        ("insider data theft", 0.08, 1, lambda: dict(ueba_risk=rng.uniform(45, 75), n_alerts=1, n_techniques=0, ti_hit=0, new_asn=0,
                                                     known_vpn=0, off_hours=0, service_account=0, backup_server=0,
                                                     max_criticality=rng.integers(1, 3), gb_out=rng.uniform(0.2, 1))),
        ("malware / C2", 0.12, 1, lambda: dict(ueba_risk=rng.uniform(20, 70), n_alerts=rng.integers(2, 6), n_techniques=rng.integers(1, 4),
                                               ti_hit=1, new_asn=0, known_vpn=0, off_hours=rng.random() < 0.4, service_account=0,
                                               backup_server=0, max_criticality=rng.integers(1, 5), gb_out=rng.uniform(0, 0.5))),
        ("exfiltration via a staging server", 0.05, 1, lambda: dict(ueba_risk=rng.uniform(30, 80), n_alerts=rng.integers(1, 5),
                                                                    n_techniques=rng.integers(1, 3), ti_hit=rng.random() < 0.4, new_asn=0,
                                                                    known_vpn=0, off_hours=rng.random() < 0.6, service_account=0,
                                                                    backup_server=1, max_criticality=4, gb_out=rng.uniform(2, 30))),
        ("VPN travel", 0.14, 0, lambda: dict(ueba_risk=rng.uniform(15, 50), n_alerts=rng.integers(1, 3), n_techniques=1, ti_hit=0,
                                             new_asn=rng.random() < 0.5, known_vpn=1, off_hours=0, service_account=0,
                                             backup_server=0, max_criticality=1, gb_out=0)),
        ("admin script", 0.14, 0, lambda: dict(ueba_risk=rng.uniform(0, 30), n_alerts=rng.integers(1, 3), n_techniques=1, ti_hit=0,
                                               new_asn=0, known_vpn=0, off_hours=0, service_account=0, backup_server=0,
                                               max_criticality=rng.integers(3, 5), gb_out=0)),
        ("role change / new duties", 0.12, 0, lambda: dict(ueba_risk=rng.uniform(40, 65), n_alerts=1, n_techniques=0, ti_hit=0,
                                                           new_asn=0, known_vpn=0, off_hours=0, service_account=0,
                                                           backup_server=0, max_criticality=rng.integers(1, 4), gb_out=rng.uniform(0, 0.2))),
        ("failed brute force", 0.14, 0, lambda: dict(ueba_risk=rng.uniform(0, 30), n_alerts=rng.integers(1, 4), n_techniques=1, ti_hit=rng.random() < 0.3,
                                                     new_asn=0, known_vpn=0, off_hours=rng.random() < 0.5, service_account=0,
                                                     backup_server=0, max_criticality=rng.integers(1, 3), gb_out=0)),
    ]
    rows = []
    for name, share, label, features in kinds:
        for _ in range(round(n * share)):
            f = {k: (int(v) if isinstance(v, (bool, np.bool_)) else round(float(v), 2)) for k, v in features().items()}
            flip = rng.random() < 0.04                       # label noise: analysts are not perfect either
            rows.append(dict(kind=name, **f, is_attack=label ^ flip))
    df = pd.DataFrame(rows).sample(frac=1, random_state=int(rng.integers(1 << 30))).reset_index(drop=True)
    df.insert(0, "incident_id", [f"H-{i:04d}" for i in range(1, len(df) + 1)])
    return df


def generate(seed: int) -> dict[str, pd.DataFrame]:
    rng = np.random.default_rng(seed)
    log, ws = Log(), workstations()
    for d, day in enumerate(DAYS):
        for group, users in PEOPLE.items():
            for user in users:
                works_as = "IT Ops" if user == ROLE_CHANGE and d >= len(DAYS) - ROLE_CHANGE_DAYS else group
                user_day(log, rng, user, works_as, day, d, ws)
        service_day(log, rng, day)
        if day.day_of_week == 1:
            admin_script(log, day)
    shift_day_cases(log, rng, SHIFT_DAY, ws)

    tables = {name: pd.DataFrame(rows).sort_values("ts").reset_index(drop=True)
              for name, rows in (("signins", log.signins), ("processes", log.processes), ("proxy", log.proxy))}
    # one global, time-ordered event id across the three sources
    merged = pd.concat([t.assign(_t=n) for n, t in tables.items()]).sort_values(["ts", "_t"]).reset_index()
    merged["event_id"] = [f"EV-{i:06d}" for i in range(1, len(merged) + 1)]
    for name in tables:
        part = merged[merged._t == name].sort_values("index")
        tables[name].insert(0, "event_id", part["event_id"].values)
        tables[name]["ts"] = tables[name]["ts"].dt.strftime("%Y-%m-%d %H:%M:%S")

    hr_group = {u: g for g, users in PEOPLE.items() for u in users}          # what the HR directory says
    directory = [dict(user=u, group=g, title="Team lead" if MANAGERS[g] == u else g.split()[0] + " staff",
                      manager=MANAGERS[g] if MANAGERS[g] != u else "c.director", workstation=ws[u][0])
                 for u, g in hr_group.items()]
    directory += [dict(user=s, group="Service accounts", title="service account", manager="j.serra", workstation="-")
                  for s in SERVICE_ACCOUNTS]
    tables["directory"] = pd.DataFrame(directory)
    tables["assets"] = pd.DataFrame(ASSETS, columns=["host", "type", "criticality", "owner"])
    tables["threat_intel"] = pd.DataFrame(THREAT_INTEL, columns=["indicator", "type", "verdict", "source", "note"])
    tables["attack_techniques"] = pd.DataFrame(ATTACK, columns=["technique_id", "name", "tactic"])
    tables["history_incidents"] = historical_incidents(rng)
    tables["ground_truth"] = pd.DataFrame([
        (HIJACKED, "hijacked account (session token replay, exfiltration via the backup server)", 1),
        (INSIDER, "slow-and-low insider (uploads grow for three weeks)", 1),
        (ROLE_CHANGE, "role change: works in IT Ops, HR still lists Customer Service", 0),
        ("svc-backup", "nightly backup transfer, normal for this account", 0),
        (VPN_USER, "corporate VPN exit node that looks like impossible travel", 0),
        (ADMIN, "weekly admin maintenance script (encoded PowerShell)", 0),
    ], columns=["entity", "case", "is_attack"])
    return tables


def run(opts) -> None:
    stage_header(0, "generate", "Build one synthetic month of Northvale's logs, plus the shift day we will replay.", "setup")
    tables = generate(CONFIG["seed"])
    DATA.mkdir(exist_ok=True)
    for name, df in tables.items():
        df.to_csv(DATA / f"{name}.csv", index=False)
    events = sum(len(tables[s]) for s in ("signins", "processes", "proxy"))
    shift = sum(tables[s]["ts"].str.startswith(str(SHIFT_DAY.date())).sum() for s in ("signins", "processes", "proxy"))
    users = len(tables["directory"])
    headline((len(DAYS) - 1, "days of history"), (events, "events"), (shift, "on the shift day"))
    console.print(f"  {users} accounts in 4 peer groups + service accounts · seed {CONFIG['seed']} · written to data/")
