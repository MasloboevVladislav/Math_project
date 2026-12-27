#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
main_math.py — live-наблюдение трафика на VM1 + расчёт по главе 2:
  § 2.1   z-оценка и Isolation Forest (отдельно, профиль на каждый IP);
  § 2.2.1 сеть состояний S0..S5, матрица P, хостовая подмодель q_uv;
  § 2.2.2 Монте-Карло (M траекторий, событие A, средние Y, ΔP(A));
  § 2.2.3 ALE_a = AssetValue * EF * Frequency, сценарно — с множителем P_{a,s}.
Ничего не блокирует: только захват, расчёт и отчёт после Ctrl+C.
Отчёт: <папка скрипта>/reports/report_ГГГГММДД_ЧЧММСС.xlsx (ровно 3 листа).
"""

import argparse
import copy
import re
import signal
import sys
import threading
import time
from collections import Counter, OrderedDict
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

import numpy as np
import yaml
from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

try:
    from sklearn.ensemble import IsolationForest
except Exception:
    IsolationForest = None

PROJECT_DIR = Path(__file__).resolve().parent

# --------------------------------------------------------------------------
# Инфраструктура (ТЗ §1). Все три IP VM1 — один хост VM1.
# --------------------------------------------------------------------------
IP_TO_HOST = {
    "10.10.10.10": "VM1", "10.10.30.1": "VM1", "10.10.40.1": "VM1",
    "10.10.10.20": "VM2",
    "10.10.30.30": "VM3",
    "10.10.40.40": "VM4",
}
HOST_REP_IP = {"VM1": "10.10.10.10", "VM2": "10.10.10.20",
               "VM3": "10.10.30.30", "VM4": "10.10.40.40"}
NAT_IP = "10.0.2.15"
HOSTS = ["VM1", "VM2", "VM3", "VM4"]
STATE_NAMES = ["S0 штатная", "S1 инцидент", "S2 распространение",
               "S3 обнаружение", "S4 локализация", "S5 восстановление"]

FEATURE_NAMES = [
    "x1 пакеты", "x2 байты", "x3 ICMP echo-request", "x4 доля ICMP",
    "x5 distinct dst IP", "x6 distinct dst ports", "x7 TCP SYN",
    "x8 средний размер пакета", "x9 новые назначения",
]
EPSILON = np.array([1.0, 1.0, 1.0, 0.01, 1.0, 1.0, 1.0, 1.0, 1.0])

BASE_TRANSITION = [
    [0.90, 0.10, 0.00, 0.00, 0.00, 0.00],
    [0.00, 0.20, 0.50, 0.30, 0.00, 0.00],
    [0.00, 0.00, 0.40, 0.40, 0.20, 0.00],
    [0.00, 0.00, 0.00, 0.30, 0.70, 0.00],
    [0.00, 0.00, 0.00, 0.00, 0.40, 0.60],
    [0.00, 0.00, 0.00, 0.00, 0.00, 1.00],
]
DEFAULT_Q = {
    "VM1": {"VM2": 0.34, "VM3": 0.33, "VM4": 0.33},
    "VM2": {"VM1": 0.40, "VM3": 0.30, "VM4": 0.30},
    "VM3": {"VM1": 0.40, "VM2": 0.30, "VM4": 0.30},
    "VM4": {"VM1": 0.40, "VM2": 0.30, "VM3": 0.30},
}
SCENARIOS = [
    ("base", "база (без мер)"), ("segmentation", "сегментация"),
    ("monitoring", "мониторинг"), ("response", "реагирование"),
]
DEFAULT_CONFIG = {
    "interfaces": ["enp0s3", "enp0s8", "enp0s9", "enp0s10"],
    "window_sec": 10, "train_sec": 300, "z_threshold": 3.0, "if_threshold": 0.60,
    "mc_trajectories": 1000, "mc_max_steps": 20, "mc_seed": 42,
    "assets": {
        "VM1": {"value_rub": 1000000, "exposure_factor": 0.30, "frequency_per_year": 1},
        "VM2": {"value_rub": 200000, "exposure_factor": 0.50, "frequency_per_year": 1},
        "VM3": {"value_rub": 200000, "exposure_factor": 0.50, "frequency_per_year": 1},
        "VM4": {"value_rub": 200000, "exposure_factor": 0.50, "frequency_per_year": 1},
    },
    "transition_matrix": BASE_TRANSITION,
    "scenario_modifications": {
        "segmentation": {"S1->S2": 0.25, "S1->S3": 0.55},
        "monitoring": {"S1->S2": 0.35, "S1->S3": 0.45, "S2->S2": 0.30, "S2->S3": 0.50},
        "response": {"S3->S3": 0.15, "S3->S4": 0.85, "S4->S4": 0.20, "S4->S5": 0.80},
    },
    "host_q": DEFAULT_Q,
    "segments": {"VM1": "core", "VM2": "core", "VM3": "attacker", "VM4": "segment4"},
    "segmentation_factor": 0.5,
    "initial_affected": "VM3",
}
FALLBACK_PAIRS = [
    ("10.10.30.30", "10.10.10.10"), ("10.10.30.30", "10.10.40.40"),
    ("10.10.40.40", "10.10.10.10"), ("10.10.40.40", "10.10.30.30"),
    ("10.10.10.20", "10.10.40.40"),
]


def log(tag, msg):
    print(f"[{datetime.now():%Y-%m-%d %H:%M:%S}][{tag}] {msg}", flush=True)


def host_of_ip(ip):
    return IP_TO_HOST.get(ip, ip)


def money(v):
    return f"{float(v):,.0f}".replace(",", " ")


def find_file(name):
    """Путь как задан; если нет в текущей папке — рядом со скриптом."""
    p = Path(name)
    if p.is_absolute() or p.exists():
        return p
    cand = PROJECT_DIR / p
    return cand if cand.exists() else p


# --------------------------------------------------------------------------
# Конфиг и правила из test.xlsx
# --------------------------------------------------------------------------
def load_config(path):
    cfg = copy.deepcopy(DEFAULT_CONFIG)
    p = find_file(path)
    if p.exists():
        loaded = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
        for k, v in loaded.items():
            if k == "assets" and isinstance(v, dict):
                for host, vals in v.items():
                    cfg["assets"].setdefault(host, {}).update(vals or {})
            else:
                cfg[k] = v
        log("КОНФИГ", f"Загружен: {p.resolve()}")
    else:
        log("КОНФИГ", f"{path} не найден — используются значения по умолчанию")
    return cfg


_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_VM_RE = re.compile(r"\bVM[1-4]\b")


def _tokens(text):
    out = [m.group(0) for m in _IP_RE.finditer(text)]
    for m in _VM_RE.finditer(text):
        if HOST_REP_IP[m.group(0)] not in out:
            out.append(HOST_REP_IP[m.group(0)])
    return out


def load_rules(path):
    pairs, seen, note = [], set(), ""
    p = find_file(path)
    if not p.exists():
        note = f"{path} не найден"
    else:
        try:
            from openpyxl import load_workbook
            wb = load_workbook(p, read_only=True, data_only=True)
            ws = wb["Лист1"] if "Лист1" in wb.sheetnames else wb.active
            rows = [r for r in ws.iter_rows(values_only=True)]
            wb.close()
            src_c = dst_c = None
            start = 0
            for i, row in enumerate(rows):
                cells = [str(c).lower() if c is not None else "" for c in row]
                s = next((j for j, c in enumerate(cells)
                          if "источник" in c or "src" in c or "source" in c), None)
                d = next((j for j, c in enumerate(cells)
                          if "назнач" in c or "dst" in c or "dest" in c), None)
                if s is not None and d is not None:
                    src_c, dst_c, start = s, d, i + 1
                    break
            for row in rows[start:]:
                if src_c is not None:
                    toks_s = _tokens(str(row[src_c])) if row[src_c] is not None else []
                    toks_d = _tokens(str(row[dst_c])) if row[dst_c] is not None else []
                    cand = (toks_s[0], toks_d[0]) if toks_s and toks_d else None
                else:
                    toks = []
                    for c in row:
                        if c is not None:
                            toks += _tokens(str(c))
                    cand = (toks[0], toks[1]) if len(toks) >= 2 else None
                if cand and cand not in seen and cand[0] != cand[1]:
                    seen.add(cand)
                    pairs.append(cand)
            if not pairs:
                note = f"в {p} пар не нашлось"
            else:
                log("ПОЛИТИКА", f"Загружено пар из {p.resolve()}: {len(pairs)}")
        except Exception as e:
            note = f"ошибка чтения {p}: {e}"
    if not pairs:
        pairs = list(FALLBACK_PAIRS)
        log("ПОЛИТИКА", f"{note}; используются запрещённые пары из ТЗ ({len(pairs)} шт.)")
    forbidden = set()
    for s, d in pairs:
        hs, hd = host_of_ip(s), host_of_ip(d)
        if hs in HOSTS and hd in HOSTS and hs != hd:
            forbidden.add((hs, hd))
    return pairs, forbidden


# --------------------------------------------------------------------------
# Окно агрегации и признаки § 2.1
# --------------------------------------------------------------------------
@dataclass
class Agg:
    count: int = 0
    nbytes: int = 0
    icmp_echo: int = 0
    syn: int = 0
    dst_ips: set = field(default_factory=set)
    dst_ports: set = field(default_factory=set)
    first_iface: str = "—"


def agg_to_features(agg, known_dst):
    x1 = agg.count
    x4 = agg.icmp_echo / x1 if x1 else 0.0
    x8 = agg.nbytes / x1 if x1 else 0.0
    return np.array([
        float(x1), float(agg.nbytes), float(agg.icmp_echo), float(x4),
        float(len(agg.dst_ips)), float(len(agg.dst_ports)), float(agg.syn),
        float(x8), float(len(agg.dst_ips - set(known_dst))),
    ])


@dataclass
class Profile:
    mu: np.ndarray
    sigma: np.ndarray
    sigma_eff: np.ndarray
    n_samples: int
    if_model: object = None
    if_flag: str = ""


def _harmonic(k):
    return sum(1.0 / i for i in range(1, k + 1)) if k > 0 else 0.0


def _c_norm(n):
    if n <= 1:
        return 0.0
    return 2.0 * _harmonic(int(n) - 1) - 2.0 * (int(n) - 1) / float(n)


def build_profile(samples, seed=42):
    if not samples:
        z = np.zeros(9)
        return Profile(z, z.copy(), EPSILON.copy(), 0, None,
                       "IF_degenerate_silent_baseline")
    arr = np.asarray(samples, dtype=float)
    mu = arr.mean(axis=0)
    sigma = arr.std(axis=0, ddof=1) if len(arr) > 1 else np.zeros(9)
    sigma_eff = np.maximum(sigma, EPSILON)
    if np.all(sigma == 0):
        flag = ("IF_degenerate_silent_baseline" if np.all(mu == 0)
                else "IF_degenerate_constant_baseline")
        return Profile(mu, sigma, sigma_eff, len(arr), None, flag)
    if IsolationForest is None:
        return Profile(mu, sigma, sigma_eff, len(arr), None, "IF_unavailable_sklearn")
    if len(arr) < 5:
        return Profile(mu, sigma, sigma_eff, len(arr), None, "IF_insufficient_data")
    model = IsolationForest(n_estimators=100, random_state=seed)
    model.fit(arr)
    return Profile(mu, sigma, sigma_eff, len(arr), model, "")


def isolation_score(model, x, train_n):
    if model is None or train_n <= 1:
        return 0.0
    depths = []
    for est in model.estimators_:
        tree = est.tree_
        node, depth = 0, 0
        while tree.children_left[node] != -1:
            f = tree.feature[node]
            node = (tree.children_left[node] if x[f] <= tree.threshold[node]
                    else tree.children_right[node])
            depth += 1
        leaf_n = int(tree.n_node_samples[node])
        if leaf_n > 1:
            depth += _c_norm(leaf_n)
        depths.append(depth)
    return float(2.0 ** (-(sum(depths) / len(depths)) / _c_norm(train_n)))


@dataclass
class AnomalyRecord:
    no: int
    start: datetime
    end: datetime
    src_ip: str
    host: str
    iface: str
    x: np.ndarray
    z: np.ndarray
    z_max: float
    z_feature: str
    z_verdict: str
    if_score: float
    if_flag: str
    if_verdict: str
    new_ip: bool
    violations: list
    priority: str


# --------------------------------------------------------------------------
# Монитор захвата
# --------------------------------------------------------------------------
class Monitor:
    def __init__(self, cfg, rules_pairs, forbidden):
        self.cfg = cfg
        self.rules_pairs = rules_pairs
        self.forbidden = forbidden
        self.lock = threading.Lock()
        self.stop_event = threading.Event()
        self.sniffers = []
        self.layers = {}
        self.current = {}
        self.current_start = datetime.now()
        self.deadline = time.monotonic() + float(cfg["window_sec"])
        self.window_index = 1
        self.phase = "training" if float(cfg["train_sec"]) > 0 else "monitoring"
        self.train_end = time.monotonic() + float(cfg["train_sec"])
        self.baseline_samples = {}
        self.seen_dst_training = {}
        self.baseline_dst = {}
        self.profiles = {}
        self.global_profile = None
        self.anomalies = []
        self.edge_counts = Counter()
        self.dedup = OrderedDict()
        self.total_seen = 0
        self.nat_seen = 0
        self.dedup_dropped = 0
        self.manager_thread = None

    def ingest(self, pkt, iface):
        IP = self.layers.get("IP")
        if IP is None:
            return
        try:
            ip = pkt.getlayer(IP)
            if ip is None:
                return
            src, dst = str(ip.src), str(ip.dst)
            with self.lock:
                self.total_seen += 1
                if src == NAT_IP or dst == NAT_IP:
                    self.nat_seen += 1
                    return
                proto = int(ip.proto)
                icmp = pkt.getlayer(self.layers["ICMP"]) if "ICMP" in self.layers else None
                tcp = pkt.getlayer(self.layers["TCP"]) if "TCP" in self.layers else None
                udp = pkt.getlayer(self.layers["UDP"]) if "UDP" in self.layers else None
                if icmp is not None:
                    key = (src, dst, proto, int(icmp.type), int(icmp.code),
                           int(ip.id), int(icmp.id), int(icmp.seq))
                elif tcp is not None:
                    key = (src, dst, proto, int(tcp.sport), int(tcp.dport),
                           int(ip.id), int(tcp.seq), str(tcp.flags))
                elif udp is not None:
                    key = (src, dst, proto, int(udp.sport), int(udp.dport),
                           int(ip.id), int(udp.len))
                else:
                    key = (src, dst, proto, int(ip.id), len(bytes(ip.payload)))
                now = time.time()
                prev = self.dedup.get(key)
                if prev is not None and now - prev <= 2.0:
                    self.dedup_dropped += 1
                    return
                self.dedup[key] = now
                if len(self.dedup) > 20000:
                    for k in list(self.dedup)[:5000]:
                        del self.dedup[k]

                agg = self.current.get(src)
                if agg is None:
                    agg = Agg(first_iface=iface)
                    self.current[src] = agg
                agg.count += 1
                agg.nbytes += int(ip.len) if ip.len else len(bytes(ip))
                agg.dst_ips.add(dst)
                if icmp is not None and int(icmp.type) == 8:
                    agg.icmp_echo += 1
                if tcp is not None:
                    agg.dst_ports.add(int(tcp.dport))
                    fl = str(tcp.flags)
                    if "S" in fl and "A" not in fl:
                        agg.syn += 1
                elif udp is not None:
                    agg.dst_ports.add(int(udp.dport))

                hs, hd = host_of_ip(src), host_of_ip(dst)
                if hs in HOSTS and hd in HOSTS and hs != hd:
                    self.edge_counts[(hs, hd)] += 1
        except Exception:
            return

    def _manager(self):
        ws = float(self.cfg["window_sec"])
        while not self.stop_event.is_set():
            if time.monotonic() < self.deadline:
                time.sleep(0.2)
                continue
            with self.lock:
                closed, start = self.current, self.current_start
                self.current = {}
                self.current_start = datetime.now()
                self.deadline = time.monotonic() + ws
                idx = self.window_index
                self.window_index += 1
            self._process_window(idx, closed, start, self.current_start)

    def _process_window(self, idx, closed, start, end):
        if self.phase == "training":
            for known_ip in IP_TO_HOST:
                closed.setdefault(known_ip, Agg())
            for src, agg in closed.items():
                known_before = self.seen_dst_training.get(src, set())
                feats = agg_to_features(agg, known_before)
                self.baseline_samples.setdefault(src, []).append(feats)
                self.seen_dst_training.setdefault(src, set()).update(agg.dst_ips)
            remaining = max(0, int(self.train_end - time.monotonic()))
            log("ОБУЧЕНИЕ", f"Окно №{idx}: захвачено пакетов всего {self.total_seen} "
                            f"(NAT отброшено: {self.nat_seen}, дублей: {self.dedup_dropped}), "
                            f"осталось {remaining} с.")
            if time.monotonic() >= self.train_end:
                self._finish_training()
            return

        for src in sorted(closed):
            agg = closed[src]
            if agg.count == 0:
                continue
            rec = self._evaluate(idx, src, agg, start, end)
            j = int(np.argmax(np.abs(rec.z)))
            log("МОНИТОРИНГ", f"Окно №{idx} IP {src}: пакетов={rec.x[0]:.0f}, "
                              f"ICMP echo={rec.x[2]:.0f}, distinct_dst={rec.x[4]:.0f}, "
                              f"z_max={rec.z_max:.1f} ({FEATURE_NAMES[j]}), "
                              f"z-аномалия={rec.z_verdict}, IF={rec.if_score:.3f}"
                              + (" [new_ip]" if rec.new_ip else ""))
            for v in rec.violations:
                log("ПОЛИТИКА", f"Нарушение test.xlsx: {v}")
            if rec.z_verdict == "ДА" or rec.if_verdict == "ДА" or rec.violations:
                self.anomalies.append(rec)

    def _finish_training(self):
        if self.phase != "training":
            return
        self.baseline_dst = {ip: set(s) for ip, s in self.seen_dst_training.items()}
        seed = int(self.cfg.get("mc_seed", 42))
        nwin = 0
        for src, samples in self.baseline_samples.items():
            self.profiles[src] = build_profile(samples, seed)
            nwin = max(nwin, len(samples))
        internal = [s for ip in IP_TO_HOST for s in self.baseline_samples.get(ip, [])]
        self.global_profile = build_profile(internal, seed)
        silent = any(p.if_flag == "IF_degenerate_silent_baseline"
                     for p in self.profiles.values())
        log("ОБУЧЕНИЕ", f"Базовый профиль построен: {nwin} окон/IP, "
                        f"sigma=0 -> режим {'silent_baseline' if silent else 'штатный'}.")
        self.phase = "monitoring"
        log("МОНИТОРИНГ", "Обучение завершено, перехожу к мониторингу (Ctrl+C — отчёт).")

    def _evaluate(self, idx, src, agg, start, end):
        new_ip = src not in self.profiles
        profile = self.global_profile if new_ip else self.profiles.get(src)
        if profile is None:
            profile = build_profile([], int(self.cfg.get("mc_seed", 42)))
        x = agg_to_features(agg, self.baseline_dst.get(src, set()))
        z = (x - profile.mu) / profile.sigma_eff
        z_anom = bool(np.any(np.abs(z) > float(self.cfg["z_threshold"])))

        if profile.if_model is not None:
            score = isolation_score(profile.if_model, x, profile.n_samples)
            if_flag = ""
        elif profile.if_flag.startswith("IF_degenerate"):
            score = 1.0 if np.any(x != profile.mu) else 0.0
            if_flag = profile.if_flag
        else:
            score, if_flag = 0.0, profile.if_flag
        if_anom = score > float(self.cfg.get("if_threshold", 0.60))

        src_host = host_of_ip(src)
        violations = []
        for dst_ip in sorted(agg.dst_ips):
            dst_host = host_of_ip(dst_ip)
            if (src_host, dst_host) in self.forbidden:
                violations.append(f"{src} -> {dst_ip} ({src_host}->{dst_host})")

        if (z_anom and if_anom) or ((z_anom or if_anom) and violations):
            priority = "высокий"
        else:
            priority = "средний"
        j = int(np.argmax(np.abs(z)))
        return AnomalyRecord(
            no=idx, start=start, end=end,
            src_ip=src, host=src_host, iface=agg.first_iface, x=x, z=z,
            z_max=float(np.abs(z[j])), z_feature=FEATURE_NAMES[j],
            z_verdict="ДА" if z_anom else "НЕТ", if_score=float(score),
            if_flag=if_flag or "—", if_verdict="ДА" if if_anom else "НЕТ",
            new_ip=new_ip, violations=violations, priority=priority,
        )

    def start_capture(self):
        from scapy.layers.inet import ICMP, IP, TCP, UDP
        from scapy.sendrecv import AsyncSniffer
        self.layers = {"IP": IP, "ICMP": ICMP, "TCP": TCP, "UDP": UDP}

        def make_cb(iface_name):
            return lambda p: self.ingest(p, iface_name)

        for iface in self.cfg["interfaces"]:
            try:
                sn = AsyncSniffer(iface=iface, filter="ip", store=0,
                                    prn=make_cb(iface))
                sn.start()
                self.sniffers.append(sn)
            except Exception as e:
                log("ЗАХВАТ", f"Не удалось слушать {iface}: {e}")
        if not self.sniffers:
            raise RuntimeError("Ни один интерфейс не запущен (нужен root и существующие iface)")
        log("ОБУЧЕНИЕ", f"Захват на интерфейсах: {', '.join(self.cfg['interfaces'])}. "
                        f"Осталось {int(self.cfg['train_sec'])} с.")

    def stop_capture(self):
        for sn in self.sniffers:
            try:
                sn.stop()
            except Exception:
                pass
        self.sniffers = []

    def synthesize_silent_training(self):
        nwin = max(1, int(float(self.cfg["train_sec"]) / float(self.cfg["window_sec"])))
        zero = np.zeros(9)
        for ip in IP_TO_HOST:
            self.baseline_samples[ip] = [zero.copy() for _ in range(nwin)]
            self.seen_dst_training.setdefault(ip, set())
        self._finish_training()


# --------------------------------------------------------------------------
# Модель переходов (§ 2.2.1) и Монте-Карло (§ 2.2.2)
# --------------------------------------------------------------------------
def build_scenario_matrices(cfg):
    base = np.asarray(cfg["transition_matrix"], dtype=float)
    mods = cfg.get("scenario_modifications", {}) or {}
    matrices = {"base": base.copy()}
    for key, _ in SCENARIOS[1:]:
        m = base.copy()
        touched = set()
        for trans, p in (mods.get(key, {}) or {}).items():
            mm = re.match(r"S(\d+)->S(\d+)", str(trans))
            if not mm:
                continue
            i, j = int(mm.group(1)), int(mm.group(2))
            m[i, j] = float(p)
            touched.add(i)
        for i in touched:
            diff = 1.0 - m[i].sum()
            if abs(diff) > 1e-9:
                if m[i, i] + diff >= 0:
                    m[i, i] += diff
                else:
                    m[i] = m[i] / m[i].sum()
        matrices[key] = m
    return matrices


def build_host_q(cfg, scenario_key):
    q = {u: dict(v) for u, v in (cfg.get("host_q", DEFAULT_Q) or {}).items()}
    if scenario_key == "segmentation":
        segs = cfg.get("segments", {}) or {}
        factor = float(cfg.get("segmentation_factor", 0.5))
        for u in q:
            for v in q[u]:
                if segs.get(u) != segs.get(v):
                    q[u][v] *= factor
    out = {}
    for u in HOSTS:
        row = {v: float(q.get(u, {}).get(v, 0.0)) for v in HOSTS if v != u}
        s = sum(row.values())
        out[u] = {v: (p / s if s > 0 else 0.0) for v, p in row.items()}
    return out


@dataclass
class ScenarioResult:
    key: str
    label: str
    matrix: np.ndarray
    p_spread: float
    p_reached_s2: float
    p_asset: dict
    mean_hosts: float
    mean_step_s3: object
    mean_step_s4: object
    mean_step_s5: object
    frac_s3: float
    frac_s4: float
    frac_s5: float


def run_monte_carlo(cfg, matrices):
    M = int(cfg["mc_trajectories"])
    max_steps = int(cfg["mc_max_steps"])
    initial = str(cfg.get("initial_affected", "VM3"))
    results = []
    for s_idx, (key, label) in enumerate(SCENARIOS):
        rng = np.random.default_rng(int(cfg["mc_seed"]) + s_idx)
        P = matrices[key]
        Q = build_host_q(cfg, key)
        spread_hits = reached_s2 = 0
        asset_hits = Counter()
        hosts_list, t3, t4, t5 = [], [], [], []
        for m in range(1, M + 1):
            state = 1
            affected = {initial}
            times = {}
            for step in range(1, max_steps + 1):
                if state == 2:
                    src = sorted(affected)[int(rng.integers(len(affected)))]
                    neigh = [h for h in HOSTS if h != src]
                    probs = np.array([Q[src][h] for h in neigh], dtype=float)
                    if probs.sum() > 0:
                        probs = probs / probs.sum()
                        affected.add(str(rng.choice(neigh, p=probs)))
                nxt = int(rng.choice(6, p=P[state]))
                for st, store in ((3, t3), (4, t4), (5, t5)):
                    if nxt == st and st not in times:
                        times[st] = step
                        store.append(step)
                if nxt == 2 and 2 not in times:
                    reached_s2 += 1
                    times[2] = step
                state = nxt
                if state == 5:
                    break
            hosts_list.append(len(affected))
            if len(affected) > 1:
                spread_hits += 1
            for h in affected:
                asset_hits[h] += 1
            if m % 250 == 0:
                log("Monte-Carlo", f'Сценарий "{label}": траектория {m}/{M}...')
        mean = lambda v: (float(np.mean(v)) if v else None)
        results.append(ScenarioResult(
            key=key, label=label, matrix=P,
            p_spread=spread_hits / M, p_reached_s2=reached_s2 / M,
            p_asset={h: asset_hits.get(h, 0) / M for h in HOSTS},
            mean_hosts=float(np.mean(hosts_list)) if hosts_list else 0.0,
            mean_step_s3=mean(t3), mean_step_s4=mean(t4), mean_step_s5=mean(t5),
            frac_s3=len(t3) / M, frac_s4=len(t4) / M, frac_s5=len(t5) / M,
        ))
        log("Monte-Carlo", f'Сценарий "{label}" готов: P(A распространения)={spread_hits/M:.3f}, '
                           f'среднее затронутых хостов={np.mean(hosts_list):.2f}')
    return results


def simple_paths_from(host="VM3", max_len=3):
    paths = []

    def dfs(cur, route):
        if len(route) > 1:
            paths.append(list(route))
        if len(route) - 1 >= max_len:
            return
        for nxt in HOSTS:
            if nxt not in route:
                dfs(nxt, route + [nxt])

    dfs(host, [host])
    return paths


# --------------------------------------------------------------------------
# Отчёт: ровно 3 листа, формулы Excel на ΔP, ΔALE и путях
# --------------------------------------------------------------------------
TITLE_FILL = PatternFill("solid", fgColor="1F4E78")
HDR_FILL = PatternFill("solid", fgColor="2E75B6")
SEC_FILL = PatternFill("solid", fgColor="D9E2F3")
WHITE_BOLD = Font(bold=True, color="FFFFFF")
BOLD = Font(bold=True)


def _header_block(ws, title, param_lines, last_col=12):
    last = get_column_letter(last_col)
    ws.merge_cells(f"A1:{last}1")
    c = ws["A1"]
    c.value = title
    c.font = Font(bold=True, size=14, color="FFFFFF")
    c.fill = TITLE_FILL
    for i, line in enumerate(param_lines, start=2):
        ws.merge_cells(f"A{i}:{last}{i}")
        ws[f"A{i}"].value = line
        ws[f"A{i}"].alignment = Alignment(wrap_text=True, vertical="top")
    return 2 + len(param_lines) + 1


def _section(ws, row, text, last_col=12):
    ws.merge_cells(start_row=row, start_column=1, end_row=row, end_column=last_col)
    c = ws.cell(row=row, column=1, value=text)
    c.font = BOLD
    c.fill = SEC_FILL
    return row + 1


def _table_header(ws, row, headers):
    for j, h in enumerate(headers, start=1):
        c = ws.cell(row=row, column=j, value=h)
        c.font = WHITE_BOLD
        c.fill = HDR_FILL
        c.alignment = Alignment(wrap_text=True, vertical="center", horizontal="center")
    return row + 1


def _widths(ws, widths):
    for i, w in enumerate(widths, start=1):
        ws.column_dimensions[get_column_letter(i)].width = w


def _param_lines(cfg, rules_pairs, generated_at):
    assets_line = "; ".join(
        f"{h}: {money(a['value_rub'])} руб. (EF={a['exposure_factor']}, "
        f"freq={a['frequency_per_year']}/год)" for h, a in cfg["assets"].items())
    return [
        f"Сформировано: {generated_at:%Y-%m-%d %H:%M:%S} | Интерфейсы: "
        f"{', '.join(cfg['interfaces'])} | Запрещённых пар test.xlsx: {len(rules_pairs)}",
        f"Окно: {cfg['window_sec']} с; обучение: {cfg['train_sec']} с; "
        f"z-порог |z|>{cfg['z_threshold']}; порог Isolation Forest s(x)>{cfg.get('if_threshold', 0.6)}; "
        f"Монте-Карло: M={cfg['mc_trajectories']}, шагов ≤{cfg['mc_max_steps']}, seed={cfg['mc_seed']}",
        f"Активы: {assets_line}",
        "Методы: §2.1 z-оценка и Isolation Forest раздельно; §2.2.1 матрица P; "
        "§2.2.2 Монте-Карло; §2.2.3 RiskWatch ALE. EF и частоты — экспертные (my_config.yaml).",
    ]


def write_report(report_path, monitor, cfg, results, matrices):
    # ИСПРАВЛЕНИЕ: путь храним в out_path, цикл ниже использует route,
    # а не path — иначе список пути ['VM3', ...] перезаписывал путь к файлу.
    out_path = Path(report_path)

    wb = Workbook()
    wb.remove(wb.active)
    params = _param_lines(cfg, monitor.rules_pairs, datetime.now())
    assets_order = list(cfg["assets"].keys())

    # ---------------- Лист 1 «1_Аномалии» ----------------
    ws1 = wb.create_sheet("1_Аномалии")
    r = _header_block(ws1, "1_Аномалии — аномальные окна (§ 2.1 + пары test.xlsx)",
                      params, last_col=33)
    headers1 = (["№", "Начало окна", "Конец окна", "IP источника", "Хост",
                 "Интерфейс захвата"] + FEATURE_NAMES +
                [f"z{i}" for i in range(1, 10)] +
                ["max|z|", "Признак max|z|", "Вердикт z", "Оценка IF s(x)",
                 "Флаг Isolation Forest", "Вердикт IF", "new_ip",
                 "Нарушения test.xlsx", "Приоритет"])
    r = _table_header(ws1, r, headers1)
    ws1.freeze_panes = f"A{r}"
    for n, rec in enumerate(monitor.anomalies, start=1):
        row = ([n, rec.start.strftime("%Y-%m-%d %H:%M:%S"),
                rec.end.strftime("%Y-%m-%d %H:%M:%S"), rec.src_ip, rec.host, rec.iface]
               + [float(v) for v in rec.x] + [float(v) for v in rec.z]
               + [rec.z_max, rec.z_feature, rec.z_verdict, rec.if_score, rec.if_flag,
                  rec.if_verdict, "ДА" if rec.new_ip else "НЕТ",
                  "; ".join(rec.violations) if rec.violations else "—", rec.priority])
        for j, v in enumerate(row, start=1):
            ws1.cell(row=r, column=j, value=v)
        for j in range(16, 25):
            ws1.cell(row=r, column=j).number_format = "0.00"
        ws1.cell(row=r, column=10).number_format = "0.000"
        ws1.cell(row=r, column=14).number_format = "0.0"
        ws1.cell(row=r, column=28).number_format = "0.000"
        r += 1
    if not monitor.anomalies:
        ws1.cell(row=r, column=1, value="Аномальных окон не зафиксировано")
    _widths(ws1, [5, 18, 18, 15, 8, 15] + [11] * 9 + [9] * 9 +
            [10, 18, 10, 12, 26, 10, 9, 42, 11])

    # ---------------- Лист 2 «2_Распространение» ----------------
    ws2 = wb.create_sheet("2_Распространение")
    r = _header_block(ws2, "2_Распространение — модель переходов и Монте-Карло (§ 2.2.1–2.2.2)",
                      params, last_col=12)
    r = _section(ws2, r, "А) Матрица переходов P (база, § 2.2.1); строка — текущее состояние, "
                         "столбец — следующее; сумма по строке = 1", last_col=7)
    r = _table_header(ws2, r, ["Состояние"] + [f"S{i}" for i in range(6)])
    base = matrices["base"]
    for i in range(6):
        ws2.cell(row=r, column=1, value=STATE_NAMES[i]).font = BOLD
        for j in range(6):
            c = ws2.cell(row=r, column=2 + j, value=float(base[i, j]))
            c.number_format = "0.00"
        r += 1
    r += 1
    r = _section(ws2, r, "А2) Изменённые переходы сценариев против базы; Δp — живой формулой Excel",
                 last_col=5)
    r = _table_header(ws2, r, ["Сценарий", "Переход", "p_база", "p_сценарий",
                               "Δp = p_сценарий − p_база"])
    for key, label in SCENARIOS[1:]:
        mat = matrices[key]
        for i in range(6):
            for j in range(6):
                if abs(float(mat[i, j]) - float(base[i, j])) > 1e-12:
                    ws2.cell(row=r, column=1, value=label)
                    ws2.cell(row=r, column=2, value=f"S{i}->S{j}")
                    ws2.cell(row=r, column=3, value=float(base[i, j])).number_format = "0.00"
                    ws2.cell(row=r, column=4, value=float(mat[i, j])).number_format = "0.00"
                    c = ws2.cell(row=r, column=5, value=f"=D{r}-C{r}")
                    c.number_format = "+0.00;-0.00;0.00"
                    r += 1
    r += 1
    r = _section(ws2, r, "Б) Монте-Карло (§ 2.2.2): событие A — распространение затронуло хотя бы один "
                         "хост помимо начального VM3; P(A)=m_A/M; ΔP(A) — формулой Excel против базы",
                 last_col=11)
    mc_headers = (["Сценарий", "P(A_распр)"] + [f"P затронут {h}" for h in assets_order] +
                  ["Ȳ число затронутых хостов", "Ȳ шаги до S3 обнаружение",
                   "Ȳ шаги до S4 локализация", "Ȳ шаги до S5 восстановление",
                   "ΔP(A) vs база (формула)"])
    r = _table_header(ws2, r, mc_headers)
    base_p_row = r
    for res in results:
        ws2.cell(row=r, column=1, value=res.label)
        vals = [res.p_spread] + [res.p_asset.get(h, 0.0) for h in assets_order]
        for j, v in enumerate(vals, start=2):
            c = ws2.cell(row=r, column=j, value=float(v))
            c.number_format = "0.00%"
        col = 2 + len(vals)
        ws2.cell(row=r, column=col, value=res.mean_hosts).number_format = "0.00"
        for v in (res.mean_step_s3, res.mean_step_s4, res.mean_step_s5):
            col += 1
            c = ws2.cell(row=r, column=col,
                         value=(float(v) if v is not None else "— (не достигнуто)"))
            if v is not None:
                c.number_format = "0.00"
        col += 1
        c = ws2.cell(row=r, column=col, value=f"=B{base_p_row}-B{r}")
        c.number_format = "+0.00%;-0.00%;0.00%"
        r += 1
    ws2.cell(row=r, column=1, value="Примечание: шаги посчитаны только по траекториям, "
                                    "достигшим состояния внутри лимита шагов.").alignment = \
        Alignment(wrap_text=True)
    r += 2
    r = _section(ws2, r, "В) Простые пути от VM3 длиной до 3 рёбер без повторов узлов; "
                         "наблюдение — число пакетов ребра в захвате; "
                         "P_пути = произведение q по рёбрам (формула =PRODUCT(...))", last_col=11)
    r = _table_header(ws2, r, ["№", "Путь", "Длина", "q1", "q2", "q3",
                               "P_пути =PRODUCT(q...)", "Пакетов ребро1", "Пакетов ребро2",
                               "Пакетов ребро3", "Рёбра: наблюдение / статус политики"])
    q_base = build_host_q(cfg, "base")
    for n, route in enumerate(simple_paths_from("VM3", 3), start=1):
        edges = list(zip(route, route[1:]))
        ws2.cell(row=r, column=1, value=n)
        ws2.cell(row=r, column=2, value="->".join(route))
        ws2.cell(row=r, column=3, value=len(edges))
        q_refs = []
        for k, (u, v) in enumerate(edges):
            col_q = get_column_letter(4 + k)
            q_refs.append(f"{col_q}{r}")
            c = ws2.cell(row=r, column=4 + k, value=float(q_base[u][v]))
            c.number_format = "0.00"
            ws2.cell(row=r, column=8 + k, value=int(monitor.edge_counts.get((u, v), 0)))
        c = ws2.cell(row=r, column=7, value="=PRODUCT(" + ",".join(q_refs) + ")")
        c.number_format = "0.0000"
        desc = "; ".join(
            f"{u}->{v}: пакетов={monitor.edge_counts.get((u, v), 0)}, "
            f"{'нарушение test.xlsx' if (u, v) in monitor.forbidden else 'политикой не запрещено'}"
            for u, v in edges)
        cell = ws2.cell(row=r, column=11, value=desc)
        cell.alignment = Alignment(wrap_text=True, vertical="top")
        r += 1
    _widths(ws2, [22, 12, 12, 12, 12, 12, 18, 14, 14, 14, 64])
    ws2.freeze_panes = "A6"

    # ---------------- Лист 3 «3_Финансы_RiskWatch» ----------------
    ws3 = wb.create_sheet("3_Финансы_RiskWatch")
    r = _header_block(ws3, "3_Финансы_RiskWatch — ALE по активам и сценариям (§ 2.2.3)",
                      params, last_col=8)
    r = _section(ws3, r, "ALE_{a,s} = AssetValue_a × EF_a × Frequency_a × P_{a,s}  "
                         "(SLE = AssetValue × EF); все денежные ячейки — живые формулы Excel",
                 last_col=8)
    r = _table_header(ws3, r, ["Актив", "Сценарий", "AssetValue, руб.", "EF",
                               "SLE, руб. =AV*EF", "Frequency, 1/год", "P_{a,s}",
                               "ALE_{a,s}, руб/год =AV*EF*Freq*P"])
    by_key = {res.key: res for res in results}
    ale_cells = {key: [] for key, _ in SCENARIOS}
    for host in assets_order:
        a = cfg["assets"][host]
        for key, label in SCENARIOS:
            p_as = by_key[key].p_asset.get(host, 0.0)
            ws3.cell(row=r, column=1, value=host)
            ws3.cell(row=r, column=2, value=label)
            ws3.cell(row=r, column=3, value=float(a["value_rub"])).number_format = "#,##0"
            ws3.cell(row=r, column=4, value=float(a["exposure_factor"])).number_format = "0.00"
            ws3.cell(row=r, column=5, value=f"=C{r}*D{r}").number_format = "#,##0"
            ws3.cell(row=r, column=6, value=float(a["frequency_per_year"])).number_format = "0.00"
            ws3.cell(row=r, column=7, value=float(p_as)).number_format = "0.00%"
            ws3.cell(row=r, column=8, value=f"=C{r}*D{r}*F{r}*G{r}").number_format = "#,##0.00"
            ale_cells[key].append(f"H{r}")
            r += 1
    r += 1
    r = _section(ws3, r, "Итого по сценариям: ALE_s = Σ_a ALE_{a,s}; эффект меры — формулами Excel",
                 last_col=4)
    r = _table_header(ws3, r, ["Сценарий", "ALE итого, руб/год =SUM(ALE_a)",
                               "ΔALE vs база, руб/год", "Относительное снижение, %"])
    base_total_row = r
    for key, label in SCENARIOS:
        ws3.cell(row=r, column=1, value=label)
        ws3.cell(row=r, column=2,
                 value="=SUM(" + ",".join(ale_cells[key]) + ")").number_format = "#,##0.00"
        ws3.cell(row=r, column=3, value=f"=B{base_total_row}-B{r}").number_format = "#,##0.00"
        ws3.cell(row=r, column=4,
                 value=f"=IF(B{base_total_row}=0,0,C{r}/B{base_total_row})").number_format = "0.00%"
        r += 1
    _widths(ws3, [12, 22, 18, 10, 16, 16, 12, 30])
    ws3.freeze_panes = "A6"

    out_path.parent.mkdir(parents=True, exist_ok=True)
    wb.save(out_path)
    return out_path


# --------------------------------------------------------------------------
def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Live-монитор трафика VM1: §2.1 + §2.2 + RiskWatch")
    ap.add_argument("--config", default="my_config.yaml")
    ap.add_argument("--rules", default="test.xlsx")
    ap.add_argument("--generate-report-only", action="store_true",
                    help="без захвата: тихая база и сразу отчёт (проверка формул Excel)")
    args = ap.parse_args(argv)

    cfg = load_config(args.config)
    rules_pairs, forbidden = load_rules(args.rules)
    monitor = Monitor(cfg, rules_pairs, forbidden)

    def _stop(signum, frame):
        monitor.stop_event.set()

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)

    if args.generate_report_only:
        monitor.synthesize_silent_training()
    else:
        try:
            monitor.start_capture()
        except Exception as e:
            log("ОШИБКА", f"Захват не запущен: {e}")
            return 2
        monitor.manager_thread = threading.Thread(
            target=monitor._manager, name="window-manager", daemon=True)
        monitor.manager_thread.start()
        try:
            while not monitor.stop_event.is_set():
                time.sleep(0.5)
        except KeyboardInterrupt:
            pass
        finally:
            monitor.stop_event.set()
            monitor.stop_capture()
            if monitor.manager_thread:
                monitor.manager_thread.join(timeout=5)
        if monitor.phase == "training":
            log("ОБУЧЕНИЕ", "Остановлено до конца обучения — профиль строится по собранным окнам.")
            monitor._finish_training()
        log("ЗАХВАТ", f"Пакетов увидено: {monitor.total_seen}; "
                      f"NAT (без атрибуции): {monitor.nat_seen}; "
                      f"дублей отброшено: {monitor.dedup_dropped}.")

    matrices = build_scenario_matrices(cfg)
    results = run_monte_carlo(cfg, matrices)

    for host in cfg["assets"]:
        a = cfg["assets"][host]
        log("RiskWatch", f"Рассчитываю ALE: актив {host} ({money(a['value_rub'])} руб.), "
                         f"EF={a['exposure_factor']}, частота={a['frequency_per_year']}/год...")

    # Отчёт — всегда в папке проекта (рядом с main_math.py), а не в cwd:
    report_path = PROJECT_DIR / "reports" / f"report_{datetime.now():%Y%m%d_%H%M%S}.xlsx"
    write_report(report_path, monitor, cfg, results, matrices)
    log("ОТЧЁТ", f"Сохранено: {report_path} (3 листа)")
    return 0


if __name__ == "__main__":
    sys.exit(main())