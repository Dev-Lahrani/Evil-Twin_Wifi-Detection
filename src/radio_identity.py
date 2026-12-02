"""Physical-layer identity evidence for access points.

An attacker can copy an SSID, BSSID, channel and security mode in seconds. These signals
come from the transmitter hardware itself and are much harder to fake:

  R-08  Two transmitters behind one BSSID. Every beacon carries the AP's TSF clock
        (microseconds since it booted). One radio gives one steady offset between its TSF
        and our clock. A clone using the same BSSID gives a second offset, so the
        beacons interleave between two offset clusters.
  R-09  Radio fingerprint: a hash of the beacon's information-element layout, rates and
        capabilities. Tools like hostapd/airbase-ng rarely match a consumer router's exact set.
        A trusted network can be pinned to this instead of its BSSID, which survives
        BSSID randomisation (Android/iOS hotspots).
  R-10  Hardware clock skew: each crystal oscillator runs a few ppm fast or slow, and
        that rate is stable per device. Two BSSIDs with clearly different skew are
        different physical radios, whatever they advertise.
  R-11  Deauthentication/disassociation bursts: the usual first step of an evil-twin
        attack (kick clients off the real AP so they reconnect to the fake one).
"""

import hashlib
import json
import re
import threading
from collections import deque

TSF_CLUSTER_TOLERANCE_US = 1_000_000   # offsets within 1 s belong to the same transmitter
CLONE_WINDOW_SECONDS = 180             # evidence window for interleaving
CLONE_MIN_SWITCHES = 4                 # A→B→A→B: a reboot causes only one switch
CLONE_MIN_SAMPLES = 3                  # beacons per transmitter inside the window
MAX_SOURCES_PER_BSSID = 8              # guards against APs that send garbage TSF values
SKEW_MIN_SPAN_SECONDS = 300            # regression needs a long baseline to beat USB jitter
SKEW_MAX_SAMPLES = 600
SKEW_DISTINCT_PPM = 10                 # beyond this, two clocks are different hardware
DEAUTH_WINDOW_SECONDS = 10
DEAUTH_BURST_FRAMES = 10
DEAUTH_ALERT_COOLDOWN_SECONDS = 300
FINGERPRINT_PATTERN = re.compile(r"^[0-9a-f]{12}$")

# Elements whose content changes in normal operation are excluded, along with the SSID
# so that virtual APs on one radio share a fingerprint. Elements in CONTENT_ELEMENTS are
# hashed by content; everything else by ID and order only.
EXCLUDED_ELEMENTS = {0, 3, 5, 6, 11, 37, 40, 42, 60, 61, 192}
CONTENT_ELEMENTS = {1, 7, 45, 48, 50, 70, 127, 191}


def radio_fingerprint(elements, beacon_interval=None, capabilities=None):
    """12-hex-digit hash of a beacon's stable layout. `elements` is a list of (id, bytes)."""
    layout = []
    for element_id, info in elements:
        if element_id in EXCLUDED_ELEMENTS:
            continue
        if element_id in CONTENT_ELEMENTS:
            layout.append([element_id, info.hex()])
        elif element_id == 221:
            layout.append([221, info[:4].hex()])        # vendor OUI + type
        elif element_id == 255:
            layout.append([255, info[:1].hex()])        # extension element ID
        else:
            layout.append([element_id])
    cap_bits = None if capabilities is None else int(capabilities) & 0x0011   # ESS + privacy
    material = json.dumps([layout, beacon_interval, cap_bits], separators=(",", ":"))
    return hashlib.sha256(material.encode()).hexdigest()[:12]


def fingerprint_trusted(network, fingerprint):
    expected = network.get("fingerprint") if network else None
    return bool(expected and fingerprint and expected == fingerprint)


def valid_fingerprint(value):
    return isinstance(value, str) and bool(FINGERPRINT_PATTERN.fullmatch(value))


def _skew_ppm(samples):
    """Least-squares slope of (TSF - local clock) over time, in µs/s = ppm."""
    if len(samples) < 10 or samples[-1][0] - samples[0][0] < SKEW_MIN_SPAN_SECONDS:
        return None
    t0, o0 = samples[0]
    xs = [t - t0 for t, _ in samples]
    ys = [o - o0 for _, o in samples]
    mean_x = sum(xs) / len(xs)
    mean_y = sum(ys) / len(ys)
    denominator = sum((x - mean_x) ** 2 for x in xs)
    if not denominator:
        return None
    slope = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, ys)) / denominator
    return round(slope, 1)


class RadioIdentity:
    def __init__(self):
        self.lock = threading.Lock()
        self.records = {}
        self.deauth = {}
        self.deauth_alerted = {}

    def observe(self, bssid, ssid, tsf, arrival, fingerprint=None):
        """Record one beacon/probe response and return the evidence for this BSSID."""
        bssid = bssid.lower()
        with self.lock:
            record = self.records.setdefault(bssid, {
                "ssid": ssid, "sources": [], "last_source": None, "switches": deque(),
                "next_id": 0, "fingerprint": None,
            })
            if ssid:
                record["ssid"] = ssid
            if fingerprint:
                record["fingerprint"] = fingerprint
            if tsf:
                self._add_tsf(record, int(tsf) - arrival * 1e6, arrival, fingerprint)
            return self._evidence(record, arrival)

    def _add_tsf(self, record, offset, arrival, fingerprint):
        sources = record["sources"]
        candidates = [s for s in sources if abs(s["offset"] - offset) < TSF_CLUSTER_TOLERANCE_US]
        source = min(candidates, key=lambda s: abs(s["offset"] - offset)) if candidates else None
        if source is None:
            source = {"id": record["next_id"], "offset": offset, "recent": deque(),
                      "samples": deque(maxlen=SKEW_MAX_SAMPLES), "fingerprints": {}}
            record["next_id"] += 1
            sources.append(source)
            if len(sources) > MAX_SOURCES_PER_BSSID:
                older = [s for s in sources if s is not source]
                sources.remove(min(older, key=lambda s: s["recent"][-1] if s["recent"] else 0))
        source["offset"] = offset          # follow slow drift
        source["recent"].append(arrival)
        source["samples"].append((arrival, offset))
        if fingerprint:
            source["fingerprints"][fingerprint] = arrival
        if record["last_source"] is not None and record["last_source"] != source["id"]:
            record["switches"].append(arrival)
        record["last_source"] = source["id"]
        horizon = arrival - CLONE_WINDOW_SECONDS
        while record["switches"] and record["switches"][0] < horizon:
            record["switches"].popleft()
        for item in sources:
            while item["recent"] and item["recent"][0] < horizon:
                item["recent"].popleft()
        record["sources"] = [item for item in sources if item["recent"]]

    def _evidence(self, record, now):
        horizon = now - CLONE_WINDOW_SECONDS
        live = [s for s in record["sources"] if len(s["recent"]) >= CLONE_MIN_SAMPLES]
        clone = len(live) >= 2 and len(record["switches"]) >= CLONE_MIN_SWITCHES
        fingerprints = sorted({fp for s in live for fp, seen in s["fingerprints"].items() if seen >= horizon})
        dominant = max(record["sources"], key=lambda s: len(s["samples"]), default=None)
        skew = _skew_ppm(dominant["samples"]) if dominant else None
        public = {"tsf_sources": len(live) or None, "clock_skew_ppm": skew,
                  "radio_fingerprint": record["fingerprint"]}
        return {
            "clone": clone,
            "sources": len(live),
            "switches": len(record["switches"]),
            "source_skews": [x for x in (_skew_ppm(s["samples"]) for s in live) if x is not None],
            "fingerprints": fingerprints,
            "fingerprint": record["fingerprint"],
            "skew_ppm": skew,
            "public": {key: value for key, value in public.items() if value is not None},
        }

    def skew(self, bssid):
        with self.lock:
            record = self.records.get(bssid.lower())
            if not record or not record["sources"]:
                return None
            return _skew_ppm(max(record["sources"], key=lambda s: len(s["samples"]))["samples"])

    def fingerprint(self, bssid):
        with self.lock:
            record = self.records.get(bssid.lower())
            return record["fingerprint"] if record else None

    def ssid(self, bssid):
        with self.lock:
            record = self.records.get(bssid.lower())
            return record["ssid"] if record else ""

    def observe_deauth(self, bssid, arrival):
        """Count a deauth/disassoc frame. Returns the burst size once per cooldown when it crosses the threshold."""
        bssid = bssid.lower()
        with self.lock:
            frames = self.deauth.setdefault(bssid, deque())
            frames.append(arrival)
            while frames and frames[0] < arrival - DEAUTH_WINDOW_SECONDS:
                frames.popleft()
            if len(frames) >= DEAUTH_BURST_FRAMES and arrival - self.deauth_alerted.get(bssid, float("-inf")) >= DEAUTH_ALERT_COOLDOWN_SECONDS:
                self.deauth_alerted[bssid] = arrival
                return len(frames)
        return None
