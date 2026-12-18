#!/usr/bin/env python3
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import logging
import os
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

FEED_BASE = os.environ.get("NVD_FEED_BASE", "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-")
API_URL = os.environ.get("NVD_API_URL", "https://services.nvd.nist.gov/rest/json/cves/2.0")
API_KEY = os.environ.get("NVD_API_KEY")
API_PAUSE = 0.7 if API_KEY else 6.5          # seconds between API calls (NVD rate limit)
API_MAX_RANGE = timedelta(days=119)           # the API accepts date ranges of at most 120 days
WINDOW = timedelta(days=8)                    # content window of the "modified" and "recent" feeds
OVERLAP = timedelta(hours=2)                  # safety overlap when merging API changes
MAX_AGE_FEED = timedelta(hours=3)             # modified/recent are refreshed every ~2 h by NVD
MAX_AGE_YEAR = timedelta(hours=26)            # yearly feeds are refreshed daily

log = logging.getLogger("nvd-mirror")


class Benign(Exception):
    """Feed intentionally not published; reported but not a failure."""


# --------------------------------------------------------------------------- small helpers
def make_session() -> requests.Session:
    s = requests.Session()
    retry = Retry(total=5, backoff_factor=2, allowed_methods=("GET",), respect_retry_after_header=True,
                  status_forcelist=(403, 429, 500, 502, 503, 504))      # NVD answers 403 when throttling
    s.mount("https://", HTTPAdapter(max_retries=retry))
    s.headers.update({"Cache-Control": "no-cache", "User-Agent": "nvd-hybrid-mirror/1.0"})
    return s


def parse_dt(value: str) -> datetime:
    d = datetime.fromisoformat(value)
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)      # NVD API timestamps are UTC


def parse_meta(text: str) -> dict[str, str]:
    return {k.strip(): v.strip() for k, sep, v in (ln.partition(":") for ln in text.splitlines()) if sep}


def write_atomic(path: Path, data: bytes) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)


def publish(directory: Path, name: str, gz: bytes, meta: bytes) -> None:
    write_atomic(directory / f"nvdcve-2.0-{name}.json.gz", gz)    # data first ...
    write_atomic(directory / f"nvdcve-2.0-{name}.meta", meta)     # ... .meta last


def is_year(name: str) -> bool:
    return name.isdigit()


# --------------------------------------------------------------------------- NVD API
_last_call = 0.0


def api_get(sess: requests.Session, **params) -> dict:
    global _last_call
    time.sleep(max(0.0, API_PAUSE - (time.monotonic() - _last_call)))
    _last_call = time.monotonic()
    r = sess.get(API_URL, params=params, headers={"apiKey": API_KEY} if API_KEY else {}, timeout=120)
    r.raise_for_status()
    return r.json()


def api_fmt(d: datetime) -> str:
    return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000+00:00")


def api_has_newer(sess: requests.Session, since: datetime, until: datetime) -> bool:
    d = api_get(sess, lastModStartDate=api_fmt(since), lastModEndDate=api_fmt(until), resultsPerPage=1)
    return d.get("totalResults", 0) > 0


def api_fetch(sess: requests.Session, since: datetime, until: datetime, field: str = "lastMod") -> list[dict]:
    """All CVEs whose <field> (lastMod | pub) lies in [since, until]."""
    out: list[dict] = []
    start = since
    while start < until:
        end = min(start + API_MAX_RANGE, until)
        idx = 0
        while True:
            d = api_get(sess, resultsPerPage=2000, startIndex=idx,
                        **{f"{field}StartDate": api_fmt(start), f"{field}EndDate": api_fmt(end)})
            out += d["vulnerabilities"]
            idx += d["resultsPerPage"]
            if idx >= d["totalResults"]:
                break
        start = end
    return out


# --------------------------------------------------------------------------- official feeds
@dataclass
class Official:
    fdate: datetime          # lastModifiedDate from .meta
    vulns: list[dict]
    gz: bytes                # original bytes (for passthrough)
    meta: bytes


def load_official(sess: requests.Session, name: str) -> Official:
    """Download and validate one official feed (sha256 from .meta, declared record count)."""
    mr = sess.get(f"{FEED_BASE}{name}.meta", timeout=60)
    mr.raise_for_status()
    meta = parse_meta(mr.text)
    gr = sess.get(f"{FEED_BASE}{name}.json.gz", timeout=900)
    gr.raise_for_status()

    raw = gzip.decompress(gr.content)
    if hashlib.sha256(raw).hexdigest().upper() != meta["sha256"].upper():
        raise ValueError("sha256 of .json.gz does not match .meta (republish in progress?)")
    doc = json.loads(raw)
    vulns = doc["vulnerabilities"]
    declared = doc.get("totalResults", len(vulns))
    if declared != len(vulns):
        raise ValueError(f"feed declares {declared} records but contains {len(vulns)}")
    return Official(parse_dt(meta["lastModifiedDate"]), vulns, gr.content, mr.content)


def keep(name: str, vuln: dict, cutoff: datetime) -> bool:
    c = vuln["cve"]
    if name == "modified":
        return parse_dt(c["lastModified"]) >= cutoff
    if name == "recent":
        return parse_dt(c["published"]) >= cutoff
    return c["id"].startswith(f"CVE-{name}-")                     # yearly feed: by CVE id year


def merge(name: str, vulns: list[dict], changes: list[dict], cutoff: datetime) -> list[dict]:
    by_id = {v["cve"]["id"]: v for v in vulns}
    for v in changes:
        old = by_id.get(v["cve"]["id"])
        if keep(name, v, cutoff) and (
                old is None or parse_dt(v["cve"]["lastModified"]) >= parse_dt(old["cve"]["lastModified"])):
            by_id[v["cve"]["id"]] = v
    return [v for v in by_id.values() if keep(name, v, cutoff)]


def build(vulns: list[dict], stamp: datetime) -> tuple[bytes, bytes]:
    """Serialize vulnerabilities into a feed-compatible (.json.gz, .meta) pair."""
    vulns = sorted(vulns, key=lambda v: v["cve"]["id"])
    doc = {"resultsPerPage": len(vulns), "startIndex": 0, "totalResults": len(vulns),
           "format": "NVD_CVE", "version": "2.0",
           "timestamp": stamp.strftime("%Y-%m-%dT%H:%M:%S.000"), "vulnerabilities": vulns}
    raw = json.dumps(doc, separators=(",", ":")).encode()
    gz = gzip.compress(raw, 6)
    meta = (f"lastModifiedDate:{stamp.astimezone(timezone.utc).isoformat(timespec='seconds')}\r\n"
            f"size:{len(raw)}\r\nzipSize:0\r\ngzSize:{len(gz)}\r\n"
            f"sha256:{hashlib.sha256(raw).hexdigest().upper()}\r\n").encode()
    return gz, meta


# --------------------------------------------------------------------------- live feeds
def is_lagging(sess: requests.Session, name: str, feed: Official, now: datetime) -> bool:
    """Feed is older than allowed AND the API knows about newer changes."""
    if now - feed.fdate <= (MAX_AGE_YEAR if is_year(name) else MAX_AGE_FEED):
        return False
    try:
        lagging = api_has_newer(sess, feed.fdate, now)
    except Exception as e:  # noqa: BLE001
        log.warning("%s: API probe failed, freshness unknown: %s", name, e)
        return False
    log.log(logging.WARNING if lagging else logging.INFO, "%s: feed from %s is old, API %s", name,
            feed.fdate.isoformat(), "has newer data" if lagging else "has nothing newer")
    return lagging


def mirror_live(sess: requests.Session, names: list[str], out: Path, now: datetime,
                year_now: int) -> dict[str, str | Exception]:
    """Returns {feed: status} or {feed: Exception} for feeds that were skipped."""
    cutoff = now - WINDOW
    official: dict[str, Official | Exception] = {}
    for n in names:
        try:
            official[n] = load_official(sess, n)
            log.info("%s: official feed OK (%s, %d records)", n, official[n].fdate.isoformat(),
                     len(official[n].vulns))
        except Exception as e:  # noqa: BLE001 - any failure means "feed unusable"
            log.warning("%s: official feed unusable: %s", n, e)
            official[n] = e

    lagging = [n for n, f in official.items() if isinstance(f, Official) and is_lagging(sess, n, f, now)]
    changes = None
    if lagging:
        since = min(official[n].fdate for n in lagging) - OVERLAP
        try:
            changes = api_fetch(sess, since, now)
            log.info("API: %d changed CVEs since %s", len(changes), since.isoformat())
        except Exception as e:  # noqa: BLE001
            log.error("API fetch failed, lagging feeds are published as they are: %s", e)

    def one(n: str) -> str:
        f = official[n]
        if isinstance(f, Exception):                              # official feed unusable
            if n in ("modified", "recent"):
                vulns = api_fetch(sess, cutoff, now, "lastMod" if n == "modified" else "pub")
                publish(out, n, *build(vulns, now))
                return f"rebuilt from API ({len(vulns)} records)"
            if (n == str(year_now) and isinstance(f, requests.HTTPError)
                    and f.response is not None and f.response.status_code == 404):
                raise Benign("not published by NVD yet (404)")
            raise RuntimeError(f"yearly feed cannot be rebuilt from the API, keeping previous file ({f})")
        if n in lagging and changes is not None:
            merged = merge(n, f.vulns, changes, cutoff)
            publish(out, n, *build(merged, now))
            return f"merged ({len(merged)} records)"
        publish(out, n, f.gz, f.meta)
        return "STALE passthrough (API unavailable)" if n in lagging else "passthrough"

    return {n: attempt(one, n) for n in names}


# --------------------------------------------------------------------------- static (historical) years
def sync_static(sess: requests.Session, name: str, static_dir: Path, out: Path) -> str:
    """Download a historical year only when its official sha256 differs from the local copy."""
    gz_path = static_dir / f"nvdcve-2.0-{name}.json.gz"
    meta_path = static_dir / f"nvdcve-2.0-{name}.meta"
    local = None
    try:
        m = parse_meta(meta_path.read_text())
        if gz_path.stat().st_size == int(m["gzSize"]):
            local = m["sha256"].upper()
    except (OSError, KeyError, ValueError):
        pass

    status = "unchanged"
    try:
        r = sess.get(f"{FEED_BASE}{name}.meta", timeout=60)
        r.raise_for_status()
        if parse_meta(r.text)["sha256"].upper() != local:
            feed = load_official(sess, name)
            publish(static_dir, name, feed.gz, feed.meta)
            (static_dir / ".changed").touch()                     # tells CI to save the cache
            status = "updated" if local else "downloaded"
    except Exception as e:  # noqa: BLE001
        if local is None:
            raise                                                 # nothing to fall back to
        log.warning("%s: official feed unavailable, keeping previous copy: %s", name, e)
        status = "kept previous copy (official feed unavailable)"

    if static_dir.resolve() != out.resolve():
        for p in (gz_path, meta_path):                            # .json.gz first, .meta last
            write_atomic(out / p.name, p.read_bytes())
    return status


# --------------------------------------------------------------------------- main
def attempt(fn, *args) -> str | Exception:
    """Run fn; a Benign exception becomes a plain status, any other exception is returned."""
    try:
        return fn(*args)
    except Benign as e:
        return f"skipped: {e}"
    except Exception as e:  # noqa: BLE001
        return e


def expand_feeds(spec: str, year_now: int, first_year: int) -> list[str]:
    names: list[str] = []
    for tok in (t.strip() for t in spec.split(",") if t.strip()):
        names += (["modified", "recent"] + [str(y) for y in range(first_year, year_now + 1)]
                  if tok == "all" else [tok])
    return list(dict.fromkeys(names))


def main() -> int:
    now = datetime.now(timezone.utc)                              # run start = output timestamp
    ap = argparse.ArgumentParser(description="Hybrid NVD 2.0 feed mirror (official feed first, API fallback)")
    ap.add_argument("--out", default="out", help="output directory (default: out)")
    ap.add_argument("--static-dir", help="where historical years persist between runs (default: --out)")
    ap.add_argument("--feeds", default="all",
                    help="comma separated: all | modified | recent | <year> (default: all)")
    ap.add_argument("--first-year", type=int, default=2002, help="first year for 'all' (default: 2002)")
    args = ap.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    if not API_KEY:
        log.warning("NVD_API_KEY is not set - API calls are limited to ~1 request / 6.5 s")

    out = Path(args.out)
    static_dir = Path(args.static_dir) if args.static_dir else out
    out.mkdir(parents=True, exist_ok=True)
    static_dir.mkdir(parents=True, exist_ok=True)

    names = expand_feeds(args.feeds, now.year, args.first_year)
    static = [n for n in names if is_year(n) and int(n) < now.year]
    live = [n for n in names if n not in static]

    sess = make_session()
    results = mirror_live(sess, live, out, now, now.year)
    results.update({n: attempt(sync_static, sess, n, static_dir, out) for n in static})

    failed = False
    for n, res in results.items():
        if isinstance(res, Exception):
            failed = True
            log.error("%s -> SKIPPED: %s", n, res)
        else:
            log.info("%s -> %s", n, res)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
