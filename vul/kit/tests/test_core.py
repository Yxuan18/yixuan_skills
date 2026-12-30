#!/usr/bin/env python3
"""In-process core tests for vul kit (stdlib only; no network).

These complement tests/run-tests.sh (black-box CLI tests): streaming PCAP
probe, NVD cache (TTL/ETag/corruption/migration), NVD module split/filter,
atomic writes/faults, auto metadata/candidate/README updates, evidence archive
streaming, single-process spawn counts and docker fast paths.
"""
import contextlib
import hashlib
import http.server
import importlib.util
import io
import json
import os
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
KIT = os.path.dirname(HERE)
SCRIPTS = os.path.join(KIT, "scripts")
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import vul_common  # noqa: E402
import vulctl  # noqa: E402
import cveorg_search  # noqa: E402
import nvd_cache  # noqa: E402
import nvd_http  # noqa: E402
import nvd_parse  # noqa: E402
import nvd_policy  # noqa: E402


PASS = 0
FAIL = 0


def check(desc, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [ok]   {desc}")
    else:
        FAIL += 1
        print(f"  [FAIL] {desc}" + (f" :: {detail}" if detail else ""))


def run_test(name, fn):
    try:
        fn()
    except Exception as e:  # noqa: BLE001
        global FAIL
        FAIL += 1
        print(f"  [FAIL] {name} raised {type(e).__name__}: {e}")


class Env:
    def __init__(self, **kw):
        self.kw = kw
        self.old = {}

    def __enter__(self):
        for k, v in self.kw.items():
            self.old[k] = os.environ.get(k)
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = str(v)
        return self

    def __exit__(self, *a):
        for k, v in self.old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def classic_bytes(payloads, endian="<"):
    out = bytearray(struct.pack(endian + "IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0,
                                65535, 1))
    for i, p in enumerate(payloads):
        out += struct.pack(endian + "IIII", i, 0, len(p), len(p))
        out += p
    return bytes(out)


def pcapng_block_le(payloads):
    out = bytearray(struct.pack("<IIIHHqI", 0x0A0D0D0A, 28, 0x1A2B3C4D,
                                1, 0, -1, 28))
    out += struct.pack("<IIHHI", 1, 20, 1, 0, 65535)
    out += struct.pack("<I", 20)
    for i, p in enumerate(payloads):
        pad = (4 - len(p) % 4) % 4
        total = 32 + len(p) + pad
        out += struct.pack("<IIIIIII", 6, total, 0, 0, i, len(p), len(p))
        out += p + b"\x00" * pad
        out += struct.pack("<I", total)
    return bytes(out)


def pcapng_section_be(payloads):
    out = bytearray(struct.pack(">IIIHHqI", 0x0A0D0D0A, 28, 0x1A2B3C4D,
                                1, 0, -1, 28))
    for i, p in enumerate(payloads):
        pad = (4 - len(p) % 4) % 4
        total = 32 + len(p) + pad
        out += struct.pack(">IIIIIII", 6, total, 0, 0, i, len(p), len(p))
        out += p + b"\x00" * pad
        out += struct.pack(">I", total)
    return bytes(out)


def test_pcap_probe():
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "a.pcap")
        data = classic_bytes([b"hello NEEDLE-1", b"second"])
        open(p, "wb").write(data)
        res = vul_common.pcap_probe(p, ["NEEDLE-1", "MISSING"])
        check("pcap_probe classic sha256", res["sha256"] ==
              hashlib.sha256(data).hexdigest())
        check("pcap_probe classic packets=2", res["packets"] == 2)
        check("pcap_probe needle hit/miss",
              res["contains"] == {"NEEDLE-1": True, "MISSING": False})

        pb = os.path.join(d, "b.pcap")
        data_be = classic_bytes([b"BIG-ENDIAN-NEEDLE"], endian=">")
        open(pb, "wb").write(data_be)
        res = vul_common.pcap_probe(pb, [b"BIG-ENDIAN-NEEDLE"])
        check("pcap_probe classic big-endian", res["packets"] == 1 and
              res["contains"][b"BIG-ENDIAN-NEEDLE"] is True)

        # pcapng: little-endian section + second big-endian section (endian flip)
        pg = os.path.join(d, "c.pcapng")
        raw = pcapng_block_le([b"AAAA"]) + pcapng_section_be([b"BBBB", b"CCCC"])
        open(pg, "wb").write(raw)
        res = vul_common.pcap_probe(pg, ["AAAA", "BBBB", "CCCC"])
        check("pcap_probe pcapng multi-section endian flip packets=3",
              res["packets"] == 3, str(res))
        check("pcap_probe pcapng needles across sections",
              all(res["contains"].values()), str(res["contains"]))

        # truncated / malformed / header only
        tr = os.path.join(d, "trunc")
        open(tr, "wb").write(b"\xd4\xc3\xb2\xa1" + b"\x00" * 8)
        check("pcap_probe truncated -> packets None",
              vul_common.pcap_probe(tr)["packets"] is None)
        ho = os.path.join(d, "hdr")
        open(ho, "wb").write(classic_bytes([]))
        check("pcap_probe header-only valid -> 0 packets",
              vul_common.pcap_probe(ho)["packets"] == 0)
        bad = os.path.join(d, "bad")
        open(bad, "wb").write(b"not a pcap at all..............")
        check("pcap_probe unknown magic -> packets None",
              vul_common.pcap_probe(bad)["packets"] is None)
        check("pcap_probe missing file -> None",
              vul_common.pcap_probe(os.path.join(d, "nope")) is None)

        # needle straddling the 1 MiB streaming chunk boundary
        big = bytearray(classic_bytes([]))
        needle = b"BOUNDARY-NONCE-123"
        payload = bytearray(b"A" * ((1 << 20) + 128))
        idx = (1 << 20) - 2 - 24 - 16  # absolute offset boundary - 2
        payload[idx:idx + len(needle)] = needle
        big += struct.pack("<IIII", 0, 0, len(payload), len(payload))
        big += payload
        bp = os.path.join(d, "big.pcap")
        open(bp, "wb").write(big)
        res = vul_common.pcap_probe(bp, [needle])
        check("pcap_probe needle across 1MiB chunk boundary",
              res["contains"][needle] is True and res["packets"] == 1)
        check("pcap_packets fallback agrees", vul_common.pcap_packets(bp) == 1)


def test_cache_basic_and_ttl():
    with tempfile.TemporaryDirectory() as d:
        with Env(VUL_NVD_CACHE_DIR=d, VUL_NVD_CACHE_TTL="10",
                 VUL_NVD_CACHE_DISABLE=None):
            url = "https://nvd.nist.gov/vuln/search?keyword=x"
            check("cache save ok", nvd_cache.save(
                url, "body-1", etag='"e1"', last_modified="LM1",
                now=1000, ttl=10))
            e = nvd_cache.lookup(url, now=1005)
            check("cache fresh hit", e and e["fresh"] and
                  e["body"] == "body-1" and e["etag"] == '"e1"')
            e2 = nvd_cache.lookup(url, now=1020)
            check("cache stale but still returned for revalidation",
                  e2 and not e2["fresh"] and e2["body"] == "body-1")
            check("conditional headers",
                  nvd_cache.conditional_headers(e) == {
                      "If-None-Match": '"e1"', "If-Modified-Since": "LM1"})
            nvd_cache.refresh(url, e, etag='"e2"', last_modified="LM2",
                              now=1020, ttl=10)
            e3 = nvd_cache.lookup(url, now=1025)
            check("cache refresh updates TTL/validators",
                  e3["fresh"] and e3["etag"] == '"e2"' and
                  e3["body"] == "body-1")

            # corrupt JSON -> discarded, miss
            path = nvd_cache.cache_path(url)
            open(path, "w").write("{broken json")
            check("cache corrupt JSON -> miss", nvd_cache.lookup(url) is None)
            check("cache corrupt file removed", not os.path.exists(path))

            # checksum mismatch -> treated corrupt
            nvd_cache.save(url, "body-2", now=1000, ttl=10)
            raw = json.load(open(path, encoding="utf-8"))
            raw["body"] = "tampered"
            json.dump(raw, open(path, "w", encoding="utf-8"))
            check("cache sha mismatch -> miss", nvd_cache.lookup(url) is None)
            check("cache sha mismatch removed", not os.path.exists(path))

            # legacy v1 migration
            legacy = {"cache_version": 1, "url": url, "body": "legacy",
                      "fetched_at": 1000}
            json.dump(legacy, open(path, "w", encoding="utf-8"))
            with Env(VUL_NVD_CACHE_TTL="50"):
                e = nvd_cache.lookup(url, now=1010)
            check("cache v1 migrated and fresh",
                  e and e["cache_version"] == 2 and e["body"] == "legacy"
                  and e["fresh"])
            migrated = json.load(open(path, encoding="utf-8"))
            check("cache v1 file upgraded on disk",
                  migrated.get("cache_version") == 2)

            # unknown future version -> miss, file kept
            json.dump({"cache_version": 99, "url": url},
                      open(path, "w", encoding="utf-8"))
            check("cache unknown version -> miss",
                  nvd_cache.lookup(url) is None)
            check("cache unknown version not deleted", os.path.exists(path))

        with Env(VUL_NVD_CACHE_DIR=d, VUL_NVD_CACHE_TTL="0"):
            path = nvd_cache.cache_path(url)
            try:
                os.unlink(path)
            except OSError:
                pass
            check("TTL=0 disables cache lookup/save",
                  nvd_cache.lookup(url) is None and
                  not nvd_cache.save(url, "x"))
            check("TTL=0 writes no file", not os.path.exists(path))


def test_cache_http_flow_and_api_key():
    with tempfile.TemporaryDirectory() as d:
        url = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-1"
        calls = []
        secret = "SUPER-SECRET-API-KEY-123"

        def fake_req(url, timeout, max_bytes, accept, extra_headers=None):
            calls.append({"url": url, "extra": extra_headers})
            if len(calls) == 1:
                return {"status": 200, "body": '{"v":1}', "etag": '"v1"',
                        "last_modified": "L1", "headers": {}}
            if len(calls) == 2:
                return {"status": 304, "body": "", "etag": '"v1"',
                        "last_modified": "L1", "headers": {}}
            return {"status": 200, "body": '{"v":2}', "etag": '"v2"',
                    "last_modified": "L2", "headers": {}}

        cache_file = None
        with Env(VUL_NVD_CACHE_DIR=d, VUL_NVD_CACHE_TTL="86400",
                 VUL_NVD_CACHE_DISABLE=None, NVD_API_KEY=secret,
                 VUL_NVD_OFFLINE=None):
            with mock.patch.object(nvd_http, "_http_request", side_effect=fake_req):
                b1 = nvd_http.fetch_text("api-detail", url, 30, 1 << 20,
                                         "application/json")
                check("fetch_text network miss caches body", b1 == '{"v":1}')
                cache_file = nvd_cache.cache_path(url)
                check("cache file created", os.path.isfile(cache_file))
                b2 = nvd_http.fetch_text("api-detail", url, 30, 1 << 20,
                                         "application/json")
                check("fetch_text fresh cache avoids network",
                      b2 == '{"v":1}' and len(calls) == 1)
                blob = open(cache_file, encoding="utf-8").read()
                check("API key never stored in cache", secret not in blob)

                # force stale -> conditional request -> 304 refreshes TTL
                raw = json.load(open(cache_file, encoding="utf-8"))
                raw["expires_at"] = 0
                json.dump(raw, open(cache_file, "w", encoding="utf-8"))
                b3 = nvd_http.fetch_text("api-detail", url, 30, 1 << 20,
                                         "application/json")
                check("stale -> 304 returns cached body",
                      b3 == '{"v":1}' and len(calls) == 2)
                check("304 request sent If-None-Match",
                      calls[1]["extra"].get("If-None-Match") == '"v1"')
                raw = json.load(open(cache_file, encoding="utf-8"))
                check("304 refresh extended expires_at",
                      raw["expires_at"] > time.time())

                # stale again -> 200 replaces body
                raw["expires_at"] = 0
                json.dump(raw, open(cache_file, "w", encoding="utf-8"))
                b4 = nvd_http.fetch_text("api-detail", url, 30, 1 << 20,
                                         "application/json")
                check("stale -> 200 updates cache",
                      b4 == '{"v":2}' and len(calls) == 3)
                raw = json.load(open(cache_file, encoding="utf-8"))
                check("cache replaced body/etag",
                      raw["body"] == '{"v":2}' and raw["etag"] == '"v2"')
                check("API key still absent from cache",
                      secret not in open(cache_file, encoding="utf-8").read())

            # offline fixture always bypasses cache (even if fresh cached)
            fix = os.path.join(d, "fixture.json")
            open(fix, "w").write('{"offline":true}')
            cached_before = open(cache_file, encoding="utf-8").read()
            with Env(VUL_NVD_OFFLINE="1",
                     VUL_NVD_FIXTURE_API_DETAIL=fix), \
                    mock.patch.object(nvd_http, "_http_request",
                                      side_effect=AssertionError("network")):
                out = nvd_http.fetch_text("api-detail", url, 30, 1 << 20,
                                          "application/json")
            check("offline fixture bypasses cache",
                  out == '{"offline":true}' and
                  open(cache_file, encoding="utf-8").read() == cached_before)

            # 304 without cached entry -> FetchError
            with mock.patch.object(nvd_http, "_http_request",
                                   return_value={"status": 304, "body": "",
                                                 "etag": "", "last_modified": "",
                                                 "headers": {}}):
                try:
                    nvd_http.fetch_text("html", "https://nvd.nist.gov/x",
                                        30, 1 << 20, "text/html")
                    ok304 = False
                except nvd_http.FetchError as e:
                    ok304 = "304" in str(e)
            check("304 without cache -> FetchError", ok304)

            # 429 explicit handling with Retry-After
            class FakeOpener:
                def open(self, req, timeout=None):
                    raise make_429()
            with mock.patch.object(nvd_http.urllib.request, "build_opener",
                                   return_value=FakeOpener()):
                try:
                    nvd_http.http_get("https://nvd.nist.gov/x", 5, 100, "*/*")
                    msg = ""
                except nvd_http.FetchError as e:
                    msg = str(e)
            check("HTTP 429 explicit message includes Retry-After",
                  "429" in msg and "Retry-After=7" in msg
                  and "不自动重试" in msg, msg)


def make_429(url="https://nvd.nist.gov/x"):
    import urllib.error
    return urllib.error.HTTPError(url, 429, "Too Many Requests",
                                  {"Retry-After": "7"}, None)


def test_cveorg_http_security():
    import urllib.request
    secret = "SECRET-NVD-KEY-FOR-HEADER-TEST"
    captured = []

    class FakeResp:
        status = 200
        headers = {"Content-Type": "application/json"}

        def read(self, n=None):
            return b'{"ok":true}'

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    class FakeOpener:
        def open(self, req, timeout=None):
            captured.append(req)
            return FakeResp()

    def header(req, name):
        for store in (req.headers, req.unredirected_hdrs):
            for k, v in store.items():
                if k.lower() == name.lower():
                    return v
        return None

    with Env(NVD_API_KEY=secret):
        with mock.patch.object(nvd_http.urllib.request, "build_opener",
                               return_value=FakeOpener()):
            body = nvd_http.http_get(
                "https://www.cve.org/restapiv1/search", 5, 1024,
                "application/json", method="POST",
                request_body='{"query":"x"}')
            api_body = nvd_http.http_get(
                "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-1",
                5, 1024, "application/json")
    check("CVE.org POST sends body without NVD API key",
          body == '{"ok":true}' and len(captured) == 2
          and captured[0].get_method() == "POST"
          and captured[0].data == b'{"query":"x"}'
          and header(captured[0], "Content-Type") == "application/json"
          and header(captured[0], "apiKey") is None,
          str((captured[0].get_method(), captured[0].data,
               captured[0].headers)))
    check("NVD API request still carries apiKey",
          api_body == '{"ok":true}'
          and header(captured[1], "apiKey") == secret,
          str(captured[1].headers))

    handler = nvd_http._SafeRedirectHandler()
    req = urllib.request.Request(
        "https://services.nvd.nist.gov/rest/json/cves/2.0",
        headers={"apiKey": secret, "User-Agent": "test"})
    new_req = handler.redirect_request(
        req, None, 302, "Found",
        {"Location": "https://nvd.nist.gov/vuln/detail/CVE-2026-1"},
        "https://nvd.nist.gov/vuln/detail/CVE-2026-1")
    check("redirect strips apiKey off API host",
          new_req is not None and header(new_req, "apiKey") is None,
          str(getattr(new_req, "headers", None)))


def test_nvd_split_and_filter():
    import nvd_search
    check("nvd_search re-exports public symbols",
          all(hasattr(nvd_search, n) for n in (
              "check_url", "_SafeRedirectHandler", "FetchError", "parse_cpe",
              "parse_web_ids", "evaluate_candidates", "write_candidate_doc",
              "fetch_text", "http_get", "scan_project", "ver_cmp")))
    check("module split imports",
          nvd_parse.norm_product("dir-816l_firmware") == "dir-816l" and
          nvd_parse.norm_vendor("D-Link") == "d-link")
    cpe = nvd_parse.parse_cpe("cpe:2.3:o:dlink:dir-816l_firmware:2.06b01:*:*:*:*:*:*:*")
    check("parse_cpe fields", cpe and cpe["vendor"] == "dlink" and
          cpe["product"] == "dir-816l_firmware")
    check("version compare", nvd_parse.ver_cmp("2.06b01", "2.06b02") < 0)
    cm = dict(cpe, version_start_incl="2.00", version_end_incl="2.06b01")
    check("cpe range match",
          nvd_parse.cpe_version_status(cm, "2.06b01") == "match" and
          nvd_parse.cpe_version_status(cm, "9.99") == "mismatch")
    rec = {
        "published": "2026-01-01", "vuln_status": "Analyzed",
        "description": "",
        "cvss": {"score": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                 "av": "N"},
        "cpes": [dict(cpe)],
    }
    cands, selected = nvd_policy.evaluate_candidates(
        ["CVE-2026-200001"], {"CVE-2026-200001": rec},
        {"seed": "CVE-2026-199999", "existing_ids": set(),
         "seed_products": {("dlink", "dir-816l")},
         "manifest_version": "2.06b01", "same_product_only": True,
         "av_network_only": True, "max_candidates": 5, "degraded": ""})
    check("filter selects AV:N same-product version match",
          selected == ["CVE-2026-200001"] and
          cands[0]["reason"] == "same-product,av:N,version=match",
          str(cands))

    # Seed has no CPE (e.g. VulDB-only/unanalyzed): keyword fallback must still
    # filter deterministically without claiming an exact CPE match.
    toks = nvd_policy.keyword_tokens("TOTOLINK X6000R")
    check("keyword tokens normalize punctuation/case",
          toks == ["totolink", "x6000r"] and
          nvd_policy.keyword_tokens("D-Link DIR-816L") == ["dlink", "dir816l"] and
          nvd_policy.keyword_tokens("X") == [],
          str(toks))
    cpe_toto = nvd_parse.parse_cpe(
        "cpe:2.3:o:totolink:x6000r_firmware:1.0.0:*:*:*:*:*:*:*")
    check("keyword matches CPE vendor+product compactly",
          nvd_policy.cpe_matches_keyword(cpe_toto, toks) and
          not nvd_policy.cpe_matches_keyword(cpe, toks) and
          nvd_policy.cpe_matches_keyword(
              cpe, nvd_policy.keyword_tokens("D-Link DIR-816L")))
    av_rec = {"score": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
              "av": "N"}
    rec_toto = {"published": "2026-02-01", "vuln_status": "Analyzed",
                "description": "TOTOLINK X6000R command injection",
                "cvss": av_rec, "cpes": [dict(cpe_toto)]}
    rec_other = {"published": "2026-02-02", "vuln_status": "Analyzed",
                 "description": "TOTOLINK X5000R issue", "cvss": av_rec,
                 "cpes": [dict(cpe_toto, product="x5000r_firmware")]}
    rec_nocpe = {"published": "2026-02-03", "vuln_status": "Analyzed",
                 "description": "TOTOLINK X6000R no CPE record", "cvss": av_rec,
                 "cpes": []}
    rec_nomatch = {"published": "2026-02-04", "vuln_status": "Analyzed",
                   "description": "TOTOLINK X5000R no CPE record",
                   "cvss": av_rec, "cpes": []}
    kw_records = {
        "CVE-2026-210001": rec_toto,
        "CVE-2026-210002": rec_other,
        "CVE-2026-210003": rec_nocpe,
        "CVE-2026-210004": rec_nomatch,
    }
    kw_ctx = {"seed": "CVE-2026-155294", "existing_ids": set(),
              "seed_products": set(), "keyword_tokens": toks,
              "manifest_version": "1.0.0", "same_product_only": True,
              "av_network_only": True, "max_candidates": 5, "degraded": ""}
    cands, selected = nvd_policy.evaluate_candidates(
        list(kw_records), kw_records, kw_ctx)
    by = {c["id"]: c for c in cands}
    check("keyword fallback accepts matching CPE and description",
          selected == ["CVE-2026-210001", "CVE-2026-210003"] and
          by["CVE-2026-210001"]["reason"] == "keyword-match,av:N,version=match" and
          by["CVE-2026-210003"]["reason"] == "keyword-match-desc,av:N,version=unknown",
          str(cands))
    check("keyword fallback rejects other product / nonmatching no-CPE",
          by["CVE-2026-210002"]["reason"] == "other-product" and
          by["CVE-2026-210004"]["reason"] == "no-cpe", str(cands))
    no_kw_ctx = dict(kw_ctx, keyword_tokens=[])
    cands, selected = nvd_policy.evaluate_candidates(
        ["CVE-2026-210001"], {"CVE-2026-210001": rec_toto}, no_kw_ctx)
    check("no seed CPE and no keyword tokens stays no-seed-cpe",
          not selected and cands[0]["reason"] == "no-seed-cpe", str(cands))


def test_auto_title_and_candidate_readme():
    with tempfile.TemporaryDirectory() as root:
        os.makedirs(os.path.join(root, "docs"))
        mp = os.path.join(root, "MANIFEST.json")
        json.dump({"schema": 1, "software": "sw", "version": "1",
                   "cves": []}, open(mp, "w"))
        rep = os.path.join(root, "REPORT-CVE-2026-300001.md")
        open(rep, "w").write("# Real Derived Title\n\nbody\n")
        rc = vulctl.merge_manifest_entry(
            root, "CVE-2026-300001", "PASS", detail="ok",
            poc="poc/x.py", report=rep, nonce="N1")
        m = json.load(open(mp))
        check("auto title derived from report H1",
              rc == 0 and m["cves"][0].get("title") == "Real Derived Title",
              str(m["cves"][0]))
        # existing good title preserved when title omitted
        rc = vulctl.merge_manifest_entry(
            root, "CVE-2026-300001", "FAIL", detail="no", report=rep)
        m = json.load(open(mp))
        check("existing good title preserved",
              m["cves"][0].get("title") == "Real Derived Title")
        # placeholder title replaced; explicit title wins
        rc = vulctl.merge_manifest_entry(
            root, "CVE-2026-300001", "PASS", detail="ok", report=rep,
            title="Explicit Title")
        check("explicit title wins",
              json.load(open(mp))["cves"][0]["title"] == "Explicit Title")
        m = json.load(open(mp))

        # candidate doc result append (idempotent)
        seed = "CVE-2026-199999"
        doc = os.path.join(root, "docs", f"{seed}-nvd-candidates.md")
        open(doc, "w").write(
            f"# {seed}\n\n| # | CVE | 处理 |\n|---|---|---|\n"
            "| 1 | CVE-2026-300002 | selected |\n\n"
            "## 复现结果（复现后追加）\n\n> note\n")
        m["cves"].append({
            "id": "CVE-2026-300002", "title": "cand", "verdict": "PASS",
            "evidence": "ok | pipe", "report": "REPORT-CVE-2026-300002.md",
            "discovered_from": seed,
        })
        m["cves"].append({
            "id": "CVE-2026-300003", "verdict": "UNVERIFIED",
            "evidence": "not yet", "discovered_from": seed,
        })
        json.dump(m, open(mp, "w"))
        vulctl.update_candidate_results(root)
        txt = open(doc).read()
        check("candidate result row appended with escaped pipe",
              "| CVE-2026-300002 | PASS | ok \\| pipe | "
              "REPORT-CVE-2026-300002.md |" in txt, txt)
        check("existing reproduction section preserved", "> note" in txt)
        # second update with changed verdict updates row in place
        for c in m["cves"]:
            if c["id"] == "CVE-2026-300002":
                c["verdict"] = "FAIL"
                c["evidence"] = "changed"
        json.dump(m, open(mp, "w"))
        vulctl.update_candidate_results(root)
        txt2 = open(doc).read()
        row_lines = [ln for ln in txt2.splitlines()
                     if ln.startswith("| CVE-2026-300002 |")]
        check("candidate row updated idempotently",
              len(row_lines) == 1 and
              "| CVE-2026-300002 | FAIL | changed |" in txt2, txt2)

        rp = vulctl.update_readme_status(root)
        rtxt = open(rp).read()
        check("README STATUS block auto-written",
              "<!-- STATUS:BEGIN -->" in rtxt and
              "CVE-2026-300002" in rtxt and
              "总计 3 条：PASS=1 FAIL=1 UNVERIFIED=1" in rtxt, rtxt)


def test_atomic_write_fault():
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "MANIFEST.json")
        vulctl._atomic_write(p, "old\n")
        with mock.patch.object(vulctl.os, "fsync",
                               side_effect=OSError("disk full")):
            raised = False
            try:
                vulctl._atomic_write(p, "new\n")
            except OSError:
                raised = True
        check("atomic write failure raises", raised)
        check("atomic write failure preserves old content",
              open(p).read() == "old\n")
        check("atomic write failure leaves no temp",
              not [x for x in os.listdir(d) if x.startswith(".tmp-")])
        with mock.patch.object(vulctl.os, "replace",
                               side_effect=OSError("replace fail")):
            try:
                vulctl._atomic_write(p, "new2\n")
            except OSError:
                pass
        check("atomic replace failure preserves old",
              open(p).read() == "old\n" and
              not [x for x in os.listdir(d) if x.startswith(".tmp-")])


def test_evidence_archive_streaming_fault():
    with tempfile.TemporaryDirectory() as d:
        src = os.path.join(d, "src.pcap")
        data = classic_bytes([b"NONCE-1 data"])
        open(src, "wb").write(data)
        meta = os.path.join(d, "meta.json")
        json.dump({"tag": "T", "filter": "tcp", "iface": "lo",
                   "started_at": "s", "stopped_at": "e", "nonce": "NONCE-1"},
                  open(meta, "w"))
        dest = os.path.join(d, "out", "CVE-2026-400001.pcap")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = vulctl.evidence_archive_cmd(
                ["--src", src, "--dest", dest, "--meta", meta])
        check("evidence-archive success", rc == 0 and
              open(dest, "rb").read() == data)
        check("evidence-archive sentinel/stdout",
              "CAPTURE_PCAP: OK archived=" in buf.getvalue() and
              "packets=1" in buf.getvalue())
        sums = open(os.path.join(d, "out", "SHA256SUMS")).read()
        mapt = open(os.path.join(d, "out", "MAP.tsv")).read()
        digest = hashlib.sha256(data).hexdigest()
        check("evidence-archive SHA256SUMS",
              f"{digest}  CVE-2026-400001.pcap" in sums)
        check("evidence-archive MAP.tsv nonce", "NONCE-1" in mapt)
        check("evidence-archive no temp left",
              not [x for x in os.listdir(os.path.join(d, "out"))
                   if x.startswith(".tmp-")])

        # zero-frame source must not replace existing destination
        zsrc = os.path.join(d, "zero.pcap")
        open(zsrc, "wb").write(classic_bytes([]))
        old = open(dest, "rb").read()
        buf2 = io.StringIO()
        with contextlib.redirect_stdout(buf2):
            rc = vulctl.evidence_archive_cmd(
                ["--src", zsrc, "--dest", dest, "--meta", meta, "--force"])
        check("evidence-archive zero-frame rejected", rc == 1 and
              "CAPTURE_PCAP: FAIL packets=0" in buf2.getvalue())
        check("evidence-archive zero-frame leaves dest untouched",
              open(dest, "rb").read() == old and
              not [x for x in os.listdir(os.path.join(d, "out"))
                   if x.startswith(".tmp-")])
        # existing dest without --force rejected
        buf3 = io.StringIO()
        with contextlib.redirect_stdout(buf3):
            rc = vulctl.evidence_archive_cmd(
                ["--src", src, "--dest", dest, "--meta", meta])
        check("evidence-archive refuses overwrite without force", rc == 1)

        # merge-evidence --source hash mismatch leaves existing dest intact
        bad_sha = "0" * 64
        rc = vulctl.merge_evidence_cmd(
            ["--file", dest, "--sha", bad_sha, "--packets", "1",
             "--source", src])
        check("merge-evidence source sha mismatch rejected",
              rc == 1 and open(dest, "rb").read() == old and
              not [x for x in os.listdir(os.path.join(d, "out"))
                   if x.startswith(".tmp-")])


def test_lib_no_python_spawn_and_id_sync():
    lib = open(os.path.join(SCRIPTS, "lib.sh")).read()
    check("lib.sh ID_ERE equals vul_common.ID_PATTERN",
          f"ID_ERE='{vul_common.ID_PATTERN}'" in lib)
    check("lib.sh no longer spawns python for id-ere",
          'vul_common.py" id-ere' not in lib)
    with tempfile.TemporaryDirectory() as d:
        log = os.path.join(d, "py.log")
        bindir = os.path.join(d, "bin")
        os.makedirs(bindir)
        real = shutil.which("python3")
        wrapper = os.path.join(bindir, "python3")
        open(wrapper, "w").write(
            f'#!/bin/sh\necho "$@" >> "{log}"\nexec "{real}" "$@"\n')
        os.chmod(wrapper, 0o755)
        env = os.environ.copy()
        env["PATH"] = bindir + os.pathsep + env.get("PATH", "")
        subprocess.run(["bash", "-c", f'source "{SCRIPTS}/lib.sh"; echo ok'],
                       env=env, capture_output=True, text=True, check=True)
        check("sourcing lib.sh spawns zero Python processes",
              not os.path.exists(log) or open(log).read().strip() == "")


def test_repro_single_engine_spawn():
    with tempfile.TemporaryDirectory() as d:
        bindir = os.path.join(d, "bin")
        os.makedirs(bindir)
        real = shutil.which("python3")
        log = os.path.join(d, "py.log")
        wrapper = os.path.join(bindir, "python3")
        open(wrapper, "w").write(
            f'#!/bin/sh\necho "$@" >> "{log}"\nexec "{real}" "$@"\n')
        os.chmod(wrapper, 0o755)
        tshim = os.path.join(bindir, "timeout")
        open(tshim, "w").write(f"""#!{real}
import signal, subprocess, sys
args = sys.argv[1:]
kill_after = 1.0
while args and args[0].startswith("-"):
    if args[0] == "-k":
        kill_after = float(args[1]); args = args[2:]
    elif args[0] == "--":
        args = args[1:]; break
    else:
        break
duration = float(args[0]); cmd = args[1:]
p = subprocess.Popen(cmd)
try:
    sys.exit(p.wait(timeout=duration))
except subprocess.TimeoutExpired:
    p.send_signal(signal.SIGTERM)
    try:
        p.wait(timeout=kill_after)
    except subprocess.TimeoutExpired:
        p.kill(); p.wait()
    sys.exit(124)
""")
        os.chmod(tshim, 0o755)
        proj = os.path.join(d, "proj")
        os.makedirs(os.path.join(proj, "poc"))
        os.makedirs(os.path.join(proj, "evidence"))
        nonce = "RV-CORE-SPAWN-1"
        poc = os.path.join(proj, "poc", "cve.py")
        open(poc, "w").write(
            'import sys\nprint("REPRO_VERDICT: PASS core")\n')
        pcap = os.path.join(proj, "evidence", "CVE-2026-500001.pcap")
        raw = classic_bytes([nonce.encode() + b" x"])
        open(pcap, "wb").write(raw)
        open(os.path.join(proj, "evidence", "SHA256SUMS"), "w").write(
            f"{hashlib.sha256(raw).hexdigest()}  CVE-2026-500001.pcap\n")
        open(os.path.join(proj, "REPORT-CVE-2026-500001.md"), "w").write(
            "# Spawn\n")
        open(os.path.join(proj, "README.md"), "w").write("# spawn\n")
        json.dump({"schema": 1, "software": "s", "version": "1",
                   "image": {"tag": "", "digest": ""},
                   "cves": [{"id": "CVE-2026-500001", "title": "Spawn",
                             "verdict": "PASS",
                             "evidence": "core",
                             "poc": "poc/cve.py",
                             "report": "REPORT-CVE-2026-500001.md"}]},
                  open(os.path.join(proj, "MANIFEST.json"), "w"))
        cfg = os.path.join(d, "cfg.json")
        json.dump({"capture": {"default_max_secs": 300}}, open(cfg, "w"))
        env = os.environ.copy()
        env["PATH"] = bindir + os.pathsep + env.get("PATH", "")
        env["XDG_CACHE_HOME"] = os.path.join(d, "cache")
        env["VUL_CONFIG"] = cfg
        env["_VUL_TEST_NONCE"] = nonce
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        r = subprocess.run(
            ["bash", os.path.join(SCRIPTS, "repro-verify.sh"), poc, "--cve",
             "CVE-2026-500001", "--project", proj, "--json"],
            env=env, capture_output=True, text=True)
        calls = [ln for ln in open(log).read().splitlines() if ln.strip()] \
            if os.path.exists(log) else []
        helper_calls = [c for c in calls if "repro-verify" in c]
        poc_calls = [c for c in calls if c.endswith(poc)]
        check("repro-verify --json PASS with spawn wrapper",
              r.returncode == 0 and '"verdict": "PASS"' in r.stdout,
              f"rc={r.returncode} out={r.stdout} err={r.stderr}")
        # Native engine: zero engine Python + one PoC Python. Python fallback
        # (VUL_FORCE_PYTHON=1 / unsupported platform): one engine + one PoC.
        native_ok = len(helper_calls) == 0 and len(poc_calls) == 1 and \
            len(calls) == 1
        python_ok = len(helper_calls) == 1 and len(poc_calls) == 1 and \
            len(calls) == 2
        check("repro-verify uses <=1 engine Python + exactly one PoC Python",
              native_ok or python_ok, str(calls))
        native_mode = native_ok
        # --update-manifest auto updates README status without extra spawns
        r2 = subprocess.run(
            ["bash", os.path.join(SCRIPTS, "repro-verify.sh"), poc, "--cve",
             "CVE-2026-500001", "--project", proj, "--update-manifest", "--json"],
            env=env, capture_output=True, text=True)
        check("repro-verify --update-manifest auto README STATUS",
              r2.returncode == 0 and
              "<!-- STATUS:BEGIN -->" in open(
                  os.path.join(proj, "README.md")).read(), r2.stderr)
        calls2 = [ln for ln in open(log).read().splitlines() if ln.strip()]
        delta = calls2[len(calls):]
        expect_delta = 1 if native_mode else 2
        check("update-manifest adds no helper Python spawns",
              len(calls2) == len(calls) + expect_delta and
              len([c for c in delta if "repro-verify" in c]) ==
              (0 if native_mode else 1), str(calls2))
        # Explicit Python fallback must remain functional and spawn exactly
        # one engine Python + one PoC Python (VUL_FORCE_PYTHON=1).
        env_py = dict(env)
        env_py["VUL_FORCE_PYTHON"] = "1"
        r3 = subprocess.run(
            ["bash", os.path.join(SCRIPTS, "repro-verify.sh"), poc, "--cve",
             "CVE-2026-500001", "--project", proj, "--json"],
            env=env_py, capture_output=True, text=True)
        calls3 = [ln for ln in open(log).read().splitlines() if ln.strip()]
        delta3 = calls3[len(calls2):]
        check("VUL_FORCE_PYTHON fallback PASS + one engine + one PoC",
              r3.returncode == 0 and '"verdict": "PASS"' in r3.stdout and
              len([c for c in delta3 if "repro-verify" in c]) == 1 and
              len([c for c in delta3 if c.endswith(poc)]) == 1 and
              len(delta3) == 2,
              f"rc={r3.returncode} delta={delta3}")


def test_concurrency_and_kill_fault():
    import random
    with tempfile.TemporaryDirectory() as d:
        root = os.path.join(d, "stress")
        os.makedirs(root)
        mp = os.path.join(root, "MANIFEST.json")
        json.dump({"schema": 1, "software": "s", "version": "1",
                   "cves": []}, open(mp, "w"))
        n = int(os.environ.get("VUL_STRESS_N", "50"))
        vulctl_py = os.path.join(SCRIPTS, "vulctl.py")
        procs = []
        for i in range(n):
            cid = f"CVE-2026-{700000 + i:06d}"
            procs.append(subprocess.Popen(
                [sys.executable, vulctl_py, "merge-entry",
                 "--project", root, "--cve", cid, "--verdict", "UNVERIFIED",
                 "--detail", f"stress {i}"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        rcs = [p.wait() for p in procs]
        m = json.load(open(mp))
        ids = [c.get("id") for c in m.get("cves", [])]
        check(f"{n}-way concurrent merge-entry all rc0",
              all(rc == 0 for rc in rcs))
        check(f"{n}-way concurrent merge-entry no lost entries/valid JSON",
              len(ids) == n and len(set(ids)) == n and
              not [x for x in os.listdir(root) if x.startswith(".tmp-")],
              f"entries={len(ids)}")

        # concurrent merge-evidence --source to one evidence directory
        stage = os.path.join(d, "stage")
        out = os.path.join(d, "ev")
        os.makedirs(stage)
        ev_procs = []
        ev_items = []
        ev_n = 20
        for i in range(ev_n):
            name = f"CVE-2026-{710000 + i:06d}.pcap"
            raw = classic_bytes([f"ev-{i}".encode()])
            src = os.path.join(stage, name)
            open(src, "wb").write(raw)
            h = hashlib.sha256(raw).hexdigest()
            ev_items.append((name, h))
            ev_procs.append(subprocess.Popen(
                [sys.executable, vulctl_py, "merge-evidence",
                 "--file", os.path.join(out, name), "--sha", h,
                 "--packets", "1", "--source", src, "--no-overwrite"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        ercs = [p.wait() for p in ev_procs]
        sums = {}
        sums_path = os.path.join(out, "SHA256SUMS")
        for ln in open(sums_path, encoding="utf-8").read().splitlines():
            parts = ln.split(None, 1)
            if len(parts) == 2:
                sums[parts[1].strip()] = parts[0]
        ok_hashes = all(sums.get(nm) == h for nm, h in ev_items)
        ok_files = all(hashlib.sha256(open(os.path.join(out, nm), "rb").read())
                       .hexdigest() == h for nm, h in ev_items)
        map_rows = [r for r in open(os.path.join(out, "MAP.tsv"),
                                    encoding="utf-8").read().splitlines()[1:]
                    if r.strip()]
        check(f"{ev_n}-way concurrent merge-evidence --source consistent",
              all(rc == 0 for rc in ercs) and ok_hashes and ok_files and
              len(map_rows) == ev_n and
              not [x for x in os.listdir(out) if x.startswith(".tmp-")],
              f"rcs={set(ercs)} sums={len(sums)} rows={len(map_rows)}")

        # random SIGKILL during manifest update; MANIFEST must stay valid
        root2 = os.path.join(d, "kill")
        os.makedirs(root2)
        mp2 = os.path.join(root2, "MANIFEST.json")
        json.dump({"schema": 1, "software": "s", "version": "1",
                   "cves": []}, open(mp2, "w"))
        child = os.path.join(d, "writer.py")
        open(child, "w").write(f"""
import contextlib, io, sys
sys.path.insert(0, {SCRIPTS!r})
import vulctl
root = sys.argv[1]
i = 0
while True:
    i += 1
    with contextlib.redirect_stderr(io.StringIO()):
        vulctl.merge_manifest_entry(
            root, "CVE-2026-800001",
            "PASS" if i % 2 else "FAIL",
            detail=f"kill {{i}}", nonce="RV-KILL" if i % 2 else "")
""")
        valid_after_kill = True
        recovered = True
        for _trial in range(4):
            p = subprocess.Popen([sys.executable, child, root2],
                                 stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL)
            time.sleep(0.07 + random.random() * 0.04)
            p.kill()
            p.wait()
            try:
                mm = json.load(open(mp2))
                if mm.get("schema") != 1 or not isinstance(mm.get("cves"), list):
                    valid_after_kill = False
            except Exception:
                valid_after_kill = False
            rr = subprocess.run(
                [sys.executable, vulctl_py, "merge-entry", "--project", root2,
                 "--cve", "CVE-2026-800001", "--verdict", "UNVERIFIED",
                 "--detail", "recover"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if rr.returncode != 0:
                recovered = False
        check("SIGKILL during merge leaves MANIFEST valid JSON",
              valid_after_kill)
        check("lock released after SIGKILL (next merge succeeds)",
              recovered)


def test_export_inspect_and_stream_hash():
    with tempfile.TemporaryDirectory() as d:
        bindir = os.path.join(d, "bin")
        os.makedirs(bindir)
        payload = os.path.join(d, "payload")
        os.makedirs(payload)
        open(os.path.join(payload, "p"), "w").write("payload\n")
        log = os.path.join(d, "docker.log")
        mock = os.path.join(bindir, "docker")
        open(mock, "w").write(f"""#!/bin/bash
echo "$*" >> "{log}"
if [ "$1" = image ] && [ "$2" = inspect ]; then
  case "$*" in
    *RepoTags*) printf '%s|topsec/app:1.0|1000\\n' "sha256:{'a'*64}" ;;
    *) printf '%s\\n' "sha256:{'a'*64}" ;;
  esac
  exit 0
fi
if [ "$1" = save ]; then
  tar -cf - -C "{payload}" p
  exit 0
fi
if [ "$1" = load ]; then
  echo "Loaded image: topsec/app:1.0"
  exit 0
fi
exit 0
""")
        os.chmod(mock, 0o755)
        cfg = os.path.join(d, "cfg.json")
        json.dump({"image_prefix": "topsec"}, open(cfg, "w"))
        outdir = os.path.join(d, "out")
        env = os.environ.copy()
        env["PATH"] = bindir + os.pathsep + env.get("PATH", "")
        env["VUL_CONFIG"] = cfg
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        r = subprocess.run(
            ["bash", os.path.join(SCRIPTS, "export-image.sh"),
             "topsec/app:1.0", outdir, "name"],
            env=env, capture_output=True, text=True)
        check("export-image PASS", r.returncode == 0 and
              "EXPORT_IMAGE: PASS" in r.stdout, r.stderr)
        lines = open(log).read().splitlines()
        inspects = [ln for ln in lines if ln.startswith("image inspect")]
        check("export-image uses one combined initial inspect + one post-load",
              len(inspects) == 2 and
              all(k in inspects[0] for k in ("RepoTags", ".Id", ".Size")),
              str(inspects))
        sha_file = os.path.join(outdir, "name.tar.sha256")
        v = subprocess.run(["sha256sum", "-c", "name.tar.sha256"],
                           cwd=outdir, capture_output=True, text=True)
        check("export-image streamed sha256 file verifies",
              v.returncode == 0 and os.path.isfile(sha_file), v.stderr)
        check("export-image no separate tar -tf invocation",
              not any(ln.startswith("save -o") for ln in lines))


def test_cveorg_adapter_and_cache():
    import nvd_search
    url = "https://www.cve.org/restapiv1/search"
    check("cache GET key backward compatible",
          nvd_cache.cache_key(url) == hashlib.sha256(url.encode()).hexdigest())
    k1 = nvd_cache.cache_key(url, "POST", '{"q":"a"}')
    k2 = nvd_cache.cache_key(url, "POST", '{"q":"b"}')
    check("cache POST body keys differ",
          k1 != k2 and k1 != nvd_cache.cache_key(url))

    with tempfile.TemporaryDirectory() as d:
        with Env(VUL_NVD_CACHE_DIR=d, VUL_NVD_CACHE_TTL="10",
                 VUL_NVD_CACHE_DISABLE=None):
            check("cache POST save A", nvd_cache.save(
                url, "resp-a", now=1000, ttl=10,
                method="POST", request_body='{"q":"a"}'))
            check("cache POST save B", nvd_cache.save(
                url, "resp-b", now=1000, ttl=10,
                method="POST", request_body='{"q":"b"}'))
            ea = nvd_cache.lookup(url, now=1001, method="POST",
                                  body='{"q":"a"}')
            eb = nvd_cache.lookup(url, now=1001, method="POST",
                                  body='{"q":"b"}')
            check("cache POST bodies isolated",
                  ea and eb and ea["body"] == "resp-a" and
                  eb["body"] == "resp-b", str((ea, eb)))
            check("cache POST does not serve GET",
                  nvd_cache.lookup(url, now=1001) is None)
            files = [x for x in os.listdir(d) if x.endswith(".json")]
            check("cache POST files distinct", len(files) == 2, str(files))

    src = {
        "cveMetadata": {
            "cveId": "CVE-2026-930001", "state": "PUBLISHED",
            "datePublished": "2026-02-01T00:00:00Z",
        },
        "containers": {
            "cna": {
                "descriptions": [{"lang": "en",
                                  "value": "TRENDnet TEW-921DAP test"}],
                "metrics": [{"cvssV4_0": {
                    "baseScore": 6.9,
                    "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N",
                }}],
                "affected": [{
                    "vendor": "TRENDnet", "product": "TEW-921DAP",
                    "cpes": ["cpe:2.3:a:trendnet:tew-921dap:*:*:*:*:*:*:*:*"],
                    "versions": [
                        {"version": "2.13B02", "status": "affected"},
                        {"version": "2.18B03", "status": "affected"},
                    ],
                }],
            },
            "adp": [{"metrics": [{"cvssV3_1": {
                "baseScore": 9.8, "baseSeverity": "CRITICAL",
                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            }}]}],
        },
    }
    rec = cveorg_search.normalize_record("CVE-2026-930001", src)
    check("CVE.org record metadata/description",
          rec["id"] == "CVE-2026-930001" and
          rec["url"] == "https://www.cve.org/CVERecord?id=CVE-2026-930001" and
          rec["published"].startswith("2026-02-01") and
          rec["vuln_status"] == "PUBLISHED" and
          rec["description"] == "TRENDnet TEW-921DAP test" and
          rec["source"] == "cveorg", str(rec))
    check("CVE.org prefers v3.1 over v4.0 including ADP",
          rec["cvss"] and rec["cvss"]["score"] == 9.8 and
          rec["cvss"]["metric"] == "cvssV3_1" and rec["cvss"]["av"] == "N",
          str(rec["cvss"]))
    exact = [m for m in rec["cpes"] if m.get("version") == "2.13B02"]
    check("CVE.org affected versions become exact CPE matches",
          len(exact) == 1 and exact[0]["product"] == "tew-921dap" and
          nvd_parse.cpe_version_status(exact[0], "2.13B02") == "match" and
          nvd_parse.cpe_version_status(exact[0], "1.0") == "mismatch",
          str(rec["cpes"]))

    src2 = {
        "cveMetadata": {"cveId": "CVE-2026-930002",
                        "state": "PUBLISHED",
                        "datePublished": "2026-02-02T00:00:00Z"},
        "containers": {"cna": {
            "descriptions": [{"lang": "en", "value": "range record"}],
            "cpeApplicability": [
                {"nodes": [
                    {"negate": False, "cpeMatch": [{
                        "vulnerable": True,
                        "criteria": "cpe:2.3:o:dlink:dir-816l_firmware:*:*:*:*:*:*:*:*",
                        "versionStartIncluding": "2.00",
                        "versionEndIncluding": "2.06b01",
                    }]},
                    {"negate": True, "cpeMatch": [{
                        "vulnerable": True,
                        "criteria": "cpe:2.3:o:dlink:dir-999:*:*:*:*:*:*:*:*",
                    }]},
                ]},
                {"negate": True, "nodes": [{
                    "cpeMatch": [{
                        "vulnerable": True,
                        "criteria": "cpe:2.3:o:dlink:dir-negated:*:*:*:*:*:*:*:*",
                    }],
                }]},
            ],
        }},
    }
    rec2 = cveorg_search.normalize_record("CVE-2026-930002", src2)
    check("CVE.org cpeApplicability range mapped and negate skipped",
          len(rec2["cpes"]) == 1 and
          rec2["cpes"][0]["version_start_incl"] == "2.00" and
          rec2["cpes"][0]["version_end_incl"] == "2.06b01" and
          nvd_parse.cpe_version_status(rec2["cpes"][0], "2.06b01") == "match",
          str(rec2["cpes"]))
    check("CVE.org description/rejected handling",
          cveorg_search.normalize_record("CVE-2026-930003", {
              "cveMetadata": {"cveId": "CVE-2026-930003", "state": "REJECTED"},
              "containers": {"cna": {"rejectedReasons": [
                  {"lang": "en", "value": "rejected reason"}]}},
          })["description"] == "rejected reason")

    src3 = {
        "cveMetadata": {"cveId": "CVE-2026-930004", "state": "PUBLISHED",
                        "datePublished": "2026-02-03T00:00:00Z"},
        "containers": {"cna": {"affected": [{
            "vendor": "Acme", "product": "Widget",
            "versions": [
                {"version": "0", "status": "affected", "lessThan": "*"},
                {"version": "1.0", "status": "affected",
                 "lessThanOrEqual": "*"},
                {"version": "*", "status": "affected"},
                {"version": "n/a", "status": "affected"},
            ],
        }]}},
    }
    rec3 = cveorg_search.normalize_record("CVE-2026-930004", src3)
    start0 = [m for m in rec3["cpes"]
              if m.get("version") == "*" and m.get("version_start_incl") == "0"]
    start1 = [m for m in rec3["cpes"]
              if m.get("version") == "1.0" or
              (m.get("version") == "*" and m.get("version_start_incl") == "1.0")]
    wild = [m for m in rec3["cpes"]
            if m.get("version") == "*" and not m.get("version_start_incl")]
    check("CVE.org sentinel bounds/versions stay unbounded",
          len(rec3["cpes"]) == 3
          and start0 and not start0[0].get("version_end_excl")
          and nvd_parse.cpe_version_status(start0[0], "2.0") == "match"
          and start1 and not start1[0].get("version_end_incl")
          and nvd_parse.cpe_version_status(start1[0], "2.0") == "match"
          and wild
          and nvd_parse.cpe_version_status(wild[0], "2.0") == "unknown"
          and all(m.get("version") != "n/a" for m in rec3["cpes"]),
          str(rec3["cpes"]))

    rec4 = cveorg_search.normalize_record("CVE-2026-930005", {
        "cveMetadata": {"cveId": "CVE-2026-930005", "state": "PUBLISHED",
                        "datePublished": "2026-02-04T00:00:00Z"},
        "containers": {"cna": {"metrics": [{"cvssV3_1": {
            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        }}]}},
    })
    check("CVE.org vector without baseScore still yields AV",
          rec4["cvss"] and rec4["cvss"]["score"] is None
          and rec4["cvss"]["av"] == "N", str(rec4["cvss"]))

    calls = []
    def fake_fetch(kind, url, timeout, max_bytes, accept, **kwargs):
        calls.append((kind, url, kwargs))
        return json.dumps({
            "searchMetadata": {"searchStatus": "ok"},
            "resultsTotal": 2,
            "data": [
                {"_id": "CVE-2026-930001", "_source": src},
                {"_id": "CVE-2026-930002", "_source": src2},
            ],
        })
    with mock.patch.object(cveorg_search.nvd_http, "fetch_text",
                           side_effect=fake_fetch):
        recs, total = cveorg_search.search_records("TRENDnet TEW-921DAP", 5, [])
    check("CVE.org search parses records and POST body",
          set(recs) == {"CVE-2026-930001", "CVE-2026-930002"} and total == 2
          and calls[0][0] == "cveorg-search" and
          calls[0][2].get("method") == "POST" and
          '"query":"TRENDnet TEW-921DAP"' in calls[0][2].get("request_body", ""),
          str(calls))

    page_calls = []
    def fake_paged(kind, url, timeout, max_bytes, accept, **kwargs):
        body = json.loads(kwargs["request_body"])
        page_calls.append(body)
        item = ({"_id": "CVE-2026-930001", "_source": src}
                if len(page_calls) == 1 else
                {"_id": "CVE-2026-930002", "_source": src2})
        return json.dumps({"searchMetadata": {"searchStatus": "ok"},
                           "resultsTotal": 2, "data": [item]})
    with mock.patch.object(cveorg_search.nvd_http, "fetch_text",
                           side_effect=fake_paged):
        recs2, total2 = cveorg_search.search_records(
            "x", 5, [], page_size=1, max_pages=2)
    check("CVE.org search pagination uses from=0/1",
          set(recs2) == {"CVE-2026-930001", "CVE-2026-930002"} and
          total2 == 2 and [c["from"] for c in page_calls] == [0, 1],
          str(page_calls))

    with mock.patch.object(
            cveorg_search.nvd_http, "fetch_text",
            return_value=json.dumps({
                "searchMetadata": {"searchStatus": "error",
                                   "errors": [{"message": "bad query"}]},
                "resultsTotal": 0, "data": []})):
        try:
            cveorg_search.search_records("x", 5, [])
            bad_status = ""
        except nvd_http.FetchError as e:
            bad_status = str(e)
    check("CVE.org non-ok search status raises",
          "bad query" in bad_status, bad_status)

    detail_calls = []
    def fake_detail(kind, url, timeout, max_bytes, accept, **kwargs):
        detail_calls.append((kind, url, kwargs))
        return json.dumps(src)
    with mock.patch.object(cveorg_search.nvd_http, "fetch_text",
                           side_effect=fake_detail):
        seed_rec = cveorg_search.fetch_record("CVE-2026-930001", 5)
    check("CVE.org seed detail GET/cveawg URL",
          seed_rec["id"] == "CVE-2026-930001" and
          detail_calls[0][0] == "cveorg-detail" and
          detail_calls[0][1].endswith("/CVE-2026-930001"), str(detail_calls))

    nvd_rec = {
        "id": "CVE-2026-930001", "published": "2026-01-01",
        "vuln_status": "Analyzed", "description": "nvd desc",
        "cvss": {"score": 9.8, "vector": "AV:N", "av": "N"},
        "cpes": [{"vendor": "nvd"}], "url": "https://nvd.nist.gov/vuln/detail/CVE-2026-930001",
    }
    merged = nvd_search._merge_records(nvd_rec, rec)
    check("merge prefers NVD fields and fills missing CPE",
          merged["description"] == "nvd desc" and
          merged["cvss"]["score"] == 9.8 and
          merged["cpes"] == [{"vendor": "nvd"}], str(merged))
    sparse_nvd = {"id": "CVE-2026-930001", "published": "",
                  "vuln_status": "", "description": "",
                  "cvss": None, "cpes": [], "url": ""}
    merged2 = nvd_search._merge_records(sparse_nvd, rec)
    check("merge uses CVE.org when NVD fields missing",
          merged2["description"] == "TRENDnet TEW-921DAP test" and
          merged2["cvss"]["score"] == 9.8 and
          len(merged2["cpes"]) == len(rec["cpes"]), str(merged2))

    v40 = {"cvssMetricV40": [{"type": "Primary", "cvssData": {
        "baseScore": 8.8,
        "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
    }}]}
    picked = nvd_parse._pick_cvss(v40)
    check("NVD parser supports CVSS v4.0",
          picked and picked["score"] == 8.8 and picked["av"] == "N",
          str(picked))


def test_poc_template_self_contained():
    tpl_path = os.path.join(KIT, "templates", "poc-template.py")
    src = open(tpl_path, encoding="utf-8").read()
    check("template is single-file stdlib-only",
          "from _poc_runtime" not in src and
          "import requests" not in src and "REPRO_VERDICT" in src)

    spec = importlib.util.spec_from_file_location("_poc_template_test", tpl_path)
    tpl = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tpl)

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        checks = tpl.Checks()
        empty_ok = checks.all_ok
        checks.add("pass", True, "evidence")
        one_ok = checks.all_ok
    check("template Checks requires nonempty all-pass",
          not empty_ok and one_ok, buf.getvalue())

    buf = io.StringIO()
    code = None
    try:
        with contextlib.redirect_stdout(buf):
            tpl.finish("PASS", "")
    except SystemExit as e:
        code = e.code
    check("template finish downgrades PASS without evidence",
          code == 1 and "REPRO_VERDICT: FAIL PASS 缺少证据说明" in buf.getvalue(),
          f"code={code} out={buf.getvalue()}")

    class Handler(http.server.BaseHTTPRequestHandler):
        seen = {}

        def do_GET(self):
            Handler.seen = {"nonce": self.headers.get("X-Repro-Nonce"),
                            "path": self.path}
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, fmt, *args):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        with Env(REPRO_NONCE="RV-TEMPLATE-1"):
            st, body = tpl.http_request(
                f"http://127.0.0.1:{srv.server_port}/probe")
        check("template http_request sends REPRO_NONCE header",
              st == 200 and body == "ok" and
              Handler.seen.get("nonce") == "RV-TEMPLATE-1", str(Handler.seen))
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(timeout=5)

    with tempfile.TemporaryDirectory() as d:
        pdir = os.path.join(d, "poc")
        os.makedirs(pdir)
        poc = os.path.join(pdir, "cve-2026-999999.py")
        shutil.copy(tpl_path, poc)
        r = subprocess.run(
            [sys.executable, poc, "--target", "127.0.0.1", "--port", "1"],
            capture_output=True, text=True)
        lines = [ln for ln in r.stdout.splitlines() if ln.strip()]
        last = lines[-1] if lines else ""
        check("standalone template runs from poc/ with no helper file",
              r.returncode == 4 and
              last.startswith("REPRO_VERDICT: UNVERIFIED ") and
              os.listdir(pdir) == ["cve-2026-999999.py"],
              f"rc={r.returncode} out={r.stdout!r} err={r.stderr!r} files={os.listdir(pdir)}")


def main():
    print("== core in-process tests ==")
    tests = [
        ("pcap_probe", test_pcap_probe),
        ("cache_basic_and_ttl", test_cache_basic_and_ttl),
        ("cache_http_flow_and_api_key", test_cache_http_flow_and_api_key),
        ("cveorg_http_security", test_cveorg_http_security),
        ("nvd_split_and_filter", test_nvd_split_and_filter),
        ("cveorg_adapter_and_cache", test_cveorg_adapter_and_cache),
        ("auto_title_candidate_readme", test_auto_title_and_candidate_readme),
        ("atomic_write_fault", test_atomic_write_fault),
        ("evidence_archive_streaming_fault", test_evidence_archive_streaming_fault),
        ("lib_no_python_spawn", test_lib_no_python_spawn_and_id_sync),
        ("repro_single_engine_spawn", test_repro_single_engine_spawn),
        ("poc_template_self_contained", test_poc_template_self_contained),
        ("concurrency_and_kill_fault", test_concurrency_and_kill_fault),
        ("export_inspect_stream_hash", test_export_inspect_and_stream_hash),
    ]
    for name, fn in tests:
        run_test(name, fn)
    print(f"CORE_TESTS: {'PASS' if FAIL == 0 else 'FAIL'} {PASS}/{PASS + FAIL}")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
