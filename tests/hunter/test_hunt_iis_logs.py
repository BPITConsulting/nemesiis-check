import bz2, gzip, io, ipaddress, json, random, re, subprocess, sys, tempfile, time, unittest, zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FX = Path(__file__).resolve().parent / "fixtures"
sys.path.insert(0, str(ROOT))
import hunt_iis_logs as h  # noqa: E402

SCRIPT = str(ROOT / "hunt_iis_logs.py")
W3C_FIELDS = (b"#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) "
              b"cs(Referer) sc-status sc-substatus sc-win32-status time-taken\r\n")
Q, FWQ = b"%E2%80%9C", b"%EF%BC%82"
# label: (positive, near-miss without that label); both wrapped as /x<...>.txt in an HTTPERR cs-uri
PER_REGEX = {
    "AppGwV3[0]": (b"%u0022,1)%u2028", b"%u0022,1)%0a"),
    "AppGwV3[1]": (b'",1%u0069)%u2028', b'",1i)%u2028'),
    "AppGwV3[2]": (b'",1)%u2028', b'",1)%0a'),
    "AppGwV3[3]": (b'",1)%0a', b'",1)%u2028'),
    "AppGwV3[4]": (b"%u0022,1%u0069)%0a", b"%u0022,1i)%0a"),
    "AppGwV3[5]": (b"%u0022,1)%0a", b'",1)%0a'),
    "AppGwV3[6]": (Q + b",1%u0069)%0a", Q + b",1i)%0a"),
    "AppGwV3[7]": (Q + b",1)%0a", b'",1)%0a'),
    "AppGwModSec[0]": (b'",1%u0069)%u2028', b'",1i)%u2028'),
    "AppGwModSec[1]": (Q + b",1%u0069)%u2028", b'",1%u0069)%u2028'),
    "AppGwModSec[2]": (b"%u0022,1%u0069)%0a", b"%u0022,1i)%0a"),
    "AppGwModSec[3]": (Q + b",1%u0069)%0a", FWQ + b",1%u0069)%0a"),
    "AppGwModSec[4]": (FWQ + b",1%u0069)%0a", Q + b",1%u0069)%0a"),
    "AppGwModSec[5]": (b'",1)%u2028', b'",1)%0a'),
    "AppGwModSec[6]": (Q + b",1)%u2028", b'",1)%u2028'),
    "AppGwModSec[7]": (b"%u0022,1)%0a", b'",1)%0a'),
    "AppGwModSec[8]": (Q + b",1)%0a", FWQ + b",1)%0a"),
    "AppGwModSec[9]": (FWQ + b",1)%0a", Q + b",1)%0a"),
    "FrontDoor": (b"%uFF02%uFF0C%uFF11%uFF09%u2029", b"%uFF02%uFF0C%uFF11%uFF09x"),
    "FrontDoorClassic": (b"%u0022%uff0c12U%20%29%0d%u2028", b"%u0022%uff0c12U%20%29x%u2028"),
}
# Azure v5.0 AND-ed rules: shapes the 8 Dec rules miss (VB comment, &H literal, line continuation, REM), with near misses
V5 = {
    b"\"%2C1)'c%0A": {"Azure:AppGwV3-v5", "Azure:FrontDoor-v5"},
    b'",&H1F)%0a': {"Azure:AppGwV3-v5", "Azure:FrontDoor-v5"},
    b'"%20_%E2%80%A8,1)%0a': {"Azure:AppGwV3-v5", "Azure:FrontDoor-v5"},
    b'",1)%EF%BC%9Arem%20x%0a': {"Azure:FrontDoor-v5"},
    b'",1)%20rem%20x%0a': {"Azure:AppGwV3-v5", "Azure:FrontDoor-v5"},
    b"%93,1)'c%0a": {"Azure:AppGwV3-v5", "Azure:FrontDoor-v5"},
    b"\xc2\x93,1)'c%0a": {"Azure:FrontDoor-v5"},  # AppGw v5 takes only a lone (non-UTF-8) 0x93 byte as a quote
    b"\",1)'c": set(), b"\",x)'c%0a": set(), b"\"x,1)'c%0a": set(), b",1)'c%0a": set(), b'",&Hz)%0a': set(),
}
NO_BREAKOUT = [b'",1)x', b'?a="a",1)', b"?t=He+said+%22hi%22%2C+1)+ok%0Anext", b'"x",12)', b'%22,1)', b",1)%0a", b'"a,1)%0a', b'",)%0a', b'",1%0a', b"%u0022,1)%u2027",
               b"%u0022%u002c%u0031%u0029", Q + b"hello" + Q + b",+vol+2)%0A"]
TOKENS = [b'"', b"\x93", b"\x94", b"%22", b"%2522", b"%E2%80%9C", b"%EF%BC%82", b"%u0022", b"%u201C", b"%uff02", b",",
          b"%2C", b"%u002c", b"%EF%BC%8C", b"1", b"%u0031", b"%EF%BC%91", b"u", b"I", b"%u0069", b"%u0055", b"%", b"&",
          b"%u0025", b"%20", b"+", b"%0b", b"\t", b")", b"%u0029", b"%EF%BC%89", b"%0a", b"%0D", b"%00", b"%C2%85",
          b"\x85", b"%E2%80%A8", b"%u2029", b"%u000A", b"x", b"/", b"..", b"shared", b"sub", b"end", b"SUB", b"'", b"rem%20",
          b"&H", b"_", b"%u005f", b"\xd3", b"/(X(", b"/(S(", b"a))/", b"./", b"%2e%2e/", b"~", b"/WEB~1.CON", b"%E2%80%93"]
SLOTS = [[b'"', b"\x93", b"\x94", b"%22", b"%2522", b"%E2%80%9C", b"%E2%80%9D", b"%EF%BC%82", b"%u0022", b"%U201D", b"%uFF02"],
         [b"", b"%20", b"+", b"%09", b"%0b", b"%u0020"],
         [b",", b"%2C", b"%u002C", b"%uff0c", b"%EF%BC%8C"],
         [b"", b"%20", b"%0c"],
         [b"1", b"12", b"%u0031", b"%uFF19", b"%EF%BC%91", b"1%u0032"],
         [b"", b"u", b"U", b"i", b"L", b"s", b"%u0055i", b"%u0069", b"u%u0073", b"%", b"&", b"%u0025", b"%u0026", b"x"],
         [b"", b"%20"],
         [b")", b"%29", b"%u0029", b"%uFF09", b"%EF%BC%89"],
         [b"", b"%0d", b"'c", b"%EF%BC%9Arem%20x", b"rem%u0020x"],
         [b"%0a", b"%0D", b"%00", b"%C2%85", b"\x85", b"%E2%80%A8", b"%E2%80%A9", b"%u2028", b"%u000a", b"%u0085", b"%u2027"]]


def slotted(rnd):
    return b"/x" + b"".join(rnd.choice(TOKENS) if rnd.random() < 0.08 else rnd.choice(s) for s in SLOTS) + b".txt"


def rec(uri, kind="httperr"):
    return {"kind": kind, "uri": uri, "stem": uri, "query": b"-", "row": {}, "raw": uri, "truncated": False}


def rules(uri, kind="httperr"):
    return {r for _, r in h.detect(rec(uri, kind))[0]}


def run(*args, stdin=None):
    p = subprocess.run([sys.executable, "-I", SCRIPT, *map(str, args)], capture_output=True, input=stdin)
    return p.returncode, [json.loads(x) for x in p.stdout.splitlines()], p.stderr.decode("ascii")


def by_line(findings):
    return {(Path(f["file"]).name, f["line"]): f for f in findings}


def query_regexes(name):
    text = (ROOT / "queries" / name).read_text(encoding="utf-8")
    pairs = re.findall(r'let (rx_\w+) = @"([^"]*)";' if name.endswith(".kql") else r'\| eval (rx_\w+)="([^"]*)"', text)
    py = lambda rx: re.sub(r"\\x\{([0-9a-f]+)\}", lambda m: "\\U%08x" % int(m.group(1), 16), rx)
    return {k: re.compile(py(v)) for k, v in pairs}


class PerRegex(unittest.TestCase):
    def test_every_azure_regex_has_positive_and_near_miss(self):
        self.assertEqual(len(PER_REGEX), len(h.RX_APPGW) + len(h.RX_AFD))
        for label, (pos, neg) in PER_REGEX.items():
            with self.subTest(label):
                self.assertIn("Azure:" + label, rules(b"/x" + pos + b".txt"))
                self.assertNotIn("Azure:" + label, rules(b"/x" + neg + b".txt"))

    def test_near_misses_without_breakout_are_not_high(self):
        for u in NO_BREAKOUT:
            with self.subTest(u):
                self.assertFalse({r for r in rules(b"/x" + u + b".txt") if r.startswith("Azure:")})

    def test_v5_rules_need_every_condition(self):
        for u, want in V5.items():
            with self.subTest(u):
                self.assertEqual({r for r in rules(b"/x" + u + b".txt") if r.endswith("-v5")}, want)

    def test_afd5_rewrites_equal_verbatim(self):
        orig = [re.compile(p, re.ASCII) for p in h.AFD5]
        rnd = random.Random(13)
        toks = ['"', "\u201c", "%u0022", ",", "\uff0c", " ", "\u2028", "%u2028", " _", "\x85", "1", "\uff11", "%u0031", "&h", "a",
                "g", "u", "s", "\uff2c", "%u0069", "%", "&", "%u0025", ")", "\uff09", "%u0029", "%u0009", "'", "\u2018", "rem ",
                "\uff1a", "\n", "\r", "\0", "%u000a", "x", "-", "12345", "\xe2\x80\x8b", "9"]
        for _ in range(30000):
            t = "".join(rnd.choice(toks) for _ in range(rnd.randint(1, 10)))
            for i, rx in enumerate(orig):
                self.assertEqual(bool(rx.search(t)), any(c.search(t) for c in h.RX_AFD5[i]), (i, t))

    def test_appgw5_then_equals_dot_star(self):
        def plain(p):
            return re.compile(h.appgw5(p.replace(".*", "(?:x)")).pattern.replace(b"(?:x)", b".*"))
        pairs = [(plain(p), h.appgw5(p)) for c in h.APPGW5 for p in c if ".*" in p]
        self.assertEqual(len(pairs), 5)
        rnd = random.Random(17)
        toks = [b")", b"%u0029", b" ", b"\n", b"\r", b"'", b"%u0027", b":", b"rem", b"REM", b"%u0020", b"\x85", b"\xe2\x80\xa8",
                b"%u000a", b"\x00", b"x", b"_"]
        for _ in range(30000):
            t = b"".join(rnd.choice(toks) for _ in range(rnd.randint(1, 10)))
            for o, w in pairs:
                self.assertEqual(bool(o.search(t)), w.search(t), (o.pattern[:30], t))

    def test_appgw5_latin1_translation(self):
        """Assumed engine model (RE2, Latin-1); the translation matched Go regexp on the verbatim values under it."""
        g1, g4, g5 = h.RX_APPGW5[0], h.RX_APPGW5[3], h.RX_APPGW5[4]
        self.assertTrue(g1[1].search(b"a\x93,"))
        self.assertFalse(g1[1].search(b"a\xc2\x93,"))
        self.assertFalse(any(rx.search("\uff09".encode()) for rx in g4))
        self.assertTrue(g4[0].search(b",1\xa0)"))
        self.assertTrue(g5[0].search(b")\xe2\x80\xa8"))
        self.assertFalse(g5[0].search(")\u2029".encode()))

    def test_plus_is_literal_in_raw_path_but_space_in_w3c_stem(self):
        self.assertEqual(rules(b"/t_%22+,+1)%0a.txt"), {"Azure:plus-as-space"})
        self.assertIn("Azure:AppGwV3[3]", rules(b'/t_"+,+1)%0a.txt', "w3c"))


class Corelight(unittest.TestCase):
    def test_tiers(self):
        cases = {
            b"/t14_%E2%80%9C/.../%E2%80%A8Shared%20Sub%20New/x.txt": ("HIGH", "Corelight:Code_Injection_Path"),
            b"/a/shared%20sub%20x/end%20sub": ("HIGH", "Corelight:sid7709907-vb-shared-sub"),
            b"/(S(x))/t25_%E2%80%9C/.../WinSxS/%5C../x.txt": ("HIGH", "Corelight:sid7709908-full-chain"),
            b"/t13_%E2%80%9Cx%E2%80%9D/.../y.txt": ("MEDIUM", "Corelight:Suspicious_Path"),
            b"/(S(abc))/t11/..?\\../x.txt": ("MEDIUM", "Corelight:sid7709905-cookieless-bslash"),
            b"/x%EF%BC%82/../y": ("MEDIUM", "Corelight:sid7709906-fullwidth-quote+dotdot"),
            b"/t09/.../x.txt": ("LOW", "noncanonical-dot-dir"),
            b"/t12/WinSxS/x.txt": ("LOW", "winsxs-segment"),
            b"/q?x=%23End%20ExternalSource": ("LOW", "vb-keyword"),
        }
        for uri, (sev, rule) in cases.items():
            with self.subTest(uri):
                hits = h.detect(rec(uri))[0]
                self.assertIn((sev, rule), hits)

    def test_vb_sub_two_step_equals_original_regex(self):
        orig = re.compile(rb"shared\s+sub\b.*\bend\s+sub", re.I | re.S)
        rnd = random.Random(7)
        toks = [b"shared", b"sub", b"end", b" ", b"\t", b"x", b"_", b"\n", b"SUB", b"Shared", b"1", b"%"]
        for _ in range(20000):
            u = b"".join(rnd.choice(toks) for _ in range(rnd.randint(0, 12)))
            m = h.VB_SHARED.search(u)
            self.assertEqual(bool(orig.search(u)), bool(m and h.VB_END.search(u, m.end())), u)


class NewSources(unittest.TestCase):
    def test_tiers(self):
        cases = {
            b"/x%E2%80%9Cabc%E2%80%A8.txt": ("HIGH", "CERTFR:ALE-020"),
            b"/q?a=%EF%BC%82x%E2%80%A9": ("HIGH", "CERTFR:ALE-020"),
            b"/(X(a))/../../x%E2%80%93y": ("HIGH", "ET:sid2072931-cookieless-genpunct-traversal"),
            b"/(S(a))/x?%u2013/%2e%2e/%2e%2e/": ("HIGH", "ET:sid2072931-cookieless-genpunct-traversal"),
            b"/(S(a))/./../x": ("MEDIUM", "ET:sid2072933-cookieless-traversal"),
            b"/(X(x%c0%ae%c0%ae%c0%af..\\y": ("MEDIUM", "ET:sid2072933-cookieless-traversal"),
            b"/(X(abc))/default.aspx": ("LOW", "ET:sid2072935-cookieless-token"),
            b"/WEB~1.CON": ("MEDIUM", "IIS2Bleed:sid2072941-web-config-shortname"),
            b"/app/web%7E1.*": ("MEDIUM", "IIS2Bleed:sid2072941-web-config-shortname"),
        }
        for uri, hit in cases.items():
            with self.subTest(uri):
                self.assertIn(hit, h.detect(rec(uri))[0])

    def test_benign_shapes_are_silent(self):
        for uri in (b"/x%E2%80%A8y%E2%80%9Cz", b"/x%E2%80%9Cbook%E2%80%9D.pdf", b"/(S(abcdefghij0123456789abcd))/default.aspx",
                    b"/(X(1))/", b"/(F(a))/../../x", b"/app/(X(a))/../../x%E2%80%93", b"/(S(a1))/x/.y/z", b"/(s(a))/../../",
                    b"/WebResource.axd?d=pynGkmcFUV13He1Qd6_TZA2&t=638000000000000000", b"/web~1/index.html",
                    b"/~user/web.config"):
            with self.subTest(uri):
                self.assertFalse({r for _, r in h.detect(rec(uri))[0] if not r.startswith(("unicode-quote", "noncanonical"))})

    def test_traversal_needs_cookieless_prefix_and_two_segments(self):
        self.assertNotIn("ET:sid2072933-cookieless-traversal", rules(b"/(S(a))/../x"))
        self.assertIn("ET:sid2072933-cookieless-traversal", rules(b"/(S(a))/..//..\\x"))

    def test_iis2bleed_is_labelled_with_its_cve(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "httperr1.log"
            p.write_bytes(b"#Fields: date time c-ip c-port s-ip s-port cs-version cs-method cs-uri sc-status s-siteid s-reason "
                          b"s-queuename\r\n2026-12-12 10:00:00 192.0.2.90 50000 198.51.100.1 443 HTTP/2.0 GET /WEB~1.CON 404 1 "
                          b"NotFound DefaultAppPool\r\n")
            rc, found, _ = run(p)
        self.assertEqual(rc, 0)
        self.assertEqual([(f["severity"], f["cves"]) for f in found], [("MEDIUM", ["CVE-2026-145705"])])
        r = dict(rec(b"/x%E2%80%9Cabc%E2%80%A8/WEB~1.CON"), file="f", line=1)
        self.assertEqual(h.finding(r, *h.detect(r))["cves"], ["CVE-2026-142748", "CVE-2026-145705"])


class Layouts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.f = by_line(run(FX, "--json-field", "properties.requestUri", "--json-client", "properties.clientIp")[1])

    def sev(self, name, line):
        f = self.f.get((name, line))
        return f and f["severity"]

    def test_w3c_lab_capture(self):
        high = [n for (fn, n), f in self.f.items() if fn == "w3c_lab.log" and f["severity"] == "HIGH"]
        self.assertEqual(len(high), 8)
        self.assertIn("Corelight:Code_Injection_Path", self.f[("w3c_lab.log", 29)]["rules"])
        self.assertTrue(self.f[("w3c_lab.log", 22)]["reached_iis"])

    def test_httperr_layouts(self):
        rows = {n: f for (fn, n), f in self.f.items() if fn == "httperr_2025.log"}
        self.assertEqual(sum(f["severity"] == "HIGH" for f in rows.values()), 12)
        self.assertEqual(rows[11]["rules"], ["Azure:plus-as-space"])
        self.assertFalse(rows[5]["reached_iis"])
        self.assertEqual(rows[5]["reason"], "URL")
        self.assertEqual(self.sev("httperr_2016.log", 5), "HIGH")
        self.assertEqual(self.f[("httperr_2016.log", 5)]["client"], "203.0.113.7")
        self.assertIsNone(self.sev("httperr_2016.log", 6))

    def test_bom_midfile_fields_and_custom_xff(self):
        self.assertEqual(self.sev("bom_restart.log", 3), "HIGH")
        f = self.f[("bom_restart.log", 6)]
        self.assertEqual((f["severity"], f["client"], f["x_forwarded_for"]), ("HIGH", "198.51.100.40", "203.0.113.99"))

    def test_ansi_logs(self):
        self.assertEqual(self.sev("ansi_cp1252.log", 2), "HIGH")
        self.assertIsNone(self.sev("ansi_cp1252.log", 3))
        self.assertIsNone(self.sev("ansi_cp1257.log", 2))
        self.assertEqual(self.sev("ansi_cp1257.log", 3), "LOW")  # U+2028 is not representable in ANSI: lost
        self.assertEqual(self.sev("ansi_cp1257.log", 4), "HIGH")

    def test_central_w3c_site_and_host(self):
        f = self.f[("central_w3c.log", 6)]
        self.assertEqual((f["severity"], f["site"], f["host"]), ("HIGH", "W3SVC2", "shop.example.com"))
        self.assertEqual(self.f[("central_w3c.log", 8)]["site"], "W3SVC3")

    def test_app_service_layout(self):
        f = self.f[("appservice_http.log", 4)]
        self.assertEqual((f["severity"], f["site"], f["host"], f["client"]), ("HIGH", "EXAMPLE-APP", "app.example.com", "203.0.113.50"))
        self.assertIsNone(self.sev("appservice_http.log", 3))

    def test_benign_is_silent(self):
        self.assertFalse([k for k in self.f if k[0] == "benign.log"])

    def test_no_header_whole_line_scan(self):
        self.assertEqual(self.sev("noheader.log", 1), "HIGH")
        self.assertIsNone(self.f[("noheader.log", 1)]["reached_iis"])

    def test_json_lines(self):
        f = self.f[("frontdoor.jsonl", 1)]
        self.assertEqual((f["severity"], f["source"], f["client"]), ("HIGH", "json", "203.0.113.70"))
        self.assertIsNone(self.sev("frontdoor.jsonl", 2))
        rc, found, err = run(FX / "cloudflare.jsonl", "--json-field", "ClientRequestURI", "--json-client", "ClientIP")
        self.assertEqual(rc, 1)
        self.assertEqual([(f["line"], f["client"]) for f in found], [(1, "2001:db8::70"), (2, "2001:db8::71")])
        self.assertIn("unparsed=0", err)

    def test_json_missing_field_counts_unparsed(self):
        err = run(FX / "frontdoor.jsonl", "--json-field", "properties.requestUri")[2]
        self.assertIn("records=4 unparsed=2", err)


class Archives(unittest.TestCase):
    def test_gz_bz2_zip_match_plain(self):
        data = (FX / "w3c_lab.log").read_bytes()
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "u_ex1.log.gz").write_bytes(gzip.compress(data))
            (d / "u_ex2.log.bz2").write_bytes(bz2.compress(data))
            with zipfile.ZipFile(d / "logs.zip", "w") as z:
                z.writestr("W3SVC1/u_ex3.log", data)
            rc, found, err = run(d)
        self.assertEqual(rc, 1)
        self.assertIn("files=3", err)
        _, plain, _ = run(FX / "w3c_lab.log")
        want = sorted((f["line"], f["severity"]) for f in plain)
        for suffix in ("u_ex1.log.gz", "u_ex2.log.bz2", "logs.zip!W3SVC1/u_ex3.log"):
            self.assertEqual(sorted((f["line"], f["severity"]) for f in found if f["file"].endswith(suffix)), want)

    def test_corrupt_gz_is_reported_and_others_still_scanned(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            good = gzip.compress((FX / "noheader.log").read_bytes())
            (d / "a.log.gz").write_bytes(good[:20] + b"\xff" * 40 + good[60:])
            (d / "c.log.gz").write_bytes(good[:10] + b"\x07" + good[11:])  # reserved deflate block type: zlib.error
            (d / "b.log").write_bytes((FX / "noheader.log").read_bytes())
            rc, found, err = run(d)
        self.assertIn("errors=2", err)
        self.assertIn("invalid block type", err)
        self.assertEqual([Path(f["file"]).name for f in found], ["b.log"])
        self.assertEqual(rc, 1)


class ExitCodes(unittest.TestCase):
    def test_codes(self):
        self.assertEqual(run(FX / "benign.log")[0], 0)
        self.assertEqual(run(FX / "noheader.log")[0], 1)
        self.assertEqual(run(FX / "benign.log", "--since", "2026-12")[0], 2)
        self.assertEqual(run(FX / "benign.log", "--max-line", "10")[0], 2)
        self.assertEqual(run(FX / "nope.log")[0], 3)
        self.assertEqual(run(FX / "benign.log", FX / "nope.log")[0], 3)
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(run(d)[0], 3)

    def test_min_severity_and_outputs(self):
        with tempfile.TemporaryDirectory() as d:
            out, summ = Path(d) / "o.jsonl", Path(d) / "s.json"
            rc, _, _ = run(FX / "w3c_lab.log", "--min-severity", "HIGH", "-o", out, "--summary", summ)
            lines = [json.loads(x) for x in out.read_text(encoding="ascii").splitlines()]
            self.assertEqual(rc, 1)
            self.assertEqual({f["severity"] for f in lines}, {"HIGH"})
            self.assertEqual(json.loads(summ.read_text())["clients"]["192.0.2.10"]["HIGH"], 8)


class Since(unittest.TestCase):
    def test_since_skips_older_dated_records_only(self):
        rc, found, err = run(FX / "central_w3c.log", FX / "noheader.log", "--since", "2026-12-08")
        self.assertIn("skipped_since=1", err)
        self.assertEqual(rc, 1)
        rc, found, err = run(FX / "w3c_lab.log", FX / "noheader.log", FX / "cloudflare.jsonl", "--since", "2026-12-09",
                             "--json-field", "ClientRequestURI")
        self.assertEqual(sorted(Path(f["file"]).name for f in found), ["cloudflare.jsonl", "cloudflare.jsonl", "noheader.log"])


class Hostile(unittest.TestCase):
    def test_padded_line_still_detected_and_flagged(self):
        line = (b"2026-12-08 01:00:00 198.51.100.20 GET /a.txt a=%22,1)%0a 80 - 192.0.2.80 " + b"A" * 200000
                + b" - 404 0 2 1\r\n")
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "pad.log"
            p.write_bytes(W3C_FIELDS + line
                          + b"2026-12-08 01:00:01 198.51.100.20 GET /b.txt b=%22,2)%0a 80 - 192.0.2.81 fx - 404 0 2 1\r\n")
            rc, found, err = run(p)
        self.assertEqual(rc, 1)
        self.assertEqual([(f["client"], f["truncated"]) for f in found], [("192.0.2.80", True), ("192.0.2.81", False)])
        self.assertIn("truncated=1", err)

    def test_truncation_alone_is_incomplete_coverage(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "long.log"
            p.write_bytes(b"x" * 5000000)
            rc, found, err = run(p, "--max-line", "4096")
        self.assertEqual((rc, found), (3, []))
        self.assertIn("truncated=1", err)

    def test_capped_reader_is_bounded_and_resyncs(self):
        stats = {"truncated": 0}
        out = list(h.capped(io.BytesIO(b"a" * 10000 + b"\nok\r\n" + b"b" * 1024 + b"\r\n"), 1024, stats))
        self.assertEqual([(len(l), c) for l, c in out], [(1024, True), (4, False), (1026, False)])

    def test_worst_case_lines_are_fast(self):
        n = 65536
        for u in (b"shared sub " * (n // 11), b'",1' * (n // 3), b'"' + b",1" * (n // 2), b"%u0022," + b"%u0031" * (n // 6),
                  b"/.." + b" " * n, b"/" + b"." * n, b"\xe2\x80\x9c,1" * (n // 5), b'",1)' + b"%" * n, b'",1)' + b"&" * n,
                  b'",1)' + b"%u0030" * (n // 6), b'",1)' + b")'" * (n // 2), b'",1)' + b"),1" * (n // 3), b'"' + b"%20" * (n // 3),
                  b"(X(a))/" + b"." * n, b"(S(a))/" + b"./" * (n // 2) + b"x", b"\xe2\x80\x9c" + b"\xe2\x80\x9d" * (n // 3)):
            for kind in ("httperr", "w3c", "raw"):
                r = rec(b"/" + u, kind)
                t = time.perf_counter()
                h.detect(r)
                self.assertLess(time.perf_counter() - t, 1.0, (u[:20], kind))

    def test_prefilter_never_changes_results(self):
        rnd = random.Random(3)
        always = re.compile(b"")
        samples = [b"/x" + p for pair in PER_REGEX.values() for p in pair] + \
                  [b"".join(rnd.choice(TOKENS) for _ in range(rnd.randint(1, 15))) for _ in range(3000)]
        for u in samples:
            for kind in ("httperr", "w3c"):
                r = rec(u, kind)
                a = h.detect(r)[0]
                h.PREFILTER, saved = always, h.PREFILTER
                try:
                    self.assertEqual(a, h.detect(r)[0], u)
                finally:
                    h.PREFILTER = saved

    def test_terminal_output_is_escaped(self):
        evil = '{"u":"/a_%22,1)%0a","c":"\\u001b[2J\\u001b]0;pwn\\u0007\\u009b31m\\u202egpj.exe"}\n'
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "evil.jsonl"
            p.write_text(evil, encoding="utf-8")
            rc, found, err = run(p, "--json-field", "u", "--json-client", "c")
        self.assertEqual(rc, 1)
        self.assertTrue(err.isascii())
        self.assertNotIn("\x1b", err)
        self.assertNotIn("\x07", err)
        self.assertIn("\\x1b[2J", err)
        self.assertIn("\\x9b31m", err)
        self.assertIn("\\u202e", err)
        self.assertEqual(found[0]["client"], "\x1b[2J\x1b]0;pwn\x07\x9b31m\u202egpj.exe")

    def test_esc(self):
        self.assertEqual(h.esc("a\x1b[0m\x7f\x9b\u202e\u00e9b"), "a\\x1b[0m\\x7f\\x9b\\u202e\\xe9b")


class QueryParity(unittest.TestCase):
    """The regexes shipped in queries/ (RE2/PCRE text form) flag exactly what the hunter's Azure set flags."""

    @classmethod
    def setUpClass(cls):
        cls.rx = {n: query_regexes(n) for n in ("nemesiis_high.kql", "nemesiis_high.spl")}
        rnd = random.Random(11)
        cls.samples = [b"/x" + p + b".txt" for pair in PER_REGEX.values() for p in pair] + [b"/x" + u + b".txt" for u in V5] + \
                      [b"/x" + u + b".txt" for u in NO_BREAKOUT] + \
                      [b"/a/Shared%20Sub%20x/End%09Sub", b"/a/shared%20sub/end%20sub", b"/a/shared%20subend%20sub",
                       b"/a/shared%20sub_x/end%20sub", b"/a/shared%20sub%20x_end%20sub", b"/q?a=shared+sub+%0a+end+sub"] + \
                      [b"".join(rnd.choice(TOKENS) for _ in range(rnd.randint(4, 16))) for _ in range(2000)] + \
                      [slotted(rnd) for _ in range(4000)]
        for name in ("w3c_lab.log", "httperr_2025.log", "httperr_2016.log", "ansi_cp1252.log", "central_w3c.log",
                     "bom_restart.log", "benign.log"):
            with open(FX / name, "rb") as fh:
                for r in h.records(name, fh, {"truncated": 0, "lines": 0, "unparsed": 0}, 65536):
                    cls.samples.append(r)

    def test_same_regexes_in_both_files(self):
        self.assertEqual({k: v.pattern for k, v in self.rx["nemesiis_high.kql"].items()},
                         {k: v.pattern for k, v in self.rx["nemesiis_high.spl"].items()})

    def test_re2_safe_constructs(self):
        for rx in self.rx["nemesiis_high.kql"].values():
            self.assertIsNone(re.search(r"\(\?[<=!>P]|\\[1-9]|[*+?}][+]|\\[sSdDwWbBv]", rx.pattern), rx.pattern)

    def test_azure_parity(self):
        """Exact on UTF-8 views (all a text table can hold); raw cp1252 bytes mixed with UTF-8 only the hunter sees."""
        rx = self.rx["nemesiis_high.kql"]
        vbsub, afd5 = rx["rx_vbsub"], [rx[f"rx_afd5_{i}"] for i in range(1, 5)]
        skip = {"Azure:plus-as-space", "Azure:AppGwV3-v5"}
        n = {"hit": 0, "miss": 0, "hunter_only": 0}
        for s in self.samples:
            r = s if isinstance(s, dict) else rec(s)
            got = h.detect(r)[0]
            uris = h.views(r)[1]
            utf8 = all(re.fullmatch(rb"[\x00-\x7f]*", u) or u.decode("utf-8", "ignore").encode() == u for u in uris)
            views = {t.lower() for u in uris for t in (u.decode("utf-8", "replace"), u.decode("latin-1"))}
            want = any(lab.startswith(("Azure:", "CERTFR:")) and lab not in skip for _, lab in got)
            q = any(rx["rx_azure"].search(t) or rx["rx_afdc"].search(t) or rx["rx_certfr"].search(t)
                    or all(a.search(t) for a in afd5) for t in views)
            with self.subTest(s if isinstance(s, bytes) else (s["file"], s["line"])):
                self.assertEqual(any(vbsub.search(t) for t in views), ("HIGH", "Corelight:sid7709907-vb-shared-sub") in got)
                if utf8:
                    self.assertEqual(q, want)
                    n["hit" if want else "miss"] += 1
                else:
                    self.assertLessEqual(q, want or ("HIGH", "Azure:AppGwV3-v5") in got)
                    n["hunter_only"] += want and not q
        self.assertGreater(min(n["hit"], n["miss"]), 500, n)


class Sanitized(unittest.TestCase):
    DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]

    def test_fixtures_use_documentation_addresses_only(self):
        for p in FX.iterdir():
            text = p.read_bytes().decode("latin-1")
            for ip in re.findall(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])|(?<![\w:])[0-9a-f:]*::[0-9a-f:]*|(?:[0-9a-f]{1,4}:){3,7}[0-9a-f]{1,4}", text):
                with self.subTest(file=p.name, ip=ip):
                    self.assertTrue(any(ipaddress.ip_address(ip) in n for n in self.DOC_NETS))
            for host in re.findall(r"[a-z0-9.-]+\.(?:com|net|org|lv|local|rest|internal|corp)\b", text, re.I):
                self.assertTrue(host.lower().endswith("example.com"), (p.name, host))


if __name__ == "__main__":
    unittest.main()
