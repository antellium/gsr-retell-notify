#!/usr/bin/env python3
"""Website showing requests join the same ring queue as inbound calls."""
import base64
import io
import json
import os
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

os.environ.setdefault("PUBLIC_URL", "https://example.test")
os.environ.setdefault("TWILIO_ACCOUNT_SID", "ACtest")
os.environ.setdefault("TWILIO_AUTH_TOKEN", "token")
os.environ.setdefault("ANTHONY_CELL_PHONE", "+17135550000")
os.environ.setdefault("TWILIO_FROM_NUMBER", "+18328003644")

import poller


def iso(ts):
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class _Resp:
    def __init__(self, body):
        self._body = body if isinstance(body, bytes) else json.dumps(body).encode()

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class ShowingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self._state_path = poller.STATE_PATH
        self._blocklist = poller.SEED_BLOCKLIST
        poller.STATE_PATH = Path(self.tmp.name) / "callback_state.json"
        poller.SEED_BLOCKLIST = Path(self.tmp.name) / "blocked_numbers.txt"
        poller.SEED_BLOCKLIST.write_text("# none\n")
        poller.SESSIONS.clear()
        poller.save_state({"leads": {}, "closed": [], "blocked": [], "seen_calls": []})
        self.now = 1_700_000_000
        os.environ["FUB_API_KEY"] = "secret-key"
        os.environ["ADMIN_TOKEN"] = "admin-secret"
        os.environ["TWILIO_FROM_NUMBER"] = "+18328003644"
        self.sms = []
        self._send_sms = poller.send_sms
        poller.send_sms = lambda body: self.sms.append(body) or 201

    def tearDown(self):
        poller.STATE_PATH = self._state_path
        poller.SEED_BLOCKLIST = self._blocklist
        poller.SESSIONS.clear()
        poller.send_sms = self._send_sms
        os.environ.pop("FUB_API_KEY", None)
        os.environ.pop("ADMIN_TOKEN", None)
        self.tmp.cleanup()

    def test_fub_get_uses_basic_auth_and_newest_sort(self):
        seen = []

        def fake_open(req, timeout=20):
            seen.append(req)
            return _Resp({"events": []})

        with mock.patch("poller.urllib.request.urlopen", fake_open):
            result = poller.poll_fub(now=self.now)
        self.assertTrue(result["first"])
        self.assertEqual(result["results"], [])
        req = seen[0]
        token = base64.b64encode(b"secret-key:").decode()
        self.assertEqual(req.get_header("Authorization"), f"Basic {token}")
        self.assertTrue(req.full_url.startswith("https://api.followupboss.com/v1/events?"))
        self.assertIn("sort=-created", req.full_url)
        self.assertIn("limit=100", req.full_url)
        self.assertIn("createdAfter=" + iso(self.now - 30 * 60).replace(":", "%3A"), req.full_url)
        self.assertEqual(poller.load_state()["fub_not_before"], self.now - 30 * 60)
        self.assertEqual(len(seen), 1)

    def test_failed_first_fetch_does_not_open_the_window(self):
        def boom(req, timeout=20):
            raise OSError("down")

        with mock.patch("poller.urllib.request.urlopen", boom):
            with self.assertRaises(OSError):
                poller.poll_fub(now=self.now)
        self.assertNotIn("fub_not_before", poller.load_state())

    def test_poll_queues_showing_and_inquiry_once(self):
        fresh = iso(self.now - 60)
        calls = []

        def fake_get(path, query=None):
            calls.append((path, query))
            if path == "events":
                return {"events": [
                    {
                        "id": 9001,
                        "created": fresh,
                        "type": "Schedule Showing Request",
                        "personId": 42,
                        "message": "Rental showing. Prefers phone.",
                        "source": "Website",
                        "property": {
                            "street": "17644 Cedar Crest Dr",
                            "city": "Conroe",
                            "price": "1350",
                            "forRent": "1",
                            "mlsNumber": "19549825",
                        },
                    },
                    {
                        "id": 9002,
                        "created": fresh,
                        "type": "Property Inquiry",
                        "personId": 43,
                        "message": "Prefers text",
                        "property": {
                            "street": "10 Oak St",
                            "city": "Spring",
                            "price": "350000",
                        },
                    },
                    {
                        "id": 9003,
                        "created": fresh,
                        "type": "Visited Website",
                        "personId": 44,
                    },
                ]}
            if path == "people/42":
                return {
                    "firstName": "Mona",
                    "lastName": "Windham",
                    "phones": [
                        {"value": "(936) 555-0100", "type": "home"},
                        {"value": "9365550199", "normalized": "+19365550199",
                         "isPrimary": 1, "type": "mobile"},
                    ],
                }
            if path == "people/43":
                return {"name": "Sam Buyer", "phones": [{"value": "2815550101"}]}
            raise AssertionError(path)

        with mock.patch("poller.fub_get", fake_get):
            first = poller.poll_fub(now=self.now)
            second = poller.poll_fub(now=self.now + 10)
        self.assertEqual(first["results"], ["queued", "queued", "ignore"])
        self.assertEqual(second["results"], ["dupe", "dupe", "ignore"])
        self.assertEqual(calls.count(("people/42", None)), 1)
        self.assertNotIn(("people/44", None), calls)
        state = poller.load_state()
        mona = state["leads"]["+19365550199"]
        self.assertEqual(mona["line"], "+18328003644")
        self.assertEqual(mona["status"], "pending")
        self.assertEqual(mona["calls"], 1)
        self.assertEqual(mona["call_ids"], ["fub:9001"])
        self.assertEqual(mona["category"], poller.CATEGORY_WEBSITE)
        self.assertEqual(
            mona["whisper"],
            "New Website Buyer Lead. 17644 Cedar Crest Dr, Conroe, $1,350 a month. "
            "Website showing request from Mona. Prefers phone.")
        self.assertNotIn("Windham", mona["whisper"])
        self.assertNotIn("19549825", mona["whisper"])
        sam = state["leads"]["+12815550101"]
        self.assertEqual(
            sam["whisper"],
            "New Website Buyer Lead. 10 Oak St, Spring, $350,000. "
            "Website showing request from Sam. Prefers text.")
        self.assertTrue(any(body.startswith("New Website Buyer Lead") for body in self.sms))
        self.assertEqual(state["seen_fub_events"], ["9001", "9002"])
        # Press 1 dials the lead from the business line.
        poller.SESSIONS["s"] = {"queue": ["+19365550199"], "call_sid": None, "started": self.now}
        twiml = poller.voice_key("s", 0, "1")
        self.assertIn("<Number>+19365550199</Number>", twiml)
        self.assertIn('callerId="+18328003644"', twiml)

    def test_first_run_skips_events_older_than_30_minutes(self):
        calls = []

        def fake_get(path, query=None):
            calls.append(path)
            self.assertEqual(query["sort"], "-created")
            self.assertEqual(query["createdAfter"], iso(self.now - 30 * 60))
            return {"events": [
                {
                    "id": 1,
                    "created": iso(self.now - 31 * 60),
                    "type": "Schedule Showing Request",
                    "personId": 9,
                    "property": {"street": "1 Old St", "city": "Conroe", "price": "1000", "forRent": "1"},
                },
                {
                    "id": 2,
                    "created": iso(self.now - 5 * 60),
                    "type": "Schedule Showing Request",
                    "personId": 8,
                    "message": "Prefers email",
                    "property": {"street": "2 New St", "city": "Conroe"},
                },
            ]}

        people = {"people/8": {"firstName": "Ada", "phones": [{"normalized": "+17135551212"}]}}

        def fake_route(path, query=None):
            if path == "events":
                return fake_get(path, query)
            return people[path]

        with mock.patch("poller.fub_get", fake_route):
            result = poller.poll_fub(now=self.now)
        self.assertEqual(result["results"], ["too_old", "queued"])
        self.assertNotIn("people/9", calls)
        self.assertEqual(
            poller.load_state()["leads"]["+17135551212"]["whisper"],
            "New Website Buyer Lead. 2 New St, Conroe. "
            "Website showing request from Ada. Prefers email.")
        # A later poll still refuses the old event, so the backfill cannot flood.
        with mock.patch("poller.fub_get", fake_route):
            again = poller.poll_fub(now=self.now + 3600)
        self.assertEqual(again["first"], False)
        self.assertEqual(again["results"], ["too_old", "dupe"])
        self.assertEqual(list(poller.load_state()["leads"]), ["+17135551212"])

    def test_no_dialable_phone_is_skipped_and_remembered(self):
        calls = []

        def fake_get(path, query=None):
            calls.append(path)
            if path == "events":
                return {"events": [{
                    "id": 7,
                    "created": iso(self.now - 30),
                    "type": "Property Inquiry",
                    "personId": 70,
                    "property": {"street": "5 Pine", "city": "Conroe"},
                }]}
            if path == "people/70":
                return {"firstName": "Pat", "phones": [{"value": "555"}]}
            raise AssertionError(path)

        with mock.patch("poller.fub_get", fake_get):
            first = poller.poll_fub(now=self.now)
            second = poller.poll_fub(now=self.now + 5)
        self.assertEqual(first["results"], ["no_phone"])
        self.assertEqual(second["results"], ["dupe"])
        self.assertEqual(calls.count("people/70"), 1)
        self.assertEqual(poller.load_state()["leads"], {})
        self.assertEqual(poller.load_state()["seen_fub_events"], ["7"])

    def test_blocked_number_is_not_queued(self):
        poller.SEED_BLOCKLIST.write_text("9365550199\n")

        def fake_get(path, query=None):
            if path == "events":
                return {"events": [{
                    "id": 11,
                    "created": iso(self.now - 10),
                    "type": "Schedule Showing Request",
                    "personId": 11,
                    "property": {"street": "9 Elm", "city": "Conroe"},
                }]}
            return {"firstName": "Bo", "phones": [{"value": "+19365550199"}]}

        with mock.patch("poller.fub_get", fake_get):
            result = poller.poll_fub(now=self.now)
        self.assertEqual(result["results"], ["blocked"])
        self.assertEqual(poller.load_state()["leads"], {})
        self.assertEqual(poller.load_state()["seen_fub_events"], ["11"])

    def test_poller_stays_off_without_the_api_key(self):
        os.environ.pop("FUB_API_KEY")
        with mock.patch("poller.fub_get", lambda *a, **k: (_ for _ in ()).throw(AssertionError("called"))):
            self.assertEqual(poller.poll_fub(now=self.now), {"skipped": "unconfigured"})
        self.assertNotIn("fub_not_before", poller.load_state())

    def _post(self, payload, token="admin-secret", raw=None):
        body = raw if raw is not None else json.dumps(payload).encode()
        handler = poller.Handler.__new__(poller.Handler)
        sent = {}

        def _send(code, response, ctype="application/json"):
            sent["code"] = code
            sent["body"] = response

        handler._send = _send
        handler.headers = {"X-Admin-Token": token, "Content-Length": str(len(body))}
        handler.path = "/intake/showing"
        handler.rfile = io.BytesIO(body)
        handler.do_POST()
        if isinstance(sent["body"], dict):
            sent["json"] = sent["body"]
        return sent

    def test_webhook_queues_and_press_1_dials_that_phone(self):
        sent = self._post({
            "name": "Test Lead",
            "phone": "+18328003644",
            "address": "17644 Cedar Crest Dr",
            "city": "Conroe",
            "price": "$1,350/mo",
            "message": "Prefers phone",
            "source": "manual",
        })
        self.assertEqual(sent["code"], 200)
        self.assertEqual(sent["json"]["queued"], "+18328003644")
        self.assertEqual(
            sent["json"]["whisper"],
            "New Website Buyer Lead. 17644 Cedar Crest Dr, Conroe, $1,350 a month. "
            "Website showing request from Test. Prefers phone.")
        lead = poller.load_state()["leads"]["+18328003644"]
        self.assertEqual(lead["line"], "+18328003644")
        self.assertEqual(lead["status"], "pending")
        poller.SESSIONS["s"] = {"queue": ["+18328003644"], "call_sid": None, "started": self.now}
        twiml = poller.voice_key("s", 0, "1")
        self.assertIn("<Number>+18328003644</Number>", twiml)
        self.assertIn('callerId="+18328003644"', twiml)

    def test_webhook_accepts_a_ten_digit_phone(self):
        sent = self._post({
            "name": "Rita Renter",
            "phone": "2815550199",
            "address": "4 Main",
            "city": "Houston",
        })
        self.assertEqual(sent["code"], 200)
        self.assertEqual(sent["json"]["queued"], "+12815550199")
        self.assertNotIn("Prefers", sent["json"]["whisper"])

    def test_webhook_rejects_numbers_that_are_not_dialable(self):
        for phone in ("555", "not-a-phone", "", "+19005551212", None):
            sent = self._post({"name": "Nope", "phone": phone})
            self.assertEqual(sent["code"], 400, phone)
            self.assertEqual(sent["json"]["error"], "not a dialable US number")
        self.assertEqual(poller.load_state()["leads"], {})

    def test_webhook_skips_blocked_numbers_and_requires_the_admin_token(self):
        poller.SEED_BLOCKLIST.write_text("+18328003644\n")
        blocked = self._post({"name": "Test", "phone": "+18328003644", "address": "1 A", "city": "Conroe"})
        self.assertEqual(blocked["code"], 200)
        self.assertEqual(blocked["json"], {"skipped": "blocked"})
        self.assertEqual(poller.load_state()["leads"], {})
        forbidden = self._post({"name": "Test", "phone": "+17135551212"}, token="nope")
        self.assertEqual(forbidden["code"], 403)
        os.environ.pop("ADMIN_TOKEN")
        unset = self._post({"name": "Test", "phone": "+17135551212"}, token="admin-secret")
        self.assertEqual(unset["code"], 403)
        os.environ["ADMIN_TOKEN"] = "admin-secret"
        bad = self._post(None, raw=b"not-json")
        self.assertEqual(bad["code"], 400)
        self.assertEqual(poller.load_state()["leads"], {})

    def test_registration_signups_use_their_own_whisper(self):
        poller.SEED_BLOCKLIST.write_text("8325550199\n")
        fresh = iso(self.now - 60)
        people = {
            "people/1": {"firstName": "Lena", "lastName": "Cole", "phones": [{"value": "7135550111", "isPrimary": 1}]},
            "people/2": {"name": "Nate Nguyen", "phones": [{"normalized": "+12815550112"}]},
            "people/3": {"firstName": "Old", "phones": [{"value": "7135550113"}]},
            "people/4": {"firstName": "Pat", "phones": [{"value": "555"}]},
            "people/5": {"firstName": "Bo", "phones": [{"value": "+18325550199"}]},
        }
        calls = []

        def fake_get(path, query=None):
            calls.append(path)
            if path == "events":
                return {"events": [
                    {
                        "id": 31,
                        "created": fresh,
                        "type": "Registration",
                        "personId": 1,
                        "message": "Prefers phone",
                        "property": {
                            "street": "17644 Cedar Crest Dr",
                            "city": "Conroe",
                            "price": "1350",
                            "forRent": "1",
                        },
                    },
                    {
                        "id": 32,
                        "created": fresh,
                        "type": "Registration",
                        "personId": 2,
                    },
                    {
                        "id": 33,
                        "created": iso(self.now - 31 * 60),
                        "type": "Registration",
                        "personId": 3,
                        "property": {"street": "1 Old St", "city": "Conroe"},
                    },
                    {
                        "id": 34,
                        "created": fresh,
                        "type": "Registration",
                        "personId": 4,
                    },
                    {
                        "id": 35,
                        "created": fresh,
                        "type": "Registration",
                        "personId": 5,
                    },
                ]}
            return people[path]

        with mock.patch("poller.fub_get", fake_get):
            first = poller.poll_fub(now=self.now)
            second = poller.poll_fub(now=self.now + 10)
        self.assertEqual(first["results"], ["queued", "queued", "too_old", "no_phone", "blocked"])
        self.assertEqual(second["results"], ["dupe", "dupe", "too_old", "dupe", "dupe"])
        self.assertNotIn("people/3", calls)
        state = poller.load_state()
        lena = state["leads"]["+17135550111"]
        self.assertEqual(
            lena["whisper"],
            "New Website Buyer Lead. 17644 Cedar Crest Dr, Conroe, $1,350 a month. "
            "New website sign up from Lena.")
        self.assertNotIn("Prefers", lena["whisper"])
        self.assertNotIn("Cole", lena["whisper"])
        self.assertEqual(lena["calls"], 1)
        self.assertEqual(lena["call_ids"], ["fub:31"])
        self.assertEqual(
            state["leads"]["+12815550112"]["whisper"],
            "New Website Buyer Lead. New website sign up from Nate.")
        self.assertEqual(state["seen_fub_events"], ["31", "32", "34", "35"])
        self.assertNotIn("+17135550113", state["leads"])
        poller.SESSIONS["s"] = {"queue": ["+17135550111"], "call_sid": None, "started": self.now}
        twiml = poller.voice_key("s", 0, "1")
        self.assertIn("<Number>+17135550111</Number>", twiml)
