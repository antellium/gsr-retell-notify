#!/usr/bin/env python3
"""Alert-call checks: a live or machine answer always hears the menu, and a
call with no keypress leaves the lead pending."""
import os
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("PUBLIC_URL", "https://example.test")
os.environ.setdefault("TWILIO_ACCOUNT_SID", "ACtest")
os.environ.setdefault("TWILIO_AUTH_TOKEN", "token")
os.environ.setdefault("ANTHONY_CELL_PHONE", "+17135550000")
os.environ.setdefault("TWILIO_FROM_NUMBER", "+18328003644")

import poller


class AlertCallTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self._state_path = poller.STATE_PATH
        poller.STATE_PATH = Path(self.tmp.name) / "callback_state.json"
        poller.SESSIONS.clear()
        self.number = "+17135551212"
        self.now = 1_700_000_000
        poller.save_state({
            "leads": {self.number: {
                "number": self.number,
                "line": "+18328003644",
                "whisper": "A caller left a message.",
                "calls": 1,
                "first_call_ts": self.now,
                "last_call_ts": self.now,
                "rings": 1,
                "call_ids": ["c1"],
                "status": "pending",
                "next_ring_ts": self.now + poller.RETRY_SECS,
            }},
            "closed": [],
            "blocked": [],
            "seen_calls": [],
        })
        self.sid = "sess1"
        poller.SESSIONS[self.sid] = {
            "queue": [self.number], "call_sid": "CA1", "started": self.now}

    def tearDown(self):
        poller.STATE_PATH = self._state_path
        poller.SESSIONS.clear()
        self.tmp.cleanup()

    def _handler(self):
        sent = {}
        handler = poller.Handler.__new__(poller.Handler)

        def _send(code, body, ctype="application/json"):
            sent["code"] = code
            sent["body"] = body
            sent["ctype"] = ctype

        handler._send = _send
        handler.sent = sent
        return handler

    def _lead(self):
        return poller.load_state()["leads"][self.number]

    def test_ring_omits_machine_detection(self):
        captured = {}

        def fake_post(url, fields):
            captured["url"] = url
            captured["fields"] = dict(fields)
            return 201, {"sid": "CA999"}

        original = poller._twilio_post
        poller._twilio_post = fake_post
        try:
            sid = poller.ring_anthony(self.sid)
        finally:
            poller._twilio_post = original
        self.assertEqual(sid, "CA999")
        fields = captured["fields"]
        self.assertNotIn("MachineDetection", fields)
        self.assertNotIn("AsyncAmd", fields)
        self.assertEqual(
            set(fields), {"To", "From", "Url", "StatusCallback", "Timeout"})
        self.assertEqual(fields["Timeout"], "25")
        self.assertEqual(fields["To"], "+17135550000")
        self.assertIn("/voice/start?s=" + self.sid, fields["Url"])
        self.assertIn("/voice/status?s=" + self.sid, fields["StatusCallback"])
        self.assertTrue(captured["url"].endswith("/Accounts/ACtest/Calls.json"))

    def test_voice_start_plays_menu_for_machine_fax_and_human(self):
        handler = self._handler()
        for answered in (
            "machine", "machine_start", "machine_end_beep", "machine_end_silence",
            "machine_end_other", "fax", "human",
        ):
            handler._voice("/voice/start", {"s": self.sid}, {"AnsweredBy": answered})
            body = handler.sent["body"]
            self.assertEqual(handler.sent["code"], 200, answered)
            self.assertEqual(handler.sent["ctype"], "text/xml", answered)
            self.assertIn("Golden Spiral callback", body, answered)
            self.assertIn("<Gather", body, answered)
            self.assertIn("Press 1 to call them now", body, answered)
            self.assertNotIn("<Hangup/>", body, answered)
        self.assertEqual(self._lead()["status"], "pending")
        self.assertEqual(self._lead()["next_ring_ts"], self.now + poller.RETRY_SECS)

    def test_no_input_repeats_once_then_hangs_up_without_closing(self):
        first = poller.voice_lead(self.sid, 0, 0)
        self.assertIn("<Gather", first)
        self.assertIn("r=1", first)
        self.assertNotIn("<Hangup/>", first)

        second = poller.voice_lead(self.sid, 0, 1)
        self.assertIn("<Gather", second)
        self.assertIn("r=2", second)
        self.assertNotIn("<Hangup/>", second)

        handler = self._handler()
        handler._voice("/voice/lead", {"s": self.sid, "i": "0", "r": "2"}, {})
        done = handler.sent["body"]
        self.assertIn("<Hangup/>", done)
        self.assertIn("90 minutes", done)
        self.assertNotIn("<Gather", done)

        state = poller.load_state()
        self.assertEqual(state["leads"][self.number]["status"], "pending")
        self.assertEqual(
            state["leads"][self.number]["next_ring_ts"], self.now + poller.RETRY_SECS)
        self.assertEqual(state["closed"], [])

    def test_ended_call_with_no_key_leaves_lead_pending(self):
        handler = self._handler()
        handler._voice("/voice/key", {"s": self.sid, "i": "0"}, {})
        self.assertEqual(self._lead()["status"], "pending")

        handler._voice("/voice/key", {"s": self.sid, "i": "0"}, {"Digits": ""})
        self.assertEqual(self._lead()["status"], "pending")

        handler._voice("/voice/status", {"s": self.sid}, {"CallStatus": "completed"})
        state = poller.load_state()
        self.assertEqual(state["leads"][self.number]["status"], "pending")
        self.assertEqual(
            state["leads"][self.number]["next_ring_ts"], self.now + poller.RETRY_SECS)
        self.assertEqual(state["closed"], [])
        self.assertNotIn(self.sid, poller.SESSIONS)

    def test_pressed_key_still_closes_the_lead(self):
        handler = self._handler()
        handler._voice("/voice/key", {"s": self.sid, "i": "0"}, {"Digits": "2"})
        state = poller.load_state()
        self.assertNotIn(self.number, state["leads"])
        self.assertEqual(state["closed"][-1]["status"], "handled")


if __name__ == "__main__":
    unittest.main()
