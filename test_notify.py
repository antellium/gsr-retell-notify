#!/usr/bin/env python3
"""Property details, lead categories, and website-buyer burst cadence."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("PUBLIC_URL", "https://example.test")
os.environ.setdefault("TWILIO_ACCOUNT_SID", "ACtest")
os.environ.setdefault("TWILIO_AUTH_TOKEN", "token")
os.environ.setdefault("ANTHONY_CELL_PHONE", "+17135550000")
os.environ.setdefault("TWILIO_FROM_NUMBER", "+18328003644")

import poller


class PropertyAndCategoryTests(unittest.TestCase):
    def test_home_property_formats_for_whisper_and_sms(self):
        prop = poller.merge_property({
            "property_type": "Single Family Residence",
            "street": "10 Oak St",
            "city": "Spring",
            "price": "350000",
        })
        self.assertEqual(prop["property_type"], "Home")
        self.assertEqual(
            poller.spoken_property(prop),
            "Home at 10 Oak St, Spring, $350,000")
        self.assertEqual(
            poller.sms_property(prop),
            "Home · 10 Oak St, Spring · $350,000")
        whisper = poller.showing_whisper(
            "Sam", "10 Oak St", "Spring", "350000", property_type="Residential")
        self.assertTrue(whisper.startswith("New Website Buyer Lead."))
        self.assertIn("Home at 10 Oak St, Spring, $350,000", whisper)
        sms = poller.format_website_sms(whisper, poller.CATEGORY_WEBSITE, prop, "Sam", "+12815550101")
        self.assertTrue(sms.startswith("New Website Buyer Lead\n"))
        self.assertIn("Home · 10 Oak St, Spring · $350,000", sms)

    def test_land_property_formats_for_whisper_and_sms(self):
        prop = poller.property_from_mapping({
            "property": {
                "type": "Vacant Land",
                "street": "County Road 4412",
                "city": "Conroe",
                "price": 89000,
            }
        })
        self.assertEqual(prop["property_type"], "Land")
        self.assertEqual(
            poller.spoken_property(prop),
            "Land at County Road 4412, Conroe, $89,000")
        whisper = poller.signup_whisper(
            "Lena", "County Road 4412", "Conroe", 89000, property_type="Lot")
        self.assertTrue(whisper.startswith("New Website Buyer Lead."))
        self.assertIn("Land at County Road 4412, Conroe, $89,000", whisper)
        sms = poller.format_website_sms(whisper, poller.CATEGORY_WEBSITE, prop)
        self.assertIn("Land · County Road 4412, Conroe · $89,000", sms)

    def test_missing_property_fields_fall_back_cleanly(self):
        self.assertEqual(poller.spoken_property({}), "")
        self.assertEqual(poller.sms_property({}), "")
        self.assertEqual(
            poller.signup_whisper("Nate", "", ""),
            "New Website Buyer Lead. New website sign up from Nate.")
        whisper = poller.showing_whisper("Ada", "2 New St", "Conroe")
        self.assertEqual(
            whisper,
            "New Website Buyer Lead. 2 New St, Conroe. "
            "Website showing request from Ada.")
        self.assertNotIn("Home", whisper)
        self.assertNotIn("Land", whisper)
        call = {
            "from_number": "+17135551212",
            "to_number": "+18328003644",
            "start_timestamp": 1_700_000_000_000,
            "end_timestamp": 1_700_000_045_000,
            "call_analysis": {"call_summary": "A caller asked about hours."},
        }
        spoken = poller.build_whisper(call)
        self.assertTrue(spoken.startswith("Listing Lead."))
        self.assertIn("A caller asked about hours.", spoken)
        sms = poller.format_sms(call)
        self.assertTrue(sms.startswith("Listing Lead\n"))
        self.assertNotIn(" · ", sms.split("\n")[1] if "\n" in sms else sms)

    def test_retell_call_extracts_home_from_summary_and_custom_fields(self):
        call = {
            "from_number": "+17135551212",
            "to_number": "+18328003644",
            "start_timestamp": 1_700_000_000_000,
            "end_timestamp": 1_700_000_040_000,
            "transcript": "I want to see the house at 10 Oak Street in Spring.",
            "call_analysis": {
                "call_summary": "Caller asked about the home at 10 Oak Street in Spring, listed at $350,000.",
                "custom_analysis_data": {"property_type": "Home", "city": "Spring"},
            },
        }
        prop = poller.extract_call_property(call)
        self.assertEqual(prop["property_type"], "Home")
        self.assertIn("Oak", prop["street"])
        self.assertEqual(prop["city"], "Spring")
        whisper = poller.build_whisper(call)
        sms = poller.format_sms(call)
        self.assertTrue(whisper.startswith("Listing Lead."))
        self.assertIn("Home", whisper)
        self.assertIn("$350,000", whisper)
        self.assertTrue(sms.startswith("Listing Lead\n"))
        self.assertIn("Home", sms)
        self.assertIn("$350,000", sms)

    def test_website_and_listing_categories_are_distinct(self):
        self.assertEqual(poller.classify_website_lead("Website", "registration"),
                         poller.CATEGORY_WEBSITE)
        listing_call = {
            "call_analysis": {
                "call_summary": "Caller asked if the listing on Oak Street is still available.",
            }
        }
        self.assertEqual(poller.classify_retell_call(listing_call), poller.CATEGORY_LISTING)
        website_call = {
            "call_analysis": {
                "call_summary": "Caller said they signed up on the website and want a showing.",
                "custom_analysis_data": {"lead_category": "website_buyer"},
            }
        }
        self.assertEqual(poller.classify_retell_call(website_call), poller.CATEGORY_WEBSITE)
        self.assertEqual(poller.category_label(poller.CATEGORY_WEBSITE), "New Website Buyer Lead")
        self.assertEqual(poller.category_label(poller.CATEGORY_LISTING), "Listing Lead")
        listing_sms = poller.format_sms({
            "from_number": "+17135551212",
            "to_number": "+18328003644",
            "call_analysis": {"call_summary": "Asked about the listing."},
        })
        self.assertTrue(listing_sms.startswith("Listing Lead\n"))
        self.assertNotIn("New Website Buyer Lead", listing_sms)


class CadenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self._state_path = poller.STATE_PATH
        poller.STATE_PATH = Path(self.tmp.name) / "callback_state.json"
        poller.SESSIONS.clear()
        poller.save_state({"leads": {}, "closed": [], "blocked": [], "seen_calls": []})
        self.now = 1_700_000_000
        self.rings = []
        self._ring = poller.ring_anthony
        poller.ring_anthony = lambda s_id: self.rings.append(s_id) or "CA-test"
        self._sms = poller.send_sms
        poller.send_sms = lambda body: 201

    def tearDown(self):
        poller.STATE_PATH = self._state_path
        poller.SESSIONS.clear()
        poller.ring_anthony = self._ring
        poller.send_sms = self._sms
        self.tmp.cleanup()

    def _queue(self, number, category):
        poller.enqueue(
            number, "+18328003644", f"{poller.category_label(category)}.",
            f"id:{number}", category=category)

    def _lead(self, number):
        return poller.load_state()["leads"][number]

    def _finish_session(self):
        poller.SESSIONS.clear()

    def test_website_buyer_burst_then_ninety_minutes(self):
        number = "+17135550111"
        with mock.patch("poller.time.time", return_value=self.now):
            self._queue(number, poller.CATEGORY_WEBSITE)
        lead = self._lead(number)
        self.assertEqual(lead["next_ring_ts"], self.now)
        self.assertEqual(lead["burst_rings"], 0)

        sid = poller.tick(now=self.now)
        self.assertTrue(sid)
        self.assertEqual(len(self.rings), 1)
        lead = self._lead(number)
        self.assertEqual(lead["rings"], 1)
        self.assertEqual(lead["burst_rings"], 1)
        self.assertEqual(lead["next_ring_ts"], self.now + poller.BURST_SECS)
        self._finish_session()

        self.assertIsNone(poller.tick(now=self.now + 30))
        self.assertEqual(len(self.rings), 1)

        sid = poller.tick(now=self.now + poller.BURST_SECS)
        self.assertTrue(sid)
        lead = self._lead(number)
        self.assertEqual(lead["burst_rings"], 2)
        self.assertEqual(lead["next_ring_ts"], self.now + 2 * poller.BURST_SECS)
        self._finish_session()

        sid = poller.tick(now=self.now + 2 * poller.BURST_SECS)
        self.assertTrue(sid)
        lead = self._lead(number)
        self.assertEqual(lead["burst_rings"], 3)
        self.assertEqual(lead["next_ring_ts"], self.now + 2 * poller.BURST_SECS + poller.RETRY_SECS)
        self._finish_session()

        self.assertIsNone(poller.tick(now=self.now + 2 * poller.BURST_SECS + 10 * 60))
        sid = poller.tick(now=self.now + 2 * poller.BURST_SECS + poller.RETRY_SECS)
        self.assertTrue(sid)
        lead = self._lead(number)
        self.assertEqual(lead["burst_rings"], 4)
        self.assertEqual(
            lead["next_ring_ts"],
            self.now + 2 * poller.BURST_SECS + 2 * poller.RETRY_SECS)

    def test_listing_lead_keeps_ninety_minute_cadence(self):
        number = "+17135550112"
        with mock.patch("poller.time.time", return_value=self.now):
            self._queue(number, poller.CATEGORY_LISTING)
        sid = poller.tick(now=self.now)
        self.assertTrue(sid)
        lead = self._lead(number)
        self.assertEqual(lead["rings"], 1)
        self.assertEqual(lead.get("burst_rings") or 0, 0)
        self.assertEqual(lead["next_ring_ts"], self.now + poller.RETRY_SECS)
        self._finish_session()

        self.assertIsNone(poller.tick(now=self.now + poller.BURST_SECS))
        self.assertIsNone(poller.tick(now=self.now + 2 * poller.BURST_SECS))
        sid = poller.tick(now=self.now + poller.RETRY_SECS)
        self.assertTrue(sid)
        self.assertEqual(self._lead(number)["next_ring_ts"], self.now + 2 * poller.RETRY_SECS)

    def test_website_burst_does_not_pull_listing_lead_forward(self):
        website = "+17135550113"
        listing = "+17135550114"
        with mock.patch("poller.time.time", return_value=self.now):
            self._queue(listing, poller.CATEGORY_LISTING)
            self._queue(website, poller.CATEGORY_WEBSITE)
        sid = poller.tick(now=self.now)
        self.assertTrue(sid)
        self.assertEqual(set(poller.SESSIONS[sid]["queue"]), {website, listing})
        self._finish_session()
        self.assertEqual(self._lead(listing)["next_ring_ts"], self.now + poller.RETRY_SECS)
        self.assertEqual(self._lead(website)["next_ring_ts"], self.now + poller.BURST_SECS)

        sid = poller.tick(now=self.now + poller.BURST_SECS)
        self.assertTrue(sid)
        self.assertEqual(poller.SESSIONS[sid]["queue"], [website])
        self.assertEqual(self._lead(listing)["rings"], 1)
        self.assertEqual(self._lead(website)["burst_rings"], 2)

    def test_legacy_lead_without_category_keeps_ninety_minutes(self):
        number = "+17135550115"
        poller.save_state({
            "leads": {number: {
                "number": number, "line": "+18328003644",
                "whisper": "A caller left a message.", "calls": 1,
                "first_call_ts": self.now, "last_call_ts": self.now,
                "rings": 0, "call_ids": ["c1"], "status": "pending",
                "next_ring_ts": self.now,
            }},
            "closed": [], "blocked": [], "seen_calls": [],
        })
        self.assertTrue(poller.tick(now=self.now))
        self.assertEqual(self._lead(number)["next_ring_ts"], self.now + poller.RETRY_SECS)

    def test_answered_website_lead_still_closes(self):
        number = "+17135550116"
        with mock.patch("poller.time.time", return_value=self.now):
            self._queue(number, poller.CATEGORY_WEBSITE)
        sid = poller.tick(now=self.now)
        poller.voice_key(sid, 0, "2")
        state = poller.load_state()
        self.assertNotIn(number, state["leads"])
        self.assertEqual(state["closed"][-1]["status"], "handled")
        self._finish_session()
        self.assertIsNone(poller.tick(now=self.now + poller.BURST_SECS))


if __name__ == "__main__":
    unittest.main()
