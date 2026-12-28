#!/usr/bin/env python3
"""
GSR Retell webhook receiver + Callingly-style callback bridge.

1. Retell POSTs call events to /. We re-fetch the call from the Retell API
   (so a forged webhook can't inject anything), filter spam, SMS Anthony.
2. Real leads, plus website showing requests and sign-ups, go in one callback queue. Twilio
   rings Anthony's cell, reads each waiting lead, and he presses:
     1 = call them now (dials the lead from the line they called)
     2 = already handled
     3 = block as spam
     4 = skip for now
   Listing leads ring again every 90 minutes. New website buyer leads get
   three rings 10 minutes apart, then the same 90-minute cadence. Ring hours
   are 8 AM to 9 PM Central, for up to 72 hours.

ENV required:
  RETELL_API_KEY, TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, TWILIO_FROM_NUMBER,
  ANTHONY_CELL_PHONE, PUBLIC_URL (https://gsr-retell-notify.onrender.com),
  ADMIN_TOKEN, STATE_DIR (persistent disk mount, e.g. /data)
  PORT (Render auto-sets)
  FUB_API_KEY (optional; off unless set — polls Follow Up Boss every 3 minutes)
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import threading
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from xml.sax.saxutils import escape
from zoneinfo import ZoneInfo

TZ = ZoneInfo("America/Chicago")
RING_HOURS = (8, 21)  # local time, protects 10PM bedtime
RETRY_SECS = 90 * 60
BURST_SECS = 10 * 60
BURST_RINGS = 3
MAX_AGE_SECS = 72 * 3600
CATEGORY_WEBSITE = "website_buyer"
CATEGORY_LISTING = "listing"
CATEGORY_LABELS = {
    CATEGORY_WEBSITE: "New Website Buyer Lead",
    CATEGORY_LISTING: "Listing Lead",
}
SESSION_MAX_SECS = 30 * 60
FUB_POLL_SECS = 180
FUB_FIRST_WINDOW = 30 * 60
FUB_PAGE_LIMIT = 100
FUB_MAX_PAGES = 5
FUB_TYPES = {"schedule showing request", "property inquiry", "registration"}

VENDOR_KEYWORDS = [
    "merchant service", "advertising opportunity", "marketing team",
    "lead qualification system", "ai receptionist", "front desk",
    "wellness kiosk", "vouchers on in-store", "vendor opportunity",
    "saas", "pitch", "google business", "seo services",
    "credit card processing", "payment processing",
]

# Robocall fingerprints. Spammers rotate spoofed numbers (508-206-xxxx, 252-201-xxxx,
# 430-200-xxxx...), so match on what they say, not who they are.
ROBOCALL_PATTERNS = [
    "listing verification", "google voice search", "business is not verified",
    "robocall", "automated message", "automated system", "pre-recorded",
    "likely spam", "likely a scam", "phishing", "press a number",
    "health and human services",
]

# Real calls that get a text but no ring: vendors, wrong numbers, tenant repairs.
NO_RING_PATTERNS = [
    "to offer", "offering", "offer services", "services to", "vendor",
    "account manager", "by mistake", "wrong number", "union", "advertis",
    "marketing", "bookkeeping", "internet service", "is no ", "car detailing",
    "maintenance", "repair request", "unit repair", "work request", "air conditioning",
    "ac issue", "ac problem", "hot water", "no water", "water pressure", "water heater",
]

NO_INTENT_PATTERNS = [
    "hung up shortly after", "hung up before", "hung up immediately",
    "did not respond to the agent", "no conversation took place",
    "no response from the caller", "no further interaction",
    "no information was exchanged", "disconnected before",
    "did not provide", "inaudible",
]

# Our own Twilio lines. A bridged test call into the receptionist must never queue itself.
OWN_LINES = {"8328003644", "8449814653", "3465977800"}

SEED_BLOCKLIST = Path(__file__).parent / "blocked_numbers.txt"
STATE_PATH = Path(os.environ.get("STATE_DIR", "/tmp")) / "callback_state.json"

LOCK = threading.RLock()
SESSIONS = {}  # session id -> {"queue": [numbers], "call_sid": str, "started": ts}


def digits10(n):
    return "".join(ch for ch in (n or "") if ch.isdigit())[-10:]


# ---------- state ----------

def load_state():
    if STATE_PATH.exists():
        return json.loads(STATE_PATH.read_text())
    return {"leads": {}, "closed": [], "blocked": [], "seen_calls": []}


def save_state(state):
    state["seen_calls"] = state["seen_calls"][-1000:]
    if "seen_fub_events" in state:
        state["seen_fub_events"] = state["seen_fub_events"][-1000:]
    state["closed"] = state["closed"][-500:]
    tmp = STATE_PATH.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=1))
    tmp.replace(STATE_PATH)


def blocklist(state):
    seed = set()
    if SEED_BLOCKLIST.exists():
        seed = {digits10(l) for l in SEED_BLOCKLIST.read_text().splitlines()
                if l.strip() and not l.startswith("#")}
    return seed | set(state["blocked"])


def close_lead(state, number, status):
    lead = state["leads"].pop(number, None)
    if lead:
        lead["status"] = status
        lead["closed_ts"] = int(time.time())
        state["closed"].append(lead)
    return lead


# ---------- filters ----------

def is_real_call(call, blocked=frozenset()):
    disc = call.get("disconnection_reason", "")
    dur = 0
    if call.get("end_timestamp") and call.get("start_timestamp"):
        dur = round((call["end_timestamp"] - call["start_timestamp"]) / 1000)
    analysis = call.get("call_analysis") or {}
    summary = (analysis.get("call_summary") or "").lower()
    frm = digits10(call.get("from_number"))
    if frm and frm in blocked:
        return False, "blocklist"
    if frm in OWN_LINES:
        return False, "own_line"
    text = summary + " " + (call.get("transcript") or "").lower()
    for pat in ROBOCALL_PATTERNS:
        if pat in text:
            return False, f"robocall:{pat}"
    if disc == "no_valid_payment":
        return False, "billing_fail"
    if disc == "inactivity":
        return False, "inactivity"
    if dur < 20:
        return False, "too_short"
    if not summary:
        return False, "no_summary"
    for pat in NO_INTENT_PATTERNS:
        if pat in summary:
            return False, "no_intent"
    for kw in VENDOR_KEYWORDS:
        if kw in summary:
            return False, "vendor"
    return True, "real"


# Caller ID can be spoofed, and pressing 1 dials it. Only ring for plain US/Canada
# numbers: no premium 900/976, no Caribbean NANP codes used in one-ring toll fraud.
DIALABLE = re.compile(r"^\+1[2-9]\d{2}[2-9]\d{6}$")
TOLL_FRAUD_AREA_CODES = {
    "242", "246", "264", "268", "284", "340", "345", "441", "473", "649", "658",
    "664", "670", "671", "684", "721", "758", "767", "784", "787", "809", "829",
    "849", "868", "869", "876", "939", "900", "976",
}


def dialable(number):
    return bool(DIALABLE.match(number or "")) and number[2:5] not in TOLL_FRAUD_AREA_CODES \
        and number[5:8] not in ("900", "976")


def wants_ring(call):
    frm = call.get("from_number") or ""
    if not dialable(frm):
        return False, "not_dialable"
    summary = ((call.get("call_analysis") or {}).get("call_summary") or "").lower()
    for pat in NO_RING_PATTERNS:
        if pat in summary:
            return False, f"no_ring:{pat.strip()}"
    return True, "ring"


def category_label(category):
    return CATEGORY_LABELS.get(category) or CATEGORY_LABELS[CATEGORY_LISTING]


def lead_category(lead):
    category = (lead or {}).get("category")
    if category in CATEGORY_LABELS:
        return category
    return CATEGORY_LISTING


_LAND_RE = re.compile(
    r"\b(land|lot|lots|acreage|acres?|vacant(?:\s+land)?|unimproved)\b", re.I)
_COMMERCIAL_RE = re.compile(
    r"\b(commercial|retail|office|industrial|warehouse|mixed[\s-]?use)\b", re.I)
_HOME_RE = re.compile(
    r"\b(home|house|residential|single[\s-]?family|condo(?:minium)?|"
    r"townhome|townhouse|apartment|duplex|sfr|bungalow|residence)\b", re.I)
_ADDR_RE = re.compile(
    r"\b(\d{1,6}\s+[A-Za-z0-9.'\-]+(?:\s+[A-Za-z0-9.'\-]+){0,5}\s+"
    r"(?:Street|St|Drive|Dr|Road|Rd|Avenue|Ave|Lane|Ln|Boulevard|Blvd|"
    r"Court|Ct|Way|Circle|Cir|Parkway|Pkwy|Highway|Hwy|Trail|Trl|Place|Pl)\.?)\b",
    re.I)
_PRICE_RE = re.compile(
    r"\$\s?\d{1,3}(?:,\d{3})+(?:\.\d{2})?(?:\s*(?:/\s*mo|a month|per month))?"
    r"|\$\s?\d+(?:\.\d{2})?(?:\s*(?:/\s*mo|a month|per month))?",
    re.I)
_CITY_RE = re.compile(
    r"\b(?:in|at)\s+([A-Z][a-z]+(?:\s+[A-Z][a-z]+)?)\b"
    r"|\b([A-Z][a-z]+(?:\s+[A-Z][a-z]+)?),\s*(?:TX|Texas)\b")
_WEBSITE_CALL_HINTS = (
    "signed up on the website", "sign up on the website", "website registration",
    "registered on the website", "new website lead", "website buyer",
    "from the website", "sierra interactive",
)


def normalize_property_type(raw):
    text = str(raw or "").strip()
    if not text:
        return ""
    if _LAND_RE.search(text) and not _HOME_RE.search(text):
        return "Land"
    if _COMMERCIAL_RE.search(text):
        return "Commercial"
    if _HOME_RE.search(text):
        return "Home"
    if 2 <= len(text) <= 40 and re.search(r"[A-Za-z]", text):
        return text[:1].upper() + text[1:]
    return ""


def empty_property():
    return {"property_type": "", "street": "", "city": "", "price": None, "for_rent": False}


def property_from_mapping(data):
    prop = empty_property()
    if not isinstance(data, dict):
        return prop
    nested = data.get("property")
    if isinstance(nested, list):
        nested = nested[0] if nested else {}
    sources = [data]
    if isinstance(nested, dict):
        sources.insert(0, nested)
    for src in sources:
        if not prop["street"]:
            prop["street"] = str(
                src.get("street") or src.get("address") or src.get("streetAddress") or ""
            ).strip()
        if not prop["city"]:
            prop["city"] = str(src.get("city") or "").strip()
        if prop["price"] in (None, ""):
            price = src.get("price")
            if price not in (None, ""):
                prop["price"] = price
        if not prop["property_type"]:
            raw_type = src.get("property_type") or src.get("propertyType") or ""
            if not raw_type:
                maybe = str(src.get("type") or "").strip()
                known = normalize_property_type(maybe)
                listingish = bool(src.get("street") or src.get("mlsNumber") or src.get("price") not in (None, ""))
                if known in {"Home", "Land", "Commercial"} or (maybe and listingish):
                    raw_type = maybe
            prop["property_type"] = normalize_property_type(raw_type)
        if not prop["for_rent"]:
            prop["for_rent"] = _truthy(src.get("forRent") or src.get("for_rent"))
    search = data.get("propertySearch") or data.get("property_search") or {}
    if isinstance(search, dict):
        if not prop["property_type"]:
            prop["property_type"] = normalize_property_type(search.get("type") or "")
        if not prop["city"]:
            prop["city"] = str(search.get("city") or search.get("neighborhood") or "").strip()
        if prop["price"] in (None, "") and search.get("maxPrice") not in (None, ""):
            prop["price"] = search.get("maxPrice")
    return prop


def parse_property_from_text(*parts):
    text = " ".join(str(p) for p in parts if p)
    prop = empty_property()
    if not text.strip():
        return prop
    if re.search(r"\b(vacant land|acreage|acres of land|land listing|building lot|lot for sale|lots? of land)\b", text, re.I):
        prop["property_type"] = "Land"
    elif re.search(r"\b(commercial(?:\s+property)?|retail space|office building|warehouse)\b", text, re.I):
        prop["property_type"] = "Commercial"
    elif re.search(r"\b(home|house|condo|townhome|townhouse|single[\s-]?family)\b", text, re.I):
        prop["property_type"] = "Home"
    addr = _ADDR_RE.search(text)
    if addr:
        prop["street"] = addr.group(1).rstrip(".")
    city = _CITY_RE.search(text)
    if city:
        prop["city"] = (city.group(1) or city.group(2) or "").strip()
    price = _PRICE_RE.search(text)
    if price:
        prop["price"] = price.group(0)
        prop["for_rent"] = bool(re.search(r"/\s*mo\b|per month|a month|/month", price.group(0), re.I))
    elif re.search(r"\bfor rent\b|\brental\b|/\s*mo\b", text, re.I):
        prop["for_rent"] = True
    return prop


def merge_property(*props):
    merged = empty_property()
    for prop in props:
        if not isinstance(prop, dict):
            continue
        for key in ("property_type", "street", "city"):
            if not merged[key] and prop.get(key):
                merged[key] = prop[key]
        if merged["price"] in (None, "") and prop.get("price") not in (None, ""):
            merged["price"] = prop.get("price")
        if prop.get("for_rent"):
            merged["for_rent"] = True
    if merged["property_type"]:
        merged["property_type"] = normalize_property_type(merged["property_type"]) or merged["property_type"]
    return merged


def extract_call_property(call):
    analysis = call.get("call_analysis") or {}
    blobs = [
        analysis.get("custom_analysis_data"),
        call.get("collected_dynamic_variables"),
        call.get("retell_llm_dynamic_variables"),
        call.get("metadata"),
        call.get("property"),
    ]
    structured = empty_property()
    for blob in blobs:
        structured = merge_property(structured, property_from_mapping(blob if isinstance(blob, dict) else {}))
    parsed = parse_property_from_text(
        analysis.get("call_summary"), call.get("transcript"))
    return merge_property(structured, parsed)


def spoken_property(prop, for_rent=False):
    prop = prop or {}
    bits = []
    ptype = (prop.get("property_type") or "").strip()
    where = _place(prop.get("street"), prop.get("city"))
    monthly = bool(for_rent) or bool(prop.get("for_rent"))
    spoken = spoken_price(prop.get("price"), monthly)
    if ptype and where:
        bits.append(f"{ptype} at {where}")
    elif ptype:
        bits.append(ptype)
    elif where:
        bits.append(where)
    if spoken:
        bits.append(spoken)
    return ", ".join(bits)


def sms_property(prop, for_rent=False):
    prop = prop or {}
    parts = []
    ptype = (prop.get("property_type") or "").strip()
    where = _place(prop.get("street"), prop.get("city"))
    monthly = bool(for_rent) or bool(prop.get("for_rent"))
    spoken = spoken_price(prop.get("price"), monthly)
    if ptype:
        parts.append(ptype)
    if where:
        parts.append(where)
    if spoken:
        parts.append(spoken)
    return " · ".join(parts)


def classify_website_lead(source="", event_type=""):
    return CATEGORY_WEBSITE


def classify_retell_call(call):
    analysis = call.get("call_analysis") or {}
    blobs = [
        analysis.get("custom_analysis_data") or {},
        call.get("collected_dynamic_variables") or {},
        call.get("metadata") or {},
    ]
    for blob in blobs:
        if not isinstance(blob, dict):
            continue
        raw = str(
            blob.get("lead_category") or blob.get("lead_type") or blob.get("category") or ""
        ).strip().lower()
        if raw in {"website", "website_buyer", "new website buyer lead", "buyer", "registration"}:
            return CATEGORY_WEBSITE
        if raw in {"listing", "listing_lead", "listing lead"}:
            return CATEGORY_LISTING
    text = " ".join([
        analysis.get("call_summary") or "",
        call.get("transcript") or "",
    ]).lower()
    if any(hint in text for hint in _WEBSITE_CALL_HINTS):
        return CATEGORY_WEBSITE
    return CATEGORY_LISTING


def build_whisper(call, category=None, prop=None):
    category = category or classify_retell_call(call)
    prop = prop if prop is not None else extract_call_property(call)
    summary = ((call.get("call_analysis") or {}).get("call_summary") or "").strip()
    first = summary.split(". ")[0].rstrip(".")
    first = first.replace("Golden Spiral Realty", "us").replace("The agent", "the receptionist")
    detail = spoken_property(prop)
    text = category_label(category) + "."
    if detail:
        text += f" {detail}."
    if first:
        text += " " + (first[:220] + ".")
    elif not detail:
        text += " A caller left a message."
    return text.strip()


def in_ring_hours(ts=None):
    hour = datetime.fromtimestamp(ts or time.time(), TZ).hour
    return RING_HOURS[0] <= hour < RING_HOURS[1]


def retry_secs_for(lead):
    if lead_category(lead) == CATEGORY_WEBSITE and int((lead or {}).get("burst_rings") or 0) < BURST_RINGS:
        return BURST_SECS
    return RETRY_SECS


def spoken_retry_wait(lead):
    if retry_secs_for(lead) == BURST_SECS:
        return "10 minutes"
    return "90 minutes"


# ---------- outbound APIs ----------

def _twilio_post(url, fields):
    sid = os.environ["TWILIO_ACCOUNT_SID"]
    auth = os.environ["TWILIO_AUTH_TOKEN"]
    token = base64.b64encode(f"{sid}:{auth}".encode()).decode()
    req = urllib.request.Request(url, data=urllib.parse.urlencode(fields).encode(), method="POST",
        headers={"Authorization": f"Basic {token}",
                 "Content-Type": "application/x-www-form-urlencoded"})
    with urllib.request.urlopen(req, timeout=15) as r:
        return r.status, json.loads(r.read())


def send_sms(body):
    sid = os.environ["TWILIO_ACCOUNT_SID"]
    status, _ = _twilio_post(f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json", {
        "From": os.environ.get("TWILIO_FROM_NUMBER", "+18328003644"),
        "To": os.environ["ANTHONY_CELL_PHONE"], "Body": body})
    return status


def ring_anthony(session_id):
    sid = os.environ["TWILIO_ACCOUNT_SID"]
    base = os.environ["PUBLIC_URL"].rstrip("/")
    # MachineDetection omitted: Twilio misread a live answer as a machine.
    _, call = _twilio_post(f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Calls.json", {
        "To": os.environ["ANTHONY_CELL_PHONE"],
        "From": os.environ.get("TWILIO_FROM_NUMBER", "+18328003644"),
        "Url": f"{base}/voice/start?s={session_id}",
        "StatusCallback": f"{base}/voice/status?s={session_id}",
        "Timeout": "25",
    })
    return call["sid"]


def retell_get_call(call_id):
    req = urllib.request.Request(
        f"https://api.retellai.com/v2/get-call/{urllib.parse.quote(call_id)}",
        headers={"Authorization": f"Bearer {os.environ['RETELL_API_KEY']}"})
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.loads(r.read())


def format_sms(call, category=None, prop=None):
    frm = call.get("from_number", "Anonymous")
    to = call.get("to_number", "")
    dur = 0
    if call.get("end_timestamp") and call.get("start_timestamp"):
        dur = round((call["end_timestamp"] - call["start_timestamp"]) / 1000)
    analysis = call.get("call_analysis") or {}
    summary = (analysis.get("call_summary") or "").strip()
    sentiment = analysis.get("user_sentiment", "")
    category = category or classify_retell_call(call)
    prop = prop if prop is not None else extract_call_property(call)
    line_to = {"4653": "844", "7800": "LSA"}.get(to[-4:], "832")
    lines = [category_label(category)]
    details = sms_property(prop)
    if details:
        lines.append(details)
    head = f"Call {line_to} from {frm} ({dur}s)"
    if sentiment and sentiment not in ("Unknown", "Neutral"):
        head += f" {sentiment}"
    lines.append(head)
    if summary:
        lines.append(summary[:340])
    return "\n".join(lines)[:1500]


def format_website_sms(whisper, category=CATEGORY_WEBSITE, prop=None, name="", phone=""):
    lines = [category_label(category)]
    details = sms_property(prop)
    if details:
        lines.append(details)
    who = " · ".join(part for part in ((name or "").strip(), (phone or "").strip()) if part)
    if who:
        lines.append(who)
    if whisper:
        lines.append(whisper)
    return "\n".join(lines)[:1500]


def notify_sms(body, tag="lead"):
    try:
        print(f"sms {tag} http={send_sms(body)}", flush=True)
    except Exception as e:
        print(f"sms_err {tag} {e}", file=sys.stderr, flush=True)


# ---------- call intake ----------

def process_call(call):
    """Handle one finished Retell call. Returns a short result string for logs."""
    cid = call.get("call_id", "?")
    with LOCK:
        state = load_state()
        if cid in state["seen_calls"]:
            return "dupe"
        state["seen_calls"].append(cid)
        save_state(state)
        real, reason = is_real_call(call, blocklist(state))
    if not real:
        return f"skip {reason}"

    category = classify_retell_call(call)
    prop = extract_call_property(call)
    notify_sms(format_sms(call, category, prop), f"cid={cid}")

    ring, why = wants_ring(call)
    if not ring:
        return f"sms_only {why}"
    enqueue(call["from_number"], call.get("to_number"), build_whisper(call, category, prop), cid,
            category=category, prop=prop)
    return "queued"


def enqueue(number, line, whisper, call_id, category=CATEGORY_LISTING, prop=None):
    if not dialable(number):
        raise ValueError(f"refusing to queue non-dialable number {number}")
    now = int(time.time())
    category = category if category in CATEGORY_LABELS else CATEGORY_LISTING
    prop = merge_property(prop or {})
    with LOCK:
        state = load_state()
        lead = state["leads"].get(number)
        if lead:
            lead["calls"] += 1
            lead["whisper"] = whisper
            lead["last_call_ts"] = time.time()
            lead["call_ids"].append(call_id)
            if category == CATEGORY_WEBSITE:
                lead["category"] = CATEGORY_WEBSITE
                lead["burst_rings"] = 0
            elif "category" not in lead:
                lead["category"] = category
            if any(prop.get(k) for k in ("property_type", "street", "city", "price")):
                lead["property"] = merge_property(lead.get("property"), prop)
        else:
            lead = state["leads"][number] = {
                "number": number, "line": line or os.environ.get("TWILIO_FROM_NUMBER", "+18328003644"),
                "whisper": whisper, "calls": 1, "first_call_ts": now, "last_call_ts": time.time(),
                "rings": 0, "burst_rings": 0, "call_ids": [call_id], "status": "pending",
                "category": category, "property": prop,
            }
        lead["next_ring_ts"] = now  # fresh call: ring right away (within hours)
        save_state(state)


# ---------- website showing requests ----------

def showing_line():
    return os.environ.get("TWILIO_FROM_NUMBER", "+18328003644")


def e164_us(raw):
    digits = "".join(ch for ch in str(raw or "") if ch.isdigit())
    if len(digits) == 11 and digits.startswith("1"):
        return "+" + digits
    if len(digits) == 10:
        return "+1" + digits
    return ""


def spoken_price(price, for_rent=False):
    if price is None:
        return ""
    raw = str(price).strip()
    if not raw:
        return ""
    monthly = bool(for_rent) or bool(re.search(r"/\s*mo\b|per month|a month|/month", raw, re.I))
    nums = re.sub(r"[^\d.]", "", raw)
    try:
        amount = float(nums) if nums else None
    except ValueError:
        amount = None
    if amount is None:
        return raw
    if amount <= 0:
        return ""
    whole = abs(amount - round(amount)) < 0.001
    shown = f"${amount:,.0f}" if whole else f"${amount:,.2f}"
    return f"{shown} a month" if monthly else shown


_PREFER = re.compile(
    r"prefer(?:s|red)?(?:\s+\w+){0,4}\s+(phone|text|email|sms|call)\b", re.I)


def contact_preference(*parts):
    match = _PREFER.search(" ".join(str(p) for p in parts if p))
    if not match:
        return ""
    word = match.group(1).lower()
    return {"call": "phone", "sms": "text"}.get(word, word)


def _place(street, city):
    return ", ".join(part.strip() for part in (street or "", city or "") if str(part or "").strip())


def showing_whisper(first, street, city, price=None, prefers="", for_rent=False,
                    property_type="", category=CATEGORY_WEBSITE):
    who = (first or "").strip() or "someone"
    prop = merge_property({
        "property_type": property_type, "street": street, "city": city,
        "price": price, "for_rent": for_rent,
    })
    detail = spoken_property(prop, for_rent)
    text = category_label(category) + "."
    if detail:
        text += f" {detail}."
    text += f" Website showing request from {who}"
    if not detail:
        where = _place(street, city)
        text += f" for {where or 'a listing'}"
        spoken = spoken_price(price, for_rent)
        if spoken:
            text += f", {spoken}"
    text += "."
    if prefers:
        text += f" Prefers {prefers}."
    return text


def signup_whisper(first, street, city, price=None, for_rent=False,
                   property_type="", category=CATEGORY_WEBSITE):
    who = (first or "").strip() or "someone"
    prop = merge_property({
        "property_type": property_type, "street": street, "city": city,
        "price": price, "for_rent": for_rent,
    })
    detail = spoken_property(prop, for_rent)
    text = category_label(category) + "."
    if detail:
        text += f" {detail}."
    text += f" New website sign up from {who}."
    return text


def _truthy(value):
    return str(value).strip().lower() in {"1", "true", "yes"}


def pick_phone(person):
    phones = (person or {}).get("phones") or []
    if isinstance(phones, dict):
        phones = [phones]
    ranked = []
    for index, phone in enumerate(phones):
        if isinstance(phone, str):
            ranked.append((1, index, phone))
        elif isinstance(phone, dict):
            primary = phone.get("isPrimary") in (1, True, "1")
            for raw in (phone.get("normalized"), phone.get("value")):
                if raw:
                    ranked.append((0 if primary else 1, index, raw))
    for _, _, raw in sorted(ranked, key=lambda item: (item[0], item[1])):
        number = e164_us(raw)
        if dialable(number):
            return number
    return ""


def intake_showing(body):
    """Queue one website showing. Returns a status dict; does not dial by itself."""
    number = e164_us(body.get("phone"))
    if not dialable(number):
        print(f"showing_skip not_dialable {body.get('phone')}", flush=True)
        return {"status": "not_dialable"}
    with LOCK:
        state = load_state()
        if digits10(number) in blocklist(state):
            print(f"showing_skip blocked {number}", flush=True)
            return {"status": "blocked"}
    name = (body.get("name") or "").strip()
    first = name.split()[0] if name else ""
    price = body.get("price")
    prop = merge_property(property_from_mapping(body), {
        "street": body.get("address") or "",
        "city": body.get("city") or "",
        "price": price,
        "property_type": body.get("property_type") or body.get("type") or "",
        "for_rent": _truthy(body.get("forRent") or body.get("for_rent")),
    })
    category = classify_website_lead(body.get("source") or "", body.get("event_type") or "")
    whisper = showing_whisper(
        first, prop.get("street") or body.get("address") or "", prop.get("city") or "",
        prop.get("price"), contact_preference(body.get("message")),
        for_rent=prop.get("for_rent"), property_type=prop.get("property_type"),
        category=category)
    enqueue(number, showing_line(), whisper, f"showing:{int(time.time() * 1000)}",
            category=category, prop=prop)
    notify_sms(format_website_sms(whisper, category, prop, name, number), f"showing {number}")
    print(f"showing_queued webhook {number} source={body.get('source') or ''}", flush=True)
    return {"status": "queued", "number": number, "whisper": whisper}


def iso_utc(ts):
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_fub_time(value):
    if not value or not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def fub_get(path, query=None):
    key = os.environ["FUB_API_KEY"]
    token = base64.b64encode(f"{key}:".encode()).decode()
    url = "https://api.followupboss.com/v1/" + path.lstrip("/")
    if query:
        url += "?" + urllib.parse.urlencode(query)
    req = urllib.request.Request(url, headers={
        "Authorization": f"Basic {token}",
        "Accept": "application/json",
    })
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read())


def list_fub_events(not_before):
    collected = []
    offset = 0
    for _ in range(FUB_MAX_PAGES):
        page = fub_get("events", {
            "sort": "-created",
            "limit": FUB_PAGE_LIMIT,
            "offset": offset,
            "createdAfter": iso_utc(not_before),
        })
        batch = page.get("events") or []
        if not isinstance(batch, list) or not batch:
            break
        collected.extend(batch)
        older = False
        for event in batch:
            ts = parse_fub_time(event.get("created"))
            if ts is not None and ts < not_before:
                older = True
                break
        if older or len(batch) < FUB_PAGE_LIMIT:
            break
        offset += FUB_PAGE_LIMIT
    return collected


def _mark_fub(eid):
    with LOCK:
        state = load_state()
        seen = state.setdefault("seen_fub_events", [])
        if eid not in seen:
            seen.append(eid)
        save_state(state)


def ingest_fub_event(event, not_before):
    eid = str(event.get("id")) if event.get("id") is not None else ""
    if not eid:
        return "no_id"
    with LOCK:
        state = load_state()
        if eid in (state.get("seen_fub_events") or []):
            return "dupe"
    etype = (event.get("type") or "").strip().lower()
    if etype not in FUB_TYPES:
        return "ignore"
    created = parse_fub_time(event.get("created"))
    if created is not None and created < not_before:
        return "too_old"
    person_id = event.get("personId")
    if not person_id:
        _mark_fub(eid)
        print(f"showing_skip fub={eid} no_person", flush=True)
        return "no_person"
    person = fub_get(f"people/{person_id}")
    phone = pick_phone(person)
    if not phone:
        _mark_fub(eid)
        print(f"showing_skip fub={eid} person={person_id} no_dialable_phone", flush=True)
        return "no_phone"
    with LOCK:
        state = load_state()
        if eid in (state.get("seen_fub_events") or []):
            return "dupe"
        if digits10(phone) in blocklist(state):
            seen = state.setdefault("seen_fub_events", [])
            if eid not in seen:
                seen.append(eid)
            save_state(state)
            print(f"showing_skip fub={eid} blocked {phone}", flush=True)
            return "blocked"
    prop = event.get("property") or {}
    if isinstance(prop, list):
        prop = prop[0] if prop else {}
    if not isinstance(prop, dict):
        prop = {}
    first = (person.get("firstName") or "").strip()
    if not first:
        first = ((person.get("name") or "").strip().split() or [""])[0]
    price = prop.get("price")
    if price in (None, ""):
        price = event.get("price")
    street, city = prop.get("street") or "", prop.get("city") or ""
    for_rent = _truthy(prop.get("forRent"))
    extracted = merge_property(property_from_mapping(event), {
        "street": street, "city": city, "price": price, "for_rent": for_rent,
        "property_type": prop.get("type") or "",
    })
    category = classify_website_lead(event.get("source") or "", etype)
    if etype == "registration":
        whisper = signup_whisper(
            first, extracted.get("street") or street, extracted.get("city") or city,
            extracted.get("price"), extracted.get("for_rent"),
            property_type=extracted.get("property_type"), category=category)
    else:
        whisper = showing_whisper(
            first, extracted.get("street") or street, extracted.get("city") or city,
            extracted.get("price"),
            contact_preference(event.get("message"), event.get("description")),
            for_rent=extracted.get("for_rent"),
            property_type=extracted.get("property_type"), category=category)
    enqueue(phone, showing_line(), whisper, f"fub:{eid}", category=category, prop=extracted)
    notify_sms(format_website_sms(whisper, category, extracted, first, phone), f"fub={eid}")
    _mark_fub(eid)
    print(f"showing_queued fub={eid} {phone}", flush=True)
    return "queued"


def poll_fub(now=None):
    """Pull new showing events. No-op unless FUB_API_KEY is set. First call
    only accepts events from the last 30 minutes."""
    if not os.environ.get("FUB_API_KEY"):
        return {"skipped": "unconfigured"}
    now = time.time() if now is None else now
    state = load_state()
    first = "fub_not_before" not in state
    not_before = (now - FUB_FIRST_WINDOW) if first else state["fub_not_before"]
    events = list_fub_events(not_before)
    if first:
        with LOCK:
            state = load_state()
            if "fub_not_before" not in state:
                state["fub_not_before"] = not_before
                save_state(state)
    results = []
    for event in events:
        try:
            results.append(ingest_fub_event(event, not_before))
        except Exception as e:
            print(f"fub_event_err id={event.get('id')} {e}", file=sys.stderr, flush=True)
            results.append("error")
    return {"first": first, "results": results}


# ---------- scheduler ----------

def tick(now=None):
    """Expire old leads, start a ring session if anything is due. Returns session id or None."""
    now = now or time.time()
    with LOCK:
        for s_id, s in list(SESSIONS.items()):
            if now - s["started"] > SESSION_MAX_SECS:
                SESSIONS.pop(s_id)
        state = load_state()
        for num, lead in list(state["leads"].items()):
            if now - lead["first_call_ts"] > MAX_AGE_SECS:
                close_lead(state, num, "expired")
                try:
                    send_sms(f"Stopped ringing you about {num} after 72 hours. {lead['whisper']}")
                except Exception as e:
                    print(f"sms_err expire {num} {e}", file=sys.stderr, flush=True)
        save_state(state)
        if SESSIONS or not in_ring_hours(now):
            return None
        due = [l for l in state["leads"].values() if l["next_ring_ts"] <= now]
        if not due:
            return None
        # Ring only leads that are due, so a website burst cannot pull a listing
        # lead onto the 10-minute cadence. Newest first.
        queue = [l["number"] for l in sorted(due, key=lambda l: -l["last_call_ts"])]
        for num in queue:
            lead = state["leads"][num]
            lead["rings"] = int(lead.get("rings") or 0) + 1
            if lead_category(lead) == CATEGORY_WEBSITE:
                lead["burst_rings"] = int(lead.get("burst_rings") or 0) + 1
            lead["next_ring_ts"] = int(now + retry_secs_for(lead))
        save_state(state)
        s_id = secrets.token_hex(8)
        SESSIONS[s_id] = {"queue": queue, "call_sid": None, "started": now}
    try:
        call_sid = ring_anthony(s_id)
        with LOCK:
            if s_id in SESSIONS:
                SESSIONS[s_id]["call_sid"] = call_sid
        print(f"ring session={s_id} leads={len(queue)} call={call_sid}", flush=True)
    except Exception as e:
        print(f"ring_err {e}", file=sys.stderr, flush=True)
        with LOCK:
            SESSIONS.pop(s_id, None)
    return s_id


def scheduler_loop():
    next_fub = 0.0
    while True:
        try:
            tick()
        except Exception as e:
            print(f"tick_err {e}", file=sys.stderr, flush=True)
        if os.environ.get("FUB_API_KEY") and time.time() >= next_fub:
            try:
                poll_fub()
            except Exception as e:
                print(f"fub_err {e}", file=sys.stderr, flush=True)
            next_fub = time.time() + FUB_POLL_SECS
        time.sleep(30)


# ---------- TwiML ----------

def say(text):
    return f'<Say voice="Polly.Matthew-Neural">{escape(text)}</Say>'


def twiml(*parts):
    return '<?xml version="1.0" encoding="UTF-8"?><Response>' + "".join(parts) + "</Response>"


def url(path, **q):
    return escape(f"{os.environ['PUBLIC_URL'].rstrip('/')}{path}?{urllib.parse.urlencode(q)}")


def ago(ts):
    mins = int((time.time() - ts) / 60)
    if mins < 2:
        return "just now"
    if mins < 60:
        return f"{mins} minutes ago"
    hours = mins // 60
    return f"{hours} hour{'s' if hours > 1 else ''} ago"


def voice_lead(s_id, i, retry):
    """Read lead #i of the session, or move past leads already closed."""
    with LOCK:
        sess = SESSIONS.get(s_id)
        state = load_state()
        queue = sess["queue"] if sess else []
        while i < len(queue) and queue[i] not in state["leads"]:
            i += 1
        if i >= len(queue):
            return twiml(say("That's everything. Talk soon."), "<Hangup/>")
        lead = state["leads"][queue[i]]
    times = "Called" if lead["calls"] == 1 else f"Called {lead['calls']} times, first"
    prompt = (f"{lead['whisper']} {times} {ago(lead['first_call_ts'])}. "
              "Press 1 to call them now. 2 if you already handled it. 3 to block as spam. 4 to skip for now.")
    if retry >= 2:
        return twiml(say(f"No problem. I'll call you again in {spoken_retry_wait(lead)}."), "<Hangup/>")
    return twiml(
        f'<Gather numDigits="1" timeout="6" action="{url("/voice/key", s=s_id, i=i)}">{say(prompt)}</Gather>',
        f'<Redirect>{url("/voice/lead", s=s_id, i=i, r=retry + 1)}</Redirect>')


def voice_key(s_id, i, digit):
    with LOCK:
        sess = SESSIONS.get(s_id)
        if not sess or i >= len(sess["queue"]):
            return twiml("<Hangup/>")
        number = sess["queue"][i]
        state = load_state()
        lead = state["leads"].get(number)
        if not lead:
            return twiml(f'<Redirect>{url("/voice/lead", s=s_id, i=i + 1, r=0)}</Redirect>')
        nxt = f'<Redirect>{url("/voice/lead", s=s_id, i=i + 1, r=0)}</Redirect>'
        if digit == "1":
            return twiml(say("Connecting."),
                f'<Dial callerId="{escape(lead["line"])}" timeout="30" '
                f'action="{url("/voice/dialed", s=s_id, i=i)}"><Number>{escape(number)}</Number></Dial>')
        if digit == "2":
            close_lead(state, number, "handled")
            save_state(state)
            return twiml(say("Got it."), nxt)
        if digit == "3":
            state["blocked"].append(digits10(number))
            close_lead(state, number, "blocked")
            save_state(state)
            return twiml(say("Blocked. They won't ring you again."), nxt)
        if digit == "4":
            return twiml(say("Okay. Later."), nxt)
    return twiml(f'<Redirect>{url("/voice/lead", s=s_id, i=i, r=0)}</Redirect>')


def voice_dialed(s_id, i, dial_status):
    with LOCK:
        sess = SESSIONS.get(s_id)
        number = sess["queue"][i] if sess and i < len(sess["queue"]) else None
        state = load_state()
        lead = state["leads"].get(number) if number else None
        if number and dial_status == "completed":
            close_lead(state, number, "connected")
            save_state(state)
            msg = "Next one."
        else:
            wait = spoken_retry_wait(lead) if lead else "90 minutes"
            msg = f"They didn't pick up. I'll remind you again in {wait}."
    return twiml(say(msg), f'<Redirect>{url("/voice/lead", s=s_id, i=i + 1, r=0)}</Redirect>')


def twilio_signature_ok(full_url, params, signature):
    data = full_url + "".join(k + params[k] for k in sorted(params))
    digest = hmac.new(os.environ["TWILIO_AUTH_TOKEN"].encode(), data.encode(), hashlib.sha1).digest()
    return hmac.compare_digest(base64.b64encode(digest).decode(), signature or "")


# ---------- HTTP ----------

class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        print(fmt % args, file=sys.stderr, flush=True)

    def _send(self, code, body, ctype="application/json"):
        if isinstance(body, (dict, list)):
            body = json.dumps(body)
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.end_headers()
        self.wfile.write(body.encode())

    def _admin_ok(self):
        tok = os.environ.get("ADMIN_TOKEN")
        return bool(tok) and hmac.compare_digest(self.headers.get("X-Admin-Token", ""), tok)

    def do_GET(self):
        if self.path.startswith("/admin/queue"):
            if not self._admin_ok():
                return self._send(403, {"error": "forbidden"})
            with LOCK:
                state = load_state()
                return self._send(200, {"leads": list(state["leads"].values()),
                                        "closed": state["closed"][-20:],
                                        "blocked": state["blocked"],
                                        "sessions": len(SESSIONS)})
        self._send(200, "gsr-retell-notify alive", "text/plain")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        parsed = urllib.parse.urlparse(self.path)
        q = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()}

        if parsed.path.startswith("/voice/"):
            params = {k: v[0] for k, v in urllib.parse.parse_qs(raw.decode(), keep_blank_values=True).items()}
            full_url = os.environ["PUBLIC_URL"].rstrip("/") + self.path
            if not twilio_signature_ok(full_url, params, self.headers.get("X-Twilio-Signature")):
                print(f"bad twilio signature {parsed.path}", file=sys.stderr, flush=True)
                return self._send(403, {"error": "bad signature"})
            return self._voice(parsed.path, q, params)

        if parsed.path == "/admin/test":
            if not self._admin_ok():
                return self._send(403, {"error": "forbidden"})
            body = json.loads(raw or b"{}")
            if not dialable(body.get("number")):
                return self._send(400, {"error": "not a dialable US number"})
            enqueue(body["number"], body.get("line"), body.get("whisper", "This is a test callback."), "test",
                    category=body.get("category") or CATEGORY_LISTING)
            return self._send(200, {"queued": body["number"], "session": tick()})

        if parsed.path == "/intake/showing":
            if not self._admin_ok():
                return self._send(403, {"error": "forbidden"})
            try:
                body = json.loads(raw or b"{}")
            except Exception:
                return self._send(400, {"error": "invalid json"})
            if not isinstance(body, dict):
                return self._send(400, {"error": "invalid json"})
            result = intake_showing(body)
            if result["status"] == "not_dialable":
                return self._send(400, {"error": "not a dialable US number"})
            if result["status"] == "blocked":
                return self._send(200, {"skipped": "blocked"})
            return self._send(200, {"queued": result["number"], "whisper": result["whisper"]})

        return self._retell(raw)

    def _voice(self, path, q, params):
        s_id = q.get("s", "")
        i = int(q.get("i", "0"))
        if path == "/voice/start":
            with LOCK:
                n = len(SESSIONS.get(s_id, {}).get("queue", []))
            intro = say(f"Golden Spiral callbacks. You have {n} waiting." if n != 1
                        else "Golden Spiral callback. One person waiting.")
            body = voice_lead(s_id, 0, 0).replace("<Response>", "<Response>" + intro, 1)
        elif path == "/voice/lead":
            body = voice_lead(s_id, i, int(q.get("r", "0")))
        elif path == "/voice/key":
            body = voice_key(s_id, i, params.get("Digits", ""))
        elif path == "/voice/dialed":
            body = voice_dialed(s_id, i, params.get("DialCallStatus", ""))
        elif path == "/voice/status":
            print(f"session={s_id} ended status={params.get('CallStatus')}", flush=True)
            with LOCK:
                SESSIONS.pop(s_id, None)
            body = twiml()
        else:
            return self._send(404, {"error": "not found"})
        self._send(200, body, "text/xml")

    def _retell(self, raw):
        try:
            payload = json.loads(raw or b"{}")
        except Exception:
            payload = {}
        event = payload.get("event") or payload.get("type") or ""
        cid = (payload.get("call") or {}).get("call_id")
        if event != "call_analyzed" or not cid:
            return self._send(200, {"ignored": event})
        try:
            call = retell_get_call(cid)  # trust Retell's API, not the webhook body
        except Exception as e:
            print(f"retell_fetch_err cid={cid} {e}", file=sys.stderr, flush=True)
            return self._send(500, {"error": "fetch failed"})
        if call.get("direction") != "inbound":
            return self._send(200, {"skipped": "not_inbound"})
        result = process_call(call)
        print(f"call cid={cid} {result}", flush=True)
        self._send(200, {"result": result})


def main():
    STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
    threading.Thread(target=scheduler_loop, daemon=True).start()
    port = int(os.environ.get("PORT", "8000"))
    print(f"listening on :{port} state={STATE_PATH}", flush=True)
    ThreadingHTTPServer(("", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
