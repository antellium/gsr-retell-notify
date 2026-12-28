# GSR Retell Notify + Callback Bridge
Retell webhook -> spam filter -> SMS Anthony -> ring Anthony's cell until every real lead is handled.

On the ring: 1 = call them now, 2 = already handled, 3 = block as spam, 4 = skip for now.
The SMS and the voice whisper both start with the lead category and any property
details we have (Home / Land / Commercial, address or city, price).

- **Listing Lead**: an inbound Retell call, usually someone calling about a listing.
  Unhandled listing leads ring again every 90 min.
- **New Website Buyer Lead**: a Sierra / Follow Up Boss registration, property inquiry,
  showing request, or `POST /intake/showing`. These get three rings 10 minutes apart
  (right away, +10 min, +20 min), then the same 90-minute cadence.

Ring hours are 8 AM-9 PM Central, for up to 72 hours.

Render env vars: RETELL_API_KEY, TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, TWILIO_FROM_NUMBER,
ANTHONY_CELL_PHONE, PUBLIC_URL, ADMIN_TOKEN, STATE_DIR (persistent disk mount, /data).

Optional: FUB_API_KEY. When it is set, every 3 minutes the service polls
Follow Up Boss (`GET /v1/events`, newest first) for "Schedule Showing Request",
"Property Inquiry", and "Registration" events and puts them in the same ring queue.
A registration is read as "New website sign up from <first name>", and includes
the property they looked at when the event has one. The first poll only takes
events from the last 30 minutes. Leave the variable unset and the poller stays off.

Property fields are read from Follow Up Boss `property.type`, `street`, `city`,
`price`, and `forRent`, and from Retell `call_analysis.custom_analysis_data`,
collected/dynamic variables, metadata, or the call summary/transcript. Missing
fields are omitted.

Admin: GET /admin/queue and POST /admin/test {"number": "+1..."} with header X-Admin-Token.

Showing webhook (same X-Admin-Token / ADMIN_TOKEN): POST /intake/showing
with JSON {"name", "phone", "address", "city", "price", "message", "source"}.
Optional: "property_type" or "type" (Home, Land, Commercial, or a listing type).
400 if the phone is not a dialable US number. Numbers on the block list are not queued.
Press 1 on the ring dials that phone. Website leads use the burst cadence above,
then 90-minute retries, 8 AM–9 PM Central, 72 hours.

Try it without a live lead. The lead is queued immediately; the call goes out on the
next scheduler pass (within about 30 seconds) and only during ring hours:

```
curl -sS -X POST https://gsr-retell-notify.onrender.com/intake/showing \
  -H "Content-Type: application/json" \
  -H "X-Admin-Token: $ADMIN_TOKEN" \
  -d '{"name":"Test Lead","phone":"+18328003644","address":"17644 Cedar Crest Dr","city":"Conroe","price":"$1,350/mo","property_type":"Home","message":"Prefers phone","source":"manual"}'
```
