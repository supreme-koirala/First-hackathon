# Calc-U-Later (frontend prototype)

A personal-safety app disguised as an ordinary calculator. Files: `index.html`, `style.css`, `script.js` (Bootstrap 5.3.8 loads from the official jsDelivr CDN, so you need an internet connection on first load).

## Run it in VS Code with Live Server

1. Install the **Live Server** extension (by Ritwick Dey) in VS Code.
2. Open the project folder (`File > Open Folder`).
3. Right-click `index.html` and choose **Open with Live Server**. It opens at `http://127.0.0.1:5500`.
4. First visit shows the setup form. After saving, the page becomes a calculator.

Notes:
- Geolocation and secure hashing need **HTTPS or localhost**. `127.0.0.1` works. Opening the page from a phone via `http://192.168.x.x` will **not** give GPS or PBKDF2 hashing; use an HTTPS tunnel (for example ngrok or a Cloudflare tunnel) for phone testing.
- localStorage is per-origin: `localhost` and `127.0.0.1` keep separate settings.
- To start over, clear the site's data in the browser (DevTools > Application > Clear site data). There is no in-app reset.

## How the two-code system works

| You type, then press `=` | What happens | What the screen shows |
|---|---|---|
| **Emergency Activation Code** | Background workflow: read contacts and message, request GPS, build the alert (with a Google Maps link when GPS works), hand it to the notification service. | Calculator resets to `0`. Nothing else changes. |
| **Configuration Code** | The hidden settings and safety screen opens. No alert is started. | Settings dashboard (use **Quick exit** to leave). |
| Anything else | Evaluated as a normal calculation. | Normal result. |

Rules enforced in code: both codes are numeric, 6 to 12 digits, not obvious (no `111111` or `123456`), confirmed twice, and **must differ** (at setup and whenever one is changed). Codes are stored only as salted hashes (PBKDF2-SHA-256 where available). If both ever matched, the silent emergency action wins, never the visible one.

Check the outcome of an alert afterwards under **Safety tools > Alert activity** inside the hidden screen.

## Works in the frontend prototype

- First-time setup with validation, multiple contacts (add/edit/remove), editable emergency-service numbers (Nepal defaults) with `tel:` links, custom emergency message, two confirmed codes with show/hide.
- Realistic calculator: + − × ÷ %, decimals, C, backspace, `=`, keyboard input, safe hand-written parser (no `eval`/`Function`), error handling.
- Silent emergency workflow: GPS request with handling for denial, timeout, unavailable and unsupported; message preparation with or without location; activity log that records outcomes honestly.
- Hidden configuration: edit contacts, services, message, both codes; validation before saving; success/error messages inside the screen; settings persist across refresh; Quick exit clears sensitive fields from the page.
- Safety tools: helpline call buttons, check-in timer (1/10/20/30/60 min, countdown, "I'm safe", time's-up state that survives a refresh), location-permission test, and manual SMS / WhatsApp / call links that open the device's own apps (you must tap Send).

## Requires backend integration

- **Actually sending SMS or WhatsApp to contacts.** A web page cannot do this silently. Until a backend exists, the activity log shows "NOT sent: no backend is connected". Set `NOTIFICATION_SETTINGS.backendUrl` in `script.js`; the page POSTs a JSON payload (contacts, message, location, channels). The backend must handle authentication, an SMS/WhatsApp provider, retries and delivery receipts. Even then the page only knows the request was *accepted*, not delivered.
- **Reliable check-in alerts.** The timer is local and can pause or be delayed if the page is closed or the device sleeps. Missed-check-in alerts need a server-side timer.
- **Secure storage.** localStorage is not encrypted: contacts and the message are readable by anyone with access to the browser profile, and short numeric codes can be brute-forced from the stored hashes. Move storage to an authenticated backend before real-world use.
- **Account recovery, multi-device sync, and a deliberate reset flow.**
- **Background operation.** A browser tab must be open for the emergency code to be typed; an installable PWA or native app would be needed for lock-screen or power-button triggers.

## Safety reminder

This prototype does not send alerts. If someone is in danger, call the local emergency number directly (Nepal: Police 100, Ambulance 102, Women's Helpline 1145, Child Helpline 1098).
