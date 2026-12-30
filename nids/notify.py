"""Telegram message for high severity alerts. Off unless both variables are set."""
import os, threading, time, urllib.parse, urllib.request

last = 0.0


def post(url, data):
    try:
        urllib.request.urlopen(url, data, timeout=10)
    except Exception as e:
        print("Telegram notification failed:", type(e).__name__)


def notify(severity, text):
    global last
    token, chat = os.getenv("TELEGRAM_TOKEN"), os.getenv("TELEGRAM_CHAT_ID")
    if severity != "high" or not token or not chat or time.time() - last < 30:
        return False
    last = time.time()
    data = urllib.parse.urlencode({"chat_id": chat, "text": text}).encode()
    threading.Thread(target=post, args=(f"https://api.telegram.org/bot{token}/sendMessage", data), daemon=True).start()
    return True
