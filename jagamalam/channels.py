"""One function per channel. Secrets come only from environment variables."""
import json
import os
import urllib.request


def _post(url, body, headers=None):
    request = urllib.request.Request(
        url, data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "User-Agent": "jagamalam/1.0", **(headers or {})})
    with urllib.request.urlopen(request, timeout=15) as response:
        response.read()


def discord(text):
    _post(os.environ["DISCORD_WEBHOOK_URL"], {"content": text[:2000], "allowed_mentions": {"parse": []}})


def slack(text):
    safe = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    _post(os.environ["SLACK_WEBHOOK_URL"], {"text": safe})


def telegram(text):
    _post(f"https://api.telegram.org/bot{os.environ['TELEGRAM_BOT_TOKEN']}/sendMessage",
          {"chat_id": os.environ["TELEGRAM_CHAT_ID"], "text": text[:4096]})


def whatsapp(text):
    """Official Cloud API. Needs an approved template with one body variable."""
    url = (f"https://graph.facebook.com/{os.environ['WHATSAPP_API_VERSION']}/"
           f"{os.environ['WHATSAPP_PHONE_ID']}/messages")
    body = {"messaging_product": "whatsapp", "to": os.environ["WHATSAPP_TO"], "type": "template",
            "template": {"name": os.environ["WHATSAPP_TEMPLATE"],
                         "language": {"code": os.environ.get("WHATSAPP_LANG", "id")},
                         "components": [{"type": "body", "parameters": [
                             {"type": "text", "text": " | ".join(text.splitlines())[:900]}]}]}}
    _post(url, body, {"Authorization": f"Bearer {os.environ['WHATSAPP_TOKEN']}"})


CHANNELS = {"discord": (discord, ["DISCORD_WEBHOOK_URL"]),
            "slack": (slack, ["SLACK_WEBHOOK_URL"]),
            "telegram": (telegram, ["TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID"]),
            "whatsapp": (whatsapp, ["WHATSAPP_TOKEN", "WHATSAPP_PHONE_ID", "WHATSAPP_TO",
                                    "WHATSAPP_TEMPLATE", "WHATSAPP_API_VERSION"])}


def configured():
    return {name: send for name, (send, needed) in CHANNELS.items() if all(os.environ.get(v) for v in needed)}
