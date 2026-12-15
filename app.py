import os
import time
import requests
from flask import Flask, request, jsonify

app = Flask(__name__)

# ========== SHORT HARDCODED KEY ==========
API_KEY = "ffban"

BAN_URL = "https://ff.garena.com/api/antihack/check_banned"
BAN_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36",
    "x-requested-with": "B6FksShzIgjfrYImLpTsadjS86sddhFH",
    "referer": "https://ff.garena.com/en/support/",
}

PERIOD_MAP = {
    1: "this week",
    2: "this month",
    3: "3 months",
    4: "permanent",
}


@app.route("/")
def home():
    return jsonify({"status": "online", "usage": "/check?uid=YOUR_UID&key=ffban"})


@app.route("/check")
def check():
    key = request.args.get("key") or request.headers.get("X-API-Key")
    if key != API_KEY:
        return jsonify({"error": "unauthorized", "message": "Invalid key"}), 401

    uid = request.args.get("uid")
    if not uid:
        return jsonify({"error": "uid required"}), 400

    start = time.time()
    try:
        r = requests.get(
            BAN_URL,
            params={"lang": "en", "uid": uid},
            headers=BAN_HEADERS,
            timeout=10,
        )
        r.raise_for_status()
        inner = r.json().get("data", {})
        is_banned = inner.get("is_banned", 0)
        period = inner.get("period", 0)
    except Exception as e:
        return jsonify({"error": f"ban check failed: {str(e)}"}), 500

    latency_ms = round((time.time() - start) * 1000, 2)

    if is_banned:
        ban_status = "BANNED"
        message = "This ID has been detected by Garena for using hack"
        ban_period = PERIOD_MAP.get(period)
    else:
        ban_status = "NOT BANNED"
        message = "Not banned"
        ban_period = None

    return jsonify({
        "uid": uid,
        "is_banned": bool(is_banned),
        "ban_status": ban_status,
        "message": message,
        "ban_period": ban_period,
        "latency_ms": latency_ms,
    })


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 10000))
    app.run(host="0.0.0.0", port=port)
