import os
import time
import requests
from flask import Flask, request, jsonify, Response

app = Flask(__name__)

# ========== CONFIG ==========
API_KEY = "ffban"

BAN_URL = "https://ff.garena.com/api/antihack/check_banned"
BAN_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36",
    "x-requested-with": "B6FksShzIgjfrYImLpTsadjS86sddhFH",
    "referer": "https://ff.garena.com/en/support/",
}

# Exact ban period text mapping
PERIOD_MAP = {
    1: "banned for 1 week",
    2: "banned for 1 month",
    3: "banned for 3 months",
    4: "banned permanently",
}


@app.route("/")
def home():
    return jsonify({
        "status": "online",
        "developed_by": "shot",
        "usage": "/check?uid=YOUR_UID&key=ffban"
    })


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
        ban_period = PERIOD_MAP.get(period, "banned")
    else:
        ban_status = "NOT BANNED"
        message = "Not banned"
        ban_period = None

    # Pretty HTML for browser
    if "text/html" in request.headers.get("Accept", ""):
        color = "#ff2d2d" if is_banned else "#00e676"
        sub_color = "#ffeb3b"
        detail = ban_period if is_banned else "No active suspension"
        html = f"""
        <html>
        <head>
          <meta name="viewport" content="width=device-width, initial-scale=1">
          <title>Ban Check</title>
          <style>
            body {{ background:#0d0d0d; color:#fff; font-family:sans-serif; text-align:center; padding:30px; }}
            .dev {{ color:#888; font-size:14px; margin-bottom:10px; }}
            .big {{ color:{color}; font-size:30px; font-weight:bold; margin:10px 0; }}
            .sub {{ color:{sub_color}; font-size:22px; font-weight:bold; margin:10px 0; }}
            .box {{ border:1px solid #333; border-radius:10px; padding:20px; margin-top:20px; background:#111; }}
            .uid {{ color:#00b0ff; font-size:16px; }}
            .lat {{ color:#666; font-size:12px; margin-top:15px; }}
          </style>
        </head>
        <body>
          <div class="dev">Developed by shot</div>
          <div class="box">
            <div class="uid">UID: {uid}</div>
            <div class="big">{ban_status}</div>
            <div class="sub">{detail}</div>
            <div style="color:#aaa;font-size:14px;">{message}</div>
          </div>
          <div class="lat">Latency: {latency_ms} ms</div>
        </body>
        </html>
        """
        return Response(html, mimetype="text/html")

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
