import os
import time
import requests
import urllib3
from flask import Flask, request, jsonify
from Crypto.Cipher import AES

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

app = Flask(__name__)

# ==========================================================
# CONFIG
# ==========================================================
API_KEY = "ffban"

BAN_URL = "https://ff.garena.com/api/antihack/check_banned"
BAN_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36",
    "x-requested-with": "B6FksShzIgjfrYImLpTsadjS86sddhFH",
    "referer": "https://ff.garena.com/en/support/",
}

PERIOD_MAP = {
    1: "banned for 1 week",
    2: "banned for 1 month",
    3: "banned for 3 months",
    4: "banned permanently",
}

# ==========================================================
# FREEFIRE PROTOBUF + AES
# ==========================================================
MAIN_KEY = b'Yg&tc%DEuh6%Zc^8'
MAIN_IV = b'6oyZDr22E3ychjM%'


def vr(n):
    d = []
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            b |= 0x80
        d.append(b)
        if not n:
            break
    return bytes(d)


def pb(F):
    p = bytearray()
    for f, v in F.items():
        if isinstance(v, bool):
            p.extend(vr((f << 3) | 0))
            p.extend(vr(1 if v else 0))
        elif isinstance(v, int):
            p.extend(vr((f << 3) | 0))
            p.extend(vr(v))
        elif isinstance(v, str):
            d = v.encode()
            p.extend(vr((f << 3) | 2))
            p.extend(vr(len(d)))
            p.extend(d)
        elif isinstance(v, (bytes, bytearray)):
            d = bytes(v)
            p.extend(vr((f << 3) | 2))
            p.extend(vr(len(d)))
            p.extend(d)
    return bytes(p)


def rv(data, pos):
    r = 0
    s = 0
    while pos < len(data):
        b = data[pos]
        pos += 1
        r |= (b & 0x7F) << s
        if not (b & 0x80):
            break
        s += 7
    return r, pos


def parse(data):
    f = {}
    pos = 0
    n = len(data)
    while pos < n:
        try:
            k, pos = rv(data, pos)
        except Exception:
            break
        fn = k >> 3
        wt = k & 7
        try:
            if wt == 0:
                v, pos = rv(data, pos)
            elif wt == 2:
                ln, pos = rv(data, pos)
                v = data[pos:pos + ln]
                pos += ln
            elif wt == 5:
                v = data[pos:pos + 4]
                pos += 4
            elif wt == 1:
                v = data[pos:pos + 8]
                pos += 8
            else:
                break
        except Exception:
            break
        f.setdefault(fn, []).append(v)
    return f


def enc(k, i, p):
    pl = 16 - (len(p) % 16)
    return AES.new(k, AES.MODE_CBC, i).encrypt(p + bytes([pl] * pl))


def dec(k, i, c):
    d = AES.new(k, AES.MODE_CBC, i).decrypt(c)
    pl = d[-1]
    if 1 <= pl <= 16:
        d = d[:-pl]
    return d


def strip_prefix(b):
    if len(b) <= 64:
        return b
    try:
        if 8 in parse(b):
            return b
    except Exception:
        pass
    try:
        if 8 in parse(b[64:]):
            return b[64:]
    except Exception:
        pass
    return b[64:]


def oauth(uid, pwd):
    url = "https://100067.connect.garena.com/api/v2/oauth/guest/token:grant"
    H = {
        "User-Agent": "GarenaMSDK/4.0.19P4(G011A ;Android 9;en;US;)",
        "Content-Type": "application/json; charset=utf-8",
    }
    try:
        R = requests.post(
            url,
            headers=H,
            json={
                "client_id": 100067,
                "client_secret": "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3",
                "client_type": 2,
                "device_id": "",
                "password": pwd,
                "response_type": "token",
                "uid": int(uid),
            },
            verify=False,
            timeout=20,
        )
    except Exception as e:
        print(f"oauth err: {e}")
        return None
    if R.status_code not in (200, 201):
        print(f"oauth HTTP {R.status_code}")
        return None
    J = R.json()
    if J.get("code") != 0:
        print(f"oauth code={J.get('code')}")
        return None
    d = J.get("data", {})
    return {"access_token": d.get("access_token"), "open_id": d.get("open_id")}


def build_login_payload(at, oi):
    P = {}
    P[3] = time.strftime("%Y-%m-%d %H:%M:%S")
    P[4] = "free fire"
    P[5] = 1
    P[7] = "1.132.9"
    P[8] = "Android OS 14 / API-34 (UP1A.231005.007/V816.0.15.0.UNQMIXM)"
    P[9] = "Handheld"
    P[10] = "Grameenphone"
    P[11] = "CarrierDataNetwork"
    P[12] = 1666
    P[13] = 750
    P[14] = "352"
    P[15] = "ARM64 FP ASIMD AES | 2400 | 8"
    P[16] = 5563
    P[17] = "Mali-G57 MC2"
    P[18] = "OpenGL ES 3.2 v1.r32p1-01eac0.0a0b917d9265b4c01be9925306306139"
    P[19] = "Google|9cc73f7a-91f6-40f6-87ec-5b67e597eb8c"
    P[20] = "59.152.5.188"
    P[21] = "en"
    P[22] = oi
    P[23] = "8"
    P[24] = "Handheld"
    P[25] = "Xiaomi 2312DRAABI"
    P[26] = "BD"
    P[29] = at
    P[30] = 1
    P[41] = "Grameenphone"
    P[42] = "Cellular"
    P[57] = "7428b253defc164018c604a1ebbfebdf"
    P[60] = 109685
    P[61] = 58294
    P[62] = 797
    P[63] = 18000
    P[64] = 58818
    P[65] = 109685
    P[66] = 58818
    P[67] = 109685
    P[73] = 2
    P[74] = "/data/app/~~cqQgpdMykLQEM3odipXatw==/com.dts.freefireth-G6e5yOt1dtuXG5Ambhj18g==/lib/arm64"
    P[76] = 1
    P[77] = "b8e0cd5e295eee42f5860d3c86e483dd|/data/app/~~cqQgpdMykLQEM3odipXatw==/com.dts.freefireth-G6e5yOt1dtuXG5Ambhj18g==/base.apk"
    P[78] = 3
    P[79] = 2
    P[81] = "64"
    P[83] = "2019121229"
    P[85] = 3
    P[86] = "OpenGLES2"
    P[87] = 4095
    P[88] = 8
    P[89] = b"FwQVTgUPX1UaUllDDwcWCRBpWAUOUgsvA1snWlBaO1kFYg=="
    P[90] = "Dhaka"
    P[91] = "C"
    P[92] = 8043
    P[93] = "android"
    P[94] = "KqsHT4XbSZhqerDNUhjbS3DxG/4+I62zQU2tZFJN91kBUICAlZ5yujshLKvjlk/KiShfKfis8EeB1PMhFHIodWPncZC4fCHYF3TcTwNj95aWY/S3"
    P[95] = 111207
    P[96] = '{"cur_rate":[60,90,120],"support_etc2":false}'
    P[97] = 1
    P[98] = 1
    P[99] = "4"
    P[100] = "4"
    P[102] = "GQ]        e"
    P[103] = 1
    P[104] = 45174
    P[105] = 1
    P[106] = "https://dl-bs.ggpolarbear.com/live/ABHotUpdates/|https://core-bs.ggpolarbear.com/live/ABHotUpdates/|a4332cb1c1a84e51dd77441e4856ed5a"
    P[107] = "1.9393e7b8e53e8aeb"
    return enc(MAIN_KEY, MAIN_IV, pb(P))


def major_login(payload):
    url = "https://loginbp.ppmainecoonghj.com/MajorLogin"
    H = {
        "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
        "Accept": "*/*",
        "Accept-Encoding": "deflate, gzip",
        "X-GA-SV": str(int(time.time())),
        "Authorization": "Bearer ",
        "X-GA": "v1 1",
        "ReleaseVersion": "OB55",
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": "2018.4.12f1",
    }
    try:
        R = requests.post(url, headers=H, data=payload, verify=False, timeout=20)
    except Exception as e:
        print(f"majorlogin err: {e}")
        return None
    if R.status_code not in (200, 201) or not R.content:
        print(f"majorlogin HTTP {R.status_code}")
        return None
    return R.content


def getv(f, n):
    v = f.get(n)
    if v is None:
        return None
    if isinstance(v, list):
        v = v[0]
    return v


def extract(ml):
    body = strip_prefix(ml)
    f = parse(body)
    jwt_b = getv(f, 8)
    url_b = getv(f, 10)
    key_b = getv(f, 22)
    iv_b = getv(f, 23)
    jwt = jwt_b.decode() if isinstance(jwt_b, bytes) else jwt_b
    url = url_b.decode() if isinstance(url_b, bytes) else url_b
    if not jwt or not isinstance(key_b, bytes) or not isinstance(iv_b, bytes):
        print("ml parse failed")
        return None
    return {"jwt": jwt, "url": url}


def smart_decode(raw_bytes):
    try:
        f = parse(raw_bytes)
        if 1 in f and isinstance(f[1], list) and f[1]:
            return f, "raw_protobuf"
    except Exception:
        pass
    for skip in (0, 16, 32, 64):
        try:
            body = raw_bytes[skip:]
            if len(body) % 16 != 0:
                continue
            f = parse(dec(MAIN_KEY, MAIN_IV, body))
            if 1 in f:
                return f, f"aes_skip_{skip}"
        except Exception:
            pass
    for skip in (16, 32, 64):
        try:
            f = parse(raw_bytes[skip:])
            if 1 in f:
                return f, f"raw_skip_{skip}"
        except Exception:
            pass
    return None, "failed"


def get_player(uid, jwt, server):
    payload = pb({1: int(uid), 2: 7})
    data_enc = enc(MAIN_KEY, MAIN_IV, payload)
    H = {
        "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
        "Accept": "*/*",
        "Accept-Encoding": "deflate, gzip",
        "X-GA-SV": str(int(time.time())),
        "Authorization": f"Bearer {jwt}",
        "X-GA": "v1 1",
        "ReleaseVersion": "OB55",
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": "2018.4.12f1",
    }
    R = requests.post(
        server + "/GetPlayerPersonalShow",
        data=data_enc,
        headers=H,
        timeout=20,
        verify=False,
    )
    if R.status_code != 200:
        raise Exception(f"HTTP {R.status_code}: {R.text[:200]}")
    raw, method = smart_decode(R.content)
    if not raw:
        raise Exception("all decode attempts failed")
    return raw


def g(d, k):
    if not isinstance(d, dict):
        return None
    v = d.get(k)
    if isinstance(v, list):
        v = v[0] if v else None
    if isinstance(v, bytes):
        try:
            return v.decode()
        except Exception:
            return v.hex()
    return v


def sub(fields, k):
    v = fields.get(k)
    if not v:
        return {}
    v = v[0]
    if isinstance(v, bytes):
        return parse(v)
    return v if isinstance(v, dict) else {}


# ==========================================================
# SESSION CACHE
# ==========================================================
SESSION = {"jwt": None, "server": None, "expires": 0}


def ensure_session():
    now = time.time()
    if SESSION["jwt"] and SESSION["server"] and now < SESSION["expires"]:
        return True
    acc = oauth("8001120768", "40c74921aaedcba4fac1")
    if not acc:
        return False
    ml = major_login(build_login_payload(acc["access_token"], acc["open_id"]))
    if not ml:
        return False
    ad = extract(ml)
    if not ad:
        return False
    server = ad["url"] or "https://clientbp.ppmainecoonghj.com"
    if not server.startswith("http"):
        server = "https://" + server
    SESSION["jwt"] = ad["jwt"]
    SESSION["server"] = server
    SESSION["expires"] = now + 1800
    return True


# ==========================================================
# ROUTES
# ==========================================================
@app.route("/")
def home():
    return jsonify({
        "status": "online",
        "developed_by": "shot",
        "endpoints": {
            "check": "/check?uid=UID&key=ffban",
            "full": "/full?uid=UID&key=ffban"
        }
    })


@app.route("/check")
def check_api():
    key = request.args.get("key") or request.headers.get("X-API-Key")
    if key != API_KEY:
        return jsonify({"error": "unauthorized"}), 401

    uid = request.args.get("uid")
    if not uid:
        return jsonify({"error": "uid required"}), 400

    start = time.time()

    # 1. Ban check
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

    # 2. Player info (optional)
    name = "Unknown"
    region = "N/A"
    level = "N/A"
    likes = "N/A"
    credit = "N/A"
    player_error = None

    if ensure_session():
        try:
            raw = get_player(uid, SESSION["jwt"], SESSION["server"])
            bi = sub(raw, 1)
            cred = sub(raw, 11)
            name = g(bi, 3) or "Unknown"
            region = g(bi, 5) or "N/A"
            level = g(bi, 6) or "N/A"
            likes = g(bi, 21) or "N/A"
            credit = g(cred, 1) or "N/A"
        except Exception as e:
            player_error = str(e)
    else:
        player_error = "login session failed"

    latency_ms = round((time.time() - start) * 1000, 2)

    if is_banned:
        ban_status = "BANNED"
        message = "This ID has been detected by Garena for using hack"
        ban_period = PERIOD_MAP.get(period, "banned")
    else:
        ban_status = "NOT BANNED"
        message = "Not banned"
        ban_period = None

    return jsonify({
        "uid": uid,
        "name": name,
        "region": region,
        "level": level,
        "likes": likes,
        "credit_score": credit,
        "is_banned": bool(is_banned),
        "ban_status": ban_status,
        "message": message,
        "ban_period": ban_period,
        "player_error": player_error,
        "latency_ms": latency_ms,
    })


@app.route("/full")
def full_api():
    key = request.args.get("key") or request.headers.get("X-API-Key")
    if key != API_KEY:
        return jsonify({"error": "unauthorized"}), 401

    uid = request.args.get("uid")
    if not uid:
        return jsonify({"error": "uid required"}), 400

    start = time.time()

    # 1. Ban check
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

    # 2. Player info
    player_data = {}
    player_error = None
    if ensure_session():
        try:
            raw = get_player(uid, SESSION["jwt"], SESSION["server"])
            bi = sub(raw, 1)
            pi = sub(raw, 2)
            ci = sub(raw, 6)
            pet = sub(raw, 8)
            soc = sub(raw, 9)
            cred = sub(raw, 11)

            player_data = {
                "AccountInfo": {
                    "AccountAvatarId": g(bi, 12),
                    "AccountBPBadges": g(bi, 18),
                    "AccountBPID": g(bi, 19),
                    "AccountBannerId": g(bi, 11),
                    "AccountCreateTime": g(bi, 44),
                    "AccountEXP": g(bi, 7),
                    "AccountLastLogin": g(bi, 24),
                    "AccountLevel": g(bi, 6),
                    "AccountLikes": g(bi, 21),
                    "AccountName": g(bi, 3),
                    "AccountRegion": g(bi, 5),
                    "AccountSeasonId": g(bi, 20),
                    "AccountType": g(bi, 2),
                    "BrMaxRank": g(bi, 35),
                    "BrRankPoint": g(bi, 15),
                    "CsMaxRank": g(bi, 36),
                    "CsRankPoint": g(bi, 31),
                    "ReleaseVersion": g(bi, 50),
                    "ShowBrRank": g(bi, 52),
                    "ShowCsRank": g(bi, 53),
                    "Title": g(bi, 48),
                },
                "AccountProfileInfo": {
                    "EquippedOutfit": pi.get(4, []) if isinstance(pi.get(4), list) else [],
                    "EquippedSkills": pi.get(5, []) if isinstance(pi.get(5), list) else [],
                },
                "GuildInfo": {
                    "GuildCapacity": g(ci, 5),
                    "GuildID": str(g(ci, 1)),
                    "GuildLevel": g(ci, 4),
                    "GuildMember": g(ci, 6),
                    "GuildName": g(ci, 2),
                    "GuildOwner": str(g(ci, 3)),
                },
                "PetInfo": {
                    "PetId": g(pet, 1),
                    "PetName": g(pet, 2),
                    "PetLevel": g(pet, 3),
                    "PetExp": g(pet, 4),
                },
                "SocialInfo": {
                    "Signature": g(soc, 9),
                    "Language": g(soc, 3),
                    "Gender": g(soc, 2),
                },
                "CreditScoreInfo": {
                    "CreditScore": g(cred, 1),
                    "RewardState": g(cred, 3),
                },
            }
        except Exception as e:
            player_error = str(e)
    else:
        player_error = "login session failed"

    latency_ms = round((time.time() - start) * 1000, 2)

    if is_banned:
        ban_status = "BANNED"
        message = "This ID has been detected by Garena for using hack"
        ban_period = PERIOD_MAP.get(period, "banned")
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
        "player": player_data,
        "player_error": player_error,
        "latency_ms": latency_ms,
    })


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 10000))
    app.run(host="0.0.0.0", port=port)
