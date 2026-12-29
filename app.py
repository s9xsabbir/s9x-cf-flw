import asyncio
import json
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
import requests
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from flask import Flask, request, jsonify, Response

from DArK_MaJoR import (
    LoginSession,
    create_proto,
    decode_protobuf,
)

app = Flask(__name__)

# ============================================================
#  CONFIG
# ============================================================
KEY = b"4>!?DMF*4U+:T$.4"
IV  = b"tru1*eN!tIC.b}j~"

FOLLOW_REQ_TARGET_FIELD = 1
FOLLOW_RES_SUCCESS_FIELD = 1

# Unfollow endpoint — apne server ke hisaab se badlo
UNFOLLOW_ENDPOINT = "/Unfollow"

REGION_CONFIG = {
    "ind": {"base_url": "https://client.ind.freefiremobile.com"},
    "br":  {"base_url": "https://client.us.freefiremobile.com"},
    "us":  {"base_url": "https://client.us.freefiremobile.com"},
    "sac": {"base_url": "https://client.us.freefiremobile.com"},
    "na":  {"base_url": "https://client.us.freefiremobile.com"},
}
DEFAULT_CONFIG = {"base_url": "https://clientbp.ppmainecoonghj.com"}

ACCOUNTS_FILE = "accounts.json"

# Login tuning
MAX_CONCURRENT_LOGINS = 15      # ek saath kitne login
LOGIN_STAGGER_SEC = 2.0         # har login ke beech delay
MAX_RETRIES = 4                 # 429 par kitni baar retry
BACKOFF_BASE = 1.0              # exponential backoff base

# Operation timeout — pura follow/unfollow batch ekhon 180s er moddhe shesh hobe
OPERATION_TIMEOUT_SEC = 180


def get_config(region):
    return REGION_CONFIG.get((region or "ind").lower(), DEFAULT_CONFIG)


def encrypt_payload(data: bytes) -> bytes:
    cipher = AES.new(KEY, AES.MODE_CBC, IV)
    return cipher.encrypt(pad(data, AES.block_size))


# ============================================================
#  PROTOBUF
# ============================================================
def build_target_req(target_id: int) -> bytes:
    return create_proto({str(FOLLOW_REQ_TARGET_FIELD): int(target_id)})


def parse_res(data: bytes) -> bool:
    try:
        d = decode_protobuf(data, raw_fields=set())
        val = d.get(FOLLOW_RES_SUCCESS_FIELD)
        if val is None:
            return True
        if isinstance(val, list):
            val = val[0]
        return bool(val)
    except Exception:
        return True


# ============================================================
#  ACCOUNTS LOADER  (env var ACCOUNTS_JSON > file accounts.json)
# ============================================================
def load_accounts():
    env_json = os.environ.get("ACCOUNTS_JSON")
    if env_json:
        try:
            data = json.loads(env_json)
        except Exception as e:
            print(f"[ERROR] ACCOUNTS_JSON parse fail: {e}", flush=True)
            return []
        source = "ENV ACCOUNTS_JSON"
    else:
        if not os.path.exists(ACCOUNTS_FILE):
            print(f"[WARN] {ACCOUNTS_FILE} nahi mila aur ACCOUNTS_JSON env bhi nahi hai", flush=True)
            return []
        try:
            with open(ACCOUNTS_FILE, "r") as f:
                data = json.load(f)
        except Exception as e:
            print(f"[ERROR] {ACCOUNTS_FILE} parse fail: {e}", flush=True)
            return []
        source = ACCOUNTS_FILE

    if not isinstance(data, list):
        print(f"[ERROR] {source} list hona chahiye", flush=True)
        return []

    accounts = []
    for item in data:
        if not isinstance(item, dict):
            continue
        if "uid" not in item or "password" not in item:
            continue
        accounts.append({
            "uid": str(item["uid"]).strip(),
            "password": str(item["password"]).strip(),
            "region": str(item.get("region", "bd")).strip().lower() or "bd",
        })
    print(f"[INFO] {len(accounts)} accounts loaded from {source}", flush=True)
    return accounts


# ============================================================
#  LOGIN WITH BACKOFF
# ============================================================
async def login_account_with_retry(uid, password, tag, semaphore):
    """Login with exponential backoff on 429."""
    async with semaphore:
        for attempt in range(1, MAX_RETRIES + 1):
            try:
                print(f"[LOGIN] {tag} attempt {attempt} start", flush=True)
                sess = LoginSession(uid=uid, password=password, tag=tag)
                ok = await sess.login()
                if ok:
                    print(f"[LOGIN] {tag} SUCCESS", flush=True)
                    return sess
                if attempt < MAX_RETRIES:
                    delay = BACKOFF_BASE * (2 ** (attempt - 1))
                    print(f"[RETRY] {tag} attempt {attempt} failed, wait {delay}s", flush=True)
                    await asyncio.sleep(delay)
                    continue
                print(f"[LOGIN] {tag} FAILED after {MAX_RETRIES} attempts", flush=True)
                return None
            except Exception as e:
                err = str(e).lower()
                if "429" in err or "rate" in err or "too many" in err:
                    if attempt < MAX_RETRIES:
                        delay = BACKOFF_BASE * (2 ** (attempt - 1))
                        print(f"[429] {tag} rate limited, wait {delay}s", flush=True)
                        await asyncio.sleep(delay)
                        continue
                print(f"[ERR] {tag}: {e}", flush=True)
                return None
        return None


async def run_follows_for_accounts(target_id, accounts, desired, max_workers, action="follow"):
    """
    action: 'follow' ya 'unfollow'
    """
    endpoint = "/Follow" if action == "follow" else UNFOLLOW_ENDPOINT
    print(f"[RUN] action={action} target={target_id} desired={desired} accounts={len(accounts)} workers={max_workers}", flush=True)

    # 1) Staggered + semaphore login
    semaphore = asyncio.Semaphore(MAX_CONCURRENT_LOGINS)
    login_tasks = []
    for i, acc in enumerate(accounts):
        tag = f"{acc['uid']}@{acc['region']}"
        login_tasks.append(login_account_with_retry(acc["uid"], acc["password"], tag, semaphore))
        if i < len(accounts) - 1:
            await asyncio.sleep(LOGIN_STAGGER_SEC)

    sessions = await asyncio.gather(*login_tasks, return_exceptions=True)

    valid = []
    details = []
    for acc, sess in zip(accounts, sessions):
        if isinstance(sess, Exception) or sess is None:
            details.append({
                "uid": acc["uid"],
                "status": "login_failed",
                "message": "login failed (rate limit ya credentials)",
            })
        else:
            valid.append({
                "uid": acc["uid"],
                "jwt": sess.jwt_token,
                "base_url": sess.server_url or get_config(acc["region"])["base_url"],
                "session": sess,
            })

    print(f"[DEBUG] valid={len(valid)} failed_logins={len(accounts)-len(valid)} desired={desired}", flush=True)

    if not valid:
        print(f"[RUN] No valid sessions — aborting {action}", flush=True)
        return 0, len(accounts), details

    # 2) Follow/Unfollow parallel
    success = 0
    failed = 0
    lock = threading.Lock()
    stop_event = threading.Event()

    def worker(item):
        if stop_event.is_set():
            return None
        req_bytes = build_target_req(target_id)
        encrypted = encrypt_payload(req_bytes)
        url = f"{item['base_url'].rstrip('/')}{endpoint}"
        headers = {
            "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
            "Accept": "*/*",
            "Accept-Encoding": "deflate, gzip",
            "Authorization": f"Bearer {item['jwt']}",
            "X-Ga": "v1 1",
            "Releaseversion": "OB56",
            "Content-Type": "application/x-www-form-urlencoded",
            "X-Unity-Version": "2018.4.12f1",
        }
        print(f"[WORKER] uid={item['uid']} -> POST {url}", flush=True)
        try:
            resp = requests.post(url, headers=headers, data=encrypted, timeout=20)
        except Exception as e:
            print(f"[WORKER] uid={item['uid']} NETWORK ERR: {e}", flush=True)
            return item["uid"], False, f"Network: {e}"
        print(f"[WORKER] uid={item['uid']} status={resp.status_code} len={len(resp.content)}", flush=True)
        if resp.status_code != 200:
            print(f"[WORKER] uid={item['uid']} BODY={resp.content[:80].hex()}", flush=True)
            return item["uid"], False, f"HTTP {resp.status_code}"
        print(f"[RAW] uid={item['uid']} body={resp.content[:80].hex()}", flush=True)
        ok = parse_res(resp.content)
        return item["uid"], ok, "Success" if ok else "Rejected"

    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        futs = {ex.submit(worker, v): v for v in valid}
        for fut in as_completed(futs):
            if stop_event.is_set():
                continue
            try:
                res = fut.result()
            except Exception as e:
                with lock:
                    failed += 1
                    details.append({"status": "failed", "message": str(e)})
                continue
            if res is None:
                continue
            uid, ok, msg = res
            with lock:
                if ok:
                    success += 1
                    details.append({"uid": uid, "status": "success", "message": msg})
                    if success >= desired:
                        stop_event.set()
                else:
                    failed += 1
                    details.append({"uid": uid, "status": "failed", "message": msg})
            if stop_event.is_set():
                break

    print(f"[RUN] DONE action={action} success={success} failed={failed}", flush=True)

    # 3) Sessions band
    for v in valid:
        try:
            v["session"].stop()
        except Exception:
            pass

    return success, failed, details


# ============================================================
#  HTML PAGE
# ============================================================
HTML_PAGE = r"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
<title>Neon Follow/Unfollow</title>
<style>
  * { box-sizing: border-box; -webkit-tap-highlight-color: transparent; }
  html, body { margin:0; padding:0; min-height:100%; background:#05060a;
    font-family:'Segoe UI',system-ui,sans-serif; color:#e8f6ff; }
  body { display:flex; align-items:center; justify-content:center; padding:18px;
    background: radial-gradient(circle at 20% 15%, rgba(0,255,255,0.10), transparent 45%),
                radial-gradient(circle at 85% 85%, rgba(255,0,200,0.10), transparent 45%), #05060a; }
  .card { width:100%; max-width:420px; background:rgba(10,14,24,0.85);
    border:1px solid rgba(0,255,255,0.35); border-radius:18px; padding:22px 20px 26px;
    box-shadow:0 0 12px rgba(0,255,255,0.35), inset 0 0 18px rgba(0,255,255,0.06); position:relative; }
  .card::before { content:""; position:absolute; top:0; left:12%; right:12%; height:2px;
    background:linear-gradient(90deg,transparent,#00f0ff,#ff00d4,transparent);
    border-radius:2px; box-shadow:0 0 8px #00f0ff; }
  .title { text-align:center; font-size:22px; font-weight:800; letter-spacing:2px; margin:4px 0 20px;
    color:#00f0ff; text-shadow:0 0 6px rgba(0,240,255,0.9), 0 0 14px rgba(0,240,255,0.5); }
  .title span { color:#ff3df0; text-shadow:0 0 8px rgba(255,61,240,0.8); }
  label { display:block; font-size:12px; letter-spacing:1.2px; text-transform:uppercase;
    color:#7fdfff; margin:14px 0 6px; text-shadow:0 0 4px rgba(0,240,255,0.4); }
  select, input[type="text"], input[type="number"] { width:100%; padding:12px 14px; font-size:15px;
    color:#e8f6ff; background:rgba(0,20,30,0.75); border:1px solid rgba(0,240,255,0.45);
    border-radius:12px; outline:none; transition:border-color .18s, box-shadow .18s; }
  select:focus, input:focus { border-color:#00f0ff; box-shadow:0 0 10px rgba(0,240,255,0.55); }
  select option { background:#0a0e18; color:#e8f6ff; }
  .row { display:flex; gap:10px; }
  .row > div { flex:1; }
  .btn { width:100%; margin-top:24px; padding:14px; font-size:16px; font-weight:700;
    letter-spacing:1.5px; text-transform:uppercase; color:#05060a;
    background:linear-gradient(90deg,#00f0ff,#ff3df0); border:none; border-radius:12px;
    cursor:pointer; box-shadow:0 0 12px rgba(0,240,255,0.6), 0 0 18px rgba(255,61,240,0.35); }
  .btn:active { transform:scale(0.97); }
  .btn:disabled { opacity:0.55; cursor:not-allowed; }
  .status { margin-top:16px; min-height:20px; font-size:13px; text-align:center; color:#7fdfff; }
  .status.ok { color:#4dffb0; }
  .status.err { color:#ff5d7a; }
  .spinner { display:inline-block; width:14px; height:14px; border:2px solid rgba(0,240,255,0.3);
    border-top-color:#00f0ff; border-radius:50%; vertical-align:middle; margin-right:6px;
    animation:spin 0.7s linear infinite; }
  @keyframes spin { to { transform:rotate(360deg); } }
</style>
</head>
<body>
  <div class="card">
    <div class="title">NEON <span>ACTION</span></div>

    <label for="action">Action</label>
    <select id="action">
      <option value="follow">Follow</option>
      <option value="unfollow">Unfollow</option>
    </select>

    <label for="region">Select Region</label>
    <select id="region">
      <option value="ind">IND — India</option>
      <option value="bd" selected>BD — Bangladesh</option>
      <option value="br">BR — Brazil</option>
      <option value="us">US — United States</option>
      <option value="sac">SAC — South America</option>
      <option value="na">NA — North America</option>
    </select>

    <label for="uid">Target UID</label>
    <div class="row">
      <div><input id="uid" type="text" inputmode="numeric" placeholder="e.g. 123456789" autocomplete="off"></div>
      <div style="flex:0 0 110px;"><input id="targets" type="number" min="1" value="10" placeholder="Count"></div>
    </div>

    <button id="sendBtn" class="btn">Send</button>
    <div id="status" class="status"></div>
  </div>

<script>
(function () {
  const btn = document.getElementById("sendBtn");
  const statusEl = document.getElementById("status");
  const actionEl = document.getElementById("action");
  const regionEl = document.getElementById("region");
  const uidEl = document.getElementById("uid");
  const targetsEl = document.getElementById("targets");

  function setStatus(msg, cls) {
    statusEl.className = "status" + (cls ? " " + cls : "");
    statusEl.innerHTML = msg;
  }

  btn.addEventListener("click", async function () {
    const uid = uidEl.value.trim();
    const action = actionEl.value;
    const region = regionEl.value;
    const targets = parseInt(targetsEl.value, 10);

    if (!uid) { setStatus("UID daalna zaroori hai.", "err"); uidEl.focus(); return; }
    if (!targets || targets < 1) { setStatus("Targets 1+ hona chahiye.", "err"); return; }

    btn.disabled = true;
    setStatus('<span class="spinner"></span>Processing... (Render logs dekho)', "");

    try {
      const url = `/api/${action}?uid=${encodeURIComponent(uid)}&region=${encodeURIComponent(region)}&targets=${targets}`;
      console.log("[CLIENT] Calling:", url);
      const resp = await fetch(url);
      const data = await resp.json().catch(() => ({}));
      console.log("[CLIENT] Response:", resp.status, data);

      if (!resp.ok) { setStatus("Error: " + (data.error || resp.status), "err"); return; }

      const ok = data.achieved_successes ?? 0;
      const tried = data.accounts_tried ?? 0;
      setStatus(`✔ Success: ${ok} / ${tried} accounts`, "ok");
    } catch (e) {
      console.error("[CLIENT] fetch error:", e);
      setStatus("Network error: " + e.message, "err");
    } finally {
      btn.disabled = false;
    }
  });
})();
</script>
</body>
</html>
"""


# ============================================================
#  ROUTES
# ============================================================
@app.route('/')
def index():
    print(f"[HTTP] GET / from {request.remote_addr}", flush=True)
    resp = Response(HTML_PAGE, mimetype='text/html')
    resp.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'
    resp.headers['Pragma'] = 'no-cache'
    resp.headers['Expires'] = '0'
    return resp


@app.route('/api/<action>', methods=['GET'])
def action_endpoint(action):
    print(f"[API] hit action={action} args={request.args} ip={request.remote_addr}", flush=True)

    if action not in ("follow", "unfollow"):
        print(f"[API] invalid action={action}", flush=True)
        return jsonify({"error": "action must be follow or unfollow"}), 400

    targets_str = request.args.get('targets')
    threads_str = request.args.get('threads', '20')
    region_filter = request.args.get('region')

    if not targets_str:
        print("[API] missing targets", flush=True)
        return jsonify({"error": "Missing targets"}), 400

    try:
        target_id = int(request.args.get('uid') or 0)
        desired = int(targets_str)
        max_workers = int(threads_str)
        if desired <= 0 or max_workers <= 0:
            raise ValueError
    except ValueError:
        print("[API] invalid params", flush=True)
        return jsonify({"error": "uid, targets, threads positive integers"}), 400

    if target_id <= 0:
        print("[API] uid required", flush=True)
        return jsonify({"error": "uid required"}), 400

    print(f"[API] params OK: uid={target_id} desired={desired} threads={max_workers} region={region_filter}", flush=True)

    accounts = load_accounts()
    if region_filter:
        accounts = [a for a in accounts if a["region"] == region_filter.lower()]

    print(f"[API] accounts after region filter: {len(accounts)}", flush=True)

    if not accounts:
        print("[API] no accounts", flush=True)
        return jsonify({"error": f"No accounts in {ACCOUNTS_FILE} / ACCOUNTS_JSON"}), 404

    max_workers = min(max_workers, len(accounts))

    try:
        success, failed, details = asyncio.run(
            asyncio.wait_for(
                run_follows_for_accounts(target_id, accounts, desired, max_workers, action=action),
                timeout=OPERATION_TIMEOUT_SEC
            )
        )
    except asyncio.TimeoutError:
        print(f"[API] TIMEOUT after {OPERATION_TIMEOUT_SEC}s — login or follow hung", flush=True)
        return jsonify({"error": f"Timeout after {OPERATION_TIMEOUT_SEC}s — operation hung"}), 504
    except Exception as e:
        print(f"[API] EXCEPTION in run: {e}", flush=True)
        import traceback
        traceback.print_exc()
        return jsonify({"error": str(e)}), 500

    print(f"[API] returning success={success} failed={failed} details={len(details)}", flush=True)

    return jsonify({
        "action": action,
        "target_uid": target_id,
        "desired_successes": desired,
        "achieved_successes": success,
        "failed_attempts": failed,
        "accounts_tried": len(accounts),
        "details": details[:100],
    })


@app.route('/health', methods=['GET'])
def health():
    return jsonify({"status": "ok"})


if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port, debug=False)
