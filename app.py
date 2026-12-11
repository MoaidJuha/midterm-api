import os
import time
import hashlib
import ipaddress
import re
import uuid
from flask import Flask, request, jsonify
from variant import variant, proof

app = Flask(__name__)

# Get Matric from environment or default to yours
MATRIC = os.environ.get("STUDENT_MATRIC").upper()
V = variant(MATRIC)

# In-memory storage
devices = {}
vlans = {}
tokens = {}
idem_keys = {}
token_ttl = 3600
rate_limits = {}

def reset_state():
    global devices, vlans, tokens, idem_keys, token_ttl, rate_limits
    devices = {d['name']: d.copy() for d in V['devices']}
    vlans = {v['id']: v.copy() for v in V['vlans']}
    tokens = {}
    idem_keys = {}
    token_ttl = 3600
    rate_limits = {}

reset_state()

@app.before_request
def limit_rate():
    ip = request.remote_addr or "unknown"
    now = time.time()
    if ip not in rate_limits:
        rate_limits[ip] = []
    rate_limits[ip] = [t for t in rate_limits[ip] if now - t < 1.0]
    if len(rate_limits[ip]) >= 10:
        resp = jsonify({"error": "Too Many Requests"})
        resp.status_code = 429
        resp.headers["Retry-After"] = "1"
        return resp
    rate_limits[ip].append(now)

@app.after_request
def add_headers(response):
    response.headers["X-Student-Id"] = V["student"]
    if response.status_code >= 400 and not response.is_json:
        response = jsonify({"error": response.status})
        response.status_code = response.status_code
    return response

def require_auth(f):
    def wrapper(*args, **kwargs):
        auth = request.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return jsonify({"error": "Unauthorized"}), 401
        tok = auth.split(" ")[1]
        if tok not in tokens:
            return jsonify({"error": "Unauthorized"}), 401
        if time.time() - tokens[tok] > token_ttl:
            return jsonify({"error": "Token expired"}), 401
        return f(*args, **kwargs)
    wrapper.__name__ = f.__name__
    return wrapper

# --- Identity ---
@app.route('/api/v1/health')
def health():
    return jsonify({"status": "ok"})

@app.route('/api/v1/whoami')
def whoami():
    return jsonify({"student": V["student"], "course": "WIC2005", "site": V["site"]})

@app.route('/api/v1/proof')
def proof_endpoint():
    nonce = request.args.get("nonce")
    if not nonce:
        return jsonify({"error": "Missing nonce"}), 400
    return jsonify({"nonce": nonce, "proof": proof(MATRIC, nonce)})

# --- Login ---
@app.route('/api/v1/auth/login', methods=['POST'])
def login():
    data = request.get_json(silent=True) or {}
    if data.get("username") == V["username"] and data.get("password") == V["password"]:
        tok = uuid.uuid4().hex
        tokens[tok] = time.time()
        return jsonify({"token": tok, "token_type": "Bearer"})
    return jsonify({"error": "Invalid credentials"}), 401

# --- Devices ---
@app.route('/api/v1/devices', methods=['GET'])
def get_devices():
    limit = int(request.args.get('limit', 10))
    offset = int(request.args.get('offset', 0))
    if limit < 1 or limit > 100 or offset < 0:
        return jsonify({"error": "Invalid pagination"}), 400
    sorted_names = sorted(devices.keys())
    items = [devices[n] for n in sorted_names[offset:offset+limit]]
    return jsonify({"items": items, "total": len(devices), "limit": limit, "offset": offset})

@app.route('/api/v1/devices/<name>', methods=['GET'])
def get_device(name):
    if name not in devices:
        return jsonify({"error": "Not found"}), 404
    return jsonify(devices[name])

@app.route('/api/v1/devices', methods=['POST'])
@require_auth
def create_device():
    idem = request.headers.get("Idempotency-Key")
    now = time.time()
    if idem:
        if idem in idem_keys:
            t, status, body = idem_keys[idem]
            if now - t < 600:
                return jsonify(body), status
            else:
                del idem_keys[idem]

    data = request.get_json(silent=True) or {}
    name = data.get("name", "")
    role = data.get("role", "")
    ip = data.get("ip", "")
    model = data.get("model", "")

    if not re.match(r"^[a-z0-9-]{3,32}$", name):
        return jsonify({"error": "Invalid name"}), 422
    if role not in ["core", "distribution", "access", "edge", "wireless"]:
        return jsonify({"error": "Invalid role"}), 422
    try:
        ipaddress.IPv4Address(ip)
    except Exception:
        return jsonify({"error": "Invalid IP"}), 422
    if name in devices:
        return jsonify({"error": "Name exists"}), 409

    new_dev = {"name": name, "role": role, "ip": ip}
    if model:
        new_dev["model"] = model
    devices[name] = new_dev

    resp = jsonify(new_dev)
    resp.status_code = 201
    if idem:
        idem_keys[idem] = (now, 201, new_dev)
    return resp

@app.route('/api/v1/devices/<name>', methods=['PATCH'])
@require_auth
def update_device(name):
    if name not in devices:
        return jsonify({"error": "Not found"}), 404
    data = request.get_json(silent=True) or {}
    dev = devices[name]
    if "role" in data and data["role"] not in ["core", "distribution", "access", "edge", "wireless"]:
        return jsonify({"error": "Invalid role"}), 422
    if "ip" in data:
        try:
            ipaddress.IPv4Address(data["ip"])
        except Exception:
            return jsonify({"error": "Invalid IP"}), 422
    for k in ["role", "ip", "model"]:
        if k in data:
            dev[k] = data[k]
    devices[name] = dev
    return jsonify(dev)

@app.route('/api/v1/devices/<name>', methods=['DELETE'])
@require_auth
def delete_device(name):
    if name not in devices:
        return jsonify({"error": "Not found"}), 404
    del devices[name]
    return "", 204

# --- VLANs ---
@app.route('/api/v1/vlans', methods=['GET'])
def get_vlans():
    limit = int(request.args.get('limit', 10))
    offset = int(request.args.get('offset', 0))
    if limit < 1 or limit > 100 or offset < 0:
        return jsonify({"error": "Invalid pagination"}), 400
    sorted_ids = sorted(vlans.keys())
    items = [vlans[i] for i in sorted_ids[offset:offset+limit]]
    return jsonify({"items": items, "total": len(vlans), "limit": limit, "offset": offset})

@app.route('/api/v1/vlans', methods=['POST'])
@require_auth
def create_vlan():
    data = request.get_json(silent=True) or {}
    vid = data.get("id")
    name = data.get("name")
    if not isinstance(vid, int) or not name:
        return jsonify({"error": "Invalid payload"}), 422
    lo, hi = V["vlan_range"]
    if not (lo <= vid <= hi):
        return jsonify({"error": "ID out of range"}), 422
    if vid in vlans:
        return jsonify({"error": "ID exists"}), 409
    vlan = {"id": vid, "name": name}
    vlans[vid] = vlan
    return jsonify(vlan), 201

# --- Lab Management ---
@app.route('/api/v1/lab/reset', methods=['POST'])
@require_auth
def reset_lab():
    reset_state()
    return jsonify({"status": "reset complete"})

@app.route('/api/v1/lab/token-ttl', methods=['POST'])
@require_auth
def set_token_ttl():
    data = request.get_json(silent=True) or {}
    sec = data.get("seconds")
    if not isinstance(sec, int) or sec <= 0:
        return jsonify({"error": "Invalid seconds"}), 422
    global token_ttl
    token_ttl = sec
    return jsonify({"token_ttl": token_ttl})

@app.route('/api/v1/openapi.json')
def openapi():
    return jsonify({
        "openapi": "3.0.0",
        "info": {"title": "WIC2005 API", "version": "1.0"},
        "paths": {"/api/v1/health": {"get": {"summary": "Health check"}}}
    })

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=int(os.environ.get("PORT", 5000)))
