import os
import time
import hashlib
import ipaddress
import re
import uuid
from flask import Flask, request, jsonify
from variant import variant, proof

app = Flask(__name__)

MATRIC = os.environ["STUDENT_MATRIC"].upper()
V = variant(MATRIC)

devices = {}
vlans = {}
tokens = {}
idem_keys = {}
token_ttl = 3600
rate_limits = {}

def reset_data():
    global devices, vlans, idem_keys
    devices = {d['name']: d.copy() for d in V['devices']}
    vlans = {v['id']: v.copy() for v in V['vlans']}
    idem_keys = {}

reset_data()

@app.before_request
def limit_rate():
    ip = request.remote_addr or "unknown"
    now = time.time()
    bucket = rate_limits.setdefault(ip, [])
    bucket[:] = [t for t in bucket if now - t < 1.0]
    if len(bucket) >= 10:
        resp = jsonify({"error": "Too Many Requests"})
        resp.status_code = 429
        resp.headers["Retry-After"] = "1"
        return resp
    bucket.append(now)

@app.after_request
def add_headers(response):
    response.headers["X-Student-Id"] = V["student"]
    if response.status_code >= 400 and not response.is_json:
        code = response.status_code
        response = jsonify({"error": "HTTP " + str(code)})
        response.status_code = code
        response.headers["X-Student-Id"] = V["student"]
    return response

@app.errorhandler(404)
def err_404(e):
    return jsonify({"error": "Not found"}), 404

@app.errorhandler(405)
def err_405(e):
    return jsonify({"error": "Method not allowed"}), 405

def require_auth(f):
    def wrapper(*args, **kwargs):
        auth = request.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return jsonify({"error": "Unauthorized"}), 401
        tok = auth.split(" ", 1)[1]
        if tok not in tokens:
            return jsonify({"error": "Unauthorized"}), 401
        if time.time() - tokens[tok] > token_ttl:
            return jsonify({"error": "Token expired"}), 401
        return f(*args, **kwargs)
    wrapper.__name__ = f.__name__
    return wrapper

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

@app.route('/api/v1/auth/login', methods=['POST'])
def login():
    data = request.get_json(silent=True) or {}
    if data.get("username") == V["username"] and data.get("password") == V["password"]:
        tok = uuid.uuid4().hex
        tokens[tok] = time.time()
        return jsonify({"token": tok, "token_type": "Bearer"})
    return jsonify({"error": "Invalid credentials"}), 401

@app.route('/api/v1/devices', methods=['GET'])
def get_devices():
    try:
        limit = int(request.args.get('limit', 10))
        offset = int(request.args.get('offset', 0))
    except ValueError:
        return jsonify({"error": "Invalid pagination"}), 400
    if limit < 1 or limit > 100 or offset < 0:
        return jsonify({"error": "Invalid pagination"}), 400
    names = sorted(devices.keys())
    return jsonify({"items": [devices[n] for n in names[offset:offset+limit]],
                    "total": len(devices), "limit": limit, "offset": offset})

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
            del idem_keys[idem]

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Body must be JSON"}), 400
    name = data.get("name", "")
    role = data.get("role", "")
    ip = data.get("ip", "")
    model = data.get("model", "")

    if not re.match(r"^[a-z0-9-]{3,32}$", str(name)):
        return jsonify({"error": "Invalid name"}), 422
    if role not in ["core", "distribution", "access", "edge", "wireless"]:
        return jsonify({"error": "Invalid role"}), 422
    try:
        ipaddress.IPv4Address(ip)
    except Exception:
        return jsonify({"error": "Invalid IP"}), 422
    if name in devices:
        return jsonify({"error": "Name exists"}), 409

    dev = {"name": name, "role": role, "ip": ip}
    if model:
        dev["model"] = model
    devices[name] = dev

    if idem:
        idem_keys[idem] = (now, 201, dev)
    return jsonify(dev), 201

@app.route('/api/v1/devices/<name>', methods=['PATCH'])
@require_auth
def update_device(name):
    if name not in devices:
        return jsonify({"error": "Not found"}), 404
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Body must be JSON"}), 400
    if "role" in data and data["role"] not in ["core", "distribution", "access", "edge", "wireless"]:
        return jsonify({"error": "Invalid role"}), 422
    if "ip" in data:
        try:
            ipaddress.IPv4Address(data["ip"])
        except Exception:
            return jsonify({"error": "Invalid IP"}), 422
    for k in ("role", "ip", "model"):
        if k in data:
            devices[name][k] = data[k]
    return jsonify(devices[name])

@app.route('/api/v1/devices/<name>', methods=['DELETE'])
@require_auth
def delete_device(name):
    if name not in devices:
        return jsonify({"error": "Not found"}), 404
    del devices[name]
    return "", 204

@app.route('/api/v1/vlans', methods=['GET'])
def get_vlans():
    try:
        limit = int(request.args.get('limit', 10))
        offset = int(request.args.get('offset', 0))
    except ValueError:
        return jsonify({"error": "Invalid pagination"}), 400
    if limit < 1 or limit > 100 or offset < 0:
        return jsonify({"error": "Invalid pagination"}), 400
    ids = sorted(vlans.keys())
    return jsonify({"items": [vlans[i] for i in ids[offset:offset+limit]],
                    "total": len(vlans), "limit": limit, "offset": offset})

@app.route('/api/v1/vlans', methods=['POST'])
@require_auth
def create_vlan():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Body must be JSON"}), 400
    vid = data.get("id")
    name = data.get("name")
    if not isinstance(vid, int) or not name:
        return jsonify({"error": "Invalid payload"}), 422
    lo, hi = V["vlan_range"]
    if not (lo <= vid <= hi):
        return jsonify({"error": "ID out of range"}), 422
    if vid in vlans:
        return jsonify({"error": "ID exists"}), 409
    vlans[vid] = {"id": vid, "name": name}
    return jsonify(vlans[vid]), 201

@app.route('/api/v1/lab/reset', methods=['POST'])
@require_auth
def reset_lab():
    reset_data()
    return jsonify({"status": "reset complete"})

@app.route('/api/v1/lab/token-ttl', methods=['POST'])
@require_auth
def set_token_ttl():
    global token_ttl
    data = request.get_json(silent=True) or {}
    sec = data.get("seconds")
    if not isinstance(sec, int) or sec <= 0:
        return jsonify({"error": "Invalid seconds"}), 422
    token_ttl = sec
    return jsonify({"token_ttl": token_ttl})

@app.route('/api/v1/openapi.json')
def openapi():
    return jsonify({
        "openapi": "3.0.0",
        "info": {"title": "WIC2005 Midterm API", "version": "1.0.0"},
        "servers": [{"url": "/api/v1"}],
        "paths": {
            "/health": {"get": {"summary": "Health check", "responses": {"200": {"description": "ok"}}}},
            "/whoami": {"get": {"summary": "Identity", "responses": {"200": {"description": "ok"}}}},
            "/proof": {"get": {"summary": "Proof", "responses": {"200": {"description": "ok"}}}},
            "/auth/login": {"post": {"summary": "Login", "responses": {"200": {"description": "ok"}, "401": {"description": "unauthorized"}}}},
            "/devices": {"get": {"summary": "List devices"}, "post": {"summary": "Create device"}},
            "/devices/{name}": {"get": {"summary": "Get device"}, "patch": {"summary": "Update device"}, "delete": {"summary": "Delete device"}},
            "/vlans": {"get": {"summary": "List VLANs"}, "post": {"summary": "Create VLAN"}},
            "/lab/reset": {"post": {"summary": "Reset lab data"}},
            "/lab/token-ttl": {"post": {"summary": "Set token TTL"}},
        },
    })

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=int(os.environ.get("PORT", 5000)))
