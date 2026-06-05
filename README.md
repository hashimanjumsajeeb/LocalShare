import os, secrets, socket, qrcode, base64, bcrypt, pyotp, logging, sqlite3, platform, subprocess, re
from io import BytesIO
from flask import Flask, render_template_string, request, redirect, session, jsonify, url_for, abort, make_response
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_socketio import SocketIO, emit

# ---------- Setup ----------
app = Flask(__name__)
app.secret_key = secrets.token_hex(32)
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'

CORS(app, supports_credentials=True)
limiter = Limiter(app=app, key_func=get_remote_address, default_limits=["200 per day", "50 per hour"])
socketio = SocketIO(app, cors_allowed_origins="*")

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

DB = 'data.db'
UPLOAD_FOLDER = 'uploads'
BLOCKED_EXTENSIONS = {'.exe', '.bat', '.sh', '.app', '.cmd', '.ps1', '.msi', '.scr'}
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

# ---------- Database ----------
def init_db():
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)''')
    c.execute('''CREATE TABLE IF NOT EXISTS devices (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, ip TEXT UNIQUE, approved INTEGER DEFAULT 0)''')
    c.execute('''CREATE TABLE IF NOT EXISTS files (id INTEGER PRIMARY KEY AUTOINCREMENT, filename TEXT, size INTEGER, uploaded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)''')
    conn.commit()
    conn.close()
init_db()

# ---------- Helpers ----------
def safe_path_join(base, filename):
    full_path = os.path.normpath(os.path.join(base, filename))
    if not full_path.startswith(os.path.normpath(base)):
        raise ValueError("Invalid filename")
    return full_path

def get_local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(('8.8.8.8', 80))
        ip = s.getsockname()[0]
    except: ip = '127.0.0.1'
    finally: s.close()
    return ip

def get_setting(key, default=None):
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute('SELECT value FROM settings WHERE key=?', (key,))
    row = c.fetchone()
    conn.close()
    return row[0] if row else default

def set_setting(key, value):
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute('INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)', (key, str(value)))
    conn.commit()
    conn.close()

def require_auth(api=False):
    if not session.get('authenticated'):
        if api: return jsonify({'error': 'Unauthorized'}), 401
        return redirect(url_for('login_page'))
    ip = get_remote_address()
    if get_setting('device_filter_enabled', '0') == '1':
        if not is_device_approved(ip):
            if api: return jsonify({'error': 'Device not approved'}), 403
            abort(403)
    return None

def is_device_approved(ip):
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute('SELECT approved FROM devices WHERE ip=?', (ip,))
    row = c.fetchone()
    conn.close()
    return bool(row and row[0] == 1)

# ---------- Frontend Templates (embedded) ----------
setup_html = '''<!DOCTYPE html><html><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>Setup - LocalShare</title><style>{{ css }}</style></head><body><div class="container setup-container"><h2>🔧 Initial Setup</h2><form method="POST"><label>Master Password: <input type="password" name="password" required minlength="6"></label><br><label><input type="checkbox" name="totp"> Enable Two-Factor</label><br><button type="submit">Create</button></form></div></body></html>'''

login_html = '''<!DOCTYPE html><html><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>Login - LocalShare</title><style>{{ css }}</style></head><body><div class="container login-container"><h2>🔐 Login</h2>{% if error %}<p style="color:red;">{{ error }}</p>{% endif %}<form method="POST"><input type="text" name="token" placeholder="Access Token" value="{{ token }}" required><input type="password" name="password" placeholder="Master Password" required>{% if totp_enabled %}<input type="text" name="totp" placeholder="6-digit TOTP code" required>{% endif %}<button type="submit">Enter</button></form></div></body></html>'''

index_html = '''<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0, user-scalable=no"><title>LocalShare Control</title><link rel="manifest" href="/manifest.json"><style>{{ css }}</style></head><body class="light"><div class="container"><header><h1>🌐 LocalShare</h1><div class="header-right"><button id="darkToggle">🌙</button><a href="/logout" class="logout-btn">🚪</a></div></header><nav><button class="tab active" data-tab="files">📁 Files</button><button class="tab" data-tab="remote">🎵 Remote</button><button class="tab" data-tab="devices">📱 Devices</button><button class="tab" data-tab="camera">📸 Camera</button><button class="tab" data-tab="tools">🧰 Tools</button></nav><section id="tab-files" class="tab-content active"><div class="file-actions"><input type="file" id="fileInput" multiple webkitdirectory><button id="uploadBtn">⬆ Upload</button><input type="text" id="searchFiles" placeholder="🔍 Search files..."></div><progress id="uploadProgress" max="100" value="0" style="width:100%; display:none;"></progress><ul id="fileList" class="file-list"></ul><div id="previewModal" class="modal" style="display:none;"><span class="close">&times;</span><img id="previewImage" style="max-width:90%; max-height:80%; display:none;"><video id="previewVideo" controls style="max-width:90%; max-height:80%; display:none;"></video></div></section><section id="tab-remote" class="tab-content"><div class="volume-panel"><h2>🔊 Laptop Volume</h2><div class="volume-control"><button id="volDown">🔉</button><input type="range" id="volSlider" min="0" max="100" value="50"><button id="volUp">🔊</button><button id="volMute">🔇</button></div><div class="media-keys"><button id="mediaPrev">⏮</button><button id="mediaPlay">▶/⏸</button><button id="mediaNext">⏭</button></div><p class="note">Media keys optional</p></div></section><section id="tab-devices" class="tab-content"><h2>📱 Connected Devices</h2><table id="deviceTable"><thead><tr><th>Name</th><th>IP</th><th>Status</th><th>Action</th></tr></thead><tbody></tbody></table></section><section id="tab-camera" class="tab-content"><h2>📹 Live Camera</h2><video id="localVideo" autoplay muted playsinline></video><video id="remoteVideo" autoplay playsinline style="display:none;"></video><button id="startCamera">Start Camera</button><button id="stopCamera">Stop</button></section><section id="tab-tools" class="tab-content"><div class="clipboard-box"><h3>📋 Clipboard</h3><textarea id="clipboardText" rows="4" placeholder="Type text..."></textarea><button id="sendClipboard">Send</button><button id="getClipboard">Get</button></div><div class="battery-info"><h3>🔋 Your Battery</h3><span id="batteryLevel">--</span>% (<span id="batteryStatus">--</span>)</div></section></div><div id="toast" class="toast"></div><script src="https://cdn.socket.io/4.7.2/socket.io.min.js"></script><script>{{ js }}</script></body></html>'''

# ---------- CSS (embedded) ----------
css_content = """
:root { --bg: #f8fafc; --surface: #ffffff; --text: #1e293b; --primary: #6366f1; --primary-hover: #4f46e5; --border: #e2e8f0; --shadow: 0 4px 6px -1px rgba(0,0,0,0.1), 0 2px 4px -1px rgba(0,0,0,0.06); --radius: 12px; --transition: 0.3s ease; }
body.dark { --bg: #0f172a; --surface: #1e293b; --text: #f1f5f9; --border: #334155; --shadow: 0 4px 6px -1px rgba(0,0,0,0.3); }
* { margin:0; padding:0; box-sizing:border-box; }
body { font-family: 'Inter', system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); transition: background var(--transition), color var(--transition); min-height: 100vh; }
.container { max-width: 960px; margin: 0 auto; padding: 20px; }
header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 24px; }
header h1 { font-size: 2rem; font-weight: 700; }
.header-right { display: flex; gap: 12px; align-items: center; }
.logout-btn { text-decoration: none; color: var(--text); font-size: 1.5rem; }
nav { display: flex; gap: 8px; margin-bottom: 24px; flex-wrap: wrap; }
.tab { background: var(--surface); border: 1px solid var(--border); color: var(--text); padding: 10px 20px; border-radius: 50px; cursor: pointer; font-weight: 500; transition: all var(--transition); box-shadow: var(--shadow); }
.tab.active { background: var(--primary); color: white; border-color: var(--primary); }
.tab:hover:not(.active) { background: var(--border); }
.tab-content { display: none; animation: fadeIn 0.3s ease; }
.tab-content.active { display: block; }
@keyframes fadeIn { from{opacity:0; transform:translateY(10px);} to{opacity:1; transform:translateY(0);} }
section { background: var(--surface); border-radius: var(--radius); padding: 24px; box-shadow: var(--shadow); }
.file-actions { display: flex; gap: 12px; margin-bottom: 16px; flex-wrap: wrap; }
.file-actions input[type="text"] { flex:1; min-width:200px; }
button, input[type="file"]::file-selector-button { background: var(--primary); color: white; border: none; padding: 8px 16px; border-radius: 8px; cursor: pointer; transition: background var(--transition); }
button:hover { background: var(--primary-hover); }
input[type="text"], textarea { background: var(--bg); border: 1px solid var(--border); color: var(--text); padding: 10px; border-radius: 8px; width: 100%; }
.file-list { list-style: none; margin-top: 12px; }
.file-list li { display: flex; justify-content: space-between; align-items: center; padding: 12px; background: var(--bg); margin-bottom: 8px; border-radius: 8px; }
.file-list li button { margin-left: 8px; }
.modal { position: fixed; top:0; left:0; width:100%; height:100%; background: rgba(0,0,0,0.8); display:flex; align-items:center; justify-content:center; z-index:1000; }
.modal .close { position:absolute; top:20px; right:30px; color:white; font-size:30px; cursor:pointer; }
.volume-panel { text-align: center; }
.volume-control { display: flex; align-items: center; justify-content: center; gap: 16px; margin: 20px 0; }
.volume-control input[type="range"] { width: 200px; }
.media-keys { margin-top: 20px; display: flex; gap: 12px; justify-content: center; }
.note { font-size: 0.8rem; opacity: 0.7; margin-top: 10px; }
table { width: 100%; border-collapse: collapse; margin-top: 12px; }
th, td { padding: 12px; border-bottom: 1px solid var(--border); text-align: left; }
th { background: var(--primary); color: white; }
video { width: 100%; max-width: 400px; border-radius: 12px; margin-top: 12px; background: #000; }
.clipboard-box { margin-bottom: 24px; }
.battery-info { font-size: 1.2rem; }
.toast { position: fixed; bottom: 30px; right: 30px; background: var(--primary); color: white; padding: 12px 24px; border-radius: 50px; opacity:0; transform: translateY(20px); transition: all 0.3s ease; pointer-events: none; z-index: 9999; }
.toast.show { opacity:1; transform: translateY(0); }
#darkToggle { background: transparent; border: none; font-size: 1.5rem; cursor: pointer; }
.setup-container, .login-container { max-width: 400px; margin: 80px auto; background: var(--surface); padding: 30px; border-radius: var(--radius); box-shadow: var(--shadow); }
"""

# ---------- JavaScript (embedded) ----------
js_content = """
// Auth check
fetch('/api/auth_check').then(r => r.json()).then(d => { if (!d.authenticated) window.location = '/login'; });

// Dark mode
const darkToggle = document.getElementById('darkToggle');
darkToggle.addEventListener('click', () => {
  document.body.classList.toggle('dark');
  darkToggle.textContent = document.body.classList.contains('dark') ? '☀️' : '🌙';
  localStorage.setItem('theme', document.body.classList.contains('dark') ? 'dark' : 'light');
});
if (localStorage.getItem('theme') === 'dark') { document.body.classList.add('dark'); darkToggle.textContent = '☀️'; }

// Tabs
document.querySelectorAll('.tab').forEach(tab => {
  tab.addEventListener('click', () => {
    document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
    document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
    tab.classList.add('active');
    document.getElementById('tab-' + tab.dataset.tab).classList.add('active');
    if (tab.dataset.tab === 'files') loadFiles();
    if (tab.dataset.tab === 'remote') loadVolume();
    if (tab.dataset.tab === 'devices') loadDevices();
    if (tab.dataset.tab === 'tools') updateBattery();
  });
});

// Toast
const toast = document.getElementById('toast');
function showToast(msg) { toast.textContent = msg; toast.classList.add('show'); setTimeout(() => toast.classList.remove('show'), 2500); }

// Files
const fileInput = document.getElementById('fileInput');
const uploadBtn = document.getElementById('uploadBtn');
const uploadProgress = document.getElementById('uploadProgress');
const fileList = document.getElementById('fileList');
const searchFiles = document.getElementById('searchFiles');

async function loadFiles() {
  const res = await fetch('/api/files'); const files = await res.json();
  renderFileList(files);
}
function renderFileList(files) {
  const query = searchFiles.value.toLowerCase();
  const filtered = files.filter(f => f.name.toLowerCase().includes(query));
  fileList.innerHTML = filtered.map(f => `
    <li><span>📄 ${f.name} <small>(${(f.size/1024).toFixed(1)} KB)</small></span>
    <div>
      <button onclick="previewFile('${f.name}')">👁</button>
      <button onclick="downloadFile('${f.name}')">⬇</button>
      <button onclick="deleteFile('${f.name}')">🗑</button>
      <button onclick="renameFile('${f.name}')">✏</button>
    </div></li>
  `).join('');
}
searchFiles.addEventListener('input', () => loadFiles());

uploadBtn.addEventListener('click', () => {
  const files = fileInput.files;
  if (!files.length) return showToast('Select files first');
  const formData = new FormData(); for (let f of files) formData.append('file', f);
  uploadProgress.style.display = 'block'; uploadProgress.value = 0;
  const xhr = new XMLHttpRequest();
  xhr.open('POST', '/api/upload');
  xhr.upload.onprogress = e => { if (e.lengthComputable) uploadProgress.value = (e.loaded/e.total)*100; };
  xhr.onload = () => { if (xhr.status === 200) { showToast('Upload successful'); loadFiles(); } else showToast('Upload failed'); uploadProgress.style.display = 'none'; };
  xhr.send(formData);
});

function downloadFile(name) { window.open('/api/download/' + name); }
async function deleteFile(name) { if (confirm('Delete?')) { await fetch('/api/file/delete', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({name})}); loadFiles(); } }
async function renameFile(oldName) { const newName = prompt('New name:', oldName); if (newName && newName !== oldName) { await fetch('/api/file/rename', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({old: oldName, new: newName})}); loadFiles(); } }
function previewFile(name) {
  const ext = name.split('.').pop().toLowerCase();
  const modal = document.getElementById('previewModal');
  const img = document.getElementById('previewImage');
  const vid = document.getElementById('previewVideo');
  img.style.display = 'none'; vid.style.display = 'none';
  if (['jpg','jpeg','png','gif','webp','svg'].includes(ext)) { img.src = '/api/download/' + name; img.style.display = 'block'; }
  else if (['mp4','webm','ogg'].includes(ext)) { vid.src = '/api/download/' + name; vid.style.display = 'block'; }
  else { showToast('Preview not supported'); return; }
  modal.style.display = 'flex';
  modal.querySelector('.close').onclick = () => { modal.style.display = 'none'; vid.pause(); };
}

// Volume
const volSlider = document.getElementById('volSlider');
const volDown = document.getElementById('volDown');
const volUp = document.getElementById('volUp');
const volMute = document.getElementById('volMute');
async function loadVolume() { const res = await fetch('/api/volume'); const data = await res.json(); if (data.volume !== undefined) volSlider.value = data.volume; }
volSlider.addEventListener('input', async () => { await fetch('/api/volume', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({action:'set', level: volSlider.value})}); });
volUp.onclick = () => fetch('/api/volume', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({action:'up'})}).then(() => loadVolume());
volDown.onclick = () => fetch('/api/volume', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({action:'down'})}).then(() => loadVolume());
volMute.onclick = () => fetch('/api/volume', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({action:'mute'})}).then(() => loadVolume());
document.getElementById('mediaPrev').onclick = () => fetch('/api/media', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({action:'prevtrack'})});
document.getElementById('mediaPlay').onclick = () => fetch('/api/media', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({action:'playpause'})});
document.getElementById('mediaNext').onclick = () => fetch('/api/media', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({action:'nexttrack'})});

// Devices
async function loadDevices() {
  const res = await fetch('/api/devices'); const devices = await res.json();
  document.querySelector('#deviceTable tbody').innerHTML = devices.map(d => `<tr><td>${d.name}</td><td>${d.ip}</td><td>${d.approved ? '✅ Allowed' : '❌ Blocked'}</td><td><button onclick="toggleDevice(${d.id}, ${!d.approved})">${d.approved ? 'Block' : 'Allow'}</button></td></tr>`).join('');
}
async function toggleDevice(id, approved) { await fetch('/api/device/toggle', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({id, approved})}); loadDevices(); }

// Camera
let localStream, pc;
document.getElementById('startCamera').addEventListener('click', async () => {
  try {
    localStream = await navigator.mediaDevices.getUserMedia({video: true, audio: false});
    document.getElementById('localVideo').srcObject = localStream;
    const socket = io();
    pc = new RTCPeerConnection();
    localStream.getTracks().forEach(track => pc.addTrack(track, localStream));
    pc.ontrack = event => { document.getElementById('remoteVideo').srcObject = event.streams[0]; document.getElementById('remoteVideo').style.display = 'block'; };
    pc.onicecandidate = e => { if (e.candidate) socket.emit('signal', {candidate: e.candidate}); };
    socket.on('signal', async data => {
      if (data.offer) { await pc.setRemoteDescription(new RTCSessionDescription(data.offer)); const answer = await pc.createAnswer(); await pc.setLocalDescription(answer); socket.emit('signal', {answer}); }
      else if (data.answer) { await pc.setRemoteDescription(new RTCSessionDescription(data.answer)); }
      else if (data.candidate) { await pc.addIceCandidate(new RTCIceCandidate(data.candidate)); }
    });
    const offer = await pc.createOffer(); await pc.setLocalDescription(offer); socket.emit('signal', {offer});
  } catch (err) { showToast('Camera error: ' + err.message); }
});
document.getElementById('stopCamera').addEventListener('click', () => { if (localStream) localStream.getTracks().forEach(t => t.stop()); if (pc) pc.close(); document.getElementById('localVideo').srcObject = null; document.getElementById('remoteVideo').srcObject = null; document.getElementById('remoteVideo').style.display = 'none'; });

// Clipboard
document.getElementById('sendClipboard').addEventListener('click', async () => { await fetch('/api/clipboard', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({text: document.getElementById('clipboardText').value})}); showToast('Sent'); });
document.getElementById('getClipboard').addEventListener('click', async () => { const res = await fetch('/api/clipboard'); const data = await res.json(); document.getElementById('clipboardText').value = data.text || ''; });

// Battery
function updateBattery() {
  if ('getBattery' in navigator) { navigator.getBattery().then(b => { document.getElementById('batteryLevel').textContent = Math.round(b.level*100); document.getElementById('batteryStatus').textContent = b.charging ? 'Charging' : 'Discharging'; }); }
  else { document.getElementById('batteryLevel').textContent = 'N/A'; }
}
"""

# ---------- Routes ----------
@app.route('/')
def index():
    auth = require_auth()
    if auth: return auth
    return render_template_string(index_html, css=css_content, js=js_content)

@app.route('/setup', methods=['GET', 'POST'])
def setup_page():
    if get_setting('password_hash'):
        return redirect(url_for('login_page'))
    if request.method == 'POST':
        password = request.form.get('password', '').strip()
        totp_enabled = request.form.get('totp') == 'on'
        if not password or len(password) < 6:
            abort(400, description="Password must be at least 6 characters")
        hashed = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode()
        set_setting('password_hash', hashed)
        if totp_enabled:
            set_setting('totp_secret', pyotp.random_base32())
        else:
            set_setting('totp_secret', '')
        token = secrets.token_urlsafe(16)
        set_setting('access_token', token)
        set_setting('session_hours', '72')
        set_setting('device_filter_enabled', '0')
        return redirect(url_for('login_page', token=token))
    return render_template_string(setup_html, css=css_content)

@app.route('/login', methods=['GET', 'POST'])
@limiter.limit("5 per minute")
def login_page():
    if not get_setting('password_hash'):
        return redirect(url_for('setup_page'))
    error = None
    if request.method == 'POST':
        token = request.form.get('token', '').strip()
        password = request.form.get('password', '').strip()
        totp_code = request.form.get('totp', '').strip()
        stored_token = get_setting('access_token')
        stored_hash = get_setting('password_hash')
        totp_secret = get_setting('totp_secret')
        if not token or token != stored_token:
            error = 'Invalid token'
        elif not bcrypt.checkpw(password.encode('utf-8'), stored_hash.encode('utf-8')):
            error = 'Invalid password'
        elif totp_secret:
            totp = pyotp.TOTP(totp_secret)
            if not totp_code or not totp.verify(totp_code):
                error = 'Invalid 2FA code'
        if not error:
            session['authenticated'] = True
            session.permanent = True
            app.permanent_session_lifetime = int(get_setting('session_hours', '72')) * 3600
            ip = get_remote_address()
            conn = sqlite3.connect(DB)
            c = conn.cursor()
            c.execute('INSERT OR IGNORE INTO devices (ip, name, approved) VALUES (?, ?, 0)', (ip, ip))
            conn.commit()
            conn.close()
            return redirect(url_for('index'))
    auto_token = request.args.get('token', '')
    return render_template_string(login_html, error=error, token=auto_token, totp_enabled=bool(get_setting('totp_secret')), css=css_content)

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login_page'))

@app.route('/api/auth_check')
def auth_check():
    return jsonify({'authenticated': session.get('authenticated', False)})

# Manifest
@app.route('/manifest.json')
def manifest():
    return jsonify({"name":"LocalShare","short_name":"LocalShare","start_url":"/","display":"standalone","background_color":"#ffffff","theme_color":"#6366f1","icons":[{"src":"","sizes":"192x192","type":"image/png"}]})

# Volume APIs
@app.route('/api/volume', methods=['GET', 'POST'])
def volume():
    auth = require_auth(api=True)
    if auth: return auth
    try:
        if request.method == 'GET':
            return jsonify({'volume': get_system_volume()})
        data = request.get_json(silent=True) or {}
        action = data.get('action', '')
        cur = get_system_volume() or 50
        if action == 'up': set_system_volume(min(100, cur + 10))
        elif action == 'down': set_system_volume(max(0, cur - 10))
        elif action == 'mute': set_system_volume(0)
        elif action == 'set': set_system_volume(max(0, min(100, int(data.get('level', cur)))))
        else: return jsonify({'error': 'Invalid action'}), 400
        return jsonify({'volume': get_system_volume()})
    except Exception as e:
        logger.error(f"Volume error: {e}")
        return jsonify({'error': 'Internal error'}), 500

def get_system_volume():
    os_type = platform.system()
    try:
        if os_type == 'Windows':
            from ctypes import cast, POINTER
            from comtypes import CLSCTX_ALL
            from pycaw.pycaw import AudioUtilities, IAudioEndpointVolume
            devices = AudioUtilities.GetSpeakers()
            iface = devices.Activate(IAudioEndpointVolume._iid_, CLSCTX_ALL, None)
            vol = cast(iface, POINTER(IAudioEndpointVolume))
            return int(vol.GetMasterVolumeLevelScalar() * 100)
        elif os_type == 'Linux':
            res = subprocess.run(['pactl', 'get-sink-volume', '@DEFAULT_SINK@'], capture_output=True, text=True, timeout=5)
            m = re.search(r'(\d+)%', res.stdout)
            return int(m.group(1)) if m else None
        elif os_type == 'Darwin':
            res = subprocess.run(['osascript', '-e', 'output volume of (get volume settings)'], capture_output=True, text=True, timeout=5)
            return int(res.stdout.strip())
    except Exception as e: logger.warning(f"Volume get failed: {e}")
    return None

def set_system_volume(level):
    os_type = platform.system()
    try:
        if os_type == 'Windows':
            from ctypes import cast, POINTER
            from comtypes import CLSCTX_ALL
            from pycaw.pycaw import AudioUtilities, IAudioEndpointVolume
            devices = AudioUtilities.GetSpeakers()
            iface = devices.Activate(IAudioEndpointVolume._iid_, CLSCTX_ALL, None)
            vol = cast(iface, POINTER(IAudioEndpointVolume))
            vol.SetMasterVolumeLevelScalar(level / 100.0, None)
        elif os_type == 'Linux':
            subprocess.run(['pactl', 'set-sink-volume', '@DEFAULT_SINK@', f'{level}%'], timeout=5)
        elif os_type == 'Darwin':
            subprocess.run(['osascript', '-e', f'set volume output volume {int(level)}'], timeout=5)
    except Exception as e: logger.error(f"Volume set failed: {e}")

# File APIs
@app.route('/api/files')
def list_files():
    auth = require_auth(api=True)
    if auth: return auth
    files = []
    for f in os.listdir(UPLOAD_FOLDER):
        path = os.path.join(UPLOAD_FOLDER, f)
        if os.path.isfile(path): files.append({'name': f, 'size': os.path.getsize(path)})
    return jsonify(files)

@app.route('/api/upload', methods=['POST'])
@limiter.limit("10 per minute")
def upload():
    auth = require_auth(api=True)
    if auth: return auth
    if 'file' not in request.files: return jsonify({'error': 'No file'}), 400
    file = request.files['file']
    if not file or file.filename == '': return jsonify({'error': 'Empty'}), 400
    filename = file.filename.strip()
    ext = os.path.splitext(filename)[1].lower()
    if ext in BLOCKED_EXTENSIONS: return jsonify({'error': 'File type blocked'}), 400
    file.seek(0, os.SEEK_END); size = file.tell(); file.seek(0)
    if size > 100*1024*1024: return jsonify({'error': 'Too large'}), 413
    try:
        safe_name = os.path.basename(filename)
        dest = safe_path_join(UPLOAD_FOLDER, safe_name)
        file.save(dest)
        conn = sqlite3.connect(DB); c = conn.cursor()
        c.execute('INSERT INTO files (filename, size) VALUES (?, ?)', (safe_name, size))
        conn.commit(); conn.close()
        return jsonify({'success': True})
    except ValueError as e: return jsonify({'error': str(e)}), 400
    except Exception as e: logger.error(f"Upload error: {e}"); return jsonify({'error': 'Internal error'}), 500

@app.route('/api/download/<filename>')
def download(filename):
    auth = require_auth(api=True)
    if auth: return auth
    try:
        safe_path = safe_path_join(UPLOAD_FOLDER, filename)
        if not os.path.isfile(safe_path): abort(404)
        return send_from_directory(UPLOAD_FOLDER, filename, as_attachment=True)
    except ValueError: abort(400)

@app.route('/api/file/delete', methods=['POST'])
def delete_file():
    auth = require_auth(api=True)
    if auth: return auth
    data = request.get_json(silent=True) or {}
    fname = data.get('name', '').strip()
    if not fname: return jsonify({'error': 'Name required'}), 400
    try:
        path = safe_path_join(UPLOAD_FOLDER, fname)
        if os.path.exists(path):
            os.remove(path)
            conn = sqlite3.connect(DB); c = conn.cursor()
            c.execute('DELETE FROM files WHERE filename=?', (fname,))
            conn.commit(); conn.close()
            return jsonify({'success': True})
        return jsonify({'error': 'Not found'}), 404
    except ValueError as e: return jsonify({'error': str(e)}), 400
    except Exception as e: logger.error(f"Delete error: {e}"); return jsonify({'error': 'Internal error'}), 500

@app.route('/api/file/rename', methods=['POST'])
def rename_file():
    auth = require_auth(api=True)
    if auth: return auth
    data = request.get_json(silent=True) or {}
    old = data.get('old', '').strip(); new = data.get('new', '').strip()
    if not old or not new: return jsonify({'error': 'Names required'}), 400
    try:
        old_path = safe_path_join(UPLOAD_FOLDER, old)
        new_path = safe_path_join(UPLOAD_FOLDER, new)
        if not os.path.isfile(old_path): return jsonify({'error': 'Source not found'}), 404
        if os.path.exists(new_path): return jsonify({'error': 'Already exists'}), 409
        os.rename(old_path, new_path)
        conn = sqlite3.connect(DB); c = conn.cursor()
        c.execute('UPDATE files SET filename=? WHERE filename=?', (new, old))
        conn.commit(); conn.close()
        return jsonify({'success': True})
    except ValueError as e: return jsonify({'error': str(e)}), 400
    except Exception as e: logger.error(f"Rename error: {e}"); return jsonify({'error': 'Internal error'}), 500

# Device APIs
@app.route('/api/devices')
def devices():
    auth = require_auth(api=True)
    if auth: return auth
    conn = sqlite3.connect(DB); c = conn.cursor()
    c.execute('SELECT id, name, ip, approved FROM devices'); rows = c.fetchall()
    conn.close()
    return jsonify([{'id':r[0],'name':r[1],'ip':r[2],'approved':bool(r[3])} for r in rows])

@app.route('/api/device/toggle', methods=['POST'])
def toggle_device():
    auth = require_auth(api=True)
    if auth: return auth
    data = request.get_json(silent=True) or {}
    dev_id = data.get('id'); approved = 1 if data.get('approved') else 0
    if dev_id is None: return jsonify({'error':'ID required'}), 400
    conn = sqlite3.connect(DB); c = conn.cursor()
    c.execute('UPDATE devices SET approved=? WHERE id=?', (approved, dev_id))
    conn.commit(); conn.close()
    return jsonify({'success': True})

# Clipboard (persistent)
@app.route('/api/clipboard', methods=['GET', 'POST'])
def clipboard():
    auth = require_auth(api=True)
    if auth: return auth
    if request.method == 'POST':
        text = request.get_json(silent=True).get('text', '')[:10000]
        set_setting('clipboard_text', text)
        return jsonify({'success': True})
    return jsonify({'text': get_setting('clipboard_text', '')})

# WebRTC signaling
@socketio.on('signal')
def handle_signal(data):
    emit('signal', data, broadcast=True, include_self=False)

if __name__ == '__main__':
    logger.info("Starting LocalShare Server...")
    logger.info(f"Access: http://{get_local_ip()}:5000")
    socketio.run(app, host='0.0.0.0', port=5000, debug=False)
