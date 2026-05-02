from flask import Flask, request, redirect, session, render_template, url_for, send_file
from flask_bcrypt import Bcrypt
from flask_mail import Mail, Message as MailMessage
from werkzeug.utils import secure_filename
import re
import random
import hashlib
import hmac
import os
import io
from datetime import datetime
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend

from models import db, User, AuditLog, SecureDocument, DocumentShare, Message

app = Flask(__name__)
app.config.from_pyfile('config.py')
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///database.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['UPLOAD_FOLDER'] = 'uploads'
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

db.init_app(app)
bcrypt = Bcrypt(app)
mail = Mail(app)

with app.app_context():
    db.create_all()

# -------------------- Yordamchi funksiyalar --------------------
def add_log(action, username):
    log = AuditLog(action=action, username=username, timestamp=str(datetime.now()))
    db.session.add(log)
    db.session.commit()

def check_password(pwd):
    errors = []
    if len(pwd) < 8: errors.append("Kamida 8 belgi")
    if not re.search("[A-Z]", pwd): errors.append("Katta harf kerak")
    if not re.search("[a-z]", pwd): errors.append("Kichik harf kerak")
    if not re.search("[0-9]", pwd): errors.append("Raqam kerak")
    if not re.search("[!@#$%^&*]", pwd): errors.append("Maxsus belgi kerak")
    return errors

def send_email(to, subject, body):
    if not app.config['MAIL_USERNAME'] or app.config['MAIL_USERNAME'] == 'your_email@gmail.com':
        print("Email sozlamalari to‘liq emas, xabar yuborilmadi.")
        return False
    try:
        msg = MailMessage(subject, recipients=[to], body=body)
        mail.send(msg)
        return True
    except Exception as e:
        print(f"Email xatosi: {e}")
        return False

# -------------------- SHAMIR 2-of-3 --------------------
PRIME = 208351617316091241234326746312124448251235562226470491514186331217050270460481

def make_shares(secret):
    a = random.randint(1, 10000)
    shares = []
    for x in range(1, 4):
        y = (secret + a * x) % PRIME
        shares.append((x, y))
    return shares, a

def recover_secret(shares):
    if len(shares) < 2:
        return None
    (x1, y1), (x2, y2) = shares[0], shares[1]
    inv = pow(x1 - x2, -1, PRIME)
    secret = (y1 * (-x2) * inv + y2 * x1 * inv) % PRIME
    return secret

# -------------------- RSA --------------------
private_key, public_key = None, None
def init_rsa():
    global private_key, public_key
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())
    public_key = private_key.public_key()
init_rsa()

def sign_message(msg):
    return private_key.sign(msg.encode(), padding.PKCS1v15(), hashes.SHA256()).hex()

def verify_signature(msg, sig_hex):
    try:
        public_key.verify(bytes.fromhex(sig_hex), msg.encode(), padding.PKCS1v15(), hashes.SHA256())
        return True
    except:
        return False

# -------------------- AES --------------------
def aes_encrypt(data, key):
    return Fernet(key).encrypt(data)

def aes_decrypt(data, key):
    return Fernet(key).decrypt(data)

# -------------------- AUTH ROUTES --------------------
@app.route('/')
def home():
    if 'user_id' in session:
        return redirect('/dashboard')
    return render_template('index.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if 'user_id' in session:
        return redirect('/dashboard')
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        if User.query.filter_by(username=username).first():
            return render_template('register.html', error="Username band!")
        errs = check_password(password)
        if errs:
            return render_template('register.html', error="<br>".join(errs))
        hashed = bcrypt.generate_password_hash(password).decode('utf-8')
        role = "admin" if username == "admin" else "user"
        user = User(username=username, password=hashed, role=role)
        db.session.add(user)
        db.session.commit()
        add_log("Ro'yxatdan o'tish", username)
        return redirect('/login')
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if 'user_id' in session:
        return redirect('/dashboard')
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        user = User.query.filter_by(username=username).first()
        if user and bcrypt.check_password_hash(user.password, password):
            session['user_id'] = user.id
            session['username'] = user.username
            session['role'] = user.role
            add_log("Tizimga kirish", username)
            return redirect('/dashboard')
        return render_template('login.html', error="Login yoki parol noto'g'ri")
    return render_template('login.html')

@app.route('/logout')
def logout():
    if 'username' in session:
        add_log("Tizimdan chiqish", session['username'])
    session.clear()
    return redirect('/')

@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        return redirect('/login')
    return render_template('dashboard.html', role=session['role'], username=session['username'])

# -------------------- SHAMIR HUJJAT YUKLASH --------------------
@app.route('/upload', methods=['GET', 'POST'])
def upload():
    if 'user_id' not in session:
        return redirect('/login')
    if request.method == 'POST':
        file = request.files.get('file')
        if not file or file.filename == '':
            return render_template('upload.html', error="Fayl tanlang!")
        secret_str = request.form.get('secret')
        if not secret_str or not secret_str.isdigit():
            return render_template('upload.html', error="Sir faqat son bo'lishi kerak!")
        secret = int(secret_str)
        emails = [request.form.get('email1', '').strip(), request.form.get('email2', '').strip(), request.form.get('email3', '').strip()]
        if not all(emails):
            return render_template('upload.html', error="3 ta email manzilini kiriting!")
        
        aes_key = Fernet.generate_key()
        file_data = file.read()
        encrypted = aes_encrypt(file_data, aes_key)
        filename = secure_filename(file.filename)
        shares, a = make_shares(secret)
        secret_hash = hashlib.sha256(str(secret).encode()).hexdigest()
        
        doc = SecureDocument(owner=session['username'], filename=filename, encrypted_data=encrypted, secret_hash=secret_hash)
        db.session.add(doc)
        db.session.commit()
        
        for i, (x, y) in enumerate(shares):
            share_val = f"{x},{y}"
            email = emails[i]
            share = DocumentShare(doc_id=doc.id, email=email, share_value=share_val, confirmed=False)
            db.session.add(share)
            db.session.commit()
            body = f"Hujjat: {filename}\nUlush: (x={x}, y={y})\nTasdiqlash linki: {url_for('confirm_share', share_id=share.id, _external=True)}"
            send_email(email, f"Shamir ulushi {i+1} – hujjat {filename}", body)
        
        add_log(f"Hujjat yuklandi: {filename}, sir kiritildi", session['username'])
        return render_template('upload_result.html', filename=filename, doc_id=doc.id)
    return render_template('upload.html')

@app.route('/confirm_share/<int:share_id>')
def confirm_share(share_id):
    share = DocumentShare.query.get_or_404(share_id)
    if share.confirmed:
        return "Bu ulush allaqachon tasdiqlangan."
    share.confirmed = True
    db.session.commit()
    add_log(f"Ulush tasdiqlandi: {share.email}", "system")
    return "Ulush muvaffaqiyatli tasdiqlandi! Endi hujjat egasi tasdiqlangan ulushlar bilan hujjatni ochishi mumkin."

@app.route('/my_documents')
def my_documents():
    if 'user_id' not in session:
        return redirect('/login')
    docs = SecureDocument.query.filter_by(owner=session['username']).all()
    return render_template('my_documents.html', docs=docs)

@app.route('/open/<int:doc_id>', methods=['GET', 'POST'])
def open_document(doc_id):
    if 'user_id' not in session:
        return redirect('/login')
    doc = SecureDocument.query.get_or_404(doc_id)
    if doc.owner != session['username']:
        return "Ruxsat yo'q"
    if request.method == 'POST':
        try:
            x1 = int(request.form['x1']); y1 = int(request.form['y1'])
            x2 = int(request.form['x2']); y2 = int(request.form['y2'])
            shares = [(x1, y1), (x2, y2)]
            recovered = recover_secret(shares)
            if recovered is None or hashlib.sha256(str(recovered).encode()).hexdigest() != doc.secret_hash:
                return render_template('open_document.html', doc=doc, error="Sir tiklanmadi! Ulushlar noto'g'ri.")
            add_log(f"Hujjat ochildi (sir tiklandi): {doc.filename}", session['username'])
            return send_file(io.BytesIO(doc.encrypted_data), download_name=doc.filename, as_attachment=True)
        except Exception as e:
            return render_template('open_document.html', doc=doc, error=f"Xatolik: {e}")
    return render_template('open_document.html', doc=doc)

# -------------------- XABAR ALMASHISH --------------------
@app.route('/send_hmac_message', methods=['GET', 'POST'])
def send_hmac_message():
    if 'user_id' not in session:
        return redirect('/login')
    if request.method == 'POST':
        to_user = request.form['to_user']
        content = request.form['content']
        secret_key = b'common_hmac_secret_key'
        hmac_val = hmac.new(secret_key, content.encode(), hashlib.sha256).hexdigest()
        msg = Message(from_user=session['username'], to_user=to_user, content=content, hmac_value=hmac_val)
        db.session.add(msg)
        db.session.commit()
        add_log(f"HMAC xabar yuborildi: {to_user}", session['username'])
        return render_template('message_sent.html', to=to_user, method="HMAC")
    return render_template('send_hmac_message.html')

@app.route('/send_rsa_message', methods=['GET', 'POST'])
def send_rsa_message():
    if 'user_id' not in session:
        return redirect('/login')
    if request.method == 'POST':
        to_user = request.form['to_user']
        content = request.form['content']
        signature = sign_message(content)
        msg = Message(from_user=session['username'], to_user=to_user, content=content, rsa_signature=signature)
        db.session.add(msg)
        db.session.commit()
        add_log(f"RSA imzoli xabar yuborildi: {to_user}", session['username'])
        return render_template('message_sent.html', to=to_user, method="RSA")
    return render_template('send_rsa_message.html')

@app.route('/view_messages')
def view_messages():
    if 'user_id' not in session:
        return redirect('/login')
    msgs = Message.query.filter_by(to_user=session['username']).all()
    results = []
    for msg in msgs:
        if msg.hmac_value:
            expected = hmac.new(b'common_hmac_secret_key', msg.content.encode(), hashlib.sha256).hexdigest()
            valid = (expected == msg.hmac_value)
            results.append(('HMAC', msg.from_user, msg.content, valid, msg.created_at))
        elif msg.rsa_signature:
            valid = verify_signature(msg.content, msg.rsa_signature)
            results.append(('RSA', msg.from_user, msg.content, valid, msg.created_at))
    return render_template('view_messages.html', messages=results)

# -------------------- DEMO --------------------
@app.route('/demo/hmac', methods=['GET', 'POST'])
def demo_hmac():
    result = None
    if request.method == 'POST':
        msg = request.form['message']
        key = request.form.get('key', 'secret').encode()
        h = hmac.new(key, msg.encode(), hashlib.sha256).hexdigest()
        result = h
    return render_template('demo_hmac.html', result=result)

@app.route('/demo/rsa', methods=['GET', 'POST'])
def demo_rsa():
    sig = None; valid = None
    if request.method == 'POST':
        if 'sign' in request.form:
            msg = request.form['message']
            sig = sign_message(msg)
        elif 'verify' in request.form:
            msg = request.form['message']
            sig = request.form['signature']
            valid = verify_signature(msg, sig)
    return render_template('demo_rsa.html', sig=sig, valid=valid)

@app.route('/demo/aes', methods=['GET', 'POST'])
def demo_aes():
    encrypted = None; decrypted = None
    if request.method == 'POST':
        key_str = request.form.get('key', '')
        text = request.form['text'].encode()
        if 'encrypt' in request.form:
            try:
                key = key_str.encode()
                if len(key_str) < 10: raise ValueError()
                encrypted = aes_encrypt(text, key).hex()
            except:
                key = Fernet.generate_key()
                encrypted = aes_encrypt(text, key).hex()
        elif 'decrypt' in request.form:
            try:
                key = key_str.encode()
                decrypted = aes_decrypt(bytes.fromhex(text), key).decode()
            except:
                decrypted = "Deshifrlash xatosi"
    return render_template('demo_aes.html', encrypted=encrypted, decrypted=decrypted)

# -------------------- ADMIN --------------------
@app.route('/admin/users')
def admin_users():
    if 'user_id' not in session or session.get('role') != 'admin':
        return "Faqat admin"
    users = User.query.all()
    return render_template('admin_users.html', users=users)

@app.route('/admin/change_role/<int:user_id>')
def change_role(user_id):
    if 'user_id' not in session or session.get('role') != 'admin':
        return "Faqat admin"
    user = User.query.get(user_id)
    if user and user.username != "admin":
        user.role = "admin" if user.role == "user" else "user"
        db.session.commit()
        add_log(f"Rol o'zgartirildi: {user.username} -> {user.role}", session['username'])
    return redirect('/admin/users')

@app.route('/admin/delete_user/<int:user_id>')
def delete_user(user_id):
    if 'user_id' not in session or session.get('role') != 'admin':
        return "Faqat admin"
    user = User.query.get(user_id)
    if user and user.username != "admin":
        db.session.delete(user)
        db.session.commit()
        add_log(f"Foydalanuvchi o'chirildi: {user.username}", session['username'])
    return redirect('/admin/users')

@app.route('/admin/audit')
def admin_audit():
    if 'user_id' not in session or session.get('role') != 'admin':
        return "Faqat admin"
    logs = AuditLog.query.all()
    return render_template('audit.html', logs=logs)

@app.route('/demo/crypto', methods=['GET', 'POST'])
def demo_crypto():
    hmac_val = None
    rsa_sig = None
    result = None
    original_msg = ""
    if request.method == 'POST':
        action = request.form.get('action')
        if action == 'generate':
            original_msg = request.form.get('message', '')
            if original_msg:
                # HMAC yaratish
                hmac_secret = b'common_hmac_secret_key'
                hmac_val = hmac.new(hmac_secret, original_msg.encode(), hashlib.sha256).hexdigest()
                # RSA imzo yaratish
                rsa_sig = sign_message(original_msg)
                result = "✅ HMAC va RSA imzo muvaffaqiyatli yaratildi!"
            else:
                result = "❌ Iltimos, xabar matnini kiriting!"
        elif action == 'verify':
            original_msg = request.form.get('original_msg', '')
            modified_msg = request.form.get('modified_msg', '')
            stored_hmac = request.form.get('stored_hmac', '')
            stored_rsa = request.form.get('stored_rsa', '')
            msg_to_check = modified_msg if modified_msg else original_msg
            
            # HMAC tekshiruvi
            hmac_secret = b'common_hmac_secret_key'
            expected_hmac = hmac.new(hmac_secret, msg_to_check.encode(), hashlib.sha256).hexdigest()
            hmac_ok = (expected_hmac == stored_hmac)
            
            # RSA imzo tekshiruvi
            rsa_ok = verify_signature(msg_to_check, stored_rsa)
            
            if hmac_ok and rsa_ok:
                result = "✅ HMAC to‘g‘ri va RSA imzo to‘g‘ri – xabar haqiqiy va o‘zgarmagan."
            else:
                result = f"❌ HMAC: {'to‘g‘ri' if hmac_ok else 'noto‘g‘ri'} | RSA: {'to‘g‘ri' if rsa_ok else 'noto‘g‘ri'} – xabar o‘zgartirilgan yoki imzo yaroqsiz."
    return render_template('demo_crypto.html', 
                           hmac_val=hmac_val, 
                           rsa_sig=rsa_sig, 
                           result=result, 
                           original_msg=original_msg)
# -------------------- ADMIN QO‘SHIMCHA FUNKSIYALAR --------------------
@app.route('/admin/reset_password/<int:user_id>', methods=['GET', 'POST'])
def admin_reset_password(user_id):
    if 'user_id' not in session or session.get('role') != 'admin':
        return "Faqat admin!"
    user = User.query.get_or_404(user_id)
    if request.method == 'POST':
        new_password = request.form['password']
        errors = check_password(new_password)
        if errors:
            return render_template('admin_reset_password.html', user=user, error="<br>".join(errors))
        hashed = bcrypt.generate_password_hash(new_password).decode('utf-8')
        user.password = hashed
        db.session.commit()
        add_log(f"Admin tomonidan {user.username} paroli o‘zgartirildi", session['username'])
        return redirect('/admin/users')
    return render_template('admin_reset_password.html', user=user)

@app.route('/admin/clear_user_docs/<int:user_id>')
def admin_clear_user_docs(user_id):
    if 'user_id' not in session or session.get('role') != 'admin':
        return "Faqat admin!"
    user = User.query.get_or_404(user_id)
    # Foydalanuvchining barcha hujjatlari va ularga tegishli ulushlarni o‘chirish
    docs = SecureDocument.query.filter_by(owner=user.username).all()
    for doc in docs:
        DocumentShare.query.filter_by(doc_id=doc.id).delete()
        db.session.delete(doc)
    db.session.commit()
    add_log(f"Admin tomonidan {user.username} ning barcha hujjatlari o‘chirildi", session['username'])
    return redirect('/admin/users')

@app.route('/admin/clear_audit')
def admin_clear_audit():
    if 'user_id' not in session or session.get('role') != 'admin':
        return "Faqat admin!"
    db.session.query(AuditLog).delete()
    db.session.commit()
    add_log(f"Audit jurnali tozalandi", session['username'])
    return redirect('/admin/audit')

@app.route('/admin/stats')
def admin_stats():
    if 'user_id' not in session or session.get('role') != 'admin':
        return "Faqat admin!"
    users_count = User.query.count()
    docs_count = SecureDocument.query.count()
    messages_count = Message.query.count()
    return render_template('admin_stats.html', 
                           users_count=users_count, 
                           docs_count=docs_count, 
                           messages_count=messages_count)
if __name__ == '__main__':
    app.run(debug=True, port=5000, ssl_context=('cert.crt', 'key.pem'))