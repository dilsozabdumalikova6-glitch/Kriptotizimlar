from flask_sqlalchemy import SQLAlchemy
from datetime import datetime

db = SQLAlchemy()

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100), unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)
    role = db.Column(db.String(20), default="user")
    created_at = db.Column(db.String(100), default=str(datetime.now()))

class AuditLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    action = db.Column(db.String(200))
    username = db.Column(db.String(100))
    timestamp = db.Column(db.String(100))

class SecureDocument(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    owner = db.Column(db.String(100))
    filename = db.Column(db.String(200))
    encrypted_data = db.Column(db.LargeBinary)
    secret_hash = db.Column(db.String(200))
    created_at = db.Column(db.String(100), default=str(datetime.now()))

class DocumentShare(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    doc_id = db.Column(db.Integer, db.ForeignKey('secure_document.id'))
    email = db.Column(db.String(100))
    share_value = db.Column(db.String(500))
    confirmed = db.Column(db.Boolean, default=False)

class Message(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    from_user = db.Column(db.String(100))
    to_user = db.Column(db.String(100))
    content = db.Column(db.Text)
    hmac_value = db.Column(db.String(200))
    rsa_signature = db.Column(db.Text)
    created_at = db.Column(db.String(100), default=str(datetime.now()))