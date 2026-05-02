from app import app, db
from sqlalchemy import text

with app.app_context():
    try:
        db.session.execute(text("ALTER TABLE message ADD COLUMN rsa_signature TEXT"))
        db.session.commit()
        print("✅ 'rsa_signature' ustuni qo'shildi.")
    except Exception as e:
        if "duplicate column name" in str(e):
            print("ℹ️ Ustun allaqachon mavjud.")
        else:
            print(f"❌ Xatolik: {e}")