from app import app, db
from models import SecureDocument, DocumentShare

with app.app_context():
    # Avval ulushlarni o‘chirish (foreign key constraint sabab)
    db.session.query(DocumentShare).delete()
    db.session.query(SecureDocument).delete()
    db.session.commit()
    print("✅ Barcha hujjatlar va ularga tegishli ulushlar o‘chirildi.")