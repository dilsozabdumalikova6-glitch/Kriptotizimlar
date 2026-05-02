from app import app, db, User
from flask_bcrypt import Bcrypt
bcrypt = Bcrypt()

with app.app_context():
    admin_user = User.query.filter_by(username="admin").first()
    if admin_user:
        admin_user.password = bcrypt.generate_password_hash("Admin123!").decode('utf-8')
        db.session.commit()
        print("✅ Admin paroli 'Admin123!' ga yangilandi.")
    else:
        hashed = bcrypt.generate_password_hash("Admin123!").decode('utf-8')
        new_admin = User(username="admin", password=hashed, role="admin")
        db.session.add(new_admin)
        db.session.commit()
        print("✅ Admin yaratildi: admin / Admin123!")
exit()