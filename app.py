from flask import Flask, render_template, request, redirect, url_for, flash, session
import mysql.connector
import bcrypt
import os

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET", "supersecretkey")  # change in production

# DB config - update these or set env variables on your server
DB_HOST = os.environ.get("DB_HOST", "localhost")
DB_USER = os.environ.get("DB_USER", "flaskuser")
DB_PASS = os.environ.get("DB_PASS", "StrongPassword123!")
DB_NAME = os.environ.get("DB_NAME", "devops_app")

# MySQL connection (simple single connection)
conn = mysql.connector.connect(
    host=DB_HOST,
    user=DB_USER,
    password=DB_PASS,
    database=DB_NAME,
    autocommit=False
)
cursor = conn.cursor(dictionary=True)

####################
# Routes
####################

@app.route('/')
def index():
    user = session.get('user')
    return render_template('home.html', user=user)

# Register
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        name = request.form.get('name').strip()
        email = request.form.get('email').strip().lower()
        password = request.form.get('password')

        if not (name and email and password):
            flash("Please fill all fields.", "danger")
            return redirect(url_for('register'))

        # Hash password and decode to utf-8 for safe storage
        hashed_pw = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

        try:
            cursor.execute(
                "INSERT INTO users (name, email, password) VALUES (%s, %s, %s)",
                (name, email, hashed_pw)
            )
            conn.commit()
            flash("✅ Registration successful! Please login.", "success")
            return redirect(url_for('login'))
        except mysql.connector.IntegrityError:
            conn.rollback()
            flash("❌ Email already registered.", "danger")
        except Exception as e:
            conn.rollback()
            flash(f"❌ Error: {e}", "danger")

    return render_template('register.html')

# Login
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form.get('email').strip().lower()
        password = request.form.get('password')

        if not (email and password):
            flash("Please fill all fields.", "danger")
            return redirect(url_for('login'))

        cursor.execute("SELECT * FROM users WHERE email=%s", (email,))
        user = cursor.fetchone()

        if user:
            stored_hash = user['password']
            # stored_hash was saved as utf-8 string; compare by encoding
            if bcrypt.checkpw(password.encode('utf-8'), stored_hash.encode('utf-8')):
                session['user'] = user['name']
                session['user_id'] = user['id']
                flash(f"✅ Welcome {user['name']}!", "success")
                return redirect(url_for('index'))
        flash("❌ Invalid credentials!", "danger")

    return render_template('login.html')

# Logout
@app.route('/logout')
def logout():
    session.clear()
    flash("👋 You have been logged out.", "info")
    return redirect(url_for('login'))

# Inquiry - only for logged-in users
@app.route('/inquiry', methods=['GET', 'POST'])
def inquiry():
    if 'user_id' not in session:
        flash("⚠️ Please login to submit an inquiry.", "warning")
        return redirect(url_for('login'))

    if request.method == 'POST':
        message = request.form.get('message', '').strip()
        if not message:
            flash("Please write your inquiry.", "danger")
            return redirect(url_for('inquiry'))

        try:
            cursor.execute(
                "INSERT INTO inquiries (user_id, message) VALUES (%s, %s)",
                (session['user_id'], message)
            )
            conn.commit()
            flash("✅ Inquiry submitted successfully!", "success")
            return redirect(url_for('inquiry'))
        except Exception as e:
            conn.rollback()
            flash(f"❌ Error: {e}", "danger")

    # Fetch user inquiries
    cursor.execute("SELECT message, created_at FROM inquiries WHERE user_id=%s ORDER BY created_at DESC", (session['user_id'],))
    inquiries = cursor.fetchall()
    return render_template('inquiry.html', inquiries=inquiries)

# Admin - simple list of all inquiries (optional, not protected here; protect in production)
@app.route('/admin/inquiries')
def admin_inquiries():
    # In production, protect this route (admin login or check session)
    cursor.execute("""
        SELECT i.id, u.name AS user_name, u.email AS user_email, i.message, i.created_at
        FROM inquiries i
        JOIN users u ON i.user_id = u.id
        ORDER BY i.created_at DESC
    """)
    rows = cursor.fetchall()
    return render_template('admin_inquiries.html', rows=rows)

####################
# App run
####################
if __name__ == '__main__':
    # For local testing only. Use gunicorn in production.
    app.run(host='0.0.0.0', port=5000, debug=True)

