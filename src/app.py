# app.py
from flask import Flask, render_template, request, url_for, flash, session, redirect, jsonify
from flask_mysqldb import MySQL
import mysql.connector as mc  # <-- con alias para no chocar con flask-mysqldb
from werkzeug.security import generate_password_hash, check_password_hash
import os
from dotenv import load_dotenv
import jwt
import datetime
from functools import wraps

# ===============================
# CARGAR .ENV
# ===============================
load_dotenv()

# ===============================
# CONFIGURAR APP
# ===============================
app = Flask(__name__)
app.secret_key = os.getenv('FLASK_SECRET_KEY', 'dev-secret-key')

# ===============================
# CONFIGURACIÓN MYSQL
# ===============================
MYSQL_HOST = os.getenv('dbh')
MYSQL_USER = os.getenv('dbu')
MYSQL_PASSWORD = os.getenv('dbp')
MYSQL_DATABASE = os.getenv('dbd')

app.config['MYSQL_HOST'] = MYSQL_HOST
app.config['MYSQL_USER'] = MYSQL_USER
app.config['MYSQL_PASSWORD'] = MYSQL_PASSWORD
app.config['MYSQL_DB'] = MYSQL_DATABASE
app.config['MYSQL_CURSORCLASS'] = 'DictCursor'

mysql = MySQL(app)

# ===============================
# CONFIGURACIÓN JWT
# ===============================
JWT_SECRET_KEY = os.getenv('JWT_SECRET_KEY', 'super-secret-key')
JWT_EXP_DELTA_SECONDS = int(os.getenv('JWT_EXP_DELTA_SECONDS', 3600))

# ===============================
# INICIALIZAR BASE DE DATOS
# ===============================
def init_db():
    # Usando mysql.connector con alias mc para evitar conflicto con flask-mysqldb
    conn = mc.connect(
        host=MYSQL_HOST,
        user=MYSQL_USER,
        password=MYSQL_PASSWORD
    )
    cur = conn.cursor()

    # Crear BD y tabla
    cur.execute(f"CREATE DATABASE IF NOT EXISTS {MYSQL_DATABASE}")
    cur.execute(f"USE {MYSQL_DATABASE}")
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
            name VARCHAR(80) NOT NULL,
            email VARCHAR(120) NOT NULL UNIQUE,
            password_hash VARCHAR(255) NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    conn.commit()
    cur.close()
    conn.close()

# ===============================
# DECORADOR JWT
# ===============================
def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = None
        if 'Authorization' in request.headers:
            token = request.headers['Authorization'].split()[1]

        if not token:
            return jsonify({"message": "Token faltante"}), 401

        try:
            data = jwt.decode(token, JWT_SECRET_KEY, algorithms=["HS256"])
            current_user_id = data['user_id']
        except jwt.ExpiredSignatureError:
            return jsonify({"message": "Token expirado"}), 401
        except Exception as e:
            return jsonify({"message": f"Token inválido: {e}"}), 401

        return f(current_user_id, *args, **kwargs)
    return decorated

# ===============================
# HOME
# ===============================
@app.route('/')
def home():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    else:
        return redirect(url_for('login'))

# ===============================
# REGISTER
# ===============================
@app.route('/register')
def register():
    return render_template('register.html', title='Register')

@app.route('/register', methods=['POST'])
def register_submit():
    name = request.form.get('nombre', '').strip()
    email = request.form.get('email', '').strip().lower()
    password = request.form.get('password', '')

    if not name or not email or not password:
        flash('Todos los campos son obligatorios', 'danger')
        return redirect(url_for('register'))

    if len(password) < 6:
        flash('La contraseña ha de contener 6 caracteres minimo', 'danger')
        return redirect(url_for('register'))

    cur = mysql.connection.cursor()
    cur.execute('SELECT id FROM users WHERE email=%s', (email,))
    if cur.fetchone():
        flash('Ese email ya está registrado', 'danger')
        cur.close()
        return redirect(url_for('register'))

    password_hash = generate_password_hash(password)

    cur.execute(
        'INSERT INTO users (name, email, password_hash) VALUES (%s, %s, %s)',
        (name, email, password_hash)
    )
    mysql.connection.commit()
    cur.close()

    flash('Registro OK. Ahora inicia sesión.', 'success')
    return redirect(url_for('login'))

# ===============================
# LOGIN
# ===============================
@app.route('/login')
def login():
    return render_template('login.html', title='Login')

@app.route('/login', methods=['POST'])
def login_submit():
    email = request.form.get('email', '').strip().lower()
    password = request.form.get('password', '')

    if not email or not password:
        flash('Email y contraseña obligatorios', 'danger')
        return redirect(url_for('login'))

    cur = mysql.connection.cursor()
    cur.execute('SELECT * FROM users WHERE email=%s', (email,))
    user = cur.fetchone()
    cur.close()

    if not user or not check_password_hash(user['password_hash'], password):
        flash('Credenciales incorrectas', 'danger')
        return redirect(url_for('login'))

    # Guardar sesión
    session['user_id'] = user['id']
    session['user_name'] = user['name']

    # Crear JWT
    payload = {
        "user_id": user['id'],
        "exp": datetime.datetime.utcnow() + datetime.timedelta(seconds=JWT_EXP_DELTA_SECONDS)
    }
    token = jwt.encode(payload, JWT_SECRET_KEY, algorithm="HS256")

    # Podrías enviar token al front o guardarlo en session si quieres
    session['jwt'] = token  # opcional
    flash(f"Bienvenido/a {user['name']}!", 'success')
    return redirect(url_for('dashboard'))

# ===============================
# DASHBOARD
# ===============================
@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        flash('Debes iniciar sesión.', 'warning')
        return redirect(url_for('login'))

    return render_template(
        'dashboard.html',
        title='Dashboard',
        name=session.get('user_name', '')
    )

# Ejemplo de ruta JWT protegida
@app.route('/dashboard_jwt')
@token_required
def dashboard_jwt(current_user_id):
    cur = mysql.connection.cursor()
    cur.execute('SELECT name FROM users WHERE id=%s', (current_user_id,))
    user = cur.fetchone()
    cur.close()
    return jsonify({
        "message": f"Bienvenido/a {user['name']}",
        "user_id": current_user_id
    })

# ===============================
# LOGOUT
# ===============================
@app.route('/logout')
def logout():
    session.clear()
    flash('Sesión cerrada', 'info')
    return redirect(url_for('login'))

# ===============================
# ARRANQUE APP
# ===============================
if __name__ == '__main__':
    try:
        init_db()
    except Exception as e:
        print('Error al inicializar la BD:', e)

    app.run(debug=True, host='0.0.0.0')
