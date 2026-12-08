import os
import json
import secrets
import itertools
from datetime import datetime, timedelta
from functools import wraps

import requests
from flask import Flask, render_template, request, redirect, url_for, flash, jsonify, session, abort
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from sqlalchemy import func

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "CHANGE-ME-before-public-launch")
app.config["SQLALCHEMY_DATABASE_URI"] = os.environ.get("DATABASE_URL", "sqlite:///routex.sqlite3")
# Some hosts provide postgres://; SQLAlchemy expects postgresql://.
if app.config["SQLALCHEMY_DATABASE_URI"].startswith("postgres://"):
    app.config["SQLALCHEMY_DATABASE_URI"] = app.config["SQLALCHEMY_DATABASE_URI"].replace("postgres://", "postgresql://", 1)
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("COOKIE_SECURE", "0") == "1"

db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = "login"
login_manager.login_message = "Войдите в аккаунт, чтобы продолжить."
login_manager.login_message_category = "info"

class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(254), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    is_admin = db.Column(db.Boolean, default=False, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    routes = db.relationship("SavedRoute", backref="owner", lazy=True, cascade="all, delete-orphan")

class SavedRoute(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    title = db.Column(db.String(160), nullable=False)
    departure = db.Column(db.String(5), nullable=False)
    total_minutes = db.Column(db.Integer, nullable=False)
    total_km = db.Column(db.Float, nullable=False)
    finish = db.Column(db.String(5), nullable=False)
    payload = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)

@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))

def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(32)
    return session["_csrf"]
app.jinja_env.globals["csrf_token"] = csrf_token

@app.before_request
def protect_posts():
    if request.method == "POST":
        sent = request.form.get("_csrf") or (request.headers.get("X-CSRF-Token") if request.is_json else None)
        expected = session.get("_csrf")
        if not sent or not expected or not secrets.compare_digest(sent, expected):
            if request.is_json:
                return jsonify(error="Сессия формы устарела. Обновите страницу и попробуйте снова."), 400
            abort(400, description="Проверка безопасности не пройдена. Обновите страницу.")

@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(self)"
    return response

def admin_required(fn):
    @wraps(fn)
    @login_required
    def wrapped(*args, **kwargs):
        if not current_user.is_admin:
            abort(403)
        return fn(*args, **kwargs)
    return wrapped

def geocode(address):
    response = requests.get(
        "https://nominatim.openstreetmap.org/search",
        params={"q": address, "format": "jsonv2", "limit": 1},
        headers={"User-Agent": "RouteX/1.0 (route planner)"},
        timeout=20,
    )
    response.raise_for_status()
    results = response.json()
    if not results:
        raise ValueError(f"Адрес не найден: {address}")
    return {"name": address, "lat": float(results[0]["lat"]), "lon": float(results[0]["lon"])}

def route_table(points):
    coords = ";".join(f'{point["lon"]},{point["lat"]}' for point in points)
    response = requests.get(
        f"https://router.project-osrm.org/table/v1/driving/{coords}",
        params={"annotations": "duration,distance"},
        timeout=30,
    )
    response.raise_for_status()
    data = response.json()
    if data.get("code") != "Ok":
        raise ValueError("Сервис маршрутизации не смог рассчитать матрицу.")
    return data["durations"], data["distances"]

def best_order(durations, start_index, stop_indices):
    if len(stop_indices) <= 8:
        best, best_cost = None, float("inf")
        for permutation in itertools.permutations(stop_indices):
            sequence = (start_index,) + permutation
            cost = sum(durations[a][b] if durations[a][b] is not None else 10**9
                       for a, b in zip(sequence, sequence[1:]))
            if cost < best_cost:
                best, best_cost = permutation, cost
        return list(best)
    remaining, order, current = set(stop_indices), [], start_index
    while remaining:
        nxt = min(remaining, key=lambda x: durations[current][x] if durations[current][x] is not None else 10**9)
        order.append(nxt)
        remaining.remove(nxt)
        current = nxt
    def cost(sequence):
        chain = [start_index] + sequence
        return sum(durations[a][b] if durations[a][b] is not None else 10**9
                   for a, b in zip(chain, chain[1:]))
    changed = True
    while changed:
        changed = False
        for i in range(len(order)-1):
            for j in range(i+1, len(order)):
                candidate = order[:i] + list(reversed(order[i:j+1])) + order[j+1:]
                if cost(candidate) < cost(order):
                    order, changed = candidate, True
    return order

@app.get("/")
def index():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))
    return render_template("landing.html")

@app.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if len(email) > 254 or "@" not in email:
            flash("Введите корректный email.", "error")
        elif len(password) < 10:
            flash("Пароль должен содержать не менее 10 символов.", "error")
        elif User.query.filter_by(email=email).first():
            flash("Аккаунт с таким email уже существует.", "error")
        else:
            admin_email = os.environ.get("ADMIN_EMAIL", "").strip().lower()
            user = User(email=email, password_hash=generate_password_hash(password),
                        is_admin=bool(admin_email and email == admin_email))
            db.session.add(user)
            db.session.commit()
            login_user(user)
            flash("Аккаунт создан. Добро пожаловать в RouteX!", "success")
            return redirect(url_for("dashboard"))
    return render_template("auth.html", mode="register")

@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        user = User.query.filter_by(email=email).first()
        if user and check_password_hash(user.password_hash, password):
            login_user(user)
            return redirect(url_for("dashboard"))
        flash("Неверный email или пароль.", "error")
    return render_template("auth.html", mode="login")

@app.post("/logout")
@login_required
def logout():
    logout_user()
    flash("Вы вышли из аккаунта.", "success")
    return redirect(url_for("index"))

@app.get("/dashboard")
@login_required
def dashboard():
    routes = SavedRoute.query.filter_by(user_id=current_user.id).order_by(SavedRoute.created_at.desc()).limit(30).all()
    return render_template("dashboard.html", routes=routes)

@app.post("/api/optimize")
@login_required
def optimize():
    try:
        payload = request.get_json(force=True)
        start_text = (payload.get("start") or "").strip()
        addresses = [x.strip() for x in payload.get("stops", []) if x.strip()]
        departure = payload.get("departure", "09:00")
        if not start_text:
            return jsonify(error="Укажите начальную точку."), 400
        if not addresses:
            return jsonify(error="Добавьте хотя бы один адрес заказа."), 400
        if len(addresses) > 18:
            return jsonify(error="Максимум 18 остановок за один расчёт."), 400

        points = [geocode(start_text)] + [geocode(address) for address in addresses]
        durations, distances = route_table(points)
        order = best_order(durations, 0, list(range(1, len(points))))
        try:
            current_time = datetime.strptime(departure, "%H:%M")
        except ValueError:
            current_time = datetime.strptime("09:00", "%H:%M")

        total_seconds = total_meters = 0
        stops_result, current = [], 0
        for position, idx in enumerate(order, 1):
            seconds, meters = durations[current][idx], distances[current][idx]
            if seconds is None:
                raise ValueError("Между некоторыми точками нет автомобильного маршрута.")
            total_seconds += seconds
            total_meters += meters or 0
            current_time += timedelta(seconds=seconds)
            point = points[idx]
            stops_result.append({
                "order": position, "name": point["name"], "lat": point["lat"], "lon": point["lon"],
                "arrival": current_time.strftime("%H:%M"), "leg_minutes": round(seconds / 60),
                "leg_km": round((meters or 0) / 1000, 1)
            })
            current = idx

        ordered_points = [points[0]] + [points[i] for i in order]
        coords = ";".join(f'{p["lon"]},{p["lat"]}' for p in ordered_points)
        route_response = requests.get(
            f"https://router.project-osrm.org/route/v1/driving/{coords}",
            params={"overview": "full", "geometries": "geojson"}, timeout=30
        )
        route_response.raise_for_status()
        route_data = route_response.json()
        geometry = [[lat, lon] for lon, lat in route_data["routes"][0]["geometry"]["coordinates"]]
        result = {
            "start": points[0], "stops": stops_result, "geometry": geometry,
            "total_minutes": round(total_seconds / 60), "total_km": round(total_meters / 1000, 1),
            "departure": departure, "finish": current_time.strftime("%H:%M"),
            "note": "Оценка по дорожной сети без учёта пробок, ожидания и времени обслуживания."
        }
        title = f'{len(stops_result)} заказ(а) · {departure}'
        saved = SavedRoute(user_id=current_user.id, title=title, departure=departure,
                           total_minutes=result["total_minutes"], total_km=result["total_km"],
                           finish=result["finish"], payload=json.dumps(result, ensure_ascii=False))
        db.session.add(saved)
        db.session.commit()
        result["saved_id"] = saved.id
        return jsonify(result)
    except requests.RequestException:
        return jsonify(error="Не удалось связаться с картографическим сервисом. Попробуйте позже."), 502
    except Exception as error:
        return jsonify(error=str(error)), 400

@app.get("/api/routes/<int:route_id>")
@login_required
def get_route(route_id):
    route = SavedRoute.query.filter_by(id=route_id, user_id=current_user.id).first_or_404()
    return jsonify(json.loads(route.payload))

@app.post("/routes/<int:route_id>/delete")
@login_required
def delete_route(route_id):
    route = SavedRoute.query.filter_by(id=route_id, user_id=current_user.id).first_or_404()
    db.session.delete(route)
    db.session.commit()
    flash("Маршрут удалён.", "success")
    return redirect(url_for("dashboard"))

@app.get("/admin")
@admin_required
def admin():
    users = User.query.order_by(User.created_at.desc()).all()
    route_count = db.session.query(func.count(SavedRoute.id)).scalar()
    return render_template("admin.html", users=users, route_count=route_count)

@app.errorhandler(403)
def forbidden(_):
    return render_template("error.html", code=403, message="У вас нет доступа к этой странице."), 403

@app.errorhandler(404)
def not_found(_):
    return render_template("error.html", code=404, message="Страница не найдена."), 404

with app.app_context():
    db.create_all()

if __name__ == "__main__":
 app.run(
    host="0.0.0.0",
    port=int(os.environ.get("SERVER_PORT", os.environ.get("PORT", "5000"))),
    debug=False
)
