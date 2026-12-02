from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

from fastapi import FastAPI, Request, Form
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.sessions import SessionMiddleware
from starlette.templating import Jinja2Templates

from content import TESTS, LESSON_NOTES, PRACTICE

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.getenv("DATA_DIR", "/data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = DATA_DIR / "tutor.sqlite3"
LOCAL_TZ = ZoneInfo(os.getenv("APP_TIMEZONE", "Asia/Yekaterinburg"))


def persistent_secret() -> str:
    env_secret = os.getenv("SESSION_SECRET")
    if env_secret:
        return env_secret
    secret_file = DATA_DIR / "session.secret"
    if secret_file.exists():
        return secret_file.read_text(encoding="utf-8").strip()
    value = secrets.token_urlsafe(48)
    secret_file.write_text(value, encoding="utf-8")
    try:
        secret_file.chmod(0o600)
    except OSError:
        pass
    return value


app = FastAPI(title="Тотальный репетитор", version="0.1.0")
app.add_middleware(
    SessionMiddleware,
    secret_key=persistent_secret(),
    session_cookie="totalny_session",
    same_site="lax",
    https_only=os.getenv("COOKIE_SECURE", "true" if str(DATA_DIR) == "/data" else "false").lower() == "true",
    max_age=60 * 60 * 24 * 14,
)
app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))


# ------------------------------ Database ----------------------------------

def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=20, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


def init_db() -> None:
    with connect() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                display_name TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                learner_type TEXT NOT NULL DEFAULT 'dictation',
                xp INTEGER NOT NULL DEFAULT 0,
                streak_days INTEGER NOT NULL DEFAULT 0,
                last_active TEXT,
                current_level INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                kind TEXT NOT NULL,
                level INTEGER NOT NULL,
                score INTEGER NOT NULL,
                total INTEGER NOT NULL,
                details_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_attempts_user_created
                ON attempts(user_id, created_at DESC);
            """
        )


@app.on_event("startup")
def startup() -> None:
    init_db()


# ------------------------------ Helpers -----------------------------------

def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 310_000)
    return salt.hex() + "$" + digest.hex()


def verify_password(password: str, stored: str) -> bool:
    try:
        salt_hex, digest_hex = stored.split("$", 1)
        expected = bytes.fromhex(digest_hex)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), 310_000)
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def get_user(request: Request) -> sqlite3.Row | None:
    user_id = request.session.get("user_id")
    if not user_id:
        return None
    with connect() as conn:
        return conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


def require_user(request: Request) -> sqlite3.Row | RedirectResponse:
    user = get_user(request)
    if user is None:
        return RedirectResponse("/login", status_code=303)
    return user


def mark_activity(user_id: int, xp_to_add: int = 0) -> None:
    today = datetime.now(LOCAL_TZ).date()
    with connect() as conn:
        user = conn.execute("SELECT streak_days, last_active, xp FROM users WHERE id = ?", (user_id,)).fetchone()
        if not user:
            return
        last = date.fromisoformat(user["last_active"]) if user["last_active"] else None
        if last == today:
            streak = user["streak_days"]
        elif last == today - timedelta(days=1):
            streak = user["streak_days"] + 1
        else:
            streak = 1
        conn.execute(
            "UPDATE users SET xp = xp + ?, streak_days = ?, last_active = ? WHERE id = ?",
            (xp_to_add, streak, today.isoformat(), user_id),
        )


def save_attempt(user_id: int, kind: str, level: int, score: int, total: int, details: list[dict[str, Any]]) -> None:
    with connect() as conn:
        conn.execute(
            "INSERT INTO attempts(user_id, kind, level, score, total, details_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (user_id, kind, level, score, total, json.dumps(details, ensure_ascii=False), datetime.now(LOCAL_TZ).isoformat(timespec="seconds")),
        )
    mark_activity(user_id, xp_to_add=score * 10 + (10 if score == total else 0))


def render(request: Request, name: str, **context: Any) -> HTMLResponse:
    return templates.TemplateResponse(name, {"request": request, **context})


def level_title(level: int) -> str:
    return TESTS.get(level, {}).get("title", "Русский язык")


# ------------------------------ Public pages ------------------------------

@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "app": "totalny-repetitor"}


@app.get("/")
def index(request: Request):
    return RedirectResponse("/dashboard" if get_user(request) else "/login", status_code=303)


@app.get("/register", response_class=HTMLResponse)
def register_page(request: Request):
    if get_user(request):
        return RedirectResponse("/dashboard", status_code=303)
    return render(request, "auth.html", mode="register", error=None)


@app.post("/register", response_class=HTMLResponse)
async def register(request: Request):
    form = await request.form()
    username = str(form.get("username", "")).strip().lower()
    display_name = str(form.get("display_name", "")).strip()[:40]
    password = str(form.get("password", ""))
    learner_type = str(form.get("learner_type", "dictation"))
    allowed_types = {"school", "foreign", "dictation"}
    if len(username) < 3 or len(username) > 32 or not username.replace("_", "").replace("-", "").isalnum():
        return render(request, "auth.html", mode="register", error="Логин: от 3 до 32 символов, только буквы, цифры, дефис и подчёркивание.")
    if len(password) < 8:
        return render(request, "auth.html", mode="register", error="Пароль должен содержать не менее 8 символов.")
    if not display_name:
        display_name = username
    if learner_type not in allowed_types:
        learner_type = "dictation"
    try:
        with connect() as conn:
            cursor = conn.execute(
                "INSERT INTO users(username, display_name, password_hash, learner_type, created_at) VALUES (?, ?, ?, ?, ?)",
                (username, display_name, hash_password(password), learner_type, datetime.now(LOCAL_TZ).isoformat(timespec="seconds")),
            )
            user_id = cursor.lastrowid
    except sqlite3.IntegrityError:
        return render(request, "auth.html", mode="register", error="Такой логин уже занят. Выберите другой.")
    request.session.clear()
    request.session["user_id"] = user_id
    return RedirectResponse("/dashboard", status_code=303)


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    if get_user(request):
        return RedirectResponse("/dashboard", status_code=303)
    return render(request, "auth.html", mode="login", error=None)


@app.post("/login", response_class=HTMLResponse)
async def login(request: Request):
    form = await request.form()
    username = str(form.get("username", "")).strip().lower()
    password = str(form.get("password", ""))
    with connect() as conn:
        user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if not user or not verify_password(password, user["password_hash"]):
        return render(request, "auth.html", mode="login", error="Не удалось войти. Проверьте логин и пароль.")
    request.session.clear()
    request.session["user_id"] = user["id"]
    return RedirectResponse("/dashboard", status_code=303)


@app.post("/logout")
def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/login", status_code=303)


# ------------------------------ Learner area ------------------------------

@app.get("/dashboard", response_class=HTMLResponse)
def dashboard(request: Request):
    user = require_user(request)
    if isinstance(user, RedirectResponse):
        return user
    with connect() as conn:
        attempts = conn.execute(
            "SELECT kind, level, score, total, created_at FROM attempts WHERE user_id = ? ORDER BY created_at DESC LIMIT 8",
            (user["id"],),
        ).fetchall()
    current = min(max(int(user["current_level"]), 1), 6)
    completed = current - 1
    progress = round(completed / 5 * 100)
    return render(
        request,
        "dashboard.html",
        user=user,
        current_level=current,
        completed=completed,
        progress=progress,
        tests=TESTS,
        attempts=attempts,
        level_title=level_title,
    )


@app.get("/tests/{level}", response_class=HTMLResponse)
def test_page(request: Request, level: int):
    user = require_user(request)
    if isinstance(user, RedirectResponse):
        return user
    if level not in TESTS:
        return RedirectResponse("/dashboard", status_code=303)
    if level > int(user["current_level"]):
        return RedirectResponse(f"/tests/{int(user['current_level'])}", status_code=303)
    test = TESTS[level]
    return render(request, "quiz.html", user=user, level=level, test=test, kind="test")


@app.post("/tests/{level}", response_class=HTMLResponse)
async def submit_test(request: Request, level: int):
    user = require_user(request)
    if isinstance(user, RedirectResponse):
        return user
    if level not in TESTS:
        return RedirectResponse("/dashboard", status_code=303)
    form = await request.form()
    test = TESTS[level]
    results = []
    for index, item in enumerate(test["items"]):
        prompt, correct, explanation = item
        answer = str(form.get(f"answer_{index}", ""))
        results.append({"prompt": prompt, "answer": answer, "correct": correct, "is_correct": answer == correct, "explanation": explanation})
    score = sum(1 for result in results if result["is_correct"])
    total = len(results)
    save_attempt(user["id"], "test", level, score, total, results)
    if score < total:
        with connect() as conn:
            conn.execute("UPDATE users SET current_level = ? WHERE id = ?", (level, user["id"]))
        next_url = f"/lesson/{level}"
        advice = f"Сначала повторим уровень {level}: {level_title(level).lower()}. Затем будет практика."
    elif level < 5:
        with connect() as conn:
            conn.execute("UPDATE users SET current_level = ? WHERE id = ?", (level + 1, user["id"]))
        next_url = f"/tests/{level + 1}"
        advice = "Отлично! В этом тесте ошибок нет. Переходим к следующей теме диагностики."
    else:
        with connect() as conn:
            conn.execute("UPDATE users SET current_level = 6 WHERE id = ?", (user["id"],))
        next_url = "/dashboard"
        advice = "Все пять диагностических тестов пройдены без ошибок. Диагностика завершена!"
    return render(
        request,
        "result.html",
        user=get_user(request),
        kind="test",
        level=level,
        score=score,
        total=total,
        results=results,
        advice=advice,
        next_url=next_url,
        next_label="Продолжить",
    )


@app.get("/lesson/{level}", response_class=HTMLResponse)
def lesson_page(request: Request, level: int):
    user = require_user(request)
    if isinstance(user, RedirectResponse):
        return user
    if level not in TESTS:
        return RedirectResponse("/dashboard", status_code=303)
    lesson = TESTS[level]
    return render(
        request,
        "lesson.html",
        user=user,
        level=level,
        lesson=lesson,
        notes=LESSON_NOTES[level],
        practice=PRACTICE[level],
    )


@app.get("/practice/{level}", response_class=HTMLResponse)
def practice_page(request: Request, level: int):
    user = require_user(request)
    if isinstance(user, RedirectResponse):
        return user
    if level not in PRACTICE:
        return RedirectResponse("/dashboard", status_code=303)
    practice = PRACTICE[level]
    return render(request, "quiz.html", user=user, level=level, test=practice, kind="practice")


@app.post("/practice/{level}", response_class=HTMLResponse)
async def submit_practice(request: Request, level: int):
    user = require_user(request)
    if isinstance(user, RedirectResponse):
        return user
    if level not in PRACTICE:
        return RedirectResponse("/dashboard", status_code=303)
    form = await request.form()
    practice = PRACTICE[level]
    results = []
    for index, item in enumerate(practice["items"]):
        prompt, correct, expected = item
        answer = str(form.get(f"answer_{index}", ""))
        results.append({"prompt": prompt, "answer": answer, "correct": correct, "is_correct": answer == correct, "explanation": f"Правильная форма: {expected}."})
    score = sum(1 for result in results if result["is_correct"])
    total = len(results)
    save_attempt(user["id"], "practice", level, score, total, results)
    if score == total:
        with connect() as conn:
            conn.execute("UPDATE users SET current_level = MAX(current_level, ?) WHERE id = ?", (min(level + 1, 6), user["id"]))
        if level < 5:
            next_url = f"/tests/{level + 1}"
            advice = "Всё верно! Уровень освоен. Переходим к следующему диагностическому тесту."
        else:
            next_url = "/dashboard"
            advice = "Всё верно! Вы прошли все темы первого учебного модуля. Соболь вами гордится!"
    else:
        next_url = f"/lesson/{level}"
        advice = "Нужно ещё немного повторить правило. Посмотрите объяснение и попробуйте снова."
        with connect() as conn:
            conn.execute("UPDATE users SET current_level = ? WHERE id = ?", (level, user["id"]))
    return render(
        request,
        "result.html",
        user=get_user(request),
        kind="practice",
        level=level,
        score=score,
        total=total,
        results=results,
        advice=advice,
        next_url=next_url,
        next_label="Продолжить",
    )


@app.get("/profile", response_class=HTMLResponse)
def profile_page(request: Request):
    user = require_user(request)
    if isinstance(user, RedirectResponse):
        return user
    with connect() as conn:
        attempts = conn.execute(
            "SELECT kind, level, score, total, created_at FROM attempts WHERE user_id = ? ORDER BY created_at DESC LIMIT 50",
            (user["id"],),
        ).fetchall()
    return render(request, "profile.html", user=user, attempts=attempts, level_title=level_title)
