
import os
import secrets
import hashlib
from datetime import datetime, timedelta, timezone
from uuid import UUID

import psycopg
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field
from pwdlib import PasswordHash


app = FastAPI(title="Astro Wars API")


# =========================================================
# CONFIG
# =========================================================

ADMIN_SECRET = os.environ["ADMIN_SECRET"]
DATABASE_URL = os.environ.get("NEON_DATABASE_URL")

if not DATABASE_URL:
    raise RuntimeError("NEON_DATABASE_URL is not set")


password_hash = PasswordHash.recommended()


# =========================================================
# DATABASE
# =========================================================

def db():
    return psycopg.connect(DATABASE_URL)


def init_database():
    with db() as conn:
        with conn.cursor() as cur:

            # ACCOUNTS

            cur.execute("""
                CREATE TABLE IF NOT EXISTS accounts (
                    id BIGSERIAL PRIMARY KEY,
                    username TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
            """)

            # LOGIN TOKENS

            cur.execute("""
                CREATE TABLE IF NOT EXISTS account_tokens (
                    id BIGSERIAL PRIMARY KEY,
                    account_id BIGINT NOT NULL
                        REFERENCES accounts(id)
                        ON DELETE CASCADE,
                    token_hash TEXT NOT NULL UNIQUE,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    expires_at TIMESTAMPTZ
                )
            """)

            # PROMOCODES

            cur.execute("""
                CREATE TABLE IF NOT EXISTS promos (
                    id BIGSERIAL PRIMARY KEY,
                    code TEXT NOT NULL UNIQUE,
                    reward TEXT NOT NULL,
                    max_uses INTEGER NOT NULL DEFAULT 0,
                    used_count INTEGER NOT NULL DEFAULT 0,
                    expires_at TIMESTAMPTZ,
                    active BOOLEAN NOT NULL DEFAULT TRUE,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
            """)

            # OLD ACCOUNT PROMOCODE REDEMPTIONS

            cur.execute("""
                CREATE TABLE IF NOT EXISTS promo_redemptions (
                    id BIGSERIAL PRIMARY KEY,
                    promo_id BIGINT NOT NULL
                        REFERENCES promos(id)
                        ON DELETE CASCADE,
                    account_id BIGINT NOT NULL
                        REFERENCES accounts(id)
                        ON DELETE CASCADE,
                    redeemed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    UNIQUE(promo_id, account_id)
                )
            """)

            # INSTALLATION PROMOCODE REDEMPTIONS

            cur.execute("""
                CREATE TABLE IF NOT EXISTS promo_install_redemptions (
                    id BIGSERIAL PRIMARY KEY,
                    promo_id BIGINT NOT NULL
                        REFERENCES promos(id)
                        ON DELETE CASCADE,
                    install_id VARCHAR(64) NOT NULL,
                    redeemed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    UNIQUE(promo_id, install_id)
                )
            """)

            # CLOUD SAVES

            cur.execute("""
                CREATE TABLE IF NOT EXISTS cloud_saves (
                    id BIGSERIAL PRIMARY KEY,
                    account_id BIGINT NOT NULL
                        REFERENCES accounts(id)
                        ON DELETE CASCADE,
                    save_key TEXT NOT NULL,
                    save_data TEXT NOT NULL,
                    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    UNIQUE(account_id, save_key)
                )
            """)

        conn.commit()


init_database()


# =========================================================
# MODELS
# =========================================================

class PromoCreate(BaseModel):
    reward: str
    max_uses: int = 0
    duration_minutes: int | None = 0


class PromoBatchItem(BaseModel):
    code: str | None = None
    reward: str
    max_uses: int = 0
    duration_minutes: int | None = 0


class PromoBatchCreate(BaseModel):
    promos: list[PromoBatchItem] = Field(min_length=1, max_length=100)



class AccountAuth(BaseModel):
    username: str
    password: str


class PromoRedeem(BaseModel):
    code: str
    install_id: str


# CLOUD SAVE MODELS

class CloudSaveItem(BaseModel):
    key: str
    data: str


class CloudSaveRequest(BaseModel):
    scripts: list[CloudSaveItem]


# =========================================================
# HELPERS
# =========================================================

def check_admin(secret: str | None):
    if secret != ADMIN_SECRET:
        raise HTTPException(
            status_code=403,
            detail="Invalid admin secret"
        )


def normalize_username(username: str) -> str:
    return username.strip()


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_token() -> str:
    return secrets.token_urlsafe(48)


def get_account_by_token(token: str):
    if not token:
        raise HTTPException(
            status_code=401,
            detail="Missing token"
        )

    token_hash = hash_token(token)

    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT
                    a.id,
                    a.username
                FROM account_tokens t
                JOIN accounts a
                    ON a.id = t.account_id
                WHERE t.token_hash = %s
                  AND (
                      t.expires_at IS NULL
                      OR t.expires_at > NOW()
                  )
            """, (token_hash,))

            row = cur.fetchone()

    if not row:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired token"
        )

    return {
        "id": row[0],
        "username": row[1]
    }


def token_from_header(authorization: str | None):
    if not authorization:
        return None

    if authorization.lower().startswith("bearer "):
        return authorization[7:].strip()

    return authorization.strip()


# =========================================================
# ROOT
# =========================================================

@app.get("/")
def root():
    return {
        "status": "online",
        "service": "Astro Wars API"
    }


# =========================================================
# ACCOUNT REGISTER
# =========================================================

@app.post("/api/account/register")
def register_account(data: AccountAuth):

    username = normalize_username(data.username)
    password = data.password

    if len(username) < 3:
        raise HTTPException(
            status_code=400,
            detail="Username must contain at least 3 characters"
        )

    if len(username) > 32:
        raise HTTPException(
            status_code=400,
            detail="Username is too long"
        )

    if len(password) < 6:
        raise HTTPException(
            status_code=400,
            detail="Password must contain at least 6 characters"
        )

    password_hash_value = password_hash.hash(password)

    try:
        with db() as conn:
            with conn.cursor() as cur:

                cur.execute("""
                    INSERT INTO accounts (
                        username,
                        password_hash
                    )
                    VALUES (%s, %s)
                    RETURNING id, username
                """, (
                    username,
                    password_hash_value
                ))

                account_id, saved_username = cur.fetchone()

                token = create_token()
                token_hash = hash_token(token)

                cur.execute("""
                    INSERT INTO account_tokens (
                        account_id,
                        token_hash
                    )
                    VALUES (%s, %s)
                """, (
                    account_id,
                    token_hash
                ))

            conn.commit()

    except psycopg.errors.UniqueViolation:
        raise HTTPException(
            status_code=409,
            detail="Username already exists"
        )

    return {
        "success": True,
        "accountId": account_id,
        "username": saved_username,
        "token": token
    }


# =========================================================
# ACCOUNT LOGIN
# =========================================================

@app.post("/api/account/login")
def login_account(data: AccountAuth):

    username = normalize_username(data.username)

    with db() as conn:
        with conn.cursor() as cur:

            cur.execute("""
                SELECT
                    id,
                    username,
                    password_hash
                FROM accounts
                WHERE username = %s
            """, (username,))

            row = cur.fetchone()

            if not row:
                raise HTTPException(
                    status_code=401,
                    detail="Invalid username or password"
                )

            account_id = row[0]
            saved_username = row[1]
            saved_password_hash = row[2]

            if not password_hash.verify(
                data.password,
                saved_password_hash
            ):
                raise HTTPException(
                    status_code=401,
                    detail="Invalid username or password"
                )

            token = create_token()
            token_hash = hash_token(token)

            cur.execute("""
                INSERT INTO account_tokens (
                    account_id,
                    token_hash
                )
                VALUES (%s, %s)
            """, (
                account_id,
                token_hash
            ))

        conn.commit()

    return {
        "success": True,
        "accountId": account_id,
        "username": saved_username,
        "token": token
    }


# =========================================================
# CURRENT ACCOUNT
# =========================================================

@app.get("/api/account/me")
def get_me(
    authorization: str | None = Header(default=None)
):

    token = token_from_header(authorization)
    account = get_account_by_token(token)

    return {
        "success": True,
        "accountId": account["id"],
        "username": account["username"]
    }


# =========================================================
# LOGOUT
# =========================================================

@app.post("/api/account/logout")
def logout(
    authorization: str | None = Header(default=None)
):

    token = token_from_header(authorization)

    if not token:
        return {"success": True}

    token_hash = hash_token(token)

    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                DELETE FROM account_tokens
                WHERE token_hash = %s
            """, (token_hash,))

        conn.commit()

    return {"success": True}


# =========================================================
# ADMIN - CREATE ONE PROMO
# =========================================================

@app.post("/api/admin/promos")
def create_promo(
    data: PromoCreate,
    x_admin_secret: str | None = Header(default=None)
):

    check_admin(x_admin_secret)

    if data.max_uses < 0:
        raise HTTPException(
            status_code=400,
            detail="max_uses cannot be negative"
        )

    if (
        data.duration_minutes is not None
        and data.duration_minutes < 0
    ):
        raise HTTPException(
            status_code=400,
            detail="duration_minutes cannot be negative"
        )

    if not data.reward.strip():
        raise HTTPException(
            status_code=400,
            detail="Reward cannot be empty"
        )

    code = "ASTRO-" + secrets.token_hex(4).upper()

    expires_at = None

    if (
        data.duration_minutes is not None
        and data.duration_minutes > 0
    ):
        expires_at = (
            datetime.now(timezone.utc)
            + timedelta(minutes=data.duration_minutes)
        )

    with db() as conn:
        with conn.cursor() as cur:

            cur.execute("""
                INSERT INTO promos (
                    code,
                    reward,
                    max_uses,
                    expires_at,
                    active
                )
                VALUES (%s, %s, %s, %s, TRUE)
                RETURNING
                    code,
                    reward,
                    max_uses,
                    used_count,
                    expires_at,
                    active
            """, (
                code,
                data.reward.strip(),
                data.max_uses,
                expires_at
            ))

            row = cur.fetchone()

        conn.commit()

    return {
        "code": row[0],
        "reward": row[1],
        "max_uses": row[2],
        "used_count": row[3],
        "expires_at": (
            row[4].isoformat() if row[4] else None
        ),
        "active": row[5]
    }


# =========================================================
# ADMIN - CREATE MULTIPLE PROMOS
# =========================================================


@app.post("/api/admin/promos/batch")
def create_promos_batch(
    data: PromoBatchCreate,
    x_admin_secret: str | None = Header(default=None)
):
    check_admin(x_admin_secret)

    # Проверяем всю партию до записи в БД.
    prepared_promos = []
    used_codes = set()

    for item in data.promos:

        if item.max_uses < 0:
            raise HTTPException(
                status_code=400,
                detail="max_uses cannot be negative"
            )

        if (
            item.duration_minutes is not None
            and item.duration_minutes < 0
        ):
            raise HTTPException(
                status_code=400,
                detail="duration_minutes cannot be negative"
            )

        if not item.reward.strip():
            raise HTTPException(
                status_code=400,
                detail="Reward cannot be empty"
            )

        # Если код указан вручную — используем его.
        # Если нет — генерируем случайный.
        if item.code and item.code.strip():
            code = item.code.strip().upper()

            if len(code) > 64 or len(code) < 3:
                raise HTTPException(
                    status_code=400,
                    detail="Promo code must contain 3-64 characters"
                )

            if any(char.isspace() for char in code):
                raise HTTPException(
                    status_code=400,
                    detail="Promo code cannot contain spaces"
                )

        else:
            code = "ASTRO-" + secrets.token_hex(4).upper()

        if code in used_codes:
            raise HTTPException(
                status_code=400,
                detail=f"Duplicate promo code in batch: {code}"
            )

        used_codes.add(code)

        expires_at = None

        if (
            item.duration_minutes is not None
            and item.duration_minutes > 0
        ):
            expires_at = (
                datetime.now(timezone.utc)
                + timedelta(minutes=item.duration_minutes)
            )

        prepared_promos.append({
            "code": code,
            "reward": item.reward.strip(),
            "max_uses": item.max_uses,
            "expires_at": expires_at
        })

    created_promos = []

    try:
        # Одна транзакция: либо создаются все промокоды,
        # либо не создаётся ни один.
        with db() as conn:
            with conn.cursor() as cur:

                for item in prepared_promos:

                    cur.execute("""
                        INSERT INTO promos (
                            code,
                            reward,
                            max_uses,
                            expires_at,
                            active
                        )
                        VALUES (%s, %s, %s, %s, TRUE)
                        RETURNING
                            code,
                            reward,
                            max_uses,
                            used_count,
                            expires_at,
                            active
                    """, (
                        item["code"],
                        item["reward"],
                        item["max_uses"],
                        item["expires_at"]
                    ))

                    row = cur.fetchone()

                    created_promos.append({
                        "code": row[0],
                        "reward": row[1],
                        "max_uses": row[2],
                        "used_count": row[3],
                        "expires_at": (
                            row[4].isoformat()
                            if row[4] else None
                        ),
                        "active": row[5]
                    })

            conn.commit()

    except psycopg.errors.UniqueViolation:
        raise HTTPException(
            status_code=409,
            detail="One or more promo codes already exist"
        )

    return {
        "success": True,
        "created": len(created_promos),
        "promos": created_promos
    }


# =========================================================
# REDEEM PROMO CODE
# WITHOUT ACCOUNT
# =========================================================

@app.post("/api/promo/redeem")
def redeem_promo(data: PromoRedeem):

    code = data.code.strip().upper()

    if not code:
        raise HTTPException(
            status_code=400,
            detail="Promo code is empty"
        )

    try:
        install_id = str(UUID(data.install_id.strip()))
    except (ValueError, AttributeError):
        raise HTTPException(
            status_code=400,
            detail="Invalid install_id"
        )

    with db() as conn:
        with conn.cursor() as cur:

            cur.execute("""
                SELECT
                    id,
                    code,
                    reward,
                    max_uses,
                    used_count,
                    expires_at,
                    active
                FROM promos
                WHERE code = %s
                FOR UPDATE
            """, (code,))

            promo = cur.fetchone()

            if not promo:
                raise HTTPException(
                    status_code=404,
                    detail="Promo code not found"
                )

            promo_id = promo[0]
            reward = promo[2]
            max_uses = promo[3]
            used_count = promo[4]
            expires_at = promo[5]
            active = promo[6]

            if not active:
                raise HTTPException(
                    status_code=400,
                    detail="Promo code is inactive"
                )

            if (
                expires_at is not None
                and expires_at <= datetime.now(timezone.utc)
            ):
                raise HTTPException(
                    status_code=400,
                    detail="Promo code has expired"
                )

            # 0 = unlimited activations.
            if (
                max_uses > 0
                and used_count >= max_uses
            ):
                raise HTTPException(
                    status_code=400,
                    detail="Promo code usage limit reached"
                )

            cur.execute("""
                INSERT INTO promo_install_redemptions (
                    promo_id,
                    install_id
                )
                VALUES (%s, %s)
                ON CONFLICT (promo_id, install_id)
                DO NOTHING
                RETURNING id
            """, (
                promo_id,
                install_id
            ))

            redemption = cur.fetchone()

            if not redemption:
                raise HTTPException(
                    status_code=409,
                    detail="Promo code already redeemed on this installation"
                )

            cur.execute("""
                UPDATE promos
                SET used_count = used_count + 1
                WHERE id = %s
            """, (promo_id,))

        conn.commit()

    return {
        "success": True,
        "message": "Promo code activated",
        "reward": reward
    }


# =========================================================
# ACCOUNT REWARDS
# =========================================================

@app.get("/api/account/rewards")
def get_account_rewards(
    authorization: str | None = Header(default=None)
):

    token = token_from_header(authorization)
    account = get_account_by_token(token)

    with db() as conn:
        with conn.cursor() as cur:

            cur.execute("""
                SELECT
                    p.reward,
                    r.redeemed_at
                FROM promo_redemptions r
                JOIN promos p
                    ON p.id = r.promo_id
                WHERE r.account_id = %s
                ORDER BY r.redeemed_at ASC
            """, (account["id"],))

            rows = cur.fetchall()

    return {
        "success": True,
        "rewards": [
            {
                "reward": row[0],
                "granted_at": row[1].isoformat()
            }
            for row in rows
        ]
    }


# =========================================================
# ADMIN - LIST PROMOS
# =========================================================

@app.get("/api/admin/promos")
def list_promos(
    x_admin_secret: str | None = Header(default=None)
):

    check_admin(x_admin_secret)

    with db() as conn:
        with conn.cursor() as cur:

            cur.execute("""
                SELECT
                    id,
                    code,
                    reward,
                    max_uses,
                    used_count,
                    expires_at,
                    active,
                    created_at
                FROM promos
                ORDER BY created_at DESC
            """)

            rows = cur.fetchall()

    return {
        "promos": [
            {
                "id": row[0],
                "code": row[1],
                "reward": row[2],
                "max_uses": row[3],
                "used_count": row[4],
                "expires_at": (
                    row[5].isoformat()
                    if row[5] else None
                ),
                "active": row[6],
                "created_at": (
                    row[7].isoformat()
                    if row[7] else None
                )
            }
            for row in rows
        ]
    }


# =========================================================
# CLOUD SAVE - SAVE
# =========================================================

@app.post("/api/cloud-save/save")
def save_cloud_data(
    data: CloudSaveRequest,
    authorization: str | None = Header(default=None)
):

    token = token_from_header(authorization)
    account = get_account_by_token(token)

    if not data.scripts:
        return {
            "success": True,
            "saved": 0
        }

    saved_count = 0

    with db() as conn:
        with conn.cursor() as cur:

            for item in data.scripts:

                save_key = item.key.strip()

                if not save_key:
                    continue

                if len(save_key) > 128:
                    raise HTTPException(
                        status_code=400,
                        detail="Save key is too long"
                    )

                if len(item.data) > 1000000:
                    raise HTTPException(
                        status_code=400,
                        detail="Save data is too large"
                    )

                cur.execute("""
                    INSERT INTO cloud_saves (
                        account_id,
                        save_key,
                        save_data,
                        updated_at
                    )
                    VALUES (
                        %s,
                        %s,
                        %s,
                        NOW()
                    )
                    ON CONFLICT (
                        account_id,
                        save_key
                    )
                    DO UPDATE SET
                        save_data = EXCLUDED.save_data,
                        updated_at = NOW()
                """, (
                    account["id"],
                    save_key,
                    item.data
                ))

                saved_count += 1

        conn.commit()

    return {
        "success": True,
        "accountId": account["id"],
        "saved": saved_count
    }


# =========================================================
# CLOUD SAVE - LOAD
# =========================================================

@app.get("/api/cloud-save/load")
def load_cloud_data(
    authorization: str | None = Header(default=None)
):

    token = token_from_header(authorization)
    account = get_account_by_token(token)

    with db() as conn:
        with conn.cursor() as cur:

            cur.execute("""
                SELECT
                    save_key,
                    save_data,
                    updated_at
                FROM cloud_saves
                WHERE account_id = %s
                ORDER BY save_key
            """, (
                account["id"],
            ))

            rows = cur.fetchall()

    scripts = []

    for row in rows:

        scripts.append({
            "key": row[0],
            "data": row[1],
            "updated_at": (
                row[2].isoformat()
                if row[2]
                else None
            )
        })

    return {
        "success": True,
        "accountId": account["id"],
        "username": account["username"],
        "scripts": scripts
    }
