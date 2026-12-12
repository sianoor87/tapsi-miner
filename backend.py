
import os, json, hmac, hashlib, sqlite3, time, base64, re
from datetime import datetime, timezone
from decimal import Decimal
from urllib.parse import parse_qsl

import requests
from fastapi import FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

BOT_TOKEN = os.environ.get('BOT_TOKEN', '').strip()
APP_ORIGIN = os.environ.get('APP_ORIGIN', 'https://sianoor87.github.io').strip()
DB_PATH = os.environ.get('DB_PATH', 'tapsi_miner.sqlite3')
TON_API = os.environ.get('TON_API', 'https://toncenter.com/api/v3').rstrip('/')
TONCENTER_API_KEY = os.environ.get('TONCENTER_API_KEY', '').strip()
BSC_RPC_URL = os.environ.get('BSC_RPC_URL', 'https://bsc-dataseed.binance.org').strip()

BOT_USERNAME = 'tapsiminerbot'

GRAM_RECEIVER = 'UQCo2AIoIhi0H5YmRzHPxxNm1wFw5O0GHM7p-cdYezfEaVjX'
USDT_RECEIVER = '0x057b07157577C7B30800a2eE7df6f1d72B2D389a'
USDT_BSC_CONTRACT = '0x55d398326f99059fF775485246999027B3197955'
BSC_CHAIN_ID = 56
BSC_CONFIRMATIONS = int(os.environ.get('BSC_CONFIRMATIONS', '15'))
MAX_DEPOSIT_AGE_HOURS = int(os.environ.get('MAX_DEPOSIT_AGE_HOURS', '24'))

app = FastAPI(title='TAPSI MINER payment verifier', version='1.0.0')

app.add_middleware(
    CORSMiddleware,
    allow_origins=[APP_ORIGIN],
    allow_credentials=False,
    allow_methods=['GET', 'POST'],
    allow_headers=['Content-Type', 'X-Telegram-Init-Data'],
)


def db():
    db_dir = os.path.dirname(os.path.abspath(DB_PATH))
    os.makedirs(db_dir, exist_ok=True)

    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA foreign_keys=ON')
    conn.execute('PRAGMA journal_mode=WAL')

    conn.execute('''CREATE TABLE IF NOT EXISTS deposits (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        network TEXT NOT NULL,
        tx_hash TEXT NOT NULL,
        user_id INTEGER NOT NULL,
        amount TEXT NOT NULL,
        asset TEXT NOT NULL,
        sender TEXT,
        block_ref TEXT,
        created_at TEXT NOT NULL,
        UNIQUE(network, tx_hash)
    )''')

    conn.execute('''CREATE TABLE IF NOT EXISTS miners (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        deposit_id INTEGER NOT NULL UNIQUE,
        asset TEXT NOT NULL,
        principal_amount TEXT NOT NULL,
        started_at TEXT NOT NULL,
        ends_at TEXT,
        status TEXT NOT NULL,
        FOREIGN KEY(deposit_id) REFERENCES deposits(id)
    )''')

    conn.execute('''CREATE TABLE IF NOT EXISTS users (
        user_id INTEGER PRIMARY KEY,
        username TEXT,
        first_seen TEXT NOT NULL
    )''')

    conn.execute('''CREATE TABLE IF NOT EXISTS referrals (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        inviter_id INTEGER NOT NULL,
        invited_id INTEGER NOT NULL UNIQUE,
        created_at TEXT NOT NULL
    )''')

    conn.commit()
    return conn


class DepositRequest(BaseModel):
    network: str = Field(pattern='^(GRAM_TON|USDT_BEP20)$')
    txid: str = Field(min_length=20, max_length=160)


def verify_telegram_init_data(init_data: str) -> dict:
    if not BOT_TOKEN:
        raise HTTPException(503, 'Backend BOT_TOKEN is not configured.')

    if not init_data:
        raise HTTPException(401, 'Open TAPSI MINER from its Telegram bot.')

    pairs = dict(parse_qsl(init_data, keep_blank_values=True))
    received_hash = pairs.pop('hash', None)

    if not received_hash:
        raise HTTPException(401, 'Telegram session signature is missing.')

    try:
        auth_date = int(pairs.get('auth_date', '0') or 0)
    except ValueError:
        raise HTTPException(401, 'Telegram authentication date is invalid.')

    if auth_date <= 0 or time.time() - auth_date > 86400 or auth_date - time.time() > 60:
        raise HTTPException(401, 'Telegram session expired. Reopen the Mini App.')

    data_check_string = '\n'.join(
        f'{k}={v}' for k, v in sorted(pairs.items())
    )

    secret_key = hmac.new(
        b'WebAppData',
        BOT_TOKEN.encode(),
        hashlib.sha256
    ).digest()

    calculated = hmac.new(
        secret_key,
        data_check_string.encode(),
        hashlib.sha256
    ).hexdigest()

    if not hmac.compare_digest(calculated, received_hash):
        raise HTTPException(401, 'Telegram session signature is invalid.')

    try:
        user = json.loads(pairs['user'])
        user_id = int(user['id'])
    except Exception:
        raise HTTPException(401, 'Telegram user information is invalid.')

    return {
        'id': user_id,
        'username': user.get('username'),
        'start_param': pairs.get('start_param', '')
    }


def ton_raw_address(addr: str) -> str:
    try:
        from tonsdk.utils import Address
        return Address(addr).to_string(False).lower()
    except Exception:
        return addr.strip().lower()


def ton_hash_bytes(value: str) -> bytes:
    v = value.strip()

    if v.startswith('0x'):
        v = v[2:]

    if re.fullmatch(r'[0-9a-fA-F]{64}', v):
        raw = bytes.fromhex(v)
    else:
        try:
            raw = base64.urlsafe_b64decode(
                v + '=' * (-len(v) % 4)
            )
        except Exception:
            raise HTTPException(
                422,
                'TXID format is invalid. Use the TON transaction hash in hex or Base64 format.'
            )

    if len(raw) != 32:
        raise HTTPException(
            422,
            'TON transaction hash must contain exactly 32 bytes.'
        )

    return raw


def ton_hash_query_forms(value: str) -> list[str]:
    raw = ton_hash_bytes(value)

    return list(dict.fromkeys([
        value.strip(),
        raw.hex(),
        base64.b64encode(raw).decode(),
        base64.urlsafe_b64encode(raw).decode().rstrip('=')
    ]))


def verify_ton(txid: str) -> dict:
    headers = {'X-API-Key': TONCENTER_API_KEY} if TONCENTER_API_KEY else {}
    wanted = ton_hash_bytes(txid)
    candidates = ton_hash_query_forms(txid)
    transactions = []

    try:
        for candidate in candidates:
            response = requests.get(
                f'{TON_API}/transactions',
                params={
                    'account': GRAM_RECEIVER,
                    'hash': candidate,
                    'limit': 5
                },
                headers=headers,
                timeout=25
            )

            response.raise_for_status()
            payload = response.json()
            transactions = payload.get('transactions', [])

            if transactions:
                break

    except requests.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else 'unknown'
        detail = exc.response.text[:300] if exc.response is not None else str(exc)
        raise HTTPException(503, f'TON API HTTP {status}: {detail}')

    except Exception as exc:
        raise HTTPException(
            503,
            f'TON network lookup failed: {type(exc).__name__}: {str(exc)[:200]}'
        )

    match = None

    for tx in transactions:
        try:
            chain_hash = ton_hash_bytes(str(tx.get('hash') or ''))
        except HTTPException:
            continue

        if hmac.compare_digest(wanted, chain_hash):
            match = tx
            break

    if match is None:
        raise HTTPException(
            425,
            'TON transaction not found for the receiving wallet yet. Nothing was credited; retry later.'
        )

    desc = match.get('description') or {}

    if desc.get('aborted') is True:
        raise HTTPException(422, 'TON transaction was aborted.')

    compute = desc.get('compute_ph') or {}
    action = desc.get('action') or {}

    if compute.get('success') is False or action.get('success') is False:
        raise HTTPException(
            422,
            'TON wallet transaction execution was not successful.'
        )

    if ton_raw_address(str(match.get('account') or '')) != ton_raw_address(GRAM_RECEIVER):
        raise HTTPException(
            422,
            'The transaction does not belong to the TAPSI MINER receiving wallet.'
        )

    msg = match.get('in_msg') or {}

    if msg.get('bounced') is True:
        raise HTTPException(
            422,
            'The incoming GRAM transfer was bounced back.'
        )

    dest = msg.get('destination') or ''

    if ton_raw_address(dest) != ton_raw_address(GRAM_RECEIVER):
        raise HTTPException(
            422,
            'This transaction was not sent to the TAPSI MINER deposit address.'
        )

    value_nano = int(msg.get('value') or 0)

    if value_nano <= 0:
        raise HTTPException(
            422,
            'No native GRAM value was received in this transaction.'
        )

    tx_time = int(match.get('now') or 0)

    if (
        tx_time <= 0
        or time.time() - tx_time > MAX_DEPOSIT_AGE_HOURS * 3600
        or tx_time - time.time() > 300
    ):
        raise HTTPException(
            422,
            f'This TON payment is older than the allowed {MAX_DEPOSIT_AGE_HOURS}-hour verification window.'
        )

    amount = Decimal(value_nano) / Decimal(10**9)
    sender = msg.get('source') or ''
    block_ref = match.get('block_ref') or {}

    return {
        'amount': format(amount, 'f'),
        'asset': 'GRAM',
        'sender': sender,
        'block_ref': str(block_ref.get('seqno', match.get('lt', ''))),
        'canonical_hash': ton_hash_bytes(
            str(match.get('hash') or txid)
        ).hex()
    }


def rpc(method: str, params: list):
    try:
        r = requests.post(
            BSC_RPC_URL,
            json={
                'jsonrpc': '2.0',
                'id': 1,
                'method': method,
                'params': params
            },
            timeout=25
        )

        r.raise_for_status()
        data = r.json()

    except Exception as exc:
        raise HTTPException(
            503,
            f'BSC network lookup failed: {type(exc).__name__}'
        )

    if data.get('error'):
        raise HTTPException(503, 'BSC RPC returned an error.')

    return data.get('result')


def verify_bsc(txid: str) -> dict:
    if not re.fullmatch(r'0x[0-9a-fA-F]{64}', txid):
        raise HTTPException(
            422,
            'BSC TXID must be a 0x-prefixed 32-byte transaction hash.'
        )

    chain_id = int(rpc('eth_chainId', []), 16)

    if chain_id != BSC_CHAIN_ID:
        raise HTTPException(
            503,
            'RPC endpoint is not connected to BNB Smart Chain mainnet.'
        )

    tx = rpc('eth_getTransactionByHash', [txid])

    if tx is None:
        raise HTTPException(
            425,
            'BSC transaction is not indexed yet. Nothing was credited; retry later.'
        )

    if (tx.get('to') or '').lower() != USDT_BSC_CONTRACT.lower():
        raise HTTPException(
            422,
            'This transaction does not call the approved USDT BEP20 contract.'
        )

    receipt = rpc('eth_getTransactionReceipt', [txid])

    if receipt is None:
        raise HTTPException(
            425,
            'BSC transaction is waiting for a receipt. Nothing was credited.'
        )

    if int(receipt.get('status', '0x0'), 16) != 1:
        raise HTTPException(422, 'BSC transaction failed on-chain.')

    current_block = int(rpc('eth_blockNumber', []), 16)
    block_number = int(receipt.get('blockNumber', '0x0'), 16)
    confirmations = current_block - block_number + 1

    if confirmations < BSC_CONFIRMATIONS:
        raise HTTPException(
            425,
            f'Transaction is confirmed {confirmations}/{BSC_CONFIRMATIONS} blocks. Nothing credited yet.'
        )

    recipient_topic = (
        '0x' + USDT_RECEIVER.lower().replace('0x', '').rjust(64, '0')
    )

    transfer_topic = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef'

    total_raw = 0
    senders = []

    for log in receipt.get('logs', []):
        topics = log.get('topics') or []

        if (log.get('address') or '').lower() != USDT_BSC_CONTRACT.lower():
            continue

        if (
            len(topics) >= 3
            and topics[0].lower() == transfer_topic
            and topics[2].lower() == recipient_topic
        ):
            total_raw += int(log.get('data', '0x0'), 16)
            senders.append('0x' + topics[1][-40:])

    if total_raw <= 0:
        raise HTTPException(
            422,
            'No USDT transfer to the TAPSI MINER receiving wallet was found in this transaction.'
        )

    block = rpc(
        'eth_getBlockByNumber',
        [receipt.get('blockNumber'), False]
    )

    tx_time = int(block.get('timestamp', '0x0'), 16) if block else 0

    if (
        tx_time <= 0
        or time.time() - tx_time > MAX_DEPOSIT_AGE_HOURS * 3600
        or tx_time - time.time() > 300
    ):
        raise HTTPException(
            422,
            f'This BSC payment is older than the allowed {MAX_DEPOSIT_AGE_HOURS}-hour verification window.'
        )

    amount = Decimal(total_raw) / Decimal(10**18)

    return {
        'amount': format(amount, 'f'),
        'asset': 'USDT',
        'sender': ','.join(senders),
        'block_ref': str(block_number),
        'canonical_hash': txid.lower()
    }


@app.get('/health')
def health():
    return {
        'ok': True,
        'service': 'TAPSI MINER verifier'
    }


@app.post('/api/deposit/verify')
def deposit_verify(
    body: DepositRequest,
    x_telegram_init_data: str = Header(
        default='',
        alias='X-Telegram-Init-Data'
    )
):
    user = verify_telegram_init_data(x_telegram_init_data)
    txid = body.txid.strip()

    if body.network == 'GRAM_TON':
        verified = verify_ton(txid)
    else:
        verified = verify_bsc(txid)

    canonical_hash = verified['canonical_hash'].lower()
    conn = db()

    try:
        conn.execute('BEGIN IMMEDIATE')

        cur = conn.execute(
            '''INSERT INTO deposits(
                network, tx_hash, user_id, amount, asset,
                sender, block_ref, created_at
            ) VALUES(?,?,?,?,?,?,?,?)''',
            (
                body.network,
                canonical_hash,
                user['id'],
                verified['amount'],
                verified['asset'],
                verified['sender'],
                verified['block_ref'],
                datetime.now(timezone.utc).isoformat()
            )
        )

        deposit_id = cur.lastrowid
        now = datetime.now(timezone.utc)

        conn.execute(
            '''INSERT INTO miners(
                user_id, deposit_id, asset, principal_amount,
                started_at, ends_at, status
            ) VALUES(?,?,?,?,?,?,?)''',
            (
                user['id'],
                deposit_id,
                verified['asset'],
                verified['amount'],
                now.isoformat(),
                None,
                'active'
            )
        )

        conn.commit()

    except sqlite3.IntegrityError:
        conn.rollback()
        raise HTTPException(
            409,
            'This transaction hash has already been used. No second miner was activated.'
        )

    finally:
        conn.close()

    return {
        'ok': True,
        'status': 'verified',
        'message': 'Payment verified. Your miner is now active.',
        'asset': verified['asset'],
        'amount': verified['amount'],
        'miner_duration_days': None,
        'started_at': now.isoformat(),
        'ends_at': None
    }


@app.get('/api/me')
def my_account(
    x_telegram_init_data: str = Header(
        default='',
        alias='X-Telegram-Init-Data'
    )
):
    user = verify_telegram_init_data(x_telegram_init_data)
    conn = db()

    try:
        rows = conn.execute(
            '''SELECT asset, principal_amount, started_at,
                      ends_at, status
               FROM miners
               WHERE user_id=?
               ORDER BY id DESC''',
            (user['id'],)
        ).fetchall()

        return {'miners': [dict(r) for r in rows]}

    finally:
        conn.close()


@app.get('/api/referral/me')
def referral_me(
    x_telegram_init_data: str = Header(
        default='',
        alias='X-Telegram-Init-Data'
    )
):
    user = verify_telegram_init_data(x_telegram_init_data)
    user_id = user['id']
    username = user.get('username')
    start_param = user.get('start_param', '')

    now = datetime.now(timezone.utc).isoformat()
    conn = db()

    try:
        conn.execute('BEGIN IMMEDIATE')

        conn.execute(
            '''INSERT INTO users(user_id, username, first_seen)
               VALUES(?,?,?)
               ON CONFLICT(user_id) DO UPDATE SET
               username=excluded.username''',
            (user_id, username, now)
        )

        match = re.fullmatch(r'ref_([0-9]+)', start_param or '')

        if match:
            inviter_id = int(match.group(1))

            if inviter_id > 0 and inviter_id != user_id:
                conn.execute(
                    '''INSERT OR IGNORE INTO referrals(
                        inviter_id, invited_id, created_at
                    ) VALUES(?,?,?)''',
                    (inviter_id, user_id, now)
                )

        conn.commit()

        count = conn.execute(
            'SELECT COUNT(*) FROM referrals WHERE inviter_id=?',
            (user_id,)
        ).fetchone()[0]

        referral_link = (
            f'https://t.me/{BOT_USERNAME}?startapp=ref_{user_id}'
        )

        return {
            'ok': True,
            'user_id': user_id,
            'referral_count': count,
            'referral_link': referral_link
        }

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()
