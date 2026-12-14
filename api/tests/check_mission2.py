"""Run from the team folder with the same Python used for the DEV generator."""
import json
import secrets
import sys
from datetime import datetime, timezone, timedelta
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

KIT = Path(__file__).resolve().parents[3] / 'Phase 1 HK_2026' / 'KIT'
sys.path.insert(0, str(KIT / 'generator-dev'))
import hk2026_generator as generator

URL = 'http://127.0.0.1:19443/ingest/batch'


def send(data):
    request = Request(URL, data=json.dumps(data).encode(), headers={'Content-Type': 'application/json'})
    try:
        with urlopen(request, timeout=10) as response:
            return response.status
    except HTTPError as error:
        return error.code


def main():
    now = datetime.now(timezone.utc)
    batch = generator.generate_batch(
        seed=secrets.randbits(32), count=3, scenario='normal', created_at=now,
        difficulty=8, private_key=generator.load_private_key(KIT / 'generator-dev/keys/dev-private.pem'),
    )
    invalid_nonce = generator.find_invalid_pow_nonce(batch['pow_challenge'], batch['payload_hash'], 6)
    changed = [dict(batch['logs'][0], action='changed'), *batch['logs'][1:]]
    def alter(text):
        return ('A' if text[0] != 'A' else 'B') + text[1:]

    cases = [
        ('1. Empty logs', dict(batch, logs=[]), 422),
        ('2. Insufficient work', dict(batch, pow_nonce=invalid_nonce), 429),
        ('3. Changed event', dict(batch, logs=changed), 422),
        ('4. Untrusted key', dict(batch, public_key=alter(batch['public_key'])), 403),
        ('5. Bad signature', dict(batch, signature=alter(batch['signature'])), 403),
        ('6. Old timestamp', dict(batch, created_at=(now - timedelta(minutes=5)).isoformat()), 422),
        ('First error wins', dict(batch, logs=changed, pow_nonce=invalid_nonce), 429),
        ('Fresh batch', batch, 202),
        ('7. Same batch again', batch, 409),
    ]
    print('Batch ID:', batch['batch_id'])
    failures = 0
    for label, data, expected in cases:
        code = send(data)
        matches = code == expected or (code == 200 and expected == 202)
        print('PASS' if matches else 'FAIL', label, 'expected', expected, 'got', code)
        failures += not matches
    return int(failures > 0)


if __name__ == '__main__':
    sys.exit(main())

