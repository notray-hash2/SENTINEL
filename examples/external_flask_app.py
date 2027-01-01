import os
from datetime import datetime, timezone

import requests
from flask import Flask, jsonify, request


app = Flask(__name__)

SENTINEL_URL = os.getenv('SENTINEL_URL', 'http://127.0.0.1:5000')
INTEGRATION_CREDENTIAL = os.getenv('SENTINEL_INTEGRATION_CREDENTIAL', '')


@app.post('/security-event')
def send_security_event():
    payload = {
        'timestamp': datetime.now(timezone.utc).isoformat(),
        'event_type': 'FAILED_LOGIN',
        'user': 'demo-user',
        'message': 'Demo authentication failure',
    }
    if request.remote_addr:
        payload['source_ip'] = request.remote_addr

    response = requests.post(
        SENTINEL_URL + '/api/ingest',
        headers={
            'X-Integration-Credential': INTEGRATION_CREDENTIAL,
            'Content-Type': 'application/json',
        },
        json=payload,
        timeout=5,
    )
    try:
        body = response.json() or {}
    except ValueError:
        body = {}
    return jsonify({
        'sentinel_status': response.status_code,
        'sentinel_response': body,
    }), response.status_code


if __name__ == '__main__':
    app.run(host='127.0.0.1', port=5001)
