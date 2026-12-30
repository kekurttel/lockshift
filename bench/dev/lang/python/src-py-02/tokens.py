import jwt
from datetime import datetime, timedelta, timezone


def mint_access_token(private_pem: str, user_id: str) -> str:
    payload = {
        "sub": user_id,
        "exp": datetime.now(timezone.utc) + timedelta(minutes=30),
    }
    return jwt.encode(payload, private_pem, algorithm="RS256")
