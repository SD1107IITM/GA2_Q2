from fastapi import FastAPI
from pydantic import BaseModel
from fastapi.responses import JSONResponse
from jose import jwt, JWTError
from jose.exceptions import ExpiredSignatureError

app = FastAPI()

# Load the public key once at startup
with open("key.pem") as f:
    PUBLIC_KEY = f.read()

ISSUER = "https://idp.exam.local"
AUDIENCE = "tds-qg44ma58.apps.exam.local"

class TokenRequest(BaseModel):
    token: str

@app.post("/verify")
def verify_token(body: TokenRequest):
    try:
        # jwt.decode does ALL FOUR checks for you if you pass these arguments:
        # - signature check (using PUBLIC_KEY + algorithm)
        # - exp check (built-in, automatic)
        # - aud check (via audience=)
        # - iss check (via issuer=)
        claims = jwt.decode(
            body.token,
            PUBLIC_KEY,
            algorithms=["RS256"],
            audience=AUDIENCE,
            issuer=ISSUER,
        )

        return {
            "valid": True,
            "email": claims.get("email"),
            "sub": claims.get("sub"),
            "aud": claims.get("aud"),
        }

    except (JWTError, ExpiredSignatureError):
        # Catches: bad signature, expired, wrong audience, wrong issuer, tampering
        return JSONResponse(status_code=401, content={"valid": False})
