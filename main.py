import os
import time
import math
import logging
from collections import defaultdict, deque
from typing import Annotated

from fastapi import FastAPI, Request, HTTPException, Depends, Header
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, field_validator

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

API_KEY = os.environ.get("BMI_API_KEY")
if not API_KEY:
    raise RuntimeError("❌ BMI_API_KEY not set in environment variables")

ALLOWED_ORIGINS = os.environ.get(
    "ALLOWED_ORIGINS",
    "http://localhost:5500"
).split(",")

RATE_LIMIT_REQUESTS = 60
RATE_LIMIT_WINDOW = 60

_rate_store = defaultdict(deque)

def check_rate_limit(ip):
    now = time.monotonic()
    window = now - RATE_LIMIT_WINDOW
    q = _rate_store[ip]

    while q and q[0] < window:
        q.popleft()

    if len(q) >= RATE_LIMIT_REQUESTS:
        raise HTTPException(429, "Too many requests")

    q.append(now)

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_methods=["GET", "POST"],  # ✅ GET যোগ করা হয়েছে warm-up এর জন্য
    allow_headers=["Content-Type", "x-api-key"],
)

@app.middleware("http")
async def security_headers(request: Request, call_next):
    start = time.time()
    response = await call_next(request)

    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline';"
    )
    response.headers["X-Response-Time"] = str(time.time() - start)

    return response

def verify_api_key(x_api_key: Annotated[str | None, Header()] = None):
    import hmac
    if not x_api_key:
        raise HTTPException(401, "Missing API key")
    if not hmac.compare_digest(x_api_key, API_KEY):
        raise HTTPException(403, "Invalid API key")

class BMIRequest(BaseModel):
    height: float = Field(..., ge=50, le=300)
    weight: float = Field(..., ge=10, le=300)

    @field_validator("height", "weight", mode="before")
    def validate(cls, v):
        val = float(v)
        if not math.isfinite(val):
            raise ValueError("Invalid number")
        return val

# ✅ নতুন route — Render cold start warm-up এর জন্য
# API key লাগবে না, শুধু server জাগিয়ে রাখার কাজ করে
@app.get("/health")
async def health():
    return {"status": "ok"}

@app.post("/calculate", dependencies=[Depends(verify_api_key)])
async def calculate(data: BMIRequest, request: Request):
    ip = request.client.host
    check_rate_limit(ip)

    h = data.height / 100
    bmi = round(data.weight / (h * h), 2)

    if bmi < 18.5:
        cat = "Underweight"
    elif bmi < 25:
        cat = "Normal"
    elif bmi < 30:
        cat = "Overweight"
    else:
        cat = "Obese"

    return {"bmi": bmi, "category": cat}

@app.exception_handler(Exception)
async def error_handler(request: Request, exc: Exception):
    return JSONResponse(status_code=500, content={"error": "Server error"})
