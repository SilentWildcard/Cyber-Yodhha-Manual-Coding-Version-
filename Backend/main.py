

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI(
    title="CYBER YODDHA",
    description="CYBERSENTINEL - Autonomous Cyber Threat Intelligence Agent",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/")
async def home():
    return {
        "project": "CYBER YODDHA",
        "agent": "CYBERSENTINEL",
        "status": "ONLINE",
        "message": "Cyber Threat Intelligence System is operational."
    }

@app.get("/health")
async def health():
    return {
        "status": "healthy",
        "mode": "DEMO",
        "tinyfish_connected": False
    }
