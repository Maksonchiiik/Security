import os
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, HTMLResponse
import uvicorn

# ================= ІМПОРТ УСІХ РОУТЕРІВ =================
from lcg_router import router as lcg_router
from md5_router import router as md5_router
from rc5_router import router as rc5_router
from rsa_router import router as rsa_router
from dss_router import router as dss_router

app = FastAPI(
    title="Криптографія — Лабораторні роботи 1–4",
    description="Повний API для всіх лабораторних з криптографії (LCG, MD5, RC5, RSA)",
    version="4.0.0"
)

# === CORS (дозволяємо все — для локальної розробки) ===
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# === Статичні файли (CSS, JS) ===
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")

os.makedirs(STATIC_DIR, exist_ok=True)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

# === Підключення ВСІХ роутерів ===
app.include_router(lcg_router)
app.include_router(md5_router)
app.include_router(rc5_router)
app.include_router(rsa_router)

app.include_router(dss_router)

# === Головна сторінка — frontend.html ===
@app.get("/", response_class=HTMLResponse)
async def serve_frontend():
    frontend_path = os.path.join(BASE_DIR, "frontend.html")
    if os.path.exists(frontend_path):
        return FileResponse(frontend_path)
    return HTMLResponse(
        "<h1>Сервер працює!</h1>"
        "<p>Помістить <code>frontend.html</code> в кореневу папку проєкту.</p>"
    )

# === Health check ===
@app.get("/health")
async def health_check():
    return {"status": "healthy", "message": "Усі лабораторні підключені та працюють"}

# === Запуск (тільки при прямому виконанні) ===
if __name__ == "__main__":
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8000,
        reload=True,
        log_level="info"
    )
