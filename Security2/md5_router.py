from fastapi import APIRouter, HTTPException, UploadFile, File, Form
from pydantic import BaseModel
from md5 import MD5

class MD5Response(BaseModel):
    hash: str
    message: str

router = APIRouter(prefix="/api/lab2", tags=["MD5 Хеш-функція"])

def hash_data(data: bytes) -> str:
    hasher = MD5()
    hasher.update(data)
    # ВИПРАВЛЕННЯ: Конвертуємо байти у Hex-рядок для клієнта
    return hasher.digest().hex().upper()

@router.post("/hash_string", response_model=MD5Response)
async def hash_string_endpoint(text: str = Form(...)):
    try:
        result_hash = hash_data(text.encode('utf-8'))
        return {"hash": result_hash, "message": "Хешування рядка успішне. Хеш можна зберегти вручну."}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Помилка хешування: {e}")


@router.post("/hash_file", response_model=MD5Response)
async def hash_file_endpoint(file: UploadFile = File(...)):
    try:
        hasher = MD5()
        while True:
            chunk = await file.read(64 * 1024)
            if not chunk: break
            hasher.update(chunk)

        result_hash = hasher.digest().hex().upper()

        return {"hash": result_hash,
                "message": f"Хешування файлу '{file.filename}' успішне."}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Помилка хешування файлу: {e}")


@router.post("/check_integrity", response_model=MD5Response)
async def check_integrity_endpoint(
        file: UploadFile = File(...),
        expected_hash: str = Form(...)
):
    if len(expected_hash) != 32 or not all(c in '0123456789abcdefABCDEF' for c in expected_hash):
        raise HTTPException(status_code=400, detail="Очікуваний хеш повинен містити 32 шістнадцяткових символи.")

    try:
        hasher = MD5()
        while True:
            chunk = await file.read(64 * 1024)
            if not chunk: break
            hasher.update(chunk)

        actual_hash = hasher.digest().hex().upper()  # КОНВЕРТАЦІЯ

        expected = expected_hash.upper()

        if actual_hash == expected:
            msg = f"✅ Цілісність підтверджена! Хеші збігаються."
        else:
            msg = f"❌ Помилка цілісності! Файл '{file.filename}' змінено. Фактичний хеш: {actual_hash}"

        return {"hash": actual_hash, "message": msg}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Помилка перевірки цілісності: {e}")
