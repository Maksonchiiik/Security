from fastapi import APIRouter, HTTPException, UploadFile, File, Form
from starlette.responses import FileResponse
from starlette.background import BackgroundTask
import os
import shutil
import tempfile
import uuid

from rc5 import RC5_CBC_FileCipher, KeyDerivationService

TEMP_DIR = tempfile.gettempdir()
router = APIRouter(prefix="/api/lab3", tags=["RC5 Шифрування/Дешифрування"])


def cleanup_files(input_path, output_path):
    if os.path.exists(output_path): os.remove(output_path)
    if os.path.exists(input_path): os.remove(input_path)


@router.post("/encrypt")
async def encrypt_file_endpoint(
        file: UploadFile = File(...),
        key_length: int = Form(64),
        password_phrase: str = Form(...),
        lcg_seed: int = Form(123456789)
):
    if key_length not in [64, 256]:
        raise HTTPException(status_code=400, detail="Довжина ключа має бути 64 або 256 біт.")

    key = KeyDerivationService.derive_key(password_phrase, key_length)
    unique_id = uuid.uuid4().hex
    input_path = os.path.join(TEMP_DIR, f"{unique_id}.input")
    output_filename_for_client = f"{os.path.splitext(file.filename)[0]}.rc5enc"
    output_path = os.path.join(TEMP_DIR, f"{unique_id}.output")

    try:
        with open(input_path, "wb") as buffer:
            shutil.copyfileobj(file.file, buffer)

        cipher = RC5_CBC_FileCipher(key, lcg_seed)
        cipher.encrypt_file(input_path, output_path)

        return FileResponse(
            output_path,
            filename=output_filename_for_client,
            media_type="application/octet-stream",
            background=BackgroundTask(lambda: cleanup_files(input_path, output_path))
        )
    except Exception as e:
        cleanup_files(input_path, output_path)
        raise HTTPException(status_code=500, detail=f"Внутрішня помилка сервера: {e}")


@router.post("/decrypt")
async def decrypt_file_endpoint(
        file: UploadFile = File(...),
        key_length: int = Form(64),
        password_phrase: str = Form(...),
        lcg_seed: int = Form(123456789)
):
    if key_length not in [64, 256]:
        raise HTTPException(status_code=400, detail="Довжина ключа має бути 64 або 256 біт.")

    key = KeyDerivationService.derive_key(password_phrase, key_length)
    unique_id = uuid.uuid4().hex
    input_path = os.path.join(TEMP_DIR, f"{unique_id}.input")
    # Прибираємо розширення .rc5enc з імені вихідного файлу
    base_filename = os.path.splitext(file.filename)[0].replace('.rc5enc', '')
    output_filename_for_client = f"decrypted_{base_filename}.txt"
    output_path = os.path.join(TEMP_DIR, f"{unique_id}.output")

    try:
        with open(input_path, "wb") as buffer:
            shutil.copyfileobj(file.file, buffer)

        cipher = RC5_CBC_FileCipher(key, lcg_seed)
        cipher.decrypt_file(input_path, output_path)

        return FileResponse(
            output_path,
            filename=output_filename_for_client,
            media_type="application/octet-stream",
            background=BackgroundTask(lambda: cleanup_files(input_path, output_path))
        )
    except ValueError as ve:
        cleanup_files(input_path, output_path)
        raise HTTPException(status_code=400, detail=f"Помилка дешифрування (невірний ключ/файл): {ve}")
    except Exception as e:
        cleanup_files(input_path, output_path)
        raise HTTPException(status_code=500, detail=f"Внутрішня помилка сервера: {e}")
