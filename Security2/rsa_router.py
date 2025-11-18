import logging
import base64
from pathlib import Path
from typing import Optional, Tuple
from fastapi import APIRouter, UploadFile, File, HTTPException, Form
from fastapi.responses import FileResponse, JSONResponse
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import (
    load_pem_private_key,
    load_pem_public_key,
    Encoding,
    PrivateFormat,
    PublicFormat,
    NoEncryption,
    BestAvailableEncryption,
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

UPLOAD_DIR = Path("uploads")
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

DEFAULT_ENCRYPTED_FILE = UPLOAD_DIR / "encrypted.rsaenc"
DEFAULT_DECRYPTED_FILE = UPLOAD_DIR / "decrypted.txt"

router = APIRouter(prefix="/rsa", tags=["Лаба 4 — RSA"])


class RSAService:
    """Сервіс для роботи з RSA шифруванням"""

    def __init__(self):
        self.format = b"RSA"
        self.header_len = 5

    @staticmethod
    def oaep():
        """Повертає OAEP padding з SHA-256"""
        return padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )

    @staticmethod
    def key_bytes_from_key(key) -> int:
        """Розмір ключа в байтах"""
        return (key.key_size + 7) // 8

    @staticmethod
    def max_plainblock_oaep(key_bytes: int, hash_len: int = 32) -> int:
        """Максимальний розмір блоку для OAEP: key_bytes - 2*hash_len - 2"""
        return key_bytes - 2 * hash_len - 2

    def generate_keys(
            self,
            bits: int = 2048,
            priv_path: Optional[Path] = None,
            pub_path: Optional[Path] = None,
            password: Optional[str] = None
    ) -> Tuple[bool, str]:
        """Генерація пари ключів RSA"""
        try:
            if not priv_path:
                priv_path = UPLOAD_DIR / "rsa_private.pem"
            if not pub_path:
                pub_path = UPLOAD_DIR / "rsa_public.pem"

            logger.info(f"Генерація RSA ключів: {bits} біт")

            # Генерація приватного ключа
            private_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=bits
            )

            # Шифрування приватного ключа паролем (якщо є)
            encryption = (
                BestAvailableEncryption(password.encode("utf-8"))
                if password
                else NoEncryption()
            )

            # Збереження приватного ключа
            priv_path.write_bytes(
                private_key.private_bytes(
                    Encoding.PEM,
                    PrivateFormat.PKCS8,
                    encryption
                )
            )

            # Збереження публічного ключа
            pub_path.write_bytes(
                private_key.public_key().public_bytes(
                    Encoding.PEM,
                    PublicFormat.SubjectPublicKeyInfo
                )
            )

            logger.info(f"Ключі успішно згенеровано: {priv_path}, {pub_path}")
            return True, f"Ключі RSA ({bits} біт) успішно згенеровано!"

        except Exception as e:
            logger.error(f"Помилка генерації ключів: {e}")
            return False, f"Помилка генерації ключів: {str(e)}"

    def encrypt_string(
            self,
            text: str,
            pub_path: Optional[Path] = None
    ) -> Tuple[bool, str, Optional[bytes]]:
        """Шифрування текстового рядка"""
        try:
            if not pub_path:
                pub_path = UPLOAD_DIR / "rsa_public.pem"

            if not pub_path.exists():
                return False, "Публічний ключ не знайдено!", None

            logger.info(f"Шифрування рядка з публічним ключем: {pub_path}")

            # Завантаження публічного ключа
            pub = load_pem_public_key(pub_path.read_bytes())
            key_bytes = self.key_bytes_from_key(pub)
            max_plain = self.max_plainblock_oaep(key_bytes)

            # Перетворення в байти
            data = text.encode("utf-8")
            if len(data) > max_plain:
                return False, f"Рядок завеликий для RSA-OAEP ({len(data)} > {max_plain} байт)", None

            # Шифрування
            encrypted = pub.encrypt(data, self.oaep())
            encrypted_b64 = base64.b64encode(encrypted).decode("ascii")

            # Збереження у файл з заголовком
            with open(DEFAULT_ENCRYPTED_FILE, "wb") as f:
                f.write(b"RSA")  # Сигнатура
                f.write(key_bytes.to_bytes(2, "big"))  # Розмір ключа
                f.write(encrypted)

            logger.info("Рядок успішно зашифровано")
            return True, f"Зашифрований текст (base64):\n{encrypted_b64}", encrypted

        except Exception as e:
            logger.error(f"Помилка шифрування рядка: {e}")
            return False, f"Помилка шифрування: {str(e)}", None

    def encrypt_file(
            self,
            file_path: Path,
            pub_path: Optional[Path] = None
    ) -> Tuple[bool, str, Optional[Path]]:
        """Шифрування файлу"""
        try:
            if not pub_path:
                pub_path = UPLOAD_DIR / "rsa_public.pem"

            if not pub_path.exists():
                return False, "Публічний ключ не знайдено!", None

            if not file_path.exists():
                return False, f"Файл не знайдено: {file_path}", None

            logger.info(f"Шифрування файлу: {file_path}")

            # Завантаження публічного ключа
            pub = load_pem_public_key(pub_path.read_bytes())
            key_bytes = self.key_bytes_from_key(pub)
            max_plain = self.max_plainblock_oaep(key_bytes)

            output_path = file_path.with_suffix(".rsaenc")

            # Шифрування по блоках
            blocks_processed = 0
            with file_path.open("rb") as fin, output_path.open("wb") as fout:
                # Запис заголовка
                fout.write(b"RSA")
                fout.write(key_bytes.to_bytes(2, "big"))

                while True:
                    chunk = fin.read(max_plain)
                    if not chunk:
                        break

                    encrypted = pub.encrypt(chunk, self.oaep())
                    if len(encrypted) != key_bytes:
                        raise RuntimeError("Неочікувана довжина зашифрованого блоку")

                    fout.write(encrypted)
                    blocks_processed += 1

            logger.info(f"Файл успішно зашифровано: {output_path}")
            msg = (f"Файл зашифровано успішно!\n"
                   f"Вхідний файл: {file_path.name}\n"
                   f"Вихідний файл: {output_path.name}\n"
                   f"Оброблено блоків: {blocks_processed}")
            return True, msg, output_path

        except Exception as e:
            logger.error(f"Помилка шифрування файлу: {e}")
            return False, f"Помилка шифрування файлу: {str(e)}", None

    def decrypt_string(
            self,
            encrypted_b64: str,
            priv_path: Optional[Path] = None,
            password: Optional[str] = None
    ) -> Tuple[bool, str]:
        """Дешифрування текстового рядка"""
        try:
            if not priv_path:
                priv_path = UPLOAD_DIR / "rsa_private.pem"

            if not priv_path.exists():
                return False, "Приватний ключ не знайдено!"

            logger.info(f"Дешифрування рядка з приватним ключем: {priv_path}")

            # Завантаження приватного ключа
            pwd = password.encode("utf-8") if password else None
            priv = load_pem_private_key(priv_path.read_bytes(), password=pwd)

            # Декодування з base64
            try:
                encrypted = base64.b64decode(encrypted_b64)
            except Exception:
                return False, "Невірний формат base64"

            # Дешифрування
            try:
                decrypted = priv.decrypt(encrypted, self.oaep())
                text = decrypted.decode("utf-8")
                logger.info("Рядок успішно дешифровано")
                return True, f"Дешифрований текст:\n{text}"
            except Exception:
                return False, "Помилка дешифрування - невірний ключ або пошкоджені дані"

        except Exception as e:
            logger.error(f"Помилка дешифрування рядка: {e}")
            return False, f"Помилка дешифрування: {str(e)}"

    def decrypt_file(
            self,
            encrypted_path: Path,
            priv_path: Optional[Path] = None,
            password: Optional[str] = None
    ) -> Tuple[bool, str, Optional[Path]]:
        """Дешифрування файлу"""
        try:
            if not priv_path:
                priv_path = UPLOAD_DIR / "rsa_private.pem"

            if not priv_path.exists():
                return False, "Приватний ключ не знайдено!", None

            if not encrypted_path.exists():
                return False, f"Зашифрований файл не знайдено: {encrypted_path}", None

            logger.info(f"Дешифрування файлу: {encrypted_path}")

            # Завантаження приватного ключа
            pwd = password.encode("utf-8") if password else None
            priv = load_pem_private_key(priv_path.read_bytes(), password=pwd)

            output_path = encrypted_path.with_name(encrypted_path.stem)

            # Дешифрування по блоках
            blocks_processed = 0
            with encrypted_path.open("rb") as fin, output_path.open("wb") as fout:
                # Читання заголовка
                header = fin.read(5)
                if len(header) != 5 or header[:3] != b"RSA":
                    raise ValueError("Невірний або пошкоджений заголовок файлу")

                key_bytes = int.from_bytes(header[3:5], "big")
                if key_bytes < 64:
                    raise ValueError("Невірний розмір ключа в заголовку")

                while True:
                    block = fin.read(key_bytes)
                    if not block:
                        break
                    if len(block) != key_bytes:
                        raise ValueError("Неповний блок в кінці файлу")

                    decrypted = priv.decrypt(block, self.oaep())
                    fout.write(decrypted)
                    blocks_processed += 1

            logger.info(f"Файл успішно дешифровано: {output_path}")
            msg = (f"Файл дешифровано успішно!\n"
                   f"Вхідний файл: {encrypted_path.name}\n"
                   f"Вихідний файл: {output_path.name}\n"
                   f"Оброблено блоків: {blocks_processed}")
            return True, msg, output_path

        except Exception as e:
            logger.error(f"Помилка дешифрування файлу: {e}")
            return False, f"Помилка дешифрування файлу: {str(e)}", None


# Ініціалізація сервісу
rsa_service = RSAService()


# === ENDPOINTS ===

@router.post("/generate_keys")
async def generate_keys(
        bits: int = Form(2048),
        password: Optional[str] = Form(None)
):
    """Генерація пари ключів RSA"""
    success, message = rsa_service.generate_keys(bits=bits, password=password)
    if not success:
        raise HTTPException(status_code=400, detail=message)
    return {"success": True, "message": message}


@router.post("/encrypt_string")
async def encrypt_string(text: str = Form(...)):
    """Шифрування текстового рядка"""
    if not (UPLOAD_DIR / "rsa_public.pem").exists():
        raise HTTPException(status_code=400, detail="Спочатку згенеруйте ключі!")

    success, message, encrypted = rsa_service.encrypt_string(text)
    if not success:
        raise HTTPException(status_code=400, detail=message)

    return {
        "success": True,
        "message": "Рядок успішно зашифровано",
        "encrypted_base64": message.split(":\n")[1] if ":\n" in message else message
    }


@router.post("/decrypt_string")
async def decrypt_string(
        encrypted_text: str = Form(...),
        password: Optional[str] = Form(None)
):
    """Дешифрування текстового рядка"""
    if not (UPLOAD_DIR / "rsa_private.pem").exists():
        raise HTTPException(status_code=400, detail="Приватний ключ не знайдено!")

    success, message = rsa_service.decrypt_string(encrypted_text, password=password)
    if not success:
        raise HTTPException(status_code=400, detail=message)

    return {
        "success": True,
        "decrypted_text": message.split(":\n")[1] if ":\n" in message else message
    }


@router.post("/encrypt_file")
async def encrypt_file(file: UploadFile = File(...)):
    """Шифрування файлу"""
    if not (UPLOAD_DIR / "rsa_public.pem").exists():
        raise HTTPException(status_code=400, detail="Спочатку згенеруйте ключі!")

    input_path = UPLOAD_DIR / f"tmp_in_{file.filename}"
    input_path.write_bytes(await file.read())

    try:
        success, message, encrypted_path = rsa_service.encrypt_file(input_path)
        input_path.unlink(missing_ok=True)

        if not success or not encrypted_path:
            raise HTTPException(status_code=400, detail=message)

        return FileResponse(
            path=encrypted_path,
            filename=encrypted_path.name,
            media_type="application/octet-stream"
        )
    except HTTPException:
        raise
    except Exception as e:
        if input_path.exists():
            input_path.unlink(missing_ok=True)
        raise HTTPException(status_code=500, detail=f"Помилка шифрування: {str(e)}")


@router.post("/decrypt_file")
async def decrypt_file(
        file: UploadFile = File(...),
        password: Optional[str] = Form(None)
):
    """Дешифрування файлу"""
    if not (UPLOAD_DIR / "rsa_private.pem").exists():
        raise HTTPException(status_code=400, detail="Приватний ключ не знайдено!")

    input_path = UPLOAD_DIR / f"tmp_enc_{file.filename}"
    input_path.write_bytes(await file.read())

    try:
        success, message, decrypted_path = rsa_service.decrypt_file(
            input_path,
            password=password
        )
        input_path.unlink(missing_ok=True)

        if not success or not decrypted_path:
            raise HTTPException(status_code=400, detail=message)

        return FileResponse(
            path=decrypted_path,
            filename=decrypted_path.name,
            media_type="application/octet-stream"
        )
    except HTTPException:
        raise
    except Exception as e:
        if input_path.exists():
            input_path.unlink(missing_ok=True)
        raise HTTPException(status_code=500, detail=f"Помилка дешифрування: {str(e)}")
