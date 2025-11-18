import logging
import binascii
import os
from pathlib import Path
from typing import Dict, Optional, Tuple
from fastapi import APIRouter, UploadFile, File, HTTPException, Form
from fastapi.responses import JSONResponse, FileResponse
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa
from cryptography.hazmat.primitives.asymmetric import utils
from cryptography.exceptions import InvalidSignature

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Константи
UPLOAD_DIR = Path("uploads")
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

PRIVATE_KEY_FILE = UPLOAD_DIR / "dss_private.pem"
PUBLIC_KEY_FILE = UPLOAD_DIR / "dss_public.pem"
SIGNATURE_FILE = UPLOAD_DIR / "dss_signature.txt"

CHUNK_SIZE = 8192

# Підтримувані алгоритми хешування
HASH_ALGOS = {
    "sha1": hashes.SHA1,
    "sha256": hashes.SHA256,
    "sha384": hashes.SHA384,
    "sha512": hashes.SHA512,
}

router = APIRouter(prefix="/dss", tags=["Лаба 5 — DSS"])


class DSSService:
    """Сервіс для роботи з цифровими підписами DSS"""

    def __init__(self):
        """Ініціалізація DSSService"""
        pass

    @staticmethod
    def get_hash_algo(name: str):
        """Отримання алгоритму хешування за назвою"""
        algo_cls = HASH_ALGOS.get(name.lower())
        if not algo_cls:
            raise ValueError(f"Непідтримуваний алгоритм хешування: {name}")
        return algo_cls()

    @staticmethod
    def hash_bytes(data: bytes, algo_name: str = "sha256") -> bytes:
        """Хешування байтів"""
        algo = DSSService.get_hash_algo(algo_name)
        h = hashes.Hash(algo)
        h.update(data)
        return h.finalize()

    @staticmethod
    def hash_file(path: str, algo_name: str = "sha256") -> bytes:
        """Хешування файлу по блоках"""
        algo = DSSService.get_hash_algo(algo_name)
        h = hashes.Hash(algo)
        with open(path, "rb") as f:
            while True:
                chunk = f.read(CHUNK_SIZE)
                if not chunk:
                    break
                h.update(chunk)
        return h.finalize()

    def generate_keys(
            self,
            key_size: int,
            priv_path: Path,
            pub_path: Path,
            password: Optional[str] = None
    ) -> Tuple[bool, str]:
        """Генерація пари ключів DSA"""
        try:
            logger.info(f"Генерація DSA ключів: {key_size} біт, приватний={priv_path}, публічний={pub_path}")

            if key_size not in (1024, 2048, 3072):
                return False, "Розмір ключа DSA має бути 1024, 2048 або 3072 біт"

            # Генерація приватного ключа
            private_key = dsa.generate_private_key(key_size=key_size)
            public_key = private_key.public_key()

            # Налаштування шифрування приватного ключа
            pwd = password.encode("utf-8") if password else None
            encryption = (
                serialization.BestAvailableEncryption(pwd)
                if pwd
                else serialization.NoEncryption()
            )

            # Збереження приватного ключа
            priv_path.write_bytes(
                private_key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=encryption,
                )
            )

            # Збереження публічного ключа
            pub_path.write_bytes(
                public_key.public_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo,
                )
            )

            logger.info(f"Ключі DSA успішно згенеровано: {priv_path} та {pub_path}")
            return True, f"Ключі DSA успішно згенеровано:\nПриватний ключ: {priv_path}\nПублічний ключ: {pub_path}"

        except Exception as e:
            logger.error(f"Помилка генерації ключів DSA: {e}")
            return False, f"Помилка генерації ключів: {str(e)}"

    def load_private_key(self, priv_path: Path, password: Optional[str] = None):
        """Завантаження приватного ключа з файлу"""
        if not priv_path.exists():
            raise FileNotFoundError(f"Приватний ключ не знайдено: {priv_path}")

        pwd = password.encode("utf-8") if password else None
        data = priv_path.read_bytes()

        try:
            return serialization.load_pem_private_key(data, password=pwd)
        except Exception as e:
            raise ValueError(f"Не вдалося завантажити приватний ключ: {str(e)}")

    def load_public_key(self, pub_path: Path):
        """Завантаження публічного ключа з файлу"""
        if not pub_path.exists():
            raise FileNotFoundError(f"Публічний ключ не знайдено: {pub_path}")

        data = pub_path.read_bytes()
        return serialization.load_pem_public_key(data)

    def sign_string(
            self,
            message: str,
            priv_path: Path,
            password: Optional[str] = None,
            hash_algo: str = "sha256"
    ) -> Tuple[bool, str]:
        """Підписування текстового рядка"""
        try:
            logger.info(f"Підписування рядка з приватним ключем: {priv_path}")

            # Завантаження приватного ключа
            private_key = self.load_private_key(priv_path, password)

            # Перетворення в байти та підпис
            data = message.encode("utf-8")
            algo = self.get_hash_algo(hash_algo)
            signature = private_key.sign(data, algo)

            # Конвертація в hex
            sig_hex = binascii.hexlify(signature).decode("ascii")
            message_hash = self.hash_bytes(data, hash_algo).hex()

            # Збереження підпису у файл
            SIGNATURE_FILE.write_text(sig_hex)

            logger.info("Рядок успішно підписано")
            result = (f"Рядок успішно підписано:\n"
                      f"Повідомлення: {message}\n"
                      f"Хеш: {message_hash} ({hash_algo.upper()})\n"
                      f"Підпис (hex): {sig_hex}\n"
                      f"Підпис збережено у: {SIGNATURE_FILE.name}")

            return True, result

        except Exception as e:
            logger.error(f"Помилка підписування рядка: {e}")
            return False, f"Помилка підписування рядка: {str(e)}"

    def sign_file(
            self,
            file_path: Path,
            priv_path: Path,
            password: Optional[str] = None,
            hash_algo: str = "sha256"
    ) -> Tuple[bool, str, Optional[str]]:
        """Підписування файлу"""
        try:
            if not file_path.exists():
                return False, f"Файл не знайдено: {file_path}", None

            logger.info(f"Підписування файлу: {file_path}")

            # Завантаження приватного ключа
            private_key = self.load_private_key(priv_path, password)

            # Хешування файлу
            digest = self.hash_file(str(file_path), hash_algo)
            algo = self.get_hash_algo(hash_algo)

            # Підпис з Prehashed (для файлів)
            signature = private_key.sign(digest, utils.Prehashed(algo))
            sig_hex = binascii.hexlify(signature).decode("ascii")

            # Збереження підпису у файл
            signature_file = file_path.parent / f"{file_path.name}.sig"
            signature_file.write_text(sig_hex)

            logger.info(f"Файл успішно підписано: {file_path}")
            result = (f"Файл підписано успішно:\n"
                      f"Файл: {file_path.name}\n"
                      f"Хеш: {digest.hex()} ({hash_algo.upper()})\n"
                      f"Підпис (hex): {sig_hex}\n"
                      f"Файл підпису: {signature_file.name}")

            return True, result, sig_hex

        except Exception as e:
            logger.error(f"Помилка підписування файлу: {e}")
            return False, f"Помилка підписування файлу: {str(e)}", None

    def verify_string(
            self,
            message: str,
            signature_hex: str,
            pub_path: Path,
            hash_algo: str = "sha256"
    ) -> Tuple[bool, str]:
        """Перевірка підпису текстового рядка"""
        try:
            logger.info(f"Перевірка підпису рядка з публічним ключем: {pub_path}")

            # Завантаження публічного ключа
            public_key = self.load_public_key(pub_path)

            # Підготовка даних
            data = message.encode("utf-8")
            algo = self.get_hash_algo(hash_algo)

            # Декодування hex підпису
            try:
                signature = binascii.unhexlify(signature_hex)
            except binascii.Error:
                return False, "Невірний формат hex підпису"

            # Перевірка підпису
            try:
                public_key.verify(signature, data, algo)
                message_hash = self.hash_bytes(data, hash_algo).hex()
                logger.info("Підпис рядка валідний")
                result = (f"✓ ВЕРИФІКОВАНО – підпис валідний для повідомлення.\n"
                          f"Хеш використано: {hash_algo.upper()} ; digest = {message_hash}")
                return True, result
            except InvalidSignature:
                message_hash = self.hash_bytes(data, hash_algo).hex()
                logger.info("Підпис рядка невалідний")
                result = (f"✗ НЕ ВЕРИФІКОВАНО – підпис НЕВАЛІДНИЙ для повідомлення.\n"
                          f"Хеш використано: {hash_algo.upper()} ; digest = {message_hash}")
                return False, result

        except Exception as e:
            logger.error(f"Помилка перевірки підпису рядка: {e}")
            return False, f"Помилка перевірки підпису рядка: {str(e)}"

    def verify_file(
            self,
            file_path: Path,
            signature_hex: str,
            pub_path: Path,
            hash_algo: str = "sha256"
    ) -> Tuple[bool, str]:
        """Перевірка підпису файлу"""
        try:
            if not file_path.exists():
                return False, f"Файл не знайдено: {file_path}"

            logger.info(f"Перевірка підпису файлу: {file_path}")

            # Завантаження публічного ключа
            public_key = self.load_public_key(pub_path)

            # Декодування hex підпису
            try:
                signature = binascii.unhexlify(signature_hex)
            except binascii.Error:
                return False, "Невірний формат hex підпису"

            # Хешування файлу
            digest = self.hash_file(str(file_path), hash_algo)
            algo = self.get_hash_algo(hash_algo)

            # Перевірка підпису з Prehashed
            try:
                public_key.verify(signature, digest, utils.Prehashed(algo))
                logger.info(f"Підпис файлу валідний: {file_path}")
                result = (f"✓ ВЕРИФІКОВАНО – підпис валідний для файлу '{file_path.name}'.\n"
                          f"Хеш використано: {hash_algo.upper()} ; digest = {digest.hex()}")
                return True, result
            except InvalidSignature:
                logger.info(f"Підпис файлу невалідний: {file_path}")
                result = (f"✗ НЕ ВЕРИФІКОВАНО – підпис НЕВАЛІДНИЙ для файлу '{file_path.name}'.\n"
                          f"Хеш використано: {hash_algo.upper()} ; digest = {digest.hex()}")
                return False, result

        except Exception as e:
            logger.error(f"Помилка перевірки підпису файлу: {e}")
            return False, f"Помилка перевірки підпису файлу: {str(e)}"


# Ініціалізація сервісу
dss_service = DSSService()


# === ENDPOINTS ===

@router.post("/generate-keys")
async def generate_keys(
        key_size: int = Form(2048),
        password: Optional[str] = Form(None)
):
    """
    Генерація пари ключів DSA
    - key_size: 1024, 2048 або 3072 біт
    - password: опціональний пароль для захисту приватного ключа
    """
    success, message = dss_service.generate_keys(
        key_size=key_size,
        priv_path=PRIVATE_KEY_FILE,
        pub_path=PUBLIC_KEY_FILE,
        password=password
    )

    if not success:
        raise HTTPException(status_code=400, detail=message)

    return {
        "success": True,
        "message": message,
        "details": {
            "private_key": PRIVATE_KEY_FILE.name,
            "public_key": PUBLIC_KEY_FILE.name,
            "protected": bool(password),
            "key_size": key_size
        }
    }


@router.get("/keys/private")
async def download_private_key():
    """Завантаження приватного ключа"""
    if not PRIVATE_KEY_FILE.exists():
        raise HTTPException(status_code=404, detail="Приватний ключ не знайдено. Спочатку згенеруйте ключі.")

    return FileResponse(
        path=PRIVATE_KEY_FILE,
        filename="dss_private.pem",
        media_type="application/x-pem-file"
    )


@router.get("/keys/public")
async def download_public_key():
    """Завантаження публічного ключа"""
    if not PUBLIC_KEY_FILE.exists():
        raise HTTPException(status_code=404, detail="Публічний ключ не знайдено. Спочатку згенеруйте ключі.")

    return FileResponse(
        path=PUBLIC_KEY_FILE,
        filename="dss_public.pem",
        media_type="application/x-pem-file"
    )


@router.post("/upload-private-key")
async def upload_private_key(file: UploadFile = File(...)):
    """Завантаження приватного ключа з файлу"""
    try:
        content = await file.read()
        PRIVATE_KEY_FILE.write_bytes(content)

        # Перевірка валідності ключа
        try:
            serialization.load_pem_private_key(content, password=None)
        except:
            # Можливо захищений паролем - це OK
            pass

        return {
            "success": True,
            "message": f"Приватний ключ завантажено: {PRIVATE_KEY_FILE.name}"
        }
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Помилка завантаження ключа: {str(e)}")


@router.post("/upload-public-key")
async def upload_public_key(file: UploadFile = File(...)):
    """Завантаження публічного ключа з файлу"""
    try:
        content = await file.read()
        PUBLIC_KEY_FILE.write_bytes(content)

        # Перевірка валідності ключа
        serialization.load_pem_public_key(content)

        return {
            "success": True,
            "message": f"Публічний ключ завантажено: {PUBLIC_KEY_FILE.name}"
        }
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Помилка завантаження ключа: {str(e)}")


@router.post("/sign/string")
async def sign_string(
        message: str = Form(...),
        password: Optional[str] = Form(None)
):
    """
    Підписування текстового рядка
    - message: текст для підпису
    - password: пароль для приватного ключа (якщо є)
    """
    if not PRIVATE_KEY_FILE.exists():
        raise HTTPException(status_code=400, detail="Приватний ключ не знайдено. Спочатку згенеруйте ключі.")

    # Завжди використовуємо SHA-256
    algorithm = "sha256"

    success, result = dss_service.sign_string(
        message=message,
        priv_path=PRIVATE_KEY_FILE,
        password=password,
        hash_algo=algorithm
    )

    if not success:
        raise HTTPException(status_code=400, detail=result)

    # Витягуємо hex підпис та хеш
    lines = result.split('\n')
    sig_hex = ""
    hash_value = ""

    for line in lines:
        if line.startswith("Підпис (hex):"):
            sig_hex = line.split(": ")[1]
        elif line.startswith("Хеш:"):
            hash_value = line.split(": ")[1].split(" ")[0]

    return {
        "success": True,
        "message": "Рядок успішно підписано",
        "signature_hex": sig_hex,
        "hash_sha256": hash_value,
        "algorithm": algorithm.upper()
    }


@router.post("/verify/string")
async def verify_string(
        message: str = Form(...),
        signature_hex: str = Form(...)
):
    """
    Перевірка підпису текстового рядка
    - message: оригінальний текст
    - signature_hex: підпис у hex форматі
    """
    if not PUBLIC_KEY_FILE.exists():
        raise HTTPException(status_code=400,
                            detail="Публічний ключ не знайдено. Спочатку згенеруйте або завантажте ключі.")

    # Завжди використовуємо SHA-256
    algorithm = "sha256"

    success, result = dss_service.verify_string(
        message=message,
        signature_hex=signature_hex,
        pub_path=PUBLIC_KEY_FILE,
        hash_algo=algorithm
    )

    return {
        "success": success,
        "status": "valid" if success else "invalid",
        "result": result,
        "algorithm": algorithm.upper()
    }


@router.post("/sign/file")
async def sign_file(
        file: UploadFile = File(...),
        password: Optional[str] = Form(None)
):
    """
    Підписування файлу
    - file: файл для підпису
    - password: пароль для приватного ключа (якщо є)
    """
    if not PRIVATE_KEY_FILE.exists():
        raise HTTPException(status_code=400, detail="Приватний ключ не знайдено. Спочатку згенеруйте ключі.")

    # Збереження файлу
    file_path = UPLOAD_DIR / file.filename
    file_path.write_bytes(await file.read())

    # Завжди використовуємо SHA-256
    algorithm = "sha256"

    try:
        success, result, sig_hex = dss_service.sign_file(
            file_path=file_path,
            priv_path=PRIVATE_KEY_FILE,
            password=password,
            hash_algo=algorithm
        )

        if not success:
            file_path.unlink(missing_ok=True)
            raise HTTPException(status_code=400, detail=result)

        # Файл підпису (.sig.hex)
        signature_filename = f"{file.filename}.sig.hex"
        signature_path = UPLOAD_DIR / signature_filename
        signature_path.write_text(sig_hex)

        # Повертаємо файл підпису
        return FileResponse(
            path=signature_path,
            filename=signature_filename,
            media_type="text/plain"
        )

    except HTTPException:
        raise
    except Exception as e:
        if file_path.exists():
            file_path.unlink(missing_ok=True)
        raise HTTPException(status_code=500, detail=f"Помилка: {str(e)}")


@router.post("/download-signature")
async def download_signature(filename: str = Form(...)):
    """Завантаження файлу підпису"""
    signature_file = UPLOAD_DIR / f"{filename}.sig.hex"

    if not signature_file.exists():
        # Спробуємо без .hex
        signature_file = UPLOAD_DIR / f"{filename}.sig"

    if not signature_file.exists():
        raise HTTPException(status_code=404, detail="Файл підпису не знайдено")

    return FileResponse(
        path=signature_file,
        filename=signature_file.name,
        media_type="text/plain"
    )


@router.post("/verify_file")
async def verify_file(
        file: UploadFile = File(...),
        signature_hex: str = Form(...),
        algorithm: str = Form("sha256")
):
    """
    Перевірка підпису файлу
    - file: оригінальний файл
    - signature_hex: підпис у hex форматі
    - algorithm: sha1, sha256, sha384, sha512
    """
    if not PUBLIC_KEY_FILE.exists():
        raise HTTPException(status_code=400,
                            detail="Публічний ключ не знайдено. Спочатку згенеруйте або завантажте ключі.")

    # Збереження файлу
    file_path = UPLOAD_DIR / f"verify_{file.filename}"
    file_path.write_bytes(await file.read())

    try:
        success, result = dss_service.verify_file(
            file_path=file_path,
            signature_hex=signature_hex,
            pub_path=PUBLIC_KEY_FILE,
            hash_algo=algorithm
        )

        file_path.unlink(missing_ok=True)

        return {
            "success": success,
            "message": result,
            "valid": success,
            "algorithm": algorithm.upper(),
            "file": file.filename
        }

    except Exception as e:
        file_path.unlink(missing_ok=True)
        raise HTTPException(status_code=400, detail=f"Помилка: {str(e)}")


@router.post("/verify/file")
async def verify_file(
        file: UploadFile = File(...),
        signature_file: UploadFile = File(...)
):
    """
    Перевірка підпису файлу за допомогою файлу підпису
    - file: оригінальний файл
    - signature_file: файл з підписом (hex формат)
    """
    if not PUBLIC_KEY_FILE.exists():
        raise HTTPException(status_code=400, detail="Публічний ключ не знайдено.")

    # Збереження файлів
    file_path = UPLOAD_DIR / f"verify_{file.filename}"
    file_path.write_bytes(await file.read())

    sig_content = (await signature_file.read()).decode('utf-8').strip()

    # Завжди використовуємо SHA-256
    algorithm = "sha256"

    try:
        success, result = dss_service.verify_file(
            file_path=file_path,
            signature_hex=sig_content,
            pub_path=PUBLIC_KEY_FILE,
            hash_algo=algorithm
        )

        file_path.unlink(missing_ok=True)

        return {
            "success": success,
            "status": "valid" if success else "invalid",
            "result": result,
            "algorithm": algorithm.upper(),
            "file": file.filename
        }

    except Exception as e:
        file_path.unlink(missing_ok=True)
        raise HTTPException(status_code=400, detail=f"Помилка: {str(e)}")


@router.get("/signature-info")
async def get_signature_info():
    """Отримання інформації про останній збережений підпис"""
    if not SIGNATURE_FILE.exists():
        raise HTTPException(status_code=404, detail="Файл підпису не знайдено")

    sig_hex = SIGNATURE_FILE.read_text().strip()

    return {
        "signature_hex": sig_hex,
        "signature_file": SIGNATURE_FILE.name,
        "length": len(sig_hex)
    }


# Видалити старі непотрібні ендпоінти
@router.post("/verify_file")
async def verify_file_deprecated(
        file: UploadFile = File(...),
        signature_hex: str = Form(...),
        algorithm: str = Form("sha256")
):
    """DEPRECATED: Використовуйте /verify/file"""
    raise HTTPException(status_code=410, detail="Використовуйте /verify/file замість цього ендпоінту")
