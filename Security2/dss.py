# dss_signature_app.py
# Цифровий підпис за стандартом DSS (DSA + SHA-256)
# Використовується бібліотека cryptography

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed
from cryptography.exceptions import InvalidSignature
import binascii
import os
import logging

# Налаштування логування
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Константи
CHUNK_SIZE = 8192
PRIVATE_KEY_FILE = "dss_private.pem"
PUBLIC_KEY_FILE = "dss_public.pem"
SIGNATURE_FILE = "dss_signature.hex"

class DSSService:
    HASH_ALGOS = {
        "sha256": hashes.SHA256,
        "sha384": hashes.SHA384,
        "sha512": hashes.SHA512,
        "sha1": hashes.SHA1,
    }

    @staticmethod
    def get_hash_algo(name: str):
        algo = DSSService.HASH_ALGOS.get(name.lower())
        if not algo:
            raise ValueError(f"Непідтримуваний алгоритм: {name}")
        return algo()

    @staticmethod
    def hash_bytes(data: bytes, algo_name: str = "sha256") -> bytes:
        algo = DSSService.get_hash_algo(algo_name)
        hasher = hashes.Hash(algo)
        hasher.update(data)
        return hasher.finalize()

    @staticmethod
    def hash_file(path: str, algo_name: str = "sha256") -> bytes:
        algo = DSSService.get_hash_algo(algo_name)
        hasher = hashes.Hash(algo)
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(CHUNK_SIZE), b""):
                hasher.update(chunk)
        return hasher.finalize()

    def generate_keys(self, key_size: int = 2048, password: str = None):
        if key_size not in (1024, 2048, 3072, 4096):
            print("Помилка: розмір ключа має бути 1024, 2048, 3072 або 4096")
            return False

        print(f"Генерація DSA ключів ({key_size} біт)...")
        private_key = dsa.generate_private_key(key_size=key_size)
        public_key = private_key.public_key()

        # Збереження приватного ключа (з паролем або без)
        pem_private = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(password.encode()) if password else serialization.NoEncryption()
        )
        with open(PRIVATE_KEY_FILE, "wb") as f:
            f.write(pem_private)

        # Збереження публічного ключа
        pem_public = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        with open(PUBLIC_KEY_FILE, "wb") as f:
            f.write(pem_public)

        print(f"Ключі успішно згенеровано!")
        print(f"   Приватний: {PRIVATE_KEY_FILE} {'(захищений паролем)' if password else ''}")
        print(f"   Публічний: {PUBLIC_KEY_FILE}")
        return True

    def load_private_key(self, path: str = PRIVATE_KEY_FILE, password: str = None):
        with open(path, "rb") as f:
            data = f.read()
        pwd = password.encode() if password else None
        return serialization.load_pem_private_key(data, password=pwd)

    def load_public_key(self, path: str = PUBLIC_KEY_FILE):
        with open(path, "rb") as f:
            return serialization.load_pem_public_key(f.read())

    def sign_string(self, message: str, password: str = None):
        private_key = self.load_private_key(password=password)
        data = message.encode("utf-8")
        signature = private_key.sign(data, hashes.SHA256())
        sig_hex = binascii.hexlify(signature).decode()

        print("\nПідпис рядка успішний:")
        print(f"Повідомлення: {message}")
        print(f"Хеш (SHA-256): {self.hash_bytes(data).hex()}")
        print(f"Підпис (hex): {sig_hex}")

        with open(SIGNATURE_FILE, "w", encoding="utf-8") as f:
            f.write(sig_hex)
        print(f"Підпис збережено у {SIGNATURE_FILE}")
        return sig_hex

    def sign_file(self, filepath: str, password: str = None):
        if not os.path.exists(filepath):
            print("Файл не знайдено!")
            return

        private_key = self.load_private_key(password=password)
        digest = self.hash_file(filepath)
        signature = private_key.sign(digest, Prehashed(hashes.SHA256()))
        sig_hex = binascii.hexlify(signature).decode()

        sig_file = filepath + ".sig.hex"
        with open(sig_file, "w", encoding="utf-8") as f:
            f.write(sig_hex)

        print(f"\nФайл підписано: {os.path.basename(filepath)}")
        print(f"Хеш (SHA-256): {digest.hex()}")
        print(f"Підпис збережено: {sig_file}")
        return sig_hex

    def verify_string(self, message: str, signature_hex: str):
        try:
            public_key = self.load_public_key()
            signature = binascii.unhexlify(signature_hex)
            data = message.encode("utf-8")
            public_key.verify(signature, data, hashes.SHA256())
            print("ПІДПИС ПРАВИЛЬНИЙ!")
            return True
        except InvalidSignature:
            print("ПІДПИС НЕВІРНИЙ!")
            return False
        except Exception as e:
            print(f"Помилка: {e}")
            return False

    def verify_file(self, filepath: str, sig_hex_path: str):
        if not os.path.exists(filepath) or not os.path.exists(sig_hex_path):
            print("Файл або підпис не знайдено!")
            return

        try:
            public_key = self.load_public_key()
            with open(sig_hex_path, "r") as f:
                sig_hex = f.read().strip()
            signature = binascii.unhexlify(sig_hex)
            digest = self.hash_file(filepath)

            public_key.verify(signature, digest, Prehashed(hashes.SHA256()))
            print(f"ПІДПИС ФАЙЛУ ПРАВИЛЬНИЙ: {os.path.basename(filepath)}")
            return True
        except InvalidSignature:
            print(f"ПІДПИС НЕВІРНИЙ: {os.path.basename(filepath)}")
            return False
        except Exception as e:
            print(f"Помилка перевірки: {e}")
            return False


def main():
    dss = DSSService()

    while True:
        print("\n" + "="*60)
        print("    ЦИФРОВИЙ ПІДПИС ЗА СТАНДАРТОМ DSS (DSA)")
        print("="*60)
        print("1. Згенерувати ключі DSA")
        print("2. Підписати рядок")
        print("3. Підписати файл")
        print("4. Перевірити підпис рядка")
        print("5. Перевірити підпис файлу (з .hex)")
        print("6. Вихід")
        print("-"*60)

        choice = input("Виберіть дію (1-6): ").strip()

        if choice == "1":
            size = int(input("Розмір ключа (1024, 2048, 3072, 4096) [2048]: ") or "2048")
            pwd = input("Пароль для приватного ключа (Enter — без пароля): ").strip() or None
            dss.generate_keys(key_size=size, password=pwd)

        elif choice == "2":
            if not os.path.exists(PRIVATE_KEY_FILE):
                print("Спочатку згенеруйте ключі!")
                continue
            msg = input("Введіть текст для підпису: ")
            pwd = input("Пароль (якщо є): ").strip() or None
            dss.sign_string(msg, pwd)

        elif choice == "3":
            if not os.path.exists(PRIVATE_KEY_FILE):
                print("Спочатку згенеруйте ключі!")
                continue
            path = input("Шлях до файлу: ").strip().strip('"\'')
            pwd = input("Пароль (якщо є): ").strip() or None
            dss.sign_file(path, pwd)

        elif choice == "4":
            if not os.path.exists(PUBLIC_KEY_FILE):
                print("Немає публічного ключа!")
                continue
            msg = input("Введіть оригінальний текст: ")
            sig = input("Вставте підпис (hex): ").strip()
            dss.verify_string(msg, sig)

        elif choice == "5":
            if not os.path.exists(PUBLIC_KEY_FILE):
                print("Немає публічного ключа!")
                continue
            path = input("Шлях до файлу: ").strip().strip('"\'')
            sig_path = input("Шлях до файлу підпису (.hex): ").strip().strip('"\'')
            dss.verify_file(path, sig_path)

        elif choice == "6":
            print("До побачення!")
            break
        else:
            print("Невірний вибір!")


if __name__ == "__main__":
    # Встановити: pip install cryptography
    main()
