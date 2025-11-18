import os
import time
import hashlib
from typing import List
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.backends import default_backend

# Клас MD5 (заміна на hashlib, якщо ваш MD5 недоступний)
class MD5:
    def __init__(self):
        self.hasher = hashlib.md5()

    def update(self, data: bytes):
        self.hasher.update(data)

    def digest(self) -> bytes:
        return self.hasher.digest()

# Ваша реалізація RC5 (без змін)
class LinearCongruentialGenerator:
    def __init__(self, a: int, c: int, m: int, seed: int):
        self.a, self.c, self.m, self.x = a, c, m, seed

    def next(self) -> int:
        self.x = (self.a * self.x + self.c) % self.m
        return self.x

RC5_P = 0xB7E15163
RC5_Q = 0x9E3779B9

class PaddingService:
    @staticmethod
    def pad(data: bytes, block_size: int) -> bytes:
        padding_len = block_size - (len(data) % block_size)
        padding = bytes([padding_len] * padding_len)
        return data + padding

    @staticmethod
    def unpad(data: bytes) -> bytes:
        if not data: return b''
        padding_len = data[-1]
        if padding_len == 0 or padding_len > len(data): raise ValueError("Невірний або пошкоджений padding.")
        if data[-padding_len:] != bytes([padding_len] * padding_len): raise ValueError(
            "Невірний або пошкоджений padding.")
        return data[:-padding_len]

class IVGenerator:
    def __init__(self, block_size: int, seed: int):
        self.lcg = LinearCongruentialGenerator(a=1664525, c=1013904223, m=2 ** 32, seed=seed)
        self.BLOCK_SIZE = block_size
        self.INT_SIZE = 4

    def generate_iv(self) -> bytes:
        iv_bytes = b''
        num_ints = (self.BLOCK_SIZE + self.INT_SIZE - 1) // self.INT_SIZE
        for _ in range(num_ints):
            rand_int = self.lcg.next()
            iv_bytes += rand_int.to_bytes(self.INT_SIZE, byteorder='little')
        return iv_bytes[:self.BLOCK_SIZE]

class KeyDerivationService:
    @staticmethod
    def _hash_md5(data: bytes) -> bytes:
        hasher = MD5()
        hasher.update(data)
        return hasher.digest()

    @classmethod
    def derive_key(cls, password_phrase: str, key_length_bits: int) -> bytes:
        P = password_phrase.encode('utf-8')
        H_P = cls._hash_md5(P)  # 128 біт (16 байт)
        if key_length_bits == 64:
            key = H_P[8:]
        elif key_length_bits == 256:
            H_H_P = cls._hash_md5(H_P)
            key = H_P + H_H_P
        else:
            raise ValueError("Непідтримувана довжина ключа.")
        return key

class RC5Core:
    def __init__(self, key: bytes, R: int = 12, W: int = 32):
        self.W = W
        self.R = R
        self.BLOCK_SIZE = W * 2 // 8
        self.T = 2 * (R + 1)
        self.W_BYTES = W // 8
        self.MASK_W = (1 << W) - 1
        self.S = self._key_schedule(key)

    def _rotate_left(self, val: int, shift: int) -> int:
        shift = shift % self.W
        return ((val << shift) | (val >> (self.W - shift))) & self.MASK_W

    def _rotate_right(self, val: int, shift: int) -> int:
        shift = shift % self.W
        return ((val >> shift) | (val << (self.W - shift))) & self.MASK_W

    def _key_schedule(self, key: bytes) -> List[int]:
        S = [(RC5_P + i * RC5_Q) & self.MASK_W for i in range(self.T)]
        L = []
        for i in range(0, len(key), self.W_BYTES):
            word = int.from_bytes(key[i:i + self.W_BYTES], byteorder='little')
            L.append(word)
        c = len(L)
        A, B = 0, 0
        i, j = 0, 0
        N = 3 * max(self.T, c)
        for _ in range(N):
            A = self._rotate_left((S[i] + A + B), 3)
            S[i] = A
            B = self._rotate_left((L[j] + A + B), (A + B) & self.MASK_W)
            L[j] = B
            i = (i + 1) % self.T
            j = (j + 1) % c
        return S

    def encrypt_block(self, plaintext_block: bytes) -> bytes:
        A = int.from_bytes(plaintext_block[:self.W_BYTES], byteorder='little')
        B = int.from_bytes(plaintext_block[self.W_BYTES:], byteorder='little')
        A = (A + self.S[0]) & self.MASK_W
        B = (B + self.S[1]) & self.MASK_W
        for i in range(1, self.R + 1):
            A = (A ^ B)
            A = self._rotate_left(A, B)
            A = (A + self.S[2 * i]) & self.MASK_W
            B = (B ^ A)
            B = self._rotate_left(B, A)
            B = (B + self.S[2 * i + 1]) & self.MASK_W
        return A.to_bytes(self.W_BYTES, 'little') + B.to_bytes(self.W_BYTES, 'little')

    def decrypt_block(self, ciphertext_block: bytes) -> bytes:
        A = int.from_bytes(ciphertext_block[:self.W_BYTES], byteorder='little')
        B = int.from_bytes(ciphertext_block[self.W_BYTES:], byteorder='little')
        for i in range(self.R, 0, -1):
            B = (B - self.S[2 * i + 1]) & self.MASK_W
            B = self._rotate_right(B, A)
            B = (B ^ A)
            A = (A - self.S[2 * i]) & self.MASK_W
            A = self._rotate_right(A, B)
            A = (A ^ B)
        B = (B - self.S[1]) & self.MASK_W
        A = (A - self.S[0]) & self.MASK_W
        return A.to_bytes(self.W_BYTES, 'little') + B.to_bytes(self.W_BYTES, 'little')

class RC5_CBC_FileCipher:
    RC5_BLOCK_SIZE = 8  # 64 біти
    def __init__(self, key: bytes, initial_lcg_seed: int):
        self.cipher_core = RC5Core(key)
        self.iv_generator = IVGenerator(self.RC5_BLOCK_SIZE, initial_lcg_seed)

    def encrypt_file(self, input_filepath: str, output_filepath: str):
        iv = self.iv_generator.generate_iv()
        encrypted_iv = self.cipher_core.encrypt_block(iv)
        current_iv = iv
        with open(input_filepath, 'rb') as infile, open(output_filepath, 'wb') as outfile:
            outfile.write(encrypted_iv)
            while True:
                plaintext_block = infile.read(self.RC5_BLOCK_SIZE)
                is_last_read = len(plaintext_block) < self.RC5_BLOCK_SIZE
                if is_last_read:
                    if not plaintext_block and outfile.tell() > self.RC5_BLOCK_SIZE: break
                    plaintext_block = PaddingService.pad(plaintext_block, self.RC5_BLOCK_SIZE)
                block_xor_iv = bytes(p ^ c for p, c in zip(plaintext_block, current_iv))
                ciphertext_block = self.cipher_core.encrypt_block(block_xor_iv)
                outfile.write(ciphertext_block)
                current_iv = ciphertext_block
                if is_last_read: break

    def decrypt_file(self, input_filepath: str, output_filepath: str):
        decrypted_data = b''
        with open(input_filepath, 'rb') as infile, open(output_filepath, 'wb') as outfile:
            encrypted_iv = infile.read(self.RC5_BLOCK_SIZE)
            if len(encrypted_iv) != self.RC5_BLOCK_SIZE:
                if not encrypted_iv: return
                raise ValueError("Помилка читання: файл занадто короткий або пошкоджений.")
            iv = self.cipher_core.decrypt_block(encrypted_iv)
            current_iv = iv
            while True:
                ciphertext_block = infile.read(self.RC5_BLOCK_SIZE)
                if not ciphertext_block: break
                decrypted_block = self.cipher_core.decrypt_block(ciphertext_block)
                plaintext_block = bytes(d ^ c for d, c in zip(decrypted_block, current_iv))
                current_iv = ciphertext_block
                decrypted_data += plaintext_block
            try:
                unpadded_data = PaddingService.unpad(decrypted_data)
                outfile.write(unpadded_data)
            except ValueError as e:
                raise ValueError(f"Помилка дешифрування: невірний ключ або пошкодження даних. {e}")

# Реалізація RSA
def generate_rsa_keys(private_key_file: str = 'private_key.pem', public_key_file: str = 'public_key.pem'):
    try:
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
            backend=default_backend()
        )
        public_key = private_key.public_key()
        pem_private = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        with open(private_key_file, 'wb') as f:
            f.write(pem_private)
        pem_public = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        with open(public_key_file, 'wb') as f:
            f.write(pem_public)
        return private_key, public_key
    except Exception as e:
        raise RuntimeError(f"Помилка генерації ключів RSA: {e}")

def load_private_key(filename: str = 'private_key.pem'):
    try:
        with open(filename, 'rb') as f:
            pem_data = f.read()
        return serialization.load_pem_private_key(pem_data, password=None, backend=default_backend())
    except Exception as e:
        raise RuntimeError(f"Помилка завантаження приватного ключа: {e}")

def load_public_key(filename: str = 'public_key.pem'):
    try:
        with open(filename, 'rb') as f:
            pem_data = f.read()
        return serialization.load_pem_public_key(pem_data, backend=default_backend())
    except Exception as e:
        raise RuntimeError(f"Помилка завантаження публічного ключа: {e}")

def rsa_encrypt_file(input_file: str, output_file: str, public_key):
    max_block_size = 245  # 2048 біт - 11 байт на OAEP padding
    try:
        with open(input_file, 'rb') as f_in, open(output_file, 'wb') as f_out:
            while True:
                chunk = f_in.read(max_block_size)
                if not chunk:
                    break
                ciphertext = public_key.encrypt(
                    chunk,
                    padding.OAEP(
                        mgf=padding.MGF1(algorithm=hashes.SHA256()),
                        algorithm=hashes.SHA256(),
                        label=None
                    )
                )
                f_out.write(ciphertext)
    except Exception as e:
        raise RuntimeError(f"Помилка шифрування RSA: {e}")

def rsa_decrypt_file(input_file: str, output_file: str, private_key):
    encrypted_block_size = 256  # Розмір зашифрованого блоку для 2048-бітного ключа
    try:
        with open(input_file, 'rb') as f_in, open(output_file, 'wb') as f_out:
            while True:
                chunk = f_in.read(encrypted_block_size)
                if not chunk:
                    break
                if len(chunk) != encrypted_block_size:
                    raise ValueError("Неправильний розмір блоку при дешифруванні")
                plaintext = private_key.decrypt(
                    chunk,
                    padding.OAEP(
                        mgf=padding.MGF1(algorithm=hashes.SHA256()),
                        algorithm=hashes.SHA256(),
                        label=None
                    )
                )
                f_out.write(plaintext)
    except Exception as e:
        raise RuntimeError(f"Помилка дешифрування RSA: {e}")

# Функція для вимірювання часу
def measure_encryption_time(algorithm_func, input_file: str, output_file: str, *args) -> float:
    try:
        start_time = time.time()
        algorithm_func(input_file, output_file, *args)
        return time.time() - start_time
    except Exception as e:
        print(f"Помилка під час вимірювання часу: {e}")
        return float('inf')

# Основна програма
def main():
    # Налаштування файлів
    input_file = 'input.txt'
    rsa_encrypted_file = 'encrypted_rsa.bin'
    rsa_decrypted_file = 'decrypted_rsa.txt'
    rc5_encrypted_file = 'encrypted_rc5.bin'
    rc5_decrypted_file = 'decrypted_rc5.txt'
    private_key_file = 'private_key.pem'
    public_key_file = 'public_key.pem'

    # Створення тестового файлу (1 МБ)
    try:
        with open(input_file, 'wb') as f:
            f.write(os.urandom(1024 * 1024))  # 1 МБ випадкових даних
    except Exception as e:
        print(f"Помилка створення тестового файлу: {e}")
        return

    # Генерація ключів RSA
    print("Генерація ключів RSA...")
    try:
        private_key, public_key = generate_rsa_keys(private_key_file, public_key_file)
    except Exception as e:
        print(f"Не вдалося згенерувати ключі RSA: {e}")
        return

    # Налаштування RC5
    password = "my_secure_password"
    key_length_bits = 256
    rc5_seed = 12345
    try:
        rc5_key = KeyDerivationService.derive_key(password, key_length_bits)
        rc5_cipher = RC5_CBC_FileCipher(rc5_key, rc5_seed)
    except Exception as e:
        print(f"Помилка ініціалізації RC5: {e}")
        return

    # Тестування швидкості RSA
    print("Шифрування RSA...")
    rsa_time = measure_encryption_time(rsa_encrypt_file, input_file, rsa_encrypted_file, public_key)
    if rsa_time == float('inf'):
        print("RSA шифрування не виконано через помилку")
        return
    print(f"Час шифрування RSA: {rsa_time:.4f} секунд")

    # Перевірка дешифрування RSA
    try:
        rsa_decrypt_file(rsa_encrypted_file, rsa_decrypted_file, private_key)
        print("Дешифрування RSA виконано успішно")
    except Exception as e:
        print(f"Помилка дешифрування RSA: {e}")

    # Тестування швидкості RC5
    print("Шифрування RC5...")
    rc5_time = measure_encryption_time(rc5_cipher.encrypt_file, input_file, rc5_encrypted_file)
    if rc5_time == float('inf'):
        print("RC5 шифрування не виконано через помилку")
        return
    print(f"Час шифрування RC5: {rc5_time:.4f} секунд")

    # Перевірка дешифрування RC5
    try:
        rc5_cipher.decrypt_file(rc5_encrypted_file, rc5_decrypted_file)
        print("Дешифрування RC5 виконано успішно")
    except Exception as e:
        print(f"Помилка дешифрування RC5: {e}")

    # Перевірка коректності
    try:
        with open(input_file, 'rb') as f_orig, open(rsa_decrypted_file, 'rb') as f_rsa, open(rc5_decrypted_file, 'rb') as f_rc5:
            orig_data = f_orig.read()
            rsa_data = f_rsa.read()
            rc5_data = f_rc5.read()
            print(f"RSA дешифрування коректне: {orig_data == rsa_data}")
            print(f"RC5 дешифрування коректне: {orig_data == rc5_data}")
    except Exception as e:
        print(f"Помилка перевірки коректності: {e}")

if __name__ == "__main__":
    main()
