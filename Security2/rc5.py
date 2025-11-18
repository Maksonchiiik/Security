from typing import List
from md5 import MD5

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
