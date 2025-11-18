# md5.py
import struct
from typing import List

# --- КРИПТОГРАФІЧНІ КОНСТАНТИ ---
BLOCK_SIZE = 64
MASK = 0xFFFFFFFF
INITIAL_H = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
T = [0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501, 0x698098d8,
     0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340,
     0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x2441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87,
     0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
     0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x4881d05, 0xd9d4d039,
     0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92,
     0xffeff47d, 0x85845dd1, 0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
     0xeb86d391] # ВИПРАВЛЕНО: Синтаксис
S_FLAT = [s_val for cycle in [[7, 12, 17, 22] * 4, [5, 9, 14, 20] * 4, [4, 11, 16, 23] * 4, [6, 10, 15, 21] * 4] for
          s_val in cycle]

def get_index_md5(i: int) -> int:
    if 0 <= i <= 15: return i
    elif 16 <= i <= 31: return (1 + 5 * (i - 16)) % 16
    elif 32 <= i <= 47: return (5 + 3 * (i - 32)) % 16
    elif 48 <= i <= 63: return (7 * (i - 48)) % 16
    raise IndexError("Раунд має бути в діапазоні 0..63")

def left_rotate_md5(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & MASK

def F(B: int, C: int, D: int) -> int: return (B & C) | ((~B) & D)
def G(B: int, C: int, D: int) -> int: return (B & D) | (C & (~D))
def H_func(B: int, C: int, D: int) -> int: return B ^ C ^ D
def I(B: int, C: int, D: int) -> int: return C ^ (B | (~D))

FUNCTIONS = [F, G, H_func, I]

class MD5:
    def __init__(self):
        self.H = INITIAL_H[:]
        self.total_length_bits = 0
        self.buffer = b''

    def _process_block(self, block_512_bit: bytes):
        M = list(struct.unpack('<16I', block_512_bit))
        A, B, C, D = self.H[:]
        for i in range(64):
            f = FUNCTIONS[i // 16]
            temp = A + f(B, C, D) + M[get_index_md5(i)] + T[i]
            temp &= MASK
            temp = B + left_rotate_md5(temp, S_FLAT[i])
            temp &= MASK
            A, B, C, D = D, temp, B, C

        self.H[0] = (self.H[0] + A) & MASK
        self.H[1] = (self.H[1] + B) & MASK
        self.H[2] = (self.H[2] + C) & MASK
        self.H[3] = (self.H[3] + D) & MASK

    def update(self, data: bytes):
        if not isinstance(data, bytes): raise TypeError("MD5 update() очікує байти.")
        self.buffer += data
        self.total_length_bits += len(data) * 8
        while len(self.buffer) >= BLOCK_SIZE:
            self._process_block(self.buffer[:BLOCK_SIZE])
            self.buffer = self.buffer[BLOCK_SIZE:]

    def _padding(self) -> bytes:
        message_length = len(self.buffer)
        padding = self.buffer + b'\x80'
        num_zero_bytes = (56 - (message_length + 1) % BLOCK_SIZE) % BLOCK_SIZE
        padding += b'\x00' * num_zero_bytes
        length_bytes = struct.pack('<Q', self.total_length_bits)
        return padding + length_bytes

    def digest(self) -> bytes:
        """Повертає 16-байтовий хеш (bytes)."""
        final_md5 = MD5()
        final_md5.H = self.H[:]
        final_md5.total_length_bits = self.total_length_bits
        final_md5.buffer = self.buffer
        padded_message = final_md5._padding()
        for i in range(0, len(padded_message), BLOCK_SIZE):
            final_md5._process_block(padded_message[i:i + BLOCK_SIZE])
        return struct.pack('<4I', *final_md5.H)
