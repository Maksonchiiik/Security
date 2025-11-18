import math
import random
from typing import Tuple, Optional

class LinearCongruentialGenerator:
    """Генератор лінійного конгруентного методу (LCG)."""
    def __init__(self, a: int, c: int, m: int, seed: int):
        self.a = a
        self.c = c
        self.m = m
        self.x = seed
        self.initial_seed = seed
        self.generated_values = []

    def next(self) -> int:
        """Генерує наступне число і оновлює внутрішній стан (self.x)."""
        self.x = (self.a * self.x + self.c) % self.m
        return self.x

    def generate_stream(self, count: int):
        """Легкий генератор, який НЕ зберігає значення."""
        current_x = self.initial_seed
        for _ in range(count):
            current_x = (self.a * current_x + self.c) % self.m
            yield current_x

    def reset(self):
        """Скидає генератор до початкового значення."""
        self.x = self.initial_seed
        self.generated_values = []

    def find_period(self, max_iterations: int = 100000) -> Tuple[Optional[int], int]:
        """Знаходить період послідовності."""
        self.reset()
        values_seen = {self.initial_seed: 0}
        current_x = self.initial_seed
        count = 1

        while count < max_iterations:
            current_x = (self.a * current_x + self.c) % self.m
            if current_x in values_seen:
                period = count - values_seen[current_x]
                return period, count

            values_seen[current_x] = count
            count += 1

        return None, count


def gcd_euclidean(a: int, b: int) -> int:
    """Обчислює найбільший спільний дільник (НСД) за допомогою алгоритму Евкліда."""
    while b:
        a, b = b, a % b
    return a


def estimate_pi_cesaro(generator_func, num_pairs: int, m: int) -> Tuple[float, float, int]:
    """Оцінює число π, використовуючи метод Чезаро."""
    coprime_count = 0

    for _ in range(num_pairs):
        a = generator_func()
        b = generator_func()

        if a == 0 or b == 0:
            continue

        if gcd_euclidean(a, b) == 1:
            coprime_count += 1

    if num_pairs == 0:
        return 0.0, 0.0, 0

    probability = coprime_count / num_pairs
    pi_estimate = math.sqrt(6 / probability) if probability > 0 else 0.0

    return pi_estimate, probability, coprime_count
