import math
import os
import random
from fastapi import APIRouter, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

# Імпорт логіки (DIP: залежність від lcg_utils)
from lcg import LinearCongruentialGenerator, estimate_pi_cesaro

MAX_NUMBERS_IN_JSON = 1000

class LCGParameters(BaseModel):
    a: int = Field(..., ge=1, description="Множник (a)")
    c: int = Field(..., ge=0, description="Приріст (c)")
    m: int = Field(..., ge=2, description="Модуль (m)")
    seed: int = Field(..., ge=0, description="Початкове значення (seed)")
    count: int = Field(default=20, ge=1, description="Кількість чисел для генерації")
    num_pairs: int = Field(default=1000, ge=100, le=100000, description="Кількість пар для методу Чезаро")


# --- ROUTER ІНІЦІАЛІЗАЦІЯ (SOLID: Interface Segregation) ---
router = APIRouter(prefix="/api/lcg", tags=["LCG Генератор та Аналіз"])


@router.post("/generate")
async def generate_numbers(params: LCGParameters) -> dict:
    #  (Логіка LCG генерації з вашого оригінального коду)
    try:
        if params.a >= params.m:
            raise HTTPException(status_code=400, detail="Множник (a) повинен бути менше модуля (m)")
        if params.seed >= params.m:
            raise HTTPException(status_code=400, detail="Початкове значення (seed) повинно бути менше модуля (m)")

        lcg = LinearCongruentialGenerator(params.a, params.c, params.m, params.seed)

        if params.count <= MAX_NUMBERS_IN_JSON:
            numbers = []
            lcg.reset()
            for _ in range(params.count):
                numbers.append(lcg.next())

            return {
                "numbers": numbers,
                "filename": "randomnums.txt",
                "parameters": params.model_dump(exclude={"count", "num_pairs"}),
                "statistics": {
                    "count": len(numbers),
                    "min_value": min(numbers) if numbers else 0,
                    "max_value": max(numbers) if numbers else 0,
                    "first": numbers[0] if numbers else None,
                    "last": numbers[-1] if numbers else None
                },
                "download_link": None,
                "note": None
            }
        else:
            lcg.reset()
            # Обчислення статистики для великих обсягів
            first_num = lcg.next()
            min_val = first_num
            max_val = first_num
            last_num = first_num

            # Створюємо новий LCG, що продовжує з поточного стану, щоб перебрати решту
            lcg_stats = LinearCongruentialGenerator(params.a, params.c, params.m, lcg.x)

            for num in lcg_stats.generate_stream(params.count - 1):
                min_val = min(min_val, num)
                max_val = max(max_val, num)
                last_num = num

            return {
                "numbers": [first_num, last_num],
                "filename": "randomnums.txt",
                "parameters": params.model_dump(exclude={"count", "num_pairs"}),
                "statistics": {
                    "count": params.count,
                    "min_value": min_val,
                    "max_value": max_val,
                    "first": first_num,
                    "last": last_num,
                },
                "download_link": f"/api/lcg/download_numbers?a={params.a}&c={params.c}&m={params.m}&seed={params.seed}&count={params.count}",
                "note": f"Згенеровано {params.count} чисел, але для відображення показано лише перше та останнє. Використовуйте посилання для скачування повного файлу."
            }

    except Exception as e:
        if isinstance(e, HTTPException): raise
        raise HTTPException(status_code=400, detail=f"Помилка генерації: {str(e)}")


@router.get("/download_numbers")
async def download_numbers(a: int, c: int, m: int, seed: int, count: int):
    # ... (Логіка скачування з вашого оригінального коду) ...
    if a >= m or seed >= m or m < 2 or a < 1 or c < 0 or seed < 0 or count < 1:
        raise HTTPException(status_code=400, detail="Некоректні параметри LCG або кількість чисел")

    lcg = LinearCongruentialGenerator(a, c, m, seed)

    def number_streamer():
        lcg.x = lcg.initial_seed
        for num in lcg.generate_stream(count):
            yield f"{num}\n"

    return StreamingResponse(
        number_streamer(),
        media_type="text/plain",
        headers={
            "Content-Disposition": f"attachment; filename=lcg_numbers_{count}.txt"
        }
    )


@router.post("/analyze_period")
async def analyze_period(params: LCGParameters) -> dict:
    # ... (Логіка аналізу періоду з вашого оригінального коду) ...
    try:
        if params.a >= params.m:
            raise HTTPException(status_code=400, detail="Множник (a) повинен бути менше модуля (m)")
        if params.seed >= params.m:
            raise HTTPException(status_code=400, detail="Початкове значення (seed) повинно бути менше модуля (m)")

        lcg = LinearCongruentialGenerator(params.a, params.c, params.m, params.seed)
        period, iterations = lcg.find_period(max_iterations=params.m * 2 + 1000)

        is_optimal = period == params.m if period else False
        quality_assessment = "невизначена"

        if period:
            if period == params.m:
                quality_assessment = "оптимальна"
            elif period > params.m // 2:
                quality_assessment = "прийнятна"
            else:
                quality_assessment = "низька"

        crypto_suitable = False
        crypto_reason = "Короткий період"

        if period and period > params.m // 2 and params.m > 10000:
            crypto_suitable = True
            crypto_reason = "Прийнятні параметри, але все ще передбачуваний"
        elif period and period == params.m and params.m > 65535:
            crypto_suitable = True
            crypto_reason = "Оптимальний період та достатній модуль"

        return {
            "period": period,
            "iterations": iterations,
            "is_optimal": is_optimal,
            "max_possible_period": params.m,
            "period_percentage": (period / params.m * 100) if period else 0.0,
            "quality_assessment": quality_assessment,
            "crypto_analysis": {
                "suitable": crypto_suitable,
                "reason": crypto_reason,
                "modulus_size": params.m,
                "period_ratio": (period / params.m) if period else 0.0
            },
            "parameters": {"a": params.a, "c": params.c, "m": params.m, "seed": params.seed}
        }

    except Exception as e:
        if isinstance(e, HTTPException): raise
        raise HTTPException(status_code=400, detail=f"Помилка аналізу періоду: {str(e)}")


@router.post("/estimate_pi")
async def estimate_pi(params: LCGParameters) -> dict:
    # ... (Логіка оцінки PI з вашого оригінального коду) ...
    try:
        if params.a >= params.m or params.seed >= params.m or params.num_pairs < 100:
            raise HTTPException(status_code=400, detail="Некоректні параметри або кількість пар")

        # 1. Тест LCG
        lcg = LinearCongruentialGenerator(params.a, params.c, params.m, params.seed)
        pi_lcg, prob_lcg, coprime_lcg = estimate_pi_cesaro(lcg.next, params.num_pairs, params.m)

        # 2. Тест Системного генератора (використовуємо [0, m-1])
        pi_sys, prob_sys, coprime_sys = estimate_pi_cesaro(
            lambda: random.randint(0, params.m - 1), params.num_pairs, params.m
        )

        lcg_error = abs(pi_lcg - math.pi)
        sys_error = abs(pi_sys - math.pi)

        better_generator = "lcg" if lcg_error < sys_error else "system"
        quality_assessment = "відмінна" if lcg_error < 0.01 else (
            "хороша" if lcg_error < 0.1 else ("прийнятна" if lcg_error < 0.5 else "низька"))

        return {
            "lcg": {"pi_estimate": pi_lcg, "probability": prob_lcg, "coprime_count": coprime_lcg, "error": lcg_error,
                    "error_percentage": (lcg_error / math.pi * 100)},
            "system": {"pi_estimate": pi_sys, "probability": prob_sys, "coprime_count": coprime_sys, "error": sys_error,
                       "error_percentage": (sys_error / math.pi * 100)},
            "true_pi": math.pi,
            "comparison": {"better_generator": better_generator,
                           "lcg_vs_system": "кращий" if better_generator == "lcg" else "гірший",
                           "error_difference": abs(lcg_error - sys_error)},
            "quality_assessment": quality_assessment,
            "test_parameters": {"num_pairs": params.num_pairs, "expected_coprime_ratio": 6 / (math.pi ** 2)},
            "parameters": {"a": params.a, "c": params.c, "m": params.m, "seed": params.seed}
        }

    except Exception as e:
        if isinstance(e, HTTPException): raise
        raise HTTPException(status_code=400, detail=f"Помилка оцінки π: {str(e)}")


@router.get("/default_parameters")
async def get_default_parameters() -> dict:
    """Повертає набір відомих параметрів LCG."""
    return {
        "lehmer_original": {"a": 27, "c": 13, "m": 65535, "seed": 128,
                            "description": "Оригінальні параметри алгоритму Лемера (Короткий період)"},
        "park_miller": {"a": 16807, "c": 0, "m": 2147483647, "seed": 1,
                        "description": "Стандартні параметри Park-Miller (Довгий період, m=2^31-1)"},
        "numerical_recipes": {"a": 1664525, "c": 1013904223, "m": 4294967296, "seed": 12345,
                              "description": "Параметри з Numerical Recipes (Дуже довгий період, m=2^32)"},
        "test_small": {"a": 5, "c": 3, "m": 16, "seed": 1,
                       "description": "Малі параметри для тестування (Дуже короткий період)"}
    }
