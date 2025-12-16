# Руководство встраивания водяных знаков

## Содержание

1. Введение
2. Пространственные методы
3. Частотные методы
4. Криптографические методы
5. Устойчивые методы
6. Анализ качества
7. Примеры использования
8. Best Practices
9. Теория
10. Хранение и интеграция

---

## 1. Введение

### Что такое водяной знак?

Водяной знак - это информация, встроенная в медиа (изображение, аудио, видео)
таким образом, что она незаметна, но остаётся при обработке и может быть
извлечена и верифицирована.

### Применения

- ✓ Защита авторских прав
- ✓ Верификация подлинности
- ✓ Отслеживание распространения
- ✓ Скрытое хранение информации
- ✓ Подпись документов

### Основные характеристики

```
Ёмкость:       Количество информации в битах
Качество:      Видимость искажений (PSNR, SSIM)
Устойчивость:  Выживание после обработки
Скорость:      Время встраивания и извлечения
Безопасность:  Криптографическая стойкость
```

---

## 2. Пространственные методы

### 2.1 LSB (Least Significant Bit)

#### Описание

Встраивание в младшие биты пикселей изображения. Простейший метод.

#### Использование

```python
from watermark import SpatialWatermark
import numpy as np

# Создаём водяной знак
spatial = SpatialWatermark(strength=1.0)
image = np.random.randint(100, 150, (256, 256), dtype=np.uint8)
watermark = "1010" * 1000

# Встраиваем
marked = spatial.embed_lsb(image, watermark)

# Извлекаем
extracted = spatial.extract_lsb(marked, len(watermark))
```

#### Характеристики

| Метрика | Значение |
|---------|----------|
| Ёмкость | 1 бит/пиксель |
| Качество (PSNR) | > 50 дБ |
| Время встраивания | 0.1 мс |
| Устойчивость | Низкая |
| Сложность | Простая |

#### Алгоритм встраивания

```
Для каждого бита водяного знака:
  1. Получить пиксель из изображения
  2. Заменить младший бит на бит водяного знака
  3. Записать обратно
```

#### Преимущества

- ✓ Максимальная ёмкость (1 бит на пиксель)
- ✓ Идеальное качество (PSNR > 50 дБ)
- ✓ Очень быстро
- ✓ Просто реализуется

#### Недостатки

- ✗ Легко удалить сжатием
- ✗ Нестойко к шуму
- ✗ Уязвимо к анализу LSB-плейна

### 2.2 DCT (Discrete Cosine Transform)

#### Описание

Встраивание в коэффициенты DCT трансформации. Более стойко к сжатию.

#### Использование

```python
# Требует scipy
# pip install scipy

freq = FrequencyWatermark(strength=2.0)
image = np.random.randint(100, 150, (512, 512), dtype=np.uint8)
watermark = "1010" * 100

# Встраиваем
marked = freq.embed_dct(image, watermark)

# Извлекаем
extracted = freq.extract_dct(marked, len(watermark))
```

#### Характеристики

| Метрика | Значение |
|---------|----------|
| Ёмкость | Средняя (1 бит на блок) |
| Качество (PSNR) | ~30 дБ |
| Время встраивания | ~50 мс |
| Устойчивость | Средняя |
| Сложность | Средняя |

#### Алгоритм встраивания

```
Для каждого 8x8 блока:
  1. Применить DCT трансформацию
  2. Модифицировать средние коэффициенты
  3. Применить обратную трансформацию
```

#### Преимущества

- ✓ Устойчив к JPEG сжатию
- ✓ Хорошее качество
- ✓ Нестойко к анализу
- ✓ Совместимость с JPEG

#### Недостатки

- ✗ Требует scipy
- ✗ Медленнее LSB
- ✗ Меньше ёмкость

---

## 3. Частотные методы

### 3.1 FFT (Fast Fourier Transform)

#### Описание

Встраивание в амплитуду FFT спектра. Максимальная устойчивость.

#### Использование

```python
freq = FrequencyWatermark(strength=1.0)
image = np.random.randint(100, 150, (512, 512), dtype=np.uint8)
watermark = "1010" * 100

# Встраиваем
marked = freq.embed_fft(image, watermark)

# Извлекаем
extracted = freq.extract_fft(marked, len(watermark))
```

#### Характеристики

| Метрика | Значение |
|---------|----------|
| Ёмкость | Средняя |
| Качество (PSNR) | ~25 дБ |
| Время встраивания | ~500 мс |
| Устойчивость | Высокая |
| Сложность | Высокая |

#### Преимущества

- ✓ Максимальная устойчивость
- ✓ Выживает обработку
- ✓ Выживает шум
- ✓ Криптографические свойства

#### Недостатки

- ✗ Очень медленно
- ✗ Требует numpy
- ✗ Видимые артефакты
- ✗ Сложная реализация

---

## 4. Криптографические методы

### 4.1 ECDSA подписи

#### Описание

Криптографические водяные знаки на базе ECDSA. Обеспечивают верификацию.

#### Использование

```python
from watermark import CryptographicWatermark
from ecdsa_signature import ECDSAKeyPair

# Создаём ключи
author = ECDSAKeyPair()

# Документ
document = b"My original artwork"

# Создаём водяной знак
crypto = CryptographicWatermark(author)
wm = crypto.create_signature_watermark(document)

# Проверяем
is_valid = crypto.verify_signature_watermark(document, wm)

# Если изменить документ - подпись станет неверна
modified = b"Modified artwork"
is_valid_mod = crypto.verify_signature_watermark(modified, wm)
# is_valid_mod будет False
```

#### Характеристики

| Метрика | Значение |
|---------|----------|
| Криптостойкость | 256 бит |
| Верификация | Да |
| Неотказуемость | Да |
| Время подписи | ~100 мс |
| Проверки | ~150 мс |

#### Структура водяного знака

```python
{
    "hash": "abc123...",              # SHA256 документа
    "signature_r": "def456...",       # R компонента ECDSA
    "signature_s": "ghi789...",       # S компонента ECDSA
    "public_key": "jkl012...",        # Публичный ключ автора
    "timestamp": "mno345..."          # Временная метка
}
```

#### Преимущества

- ✓ Максимальная безопасность
- ✓ Верификация авторства
- ✓ Невозможно подделать без ключа
- ✓ Неотказуемость действий

#### Недостатки

- ✗ Требует управления ключами
- ✗ Медленнее пространственных методов
- ✗ Нельзя восстановить после удаления

---

## 5. Устойчивые методы

### 5.1 Robust Watermark с дублированием

#### Описание

Водяные знаки с исправлением ошибок. Используют дублирование и голосование.

#### Использование

```python
from watermark import RobustWatermark

# Создаём с дублированием
robust = RobustWatermark(strength=2.0, redundancy=3)

image = np.random.randint(100, 150, (512, 512), dtype=np.uint8)
watermark = "1010" * 100

# Встраиваем
marked = robust.embed_with_redundancy(image, watermark)

# Извлекаем
extracted = robust.extract_with_redundancy(marked, len(watermark))

# Имитируем атаку
attacked = np.clip(
    marked.astype(float) + np.random.normal(0, 10, marked.shape),
    0, 255
).astype(np.uint8)

# Всё ещё можно извлечь!
extracted_attacked = robust.extract_with_redundancy(
    attacked, len(watermark)
)
```

#### Параметры

```
redundancy=1  : Минимальное дублирование (быстро, уязвимо)
redundancy=2  : Небольшое дублирование
redundancy=3  : Баланс качества и надёжности (рекомендуется)
redundancy=4  : Высокая надёжность
redundancy=5  : Максимальная надёжность (медленно)
```

#### Алгоритм извлечения

```
1. Для каждого блока бит (с дублированием):
   - Подсчитать 1 и 0
   - Выбрать большинство (голосование)
2. Восстановленный бит = результат голосования
```

#### Преимущества

- ✓ Выживает обработку
- ✓ Исправление ошибок
- ✓ Адаптивная надёжность
- ✓ Надёжная передача

#### Недостатки

- ✗ Меньше ёмкость
- ✗ Медленнее
- ✗ Видимые артефакты при высоком redundancy

---

## 6. Анализ качества

### 6.1 PSNR (Peak Signal-to-Noise Ratio)

#### Описание

Измеряет отношение сигнала к шуму в дБ.

#### Интерпретация

```
< 20 дБ  : Плохо (видимые искажения)
20-30 дБ : Приемлемо (некоторые артефакты)
30-40 дБ : Хорошо (незаметные для человека)
40+ дБ   : Отлично (идентично оригиналу)
```

#### Формула

```
MSE = средний квадрат ошибки
PSNR = 20 * log10(255 / sqrt(MSE))
```

### 6.2 SSIM (Structural Similarity Index)

#### Описание

Измеряет структурное подобие изображений (0-1).

#### Интерпретация

```
< 0.5 : Сильно отличаются
0.5-0.8 : Похожи, но видны различия
0.8-0.95 : Очень похожи, незаметны отличия
0.95+ : Практически идентичны
```

### 6.3 BER (Bit Error Rate)

#### Описание

Доля ошибочных битов при извлечении (0-1).

#### Интерпретация

```
0.0 : Все биты верны
< 0.01 : Приемлемо (1 ошибка на 100 бит)
0.01-0.05 : Низко (1-5 ошибок на 100 бит)
> 0.05 : Неприемлемо
```

### 6.4 Использование

```python
from watermark import WatermarkAnalyzer

# Анализ качества
report = WatermarkAnalyzer.generate_report(
    original, marked, watermark_orig, watermark_extracted
)

print(f"PSNR: {report['psnr']:.2f} дБ")
print(f"SSIM: {report['ssim']:.4f}")
print(f"BER: {report['ber']:.6f}")
print(f"Верных битов: {report['correct_bits']}/{report['total_bits']}")
```

---

## 7. Примеры использования

### 7.1 Защита фотографии

```python
from watermark import CryptographicWatermark
from ecdsa_signature import ECDSAKeyPair

class PhotographerProtection:
    def __init__(self, name):
        self.name = name
        self.key = ECDSAKeyPair()
        self.crypto = CryptographicWatermark(self.key)
    
    def protect(self, photo_data):
        """Защитить фотографию."""
        wm = self.crypto.create_signature_watermark(photo_data)
        marked = self.crypto.embed_signature_in_data(photo_data, wm)
        return marked
    
    def verify(self, marked_data):
        """Проверить подлинность."""
        photo_data, wm = self.crypto.extract_watermark_from_data(
            marked_data
        )
        is_valid = self.crypto.verify_signature_watermark(
            photo_data, wm
        )
        return is_valid

# Использование
photographer = PhotographerProtection("Anna")
protected = photographer.protect(photo_bytes)
is_authentic = photographer.verify(protected)
```

### 7.2 Отслеживание документов

```python
from watermark import SpatialWatermark

class DocumentTracker:
    def __init__(self):
        self.spatial = SpatialWatermark(strength=1.0)
    
    def create_copy(self, document, user_id, license_type):
        """Создать помеченную копию для пользователя."""
        # Формируем ID: 8 бит для user_id + 4 бита для лицензии
        user_bits = format(user_id, '08b')
        license_bits = format(
            ord(license_type[0]), '04b'
        )
        watermark = user_bits + license_bits
        
        # Встраиваем
        marked = self.spatial.embed_lsb(document, watermark)
        return marked
    
    def track_copy(self, document):
        """Отследить источник копии."""
        # Извлекаем водяной знак
        wm = self.spatial.extract_lsb(document, 12)
        
        user_id = int(wm[:8], 2)
        license_type = chr(int(wm[8:12], 2))
        
        return {
            'user_id': user_id,
            'license_type': license_type
        }

# Использование
tracker = DocumentTracker()
copy1 = tracker.create_copy(document, user_id=1, license_type='S')
info = tracker.track_copy(copy1)
print(f"Копия пользователя {info['user_id']}")
```

### 7.3 Подпись контрактов

```python
from watermark import CryptographicWatermark
from ecdsa_signature import ECDSA, ECDSAKeyPair

class ContractVerification:
    def __init__(self):
        self.ecdsa = ECDSA(use_sha256=True)
        self.signatories = {}
    
    def add_signer(self, name, title):
        """Добавить подписывающего."""
        self.signatories[name] = {
            'title': title,
            'key': ECDSAKeyPair()
        }
    
    def sign_contract(self, contract_text):
        """Подписать контракт всеми сторонами."""
        contract_bytes = contract_text.encode('utf-8')
        signatures = {}
        
        for name, info in self.signatories.items():
            r, s = self.ecdsa.sign(
                contract_bytes, info['key']
            )
            signatures[name] = {
                'r': f"{r:064x}",
                's': f"{s:064x}",
                'title': info['title']
            }
        
        return {
            'contract': contract_text,
            'signatures': signatures
        }
    
    def verify_signatures(self, signed_contract):
        """Проверить все подписи."""
        contract_bytes = signed_contract['contract'].encode('utf-8')
        results = {}
        
        for name, info in self.signatories.items():
            sig = signed_contract['signatures'][name]
            r = int(sig['r'], 16)
            s = int(sig['s'], 16)
            
            is_valid = self.ecdsa.verify(
                contract_bytes, (r, s), info['key'].public_key
            )
            results[name] = is_valid
        
        return results

# Использование
contract = ContractVerification()
contract.add_signer("Alice", "Manager")
contract.add_signer("Bob", "Legal")

signed = contract.sign_contract("CONTRACT TEXT")
results = contract.verify_signatures(signed)

for name, valid in results.items():
    print(f"{'✓' if valid else '✗'} {name}")
```

---

## 8. Best Practices

### 8.1 Выбор метода

```
Максимум ёмкости?        → LSB
Устойчив к JPEG?         → DCT
Максимум безопасности?   → ECDSA
Выживает обработку?      → Robust (FFT)
Критичная надёжность?    → ECDSA + Robust
```

### 8.2 Параметры

```
LSB:
  strength = 1.0 (оптимально)
  
DCT:
  strength = 2.0-5.0
  block_size = 8 (стандарт)
  
FFT:
  strength = 0.5-1.0 (осторожно)
  
Robust:
  redundancy = 3 (баланс)
  redundancy = 5 (надёжность)
```

### 8.3 Метрики качества

```
Проверяйте всегда:
  ✓ PSNR > 30 дБ (минимум)
  ✓ SSIM > 0.8 (желательно)
  ✓ BER < 0.01 (приемлемо)
```

### 8.4 Безопасность

```
Криптографические методы:
  ✓ Используйте 256-бит ключи
  ✓ Храните приватные ключи безопасно
  ✓ Проверяйте подписи перед использованием
```

---

## 9. Теория

### 9.1 Теория информации

Пропускная способность водяного знака ограничена:

```
Capacity = log₂(1 + SNR) / 2
где SNR = Power_signal / Power_noise
```

### 9.2 Компромиссы

```
Между тремя параметрами существует компромисс:
1. Ёмкость (количество информации)
2. Качество (видимость артефактов)
3. Устойчивость (выживание обработки)

Увеличение одного → уменьшение другого
```

### 9.3 Криптография

ECDSA обеспечивает:
- Аутентификацию (кто подписал)
- Неотказуемость (не отрицать подпись)
- Целостность (изменения обнаружены)

---

## 10. Хранение и интеграция

### 10.1 Сохранение водяных знаков

```python
# JSON
import json

watermark_data = {
    'hash': wm['hash'],
    'signature_r': wm['signature_r'],
    'signature_s': wm['signature_s'],
}

with open('watermark.json', 'w') as f:
    json.dump(watermark_data, f)
```

### 10.2 Интеграция в базу данных

```python
# SQL
import sqlite3

conn = sqlite3.connect('watermarks.db')
cursor = conn.cursor()

cursor.execute('''
    CREATE TABLE watermarks (
        id INTEGER PRIMARY KEY,
        document_hash TEXT,
        signature_r TEXT,
        signature_s TEXT,
        public_key TEXT,
        timestamp DATETIME
    )
''')

cursor.execute('''
    INSERT INTO watermarks VALUES
    (NULL, ?, ?, ?, ?, datetime('now'))
''', (wm['hash'], wm['signature_r'], wm['signature_s'], wm['public_key']))

conn.commit()
```

---

**✅ Это полное руководство! Используйте его как справку при работе с водяными знаками.**
