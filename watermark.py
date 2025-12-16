"""
Встраивание цифровых водяных знаков (Digital Watermarking).

Система встраивания и управления цифровыми водяными знаками с поддержкой:
- Пространственных методов (LSB, DCT)
- Частотных методов (FFT)
- Криптографических методов (ECDSA)
- Устойчивых методов (исправление ошибок)
- Анализа качества (PSNR, SSIM, BER)
"""

from typing import Any, Dict, Optional, Tuple

import numpy as np

from ecdsa_signature import ECDSA, ECDSAKeyPair
from sha256_hash import SHA256


class SpatialWatermark:
	"""
	Встраивание водяных знаков в пространственном домене.
	Методы: LSB (Least Significant Bit), DCT (Discrete Cosine Transform)
	"""

	def __init__(self, strength: float = 1.0):
		"""
		Инициализация SpatialWatermark.

		Args:
			strength: Сила встраивания (0.0-100.0)
		"""
		self.strength = strength

	def embed_lsb(
			self, image: np.ndarray, watermark_bits: str
	) -> np.ndarray:
		"""
		Встраивание водяного знака методом LSB.

		Args:
			image: Исходное изображение (numpy array)
			watermark_bits: Бинарная строка водяного знака

		Returns:
			Помеченное изображение
		"""
		marked = image.copy()
		watermark_bits = str(watermark_bits)

		# Встраиваем по пикселям
		for i, bit in enumerate(watermark_bits):
			if i >= marked.size:
				break

			# Плоское представление
			flat_idx = i
			marked.flat[flat_idx] = (
					(marked.flat[flat_idx] & 0xFE) | int(bit)
			)

		return marked

	def extract_lsb(
			self, image: np.ndarray, watermark_length: int
	) -> str:
		"""
		Извлечение водяного знака из LSB.

		Args:
			image: Помеченное изображение
			watermark_length: Длина водяного знака в битах

		Returns:
			Извлеченный бинарный водяной знак
		"""
		watermark = ""
		for i in range(watermark_length):
			if i >= image.size:
				break
			watermark += str(image.flat[i] & 1)

		return watermark

	def embed_dct(
			self, image: np.ndarray, watermark_bits: str
	) -> np.ndarray:
		"""
		Встраивание методом DCT (Discrete Cosine Transform).

		Args:
			image: Исходное изображение
			watermark_bits: Бинарная строка водяного знака

		Returns:
			Помеченное изображение
		"""
		try:
			from scipy.fftpack import dct, idct
		except ImportError:
			raise ImportError("scipy required for DCT. Install: pip install scipy")

		marked = image.copy().astype(float)
		watermark_bits = str(watermark_bits)

		# Блочная обработка 8x8
		block_size = 8
		bit_idx = 0

		for i in range(0, marked.shape[0] - block_size + 1, block_size):
			for j in range(0, marked.shape[1] - block_size + 1, block_size):
				if bit_idx >= len(watermark_bits):
					break

				# Извлекаем блок
				block = marked[i: i + block_size, j: j + block_size]

				# DCT трансформация
				dct_block = dct(
					dct(block.T, norm="ortho").T, norm="ortho"
				)

				# Модифицируем средние коэффициенты
				bit = int(watermark_bits[bit_idx])
				strength_coeff = self.strength / 100.0 * 10
				dct_block[3, 4] += (bit - 0.5) * strength_coeff

				# Обратная трансформация
				idct_block = idct(
					idct(dct_block.T, norm="ortho").T, norm="ortho"
				)
				marked[i: i + block_size, j: j + block_size] = idct_block

				bit_idx += 1

		return np.clip(marked, 0, 255).astype(np.uint8)

	def extract_dct(
			self, image: np.ndarray, watermark_length: int
	) -> str:
		"""
		Извлечение водяного знака из DCT.

		Args:
			image: Помеченное изображение
			watermark_length: Длина водяного знака в битах

		Returns:
			Извлеченный бинарный водяной знак
		"""
		try:
			from scipy.fftpack import dct
		except ImportError:
			raise ImportError("scipy required for DCT. Install: pip install scipy")

		watermark = ""
		block_size = 8
		bit_idx = 0

		image = image.astype(float)
		for i in range(0, image.shape[0] - block_size + 1, block_size):
			for j in range(0, image.shape[1] - block_size + 1, block_size):
				if bit_idx >= watermark_length:
					break

				block = image[i: i + block_size, j: j + block_size]
				dct_block = dct(
					dct(block.T, norm="ortho").T, norm="ortho"
				)

				# Извлекаем бит из среднего коэффициента
				bit = 1 if dct_block[3, 4] > 0 else 0
				watermark += str(bit)
				bit_idx += 1

		return watermark


class FrequencyWatermark:
	"""
	Встраивание водяных знаков в частотном домене.
	Метод: FFT (Fast Fourier Transform)
	"""

	def __init__(self, strength: float = 1.0):
		"""
		Инициализация FrequencyWatermark.

		Args:
			strength: Сила встраивания (0.0-100.0)
		"""
		self.strength = strength

	def embed_fft(
			self, image: np.ndarray, watermark_bits: str
	) -> np.ndarray:
		"""
		Встраивание методом FFT.

		Args:
			image: Исходное изображение
			watermark_bits: Бинарная строка водяного знака

		Returns:
			Помеченное изображение
		"""
		marked = image.copy().astype(float)
		watermark_bits = str(watermark_bits)

		# FFT трансформация
		fft_image = np.fft.fft2(marked)
		magnitude = np.abs(fft_image)
		phase = np.angle(fft_image)

		# Встраиваем в магнитуду
		bit_idx = 0
		for i in range(1, magnitude.shape[0] - 1):
			for j in range(1, magnitude.shape[1] - 1):
				if bit_idx >= len(watermark_bits):
					break

				bit = int(watermark_bits[bit_idx])
				strength_coeff = self.strength / 100.0 * 0.01
				magnitude[i, j] *= (1 + strength_coeff * (bit - 0.5))
				bit_idx += 1

		# Обратная FFT
		fft_marked = magnitude * np.exp(1j * phase)
		marked = np.abs(np.fft.ifft2(fft_marked))

		return np.clip(marked, 0, 255).astype(np.uint8)

	def extract_fft(
			self, image: np.ndarray, watermark_length: int
	) -> str:
		"""
		Извлечение водяного знака из FFT.

		Args:
			image: Помеченное изображение
			watermark_length: Длина водяного знака в битах

		Returns:
			Извлеченный бинарный водяной знак
		"""
		image = image.astype(float)
		fft_image = np.fft.fft2(image)
		magnitude = np.abs(fft_image)

		watermark = ""
		bit_idx = 0

		for i in range(1, magnitude.shape[0] - 1):
			for j in range(1, magnitude.shape[1] - 1):
				if bit_idx >= watermark_length:
					break

				# Извлекаем бит из магнитуды
				bit = 1 if magnitude[i, j] > np.mean(magnitude) else 0
				watermark += str(bit)
				bit_idx += 1

		return watermark


class CryptographicWatermark:
	"""
	Криптографические водяные знаки с использованием ECDSA.
	Обеспечивает верификацию авторства и подлинности.
	"""

	def __init__(self, key_pair: Optional[ECDSAKeyPair] = None):
		"""
		Инициализация CryptographicWatermark.

		Args:
			key_pair: Пара ключей ECDSA (генерируется, если не указана)
		"""
		self.key_pair = key_pair or ECDSAKeyPair()
		self.ecdsa = ECDSA(use_sha256=True)

	def create_signature_watermark(
			self, document: bytes
	) -> Dict[str, Any]:
		"""
		Создание криптографического водяного знака.

		Args:
			document: Документ/данные для подписи

		Returns:
			Словарь с информацией о водяном знаке
		"""
		# Хэшируем документ
		doc_hash = SHA256.hexhash(document)

		# Подписываем
		r, s = self.ecdsa.sign(document, self.key_pair)

		return {
			"hash": doc_hash,
			"signature_r": f"{r:064x}",
			"signature_s": f"{s:064x}",
			"public_key": self.key_pair.get_public_key_bytes().hex(),
			"timestamp": SHA256.hexhash(
				(doc_hash + str(r) + str(s)).encode()
			)[:16],
		}

	def verify_signature_watermark(
			self, document: bytes, watermark: Dict[str, Any]
	) -> bool:
		"""
		Проверка криптографического водяного знака.

		Args:
			document: Документ для проверки
			watermark: Информация о водяном знаке

		Returns:
			True если подпись верна, False иначе
		"""
		try:
			r = int(watermark["signature_r"], 16)
			s = int(watermark["signature_s"], 16)

			# Проверяем подпись
			is_valid = self.ecdsa.verify(
				document, (r, s), self.key_pair.public_key
			)
			return is_valid
		except Exception:
			return False

	def embed_signature_in_data(
			self, document: bytes, watermark: Dict[str, Any]
	) -> bytes:
		"""
		Встраивание подписи в данные.

		Args:
			document: Исходные данные
			watermark: Водяной знак

		Returns:
			Данные с встроенной подписью
		"""
		# Форматируем водяной знак
		wm_str = (
			f"{watermark['hash']}|"
			f"{watermark['signature_r']}|"
			f"{watermark['signature_s']}|"
			f"{watermark['public_key']}"
		)

		# Добавляем как комментарий/метаданные
		separator = b"\x00[WATERMARK]\x00"
		return document + separator + wm_str.encode("utf-8")

	def extract_watermark_from_data(
			self, marked_data: bytes
	) -> Tuple[bytes, Dict[str, Any]]:
		"""
		Извлечение встроенной подписи из данных.

		Args:
			marked_data: Данные с встроенной подписью

		Returns:
			Кортеж (исходные_данные, водяной_знак)
		"""
		separator = b"\x00[WATERMARK]\x00"
		if separator not in marked_data:
			return marked_data, {}

		parts = marked_data.split(separator)
		document = parts[0]
		wm_str = parts[1].decode("utf-8")

		fields = wm_str.split("|")
		watermark = {
			"hash": fields[0],
			"signature_r": fields[1],
			"signature_s": fields[2],
			"public_key": fields[3],
		}

		return document, watermark


class RobustWatermark:
	"""
	Устойчивые водяные знаки с исправлением ошибок.
	Используют кодирование Хэмминга для выживания после обработки.
	"""

	def __init__(self, strength: float = 2.0, redundancy: int = 3):
		"""
		Инициализация RobustWatermark.

		Args:
			strength: Сила встраивания (0.0-100.0)
			redundancy: Уровень дублирования (1-5)
		"""
		self.strength = strength
		self.redundancy = max(1, min(5, redundancy))
		self.spatial = SpatialWatermark(strength)

	def _add_redundancy(self, watermark_bits: str) -> str:
		"""
		Добавление избыточности к водяному знаку.

		Args:
			watermark_bits: Исходный водяной знак

		Returns:
			Водяной знак с дублированием
		"""
		redundant = ""
		for bit in watermark_bits:
			redundant += bit * self.redundancy
		return redundant

	def _remove_redundancy(self, redundant_bits: str) -> str:
		"""
		Удаление избыточности с голосованием большинства.

		Args:
			redundant_bits: Избыточный водяной знак

		Returns:
			Восстановленный водяной знак
		"""
		recovered = ""
		for i in range(0, len(redundant_bits), self.redundancy):
			chunk = redundant_bits[i: i + self.redundancy]
			# Голосование большинства
			votes = sum(1 for bit in chunk if bit == "1")
			bit = "1" if votes > len(chunk) / 2 else "0"
			recovered += bit
		return recovered

	def embed_with_redundancy(
			self, image: np.ndarray, watermark_bits: str
	) -> np.ndarray:
		"""
		Встраивание с дублированием для устойчивости.

		Args:
			image: Исходное изображение
			watermark_bits: Водяной знак

		Returns:
			Помеченное изображение
		"""
		redundant = self._add_redundancy(str(watermark_bits))
		return self.spatial.embed_lsb(image, redundant)

	def extract_with_redundancy(
			self, image: np.ndarray, watermark_length: int
	) -> str:
		"""
		Извлечение с восстановлением от ошибок.

		Args:
			image: Помеченное изображение
			watermark_length: Длина оригинального водяного знака

		Returns:
			Восстановленный водяной знак
		"""
		redundant_length = watermark_length * self.redundancy
		redundant = self.spatial.extract_lsb(image, redundant_length)
		return self._remove_redundancy(redundant)


class WatermarkAnalyzer:
	"""
	Анализ качества встраивания водяных знаков.
	Вычисляет PSNR, SSIM, BER и другие метрики.
	"""

	@staticmethod
	def calculate_psnr(
			original: np.ndarray, marked: np.ndarray
	) -> float:
		"""
		Вычисление PSNR (Peak Signal-to-Noise Ratio).

		Args:
			original: Исходное изображение
			marked: Помеченное изображение

		Returns:
			PSNR в дБ
		"""
		mse = np.mean((original.astype(float) - marked.astype(float)) ** 2)
		if mse == 0:
			return float("inf")

		max_val = 255.0
		psnr = 20 * np.log10(max_val / np.sqrt(mse))
		return psnr

	@staticmethod
	def calculate_ssim(
			original: np.ndarray, marked: np.ndarray
	) -> float:
		"""
		Вычисление SSIM (Structural Similarity Index).

		Args:
			original: Исходное изображение
			marked: Помеченное изображение

		Returns:
			SSIM (0-1)
		"""
		c1, c2 = 6.5025, 58.5225
		orig_float = original.astype(float)
		mark_float = marked.astype(float)

		mu_orig = np.mean(orig_float)
		mu_mark = np.mean(mark_float)

		sigma_orig = np.std(orig_float)
		sigma_mark = np.std(mark_float)
		sigma_cross = np.mean(
			(orig_float - mu_orig) * (mark_float - mu_mark)
		)

		numerator = (2 * mu_orig * mu_mark + c1) * (
				2 * sigma_cross + c2
		)
		denominator = (
				(mu_orig ** 2 + mu_mark ** 2 + c1)
				* (sigma_orig ** 2 + sigma_mark ** 2 + c2)
		)

		return numerator / denominator if denominator > 0 else 1.0

	@staticmethod
	def calculate_ber(
			original_bits: str, extracted_bits: str
	) -> float:
		"""
		Вычисление BER (Bit Error Rate).

		Args:
			original_bits: Исходный водяной знак
			extracted_bits: Извлеченный водяной знак

		Returns:
			BER (0-1)
		"""
		if len(original_bits) != len(extracted_bits):
			return 1.0

		errors = sum(
			1 for o, e in zip(original_bits, extracted_bits) if o != e
		)
		return errors / len(original_bits) if original_bits else 0.0

	@staticmethod
	def generate_report(
			original: np.ndarray,
			marked: np.ndarray,
			watermark_original: str,
			watermark_extracted: str,
	) -> Dict[str, Any]:
		"""
		Генерирование подробного отчёта о качестве.

		Args:
			original: Исходное изображение
			marked: Помеченное изображение
			watermark_original: Исходный водяной знак
			watermark_extracted: Извлеченный водяной знак

		Returns:
			Словарь с метриками качества
		"""
		psnr = WatermarkAnalyzer.calculate_psnr(original, marked)
		ssim = WatermarkAnalyzer.calculate_ssim(original, marked)
		ber = WatermarkAnalyzer.calculate_ber(
			str(watermark_original), str(watermark_extracted)
		)

		correct_bits = sum(
			1
			for o, e in zip(
				str(watermark_original), str(watermark_extracted)
			)
			if o == e
		)
		total_bits = len(str(watermark_original))

		return {
			"psnr": psnr,
			"ssim": ssim,
			"ber": ber,
			"correct_bits": correct_bits,
			"total_bits": total_bits,
			"image_size": original.nbytes,
			"marked_size": marked.nbytes,
		}
