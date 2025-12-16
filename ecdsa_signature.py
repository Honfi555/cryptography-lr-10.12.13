"""
Реализация электронной подписи на основе ECDSA (Elliptic Curve Digital Signature Algorithm)
"""

import hashlib
import os
from typing import Tuple

from sha256_hash import SHA256


class Point:
	"""
	Точка на эллиптической кривой.
	Представляет точку (x, y) на кривой y² = x³ + ax + b (mod p)
	"""

	def __init__(self, x, y, curve):
		"""
		Инициализация точки на кривой.

		Args:
			x: координата X
			y: координата Y
			curve: объект эллиптической кривой
		"""
		self.x = x
		self.y = y
		self.curve = curve
		self.is_identity = (x is None and y is None)

	def __eq__(self, other):
		"""Проверка равенства двух точек."""
		if self.is_identity and other.is_identity:
			return True
		if self.is_identity or other.is_identity:
			return False
		return self.x == other.x and self.y == other.y

	def __add__(self, other):
		"""Сложение двух точек на эллиптической кривой."""
		if self.is_identity:
			return other
		if other.is_identity:
			return self

		p = self.curve.p

		# Если x-координаты одинаковые
		if self.x == other.x:
			if self.y == other.y:
				# Удвоение точки
				s = (3 * self.x * self.x + self.curve.a) * pow(2 * self.y, -1, p) % p
			else:
				# Результат - бесконечно удалённая точка
				return Point(None, None, self.curve)
		else:
			# Обычное сложение
			s = (other.y - self.y) * pow(other.x - self.x, -1, p) % p

		x3 = (s * s - self.x - other.x) % p
		y3 = (s * (self.x - x3) - self.y) % p

		return Point(x3, y3, self.curve)

	def __rmul__(self, scalar):
		"""Умножение точки на скаляр (scalar multiplication)."""
		if scalar == 0:
			return Point(None, None, self.curve)

		result = Point(None, None, self.curve)
		addend = self

		# Алгоритм "double-and-add"
		while scalar:
			if scalar & 1:
				result = result + addend
			addend = addend + addend
			scalar >>= 1

		return result

	def __repr__(self):
		if self.is_identity:
			return "Point(Identity)"
		return f"Point({hex(self.x)}, {hex(self.y)})"


class EllipticCurve:
	"""
	Параметры эллиптической кривой y² = x³ + ax + b (mod p)
	"""

	def __init__(self, a, b, p, n, Gx, Gy):
		"""
		Инициализация параметров кривой.

		Args:
			a, b: коэффициенты уравнения кривой
			p: модуль (простое число)
			n: порядок базовой точки G
			Gx, Gy: координаты базовой (генерирующей) точки G
		"""
		self.a = a
		self.b = b
		self.p = p
		self.n = n
		self.G = Point(Gx, Gy, self)

	def contains(self, point: Point) -> bool:
		"""Проверка, находится ли точка на кривой."""
		if point.is_identity:
			return True
		left = (point.y * point.y) % self.p
		right = (point.x * point.x * point.x + self.a * point.x + self.b) % self.p
		return left == right


# Параметры кривой secp256k1 (используется в Bitcoin)
secp256k1 = EllipticCurve(
	a=0,
	b=7,
	p=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
	n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
	Gx=0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
	Gy=0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
)


class ECDSAKeyPair:
	"""
	Пара ключей для ECDSA.
	Приватный ключ - секретное число d
	Публичный ключ - точка Q = d * G на эллиптической кривой
	"""

	def __init__(self, curve: EllipticCurve = None):
		"""Инициализация новой пары ключей."""
		if curve is None:
			curve = secp256k1

		self.curve = curve
		# Генерируем приватный ключ (случайное число от 1 до n-1)
		self.private_key = int.from_bytes(os.urandom(32), 'big') % (curve.n - 1) + 1
		# Вычисляем публичный ключ
		self.public_key = self.private_key * curve.G

	@classmethod
	def from_private_key(cls, private_key: int, curve: EllipticCurve = None):
		"""Создание пары ключей из приватного ключа."""
		if curve is None:
			curve = secp256k1

		obj = cls.__new__(cls)
		obj.curve = curve
		obj.private_key = private_key % curve.n
		obj.public_key = obj.private_key * curve.G
		return obj

	def get_public_key_bytes(self) -> bytes:
		"""
		Получить публичный ключ в сжатом формате (33 байта).
		Формат: 02/03 + X (чётность Y)
		"""
		prefix = b'\x02' if self.public_key.y % 2 == 0 else b'\x03'
		return prefix + self.public_key.x.to_bytes(32, 'big')

	def get_private_key_bytes(self) -> bytes:
		"""Получить приватный ключ в виде 32 байт."""
		return self.private_key.to_bytes(32, 'big')

	@classmethod
	def from_public_key_bytes(cls, public_key_bytes: bytes, curve: EllipticCurve = None):
		"""Восстановить публичный ключ из сжатого формата."""
		if curve is None:
			curve = secp256k1

		obj = cls.__new__(cls)
		obj.curve = curve
		obj.private_key = None  # Только публичный ключ

		if len(public_key_bytes) == 33:
			# Сжатый формат
			prefix = public_key_bytes[0]
			x = int.from_bytes(public_key_bytes[1:33], 'big')

			# Вычисляем y из уравнения кривой
			y_squared = (pow(x, 3, curve.p) + curve.b) % curve.p
			y = pow(y_squared, (curve.p + 1) // 4, curve.p)

			# Проверяем чётность
			if (y % 2 == 0 and prefix == 2) or (y % 2 == 1 and prefix == 3):
				obj.public_key = Point(x, y, curve)
			else:
				y = curve.p - y
				obj.public_key = Point(x, y, curve)
		else:
			raise ValueError("Неподдерживаемый формат публичного ключа")

		return obj


class ECDSA:
	"""
	Реализация алгоритма электронной подписи ECDSA.
	"""

	def __init__(self, curve: EllipticCurve = None, use_sha256: bool = True):
		"""
		Инициализация ECDSA.

		Args:
			curve: Эллиптическая кривая (по умолчанию secp256k1)
			use_sha256: Использовать собственную реализацию SHA256 (True) или встроенную (False)
		"""
		self.curve = curve if curve else secp256k1
		self.use_sha256 = use_sha256

	def _hash_message(self, message: bytes) -> int:
		"""
		Хэширование сообщения.

		Args:
			message: Сообщение для подписи

		Returns:
			Хэш сообщения как целое число
		"""
		if self.use_sha256:
			h = SHA256.hash(message)
		else:
			h = hashlib.sha256(message).digest()

		# Преобразуем в целое число и обрезаем до размера кривой
		z = int.from_bytes(h, 'big')
		z = z % self.curve.n
		return z

	def sign(self, message: bytes, key_pair: ECDSAKeyPair) -> Tuple[int, int]:
		"""
		Подпись сообщения.

		Args:
			message: Сообщение для подписи (bytes)
			key_pair: Пара ключей (должна содержать приватный ключ)

		Returns:
			Кортеж (r, s) - компоненты подписи
		"""
		if key_pair.private_key is None:
			raise ValueError("Требуется приватный ключ для подписи")

		z = self._hash_message(message)
		d = key_pair.private_key

		# Алгоритм подписи ECDSA
		while True:
			# Генерируем случайное число k
			k = int.from_bytes(os.urandom(32), 'big') % (self.curve.n - 1) + 1

			# Вычисляем точку (x1, y1) = k * G
			point = k * self.curve.G

			# r = x1 mod n
			r = point.x % self.curve.n

			if r == 0:
				continue

			# s = k⁻¹(z + r*d) mod n
			k_inv = pow(k, -1, self.curve.n)
			s = (k_inv * (z + r * d)) % self.curve.n

			if s == 0:
				continue

			return (r, s)

	def verify(self, message: bytes, signature: Tuple[int, int], public_key: Point) -> bool:
		"""
		Проверка подписи.

		Args:
			message: Подписанное сообщение (bytes)
			signature: Кортеж (r, s) - компоненты подписи
			public_key: Публичный ключ (точка на кривой)

		Returns:
			True если подпись верна, иначе False
		"""
		r, s = signature

		# Проверяем диапазоны r и s
		if not (0 < r < self.curve.n and 0 < s < self.curve.n):
			return False

		z = self._hash_message(message)

		# Алгоритм проверки подписи ECDSA
		s_inv = pow(s, -1, self.curve.n)
		u1 = (z * s_inv) % self.curve.n
		u2 = (r * s_inv) % self.curve.n

		# Вычисляем точку (x1, y1) = u1*G + u2*Q
		point = u1 * self.curve.G + u2 * public_key

		if point.is_identity:
			return False

		# Проверяем r == x1 mod n
		return r == point.x % self.curve.n

	def sign_hex(self, message: bytes, key_pair: ECDSAKeyPair) -> str:
		"""Подпись в шестнадцатеричном формате."""
		r, s = self.sign(message, key_pair)
		return f"{r:064x}{s:064x}"

	def verify_hex(self, message: bytes, signature_hex: str, public_key: Point) -> bool:
		"""Проверка подписи в шестнадцатеричном формате."""
		r = int(signature_hex[:64], 16)
		s = int(signature_hex[64:], 16)
		return self.verify(message, (r, s), public_key)
