"""
Реализация SHA-256 хэширования
На основе стандарта FIPS 180-4
"""


class SHA256:
	"""
	Реализация алгоритма SHA-256 для криптографического хэширования.
	"""

	# Константы инициализации (первые 32 бита дробных частей корней первых 8 простых чисел)
	_H = [
		0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
		0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
	]

	# Константы раундов (первые 32 бита дробных частей кубических корней первых 64 простых чисел)
	_K = [
		0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
		0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
		0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
		0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
		0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
		0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
		0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
		0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
	]

	def __init__(self, data=b''):
		"""Инициализация хэша с опциональными начальными данными."""
		self.h = self._H.copy()
		self.buf = b''
		self.length = 0

		if data:
			self.update(data)

	@staticmethod
	def _rotr(x, n):
		"""Циклический сдвиг вправо на n бит."""
		return ((x >> n) | (x << (32 - n))) & 0xffffffff

	@staticmethod
	def _shr(x, n):
		"""Логический сдвиг вправо на n бит."""
		return x >> n

	def _pad(self, data):
		"""Добавление заполнения к сообщению (padding)."""
		msg_len = self.length + len(data)
		data += b'\x80'

		# Заполнение нулями до длины ≡ 56 (mod 64)
		while (len(self.buf) + len(data)) % 64 != 56:
			data += b'\x00'

		# Добавление оригинальной длины в битах (64-битное big-endian число)
		data += (msg_len * 8).to_bytes(8, 'big')

		return data

	def _process_block(self, block):
		"""Обработка одного 512-битного блока."""
		# Подготовка расписания сообщения
		w = []
		for i in range(16):
			w.append(int.from_bytes(block[i * 4:(i + 1) * 4], 'big'))

		for i in range(16, 64):
			s0 = self._rotr(w[i - 15], 7) ^ self._rotr(w[i - 15], 18) ^ self._shr(w[i - 15], 3)
			s1 = self._rotr(w[i - 2], 17) ^ self._rotr(w[i - 2], 19) ^ self._shr(w[i - 2], 10)
			w.append((w[i - 16] + s0 + w[i - 7] + s1) & 0xffffffff)

		# Инициализация рабочих переменных
		a, b, c, d, e, f, g, h = self.h

		# Основной цикл
		for i in range(64):
			S1 = self._rotr(e, 6) ^ self._rotr(e, 11) ^ self._rotr(e, 25)
			ch = (e & f) ^ ((~e) & g)
			temp1 = (h + S1 + ch + self._K[i] + w[i]) & 0xffffffff
			S0 = self._rotr(a, 2) ^ self._rotr(a, 13) ^ self._rotr(a, 22)
			maj = (a & b) ^ (a & c) ^ (b & c)
			temp2 = (S0 + maj) & 0xffffffff

			h = g
			g = f
			f = e
			e = (d + temp1) & 0xffffffff
			d = c
			c = b
			b = a
			a = (temp1 + temp2) & 0xffffffff

		# Обновление значений хэша
		self.h[0] = (self.h[0] + a) & 0xffffffff
		self.h[1] = (self.h[1] + b) & 0xffffffff
		self.h[2] = (self.h[2] + c) & 0xffffffff
		self.h[3] = (self.h[3] + d) & 0xffffffff
		self.h[4] = (self.h[4] + e) & 0xffffffff
		self.h[5] = (self.h[5] + f) & 0xffffffff
		self.h[6] = (self.h[6] + g) & 0xffffffff
		self.h[7] = (self.h[7] + h) & 0xffffffff

	def update(self, data):
		"""Добавление данных для хэширования."""
		if isinstance(data, str):
			data = data.encode('utf-8')

		self.buf += data
		self.length += len(data)

		# Обработка полных блоков
		while len(self.buf) >= 64:
			self._process_block(self.buf[:64])
			self.buf = self.buf[64:]

	def digest(self):
		"""Получить хэш в виде бинарных данных (32 байта)."""
		# Сохранить текущее состояние
		h_copy = self.h.copy()
		buf_copy = self.buf
		length_copy = self.length

		# Обработать последний блок с заполнением
		final_data = self._pad(self.buf)

		for i in range(0, len(final_data), 64):
			self._process_block(final_data[i:i + 64])

		# Сформировать итоговый хэш
		result = b''
		for value in self.h:
			result += value.to_bytes(4, 'big')

		# Восстановить состояние
		self.h = h_copy
		self.buf = buf_copy
		self.length = length_copy

		return result

	def hexdigest(self):
		"""Получить хэш в виде шестнадцатеричной строки."""
		return self.digest().hex()

	@staticmethod
	def hash(data):
		"""Статический метод для быстрого хэширования."""
		sha = SHA256(data)
		return sha.digest()

	@staticmethod
	def hexhash(data):
		"""Статический метод для быстрого хэширования (hex)."""
		sha = SHA256(data)
		return sha.hexdigest()
