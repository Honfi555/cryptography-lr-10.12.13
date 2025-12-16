"""
Тесты для проверки корректности реализации ECDSA и SHA256
"""

import hashlib
import sys

from ecdsa_signature import ECDSA, ECDSAKeyPair, secp256k1
from sha256_hash import SHA256


class TestRunner:
	"""Класс для запуска тестов и отслеживания результатов."""

	def __init__(self):
		self.tests_passed = 0
		self.tests_failed = 0
		self.tests_total = 0

	def test(self, name: str, condition: bool, message: str = ""):
		"""Выполнить тест."""
		self.tests_total += 1
		if condition:
			self.tests_passed += 1
			print(f"  ✓ {name}")
			return True
		else:
			self.tests_failed += 1
			print(f"  ✗ {name}")
			if message:
				print(f"    └─ {message}")
			return False

	def print_summary(self):
		"""Вывести итоги тестирования."""
		print("\n" + "=" * 60)
		print(f"Тестирование завершено")
		print(f"  Пройдено: {self.tests_passed}/{self.tests_total}")
		if self.tests_failed > 0:
			print(f"  Ошибок: {self.tests_failed}")
		print("=" * 60)
		return self.tests_failed == 0


def test_sha256():
	"""Тесты для SHA256."""
	print("\n" + "=" * 60)
	print("ТЕСТЫ SHA256")
	print("=" * 60)

	runner = TestRunner()

	# Тест 1: Пустое сообщение
	empty_hash = SHA256.hexhash(b"")
	expected_empty = hashlib.sha256(b"").hexdigest()
	runner.test(
		"SHA256 пустого сообщения",
		empty_hash == expected_empty,
		f"Got: {empty_hash[:32]}..."
	)

	# Тест 2: Короткое сообщение
	msg = b"hello"
	custom_hash = SHA256.hexhash(msg)
	builtin_hash = hashlib.sha256(msg).hexdigest()
	runner.test(
		"SHA256 для 'hello'",
		custom_hash == builtin_hash,
		f"Custom: {custom_hash[:32]}... Builtin: {builtin_hash[:32]}..."
	)

	# Тест 3: Длинное сообщение
	long_msg = b"a" * 1000
	custom_long = SHA256.hexhash(long_msg)
	builtin_long = hashlib.sha256(long_msg).hexdigest()
	runner.test(
		"SHA256 для 1000 символов",
		custom_long == builtin_long
	)

	# Тест 4: Разные сообщения дают разные хэши
	msg1 = b"message1"
	msg2 = b"message2"
	hash1 = SHA256.hexhash(msg1)
	hash2 = SHA256.hexhash(msg2)
	runner.test(
		"Разные сообщения - разные хэши",
		hash1 != hash2
	)

	# Тест 5: Потоковое обновление
	sha1 = SHA256()
	sha1.update(b"Hello")
	sha1.update(b", World!")
	stream_hash = sha1.hexdigest()

	direct_hash = SHA256.hexhash(b"Hello, World!")
	runner.test(
		"Потоковое обновление",
		stream_hash == direct_hash
	)

	# Тест 6: Длина хэша (32 байта)
	hash_bytes = SHA256.hash(b"test")
	runner.test(
		"Длина SHA256 (32 байта)",
		len(hash_bytes) == 32
	)

	# Тест 7: hex формат (64 символа)
	hash_hex = SHA256.hexhash(b"test")
	runner.test(
		"Hex формат SHA256 (64 символа)",
		len(hash_hex) == 64
	)

	# Тест 8: Известное значение
	known_msg = b"The quick brown fox jumps over the lazy dog"
	known_hash = "d7a8fbb307d7d6d00e02cc9e2f9c5d48"
	custom = SHA256.hexhash(known_msg)[:32]
	runner.test(
		"Известное значение SHA256",
		custom == known_hash
	)

	return runner.print_summary()


def test_ecc_points():
	"""Тесты для операций с точками на эллиптической кривой."""
	print("\n" + "=" * 60)
	print("ТЕСТЫ: Арифметика на эллиптической кривой")
	print("=" * 60)

	runner = TestRunner()
	curve = secp256k1

	# Тест 1: Точка на кривой
	G = curve.G
	runner.test(
		"Базовая точка G на кривой",
		curve.contains(G)
	)

	# Тест 2: Удвоение точки (2*G)
	double_G = 2 * G
	runner.test(
		"Удвоенная точка на кривой",
		curve.contains(double_G)
	)

	# Тест 3: Сложение точек
	triple_G = 2 * G + G
	triple_G_direct = 3 * G
	runner.test(
		"Согласованность сложения: 2*G + G = 3*G",
		triple_G.x == triple_G_direct.x and triple_G.y == triple_G_direct.y
	)

	# Тест 4: Коммутативность (P + Q = Q + P)
	P = 7 * G
	Q = 11 * G
	sum1 = P + Q
	sum2 = Q + P
	runner.test(
		"Коммутативность сложения: P + Q = Q + P",
		sum1.x == sum2.x and sum1.y == sum2.y
	)

	# Тест 5: Ассоциативность ((P + Q) + R = P + (Q + R))
	P = 5 * G
	Q = 7 * G
	R = 11 * G
	sum1 = (P + Q) + R
	sum2 = P + (Q + R)
	runner.test(
		"Ассоциативность сложения",
		sum1.x == sum2.x and sum1.y == sum2.y
	)

	# Тест 6: Умножение на n (порядок группы) должно дать точку на бесконечности
	inf = curve.n * G
	runner.test(
		"n*G = точка на бесконечности",
		inf.is_identity
	)

	# Тест 7: Закрытость операции (результат на кривой)
	scalar = 0x0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF
	result = scalar * G
	runner.test(
		"Скалярное произведение на кривой",
		curve.contains(result)
	)

	return runner.print_summary()


def test_ecdsa_keys():
	"""Тесты для управления ключами."""
	print("\n" + "=" * 60)
	print("ТЕСТЫ: Управление ключами ECDSA")
	print("=" * 60)

	runner = TestRunner()

	# Тест 1: Генерация ключей
	key_pair = ECDSAKeyPair()
	runner.test(
		"Генерация пары ключей",
		key_pair.private_key is not None and not key_pair.public_key.is_identity
	)

	# Тест 2: Приватный ключ в диапазоне
	valid_range = 0 < key_pair.private_key < secp256k1.n
	runner.test(
		"Приватный ключ в допустимом диапазоне",
		valid_range
	)

	# Тест 3: Публичный ключ на кривой
	runner.test(
		"Публичный ключ на кривой",
		secp256k1.contains(key_pair.public_key)
	)

	# Тест 4: Восстановление приватного ключа
	private_bytes = key_pair.get_private_key_bytes()
	key_pair2 = ECDSAKeyPair.from_private_key(
		int.from_bytes(private_bytes, 'big')
	)
	runner.test(
		"Восстановление приватного ключа",
		key_pair.private_key == key_pair2.private_key
	)

	# Тест 5: Восстановление публичного ключа
	public_bytes = key_pair.get_public_key_bytes()
	key_pair3 = ECDSAKeyPair.from_public_key_bytes(public_bytes)
	runner.test(
		"Восстановление публичного ключа",
		key_pair.public_key.x == key_pair3.public_key.x and
		key_pair.public_key.y == key_pair3.public_key.y
	)

	# Тест 6: Размер публичного ключа (33 байта - сжатый формат)
	pub_bytes = key_pair.get_public_key_bytes()
	runner.test(
		"Размер сжатого публичного ключа (33 байта)",
		len(pub_bytes) == 33
	)

	# Тест 7: Размер приватного ключа (32 байта)
	priv_bytes = key_pair.get_private_key_bytes()
	runner.test(
		"Размер приватного ключа (32 байта)",
		len(priv_bytes) == 32
	)

	# Тест 8: Разные генерации дают разные ключи
	key_pair_a = ECDSAKeyPair()
	key_pair_b = ECDSAKeyPair()
	runner.test(
		"Разные пары ключей для каждой генерации",
		key_pair_a.private_key != key_pair_b.private_key
	)

	return runner.print_summary()


def test_ecdsa_signature():
	"""Тесты для подписи и проверки."""
	print("\n" + "=" * 60)
	print("ТЕСТЫ: Подпись и верификация ECDSA")
	print("=" * 60)

	runner = TestRunner()
	ecdsa = ECDSA(use_sha256=True)

	# Тест 1: Подпись и проверка
	key_pair = ECDSAKeyPair()
	message = b"Test message for signing"
	r, s = ecdsa.sign(message, key_pair)
	is_valid = ecdsa.verify(message, (r, s), key_pair.public_key)
	runner.test(
		"Подпись и проверка",
		is_valid
	)

	# Тест 2: Неверная подпись на изменённое сообщение
	modified_message = b"Test message that was modified"
	is_valid_modified = ecdsa.verify(modified_message, (r, s), key_pair.public_key)
	runner.test(
		"Изменённое сообщение - неверная подпись",
		not is_valid_modified
	)

	# Тест 3: Неверная подпись с изменённым r
	r_modified = (r + 1) % secp256k1.n
	is_valid_r = ecdsa.verify(message, (r_modified, s), key_pair.public_key)
	runner.test(
		"Изменённое r - неверная подпись",
		not is_valid_r
	)

	# Тест 4: Неверная подпись с изменённым s
	s_modified = (s + 1) % secp256k1.n
	is_valid_s = ecdsa.verify(message, (r, s_modified), key_pair.public_key)
	runner.test(
		"Изменённое s - неверная подпись",
		not is_valid_s
	)

	# Тест 5: Подпись неверна для другого публичного ключа
	other_key_pair = ECDSAKeyPair()
	is_valid_other = ecdsa.verify(message, (r, s), other_key_pair.public_key)
	runner.test(
		"Подпись неверна для другого ключа",
		not is_valid_other
	)

	# Тест 6: Hex формат подписи
	sig_hex = ecdsa.sign_hex(message, key_pair)
	runner.test(
		"Hex формат подписи (128 символов)",
		len(sig_hex) == 128 and all(c in '0123456789abcdef' for c in sig_hex)
	)

	# Тест 7: Проверка hex подписи
	is_valid_hex = ecdsa.verify_hex(message, sig_hex, key_pair.public_key)
	runner.test(
		"Проверка hex подписи",
		is_valid_hex
	)

	# Тест 8: Диапазон r и s
	r, s = ecdsa.sign(b"Another message", key_pair)
	valid_range = (0 < r < secp256k1.n) and (0 < s < secp256k1.n)
	runner.test(
		"r и s в допустимом диапазоне",
		valid_range
	)

	# Тест 9: Разные подписи для одного сообщения
	sig1 = ecdsa.sign(message, key_pair)
	sig2 = ecdsa.sign(message, key_pair)
	runner.test(
		"Разные подписи для одного сообщения (случайность k)",
		sig1 != sig2
	)

	# Тест 10: Обе подписи верны
	is_valid1 = ecdsa.verify(message, sig1, key_pair.public_key)
	is_valid2 = ecdsa.verify(message, sig2, key_pair.public_key)
	runner.test(
		"Обе разные подписи верны",
		is_valid1 and is_valid2
	)

	# Тест 11: Несколько подписантов
	alice = ECDSAKeyPair()
	bob = ECDSAKeyPair()

	alice_sig = ecdsa.sign(message, alice)
	bob_sig = ecdsa.sign(message, bob)

	alice_valid = ecdsa.verify(message, alice_sig, alice.public_key)
	bob_valid = ecdsa.verify(message, bob_sig, bob.public_key)
	alice_invalid = ecdsa.verify(message, alice_sig, bob.public_key)

	runner.test(
		"Несколько подписантов",
		alice_valid and bob_valid and not alice_invalid
	)

	return runner.print_summary()


def test_integration():
	"""Интеграционные тесты."""
	print("\n" + "=" * 60)
	print("ИНТЕГРАЦИОННЫЕ ТЕСТЫ")
	print("=" * 60)

	runner = TestRunner()

	# Тест 1: Сценарий - подпись документа тремя людьми
	document = b"This is a contract document"
	signers = {
		"Alice": ECDSAKeyPair(),
		"Bob": ECDSAKeyPair(),
		"Charlie": ECDSAKeyPair()
	}

	ecdsa = ECDSA(use_sha256=True)
	signatures = {}

	for name, key_pair in signers.items():
		signatures[name] = ecdsa.sign(document, key_pair)

	all_valid = all(
		ecdsa.verify(document, signatures[name], signers[name].public_key)
		for name in signers
	)

	runner.test(
		"Трое подписантов подписали документ",
		all_valid
	)

	# Тест 2: Сценарий - проверка целостности после передачи
	transmitted_document = document
	corrupted_document = b"This is a contract document with changes"

	alice_sig = signatures["Alice"]
	alice_pub = signers["Alice"].public_key

	original_valid = ecdsa.verify(transmitted_document, alice_sig, alice_pub)
	corrupted_valid = ecdsa.verify(corrupted_document, alice_sig, alice_pub)

	runner.test(
		"Обнаружение изменений в документе",
		original_valid and not corrupted_valid
	)

	# Тест 3: Сценарий - передача публичного ключа через сеть
	alice = ECDSAKeyPair()
	alice_pub_bytes = alice.get_public_key_bytes()

	# Восстанавливаем публичный ключ на другом конце
	alice_recovered = ECDSAKeyPair.from_public_key_bytes(alice_pub_bytes)

	message = b"Network test message"
	signature = ecdsa.sign(message, alice)

	can_verify = ecdsa.verify(message, signature, alice_recovered.public_key)
	runner.test(
		"Передача публичного ключа через сеть",
		can_verify
	)

	return runner.print_summary()


def main():
	"""Главная функция - запуск всех тестов."""
	print("\n")
	print("╔" + "=" * 58 + "╗")
	print("║" + "  КОМПЛЕКСНОЕ ТЕСТИРОВАНИЕ ECDSA И SHA256".center(58) + "║")
	print("╚" + "=" * 58 + "╝")

	results = []

	try:
		results.append(test_sha256())
		results.append(test_ecc_points())
		results.append(test_ecdsa_keys())
		results.append(test_ecdsa_signature())
		results.append(test_integration())

		print("\n")
		print("╔" + "=" * 58 + "╗")
		if all(results):
			print("║" + "✓ ВСЕ ТЕСТЫ ПРОЙДЕНЫ УСПЕШНО".center(58) + "║")
		else:
			print("║" + "✗ НЕКОТОРЫЕ ТЕСТЫ НЕ ПРОШЛИ".center(58) + "║")
		print("╚" + "=" * 58 + "╝")
		print()

		return 0 if all(results) else 1

	except Exception as e:
		print(f"\n✗ Критическая ошибка: {e}")
		import traceback
		traceback.print_exc()
		return 1


if __name__ == "__main__":
	sys.exit(main())
