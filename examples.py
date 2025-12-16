"""
Примеры использования ECDSA и SHA256
"""

from ecdsa_signature import ECDSA, ECDSAKeyPair
from sha256_hash import SHA256


def example_1_basic_sha256():
	"""Пример 1: Использование SHA256."""
	print("=" * 60)
	print("ПРИМЕР 1: Хэширование SHA256")
	print("=" * 60)

	message = b"Hello, Digital Signature!"

	# Используем собственную реализацию SHA256
	sha = SHA256(message)
	hash_bytes = sha.digest()
	hash_hex = sha.hexdigest()

	print(f"\nСообщение: {message.decode()}")
	print(f"SHA256 (hex): {hash_hex}")
	print(f"SHA256 (длина): {len(hash_bytes)} байт\n")


def example_2_basic_ecdsa():
	"""Пример 2: Генерация ключей и подпись."""
	print("=" * 60)
	print("ПРИМЕР 2: Генерация ключей ECDSA")
	print("=" * 60)

	# Создаём новую пару ключей
	key_pair = ECDSAKeyPair()

	print(f"\nПриватный ключ:")
	print(f"  Hex: {key_pair.private_key:064x}")
	print(f"  Decimal: {key_pair.private_key}")

	print(f"\nПубличный ключ:")
	print(f"  X: {key_pair.public_key.x:064x}")
	print(f"  Y: {key_pair.public_key.y:064x}")

	pub_key_compressed = key_pair.get_public_key_bytes()
	print(f"  Сжатый формат: {pub_key_compressed.hex()}\n")

	return key_pair


def example_3_sign_and_verify():
	"""Пример 3: Подпись и проверка сообщения."""
	print("=" * 60)
	print("ПРИМЕР 3: Подпись и верификация")
	print("=" * 60)

	# Генерируем ключи
	key_pair = ECDSAKeyPair()

	# Сообщение для подписи
	message = b"This is a secret document that needs to be signed"

	print(f"\nСообщение: {message.decode()}")

	# Создаём объект ECDSA с использованием собственной SHA256
	ecdsa = ECDSA(use_sha256=True)

	# Подписываем сообщение
	r, s = ecdsa.sign(message, key_pair)

	print(f"\nПодпись ECDSA:")
	print(f"  r: {r:064x}")
	print(f"  s: {s:064x}")

	# Проверяем подпись
	is_valid = ecdsa.verify(message, (r, s), key_pair.public_key)
	print(f"\nПроверка подписи: {'✓ Верна' if is_valid else '✗ Ошибочна'}")

	# Пытаемся проверить с изменённым сообщением
	modified_message = b"This is a secret document that was modified"
	is_valid_modified = ecdsa.verify(modified_message, (r, s), key_pair.public_key)
	print(f"Проверка с изменённым сообщением: {'✓ Верна' if is_valid_modified else '✗ Ошибочна (ожидается)'}\n")


def example_4_hex_format():
	"""Пример 4: Подпись в шестнадцатеричном формате."""
	print("=" * 60)
	print("ПРИМЕР 4: Работа с hex форматом")
	print("=" * 60)

	key_pair = ECDSAKeyPair()
	message = b"Sign this message with ECDSA"

	ecdsa = ECDSA(use_sha256=True)

	# Подпись в hex формате
	signature_hex = ecdsa.sign_hex(message, key_pair)

	print(f"\nСообщение: {message.decode()}")
	print(f"Подпись (hex): {signature_hex}")
	print(f"Длина подписи: {len(signature_hex)} символов ({len(signature_hex) // 2} байт)")

	# Проверка hex подписи
	is_valid = ecdsa.verify_hex(message, signature_hex, key_pair.public_key)
	print(f"Проверка: {'✓ Верна' if is_valid else '✗ Ошибочна'}\n")


def example_5_multiple_signers():
	"""Пример 5: Несколько подписантов."""
	print("=" * 60)
	print("ПРИМЕР 5: Несколько подписантов")
	print("=" * 60)

	document = b"Contract document to be signed by multiple parties"
	ecdsa = ECDSA(use_sha256=True)

	print(f"\nДокумент: {document.decode()}\n")

	# Три подписанта
	signers = {
		"Alice": ECDSAKeyPair(),
		"Bob": ECDSAKeyPair(),
		"Charlie": ECDSAKeyPair()
	}

	signatures = {}

	for name, key_pair in signers.items():
		r, s = ecdsa.sign(document, key_pair)
		signatures[name] = (r, s)
		print(f"{name} подписал документ:")
		print(f"  r: {r:032x}...")
		print(f"  s: {s:032x}...\n")

	# Проверяем все подписи
	print("Проверка подписей:")
	for name, key_pair in signers.items():
		is_valid = ecdsa.verify(document, signatures[name], key_pair.public_key)
		status = "✓ Верна" if is_valid else "✗ Ошибочна"
		print(f"  {name}: {status}")

	print()


def example_6_key_serialization():
	"""Пример 6: Сохранение и загрузка ключей."""
	print("=" * 60)
	print("ПРИМЕР 6: Сериализация ключей")
	print("=" * 60)

	# Генерируем ключи
	key_pair1 = ECDSAKeyPair()

	print(f"\nОригинальный публичный ключ (сжатый):")
	pub_key_bytes = key_pair1.get_public_key_bytes()
	print(f"  {pub_key_bytes.hex()}")

	print(f"\nОригинальный приватный ключ:")
	priv_key_bytes = key_pair1.get_private_key_bytes()
	print(f"  {priv_key_bytes.hex()}")

	# Восстанавливаем публичный ключ из сжатого формата
	key_pair2 = ECDSAKeyPair.from_public_key_bytes(pub_key_bytes)

	print(f"\nВосстановленный публичный ключ:")
	print(f"  X: {key_pair2.public_key.x == key_pair1.public_key.x} (совпадает)")
	print(f"  Y: {key_pair2.public_key.y == key_pair1.public_key.y} (совпадает)")

	# Восстанавливаем приватный ключ
	key_pair3 = ECDSAKeyPair.from_private_key(
		int.from_bytes(priv_key_bytes, 'big')
	)

	print(f"\nВосстановленный приватный ключ:")
	print(f"  Совпадает: {key_pair3.private_key == key_pair1.private_key}")

	# Проверяем, что восстановленные ключи работают
	message = b"Test message for verification"
	ecdsa = ECDSA(use_sha256=True)

	# Подписываем первыми ключами
	signature = ecdsa.sign(message, key_pair1)

	# Проверяем восстановленными ключами
	is_valid = ecdsa.verify(message, signature, key_pair2.public_key)
	print(f"\nПроверка подписи восстановленным ключом: {'✓ Верна' if is_valid else '✗ Ошибочна'}\n")


def example_7_compare_hash_implementations():
	"""Пример 7: Сравнение своей реализации SHA256 с встроенной."""
	print("=" * 60)
	print("ПРИМЕР 7: Сравнение реализаций SHA256")
	print("=" * 60)

	import hashlib

	test_messages = [
		b"",
		b"Hello",
		b"The quick brown fox jumps over the lazy dog",
		b"a" * 1000,
	]

	for msg in test_messages:
		# Собственная реализация
		custom_hash = SHA256.hexhash(msg)

		# Встроенная реализация
		builtin_hash = hashlib.sha256(msg).hexdigest()

		match = "✓ Совпадает" if custom_hash == builtin_hash else "✗ Не совпадает"

		msg_display = msg.decode() if len(msg) <= 30 else msg.decode()[:27] + "..."
		print(f"\nСообщение: '{msg_display}' ({len(msg)} байт)")
		print(f"  Собственная: {custom_hash[:32]}...")
		print(f"  Встроенная:  {builtin_hash[:32]}...")
		print(f"  {match}")


def main():
	"""Главная функция - запуск всех примеров."""
	print("\n")
	print("╔" + "=" * 58 + "╗")
	print("║" + " " * 58 + "║")
	print("║" + "  ДЕМОНСТРАЦИЯ ECDSA И SHA256".center(58) + "║")
	print("║" + "  Электронная подпись на эллиптических кривых".center(58) + "║")
	print("║" + " " * 58 + "║")
	print("╚" + "=" * 58 + "╝")
	print()

	try:
		example_1_basic_sha256()
		example_2_basic_ecdsa()
		example_3_sign_and_verify()
		example_4_hex_format()
		example_5_multiple_signers()
		example_6_key_serialization()
		example_7_compare_hash_implementations()

		print("=" * 60)
		print("✓ Все примеры выполнены успешно")
		print("=" * 60)

	except Exception as e:
		print(f"\n✗ Ошибка: {e}")
		import traceback
		traceback.print_exc()


if __name__ == "__main__":
	main()
