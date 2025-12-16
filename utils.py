"""
Утилиты для работы с ECDSA и SHA256
"""

import json

from ecdsa_signature import ECDSA, ECDSAKeyPair, secp256k1
from sha256_hash import SHA256


class KeyManager:
	"""Менеджер для сохранения и загрузки ключей."""

	@staticmethod
	def save_key_pair(key_pair: ECDSAKeyPair, filename: str):
		"""Сохранить пару ключей в JSON файл (ОСТОРОЖНО: приватный ключ в файле!)."""
		data = {
			"private_key": key_pair.get_private_key_bytes().hex(),
			"public_key": key_pair.get_public_key_bytes().hex(),
			"private_key_int": str(key_pair.private_key)
		}

		with open(filename, 'w') as f:
			json.dump(data, f, indent=2)

		print(f"✓ Ключи сохранены в {filename}")

	@staticmethod
	def load_key_pair(filename: str) -> ECDSAKeyPair:
		"""Загрузить пару ключей из JSON файла."""
		with open(filename, 'r') as f:
			data = json.load(f)

		private_int = int(data['private_key_int'])
		key_pair = ECDSAKeyPair.from_private_key(private_int)

		print(f"✓ Ключи загружены из {filename}")
		return key_pair

	@staticmethod
	def save_public_key(key_pair: ECDSAKeyPair, filename: str):
		"""Сохранить только публичный ключ."""
		data = {
			"public_key": key_pair.get_public_key_bytes().hex(),
			"public_key_x": hex(key_pair.public_key.x),
			"public_key_y": hex(key_pair.public_key.y)
		}

		with open(filename, 'w') as f:
			json.dump(data, f, indent=2)

		print(f"✓ Публичный ключ сохранён в {filename}")

	@staticmethod
	def load_public_key(filename: str) -> ECDSAKeyPair:
		"""Загрузить только публичный ключ."""
		with open(filename, 'r') as f:
			data = json.load(f)

		public_key_bytes = bytes.fromhex(data['public_key'])
		key_pair = ECDSAKeyPair.from_public_key_bytes(public_key_bytes)

		print(f"✓ Публичный ключ загружен из {filename}")
		return key_pair


class SignatureManager:
	"""Менеджер для работы с подписями."""

	def __init__(self, use_sha256: bool = True):
		self.ecdsa = ECDSA(use_sha256=use_sha256)

	def sign_file(self, filepath: str, key_pair: ECDSAKeyPair) -> str:
		"""Подписать файл и вернуть подпись в hex формате."""
		with open(filepath, 'rb') as f:
			file_data = f.read()

		signature_hex = self.ecdsa.sign_hex(file_data, key_pair)
		print(f"✓ Файл подписан")
		return signature_hex

	def save_signature(self, signature_hex: str, filename: str):
		"""Сохранить подпись в файл."""
		with open(filename, 'w') as f:
			f.write(signature_hex)
		print(f"✓ Подпись сохранена в {filename}")

	def load_signature(self, filename: str) -> str:
		"""Загрузить подпись из файла."""
		with open(filename, 'r') as f:
			signature_hex = f.read().strip()
		print(f"✓ Подпись загружена из {filename}")
		return signature_hex

	def verify_file(self, filepath: str, signature_hex: str, public_key_pair) -> bool:
		"""Проверить подпись файла."""
		with open(filepath, 'rb') as f:
			file_data = f.read()

		is_valid = self.ecdsa.verify_hex(file_data, signature_hex, public_key_pair.public_key)

		if is_valid:
			print(f"✓ Подпись верна. Целостность файла подтверждена.")
		else:
			print(f"✗ Подпись неверна. Файл мог быть изменён!")

		return is_valid

	def create_signature_report(self, signature_hex: str) -> dict:
		"""Создать отчёт о подписи."""
		r = int(signature_hex[:64], 16)
		s = int(signature_hex[64:], 16)

		return {
			"signature_hex": signature_hex,
			"signature_length_bytes": len(signature_hex) // 2,
			"r": hex(r),
			"s": hex(s),
			"r_decimal": str(r),
			"s_decimal": str(s),
			"valid_range_r": 0 < r < secp256k1.n,
			"valid_range_s": 0 < s < secp256k1.n
		}


class HashUtils:
	"""Утилиты для хэширования."""

	@staticmethod
	def hash_file(filepath: str, use_custom_sha256: bool = True) -> str:
		"""Хэшировать файл."""
		with open(filepath, 'rb') as f:
			file_data = f.read()

		if use_custom_sha256:
			hash_hex = SHA256.hexhash(file_data)
		else:
			import hashlib
			hash_hex = hashlib.sha256(file_data).hexdigest()

		print(f"✓ Файл хэширован")
		return hash_hex

	@staticmethod
	def hash_text(text: str, use_custom_sha256: bool = True) -> str:
		"""Хэшировать текст."""
		if isinstance(text, str):
			text = text.encode('utf-8')

		if use_custom_sha256:
			hash_hex = SHA256.hexhash(text)
		else:
			import hashlib
			hash_hex = hashlib.sha256(text).hexdigest()

		return hash_hex

	@staticmethod
	def verify_hash(filepath: str, expected_hash: str, use_custom_sha256: bool = True) -> bool:
		"""Проверить хэш файла."""
		actual_hash = HashUtils.hash_file(filepath, use_custom_sha256)

		if actual_hash == expected_hash:
			print(f"✓ Хэш совпадает. Целостность файла подтверждена.")
			return True
		else:
			print(f"✗ Хэш НЕ совпадает!")
			print(f"  Ожидаемый: {expected_hash}")
			print(f"  Актуальный: {actual_hash}")
			return False


class CertificateChain:
	"""Простая цепь сертификатов для демонстрации."""

	def __init__(self):
		self.chain = []
		self.ecdsa = ECDSA(use_sha256=True)

	def add_signer(self, name: str, key_pair: ECDSAKeyPair):
		"""Добавить подписанта в цепь."""
		self.chain.append({
			"name": name,
			"key_pair": key_pair,
			"signatures": []
		})
		print(f"✓ Добавлен подписант: {name}")

	def sign_document(self, document: bytes) -> dict:
		"""Подписать документ всеми подписантами."""
		signatures = {}

		for signer in self.chain:
			name = signer["name"]
			key_pair = signer["key_pair"]
			signature_hex = self.ecdsa.sign_hex(document, key_pair)
			signatures[name] = signature_hex
			print(f"  ✓ {name} подписал документ")

		return signatures

	def verify_signatures(self, document: bytes, signatures: dict) -> dict:
		"""Проверить все подписи."""
		results = {}

		for signer in self.chain:
			name = signer["name"]
			key_pair = signer["key_pair"]

			if name in signatures:
				is_valid = self.ecdsa.verify_hex(
					document,
					signatures[name],
					key_pair.public_key
				)
				results[name] = is_valid
				status = "✓ Верна" if is_valid else "✗ Неверна"
				print(f"  {status}: {name}")
			else:
				results[name] = False
				print(f"  ? Подпись отсутствует: {name}")

		return results

	def export_chain(self, filename: str):
		"""Экспортировать публичные ключи цепи."""
		chain_data = {
			"signers": [
				{
					"name": signer["name"],
					"public_key": signer["key_pair"].get_public_key_bytes().hex()
				}
				for signer in self.chain
			]
		}

		with open(filename, 'w') as f:
			json.dump(chain_data, f, indent=2)

		print(f"✓ Цепь сертификатов экспортирована в {filename}")


class DocumentSigner:
	"""Утилита для подписания и проверки документов."""

	def __init__(self, use_custom_sha256: bool = True):
		self.ecdsa = ECDSA(use_sha256=use_custom_sha256)

	def create_signed_document(self,
							   document_path: str,
							   key_pair: ECDSAKeyPair,
							   output_path: str = None) -> dict:
		"""
		Создать подписанный документ.

		Возвращает:
			dict с полной информацией о подписанном документе
		"""
		with open(document_path, 'rb') as f:
			document_data = f.read()

		signature_hex = self.ecdsa.sign_hex(document_data, key_pair)
		document_hash = SHA256.hexhash(document_data)

		signed_doc = {
			"document_filename": document_path,
			"document_hash": document_hash,
			"signature": signature_hex,
			"signer_public_key": key_pair.get_public_key_bytes().hex(),
			"timestamp": __import__('datetime').datetime.now().isoformat()
		}

		if output_path:
			with open(output_path, 'w') as f:
				json.dump(signed_doc, f, indent=2)
			print(f"✓ Подписанный документ сохранён в {output_path}")

		return signed_doc

	def verify_signed_document(self,
							   signed_doc_path: str,
							   document_path: str) -> bool:
		"""Проверить подписанный документ."""
		with open(signed_doc_path, 'r') as f:
			signed_doc = json.load(f)

		with open(document_path, 'rb') as f:
			document_data = f.read()

		# Проверяем хэш документа
		actual_hash = SHA256.hexhash(document_data)
		if actual_hash != signed_doc["document_hash"]:
			print("✗ Хэш документа НЕ совпадает! Документ был изменён!")
			return False

		# Проверяем подпись
		pub_key_bytes = bytes.fromhex(signed_doc["signer_public_key"])
		pub_key_pair = ECDSAKeyPair.from_public_key_bytes(pub_key_bytes)

		is_valid = self.ecdsa.verify_hex(
			document_data,
			signed_doc["signature"],
			pub_key_pair.public_key
		)

		if is_valid:
			print("✓ Подпись верна. Документ подлинен.")
			print(f"  Подписан: {signed_doc['timestamp']}")
		else:
			print("✗ Подпись неверна! Документ может быть подделан!")

		return is_valid


# Пример использования утилит
if __name__ == "__main__":
	print("\nПримеры использования утилит:\n")

	# Пример 1: Менеджер ключей
	print("=" * 60)
	print("Пример 1: Управление ключами")
	print("=" * 60)

	key_pair = ECDSAKeyPair()
	key_manager = KeyManager()

	# В реальном приложении не сохраняйте приватный ключ в открытом виде!
	# key_manager.save_key_pair(key_pair, "my_keys.json")
	# key_manager.save_public_key(key_pair, "my_public_key.json")

	print(f"✓ Приватный ключ: {key_pair.private_key:064x}")
	print(f"✓ Публичный ключ: {key_pair.get_public_key_bytes().hex()}\n")

	# Пример 2: Хэширование текста
	print("=" * 60)
	print("Пример 2: Хэширование")
	print("=" * 60)

	text = "Important document content"
	hash_hex = HashUtils.hash_text(text, use_custom_sha256=True)
	print(f"Текст: {text}")
	print(f"SHA256: {hash_hex}\n")

	# Пример 3: Подпись и проверка
	print("=" * 60)
	print("Пример 3: Цепь подписей")
	print("=" * 60)

	chain = CertificateChain()
	alice = ECDSAKeyPair()
	bob = ECDSAKeyPair()

	chain.add_signer("Alice", alice)
	chain.add_signer("Bob", bob)

	document = b"Contract document"
	signatures = chain.sign_document(document)

	print(f"\nПроверка подписей:")
	results = chain.verify_signatures(document, signatures)
	print()
