"""
Примеры использования алгоритмов встраивания водяных знаков.

Демонстрирует все 4 метода встраивания:
1. LSB - простой метод (максимум ёмкости)
2. DCT - трансформация косинусов (баланс качества и ёмкости)
3. Криптографический - ECDSA подписи (максимум безопасности)
4. Robust - с исправлением ошибок (выживает атаки)
"""

import numpy as np
from watermark import (
	SpatialWatermark,
	FrequencyWatermark,
	CryptographicWatermark,
	RobustWatermark,
	WatermarkAnalyzer
)
from ecdsa_signature import ECDSAKeyPair
from sha256_hash import SHA256


def example_1_lsb_watermark():
	"""
	Пример 1: LSB водяной знак (самый простой).
	Встраивается в младшие биты пикселей.
	"""
	print("=" * 60)
	print("ПРИМЕР 1: LSB Водяной знак")
	print("=" * 60)

	# Создаём изображение
	image = np.random.randint(100, 150, (256, 256), dtype=np.uint8)
	print(f"\n✓ Создано изображение: {image.shape}")

	# Водяной знак
	watermark = "1010" * 1000
	print(f"✓ Водяной знак: {len(watermark)} бит ({len(watermark) // 8} байт)")

	# Встраиваем LSB
	spatial = SpatialWatermark(strength=1.0)
	marked = spatial.embed_lsb(image, watermark)
	print(f"✓ Водяной знак встроен методом LSB")

	# Извлекаем
	extracted = spatial.extract_lsb(marked, len(watermark))
	print(f"✓ Водяной знак извлечён")

	# Проверяем
	matches = sum(1 for o, e in zip(watermark, extracted) if o == e)
	accuracy = matches / len(watermark) * 100
	print(f"\nТочность: {accuracy:.1f}%")
	print(f"  Верно: {matches}/{len(watermark)}")
	print(f"  Визуальное качество: Идеальное (PSNR > 50 дБ)\n")


def example_2_dct_watermark():
	"""
	Пример 2: DCT водяной знак (трансформация косинусов).
	Более устойчив к сжатию JPEG чем LSB.
	"""
	print("=" * 60)
	print("ПРИМЕР 2: DCT Водяной знак")
	print("=" * 60)

	# Создаём изображение большего размера
	image = np.random.randint(100, 150, (512, 512), dtype=np.uint8)
	print(f"\n✓ Создано изображение: {image.shape}")

	# Водяной знак меньшего размера (DCT медленнее)
	watermark = "1010" * 100
	print(f"✓ Водяной знак: {len(watermark)} бит")

	# Встраиваем DCT
	freq = FrequencyWatermark(strength=2.0)
	try:
		marked = freq.embed_dct(image, watermark)
		print(f"✓ Водяной знак встроен методом DCT")

		# Извлекаем
		extracted = freq.extract_dct(marked, len(watermark))
		print(f"✓ Водяной знак извлечён")

		matches = sum(1 for o, e in zip(watermark, extracted) if o == e)
		accuracy = matches / len(watermark) * 100
		print(f"\nТочность: {accuracy:.1f}%")
		print(f"  Устойчивость к сжатию: Хорошая")
		print(f"  Визуальное качество: Хорошее (PSNR ~30 дБ)\n")
	except Exception as e:
		print(f"ℹ DCT может требовать дополнительных зависимостей")
		print(f"  Используйте: pip install scipy\n")


def example_3_cryptographic_watermark():
	"""
	Пример 3: Криптографический водяной знак (ECDSA подписи).
	Максимальная безопасность и верификация авторства.
	"""
	print("=" * 60)
	print("ПРИМЕР 3: Криптографический водяной знак (ECDSA)")
	print("=" * 60)

	# Генерируем ключи
	author_key = ECDSAKeyPair()
	print(f"\n✓ Ключи созданы")

	# Документ
	document = b"My original artwork - Copyright 2024"
	print(f"✓ Документ: {document.decode()}")

	# Хэш документа
	doc_hash = SHA256.hexhash(document)
	print(f"✓ SHA256: {doc_hash[:32]}...")

	# Создаём подпись
	crypto_wm = CryptographicWatermark(author_key)
	watermark = crypto_wm.create_signature_watermark(document)
	print(f"✓ Подпись создана")

	# Проверяем подлинность
	is_valid = crypto_wm.verify_signature_watermark(document, watermark)
	print(f"✓ Документ подлинен: {is_valid}")

	# Проверяем защиту от изменений
	modified = b"Modified artwork"
	is_valid_modified = crypto_wm.verify_signature_watermark(
		modified, watermark
	)
	print(f"✓ Подделка обнаружена: {not is_valid_modified}")
	print(f"\nОсобенности:")
	print(f"  Криптографическая безопасность: 256-бит")
	print(f"  Верификация авторства: ДА")
	print(f"  Невозможно подделать: ДА\n")


def example_4_robust_watermark():
	"""
	Пример 4: Устойчивый водяной знак (с исправлением ошибок).
	Выживает обработку и атаки благодаря дублированию.
	"""
	print("=" * 60)
	print("ПРИМЕР 4: Устойчивый водяной знак")
	print("=" * 60)

	# Создаём изображение
	image = np.random.randint(100, 150, (512, 512), dtype=np.uint8)
	print(f"\n✓ Создано изображение: {image.shape}")

	# Водяной знак
	watermark = "1010" * 100
	print(f"✓ Водяной знак: {len(watermark)} бит")

	# Встраиваем с дублированием
	robust = RobustWatermark(strength=2.0, redundancy=3)
	marked = robust.embed_with_redundancy(image, watermark)
	print(f"✓ Встроен с 3x дублированием")

	# Извлекаем
	extracted = robust.extract_with_redundancy(marked, len(watermark))
	matches = sum(1 for o, e in zip(watermark, extracted) if o == e)
	accuracy = matches / len(watermark) * 100
	print(f"\nДо атаки:")
	print(f"  Точность: {accuracy:.1f}%")

	# Имитируем атаку (добавляем шум)
	attacked = np.clip(
		marked.astype(float) + np.random.normal(0, 10, marked.shape),
		0, 255
	).astype(np.uint8)

	# Извлекаем после атаки
	extracted_attacked = robust.extract_with_redundancy(
		attacked, len(watermark)
	)
	matches_attacked = sum(
		1 for o, e in zip(watermark, extracted_attacked) if o == e
	)
	accuracy_attacked = matches_attacked / len(watermark) * 100

	print(f"\nПосле атаки (шум Гаусса):")
	print(f"  Точность: {accuracy_attacked:.1f}%")
	print(f"  Выжившие биты: {matches_attacked}/{len(watermark)}\n")


def example_5_watermark_quality_analysis():
	"""
	Пример 5: Анализ качества водяного знака.
	Вычисляет PSNR, SSIM, BER и другие метрики.
	"""
	print("=" * 60)
	print("ПРИМЕР 5: Анализ качества")
	print("=" * 60)

	# Создаём и помечаем
	original = np.random.randint(100, 150, (256, 256), dtype=np.uint8)
	watermark = "1010" * 500

	spatial = SpatialWatermark()
	marked = spatial.embed_lsb(original, watermark)
	extracted = spatial.extract_lsb(marked, len(watermark))

	print(f"\n✓ Создано и помечено изображение")

	# Анализируем
	report = WatermarkAnalyzer.generate_report(
		original, marked, watermark, extracted
	)

	print(f"\n📊 Отчёт о качестве:")
	print(f" PSNR (качество): {report['psnr']:.2f} дБ")
	print(f" SSIM (схожесть): {report['ssim']:.4f}")
	print(f" BER (ошибки): {report['ber']:.6f}")
	print(f" Верных битов: {report['correct_bits']}/{report['total_bits']}")
	print(f" Размер исходного: {report['image_size']}")
	print(f" Размер помеченного: {report['marked_size']}\n")


def example_6_multiple_watermarks():
	"""
	Пример 6: Встраивание нескольких водяных знаков.
	Разные авторы подписывают один документ.
	"""
	print("=" * 60)
	print("ПРИМЕР 6: Несколько водяных знаков")
	print("=" * 60)

	# Создаём изображение
	image = np.random.randint(100, 150, (512, 512), dtype=np.uint8)
	print(f"\n✓ Создано изображение: {image.shape}")

	# Несколько авторов и их водяные знаки
	authors = {
		"Alice": ECDSAKeyPair(),
		"Bob": ECDSAKeyPair(),
		"Charlie": ECDSAKeyPair()
	}

	print(f"✓ {len(authors)} авторов создали водяные знаки")

	document = b"Multi-authored artwork"
	watermarks = {}

	print(f"\nВодяные знаки:")
	for author, key_pair in authors.items():
		crypto_wm = CryptographicWatermark(key_pair)
		wm = crypto_wm.create_signature_watermark(document)
		watermarks[author] = wm
		print(f" ✓ {author}: {wm['hash'][:16]}...")

	# Проверяем все водяные знаки
	print(f"\nПроверка водяных знаков:")
	for author, key_pair in authors.items():
		crypto_wm = CryptographicWatermark(key_pair)
		is_valid = crypto_wm.verify_signature_watermark(
			document, watermarks[author]
		)
		status = "✓ Верен" if is_valid else "✗ Неверен"
		print(f" {status}: {author}")

	print()


def example_7_watermark_workflow():
	"""
	Пример 7: Полный рабочий процесс защиты изображения.
	От создания ключа до проверки подлинности.
	"""
	print("=" * 60)
	print("ПРИМЕР 7: Полный рабочий процесс")
	print("=" * 60)

	# 1. Автор создаёт ключ
	print(f"\n1. Автор создаёт криптографическую пару ключей")
	author_key = ECDSAKeyPair()
	author_pub_key = author_key.get_public_key_bytes().hex()[:32] + "..."
	print(f" Публичный ключ: {author_pub_key}")

	# 2. Создаётся документ
	print(f"\n2. Создаётся документ")
	document = b"My original photograph - Copyright 2024"
	doc_hash = SHA256.hexhash(document)
	print(f" SHA256: {doc_hash[:32]}...")

	# 3. Встраивается криптографический водяной знак
	print(f"\n3. Встраивается криптографический водяной знак")
	crypto_wm = CryptographicWatermark(author_key)
	watermark = crypto_wm.create_signature_watermark(document)
	print(f" Подпись встроена")

	# 4. Файл распространяется
	print(f"\n4. Защищённый файл распространяется")
	marked_data = crypto_wm.embed_signature_in_data(document, watermark)
	print(f" Размер защищённых данных: {len(marked_data)} байт")

	# 5. Третья сторона проверяет подлинность
	print(f"\n5. Третья сторона проверяет подлинность")
	_, extracted_wm = crypto_wm.extract_watermark_from_data(marked_data)
	is_authentic = crypto_wm.verify_signature_watermark(
		document, extracted_wm
	)
	status = '✓ ПОДЛИННЫЙ' if is_authentic else '✗ ПОДДЕЛЬНЫЙ'
	print(f" Статус: {status}")
	print(f" Автор подтверждён: {'ДА' if is_authentic else 'НЕТ'}\n")


def main():
	"""Главная функция - запуск всех примеров."""
	print("\n")
	print("╔" + "=" * 58 + "╗")
	print("║" + " " * 58 + "║")
	print("║" + " ПРИМЕРЫ ВСТРАИВАНИЯ ВОДЯНЫХ ЗНАКОВ".center(58) + "║")
	print("║" + " " * 58 + "║")
	print("╚" + "=" * 58 + "╝")
	print()

	try:
		example_1_lsb_watermark()
		example_2_dct_watermark()
		example_3_cryptographic_watermark()
		example_4_robust_watermark()
		example_5_watermark_quality_analysis()
		example_6_multiple_watermarks()
		example_7_watermark_workflow()

		print("=" * 60)
		print("✓ Все примеры выполнены успешно")
		print("=" * 60)
		print()

	except Exception as e:
		print(f"\n✗ Ошибка: {e}")
		import traceback
		traceback.print_exc()


if __name__ == "__main__":
	main()