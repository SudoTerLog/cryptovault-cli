# ------ block 1: Импорт необходимых библиотек ------
# ------ block 1: Importing the necessary libraries ------
import base64
# Модуль для кодирования бинарных данных в безопасный текстовый формат (Base64), который требует Fernet
# A module for encoding binary data into a safe text format (Base64), which requires Fernet
import os
# Модуль для работы с операционной системой; здесь нужен для генерации криптостойких случайных байтов (соли)
# A module for interacting with the operating system; here, it is used to generate cryptographically secure random bytes (salt).
from pathlib import Path 
# Современный объектно-ориентированный способ работы с путями и именами файлов вместо обычных строк
# A modern, object-oriented way of working with paths and filenames, as opposed to using plain strings
from cryptography.fernet import Fernet
# Класс симметричного шифрования (использует AES-128 в режиме CBC и подпись HMAC-SHA256)
# Symmetric encryption class (uses AES-128 in CBC mode and an HMAC-SHA256 signature)
from cryptography.hazmat.primitives import hashes
# Набор криптографических хеш-функций (например, SHA256), используемых как строительные блоки
# A set of cryptographic hash functions (e.g., SHA256) used as building blocks
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
# Алгоритм растяжения ключа (KDF) — превращает обычный текстовый пароль в сложный криптографический ключ
# A key derivation function (KDF) transforms a plain-text password into a complex cryptographic key.
import hashlib
# Стандартная библиотека Python для вычисления контрольных сумм (хешей) файлов
# Python standard library for calculating file checksums (hashes)
import argparse
# Модуль для создания удобного интерфейса командной строки (CLI) с аргументами и справкой
# A module for creating a user-friendly command-line interface (CLI) with arguments and help documentation
import getpass
# Модуль для скрытого ввода пароля в терминале (символы не отображаются при печати)
# A module for hidden password entry in the terminal (characters are not displayed while typing)
from cryptography.fernet import InvalidToken
# Исключение (ошибка), которое выбрасывает Fernet, если пароль неверный или зашифрованный файл поврежден
# An exception (error) that Fernet raises if the password is incorrect or the encrypted file is corrupted

# ------ block 2: Функция генерации криптографического ключа из пароля ------
# ------ block 2: Function for generating a cryptographic key from a password ------
def derive_key(password: str, salt: bytes) -> bytes:
# Объявляем функцию, принимающую строковый пароль и байтовую соль, а возвращающую ключ в виде байтов
# We declare a function that takes a string password and a byte salt as input, and returns a key in the form of bytes.
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=480000)
    # Настраиваем генератор ключа: хеш SHA256, длина 32 байта, уникальная соль и 480 000 итераций для защиты от перебора
    # Configuring the key generator: SHA256 hash, 32-byte length, a unique salt, and 480,000 iterations to protect against brute-force attacks.
    raw_key = kdf.derive(password.encode('utf-8'))
    # Переводим строку пароля в байты (UTF-8) и запускаем процесс генерации «сырого» 32-байтного ключа
    # We convert the password string into bytes (UTF-8) and initiate the process of generating a "raw" 32-byte key.
    return base64.urlsafe_b64encode(raw_key)
    # Кодируем полученный ключ в URL-безопасный Base64, так как класс Fernet принимает ключи только в этом формате
    # We encode the resulting key into URL-safe Base64, since the Fernet class only accepts keys in this format.

# ------ block 3: Функция шифрования файла ------
# ------ block 3: Функция шифрования файла ------
def encrypt_file(file_path: Path, password: str) -> Path:
# Объявляем функцию шифрования: принимает путь к исходному файлу и пароль, возвращает путь к зашифрованному файлу
# We define an encryption function: it takes the path to the source file and a password as input, and returns the path to the encrypted file.
    salt = os.urandom(16)
    # Генерируем 16 случайных байтов (соль), чтобы одинаковые пароли всегда давали разные ключи шифрования
    # We generate 16 random bytes (a salt) so that identical passwords always yield different encryption keys.
    key = derive_key(password, salt)
    # Вызываем нашу функцию из блока 2 и получаем готовый ключ шифрования на основе пароля и новой соли
    # We call our function from block 2 and obtain a ready-to-use encryption key based on the password and a new salt.
    cipher = Fernet(key)
    # Создаем экземпляр шифратора Fernet, инициализированный нашим ключом
    # We create an instance of the Fernet encryptor, initialized with our key.
    with open(file_path, mode='rb') as file:
    # Открываем исходный файл в режиме чтения байтов ('rb' — read binary), чтобы работать с любыми типами файлов
    # We open the source file in byte-reading mode ('rb' — read binary) so that we can work with any type of file.
        data = file.read()
        # Считываем все содержимое файла в оперативную память в виде последовательности байтов
        # Read the entire contents of the file into RAM as a sequence of bytes
    encrypted_data = cipher.encrypt(data)
    # Шифруем прочитанные байты и автоматически добавляем к ним метку времени и подпись целостности (HMAC)
    # We encrypt the read bytes and automatically add a timestamp and integrity signature (HMAC) to them.
    output_path = file_path.with_suffix(file_path.suffix + '.enc')
    # Формируем имя выходного файла, добавляя '.enc' в конец текущего расширения (например, doc.txt -> doc.txt.enc)
    # We construct the output filename by appending '.enc' to the end of the current extension (for example, doc.txt -> doc.txt.enc).
    with open(output_path, mode='wb') as out_file:
    # Открываем (или создаем) новый файл для записи байтов ('wb' — write binary)
    # Open (or create) a new file for writing bytes ('wb' — write binary)
        out_file.write(salt + encrypted_data)
        # Записываем в начало файла 16 байт открытой соли (она понадобится при расшифровке), а следом — зашифрованные данные
        # We write 16 bytes of plaintext salt (which will be needed for decryption) at the beginning of the file, followed by the encrypted data.
    return output_path
    # Возвращаем путь к созданному зашифрованному файлу
    # Return the path to the created encrypted file

# ------ block 4: Функция расшифровки файла ------
# ------ block 4: File decryption function ------
def decrypt_file(file_path: Path, password: str) -> Path:
# Объявляем функцию расшифровки: принимает путь к .enc файлу и пароль, возвращает путь к восстановленному файлу
# We define a decryption function: it takes the path to an .enc file and a password, and returns the path to the recovered file.
    with open(file_path, mode='rb') as file:
    # Открываем зашифрованный файл в бинарном режиме чтения
    # Open the encrypted file in binary read mode
        file_data = file.read()
        # Считываем все байты файла (и соль, и шифротекст) в переменную
        # Read all the bytes of the file (both the salt and the ciphertext) into a variable
    salt = file_data[:16]
    # Извлекаем первые 16 байтов (срез от 0 до 16) — это наша соль, сохраненная при шифровании
    # We extract the first 16 bytes (a slice from 0 to 16) — this is our salt, which was saved during encryption.
    encrypted_data = file_data[16:]
    # Извлекаем все остальные байты (начиная с 16-го индекса до конца) — это сам зашифрованный блок
    # We extract all the remaining bytes (from index 16 to the end) — this is the encrypted block itself.
    key = derive_key(password, salt)
    # Воссоздаем точно такой же ключ шифрования, используя введенный пользователем пароль и извлеченную из файла соль
    # We recreate the exact same encryption key, using the password entered by the user and the salt extracted from the file.
    chiper = Fernet(key)
    # Создаем объект расшифровщика с восстановленным ключом (в имени переменной есть опечатка: chiper вместо cipher)
    # We create a decryptor object using the recovered key (there is a typo in the variable name: "chiper" instead of "cipher").
    decrypted_data = chiper.decrypt(encrypted_data)
    # Проверяем подпись HMAC и расшифровываем данные; если пароль неверный, здесь сработает ошибка InvalidToken
    # We verify the HMAC signature and decrypt the data; if the password is incorrect, an InvalidToken error will be triggered here.
    output_path = file_path.with_name('decrypted_' + file_path.stem)
    # Формируем имя выходного файла: добавляем префикс 'decrypted_' и убираем '.enc' через .stem (doc.txt.enc -> decrypted_doc.txt)
    # Construct the output filename: add the prefix 'decrypted_' and remove '.enc' using .stem (doc.txt.enc -> decrypted_doc.txt)
    with open(output_path, mode='wb') as file:
    # Открываем новый файл в режиме бинарной записи
    # Open a new file in binary write mode
        file.write(decrypted_data)
        # Записываем расшифрованные исходные байты на диск
        # Write the decrypted source bytes to disk
    return output_path
    # Возвращаем путь к расшифрованному файлу
    # Returning the path to the decrypted file

# ------ block 5: Функция вычисления SHA-256 хеша ------
# ------ block 5: SHA-256 hash calculation function ------
def calculate_sha256(file_path: Path) -> str:
# Объявляем функцию для подсчета контрольной суммы файла, возвращает строку в шестнадцатеричном формате
    sha256_hash = hashlib.sha256()
    # Инициализируем пустой объект хеширования алгоритма SHA-256
    # 
    with open(file_path, mode='rb') as file_hash:
    # Открываем целевой файл в режиме чтения байтов
    # 
        while chunk := file_hash.read(4096):
        # Моржовый оператор (:=) читает файл порциями (чанками) по 4096 байт (4 КБ), пока не закончится файл (экономит RAM)
        # 
            sha256_hash.update(chunk)
            # Постепенно скармливаем каждую прочитанную порцию байтов в алгоритм хеширования
            # 
    return sha256_hash.hexdigest()
    # Финализируем расчет и возвращаем итоговый 64-символьный хеш в виде обычной строки (hex)
    # 

# ------ block 6: Главная функция и обработка аргументов командной строки ------
# ------ block 6: Main function and command-line argument processing ------
def main():
# Объявляем основную функцию управления логикой CLI-утилиты
# We are announcing the main function for managing the logic of the CLI utility.
    parser = argparse.ArgumentParser(
    # Создаем парсер аргументов командной строки
    # Creating a command-line argument parser
        description="Утилита для шифрования и хеширования файлов"
        # Указываем описание программы, которое покажется при запуске с флагом --help
        # Specify the program description that will be displayed when running with the --help flag.
    )
    parser.add_argument(
    # Добавляем первый обязательный позиционный аргумент — выбор режима работы
    # We add the first mandatory positional argument — the choice of operating mode.
        "action",
        # Имя переменной, в которую сохранится выбор пользователя
        # The name of the variable in which the user's selection will be stored
        choices=["encrypt", "decrypt", "hash"],
        # Жестко ограничиваем допустимые команды только тремя вариантами
        # We strictly limit the allowed commands to just three options.
        help="Действие: encrypt, decrypt, hash",
        # Подсказка по этому аргументу для справки --help
        # For information on this argument, see --help
    )
    parser.add_argument("file", type=Path, help="Путь к целевому файлу")
    # Добавляем второй обязательный аргумент — путь к файлу, автоматически преобразуя строку в объект Path
    # We add a second mandatory argument — the file path — while automatically converting the string into a Path object.

    args = parser.parse_args()
    # Считываем и проверяем аргументы, которые пользователь передал при запуске скрипта в терминале
    # We read and validate the arguments that the user provided when launching the script in the terminal.
    if not args.file.is_file():
    # Проверяем, существует ли указанный файл и не является ли он папкой
    # We check whether the specified file exists and whether it is not a folder.
        print("Error")
        # Выводим сообщение об ошибке, если файл не найден
        # Display an error message if the file is not found
        return
        # Досрочно завершаем работу функции main()
        # We are terminating the execution of the main() function early.
    if args.action == "hash":
    # Ветка логики, если пользователь выбрал команду 'hash'
    # Logic branch for when the user selects the 'hash' command
        file_hash = calculate_sha256(args.file)
        # Вызываем функцию подсчета SHA-256 для указанного файла
        # Invoke the SHA-256 calculation function for the specified file
        print(file_hash)
        # Выводим готовый хеш в консоль
        # Output the resulting hash to the console
    elif args.action == "encrypt":
    # Ветка логики, если пользователь выбрал команду 'encrypt'
    # Logic branch for when the user selects the 'encrypt' command
        password = getpass.getpass("Введите пароль: ")
        # Безопасно запрашиваем пароль у пользователя без отображения символов на экране
        # Securely prompt the user for a password without displaying the characters on the screen
        if not password.strip():
        # Проверяем, что пароль не пустой и не состоит из одних пробелов
        # We verify that the password is not empty and does not consist solely of spaces.
            print("Error: пароль не может быть пустым.")
            # Сообщаем пользователю о некорректном пароле
            # Notify the user that the password is incorrect
            return 
            # Прерываем выполнение программы
            # Interrupting program execution
        confirm_password = getpass.getpass("Повторите пароль: ")
        # Запрашиваем повторный ввод пароля для защиты от случайной опечатки
        # We ask you to re-enter your password to protect against accidental typos.
        if password != confirm_password:
        # Сравниваем оба введенных пароля
        # Comparing both entered passwords
            print("Ошибка: пароли не совпадают.")
            # Выводим ошибку, если пароли различаются
            # Display an error if the passwords do not match
            return 
            # Прерываем выполнение программы
            # Interrupting program execution
        encrypted_path = encrypt_file(args.file, password)
        # Запускаем функцию шифрования и сохраняем путь к новому файлу
        # We launch the encryption function and save the path to the new file
        print(f"File Зашифрован: {encrypted_path}")
        # Выводим подтверждение и путь к зашифрованному файлу
        # Display confirmation and the path to the encrypted file
    elif args.action == "decrypt":
    # Ветка логики, если пользователь выбрал команду 'decrypt'
    # Logic branch for when the user selects the 'decrypt' command
        if args.file.suffix.lower() != ".enc":
        # Проверяем, что расширение файла (приведенное к нижнему регистру) равно '.enc'
        # We verify that the file extension (converted to lowercase) is equal to '.enc'
            print("[Error]: Для расшифровки нужен файл с расширением .enc")
            # Выводим ошибку, если пытаются расшифровать файл без нужного расширения
            # Display an error if an attempt is made to decrypt a file that lacks the required extension.
            return
            # Прерываем выполнение программы
            # Interrupting program execution
        password = getpass.getpass("Введите пароль: ")
        # Безопасно запрашиваем пароль для расшифровки
        # Securely requesting a password for decryption
        if not password.strip():
        # Проверяем, что пароль не состоит только из пробелов и не пустой
        # We verify that the password is not empty and does not consist solely of spaces.
            print("[Error]: Пароль не может быть пустым.")
            # Сообщаем об ошибке пустого пароля
            # Reporting an empty password error
            return
            # Прерываем выполнение программы
            # Interrupting program execution
        try:
        # Открываем блок перехвата исключений (ошибок), которые могут возникнуть при расшифровке
        # We open a block to catch exceptions (errors) that may occur during decryption.
            decrypted_path = decrypt_file(args.file, password)
            # Пытаемся расшифровать файл с помощью введенного пароля
            # We are attempting to decrypt the file using the entered password.
            print(f"File decrypted: {decrypted_path}")
            # Если расшифровка прошла успешно, выводим путь к восстановленному файлу
            # If the decryption was successful, we output the path to the recovered file.
        except InvalidToken:
        # Перехватываем ошибку неверного ключа или нарушения целостности данных (HMAC)
        # Catching an incorrect key error or a data integrity violation (HMAC)
            print("[Error]: Неверный пароль или поврежден файл.")
            # Выводим понятное сообщение пользователю вместо системного падения скрипта
            # Display a clear message to the user instead of having the script crash with a system error.

# ------ block 7: Точка входа в программу ------
# ------ block 7: Program entry point ------
if __name__ == "__main__":
# Проверяем, запущен ли скрипт напрямую как основная программа (а не импортирован как модуль)
# Check whether the script is being run directly as the main program (rather than being imported as a module)
    main()
    # Запускаем главную функцию утилиты
    # Execute the utility's main function
