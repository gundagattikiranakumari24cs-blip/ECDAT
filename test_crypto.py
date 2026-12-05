import hashlib
import random

# Weak cryptographic examples for testing
password = "admin123"
hash_value = hashlib.md5(password.encode()).hexdigest()

key = "1234567890123456"
cipher = "DES"

random_number = random.randint(1000, 9999)

print("MD5 Hash:", hash_value)
print("Encryption:", cipher)
print("Random number:", random_number)