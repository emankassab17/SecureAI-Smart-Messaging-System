
import json

from core.qr_manager import generate_qr, read_qr

# Load an existing SecureAI envelope
with open("test_envelope.json", "r", encoding="utf-8") as file:
    envelope = json.load(file)

# Generate QR image
generate_qr(envelope, "secureai_qr.png")

print("QR generated successfully!")

# Read QR image
recovered = read_qr("secureai_qr.png")

print("QR read successfully!")
print(json.dumps(recovered, indent=4))
