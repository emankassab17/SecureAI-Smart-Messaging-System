
import json
import qrcode
import cv2

from qrcode.constants import ERROR_CORRECT_M


def validate_envelope(envelope):
    if isinstance(envelope, str):
        envelope = json.loads(envelope)

    if not isinstance(envelope, dict):
        raise ValueError("Invalid envelope.")

    if envelope.get("app") != "SecureAI":
        raise ValueError("Not a SecureAI envelope.")

    if envelope.get("version") != 1:
        raise ValueError("Unsupported version.")

    payload = envelope.get("payload", {})

    if not payload.get("wrapped_key") or not payload.get("ciphertext"):
        raise ValueError("Invalid encrypted payload.")

    return envelope


def generate_qr(envelope, output_path):
    envelope = validate_envelope(envelope)

    data = json.dumps(
        envelope,
        separators=(",", ":")
    )

    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_L,
        box_size=10,
        border=4
    )

    qr.add_data(data)
    qr.make(fit=True)

    image = qr.make_image(
        fill_color="black",
        back_color="white"
    )

    image.save(output_path)
    return output_path



def read_qr(image_path):
    detector = cv2.QRCodeDetector()

    image = cv2.imread(image_path)

    if image is None:
        raise ValueError("Could not open QR image.")

    # Try decoding the original image
    data, points, _ = detector.detectAndDecode(image)

    if data:
        return validate_envelope(data)

    # Try enlarging the image
    enlarged = cv2.resize(
        image,
        None,
        fx=2,
        fy=2,
        interpolation=cv2.INTER_CUBIC
    )

    data, points, _ = detector.detectAndDecode(enlarged)

    if data:
        return validate_envelope(data)

    # Try grayscale processing
    gray = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY)

    data, points, _ = detector.detectAndDecode(gray)

    if data:
        return validate_envelope(data)

    raise ValueError(
        "QR code detected or generated, but its data could not be decoded."
    )
