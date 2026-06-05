from __future__ import annotations

import base64
import io

import qrcode

_BLACK = "16"
_WHITE = "231"
_RESET = "\033[0m"

def compact_totp_uri(secret: str, account: str) -> str:
    return f"otpauth://totp/{account}?secret={secret}"

def data_uri(text: str) -> str:
    img = qrcode.make(text)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    encoded = base64.b64encode(buf.getvalue()).decode("ascii")
    return f"data:image/png;base64,{encoded}"

def ansi_qr(
    text: str,
    *,
    error_correction: int = qrcode.constants.ERROR_CORRECT_L,
    border: int = 2,
) -> str:
    qr = qrcode.QRCode(border=border, error_correction=error_correction)
    qr.add_data(text)
    qr.make(fit=True)
    matrix = qr.get_matrix()

    black = f"\033[48;5;{_BLACK}m  "
    white = f"\033[48;5;{_WHITE}m  "
    return "\n".join(
        "".join(black if cell else white for cell in row) + _RESET for row in matrix
    )

def print_ansi(text: str) -> None:
    print(ansi_qr(text))
