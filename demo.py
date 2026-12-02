import argparse
from PIL import Image, ImageDraw, ImageOps
from backup import NONCE_SIZE, ecb_encryption, gcm_encryption, get_gcmkey

def run_live_demo(image_path: str, raw: bool) -> None:
    key = get_gcmkey()

    orig_img = Image.open(image_path).convert("RGB")
    # Posterize all images to handle lossy, noise, etc.
    if not raw: 
        pos_img = ImageOps.posterize(orig_img, 3)
        raw_pixels = pos_img.tobytes()
    else:
        raw_pixels = orig_img.tobytes()
    width, height = orig_img.size

    ecb_cipher = ecb_encryption(raw_pixels)
    ecb_img = Image.frombytes("RGB", (width, height), ecb_cipher[: len(raw_pixels)]) # Strip padding

    gcm_blob = gcm_encryption(raw_pixels, key)
    gcm_cipher = gcm_blob[NONCE_SIZE:] # Strip nonce
    gcm_img = Image.frombytes("RGB", (width, height), gcm_cipher[: len(raw_pixels)]) # Strip tag

    header_h = 36
    gap = 10
    canvas = Image.new("RGB", (width * 3 + gap * 2, height + header_h), (25, 25, 25))
    draw = ImageDraw.Draw(canvas)

    panels = [
        ("Original Image", orig_img, 0),
        ("Vulnerable: AES-ECB", ecb_img, width + gap),
        ("Fixed: AES-GCM", gcm_img, (width + gap) * 2),
    ]

    for label, img, x_offset in panels:
        draw.text((x_offset, 10), label, fill=(255, 255, 255))
        canvas.paste(img, (x_offset, header_h))

    out_path = "comparison_result.png"
    canvas.save(out_path)
    print(f"Saved side by side comparison to: {out_path}")
    canvas.show()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("image_path")
    parser.add_argument("--raw", action="store_true", help="Dont posterize image.")
    args = parser.parse_args()

    run_live_demo(args.image_path, args.raw)


if __name__ == "__main__":
    main()
