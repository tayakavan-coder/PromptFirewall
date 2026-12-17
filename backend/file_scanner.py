
import os
from io import BytesIO
from pathlib import Path

import pymupdf
import pytesseract
from PIL import Image, ImageOps, UnidentifiedImageError


MAX_FILE_SIZE = 10 * 1024 * 1024
MAX_PDF_PAGES = 25
MAX_IMAGE_PIXELS = 25_000_000
MAX_EXTRACTED_CHARS = 80_000

TESSERACT_PATH = os.getenv(
    "TESSERACT_CMD",
    r"C:\Program Files\Tesseract-OCR\tesseract.exe"
)

if Path(TESSERACT_PATH).is_file():
    pytesseract.pytesseract.tesseract_cmd = TESSERACT_PATH

Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS


class FileScanError(Exception):
    pass


def _extract_pdf(content: bytes) -> dict:
    try:
        document = pymupdf.open(
            stream=content,
            filetype="pdf"
        )
    except Exception as error:
        raise FileScanError("Invalid or corrupted PDF file.") from error

    try:
        if document.is_encrypted:
            raise FileScanError("Password-protected PDFs are not supported yet.")

        if document.page_count == 0:
            raise FileScanError("The PDF contains no pages.")

        if document.page_count > MAX_PDF_PAGES:
            raise FileScanError(
                f"PDF page limit is {MAX_PDF_PAGES} pages."
            )

        extracted_pages = []
        ocr_pages = 0

        for page in document:
            page_text = page.get_text("text").strip()

            # Run OCR when the PDF page has no usable embedded text.
            if len(page_text) < 20:
                try:
                    pixmap = page.get_pixmap(
                        matrix=pymupdf.Matrix(2, 2),
                        alpha=False
                    )

                    page_image = Image.open(
                        BytesIO(pixmap.tobytes("png"))
                    )
                    page_text = pytesseract.image_to_string(
                        page_image,
                        lang="eng"
                    ).strip()

                    if page_text:
                        ocr_pages += 1

                except pytesseract.TesseractNotFoundError as error:
                    raise FileScanError(
                        "Tesseract OCR was not found. Check its installation."
                    ) from error
                except Exception as error:
                    raise FileScanError(
                        "OCR failed while reading a PDF page."
                    ) from error

            if page_text:
                extracted_pages.append(page_text)

        full_text = "\n\n".join(extracted_pages)
        full_text = full_text[:MAX_EXTRACTED_CHARS]

        return {
            "text": full_text,
            "file_type": "PDF",
            "pages": document.page_count,
            "ocr_pages": ocr_pages
        }

    finally:
        document.close()


def _extract_image(content: bytes) -> dict:
    try:
        image = Image.open(BytesIO(content))
        image_format = (image.format or "").upper()

        allowed_formats = {
            "PNG", "JPEG", "WEBP", "BMP", "TIFF"
        }

        if image_format not in allowed_formats:
            raise FileScanError("Unsupported image format.")

        image.verify()

        # Reopen after verify because verify invalidates the image stream.
        image = Image.open(BytesIO(content))
        image = ImageOps.exif_transpose(image)
        image.load()

        if image.width * image.height > MAX_IMAGE_PIXELS:
            raise FileScanError("Image resolution exceeds the allowed limit.")

        image = image.convert("RGB")

        text = pytesseract.image_to_string(
            image,
            lang="eng"
        ).strip()

        return {
            "text": text[:MAX_EXTRACTED_CHARS],
            "file_type": "IMAGE",
            "pages": 1,
            "ocr_pages": 1 if text else 0
        }

    except FileScanError:
        raise
    except pytesseract.TesseractNotFoundError as error:
        raise FileScanError(
            "Tesseract OCR was not found. Check its installation."
        ) from error
    except (UnidentifiedImageError, OSError) as error:
        raise FileScanError("Invalid or corrupted image file.") from error
    except Exception as error:
        raise FileScanError("Image OCR processing failed.") from error


def extract_file_text(filename: str, content: bytes) -> dict:
    if not content:
        raise FileScanError("The uploaded file is empty.")

    if len(content) > MAX_FILE_SIZE:
        raise FileScanError("Maximum upload size is 10 MB.")

    extension = Path(filename or "").suffix.lower()

    if extension == ".pdf":
        if not content.startswith(b"%PDF-"):
            raise FileScanError("The uploaded file is not a valid PDF.")
        result = _extract_pdf(content)

    elif extension in {
        ".png", ".jpg", ".jpeg", ".webp", ".bmp", ".tif", ".tiff"
    }:
        result = _extract_image(content)

    else:
        raise FileScanError(
            "Only PDF, PNG, JPG, JPEG, WEBP, BMP and TIFF files are supported."
        )

    if not result["text"].strip():
        raise FileScanError(
            "No readable text found. Try a clearer image or a text-based PDF."
        )

    return result
