from __future__ import annotations

import base64
import csv
import hashlib
import io
import mimetypes
import os
import re
import stat
import tempfile
import zipfile
from dataclasses import dataclass
from email import policy
from email.parser import BytesParser
from pathlib import Path
from typing import Any
from urllib.parse import unquote_to_bytes

from .oicp_ingestion import RawIngestResult, RawVault, RawVaultIntegrityError


class NormalizationError(RuntimeError):
    pass


class NormalizerDependencyError(NormalizationError):
    pass


class NormalizationConflict(NormalizationError):
    pass


@dataclass(frozen=True)
class NormalizedAttachment:
    source_id: str
    sha256: str
    original_name: str
    raw_path: str
    status: str


@dataclass(frozen=True)
class NormalizationResult:
    status: str
    source_id: str
    raw_sha256: str
    normalized_sha256: str
    normalized_path: str
    format: str
    attachments: tuple[NormalizedAttachment, ...]
    external_asset_refs: tuple[str, ...]
    warnings: tuple[str, ...]
    normalizer_version: str


class DeterministicNormalizer:
    """OICP Stage 3 deterministic text/table extraction without LLM calls."""

    VERSION = "0.1.0"

    def __init__(self, raw_vault: RawVault, buffer_root: Path, *,
                 attachment_vault: RawVault | None = None,
                 max_document_bytes: int = 100_000_000,
                 max_rows: int = 20_000, max_columns: int = 300):
        self.raw_vault = raw_vault
        # In isolated execution, the verified input vault is read-only while
        # extracted assets are written to a separate output-only vault.
        self.attachment_vault = attachment_vault or raw_vault
        candidate = Path(buffer_root).expanduser()
        try:
            RawVault._reject_any_symlink_components(candidate)
        except Exception as exc:
            raise NormalizationError("Normalization buffer path must not traverse symlinks") from exc
        candidate.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.buffer_root = candidate.resolve(strict=True)
        if stat.S_IMODE(self.buffer_root.stat().st_mode) & 0o077:
            raise NormalizationError("Normalization buffer must be owner-private")
        self.max_document_bytes = int(max_document_bytes)
        self.max_rows = int(max_rows)
        self.max_columns = int(max_columns)
        if min(self.max_document_bytes, self.max_rows, self.max_columns) < 1:
            raise ValueError("Normalizer size limits must be positive")

    def normalize(self, raw_path: Path) -> NormalizationResult:
        try:
            metadata = self.raw_vault.verify_object(raw_path)
        except RawVaultIntegrityError as exc:
            raise NormalizationError(f"Raw Vault verification failed: {exc}") from exc
        raw = Path(raw_path).resolve(strict=True)
        if raw.stat().st_size > self.max_document_bytes:
            raise NormalizationError("Raw document exceeds configured normalization size limit")
        suffix = raw.suffix.lower()
        attachments: list[NormalizedAttachment] = []
        external_assets: list[str] = []
        warnings: list[str] = []

        if suffix == ".pdf":
            text = self._normalize_pdf(raw, metadata, attachments, warnings)
        elif suffix == ".pptx":
            text = self._normalize_pptx(raw, metadata, attachments, warnings)
        elif suffix in {".html", ".htm"}:
            text = self._normalize_html(raw, metadata, attachments, external_assets, warnings)
        elif suffix == ".eml":
            text = self._normalize_eml(raw, metadata, attachments, external_assets, warnings)
        elif suffix == ".xlsx":
            text = self._normalize_xlsx(raw, metadata, attachments, warnings)
        elif suffix == ".csv":
            text = self._normalize_csv(raw, metadata, warnings)
        elif suffix in {".txt", ".md"}:
            text = self._normalize_plain(raw)
        else:
            raise NormalizationError(f"Unsupported Stage 3 format: {suffix or '<no extension>'}")

        normalized_text = text.replace("\r\n", "\n").replace("\r", "\n").rstrip() + "\n"
        if "\x00" in normalized_text:
            raise NormalizationError("Normalized text contains NUL bytes")
        normalized_bytes = normalized_text.encode("utf-8")
        if len(normalized_bytes) > self.max_document_bytes:
            raise NormalizationError("Normalized output exceeds configured size limit")
        normalized_sha256 = hashlib.sha256(normalized_bytes).hexdigest()
        output = self.buffer_root / f"{metadata['sha256']}.norm.md"
        if output.is_symlink():
            raise NormalizationError("Refusing to overwrite a symlinked normalized artifact")
        if output.exists():
            if stat.S_IMODE(output.stat().st_mode) & 0o077:
                raise NormalizationError("Existing normalized artifact has unsafe permissions")
            existing = output.read_bytes()
            if existing == normalized_bytes:
                status = "already_normalized"
            else:
                raise NormalizationConflict("A different normalized artifact already exists for this raw SHA-256")
        else:
            self._atomic_create(output, normalized_bytes)
            status = "normalized"
        return NormalizationResult(
            status=status, source_id=metadata["source_id"], raw_sha256=metadata["sha256"],
            normalized_sha256=normalized_sha256, normalized_path=str(output), format=suffix[1:],
            attachments=tuple(attachments), external_asset_refs=tuple(external_assets),
            warnings=tuple(warnings), normalizer_version=self.VERSION,
        )

    def _ingest_attachment(self, content: bytes, filename: str, origin_uri: str,
                           parent: dict[str, Any]) -> NormalizedAttachment:
        if not content:
            raise NormalizationError(f"Attachment {filename!r} is empty")
        result: RawIngestResult = self.attachment_vault.ingest_bytes(
            content, original_name=filename, origin_uri=origin_uri,
            trust_tier=parent["trust_tier"], author=parent.get("author", ""),
            parent_source_id=parent["source_id"],
        )
        return NormalizedAttachment(result.source_id, result.sha256, filename, result.raw_path, result.status)

    def _normalize_pdf(self, raw: Path, metadata: dict[str, Any],
                       attachments: list[NormalizedAttachment], warnings: list[str]) -> str:
        try:
            import fitz
        except ImportError as exc:
            raise NormalizerDependencyError("PDF normalization requires the optional 'oicp' extra (PyMuPDF)") from exc
        document = fitz.open(raw)
        if document.is_encrypted:
            document.close()
            raise NormalizationError("Encrypted PDF is not normalized")
        chunks = [f"# {metadata.get('original_name', raw.name)}"]
        image_seen: set[str] = set()
        try:
            for page_index, page in enumerate(document, start=1):
                chunks.append(f"\n[page: {page_index}]\n")
                page_text = page.get_text("text") or ""
                chunks.append(page_text.strip() or "[no extractable text; OCR is not performed by Stage 3]")
                for image_index, image_info in enumerate(page.get_images(full=True), start=1):
                    xref = image_info[0]
                    extracted = document.extract_image(xref)
                    image_bytes = extracted.get("image", b"")
                    if not image_bytes:
                        continue
                    digest = hashlib.sha256(image_bytes).hexdigest()
                    if digest in image_seen:
                        continue
                    image_seen.add(digest)
                    extension = extracted.get("ext", "bin")
                    filename = f"page-{page_index}-image-{image_index}.{extension}"
                    asset = self._ingest_attachment(
                        image_bytes, filename,
                        f"attachment://{metadata['source_id']}/pdf/page-{page_index}/image-{image_index}", metadata,
                    )
                    attachments.append(asset)
                    chunks.append(f"\n[extracted image: {asset.source_id} | sha256: {asset.sha256}]")
        finally:
            document.close()
        return "\n".join(chunks)

    def _normalize_pptx(self, raw: Path, metadata: dict[str, Any],
                        attachments: list[NormalizedAttachment], warnings: list[str]) -> str:
        self._validate_zip_container(raw)
        try:
            from pptx import Presentation
            from pptx.enum.shapes import MSO_SHAPE_TYPE
        except ImportError as exc:
            raise NormalizerDependencyError("PPTX normalization requires the optional 'oicp' extra (python-pptx)") from exc
        presentation = Presentation(str(raw))
        chunks = [f"# {metadata.get('original_name', raw.name)}"]
        seen_images: set[str] = set()
        for slide_number, slide in enumerate(presentation.slides, start=1):
            chunks.append(f"\n[slide: {slide_number}]\n")
            for shape in slide.shapes:
                if getattr(shape, "has_text_frame", False) and shape.text.strip():
                    chunks.append(shape.text.strip())
                if getattr(shape, "has_table", False):
                    rows = [[cell.text for cell in row.cells] for row in shape.table.rows]
                    chunks.append(self._markdown_table(rows))
                if shape.shape_type == MSO_SHAPE_TYPE.PICTURE:
                    image = shape.image
                    blob = image.blob
                    digest = hashlib.sha256(blob).hexdigest()
                    if digest in seen_images:
                        continue
                    seen_images.add(digest)
                    filename = image.filename or f"slide-{slide_number}-image.{image.ext}"
                    asset = self._ingest_attachment(
                        blob, filename,
                        f"attachment://{metadata['source_id']}/pptx/slide-{slide_number}/{filename}", metadata,
                    )
                    attachments.append(asset)
                    chunks.append(f"[extracted image: {asset.source_id} | sha256: {asset.sha256}]")
        return "\n".join(chunks)

    def _normalize_html(self, raw: Path, metadata: dict[str, Any],
                        attachments: list[NormalizedAttachment], external_assets: list[str],
                        warnings: list[str]) -> str:
        try:
            from bs4 import BeautifulSoup
            from markdownify import markdownify
        except ImportError as exc:
            raise NormalizerDependencyError("HTML normalization requires the optional 'oicp' extra (BeautifulSoup/markdownify)") from exc
        soup = BeautifulSoup(raw.read_bytes(), "html.parser")
        title = soup.title.get_text(" ", strip=True) if soup.title else metadata.get("original_name", raw.name)
        for tag in soup.find_all(["script", "style", "nav", "footer", "header", "aside", "noscript", "iframe", "form", "svg"]):
            tag.decompose()
        image_number = 0
        for image in soup.find_all("img"):
            src = image.get("src", "")
            if src.startswith("data:"):
                try:
                    header, payload = src.split(",", 1)
                    mime = header[5:].split(";", 1)[0] or "application/octet-stream"
                    image_bytes = base64.b64decode(payload, validate=True) if ";base64" in header else unquote_to_bytes(payload)
                    image_number += 1
                    ext = mimetypes.guess_extension(mime) or ".bin"
                    filename = f"embedded-image-{image_number}{ext}"
                    asset = self._ingest_attachment(
                        image_bytes, filename,
                        f"attachment://{metadata['source_id']}/html/embedded-image-{image_number}", metadata,
                    )
                    attachments.append(asset)
                    image["src"] = f"attachment://{asset.source_id}"
                except Exception as exc:
                    warnings.append(f"embedded_image_skipped:{image_number + 1}:{type(exc).__name__}")
                    image.decompose()
            elif src.startswith(("http://", "https://")):
                external_assets.append(src)
        content = soup.find("main") or soup.find("article") or soup.body or soup
        body = markdownify(str(content), heading_style="ATX", bullets="-").strip()
        if not body:
            warnings.append("html_document_has_no_extractable_body")
        return f"# {title}\n\n{body}"

    def _normalize_eml(self, raw: Path, metadata: dict[str, Any],
                       attachments: list[NormalizedAttachment], external_assets: list[str],
                       warnings: list[str]) -> str:
        message = BytesParser(policy=policy.default).parsebytes(raw.read_bytes())
        chunks = [f"# {message.get('subject', metadata.get('original_name', raw.name))}"]
        for header in ("From", "To", "Cc", "Date", "Message-ID"):
            value = message.get(header)
            if value:
                chunks.append(f"**{header}:** {value}")
        body_part = message.get_body(preferencelist=("plain", "html"))
        if body_part is not None:
            body_content = body_part.get_content()
            if isinstance(body_content, bytes):
                charset = body_part.get_content_charset() or "utf-8"
                body_content = body_content.decode(charset, errors="replace")
            if body_part.get_content_type() == "text/html":
                try:
                    from bs4 import BeautifulSoup
                    from markdownify import markdownify
                    soup = BeautifulSoup(body_content, "html.parser")
                    for tag in soup.find_all(["script", "style", "nav", "footer", "header", "aside", "noscript", "iframe", "form", "svg"]):
                        tag.decompose()
                    for image in soup.find_all("img"):
                        src = image.get("src", "")
                        if src.startswith(("http://", "https://")):
                            external_assets.append(src)
                    body_content = markdownify(str(soup), heading_style="ATX", bullets="-")
                except ImportError as exc:
                    raise NormalizerDependencyError("HTML email normalization requires BeautifulSoup/markdownify") from exc
            chunks.append("\n## Message body\n\n" + str(body_content).strip())
        else:
            warnings.append("email_has_no_supported_text_body")
        for part_number, part in enumerate(message.iter_attachments(), start=1):
            payload = part.get_payload(decode=True)
            if not payload:
                continue
            filename = part.get_filename() or f"attachment-{part_number}.bin"
            asset = self._ingest_attachment(
                payload, filename,
                f"attachment://{metadata['source_id']}/email/{part_number}/{filename}", metadata,
            )
            attachments.append(asset)
            chunks.append(f"\n[attachment: {filename} | source_id: {asset.source_id} | sha256: {asset.sha256}]")
        return "\n".join(chunks)

    def _normalize_xlsx(self, raw: Path, metadata: dict[str, Any],
                        attachments: list[NormalizedAttachment], warnings: list[str]) -> str:
        self._validate_zip_container(raw)
        try:
            from openpyxl import load_workbook
        except ImportError as exc:
            raise NormalizerDependencyError("XLSX normalization requires the optional 'oicp' extra (openpyxl)") from exc
        workbook = load_workbook(raw, read_only=False, data_only=True)
        chunks = [f"# {metadata.get('original_name', raw.name)}"]
        try:
            for worksheet in workbook.worksheets:
                chunks.append(f"\n[sheet: {worksheet.title}]\n")
                rows: list[list[str]] = []
                truncated = False
                for row_index, row in enumerate(worksheet.iter_rows(values_only=True), start=1):
                    if row_index > self.max_rows:
                        truncated = True
                        break
                    values = [self._cell_text(value) for value in row[:self.max_columns]]
                    if len(row) > self.max_columns:
                        truncated = True
                    rows.append(values)
                if rows:
                    chunks.append(self._markdown_table(rows))
                if truncated:
                    warnings.append(f"xlsx_sheet_truncated:{worksheet.title}")
                for image_number, image in enumerate(getattr(worksheet, "_images", []), start=1):
                    blob = image._data()
                    ext = getattr(image, "format", "png") or "png"
                    filename = f"{worksheet.title}-image-{image_number}.{ext}"
                    asset = self._ingest_attachment(
                        blob, filename,
                        f"attachment://{metadata['source_id']}/xlsx/{worksheet.title}/image-{image_number}", metadata,
                    )
                    attachments.append(asset)
                    chunks.append(f"[extracted image: {asset.source_id} | sha256: {asset.sha256}]")
        finally:
            workbook.close()
        return "\n".join(chunks)

    def _normalize_csv(self, raw: Path, metadata: dict[str, Any], warnings: list[str]) -> str:
        try:
            content = raw.read_text(encoding="utf-8-sig")
        except UnicodeDecodeError as exc:
            raise NormalizationError("CSV must be UTF-8/UTF-8-SIG") from exc
        sample = content[:4096]
        try:
            dialect = csv.Sniffer().sniff(sample)
        except csv.Error:
            dialect = csv.excel
        rows = []
        reader = csv.reader(io.StringIO(content, newline=""), dialect)
        for row_number, row in enumerate(reader, start=1):
            if row_number > self.max_rows:
                warnings.append("csv_rows_truncated")
                break
            if len(row) > self.max_columns:
                row = row[:self.max_columns]
                warnings.append("csv_columns_truncated")
            rows.append(row)
        original_name = metadata.get("original_name", raw.name)
        return "\n".join((f"[sheet: {Path(original_name).stem}]", self._markdown_table(rows)))

    def _validate_zip_container(self, raw: Path) -> None:
        try:
            with zipfile.ZipFile(raw) as archive:
                infos = archive.infolist()
                if len(infos) > 20_000:
                    raise NormalizationError("Office document contains too many ZIP entries")
                total_size = 0
                for info in infos:
                    name = info.filename.replace("\\", "/")
                    parts = name.split("/")
                    if name.startswith("/") or ".." in parts or re.match(r"^[A-Za-z]:", name):
                        raise NormalizationError("Office document ZIP contains an unsafe path")
                    unix_mode = info.external_attr >> 16
                    if stat.S_ISLNK(unix_mode) or info.flag_bits & 0x1:
                        raise NormalizationError("Office document ZIP contains a symlink or encrypted entry")
                    total_size += info.file_size
                    if info.file_size > 250_000_000:
                        raise NormalizationError("Office document ZIP entry exceeds size limit")
                    if info.compress_size == 0 and info.file_size > 0:
                        raise NormalizationError("Office document ZIP contains an invalid compression ratio")
                    if info.compress_size > 0 and info.file_size / info.compress_size > 1000:
                        raise NormalizationError("Office document ZIP compression ratio exceeds limit")
                if total_size > 500_000_000:
                    raise NormalizationError("Office document expanded size exceeds limit")
        except zipfile.BadZipFile as exc:
            raise NormalizationError("Office document is not a valid ZIP container") from exc

    @staticmethod
    def _normalize_plain(raw: Path) -> str:
        try:
            return raw.read_text(encoding="utf-8-sig")
        except UnicodeDecodeError as exc:
            raise NormalizationError("TXT/MD input must be UTF-8/UTF-8-SIG") from exc

    @staticmethod
    def _cell_text(value: Any) -> str:
        if value is None:
            return ""
        if hasattr(value, "isoformat"):
            try:
                return str(value.isoformat())
            except Exception:
                pass
        return str(value).replace("|", "\\|").replace("\r", " ").replace("\n", " ").strip()

    @classmethod
    def _markdown_table(cls, rows: list[list[Any]]) -> str:
        if not rows:
            return ""
        normalized = [[cls._cell_text(value) for value in row] for row in rows]
        width = max((len(row) for row in normalized), default=0)
        if width == 0:
            return ""
        normalized = [row + [""] * (width - len(row)) for row in normalized]
        header = normalized[0]
        separator = ["---"] * width
        lines = ["| " + " | ".join(header) + " |", "| " + " | ".join(separator) + " |"]
        lines.extend("| " + " | ".join(row) + " |" for row in normalized[1:])
        return "\n".join(lines)

    @staticmethod
    def _atomic_create(destination: Path, content: bytes) -> None:
        fd, temp_name = tempfile.mkstemp(prefix=".normalize-", suffix=".tmp", dir=destination.parent)
        temp = Path(temp_name)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb", closefd=True) as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            try:
                os.link(temp, destination, follow_symlinks=False)
            except FileExistsError as exc:
                raise NormalizationConflict("Normalized artifact was concurrently created") from exc
            DeterministicNormalizer._fsync_dir(destination.parent)
        finally:
            try:
                temp.unlink()
            except FileNotFoundError:
                pass

    @staticmethod
    def _fsync_dir(path: Path) -> None:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
