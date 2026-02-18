"""File handling: validation, storage, and processing for code files.

Supports Python, Java, JavaScript, TypeScript, and Go source files.
"""

import os
import shutil
import logging
from pathlib import Path
from typing import List, Optional

logger = logging.getLogger(__name__)

DEFAULT_SUPPORTED_EXTENSIONS = {".py", ".java", ".js", ".ts", ".go"}
DEFAULT_MAX_FILE_SIZE_MB = 10


class FileHandler:
    """Handles file validation, storage, and retrieval for the security pipeline.

    Validates file types and sizes, copies files to a processing directory,
    and provides utilities for batch file discovery.
    """

    def __init__(
        self,
        supported_extensions: Optional[set] = None,
        max_file_size_mb: int = DEFAULT_MAX_FILE_SIZE_MB,
        processing_dir: str = "./processed_code",
    ):
        """Initialize the file handler.

        Args:
            supported_extensions: Set of allowed file extensions (e.g., {".py", ".java"}).
            max_file_size_mb: Maximum allowed file size in megabytes.
            processing_dir: Directory to store files for processing.
        """
        self.supported_extensions = supported_extensions or DEFAULT_SUPPORTED_EXTENSIONS
        self.max_file_size_mb = max_file_size_mb
        self.processing_dir = Path(processing_dir)
        self.processing_dir.mkdir(parents=True, exist_ok=True)

    def validate_file(self, filepath: str) -> dict:
        """Validate a file for processing.

        Args:
            filepath: Path to the file to validate.

        Returns:
            Dict with 'valid' (bool), 'errors' (list), and 'info' (dict).
        """
        path = Path(filepath)
        errors = []
        info = {}

        # Check existence
        if not path.exists():
            return {"valid": False, "errors": ["File not found"], "info": {}}

        if not path.is_file():
            return {"valid": False, "errors": ["Path is not a file"], "info": {}}

        # Check extension
        ext = path.suffix.lower()
        if ext not in self.supported_extensions:
            errors.append(
                f"Unsupported file type '{ext}'. "
                f"Supported: {', '.join(sorted(self.supported_extensions))}"
            )

        # Check file size
        size_mb = path.stat().st_size / (1024 * 1024)
        info["size_mb"] = round(size_mb, 2)
        info["extension"] = ext
        info["filename"] = path.name

        if size_mb > self.max_file_size_mb:
            errors.append(
                f"File too large ({size_mb:.1f}MB). Max: {self.max_file_size_mb}MB"
            )

        # Check readability
        try:
            with open(path, "r", encoding="utf-8") as f:
                line_count = sum(1 for _ in f)
            info["line_count"] = line_count
        except UnicodeDecodeError:
            errors.append("File is not valid UTF-8 text")
        except PermissionError:
            errors.append("Permission denied reading file")

        return {
            "valid": len(errors) == 0,
            "errors": errors,
            "info": info,
        }

    def process_file(self, filepath: str) -> Optional[Path]:
        """Validate and copy a file to the processing directory.

        Args:
            filepath: Path to the source file.

        Returns:
            Path to the processed file, or None if validation failed.
        """
        validation = self.validate_file(filepath)
        if not validation["valid"]:
            for error in validation["errors"]:
                logger.error("Validation failed for %s: %s", filepath, error)
            return None

        source = Path(filepath)
        dest = self.processing_dir / source.name

        # Handle name collisions
        counter = 1
        while dest.exists():
            dest = self.processing_dir / f"{source.stem}_{counter}{source.suffix}"
            counter += 1

        shutil.copy2(source, dest)
        logger.info("Processed file: %s -> %s", source, dest)
        return dest

    def discover_files(self, directory: str, recursive: bool = True) -> List[Path]:
        """Discover all supported files in a directory.

        Args:
            directory: Path to the directory to scan.
            recursive: Whether to search subdirectories.

        Returns:
            List of paths to supported files.
        """
        dir_path = Path(directory)
        if not dir_path.is_dir():
            logger.error("Not a directory: %s", directory)
            return []

        files = []
        pattern = "**/*" if recursive else "*"

        for path in dir_path.glob(pattern):
            if path.is_file() and path.suffix.lower() in self.supported_extensions:
                files.append(path)

        logger.info("Discovered %d supported files in %s", len(files), directory)
        return sorted(files)

    def read_file(self, filepath: str) -> Optional[str]:
        """Read and return file contents as string.

        Args:
            filepath: Path to the file.

        Returns:
            File contents as string, or None on error.
        """
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                return f.read()
        except (FileNotFoundError, UnicodeDecodeError, PermissionError) as e:
            logger.error("Failed to read %s: %s", filepath, e)
            return None

    def cleanup(self) -> None:
        """Remove the processing directory and all its contents."""
        if self.processing_dir.exists():
            shutil.rmtree(self.processing_dir)
            logger.info("Cleaned up processing directory: %s", self.processing_dir)
