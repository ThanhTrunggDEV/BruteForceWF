"""Chính sách tệp riêng tư cho dữ liệu cục bộ."""

import os
import stat


def _check(path, *, directory=False):
    # Dùng lstat để từ chối cả liên kết tượng trưng có đích hợp lệ.
    entry = path.lstat()
    if directory:
        valid = stat.S_ISDIR(entry.st_mode)
    else:
        valid = stat.S_ISREG(entry.st_mode) and entry.st_nlink == 1
    if not valid or getattr(entry, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise PermissionError(f"Đường dẫn không an toàn: {path}")
    if os.name == "posix":
        mode = 0o700 if directory else 0o600
        if entry.st_uid != os.geteuid() or stat.S_IMODE(entry.st_mode) != mode:
            raise PermissionError(f"Sai chủ sở hữu hoặc quyền truy cập (cần {mode:o}): {path}")


def ensure_private_dir(path):
    """Tạo thư mục riêng hoặc từ chối thư mục không an toàn. Không đổi quyền cũ."""
    path.mkdir(mode=0o700, exist_ok=True)
    _check(path, directory=True)


def check_private_file(path):
    """Kiểm tra tệp cũ trước khi cho phép công cụ ngoài sử dụng."""
    try:
        _check(path)
    except FileNotFoundError:
        pass


def write_private_text(path, text):
    """Chỉ ghi tệp mới. Quyền truy cập trên Windows do ACL của thư mục quyết định."""
    def private_opener(name, flags):
        return os.open(name, flags, 0o600)

    with open(path, "x", encoding="utf-8", newline="\n", opener=private_opener) as stream:
        stream.write(text)
