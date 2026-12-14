"""An installed slot exposed over the same SFTP client as the upload."""
import io
import stat
import zipfile
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock


def members(path):
    with zipfile.ZipFile(path) as archive:
        return {name: archive.read(name) for name in archive.namelist()}


def slot_client(path):
    client = MagicMock()
    client.files = members(path)
    sftp = client.open_sftp.return_value

    def listing(remote):
        prefix = remote.partition("/program")[2][2:].lstrip("/")
        prefix = prefix + "/" if prefix else ""
        names = {}
        for key, data in client.files.items():
            if key.startswith(prefix):
                name, subfolder, _ = key[len(prefix):].partition("/")
                kind = stat.S_IFDIR if subfolder else stat.S_IFREG
                names[name] = SimpleNamespace(filename=name, st_size=len(data), st_mode=kind | 0o600)
        return list(names.values())

    sftp.listdir_attr.side_effect = listing
    sftp.open.side_effect = lambda remote, mode: io.BytesIO(client.files[remote.split("/", 2)[2]])
    return client


def install(client, path, result):
    client.files = members(path)
    digest = sha256(Path(path).read_bytes()).hexdigest()
    result.local_sha256 = result.staged_sha256 = result.program_sha256 = digest
    return result
