"""Pinned Linux/amd64 executables for opt-in XHTTP and MASQUE nodes only."""
import argparse
import hashlib
import io
from pathlib import Path
import tarfile
import urllib.request
import zipfile

from vendor_xray import replace_file


RELEASES = {
    'xray': ('XTLS/Xray-core', '26.11.9', 'Xray-linux-64.zip',
             'b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82',
             'e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d'),
    'caddy': ('caddyserver/caddy', '2.11.9', 'caddy_2.11.9_linux_amd64.tar.gz',
              '5b8cb7faf8726a2028ad96a66e54e6e81e8f361bc6175e5d22bbd997cc5177fb',
              'a563843e11cbce39c557bd429ebb787d56f49d51d9bbb3292cd9b36b37a60cdf'),
}


def install(directory, archives=None):
    directory.mkdir(parents=True, exist_ok=True)
    for program, (repo, version, filename, archive_hash, binary_hash) in RELEASES.items():
        if archives:
            stream=(archives/filename).open('rb')
        else:
            url=f'https://github.com/{repo}/releases/download/v{version}/{filename}'
            stream=urllib.request.urlopen(url,timeout=100)
        with stream:
            data=stream.read(80*1024*1024+1)
        if hashlib.sha256(data).hexdigest()!=archive_hash:
            raise ValueError('Release archive differs for '+program)
        if filename.endswith('.zip'):
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                exe,license_text=z.read(program),z.read('LICENSE')
        else:
            with tarfile.open(fileobj=io.BytesIO(data),mode='r:gz') as t:
                exe,license_text=t.extractfile(program).read(),t.extractfile('LICENSE').read()
        if not license_text.strip() or hashlib.sha256(exe).hexdigest()!=binary_hash:
            raise ValueError('Executable or license differs for '+program)
        replace_file(directory/program,exe,0o755)
        replace_file(directory/('LICENSE.'+program),license_text,0o644)


if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('--directory',type=Path,default=Path('/opt/rime-transports'))
    cli.add_argument('--archives',type=Path)
    args=cli.parse_args()
    install(args.directory,args.archives)
