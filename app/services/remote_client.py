"""Thin context-manager wrapper around paramiko.SSHClient for Linux hosts."""
import os

import paramiko


class SSHHostKeyError(RuntimeError):
    """Safe, credential-free SSH host-verification failure."""


class _StrictHostKeyPolicy(paramiko.RejectPolicy):
    """Reject unknown and changed host keys instead of silently trusting them."""

    pass


class RemoteClient:

    def __init__(self, host, user, port=22, password=None, key_file=None,
                 known_hosts_file=None):
        self.host = host
        self.user = user
        self.port = port
        self.password = password
        self.key_file = key_file
        self.known_hosts_file = known_hosts_file
        self.client = None
        self.sftp = None

    def __enter__(self):
        """Open the SSH connection."""
        self.client = paramiko.SSHClient()
        self.client.set_missing_host_key_policy(_StrictHostKeyPolicy())

        known_hosts = self.known_hosts_file
        if not known_hosts:
            known_hosts = os.path.expanduser('~/.ssh/known_hosts')
        known_hosts = os.path.abspath(os.path.expanduser(known_hosts))

        if not os.path.isfile(known_hosts):
            self.client.close()
            raise SSHHostKeyError(
                'SSH host verification failed: no trusted known_hosts file. '
                'Configure SSH_KNOWN_HOSTS and register the monitored host key '
                'out-of-band before collecting logs.'
            )

        try:
            self.client.load_host_keys(known_hosts)
        except (OSError, paramiko.SSHException) as exc:
            self.client.close()
            raise SSHHostKeyError(
                'SSH host verification failed: the trusted known_hosts file '
                'could not be read.'
            ) from exc

        try:
            self.client.connect(
                hostname=self.host,
                port=self.port,
                username=self.user,
                password=self.password,
                key_filename=self.key_file,
                timeout=10,
                look_for_keys=False,
                allow_agent=False,
            )
            self.sftp = self.client.open_sftp()
        except paramiko.BadHostKeyException as exc:
            self.client.close()
            raise SSHHostKeyError(
                f'SSH host verification failed for {exc.hostname}: the host key '
                'is unknown or changed. Verify it out-of-band and update the '
                'trusted known_hosts file.'
            ) from None
        except paramiko.SSHException as exc:
            self.client.close()
            detail = str(exc)
            detail_lower = detail.lower()
            if any(marker in detail_lower for marker in (
                'host key', 'known_hosts', 'not found in known', 'missing host'
            )):
                raise SSHHostKeyError(
                    'SSH host verification failed: the host key is unknown or '
                    'changed. Verify it out-of-band before retrying.'
                ) from None
            raise SSHHostKeyError(
                'SSH connection failed during authentication or transport.'
            ) from None
        except (OSError, IOError):
            self.client.close()
            raise SSHHostKeyError(
                'SSH connection failed before a verified session was established.'
            ) from None

        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Close the SSH connection."""
        if self.sftp:
            self.sftp.close()
        if self.client:
            self.client.close()
        print("Disconnected.")

    def run(self, command):
        """Run a command over SSH and return (stdout, stderr)."""
        if not self.client:
            raise ConnectionError("No active SSH connection")

        stdin, stdout, stderr = self.client.exec_command(command)
        out = stdout.read().decode().strip()
        err = stderr.read().decode().strip()
        return out, err

    def get_file(self, remote_path, local_path):
        """Download a file over SFTP."""
        if self.sftp:
            try:
                self.sftp.get(remote_path, local_path)
                print(f"Downloaded: {remote_path} -> {local_path}")
                return True
            except IOError as e:
                print(f"Download error: {e}")
                return False
