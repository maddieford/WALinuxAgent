#!/usr/bin/env python3

# Microsoft Azure Linux Agent
#
# Copyright 2018 Microsoft Corporation
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#

#
# Verifies that unprivileged users cannot read private key material in the Agent's lib directory (Lib.Dir).
#
# The Agent may write *.prv files (and Certificates.pem) with mode 0644 when certificates are downloaded after it starts, so their
# confidentiality depends on Lib.Dir being inaccessible to other users. This test checks the mode of Lib.Dir, then tries to list it
# and to read every sensitive file in it as non-root users (the SSH test user, without sudo, and 'nobody'). It also plants a
# world-readable (0644) marker .prv file to show that even a key file with the worst-case mode cannot be read.
#
# Run it after a test that downloads certificates (e.g. keyvault_certificates) so that real *.prv files are present.
#
import uuid

from typing import List

from assertpy import fail

from tests_e2e.tests.lib.agent_test import AgentVmTest
from tests_e2e.tests.lib.agent_test_context import AgentVmTestContext
from tests_e2e.tests.lib.logging import log
from tests_e2e.tests.lib.shell import CommandError
from tests_e2e.tests.lib.ssh_client import SshClient


class LibDirPermissions(AgentVmTest):
    def __init__(self, context: AgentVmTestContext):
        super().__init__(context)
        self._ssh_client: SshClient = self._context.create_ssh_client()
        self._failures: List[str] = []

    def run(self):
        lib_dir = self._ssh_client.run_command("get-waagent-conf-value Lib.Dir", use_sudo=True).strip() or "/var/lib/waagent"
        log.info("Lib.Dir: %s", lib_dir)

        self._check_lib_dir_mode(lib_dir)

        sensitive_files = self._list_sensitive_files(lib_dir)

        marker_file = f"{lib_dir}/e2e-lib-dir-permissions-marker.prv"
        marker_content = str(uuid.uuid4())
        log.info("Creating world-readable (0644) marker file %s", marker_file)
        self._ssh_client.run_command(f"sh -c 'echo {marker_content} > {marker_file} && chmod 0644 {marker_file}'", use_sudo=True)
        try:
            log.info("Marker file: %s", self._ssh_client.run_command(f"stat -c '%a %U:%G %n' {marker_file}", use_sudo=True).strip())

            for user in [self._context.username, "nobody"]:
                log.info("")
                log.info("Verifying access as non-root user '%s'", user)
                self._verify_access_denied(user, f"ls {lib_dir}", f"list {lib_dir}")
                for file in sensitive_files + [marker_file]:
                    self._verify_access_denied(user, f"head -c 1 {file} > /dev/null", f"read {file}")
        finally:
            self._ssh_client.run_command(f"rm -f {marker_file}", use_sudo=True)

        log.info("")
        if len(self._failures) > 0:
            fail("Unprivileged users can access the Agent's private key material:\n    {0}".format("\n    ".join(self._failures)))
        log.info("Unprivileged users cannot access Lib.Dir or any of the %s sensitive files in it (plus the 0644 marker file)", len(sensitive_files))

    def _check_lib_dir_mode(self, lib_dir: str) -> None:
        stat_output = self._ssh_client.run_command(f"stat -c '%a %U %G' {lib_dir}", use_sudo=True).strip()
        log.info("Lib.Dir mode, owner, group: %s", stat_output)
        mode, owner, group = stat_output.split()
        mode = int(mode, 8)
        if owner != "root":
            self._failures.append(f"{lib_dir} is owned by {owner} (expected root)")
        if mode & 0o007 != 0:
            self._failures.append(f"{lib_dir} has mode {mode:04o}; other users have access to it")
        if mode & 0o070 != 0:
            log.warning("%s has mode %04o; members of group '%s' have access to it", lib_dir, mode, group)

    def _list_sensitive_files(self, lib_dir: str) -> List[str]:
        output = self._ssh_client.run_command(
            f"find {lib_dir} -maxdepth 1 -type f "
            r"\( -name '*.prv' -o -name '*.pem' -o -name '*.pfx' -o -name '*.p7m' -o -name 'ovf-env.xml' \) "
            "-printf '%m %u:%g %p\\n'",
            use_sudo=True)
        log.info("Sensitive files in Lib.Dir (mode, owner, path):\n%s", output)

        files = []
        prv_files = 0
        world_readable_prv_files = 0
        for line in output.splitlines():
            mode, _, path = line.split(maxsplit=2)
            files.append(path)
            if path.endswith(".prv"):
                prv_files += 1
                if int(mode, 8) & 0o004 != 0:
                    world_readable_prv_files += 1
        if prv_files == 0:
            log.warning("No *.prv files found in %s; the test relies on TransportPrivate.pem and the marker file", lib_dir)
        else:
            log.info("Found %s *.prv files; %s of them are world-readable", prv_files, world_readable_prv_files)
        return files

    def _verify_access_denied(self, user: str, command: str, description: str) -> None:
        if user == self._context.username:
            run = lambda: self._ssh_client.run_command(command, attempts=1)
        else:
            run = lambda: self._ssh_client.run_command(f"su -s /bin/sh -c '{command}' {user}", use_sudo=True, attempts=1)
        try:
            run()
            log.error("    ALLOWED: %s can %s", user, description)
            self._failures.append(f"{user} can {description}")
        except CommandError as error:
            if "Permission denied" not in error.stderr:
                log.error("    UNEXPECTED: %s failed to %s with an error other than 'Permission denied': %s", user, description, error.stderr.strip())
                self._failures.append(f"{user} failed to {description} with an unexpected error: {error.stderr.strip()}")
            else:
                log.info("    DENIED: %s cannot %s", user, description)


if __name__ == "__main__":
    LibDirPermissions.run_from_command_line()
