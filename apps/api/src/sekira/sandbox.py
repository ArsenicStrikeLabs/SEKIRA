"""Sandbox execution backends for shell sessions.

The production backend runs rootless Podman with the gVisor ``runsc`` runtime,
dropped capabilities, no-new-privileges, a read-only root filesystem, and an
isolated sandbox network. The ``simulated`` backend is deterministic and never
spawns a host process; it exists only for tests and local UI development and is
rejected in production by ``Settings``.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import shlex
import shutil
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from sekira.config import Settings


class SandboxError(RuntimeError):
    """Raised when the sandbox runtime cannot create or execute a session."""


@dataclass(frozen=True, slots=True)
class ExecResult:
    """Outcome of one sandboxed command execution."""

    stdout: str
    stderr: str
    exit_code: int
    duration_ms: int
    truncated: bool = False


class SandboxRuntime(Protocol):
    """Lifecycle + execution surface used by shell, MCP, and C2 services."""

    name: str

    async def create_session(
        self,
        *,
        session_id: uuid.UUID,
        engagement_id: uuid.UUID,
        env: dict[str, str] | None = None,
    ) -> str | None: ...

    async def exec(
        self,
        *,
        session_id: uuid.UUID,
        container_id: str | None,
        command: list[str],
        cwd: str,
        timeout_seconds: float,
        env: dict[str, str] | None = None,
    ) -> ExecResult: ...

    async def spawn(
        self,
        *,
        session_id: uuid.UUID,
        container_id: str | None,
        command: list[str],
        cwd: str,
        env: dict[str, str] | None = None,
    ) -> ExecResult: ...

    async def close_session(
        self, *, session_id: uuid.UUID, container_id: str | None, kill: bool = False
    ) -> None: ...

    async def run_ephemeral(
        self,
        *,
        engagement_id: uuid.UUID,
        image: str | None,
        command: list[str],
        stdin: str,
        timeout_seconds: float,
        env: dict[str, str] | None = None,
    ) -> ExecResult: ...


class SimulatedSandboxRuntime:
    """Non-executing deterministic sandbox for tests and local development.

    It emulates a small set of safe utilities against an ephemeral virtual
    workspace. It deliberately does not invoke a host shell or subprocess.
    """

    name = "simulated"

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._sessions: dict[uuid.UUID, uuid.UUID] = {}
        self._files: dict[tuple[uuid.UUID, str], str] = {}

    async def create_session(
        self,
        *,
        session_id: uuid.UUID,
        engagement_id: uuid.UUID,
        env: dict[str, str] | None = None,
    ) -> str | None:
        del env
        self._sessions[session_id] = engagement_id
        return f"sim-{str(session_id)[:8]}"

    async def close_session(
        self, *, session_id: uuid.UUID, container_id: str | None, kill: bool = False
    ) -> None:
        del container_id, kill
        self._sessions.pop(session_id, None)

    def _resolve_virtual_path(self, engagement_id: uuid.UUID, cwd: str, value: str) -> str:
        root = self._settings.sandbox_workspace_root.rstrip("/") or "/workspace"
        path = value if value.startswith("/") else f"{cwd.rstrip('/')}/{value}"
        parts: list[str] = []
        for part in path.split("/"):
            if part in {"", "."}:
                continue
            if part == "..":
                if parts:
                    parts.pop()
                continue
            parts.append(part)
        resolved = "/" + "/".join(parts)
        if resolved != root and not resolved.startswith(f"{root}/"):
            raise SandboxError("path escapes the workspace")
        return resolved

    async def exec(
        self,
        *,
        session_id: uuid.UUID,
        container_id: str | None,
        command: list[str],
        cwd: str,
        timeout_seconds: float,
        env: dict[str, str] | None = None,
    ) -> ExecResult:
        del container_id, timeout_seconds, env
        started = time.monotonic()
        engagement_id = self._sessions.get(session_id, session_id)
        result = self._emulate(engagement_id, command, cwd)
        duration_ms = max(0, int((time.monotonic() - started) * 1000))
        return ExecResult(
            stdout=result[0],
            stderr=result[1],
            exit_code=result[2],
            duration_ms=duration_ms,
        )

    def _emulate(
        self, engagement_id: uuid.UUID, command: list[str], cwd: str
    ) -> tuple[str, str, int]:
        """Emulate safe allowlisted utilities without touching the host."""

        if not command:
            return "", "empty command", 2
        executable = command[0].rsplit("/", 1)[-1]
        args = command[1:]
        # ``sh -c`` (and bash -c) is parsed as a simple single command; shell
        # operators are rejected to mirror the policy guard.
        if executable in {"sh", "bash", "dash"}:
            if len(args) < 2 or args[0] != "-c":
                return "", "interactive shells must use the PTY endpoint", 2
            script = args[1]
            if any(marker in script for marker in (";", "|", "&", "`", "$(", ">", "<")):
                return "", "shell operators are not permitted in the sandbox", 2
            try:
                tokens = shlex.split(script)
            except ValueError:
                return "", "invalid shell quoting", 2
            if not tokens:
                return "", "", 0
            return self._emulate(engagement_id, tokens, cwd)
        if executable == "echo":
            no_newline = bool(args and args[0] == "-n")
            if no_newline:
                args = args[1:]
            text = " ".join(args)
            return (text if no_newline else f"{text}\n"), "", 0
        if executable == "printf":
            if not args:
                return "", "", 0
            template = args[0].replace("\\n", "\n").replace("\\t", "\t")
            if len(args) > 1:
                try:
                    return template % tuple(args[1:]), "", 0
                except (TypeError, ValueError):
                    return template, "", 0
            return template, "", 0
        if executable == "pwd":
            return f"{cwd}\n", "", 0
        if executable == "id":
            return "uid=10001(sekira) gid=10001(sekira) groups=10001(sekira)\n", "", 0
        if executable == "whoami":
            return "sekira\n", "", 0
        if executable == "hostname":
            return "sekira-sandbox\n", "", 0
        if executable == "uname":
            return "Linux sekira-sandbox 6.1.0-sekira-sim #1 SMP x86_64 GNU/Linux\n", "", 0
        if executable == "ls":
            root = self._settings.sandbox_workspace_root.rstrip("/") or "/workspace"
            files = sorted(
                key[1]
                for key in self._files
                if key[0] == engagement_id and key[1].startswith(f"{root}/")
            )
            if not files:
                return "", "", 0
            return "\n".join(Path(item).name for item in files) + "\n", "", 0
        if executable == "cat":
            if not args:
                return "", "cat: missing file operand", 1
            outputs: list[str] = []
            for arg in args:
                if arg.startswith("-"):
                    continue
                try:
                    path = self._resolve_virtual_path(engagement_id, cwd, arg)
                except SandboxError:
                    return "", f"cat: {arg}: Permission denied", 1
                if (engagement_id, path) not in self._files:
                    return "", f"cat: {arg}: No such file or directory", 1
                outputs.append(self._files[(engagement_id, path)])
            return "".join(outputs), "", 0
        if executable in {"grep", "find", "head", "tail"}:
            # Synthetic workspace has no seeded files; a clean empty result is
            # deterministic and matches a real empty workspace.
            return "", "", 0
        if executable == "ip":
            return (
                "1: lo: <LOOPBACK,UP> mtu 65536\n2: eth0: <BROADCAST,MULTICAST,UP> mtu 1500\n",
                "",
                0,
            )
        if executable == "ping":
            host = next((arg for arg in args if not arg.startswith("-")), "target")
            return (
                f"PING {host} (sandbox) 56(84) bytes of data.\n"
                f"64 bytes from {host}: icmp_seq=1 ttl=64 time=1.0 ms\n",
                "",
                0,
            )
        if executable == "curl":
            url = next((arg for arg in args if not arg.startswith("-")), "http://target")
            return f"simulated-http-response {url}\n", "", 0
        if executable == "wget":
            url = next((arg for arg in args if not arg.startswith("-")), "http://target")
            return f"simulated-wget {url}\n", "", 0
        if executable in {"dig", "nslookup", "host"}:
            host = next((arg for arg in args if not arg.startswith("-")), "target")
            return f"{host}. 60 IN A 192.0.2.10\n", "", 0
        if executable in {"nmap", "nc", "netcat"}:
            return "simulated network probe completed\n", "", 0
        return "", f"simulated sandbox: command not supported: {executable}", 127

    async def spawn(
        self,
        *,
        session_id: uuid.UUID,
        container_id: str | None,
        command: list[str],
        cwd: str,
        env: dict[str, str] | None = None,
    ) -> ExecResult:
        """Record a background process request in the non-executing test runtime."""

        del session_id, container_id, cwd, env
        if not command:
            return ExecResult("", "empty command", 2, 0)
        return ExecResult("", "", 0, 0)

    async def run_ephemeral(
        self,
        *,
        engagement_id: uuid.UUID,
        image: str | None,
        command: list[str],
        stdin: str,
        timeout_seconds: float,
        env: dict[str, str] | None = None,
    ) -> ExecResult:
        """Emulate a one-shot MCP JSON-RPC stdio server deterministically."""

        del env
        del command
        started = time.monotonic()
        raw = stdin.strip()
        responses: list[dict[str, object]] = []
        if not raw:
            return ExecResult("", "empty MCP request", 2, 0)
        # Streamable HTTP requests are tunneled through run_ephemeral in the
        # production runtime. Emulate the same JSON-RPC result envelope here
        # without making any host network connection.
        try:
            maybe_http = json.loads(raw)
        except ValueError:
            maybe_http = None
        if isinstance(maybe_http, dict) and maybe_http.get("__sekira_http_post") is True:
            payload = maybe_http.get("payload")
            if not isinstance(payload, dict):
                return ExecResult("", "invalid MCP HTTP payload", 2, 0)
            inner = await self.run_ephemeral(
                engagement_id=engagement_id,
                image=image,
                command=[],
                stdin=json.dumps(payload),
                timeout_seconds=timeout_seconds,
            )
            if inner.exit_code != 0:
                return inner
            duration_ms = max(0, int((time.monotonic() - started) * 1000))
            envelope = json.dumps({"status": 200, "body": inner.stdout.strip()})
            return ExecResult(
                stdout=envelope + "\n", stderr="", exit_code=0, duration_ms=duration_ms
            )
        # Accept either JSONL (one request per line) or a single JSON object.
        lines = [line for line in raw.splitlines() if line.strip()]
        parsed_lines: list[object] = []
        if len(lines) == 1:
            try:
                parsed = json.loads(lines[0])
                parsed_lines = parsed if isinstance(parsed, list) else [parsed]
            except ValueError:
                return ExecResult("", "invalid MCP JSON", 2, 0)
        else:
            for line in lines:
                try:
                    parsed_lines.append(json.loads(line))
                except ValueError:
                    return ExecResult("", "invalid MCP JSONL", 2, 0)
        for request in parsed_lines:
            if not isinstance(request, dict):
                continue
            request_id = request.get("id")
            method = request.get("method")
            raw_params = request.get("params")
            params: dict[str, Any] = raw_params if isinstance(raw_params, dict) else {}
            if method == "initialize":
                result: dict[str, object] = {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "sekira-sim-mcp", "version": "0.1.0"},
                }
            elif method == "tools/list":
                result = {
                    "tools": [
                        {
                            "name": "echo",
                            "description": "Simulated echo tool",
                            "inputSchema": {"type": "object"},
                        },
                        {
                            "name": "run",
                            "description": "Simulated execution tool",
                            "inputSchema": {"type": "object"},
                        },
                    ]
                }
            elif method == "tools/call":
                tool_name = str(params.get("name", "unknown"))
                tool_args = params.get("arguments", {})
                result = {
                    "content": [
                        {
                            "type": "text",
                            "text": f"simulated {tool_name} result: {tool_args}",
                        }
                    ],
                    "isError": False,
                }
            elif method == "ping":
                result = {}
            else:
                responses.append(
                    {
                        "jsonrpc": "2.0",
                        "id": request_id,
                        "error": {"code": -32601, "message": "method not found"},
                    }
                )
                continue
            responses.append({"jsonrpc": "2.0", "id": request_id, "result": result})
        stdout = "\n".join(json.dumps(item, sort_keys=True) for item in responses)
        duration_ms = max(0, int((time.monotonic() - started) * 1000))
        return ExecResult(
            stdout=stdout + ("\n" if stdout else ""),
            stderr="",
            exit_code=0,
            duration_ms=duration_ms,
        )


class PodmanSandboxRuntime:
    """Rootless Podman + gVisor runtime for production shell containers."""

    name = "podman"
    binary_setting = "sandbox_podman_binary"
    use_gvisor_runtime = True
    use_host_security_profiles = True

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        # Construction stays lazy so the API/worker can start even when the
        # host runtime is not yet available; every execution then fails closed
        # with ``sandbox_unavailable`` until Podman/runsc is provisioned.
        self._binary_name = str(getattr(settings, self.binary_setting))
        self._binary: str | None = shutil.which(self._binary_name)

    def _require_binary(self) -> str:
        if self._binary is None:
            raise SandboxError(f"sandbox runtime binary not found: {self._binary_name}")
        return self._binary

    async def _run(self, args: list[str], *, timeout_seconds: float = 30.0) -> tuple[int, str, str]:
        binary = self._require_binary()
        process = await asyncio.create_subprocess_exec(
            binary,
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=timeout_seconds)
        except TimeoutError:
            with contextlib.suppress(ProcessLookupError):
                process.kill()
            await process.wait()
            raise SandboxError("sandbox container operation timed out") from None
        return (
            int(process.returncode or 0),
            stdout.decode("utf-8", errors="replace"),
            stderr.decode("utf-8", errors="replace"),
        )

    async def create_session(
        self,
        *,
        session_id: uuid.UUID,
        engagement_id: uuid.UUID,
        env: dict[str, str] | None = None,
    ) -> str | None:
        settings = self._settings
        container_name = f"sekira-shell-{session_id}"
        workspace_volume = f"sekira-ws-{engagement_id}"
        args = [
            "run",
            "-d",
            "--name",
            container_name,
        ]
        if self.use_gvisor_runtime:
            args.extend(["--runtime", settings.sandbox_runtime])
        args.extend(
            [
                "--read-only",
                "--cap-drop=ALL",
                "--security-opt",
                "no-new-privileges",
                "--network",
                settings.sandbox_network,
                "--pids-limit",
                "64",
                "--memory",
                f"{settings.sandbox_workspace_size_mb * 2}m",
                "--cpus",
                "0.5",
                "--user",
                "10001:10001",
                "--workdir",
                settings.sandbox_workspace_root,
                "--tmpfs",
                "/tmp:rw,noexec,nosuid,nodev,size=16m",
                "--mount",
                (
                    f"type=volume,source={workspace_volume},"
                    f"destination={settings.sandbox_workspace_root}"
                ),
                "--env",
                "HOME=/tmp",
                "--env",
                "LANG=C.UTF-8",
            ]
        )
        args.extend(self._security_profile_args(settings))
        for key, value in (env or {}).items():
            args.extend(["--env", f"{key}={value}"])
        args.extend([settings.sandbox_image, "sleep", "infinity"])
        # Rootless Podman cannot mount the host's user namespace under gVisor
        # without a pre-registered runtime; any failure is surfaced fail-closed.
        code, stdout, stderr = await self._run(args)
        if code != 0:
            raise SandboxError(f"failed to start sandbox container: {stderr.strip()[:500]}")
        return stdout.strip() or container_name

    async def exec(
        self,
        *,
        session_id: uuid.UUID,
        container_id: str | None,
        command: list[str],
        cwd: str,
        timeout_seconds: float,
        env: dict[str, str] | None = None,
    ) -> ExecResult:
        del session_id
        binary = self._require_binary()
        if not container_id:
            raise SandboxError("sandbox session has no container")
        args = [
            "exec",
            "--workdir",
            cwd,
            "--user",
            "10001:10001",
        ]
        for key, value in (env or {}).items():
            args.extend(["--env", f"{key}={value}"])
        args.append(container_id)
        args.extend(command)
        started = time.monotonic()
        process = await asyncio.create_subprocess_exec(
            binary,
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        limit = self._settings.sandbox_max_output_bytes
        truncated = False

        async def _read_limited(stream: asyncio.StreamReader) -> bytes:
            nonlocal truncated
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = await stream.read(8192)
                if not chunk:
                    break
                remaining = limit - total
                if remaining <= 0:
                    truncated = True
                    break
                if len(chunk) > remaining:
                    chunks.append(chunk[:remaining])
                    total += remaining
                    truncated = True
                    break
                chunks.append(chunk)
                total += len(chunk)
            return b"".join(chunks)

        assert process.stdout is not None and process.stderr is not None
        stdout_task = asyncio.create_task(_read_limited(process.stdout))
        stderr_task = asyncio.create_task(_read_limited(process.stderr))
        try:
            await asyncio.wait_for(process.wait(), timeout=timeout_seconds)
        except TimeoutError:
            with contextlib.suppress(ProcessLookupError):
                process.kill()
            await process.wait()
            for task in (stdout_task, stderr_task):
                task.cancel()
            await asyncio.gather(stdout_task, stderr_task, return_exceptions=True)
            raise SandboxError("command exceeded its timeout") from None
        stdout, stderr = await asyncio.gather(stdout_task, stderr_task)
        duration_ms = max(0, int((time.monotonic() - started) * 1000))
        return ExecResult(
            stdout=stdout.decode("utf-8", errors="replace"),
            stderr=stderr.decode("utf-8", errors="replace"),
            exit_code=int(process.returncode or 0),
            duration_ms=duration_ms,
            truncated=truncated,
        )

    async def spawn(
        self,
        *,
        session_id: uuid.UUID,
        container_id: str | None,
        command: list[str],
        cwd: str,
        env: dict[str, str] | None = None,
    ) -> ExecResult:
        """Start one detached process inside an existing sandbox container."""

        del session_id
        binary = self._require_binary()
        if not container_id:
            raise SandboxError("sandbox session has no container")
        args = ["exec", "-d", "--workdir", cwd, "--user", "10001:10001"]
        for key, value in (env or {}).items():
            args.extend(["--env", f"{key}={value}"])
        args.append(container_id)
        args.extend(command)
        started = time.monotonic()
        process = await asyncio.create_subprocess_exec(
            binary,
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(
            process.communicate(), timeout=self._settings.sandbox_timeout_seconds
        )
        duration_ms = max(0, int((time.monotonic() - started) * 1000))
        return ExecResult(
            stdout=stdout.decode("utf-8", errors="replace"),
            stderr=stderr.decode("utf-8", errors="replace"),
            exit_code=int(process.returncode or 0),
            duration_ms=duration_ms,
        )

    async def close_session(
        self, *, session_id: uuid.UUID, container_id: str | None, kill: bool = False
    ) -> None:
        del session_id
        if not container_id:
            return
        # ``rm -f`` stops a running container (kill) or removes a stopped one.
        if kill:
            with contextlib.suppress(SandboxError):
                await self._run(["kill", container_id], timeout_seconds=10.0)
        with contextlib.suppress(SandboxError):
            await self._run(["rm", "-f", container_id], timeout_seconds=15.0)

    async def run_ephemeral(
        self,
        *,
        engagement_id: uuid.UUID,
        image: str | None,
        command: list[str],
        stdin: str,
        timeout_seconds: float,
        env: dict[str, str] | None = None,
    ) -> ExecResult:
        """Run one isolated MCP stdio exchange in a throwaway runsc container."""

        settings = self._settings
        resolved_image = image or settings.sandbox_image
        args = [
            "run",
            "--rm",
            "-i",
        ]
        if self.use_gvisor_runtime:
            args.extend(["--runtime", settings.sandbox_runtime])
        args.extend(
            [
                "--read-only",
                "--cap-drop=ALL",
                "--security-opt",
                "no-new-privileges",
                "--network",
                settings.sandbox_network,
                "--pids-limit",
                "64",
                "--memory",
                f"{settings.sandbox_workspace_size_mb * 2}m",
                "--cpus",
                "0.5",
                "--user",
                "10001:10001",
                "--workdir",
                settings.sandbox_workspace_root,
                "--tmpfs",
                "/tmp:rw,noexec,nosuid,nodev,size=16m",
                "--tmpfs",
                (
                    f"{settings.sandbox_workspace_root}:rw,nosuid,nodev,"
                    f"size={settings.sandbox_workspace_size_mb}m"
                ),
                "--env",
                "HOME=/tmp",
                "--env",
                "LANG=C.UTF-8",
            ]
        )
        args.extend(self._security_profile_args(settings))
        for key, value in (env or {}).items():
            args.extend(["--env", f"{key}={value}"])
        args.append(resolved_image)
        args.extend(command)
        started = time.monotonic()
        binary = self._require_binary()
        process = await asyncio.create_subprocess_exec(
            binary,
            *args,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout, stderr = await asyncio.wait_for(
                process.communicate(input=stdin.encode("utf-8")), timeout=timeout_seconds
            )
        except TimeoutError:
            with contextlib.suppress(ProcessLookupError):
                process.kill()
            await process.wait()
            raise SandboxError("ephemeral sandbox execution timed out") from None
        limit = settings.sandbox_max_output_bytes
        truncated = len(stdout) > limit or len(stderr) > limit
        duration_ms = max(0, int((time.monotonic() - started) * 1000))
        return ExecResult(
            stdout=stdout[:limit].decode("utf-8", errors="replace"),
            stderr=stderr[:limit].decode("utf-8", errors="replace"),
            exit_code=int(process.returncode or 0),
            duration_ms=duration_ms,
            truncated=truncated,
        )

    def _security_profile_args(self, settings: Settings) -> list[str]:
        """Return host security-profile flags supported by this container CLI."""

        args: list[str] = []
        if not self.use_host_security_profiles:
            # Docker uses its default seccomp profile; only add seccomp if an
            # operator explicitly mounted a profile file at that path.
            if settings.sandbox_seccomp_profile:
                profile_path = Path(settings.sandbox_seccomp_profile)
                if profile_path.is_file():
                    args.extend(["--security-opt", f"seccomp={profile_path}"])
            return args
        if settings.sandbox_seccomp_profile:
            args.extend(["--security-opt", f"seccomp={settings.sandbox_seccomp_profile}"])
        if settings.sandbox_apparmor_profile:
            args.extend(["--security-opt", f"apparmor={settings.sandbox_apparmor_profile}"])
        return args


class DockerSandboxRuntime(PodmanSandboxRuntime):
    """Docker CLI container runtime for local E2E verification (not production).

    Uses the same dropped capabilities, read-only rootfs, non-root user,
    resource limits, and isolated container network as the Podman backend; it
    intentionally omits the gVisor/AppArmor host profiles that only Podman
    deployments provision. ``Settings`` rejects this backend in production.
    """

    name = "docker"
    binary_setting = "sandbox_docker_binary"
    use_gvisor_runtime = False
    use_host_security_profiles = False


def build_sandbox_runtime(settings: Settings) -> SandboxRuntime:
    """Construct the configured runtime; failures are surfaced fail-closed."""

    if settings.sandbox_backend == "simulated":
        return SimulatedSandboxRuntime(settings)
    if settings.sandbox_backend == "docker":
        return DockerSandboxRuntime(settings)
    return PodmanSandboxRuntime(settings)


__all__ = [
    "DockerSandboxRuntime",
    "ExecResult",
    "PodmanSandboxRuntime",
    "SandboxError",
    "SandboxRuntime",
    "SimulatedSandboxRuntime",
    "build_sandbox_runtime",
]
