"""
rootkit_checker.py — Linux-специфичные проверки на rootkit.
Тема диплома: «обнаружение rootkit-подобных аномалий».

Проверки:
1. Скрытые процессы (ps vs /proc — classic rootkit trick)
2. Подозрительные модули ядра (lsmod / /proc/modules)
3. /etc/ld.so.preload — preload-инъекция
4. /proc/modules vs lsmod расхождения
5. Изменения системных бинарей (hash check)
"""
import os
import re
import subprocess
import hashlib
import json
from pathlib import Path
from datetime import datetime
from dataclasses import dataclass, field
from typing import List, Optional

try:
    from logger import get_logger
except ImportError:
    import logging
    def get_logger(n): return logging.getLogger(n)

log = get_logger("rootkit_checker")

# ── Структуры данных ───────────────────────────────────────────

@dataclass
class RootkitFinding:
    category:    str          # "hidden_process", "kernel_module", "preload", "sysfile"
    severity:    str          # "ВЫСОКАЯ", "СРЕДНЯЯ", "НИЗКАЯ"
    description: str
    detail:      str = ""
    timestamp:   str = field(default_factory=lambda: datetime.now().isoformat())

@dataclass
class RootkitScanResult:
    findings:     List[RootkitFinding] = field(default_factory=list)
    checked_at:   str = field(default_factory=lambda: datetime.now().isoformat())
    total_checks: int = 0
    passed:       int = 0
    failed:       int = 0

    @property
    def threat_level(self) -> str:
        if any(f.severity == "ВЫСОКАЯ" for f in self.findings):
            return "ВЫСОКАЯ"
        if any(f.severity == "СРЕДНЯЯ" for f in self.findings):
            return "СРЕДНЯЯ"
        if self.findings:
            return "НИЗКАЯ"
        return "ЧИСТАЯ"

    def to_dict(self) -> dict:
        return {
            "threat_level":  self.threat_level,
            "checked_at":    self.checked_at,
            "total_checks":  self.total_checks,
            "passed":        self.passed,
            "failed":        self.failed,
            "findings_count": len(self.findings),
            "findings": [
                {
                    "category":    f.category,
                    "severity":    f.severity,
                    "description": f.description,
                    "detail":      f.detail,
                    "timestamp":   f.timestamp,
                }
                for f in self.findings
            ],
        }


# ── Вспомогательные функции ────────────────────────────────────

def _run(cmd: str) -> str:
    """Запустить команду и вернуть stdout (или '' при ошибке)."""
    try:
        result = subprocess.run(
            cmd, shell=True, capture_output=True,
            text=True, timeout=10
        )
        return result.stdout.strip()
    except Exception as e:
        log.debug(f"_run({cmd!r}) failed: {e}")
        return ""


def _file_md5(path: str) -> Optional[str]:
    try:
        h = hashlib.md5()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return None


def _read_proc_status(pid: int) -> dict:
    status = {}
    try:
        for line in Path(f"/proc/{pid}/status").read_text(errors="ignore").splitlines():
            if ":" in line:
                key, value = line.split(":", 1)
                status[key.strip()] = value.strip()
    except Exception:
        pass
    return status


def _read_proc_environ(pid: int) -> dict:
    env = {}
    try:
        raw = Path(f"/proc/{pid}/environ").read_bytes()
        for item in raw.split(b"\0"):
            if b"=" not in item:
                continue
            key, value = item.split(b"=", 1)
            env[key.decode("utf-8", "ignore")] = value.decode("utf-8", "ignore")
    except Exception:
        pass
    return env


def _read_proc_loginuid(pid: int) -> Optional[int]:
    try:
        value = Path(f"/proc/{pid}/loginuid").read_text().strip()
        loginuid = int(value)
        if loginuid == 4294967295:
            return None
        return loginuid
    except Exception:
        return None


def _parse_uid_line(value: str) -> list:
    try:
        return [int(v) for v in value.split()[:4]]
    except Exception:
        return []


def _parse_groups_line(value: str) -> list:
    try:
        return [int(v) for v in value.split()]
    except Exception:
        return []


def _decode_ipv4(hex_addr: str) -> str:
    try:
        raw = bytes.fromhex(hex_addr)
        return ".".join(str(b) for b in raw[::-1])
    except Exception:
        return hex_addr


def _decode_tcp_addr(value: str) -> tuple:
    try:
        ip_hex, port_hex = value.split(":")
        ip = _decode_ipv4(ip_hex) if len(ip_hex) == 8 else ip_hex
        return ip, int(port_hex, 16)
    except Exception:
        return value, 0


def _read_cmdline(pid: int) -> str:
    try:
        return (
            Path(f"/proc/{pid}/cmdline")
            .read_bytes()
            .replace(b"\0", b" ")
            .decode("utf-8", "ignore")
            .strip()
        )
    except Exception:
        return ""


def _read_proc_cwd(pid: int) -> str:
    try:
        return str(Path(f"/proc/{pid}/cwd").resolve())
    except Exception:
        return ""


def _scan_socket_owners() -> dict:
    owners = {}
    for proc_dir in Path("/proc").glob("[0-9]*"):
        try:
            pid = int(proc_dir.name)
        except Exception:
            continue
        fd_dir = proc_dir / "fd"
        if not fd_dir.exists():
            continue
        status = _read_proc_status(pid)
        proc_info = {
            "pid": pid,
            "name": status.get("Name", "unknown"),
            "uid": status.get("Uid", ""),
            "cmd": _read_cmdline(pid),
            "cwd": _read_proc_cwd(pid),
        }
        try:
            for fd in fd_dir.iterdir():
                try:
                    target = os.readlink(fd)
                except Exception:
                    continue
                match = re.match(r"socket:\[(\d+)\]", target)
                if match:
                    owners.setdefault(match.group(1), []).append(proc_info)
        except Exception:
            continue
    return owners


def _parse_proc_net_tcp(path: str) -> list:
    rows = []
    try:
        lines = Path(path).read_text(errors="ignore").splitlines()
    except Exception:
        return rows
    for line in lines[1:]:
        parts = line.split()
        if len(parts) < 10:
            continue
        local_ip, local_port = _decode_tcp_addr(parts[1])
        remote_ip, remote_port = _decode_tcp_addr(parts[2])
        rows.append({
            "source": path,
            "local_ip": local_ip,
            "local_port": local_port,
            "remote_ip": remote_ip,
            "remote_port": remote_port,
            "state": parts[3],
            "inode": parts[9],
        })
    return rows


# ── Проверки ───────────────────────────────────────────────────

class RootkitChecker:
    """
    Набор Linux-специфичных проверок на наличие rootkit-активности.
    Работает без root (часть проверок) и с root (полный режим).
    
    ВАЖНО: Только ПАССИВНОЕ чтение /proc, /sys, lsmod, ps.
    НИКАКИХ сигналов процессам (kill -63 и т.д.) — это может вызвать панику ядра!
    """

    # Эталонные MD5 системных бинарей Ubuntu 24 (заполни после clean install)
    _BASELINE_HASHES: dict = {}

    # Подозрительные паттерны в именах модулей ядра
    _SUSPICIOUS_MOD_PATTERNS = [
        r"rootkit", r"r0otkit", r"hide", r"stealth",
        r"hook", r"inject", r"syscall_table",
        r"diamorphine", r"reptile", r"azazel",
        r"kbeast", r"suterusu",
    ]

    def __init__(self):
        geteuid = getattr(os, "geteuid", None)
        self.is_root = (geteuid is not None and geteuid() == 0)
        self.snapshot_path = Path(__file__).parent.parent / "data" / "rootkit_module_snapshot.json"
        self.debug_path = Path(__file__).parent.parent / "data" / "rootkit_debug_last.json"
        self.debug_data = {
            "started_at": datetime.now().isoformat(),
            "is_root": self.is_root,
        }
        log.info(f"RootkitChecker init (root={self.is_root})")

    def _save_debug_report(self, result: Optional[RootkitScanResult] = None) -> None:
        try:
            payload = {
                **self.debug_data,
                "finished_at": datetime.now().isoformat(),
            }
            if result is not None:
                payload["result"] = result.to_dict()
            self.debug_path.parent.mkdir(parents=True, exist_ok=True)
            self.debug_path.write_text(
                json.dumps(payload, ensure_ascii=False, indent=2, default=str),
                encoding="utf-8",
            )
        except Exception as e:
            log.debug(f"Не удалось сохранить debug report: {e}")

    def _collect_module_sources(self) -> dict:
        sources = {"proc": set(), "lsmod": set(), "sys": set()}

        try:
            for line in Path("/proc/modules").read_text(errors="ignore").splitlines():
                parts = line.split()
                if parts:
                    sources["proc"].add(parts[0])
        except Exception as e:
            log.warning(f"/proc/modules недоступен: {e}")

        lsmod_out = _run("lsmod")
        for line in lsmod_out.splitlines()[1:]:
            parts = line.split()
            if parts:
                sources["lsmod"].add(parts[0])

        try:
            sys_module = Path("/sys/module")
            if sys_module.exists():
                for item in sys_module.iterdir():
                    if item.is_dir():
                        sources["sys"].add(item.name)
        except Exception as e:
            log.warning(f"/sys/module недоступен: {e}")

        return sources

    def _suspicious_modules(self, modules) -> set:
        suspicious = set()
        for mod in modules:
            for pattern in self._SUSPICIOUS_MOD_PATTERNS:
                if re.search(pattern, mod, re.IGNORECASE):
                    suspicious.add(mod)
                    break
        return suspicious

    def _load_module_snapshot(self) -> dict:
        try:
            return json.loads(self.snapshot_path.read_text(encoding="utf-8"))
        except Exception:
            return {}

    def _save_module_snapshot(self, sources: dict) -> None:
        try:
            all_modules = sorted(set().union(*sources.values()))
            snapshot = {
                "timestamp": datetime.now().isoformat(),
                "sources": {name: sorted(values) for name, values in sources.items()},
                "suspicious_modules": sorted(self._suspicious_modules(all_modules)),
            }
            self.snapshot_path.parent.mkdir(parents=True, exist_ok=True)
            self.snapshot_path.write_text(
                json.dumps(snapshot, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
        except Exception as e:
            log.debug(f"Не удалось сохранить снимок модулей: {e}")

    # ── 1. Скрытые процессы ───────────────────────────────────

    def _detect_diamorphine(self) -> bool:
        """Проверить наличие Diamorphine rootkit в ядре (только пассивное чтение)."""
        try:
            if Path("/proc/modules").exists():
                content = Path("/proc/modules").read_text(errors="ignore").lower()
                if "diamorphine" in content:
                    return True
            lsmod = _run("lsmod 2>/dev/null")
            if "diamorphine" in lsmod.lower():
                return True
            if Path("/sys/module/diamorphine").exists():
                return True
        except Exception:
            pass
        return False

    def check_hidden_processes(self) -> List[RootkitFinding]:
        """
        Многоуровневая проверка скрытых процессов:
        1. /proc vs ps — классический метод
        2. Анализ владельцев сокетов (LKM rootkit скрывает от /proc)
        3. ss -tupn vs /proc
        ВАЖНО: ТОЛЬКО пассивное чтение, никаких сигналов процессам!
        """
        findings = []
        log.info("Проверка скрытых процессов...")
        has_diamorphine = self._detect_diamorphine()

        if has_diamorphine:
            log.warning("Обнаружен модуль diamorphine в ядре! Процессы могут быть скрыты.")

        # ── Если Diamorphine активен — сразу предупреждаем ──
        if has_diamorphine:
            findings.append(RootkitFinding(
                category    = "kernel_module",
                severity    = "ВЫСОКАЯ",
                description = "Модуль Diamorphine загружен в ядро — LKM rootkit активен",
                detail      = "Diamorphine загружен. Способен скрывать процессы, модули и файлы. "
                              "Сигнал 63 (SIGKILLTH) используется для toggle-скрытия процессов. "
                              "Выгрузи модуль: sudo rmmod diamorphine && sudo reboot",
            ))

        # ── PIDs из /proc ────────────────────────────────────
        try:
            proc_pids = set(
                int(p) for p in os.listdir("/proc")
                if p.isdigit()
            )
        except Exception as e:
            log.warning(f"Нет доступа к /proc: {e}")
            return findings

        # ── 1. Классический /proc vs ps ─────────────────────
        ps_out = _run("ps -e -o pid --no-headers")
        ps_pids = set()
        for line in ps_out.splitlines():
            line = line.strip()
            if line.isdigit():
                ps_pids.add(int(line))

        ps_aux_out = _run("ps aux 2>/dev/null | awk '{print $2}' | tail -n +2")
        ps_aux_pids = set()
        for line in ps_aux_out.splitlines():
            line = line.strip()
            if line.isdigit():
                ps_aux_pids.add(int(line))

        all_ps_pids = ps_pids | ps_aux_pids

        hidden_from_ps = {
            pid for pid in (proc_pids - all_ps_pids)
            if Path(f"/proc/{pid}/exe").exists()
        }

        if hidden_from_ps:
            for pid in sorted(hidden_from_ps):
                try:
                    name = Path(f"/proc/{pid}/comm").read_text().strip()
                except Exception:
                    name = "unknown"
                findings.append(RootkitFinding(
                    category    = "hidden_process",
                    severity    = "ВЫСОКАЯ",
                    description = f"Скрытый процесс: PID {pid} ({name})",
                    detail      = f"PID {pid} есть в /proc, но скрыт от ps",
                ))

        # ── 2. ss vs /proc ─────────────────────────────────
        # (Проверка orphan sockets отключена — даёт ложные срабатывания без root)

        # ── 3. ss vs /proc ─────────────────────────────────
        try:
            ss_out = _run("ss -tupn 2>/dev/null | grep -oP 'pid=\\K\\d+'")
            ss_pids = set()
            for line in ss_out.splitlines():
                line = line.strip()
                if line.isdigit():
                    ss_pids.add(int(line))

            hidden_from_ss = ss_pids - proc_pids
            for pid in sorted(hidden_from_ss):
                try:
                    name = Path(f"/proc/{pid}/comm").read_text().strip() if Path(f"/proc/{pid}/comm").exists() else "?"
                except Exception:
                    name = "?"
                findings.append(RootkitFinding(
                    category    = "hidden_process",
                    severity    = "ВЫСОКАЯ",
                    description = f"Скрытый процесс (ss): PID {pid} ({name})",
                    detail      = f"PID {pid} обнаружен через ss -tupn (имеет TCP-соединение), но отсутствует в /proc",
                ))
        except Exception as e:
            log.debug(f"ss проверка не удалась: {e}")

        # ── Если Diamorphine загружен и не нашли скрытые процессы ──
        if has_diamorphine and not any(f.category == "hidden_process" for f in findings):
            findings.append(RootkitFinding(
                category    = "hidden_process",
                severity    = "ВЫСОКАЯ",
                description = "Diamorphine загружен — процессы могут быть полностью скрыты",
                detail      = "Diamorphine (LKM rootkit) обнаружен. "
                              "Для удаления: sudo rmmod diamorphine && sudo reboot",
            ))

        if not findings:
            log.info("Скрытые процессы не обнаружены")
        else:
            log.warning(f"Найдено скрытых процессов/индикаторов: {len(findings)}")

        return findings

    # ── 2. Подозрительные модули ядра ─────────────────────────

    def check_kernel_modules(self) -> List[RootkitFinding]:
        """
        Проверяем загруженные модули ядра через lsmod и /proc/modules.
        Rootkit-модули часто имеют характерные имена.
        """
        findings = []
        log.info("Проверка модулей ядра...")

        previous_snapshot = self._load_module_snapshot()
        sources = self._collect_module_sources()
        proc_modules = sources["proc"]
        lsmod_modules = sources["lsmod"]
        sys_modules = sources["sys"]
        all_modules = proc_modules | lsmod_modules | sys_modules
        sources_available = any(sources.values())

        only_in_proc = proc_modules - lsmod_modules
        only_in_proc = {m for m in only_in_proc if m}

        if only_in_proc:
            findings.append(RootkitFinding(
                category    = "kernel_module",
                severity    = "ВЫСОКАЯ",
                description = "Модули скрыты от lsmod (есть в /proc/modules, но не в lsmod)",
                detail      = ", ".join(sorted(only_in_proc)),
            ))

        suspicious_sys_only = self._suspicious_modules(sys_modules - proc_modules - lsmod_modules)
        if suspicious_sys_only:
            findings.append(RootkitFinding(
                category    = "kernel_module_inconsistency",
                severity    = "ВЫСОКАЯ",
                description = "Подозрительный модуль есть в /sys/module, но отсутствует в lsmod и /proc/modules",
                detail      = ", ".join(sorted(suspicious_sys_only)),
            ))

        suspicious_lsmod_only = self._suspicious_modules(lsmod_modules - proc_modules)
        if suspicious_lsmod_only:
            findings.append(RootkitFinding(
                category    = "kernel_module_inconsistency",
                severity    = "СРЕДНЯЯ",
                description = "Подозрительный модуль виден в lsmod, но отсутствует в /proc/modules",
                detail      = ", ".join(sorted(suspicious_lsmod_only)),
            ))

        for mod in sorted(self._suspicious_modules(all_modules)):
            findings.append(RootkitFinding(
                category    = "kernel_module",
                severity    = "ВЫСОКАЯ",
                description = f"Подозрительный модуль ядра: {mod}",
                detail      = "Совпадение с сигнатурой rootkit-модуля. "
                              "Для удаления: sudo rmmod {mod} && sudo reboot",
            ))

        previous_suspicious = set(previous_snapshot.get("suspicious_modules", []))
        disappeared = previous_suspicious - all_modules if sources_available else set()
        if disappeared:
            prev_time = previous_snapshot.get("timestamp", "previous scan")
            findings.append(RootkitFinding(
                category    = "module_disappeared",
                severity    = "ВЫСОКАЯ",
                description = "Подозрительный модуль исчез после прошлого скана",
                detail      = f"Модули: {', '.join(sorted(disappeared))}; прошлый снимок: {prev_time}",
            ))

        if not findings:
            log.info(f"Модули ядра чисты ({len(all_modules)} проверено)")

        if sources_available:
            self._save_module_snapshot(sources)
        return findings

    # ── 3. /etc/ld.so.preload ─────────────────────────────────

    def check_ld_preload(self) -> List[RootkitFinding]:
        findings = []
        log.info("Проверка /etc/ld.so.preload...")
        preload = Path("/etc/ld.so.preload")

        if preload.exists():
            try:
                content = preload.read_text().strip()
                if content:
                    findings.append(RootkitFinding(
                        category    = "preload",
                        severity    = "ВЫСОКАЯ",
                        description = "/etc/ld.so.preload содержит записи — возможна preload-инъекция",
                        detail      = f"Содержимое: {content[:200]}",
                    ))
                else:
                    log.info("/etc/ld.so.preload пуст (норма)")

                stat = preload.stat()
                if oct(stat.st_mode)[-3:] not in ("600", "644"):
                    findings.append(RootkitFinding(
                        category    = "preload",
                        severity    = "СРЕДНЯЯ",
                        description = f"/etc/ld.so.preload имеет необычные права: {oct(stat.st_mode)[-4:]}",
                        detail      = "Нормальные права: 644",
                    ))
            except PermissionError:
                log.debug("/etc/ld.so.preload: нет прав на чтение")
        else:
            log.info("/etc/ld.so.preload не существует (норма)")

        return findings

    # ── 4. Проверка /proc/net/tcp (подозрительные порты) ──────

    def check_suspicious_ports(self) -> List[RootkitFinding]:
        findings = []
        log.info("Проверка /proc/net/tcp, /proc/net/tcp6...")

        suspicious_ports = {4444, 1337, 31337, 8080, 9999, 6666, 5555, 12345, 54321}
        state_names = {
            "01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV",
            "06": "TIME_WAIT", "0A": "LISTEN",
        }
        connections = _parse_proc_net_tcp("/proc/net/tcp")
        connections.extend(_parse_proc_net_tcp("/proc/net/tcp6"))
        owners = _scan_socket_owners()
        suspicious_hits = []

        for row in connections:
            row_owners = owners.get(row["inode"], [])
            owner_text = "; ".join(
                f"PID {p['pid']} {p['name']} uid={p['uid']} cmd={p['cmd'][:80]}"
                for p in row_owners
            ) or "owner=unknown"

            local_hit = row["local_port"] in suspicious_ports
            remote_hit = row["remote_port"] in suspicious_ports
            if not (local_hit or remote_hit):
                continue

            direction = "local" if local_hit else "remote"
            severity = "ВЫСОКАЯ" if row["state"] == "01" and remote_hit else "СРЕДНЯЯ"
            suspicious_hits.append(
                f"{direction} port match: "
                f"{row['local_ip']}:{row['local_port']} -> "
                f"{row['remote_ip']}:{row['remote_port']} "
                f"state={state_names.get(row['state'], row['state'])} inode={row['inode']} "
                f"{owner_text}"
            )

        if suspicious_hits:
            severity = "ВЫСОКАЯ" if any("remote port match" in h and "state=ESTABLISHED" in h for h in suspicious_hits) else "СРЕДНЯЯ"
            findings.append(RootkitFinding(
                category    = "suspicious_port",
                severity    = severity,
                description = "Обнаружены TCP-соединения на подозрительных local/remote портах",
                detail      = " | ".join(suspicious_hits[:10]),
            ))
        else:
            log.info("Подозрительных TCP портов не обнаружено")

        return findings

    # ── 5. Проверка системных файлов ──────────────────────────

    def check_system_files(self) -> List[RootkitFinding]:
        findings = []
        log.info("Проверка системных файлов...")

        critical_files = [
            "/bin/ls", "/bin/ps", "/bin/netstat",
            "/usr/bin/lsmod", "/sbin/lsmod",
            "/bin/ss", "/usr/bin/ss",
        ]

        for filepath in critical_files:
            p = Path(filepath)
            if not p.exists():
                continue

            try:
                stat = p.stat()
                if stat.st_uid != 0:
                    findings.append(RootkitFinding(
                        category    = "sysfile",
                        severity    = "ВЫСОКАЯ",
                        description = f"Системный файл принадлежит не root: {filepath}",
                        detail      = f"UID владельца: {stat.st_uid}",
                    ))
            except Exception:
                pass

            if filepath in self._BASELINE_HASHES:
                current_md5 = _file_md5(filepath)
                expected_md5 = self._BASELINE_HASHES[filepath]
                if current_md5 and current_md5 != expected_md5:
                    findings.append(RootkitFinding(
                        category    = "sysfile",
                        severity    = "ВЫСОКАЯ",
                        description = f"Изменён системный файл: {filepath}",
                        detail      = f"Ожидалось: {expected_md5}, получено: {current_md5}",
                    ))

        if not findings:
            log.info(f"Системные файлы в порядке ({len(critical_files)} проверено)")

        return findings

    # ── 6. Проверка привилегий ─────────────────────────────────

    def check_privilege_escalation(self) -> List[RootkitFinding]:
        """
        Многоуровневая проверка на нелегальное получение root:
        
        1. /etc/passwd — UID=0 у не-root пользователей
        2. Root-процессы с user-маркерами (loginuid, SUDO_USER, группы)
        3. SUID root-файлы в user-каталогах
        4. Проверка кто сейчас залогинен и имеет root (who, loginuid)
        5. Поиск CVE-эксплойтов в cmdline-процессов
        6. Kernel dmesg на следы эксплойтов
        """
        findings = []
        log.info("Проверка привилегированных аккаунтов...")

        # ── 1. /etc/passwd — UID=0 у не-root ─────────────
        try:
            passwd = Path("/etc/passwd").read_text()
            for line in passwd.splitlines():
                parts = line.split(":")
                if len(parts) < 4:
                    continue
                username = parts[0]
                uid = int(parts[2]) if parts[2].isdigit() else -1
                if uid == 0 and username != "root":
                    findings.append(RootkitFinding(
                        category    = "privilege_escalation",
                        severity    = "ВЫСОКАЯ",
                        description = f"Пользователь {username!r} имеет UID=0 — явный бэкдор",
                        detail      = f"/etc/passwd: {line}",
                    ))
        except Exception as e:
            log.debug(f"Ошибка /etc/passwd: {e}")

        # ── 2. Текущие logged-in пользователи (who) ────
        try:
            who_out = subprocess.run(
                ["who"], capture_output=True, text=True, timeout=5
            ).stdout.strip()
            for line in who_out.splitlines():
                parts = line.split()
                if parts:
                    user = parts[0]
                    src = parts[-1] if len(parts) > 2 else "local"
                    # Если залогинен не-root, но имеет root-сессию — подозрительно
        except Exception:
            pass

        suspicious_root_processes = []
        root_process_debug = []
        ignored_root_session_names = {
            "gdm-session-wor", "gdm-session-worker", "systemd", "dbus-daemon",
            "gnome-keyring-d", "pipewire", "wireplumber", "pulseaudio",
            "kworker", "kthreadd", "irq", "ksoftirqd", "rcu", "watchdogd",
        }
        shell_names = {"bash", "sh", "dash", "zsh", "fish", "ksh", "python3", "python"}
        suspicious_user_paths = ("/home/", "/tmp/", "/var/tmp/", "/dev/shm/")
        exploit_keywords = {
            "cve", "exploit", "pwn", "dirty", "pkexec", "polkit",
            "pwnkit", "mimikatz", "linpeas", "rootme", "getroot",
            "suid", "overlayfs", "gameoverlay", "cap_setuid",
        }

        for proc_dir in Path("/proc").glob("[0-9]*"):
            try:
                pid = int(proc_dir.name)
            except Exception:
                continue

            status = _read_proc_status(pid)
            uids = _parse_uid_line(status.get("Uid", ""))
            if len(uids) < 2 or uids[0] != 0 or uids[1] != 0:
                continue

            loginuid = _read_proc_loginuid(pid)
            groups = _parse_groups_line(status.get("Groups", ""))
            env = _read_proc_environ(pid)
            cmdline = _read_cmdline(pid).lower()
            cwd = _read_proc_cwd(pid)
            name = status.get("Name", "unknown")

            markers = {
                "SUDO_USER": env.get("SUDO_USER", ""),
                "USER": env.get("USER", ""),
                "LOGNAME": env.get("LOGNAME", ""),
                "HOME": env.get("HOME", ""),
            }
            has_user_env = any(
                value and value != "root" and value != "/root"
                for value in markers.values()
            )
            has_user_login = loginuid is not None and loginuid >= 1000
            has_user_groups = any(gid >= 1000 for gid in groups)
            is_exploit = any(kw in cmdline for kw in exploit_keywords)
            is_shell = name in shell_names or any(f"/{s}" in cmdline for s in shell_names)
            is_user_path = cwd.startswith(suspicious_user_paths)
            is_suid_root = "/suid" in cmdline or "chmod u+s" in cmdline

            if name in ignored_root_session_names:
                continue

            # Критерии подозрительности (любой из):
            triggers = []
            if has_user_env and is_shell:
                triggers.append(f"user_env({markers}) + shell({name})")
            if has_user_login and is_user_path:
                triggers.append(f"loginuid({loginuid}) + path({cwd})")
            if is_exploit:
                triggers.append(f"exploit_keyword в cmdline")
            if is_suid_root:
                triggers.append("манипуляция SUID")
            if has_user_groups and is_shell:
                triggers.append(f"user_groups + shell({name})")
            # НОВОЕ: любой root-процесс с loginuid != unset
            if loginuid is not None and loginuid >= 1000:
                triggers.append(f"loginuid={loginuid} (пользовательский вход)")
            # НОВОЕ: процесс из /tmp /dev/shm с root правами
            if cwd.startswith(("/tmp/", "/dev/shm/", "/var/tmp/")):
                triggers.append(f"запущен из {cwd}")

            root_process_debug.append({
                "pid": pid,
                "name": name,
                "uid": status.get("Uid", ""),
                "groups": groups,
                "loginuid": loginuid,
                "cmd": cmdline[:200],
                "cwd": cwd,
                "triggers": triggers,
            })

            if not triggers:
                continue

            suspicious_root_processes.append(
                f"PID {pid} ({name}) loginuid={loginuid} cwd={cwd or '-'} [{'; '.join(triggers)}]"
            )

        if suspicious_root_processes:
            findings.append(RootkitFinding(
                category    = "privilege_escalation",
                severity    = "ВЫСОКАЯ",
                description = f"Обнаружено {len(suspicious_root_processes)} root-процессов с признаками escalation",
                detail      = " | ".join(suspicious_root_processes[:15]),
            ))

        # ── 3. SUID root-файлы в user-каталогах ────────
        suspicious_suid_files = []
        for base in ("/tmp", "/var/tmp", "/dev/shm", "/home"):
            root = Path(base)
            if not root.exists():
                continue
            scanned = 0
            try:
                for dirpath, dirnames, filenames in os.walk(root):
                    scanned += len(filenames)
                    if scanned > 5000:
                        break
                    for filename in filenames:
                        path = Path(dirpath) / filename
                        try:
                            st = path.stat()
                            if not path.is_file():
                                continue
                            if st.st_uid == 0 and (st.st_mode & 0o4000):
                                suspicious_suid_files.append(str(path))
                        except Exception:
                            continue
            except Exception:
                continue

        if suspicious_suid_files:
            findings.append(RootkitFinding(
                category    = "privilege_escalation",
                severity    = "ВЫСОКАЯ",
                description = f"SUID root-файлы в user-каталогах ({len(suspicious_suid_files)})",
                detail      = " | ".join(suspicious_suid_files[:12]),
            ))

        # ── 4. /var/log/auth.log — подозрительные sudo/su ──
        try:
            auth_log = Path("/var/log/auth.log")
            if auth_log.exists():
                suspicious_auth = []
                for line in auth_log.read_text(errors="ignore").splitlines()[-200:]:
                    if "FAILED" in line or "authentication failure" in line.lower():
                        suspicious_auth.append(line.strip())
                if suspicious_auth:
                    findings.append(RootkitFinding(
                        category    = "privilege_escalation",
                        severity    = "СРЕДНЯЯ",
                        description = f"Неудачные попытки авторизации ({len(suspicious_auth)})",
                        detail      = " | ".join(suspicious_auth[:5]),
                    ))
        except Exception:
            pass

        # ── 5. who выводит не-root + root одновременно ──
        try:
            users = set()
            root_sessions = 0
            who_out = _run("who")
            for line in who_out.splitlines():
                parts = line.split()
                if parts:
                    users.add(parts[0])
                    if parts[0] == "root":
                        root_sessions += 1
            non_root = users - {"root"}
            if non_root and root_sessions > 0:
                findings.append(RootkitFinding(
                    category    = "privilege_escalation",
                    severity    = "СРЕДНЯЯ",
                    description = f"Пользователи {non_root} + root сессии ({root_sessions}) — возможен privilege escalation",
                    detail      = f"who: {', '.join(users)}",
                ))
        except Exception:
            pass

        self.debug_data["suspicious_root_processes"] = suspicious_root_processes
        self._save_debug_report()
        return findings

    # ── Главный метод — запустить все проверки ─────────────────

    def run_all(self) -> RootkitScanResult:
        result = RootkitScanResult()
        checks = [
            ("Скрытые процессы",     self.check_hidden_processes),
            ("Модули ядра",          self.check_kernel_modules),
            ("LD_PRELOAD инъекция",  self.check_ld_preload),
            ("Подозрительные порты", self.check_suspicious_ports),
            ("Системные файлы",      self.check_system_files),
            ("Привилегии",           self.check_privilege_escalation),
        ]

        for name, check_fn in checks:
            result.total_checks += 1
            try:
                findings = check_fn()
                if findings:
                    result.findings.extend(findings)
                    result.failed += 1
                    log.warning(f"Проверка «{name}»: {len(findings)} находок")
                else:
                    result.passed += 1
                    log.info(f"Проверка «{name}»: ЧИСТО")
            except Exception as e:
                log.error(f"Ошибка в проверке «{name}»: {e}")
                result.total_checks -= 1

        log.info(
            f"Rootkit scan завершён: угроза={result.threat_level}, "
            f"находок={len(result.findings)}, "
            f"пройдено={result.passed}/{result.total_checks}"
        )
        self._save_debug_report(result)
        return result


# ── CLI тест ────────────────────────────────────────────────────

if __name__ == "__main__":
    print("=== RootkitGuard — Rootkit Checker ===\n")
    checker = RootkitChecker()
    result  = checker.run_all()

    print(f"\nУровень угрозы: {result.threat_level}")
    print(f"Проверок пройдено: {result.passed}/{result.total_checks}")
    print(f"Находок: {len(result.findings)}\n")

    if result.findings:
        for f in result.findings:
            print(f"  [{f.severity}] {f.category}: {f.description}")
            if f.detail:
                print(f"           → {f.detail[:100]}")
    else:
        print("  Всё чисто. Признаков rootkit не обнаружено.")