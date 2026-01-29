import argparse
import csv
import hashlib
import json
import os
import queue
import sqlite3
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import yaml
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer


@dataclass
class StabilityConfig:
    checks: int
    interval_seconds: float


@dataclass
class RetryConfig:
    max_attempts: int
    backoff_base_seconds: float


@dataclass
class AppConfig:
    drop_folder: Path
    allowed_extensions: set[str]
    stability: StabilityConfig
    retry: RetryConfig
    runs_dir: Path
    log_filename: str
    ready_csv: Optional[str]
    state_db: Path


class JsonlLogger:
    def __init__(self, log_path: Path) -> None:
        self._log_path = log_path
        self._log_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def log(self, payload: dict) -> None:
        with self._lock:
            with self._log_path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(payload, ensure_ascii=False) + "\n")


class StateStore:
    def __init__(self, db_path: Path) -> None:
        self._db_path = db_path
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False)
        self._ensure_schema()

    def _ensure_schema(self) -> None:
        with self._conn:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS processed (
                    sha256 TEXT PRIMARY KEY,
                    first_seen_ts TEXT,
                    first_seen_path TEXT,
                    status TEXT,
                    run_id TEXT
                )
                """
            )

    def has_hash(self, sha256: str) -> bool:
        with self._lock:
            cursor = self._conn.execute(
                "SELECT 1 FROM processed WHERE sha256 = ? LIMIT 1", (sha256,)
            )
            return cursor.fetchone() is not None

    def insert_record(
        self, sha256: str, first_seen_ts: str, first_seen_path: str, status: str, run_id: str
    ) -> None:
        with self._lock:
            with self._conn:
                self._conn.execute(
                    """
                    INSERT OR IGNORE INTO processed
                        (sha256, first_seen_ts, first_seen_path, status, run_id)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (sha256, first_seen_ts, first_seen_path, status, run_id),
                )


class DropFolderHandler(FileSystemEventHandler):
    def __init__(self, enqueue_callback) -> None:
        super().__init__()
        self._enqueue_callback = enqueue_callback

    def on_created(self, event) -> None:
        if not event.is_directory:
            self._enqueue_callback(event.src_path)

    def on_modified(self, event) -> None:
        if not event.is_directory:
            self._enqueue_callback(event.src_path)


class Processor:
    def __init__(
        self,
        config: AppConfig,
        logger: JsonlLogger,
        state_store: StateStore,
        run_id: str,
    ) -> None:
        self._config = config
        self._logger = logger
        self._state_store = state_store
        self._run_id = run_id
        self._queue: queue.Queue[str] = queue.Queue()
        self._inflight: set[str] = set()
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._worker = threading.Thread(target=self._run, daemon=True)
        self._ready_csv_path = (
            self._config.runs_dir / run_id / self._config.ready_csv
            if self._config.ready_csv
            else None
        )
        if self._ready_csv_path:
            self._ready_csv_path.parent.mkdir(parents=True, exist_ok=True)

    def start(self) -> None:
        self._worker.start()

    def stop(self) -> None:
        self._stop_event.set()
        self._worker.join(timeout=5)

    def enqueue(self, path: str) -> None:
        normalized = str(Path(path))
        if not self._is_allowed(normalized):
            return
        with self._lock:
            if normalized in self._inflight:
                return
            self._inflight.add(normalized)
        self._queue.put(normalized)

    def _is_allowed(self, path: str) -> bool:
        ext = Path(path).suffix.lower()
        return ext in self._config.allowed_extensions

    def _run(self) -> None:
        while not self._stop_event.is_set():
            try:
                path = self._queue.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                self._process_path(path)
            finally:
                with self._lock:
                    self._inflight.discard(path)
                self._queue.task_done()

    def _process_path(self, path: str) -> None:
        now_iso = timestamp_iso()
        stat_result = safe_stat(path)
        self._log_event(
            "SEEN",
            path,
            now_iso,
            size_bytes=stat_result.st_size if stat_result else None,
            mtime_iso=timestamp_iso(stat_result.st_mtime) if stat_result else None,
        )
        attempts = 0
        while attempts < self._config.retry.max_attempts:
            try:
                stable_stat = self._wait_for_stable(path)
                sha256_hash = hash_file(path)
                self._log_event(
                    "HASHED",
                    path,
                    timestamp_iso(),
                    sha256=sha256_hash,
                    size_bytes=stable_stat.st_size,
                    mtime_iso=timestamp_iso(stable_stat.st_mtime),
                )
                if self._state_store.has_hash(sha256_hash):
                    self._log_event(
                        "SKIP_ALREADY_PROCESSED",
                        path,
                        timestamp_iso(),
                        sha256=sha256_hash,
                        size_bytes=stable_stat.st_size,
                        mtime_iso=timestamp_iso(stable_stat.st_mtime),
                    )
                    return
                self._state_store.insert_record(
                    sha256_hash,
                    now_iso,
                    path,
                    "READY",
                    self._run_id,
                )
                self._log_event(
                    "READY",
                    path,
                    timestamp_iso(),
                    sha256=sha256_hash,
                    size_bytes=stable_stat.st_size,
                    mtime_iso=timestamp_iso(stable_stat.st_mtime),
                )
                self._write_ready_csv(path, sha256_hash)
                return
            except Exception as exc:  # noqa: BLE001
                attempts += 1
                self._log_event(
                    "ERROR",
                    path,
                    timestamp_iso(),
                    details=str(exc),
                    size_bytes=stat_result.st_size if stat_result else None,
                    mtime_iso=timestamp_iso(stat_result.st_mtime) if stat_result else None,
                )
                if attempts >= self._config.retry.max_attempts:
                    return
                backoff = self._config.retry.backoff_base_seconds * (2 ** (attempts - 1))
                time.sleep(backoff)

    def _wait_for_stable(self, path: str) -> os.stat_result:
        checks = self._config.stability.checks
        interval = self._config.stability.interval_seconds
        consecutive = 0
        last_stat: Optional[os.stat_result] = None
        while consecutive < checks:
            stat_result = os.stat(path)
            if last_stat is None:
                consecutive = 1
            else:
                if (
                    stat_result.st_size == last_stat.st_size
                    and stat_result.st_mtime == last_stat.st_mtime
                ):
                    consecutive += 1
                else:
                    consecutive = 1
            last_stat = stat_result
            if consecutive >= checks:
                self._log_event(
                    "STABLE",
                    path,
                    timestamp_iso(),
                    size_bytes=stat_result.st_size,
                    mtime_iso=timestamp_iso(stat_result.st_mtime),
                )
                return stat_result
            time.sleep(interval)
        return last_stat  # pragma: no cover

    def _log_event(
        self,
        event: str,
        path: str,
        ts: str,
        size_bytes: Optional[int] = None,
        mtime_iso: Optional[str] = None,
        sha256: Optional[str] = None,
        details: Optional[str] = None,
    ) -> None:
        payload = {
            "ts": ts,
            "event": event,
            "path": path,
            "size_bytes": size_bytes,
            "mtime_iso": mtime_iso,
            "sha256": sha256,
            "details": details,
        }
        self._logger.log(payload)

    def _write_ready_csv(self, path: str, sha256_hash: str) -> None:
        if not self._ready_csv_path:
            return
        with self._ready_csv_path.open("a", encoding="utf-8", newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow([timestamp_iso(), path, sha256_hash])




def timestamp_iso(ts: Optional[float] = None) -> str:
    moment = datetime.fromtimestamp(ts, tz=timezone.utc) if ts else datetime.now(tz=timezone.utc)
    return moment.isoformat()


def hash_file(path: str) -> str:
    sha256 = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            sha256.update(chunk)
    return sha256.hexdigest()


def safe_stat(path: str) -> Optional[os.stat_result]:
    try:
        return os.stat(path)
    except OSError:
        return None


def load_config(path: Path, run_id: str) -> AppConfig:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    stability_data = data.get("stability", {})
    retry_data = data.get("retry", {})
    runs_dir = Path(data.get("runs_dir", "runs"))
    return AppConfig(
        drop_folder=Path(data["drop_folder"]),
        allowed_extensions={ext.lower() for ext in data.get("allowed_extensions", [])},
        stability=StabilityConfig(
            checks=int(stability_data.get("checks", 5)),
            interval_seconds=float(stability_data.get("interval_seconds", 2)),
        ),
        retry=RetryConfig(
            max_attempts=int(retry_data.get("max_attempts", 5)),
            backoff_base_seconds=float(retry_data.get("backoff_base_seconds", 2)),
        ),
        runs_dir=runs_dir,
        log_filename=data.get("log_filename", "watcher.log.jsonl"),
        ready_csv=data.get("ready_csv"),
        state_db=Path(data.get("state_db", "state/state.db")),
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Drop-folder watcher")
    parser.add_argument(
        "--config",
        type=Path,
        default=Path("config.yaml"),
        help="Path to config YAML",
    )
    args = parser.parse_args()

    run_id = datetime.now(tz=timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    config = load_config(args.config, run_id)
    run_dir = config.runs_dir / run_id
    run_dir.mkdir(parents=True, exist_ok=True)

    logger = JsonlLogger(run_dir / config.log_filename)
    state_store = StateStore(config.state_db)
    processor = Processor(config, logger, state_store, run_id)

    observer = Observer()
    handler = DropFolderHandler(processor.enqueue)
    observer.schedule(handler, str(config.drop_folder), recursive=False)

    processor.start()
    observer.start()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
    finally:
        observer.join()
        processor.stop()


if __name__ == "__main__":
    main()
