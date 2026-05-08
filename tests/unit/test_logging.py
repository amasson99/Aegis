import logging
from pathlib import Path

from aegis.config.schema import LoggingConfig, PathsConfig
from aegis.storage.logging import configure_logging, get_logger


def test_configure_logging_writes_json_line(tmp_path: Path) -> None:
    paths = PathsConfig(state_dir=tmp_path)
    logging_config = LoggingConfig()

    configure_logging(logging_config=logging_config, paths_config=paths)

    logger = get_logger("tests.logging")
    logger.info("bootstrap.test", answer=42)

    for handler in logging.getLogger().handlers:
        handler.flush()

    log_file = paths.log_dir / logging_config.file_name
    contents = log_file.read_text(encoding="utf-8")

    assert log_file.exists()
    assert '"event": "bootstrap.test"' in contents
    assert '"answer": 42' in contents
