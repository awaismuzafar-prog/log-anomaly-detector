import json
import logging
import re
from logging.handlers import RotatingFileHandler
from urllib.parse import urlparse
from config import BASE_DIR, LOG_LEVEL
def strip_query(url):
    try:
        parsed = urlparse(str(url))
        return parsed._replace(query="", fragment="").geturl()
    except Exception:
        return str(url)
class QueryStripFilter(logging.Filter):
    def filter(self, record):
        if isinstance(record.msg, str):
            record.msg = re.sub(r"\?[^\s\"']*", "", record.msg)
        if isinstance(record.args, dict):
            record.args = {k: re.sub(r"\?[^\s\"']*", "", v) if isinstance(v, str) else v for k, v in record.args.items()}
        elif isinstance(record.args, tuple):
            record.args = tuple(re.sub(r"\?[^\s\"']*", "", v) if isinstance(v, str) else v for v in record.args)
        return True
class JsonFormatter(logging.Formatter):
    def format(self, record):
        message = record.getMessage()
        message = re.sub(r"\?[^\s\"']*", "", message)
        data = {"time": self.formatTime(record, "%Y-%m-%d %H:%M:%S"), "level": record.levelname, "name": record.name, "message": message}
        if record.exc_info:
            data["error"] = self.formatException(record.exc_info)
        return json.dumps(data)
def setup_logging():
    logs_dir = BASE_DIR / "logs"
    logs_dir.mkdir(exist_ok=True)
    query_filter = QueryStripFilter()
    handler = RotatingFileHandler(logs_dir / "app.log", maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8")
    handler.setFormatter(JsonFormatter())
    handler.addFilter(query_filter)
    stream = logging.StreamHandler()
    stream.setFormatter(JsonFormatter())
    stream.addFilter(query_filter)
    logging.basicConfig(level=LOG_LEVEL, handlers=[handler, stream])
    for name in ("uvicorn", "uvicorn.access", "uvicorn.error"):
        uv_logger = logging.getLogger(name)
        uv_logger.addFilter(query_filter)
        for h in uv_logger.handlers:
            h.addFilter(query_filter)
    return logging.getLogger("log-anomaly-detector")
