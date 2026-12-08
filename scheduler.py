import logging
import time
from datetime import datetime
from config import RETRAIN_HOUR
from retrain import retrain_model
logger = logging.getLogger("log-anomaly-detector")
def main():
    print(f"Scheduler started. Retrain runs daily at {RETRAIN_HOUR}:00.")
    done_today = None
    while True:
        now = datetime.now()
        if now.hour == RETRAIN_HOUR and now.date() != done_today:
            try:
                print(f"Retraining at {now}.")
                retrain_model()
                done_today = now.date()
            except Exception as exc:
                logger.warning(f"Retrain failed: {exc}")
        time.sleep(60)
if __name__ == "__main__":
    main()
