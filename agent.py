import json
import logging
import platform
import socket
import time
import psutil
import requests
import security_utils

with open("config.json", "r", encoding="utf-8") as config_bestand:
    CONFIG = json.load(config_bestand)

SERVER_URL = CONFIG["agent"]["server_url"]
INTERVAL = CONFIG["agent"]["interval_seconds"]
LOG_FILE = CONFIG["agent"]["log_file"]

logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
)


def verzamel_gegevens():
    return {
        "agent_id": socket.gethostname(),
        "systeem": platform.system(),
        "release": platform.release(),
        "versie": platform.version(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "ram": str(psutil.virtual_memory().total),
        "cpu_stats": str(psutil.cpu_percent(interval=1)),
        "cpu_tijd": str(round(psutil.cpu_times().user, 2)),
        "geheugen": str(psutil.virtual_memory().percent),
        "uptime": str(int(time.time() - psutil.boot_time())),
    }


def verstuur_meting():
    while True:
        try:
            payload = verzamel_gegevens()
            signature = security_utils.generate_signature(payload)
            headers = {"X-Signature": signature}

            response = requests.post(SERVER_URL, data=payload, headers=headers, timeout=5)
            logging.info("Status: %s - %s", response.status_code, response.text)
            print(f"Verzonden ({response.status_code}): {response.json()}")
        except Exception as fout:
            logging.error("Fout bij versturen: %s", fout)
            print(f"Fout bij versturen: {fout}")

        time.sleep(INTERVAL)


if __name__ == "__main__":
    verstuur_meting()

