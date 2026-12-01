import logging
import platform
import time
import psutil
import requests
import security_utils

url = "http://127.0.0.1:5000/metingen"
interval = 10

logging.basicConfig(
    filename="agent.log",
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)


def verzamel():
    return {
        "agent_id": str(platform.node()),
        "systeem": str(platform.system()),
        "release": str(platform.release()),
        "versie": str(platform.version()),
        "machine": str(platform.machine()),
        "processor": str(platform.processor()),
        "ram": str(psutil.virtual_memory().total),
        "cpu_stats": str(psutil.cpu_percent(interval=1)),
        "cpu_tijd": str(psutil.cpu_times().user),
        "geheugen": str(psutil.virtual_memory().percent),
        "uptime": str(round(time.time() - psutil.boot_time())),
    }


def main():
    logging.info("Agent gestart")
    print("Agent gestart met digitale handtekening beveiliging...")
    while True:
        meting = verzamel()
        handtekening = security_utils.generate_signature(meting)
        headers = {"X-Signature": handtekening}

        try:
            response = requests.post(url, data=meting, headers=headers, timeout=5)
            logging.info("Verstuurd: %s -> status %s", meting, response.status_code)
            print(f"[{time.strftime('%H:%M:%S')}] Verstuurd -> Status: {response.status_code}")
        except requests.exceptions.RequestException as fout:
            logging.error("Versturen mislukt: %s", fout)
            print(f"Fout bij verzenden: {fout}")

        time.sleep(interval)


if __name__ == "__main__":
    main()
